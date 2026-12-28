/*
 * Just enough of an SSH server to get to the password. It offers one algorithm
 * of each kind, all widely supported: ECDH and ECDSA on P-256, AES-128-CTR and
 * HMAC-SHA-256. After a login that "works" there is only the fake shell.
 *
 * Packets are taken apart byte by byte as they come in. Only the start of a
 * packet is kept, so no length from a bot can overflow anything. The checksums
 * of incoming packets are not verified: nothing here trusts them anyway.
 *
 * A session needs memory, so there are only a few. Other bots get the simple
 * trap that sends lines forever.
 */

#include <string.h>
#include <psa/crypto.h>
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/printk.h>

#include "sinkr.h"

#define SESSIONS CONFIG_SINKR_SSH_SESSIONS
#define VERSION "SSH-2.0-dropbear_2019.78"
#define KEEP 336 /* bytes of a packet that are kept */
#define OLD_MS (30 * 60 * 1000)
#define IGNORE_MS 15000
#define QUICK_COMMANDS 4 /* these finish, so that the bot sends the next one */

enum {
	M_IGNORE = 2, M_SERVICE = 5, M_ACCEPT = 6, M_KEXINIT = 20, M_NEWKEYS = 21,
	M_ECDH = 30, M_ECDH_REPLY = 31, M_AUTH = 50, M_AUTH_FAIL = 51, M_AUTH_OK = 52,
	M_GLOBAL = 80, M_GLOBAL_FAIL = 82, M_OPEN = 90, M_OPENED = 91, M_DATA = 94,
	M_EOF = 96, M_CLOSE = 97, M_REQUEST = 98, M_REQUEST_OK = 99,
};

/* What a session does next */
enum { S_VERSION, S_KEXINIT, S_ECDH, S_NEWKEYS, S_AUTH, S_OPEN, S_BROKEN };
enum { DUE_NOTHING, DUE_REFUSE, DUE_WELCOME, DUE_CLOSE };

struct keys {
	uint8_t count[16], key[16], mac[32];
};

static struct session {
	struct bot *bot; /* NULL: free */
	uint8_t state, due;
	bool secret_in, secret_out; /* encryption is on */
	bool guessed;               /* a guessed key exchange packet follows */
	bool pty;
	uint32_t sent;    /* packets */
	uint32_t channel; /* the bot's number for it */
	uint8_t cookie[16];
	uint8_t id[32];
	struct keys in, out;
	psa_hash_operation_t hash;
	/* The packet coming in */
	uint8_t block[16];
	uint8_t have;
	uint32_t at, total, payload, mac_left;
	uint8_t data[KEEP];
} sessions[SESSIONS];

static psa_key_id_t host_key;
static uint8_t host_public[65];
static bool ready;

/* Writing packets */

struct packet {
	size_t len;
	uint8_t raw[TX_MAX];
};
static struct packet tx BIG_TABLE;

static void w8(uint8_t v)
{
	if (tx.len < sizeof(tx.raw) - 64) {
		tx.raw[tx.len++] = v;
	}
}

static void w32(uint32_t v)
{
	for (int shift = 24; shift >= 0; shift -= 8) {
		w8(v >> shift);
	}
}

static void wbytes(const void *data, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		w8(((const uint8_t *)data)[i]);
	}
}

static void wstr(const void *data, size_t n)
{
	w32(n);
	wbytes(data, n);
}

static void wtext(const char *s)
{
	wstr(s, strlen(s));
}

static void begin(uint8_t type)
{
	tx.len = 5; /* length and padding length */
	w8(type);
}

/* AES in counter mode. Works on whole blocks. */
static void crypt(struct keys *k, uint8_t *data, size_t len)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key;
	uint8_t pad[16];
	size_t n;

	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
	if (psa_import_key(&attr, k->key, sizeof(k->key), &key) != PSA_SUCCESS) {
		return;
	}
	for (size_t i = 0; i + 16 <= len; i += 16) {
		psa_cipher_encrypt(key, PSA_ALG_ECB_NO_PADDING, k->count, 16, pad, 16, &n);
		for (int j = 0; j < 16; j++) {
			data[i + j] ^= pad[j];
		}
		for (int j = 15; j >= 0 && ++k->count[j] == 0; j--) {
		}
	}
	psa_destroy_key(key);
}

static void mac(const struct keys *k, uint32_t number, const uint8_t *data, size_t len, uint8_t *out)
{
	psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key;
	uint8_t head[4];
	size_t n;

	psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
	psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
	if (psa_import_key(&attr, k->mac, sizeof(k->mac), &key) != PSA_SUCCESS) {
		return;
	}
	sys_put_be32(number, head);
	psa_mac_sign_setup(&op, key, PSA_ALG_HMAC(PSA_ALG_SHA_256));
	psa_mac_update(&op, head, sizeof(head));
	psa_mac_update(&op, data, len);
	psa_mac_sign_finish(&op, out, 32, &n);
	psa_destroy_key(key);
}

/* Completes the packet in tx.raw. Returns its size. */
static size_t finish(struct session *s)
{
	size_t block = s->secret_out ? 16 : 8;
	size_t pad = block - tx.len % block;

	pad += pad < 4 ? block : 0;
	sys_rand_get(tx.raw + tx.len, pad);
	tx.len += pad;
	sys_put_be32(tx.len - 4, tx.raw);
	tx.raw[4] = pad;
	if (s->secret_out) {
		mac(&s->out, s->sent, tx.raw, tx.len, tx.raw + tx.len);
		crypt(&s->out, tx.raw, tx.len);
		tx.len += 32;
	}
	s->sent++;
	return tx.len;
}

static void send_packet(struct session *s, int64_t now)
{
	size_t n = finish(s);

	bot_send(s->bot, tx.raw, n, now);
}

/* Key exchange */

static void hash_str(psa_hash_operation_t *h, const void *data, size_t len)
{
	uint8_t head[4];

	sys_put_be32(len, head);
	psa_hash_update(h, head, 4);
	psa_hash_update(h, data, len);
}

/* A number, as SSH writes it: no leading zeros, but one in front of a high bit */
static void hash_number(psa_hash_operation_t *h, const uint8_t *v, size_t len)
{
	uint8_t head[5] = {0};
	size_t extra;

	while (len > 0 && *v == 0) {
		v++;
		len--;
	}
	extra = len > 0 && (*v & 0x80) != 0;
	sys_put_be32(len + extra, head);
	psa_hash_update(h, head, 4 + extra);
	psa_hash_update(h, v, len);
}

static void write_number(const uint8_t *v, size_t len)
{
	while (len > 0 && *v == 0) {
		v++;
		len--;
	}
	w32(len + (len > 0 && (*v & 0x80) != 0));
	if (len > 0 && (*v & 0x80) != 0) {
		w8(0);
	}
	wbytes(v, len);
}

/* The same bytes every time for the same cookie, as they are hashed later. */
static void write_kexinit(const struct session *s)
{
	begin(M_KEXINIT);
	wbytes(s->cookie, sizeof(s->cookie));
	wtext("ecdh-sha2-nistp256");
	wtext("ecdsa-sha2-nistp256");
	for (int i = 0; i < 2; i++) {
		wtext("aes128-ctr");
	}
	for (int i = 0; i < 2; i++) {
		wtext("hmac-sha2-256");
	}
	for (int i = 0; i < 2; i++) {
		wtext("none");
	}
	wtext("");
	wtext("");
	w8(0);
	w32(0);
}

static void write_host_key(void)
{
	w32(4 + 19 + 4 + 8 + 4 + 65);
	wtext("ecdsa-sha2-nistp256");
	wtext("nistp256");
	wstr(host_public, sizeof(host_public));
}

static void derive(const struct session *s, const uint8_t *k, const uint8_t *h, char letter,
		   uint8_t *out, size_t len)
{
	psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
	uint8_t full[32];
	size_t n;

	psa_hash_setup(&op, PSA_ALG_SHA_256);
	hash_number(&op, k, 32);
	psa_hash_update(&op, h, 32);
	psa_hash_update(&op, (const uint8_t *)&letter, 1);
	psa_hash_update(&op, s->id, 32);
	psa_hash_finish(&op, full, sizeof(full), &n);
	memcpy(out, full, len);
}

/* The bot's public key is in s->data. Returns false if it is no good. */
static bool key_exchange(struct session *s, int64_t now)
{
	const uint8_t *theirs = s->data + 5;
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key = 0;
	uint8_t ours[65], shared[32], h[32], sig[64];
	size_t n;
	bool ok;

	if (s->payload != 70 || sys_get_be32(s->data + 1) != 65 || theirs[0] != 4) {
		return false;
	}
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attr, 256);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
	ok = psa_generate_key(&attr, &key) == PSA_SUCCESS &&
	     psa_export_public_key(key, ours, sizeof(ours), &n) == PSA_SUCCESS &&
	     psa_raw_key_agreement(PSA_ALG_ECDH, key, theirs, 65, shared, sizeof(shared), &n) ==
		     PSA_SUCCESS;
	psa_destroy_key(key);
	if (!ok) {
		return false;
	}

	/* The hash already holds both versions and the bot's offer. Add the rest. */
	write_kexinit(s);
	hash_str(&s->hash, tx.raw + 5, tx.len - 5);
	tx.len = 0;
	write_host_key();
	psa_hash_update(&s->hash, tx.raw, tx.len);
	hash_str(&s->hash, theirs, 65);
	hash_str(&s->hash, ours, 65);
	hash_number(&s->hash, shared, 32);
	if (psa_hash_finish(&s->hash, h, sizeof(h), &n) != PSA_SUCCESS ||
	    psa_sign_message(host_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), h, sizeof(h), sig,
			     sizeof(sig), &n) != PSA_SUCCESS) {
		return false;
	}
	memcpy(s->id, h, sizeof(h));

	begin(M_ECDH_REPLY);
	write_host_key();
	wstr(ours, sizeof(ours));
	size_t start = tx.len;

	w32(0);
	wtext("ecdsa-sha2-nistp256");
	size_t inner = tx.len;

	w32(0);
	write_number(sig, 32);
	write_number(sig + 32, 32);
	sys_put_be32(tx.len - inner - 4, tx.raw + inner);
	sys_put_be32(tx.len - start - 4, tx.raw + start);
	send_packet(s, now);
	begin(M_NEWKEYS);
	send_packet(s, now);

	derive(s, shared, h, 'A', s->in.count, 16);
	derive(s, shared, h, 'B', s->out.count, 16);
	derive(s, shared, h, 'C', s->in.key, 16);
	derive(s, shared, h, 'D', s->out.key, 16);
	derive(s, shared, h, 'F', s->out.mac, 32);
	s->secret_out = true;
	return true;
}

/* Reading fields of a packet. Past the end everything is zero or empty. */

struct reader {
	const uint8_t *p, *end;
};

static uint8_t r8(struct reader *r)
{
	return r->p < r->end ? *r->p++ : 0;
}

static uint32_t r32(struct reader *r)
{
	uint32_t v = 0;

	for (int i = 0; i < 4; i++) {
		v = v << 8 | r8(r);
	}
	return v;
}

/* Copies a string as printable text, cut to fit. */
static void rtext(struct reader *r, char *out, size_t size)
{
	uint32_t len = r32(r);
	size_t n = 0;

	for (uint32_t i = 0; i < len && r->p < r->end; i++) {
		char c = typed_char(*r->p++);

		if (n + 1 < size) {
			out[n++] = c;
		}
	}
	out[n] = 0;
}

/* After the key exchange */

static void say(struct session *s, const char *text, size_t len, int64_t now)
{
	if (len > 0) {
		begin(M_DATA);
		w32(s->channel);
		wstr(text, len);
		send_packet(s, now);
	}
}

static void run(struct session *s, int64_t now)
{
	static char out[480] BIG_TABLE;

	say(s, out, shell_run(s->bot, s->bot->typed.text, out, sizeof(out), now), now);
}

static void auth(struct session *s, struct reader *r, int64_t now)
{
	struct bot *b = s->bot;
	char method[24];

	rtext(r, b->typed.user, sizeof(b->typed.user));
	rtext(r, method, sizeof(method)); /* the service */
	rtext(r, method, sizeof(method));
	if (strcmp(method, "password") == 0) {
		r8(r);
		rtext(r, b->typed.text, sizeof(b->typed.text));
		s->due = shell_login(b, now, b->typed.user, b->typed.text) ? DUE_WELCOME
									   : DUE_REFUSE;
		b->next = now + 2000;
		b->typed.text[0] = 0;
		return;
	}
	begin(M_AUTH_FAIL); /* keys and other ways: only passwords work here */
	wtext("password");
	w8(0);
	send_packet(s, now);
}

static void channel_request(struct session *s, struct reader *r, int64_t now)
{
	struct bot *b = s->bot;
	char type[16];
	bool reply;

	r32(r);
	rtext(r, type, sizeof(type));
	reply = r8(r);
	if (reply) {
		begin(M_REQUEST_OK);
		w32(s->channel);
		send_packet(s, now);
	}
	if (strcmp(type, "pty-req") == 0) {
		s->pty = true;
	} else if (strcmp(type, "shell") == 0) {
		b->shell = SHELL_PROMPT;
		b->next = now + 300;
	} else if (strcmp(type, "exec") == 0) {
		rtext(r, b->typed.text, sizeof(b->typed.text));
		run(s, now);
		if (b->shell == SHELL_PROMPT && b->commands < QUICK_COMMANDS) {
			s->due = DUE_CLOSE;
		} else {
			b->shell = SHELL_BUSY;
		}
		b->typed.text[0] = 0;
	}
}

static void channel_data(struct session *s, struct reader *r, int64_t now)
{
	struct bot *b = s->bot;
	uint32_t len;

	r32(r);
	len = r32(r);
	for (uint32_t i = 0; i < len && r->p < r->end; i++) {
		uint8_t c = r8(r);

		if (c == 3) { /* control C */
			b->typed.len = 0;
			b->shell = SHELL_PROMPT;
			b->next = now;
			say(s, "^C\r\n", 4, now);
			continue;
		}
		if (s->pty) { /* a terminal shows what you type */
			char shown = typed_char(c);

			if (c == '\r' || c == '\n') {
				say(s, "\r\n", 2, now);
			} else if (c == 0x7f || c == '\b') {
				say(s, "\b \b", b->typed.len > 0 ? 3 : 0, now);
			} else if (c >= ' ') {
				say(s, &shown, 1, now);
			}
		}
		if (typed_feed(b, c)) {
			run(s, now);
		}
	}
}

static void channel_open(struct session *s, struct reader *r, int64_t now)
{
	char type[16], host[64], line[TYPED_MAX];

	rtext(r, type, sizeof(type));
	s->channel = r32(r);
	r32(r);
	r32(r);
	if (strcmp(type, "direct-tcpip") == 0) { /* wants to hide behind us, goes nowhere */
		rtext(r, host, sizeof(host));
		snprintk(line, sizeof(line), "(tunnel to %s port %u)", host, r32(r));
		typed_command(s->bot, now, line);
	}
	begin(M_OPENED);
	w32(s->channel);
	w32(0);
	w32(0x7fffffff);
	w32(16384);
	send_packet(s, now);
	s->bot->shell = SHELL_WAIT;
	s->bot->typed.len = 0;
}

static void packet(struct session *s, int64_t now)
{
	struct reader r = {s->data, s->data + MIN(s->payload, sizeof(s->data))};
	uint8_t type = r8(&r);

	if (type == M_IGNORE || type == 1 || type == 3 || type == 4) {
		return; /* chatter */
	}
	switch (s->state) {
	case S_KEXINIT:
		s->state = type == M_KEXINIT ? S_ECDH : S_BROKEN;
		break;
	case S_ECDH:
		if (type == M_ECDH && key_exchange(s, now)) {
			s->state = S_NEWKEYS;
		} else if (!s->guessed) {
			s->state = S_BROKEN;
		}
		s->guessed = false; /* one wrong guess is allowed */
		break;
	case S_NEWKEYS:
		s->state = type == M_NEWKEYS ? S_AUTH : S_BROKEN;
		s->secret_in = true;
		break;
	case S_AUTH:
		if (type == M_SERVICE) {
			char name[16];

			rtext(&r, name, sizeof(name));
			begin(M_ACCEPT);
			wtext(name);
			send_packet(s, now);
		} else if (type == M_AUTH) {
			auth(s, &r, now);
		}
		break;
	case S_OPEN:
		if (type == M_GLOBAL) {
			char name[40];

			rtext(&r, name, sizeof(name));
			if (r8(&r)) {
				begin(M_GLOBAL_FAIL);
				send_packet(s, now);
			}
		} else if (type == M_OPEN) {
			channel_open(s, &r, now);
		} else if (type == M_REQUEST) {
			channel_request(s, &r, now);
		} else if (type == M_DATA) {
			channel_data(s, &r, now);
		}
		break;
	}
}

static void payload_byte(struct session *s, uint32_t at, uint8_t c)
{
	if (at < sizeof(s->data)) {
		s->data[at] = c;
	}
	if (s->state != S_KEXINIT) {
		return;
	}
	if (at == 0) {
		uint8_t head[4];

		sys_put_be32(s->payload, head);
		psa_hash_update(&s->hash, head, 4);
	}
	psa_hash_update(&s->hash, &c, 1);
	if (at + 5 == s->payload) {
		s->guessed = c != 0;
	}
}

static void packet_byte(struct session *s, uint8_t c, int64_t now)
{
	size_t block = s->secret_in ? 16 : 8;

	if (s->mac_left > 0) {
		if (--s->mac_left == 0) {
			packet(s, now);
		}
		return;
	}
	s->block[s->have++] = c;
	if (s->have < block) {
		return;
	}
	s->have = 0;
	if (s->secret_in) {
		crypt(&s->in, s->block, 16);
	}
	if (s->at == 0) {
		uint32_t len = sys_get_be32(s->block);

		if (len < 5 || len > 40000 || (len + 4) % block != 0 || s->block[4] + 2 > len) {
			s->state = S_BROKEN;
			return;
		}
		s->total = len + 4;
		s->payload = len - 1 - s->block[4];
	}
	for (size_t i = 0; i < block; i++, s->at++) {
		if (s->at >= 5 && s->at - 5 < s->payload) {
			payload_byte(s, s->at - 5, s->block[i]);
		}
	}
	if (s->at >= s->total) {
		s->at = 0;
		if (s->secret_in) {
			s->mac_left = 32;
		} else {
			packet(s, now);
		}
	}
}

static struct session *session_of(const struct bot *b)
{
	return b->session > 0 ? &sessions[b->session - 1] : NULL;
}

/* The first line names the client. Also for bots without a session. */
static void version_byte(struct bot *b, struct session *s, uint8_t c, int64_t now)
{
	struct typed *t = &b->typed;
	char shown[TEXT_MAX];

	if (c != '\n') {
		if (c != '\r' && t->len < sizeof(t->text) - 1) {
			t->text[t->len++] = c;
		}
		return;
	}
	t->text[t->len] = 0;
	b->heard = true;
	if (s != NULL) {
		psa_hash_setup(&s->hash, PSA_ALG_SHA_256);
		hash_str(&s->hash, t->text, t->len);
		hash_str(&s->hash, VERSION, strlen(VERSION));
		s->state = strncmp(t->text, "SSH-", 4) == 0 ? S_KEXINIT : S_BROKEN;
	}
	if (strncmp(t->text, "SSH-", 4) == 0) {
		size_t n = MIN(t->len, sizeof(shown) - 1);

		for (size_t i = 0; i < n; i++) {
			shown[i] = clean_char(t->text[i]);
		}
		shown[n] = 0;
		stats_log(LOG_CLIENT, b, now, shown);
	}
	t->len = 0;
}

/* Takes a free session, or one from a bot that has been in for very long. */
static struct session *new_session(struct bot *b, int64_t now)
{
	struct session *s = NULL;

	for (int i = 0; i < SESSIONS && ready; i++) {
		if (sessions[i].bot == NULL) {
			s = &sessions[i];
			break;
		}
		if (now - sessions[i].bot->since > OLD_MS &&
		    (s == NULL || sessions[i].bot->since < s->bot->since)) {
			s = &sessions[i];
		}
	}
	if (s == NULL) {
		return NULL;
	}
	if (s->bot != NULL) { /* that bot is hung up on its next turn */
		s->bot->dead = true;
		s->bot->session = 0;
		s->bot->next = now;
	}
	psa_hash_abort(&s->hash);
	memset(s, 0, sizeof(*s));
	s->bot = b;
	b->session = s - sessions + 1;
	sys_rand_get(s->cookie, sizeof(s->cookie));
	return s;
}

static void ssh_hello(struct bot *b, int64_t now)
{
	struct session *s = new_session(b, now);

	b->step = 1;
	if (s != NULL) {
		bot_send(b, VERSION "\r\n", strlen(VERSION) + 2, now);
		write_kexinit(s);
		send_packet(s, now);
	}
}

void ssh_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	struct session *s;

	if (b->step == 0) {
		ssh_hello(b, now); /* it speaks before its first turn */
	}
	s = session_of(b);
	for (size_t i = 0; i < len; i++) {
		if (!b->heard) {
			version_byte(b, s, in[i], now);
		} else if (s != NULL && s->state != S_BROKEN) {
			packet_byte(s, in[i], now);
		}
	}
}

size_t ssh_next(struct bot *b, uint8_t *out, int64_t now)
{
	struct session *s;
	uint8_t due;
	char text[2];
	size_t n;

	if (b->step == 0) {
		ssh_hello(b, now);
	}
	s = session_of(b);
	if (s == NULL) {
		return banner_next(b, out, now);
	}

	due = s->due;
	s->due = DUE_NOTHING;
	b->pace = 1000;
	if (due == DUE_REFUSE) {
		begin(M_AUTH_FAIL);
		wtext("password");
		w8(0);
	} else if (due == DUE_WELCOME) {
		s->state = S_OPEN;
		begin(M_AUTH_OK);
	} else if (due == DUE_CLOSE) {
		b->shell = SHELL_WAIT;
		begin(M_REQUEST);
		w32(s->channel);
		wtext("exit-status");
		w8(0);
		w32(0);
		send_packet(s, now);
		begin(M_EOF);
		w32(s->channel);
		send_packet(s, now);
		begin(M_CLOSE);
		w32(s->channel);
	} else if (s->state == S_OPEN && b->shell != SHELL_WAIT) {
		b->pace = b->shell == SHELL_BUSY ? 5000 : 1000;
		n = shell_next(b, text);
		begin(M_DATA);
		w32(s->channel);
		wstr(text, n);
	} else if (now - b->last_tx >= IGNORE_MS) {
		begin(M_IGNORE);
		wstr(text, 0);
	} else {
		return 0;
	}
	n = finish(s);
	memcpy(out, tx.raw, n);
	return n;
}

void ssh_gone(struct bot *b)
{
	struct session *s = session_of(b);

	if (s != NULL) {
		psa_hash_abort(&s->hash);
		s->bot = NULL;
		b->session = 0;
	}
}

/* The key that names this server is made once and kept, like a real server does. */
void ssh_init(void)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t secret[32];
	size_t n;
	int ret = psa_crypto_init();

	memset(sessions, 0, sizeof(sessions));
	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attr, 256);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_EXPORT);
	if (ret == PSA_SUCCESS &&
	    (store_read(RECORD_HOST_KEY, secret, sizeof(secret)) != sizeof(secret) ||
	     psa_import_key(&attr, secret, sizeof(secret), &host_key) != PSA_SUCCESS)) {
		ret = psa_generate_key(&attr, &host_key);
		if (ret == PSA_SUCCESS &&
		    psa_export_key(host_key, secret, sizeof(secret), &n) == PSA_SUCCESS) {
			store_write(RECORD_HOST_KEY, secret, sizeof(secret));
		}
	}
	if (ret == PSA_SUCCESS) {
		ret = psa_export_public_key(host_key, host_public, sizeof(host_public), &n);
	}
	ready = ret == PSA_SUCCESS;
	if (!ready) {
		printk("SSH logins off: %d\n", ret);
	}
}
