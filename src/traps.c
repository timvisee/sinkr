/* What each trap says. Every function hands out a few harmless bytes and never finishes. */

#include <string.h>
#include <zephyr/sys/base64.h>
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>

#include "sinkr.h"

#define HTTP_WAIT_MS 5000
#define NOP_EVERY_MS 20000

char clean_char(uint8_t c)
{
	if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		return c;
	}
	return (c != 0 && strchr("/._-+=?@:", c) != NULL) ? c : '_';
}

/* Lower-case hex, so a line can never start with "SSH-". */
static size_t put_hex(uint8_t *out, size_t min, size_t max)
{
	size_t n = min + sys_rand32_get() % (max - min + 1);

	for (size_t i = 0; i < n; i++) {
		out[i] = "0123456789abcdef"[sys_rand8_get() & 15];
	}
	return n;
}

static size_t put_str(uint8_t *out, const char *s)
{
	size_t n = strlen(s);

	memcpy(out, s, n);
	return n;
}

static size_t put_random(uint8_t *out)
{
	size_t n = 1 + (sys_rand8_get() & 3);

	for (size_t i = 0; i < n; i++) {
		out[i] = 'a' + sys_rand8_get() % 26; /* never a zero byte */
	}
	return n;
}

static size_t ssh_next(struct bot *b, uint8_t *out, int64_t now)
{
	size_t n = put_hex(out, 4, 24);

	return n + put_str(out + n, "\r\n");
}

/* FTP and SMTP: "220-" promises another line. */
static size_t greeting_next(struct bot *b, uint8_t *out, int64_t now)
{
	size_t n = put_str(out, "220-");

	n += put_hex(out + n, 4, 24);
	return n + put_str(out + n, "\r\n");
}

/* Says hello, which promises a long answer, and then takes forever to give it. */
static size_t trickle_next(struct bot *b, uint8_t *out, int64_t now)
{
	const struct trap *t = &traps[b->trap];

	if (b->step++ == 0) {
		memcpy(out, t->hello, t->hello_len);
		return t->hello_len;
	}
	return put_random(out);
}

/* A 16 MB packet, protocol version 10 */
static const uint8_t mysql_hello[] = {0xff, 0xff, 0xff, 0x00, 0x0a};
static const uint8_t redis_hello[] = {'$', '5', '3', '6', '8', '7', '0', '9', '1', '2', '\r', '\n'};
/* The largest TLS record there is, with one ServerHello that fills it */
static const uint8_t tls_hello[] = {0x16, 0x03, 0x03, 0x40, 0x00, 0x02, 0x00, 0x3f, 0xfc, 0x03, 0x03};
/* 128 KB, the most that old clients accept, then an SMB2 header */
static const uint8_t smb_hello[] = {0x00, 0x01, 0xff, 0xff, 0xfe, 'S', 'M', 'B', 0x40, 0x00};
/* A 64 KB packet that starts as "connection confirmed" */
static const uint8_t rdp_hello[] = {0x03, 0x00, 0xff, 0xff, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00};
/* CNXN, version, largest packet, 256 KB of data to come, checksum, inverted CNXN */
static const uint8_t adb_hello[] = {'C',  'N',  'X',  'N',  0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x04,
				    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbc, 0xb1,
				    0xa7, 0xb1, 'd',  'e',  'v',  'i',  'c',  'e',  ':',  ':'};

static size_t vnc_next(struct bot *b, uint8_t *out, int64_t now)
{
	static const char version[] = "RFB 003.008\n";
	uint32_t i = b->step++;

	if (i < sizeof(version) - 1) {
		out[0] = version[i];
	} else if (i == sizeof(version) - 1) {
		out[0] = 0xff; /* 255 security types follow */
	} else {
		out[0] = sys_rand8_get();
	}
	return 1;
}

/* Commands */

#define COMMANDS_PER_BOT 10

static uint8_t lower(uint8_t c)
{
	return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

static bool is_word(const struct line *l, const char *word)
{
	return l->first_len == strlen(word) && memcmp(l->text, word, l->first_len) == 0;
}

/* Looks for "pass" anywhere and for words that end in "auth", past the stored part too. */
static void line_char(struct line *l, uint8_t c)
{
	uint8_t low = lower(c);

	if (c == ' ' || c == '\t') {
		l->hide |= l->auth_match == 4;
		l->auth_match = 0;
		if (l->len == 0) {
			return;
		}
		if (l->first_len == 0) {
			l->first_len = l->len;
		}
		if (l->text[l->len - 1] == ' ') {
			return;
		}
		c = ' ';
	} else {
		c = clean_char(c);
		l->auth_match = (l->auth_match < 4 && low == "auth"[l->auth_match]) ? l->auth_match + 1
										    : low == 'a';
	}
	l->pass_match = low == "pass"[l->pass_match] ? l->pass_match + 1 : low == 'p';
	if (l->pass_match == 4) {
		l->hide = true;
		l->pass_match = 0;
	}
	if (l->len < TEXT_MAX - 5) {
		l->text[l->len++] = c;
	}
}

static void line_done(struct bot *b, int64_t now)
{
	struct line *l = &b->line;
	bool secret = l->hide_next;

	if (l->len > 0 && l->text[l->len - 1] == ' ') {
		l->len--;
	}
	if (l->len == 0) {
		return;
	}
	if (l->first_len == 0) {
		l->first_len = l->len;
	}
	l->hide_next = is_word(l, "su") || is_word(l, "sudo") || is_word(l, "passwd") ||
		       is_word(l, "login") || is_word(l, "ssh");
	if (!secret && l->logged < COMMANDS_PER_BOT) {
		l->logged++;
		if (l->hide) {
			l->len = l->first_len;
			memcpy(&l->text[l->len], " ...", 4);
			l->len += 4;
		}
		l->text[l->len] = 0;
		stats_log(LOG_COMMAND, b, now, l->text);
	}
	l->len = 0;
	l->first_len = 0;
	l->pass_match = 0;
	l->auth_match = 0;
	l->hide = false;
}

/* The version line that every SSH client sends first */
static void ssh_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	struct line *l = &b->line;

	for (size_t i = 0; i < len && l->logged == 0; i++) {
		if (in[i] != '\r' && in[i] != '\n' && l->len < TEXT_MAX - 1) {
			l->text[l->len++] = clean_char(in[i]);
			continue;
		}
		l->text[l->len] = 0;
		l->logged = 1;
		if (strncmp(l->text, "SSH-", 4) == 0) {
			stats_log(LOG_CLIENT, b, now, l->text);
		}
	}
}

/*
 * Redis commands come as a plain line, or as "*2" (two words follow) and then
 * "$4" (four bytes follow) before each word.
 */
static void redis_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	enum { START, WORDS, SIZE, PLAIN };

	for (size_t i = 0; i < len; i++) {
		uint8_t c = in[i];

		if (b->bulk_left > 0) {
			line_char(&b->line, c);
			if (--b->bulk_left == 0) {
				line_char(&b->line, ' ');
				if (b->words_left > 0 && --b->words_left == 0) {
					line_done(b, now);
				}
			}
		} else if (c == '\n') {
			if (b->phase == PLAIN) {
				line_done(b, now);
			} else if (b->phase == SIZE) {
				b->bulk_left = b->number;
			}
			b->phase = START;
		} else if (c == '\r') {
			continue;
		} else if (b->phase == START) {
			if (c == '*') {
				b->phase = WORDS;
				b->words_left = 0;
			} else if (c == '$') {
				b->phase = SIZE;
				b->number = 0;
			} else {
				b->phase = PLAIN;
				line_char(&b->line, c);
			}
		} else if (b->phase == PLAIN) {
			line_char(&b->line, c);
		} else if (c >= '0' && c <= '9') {
			uint32_t *n = b->phase == WORDS ? &b->words_left : &b->number;

			*n = *n < 100000000 ? *n * 10 + (c - '0') : *n;
		}
	}
}

/* Telnet */

enum { TN_LOGIN, TN_PASSWORD, TN_FAIL, TN_SHELL };

/* The login that "works". What follows is only logged, nothing runs it. */
#define GOOD_TRY 2

static const char *const prompts[] = {[TN_LOGIN] = "login: ", [TN_PASSWORD] = "Password: ",
				      [TN_SHELL] = "\r\n# "};

static size_t telnet_next(struct bot *b, uint8_t *out, int64_t now)
{
	if (b->phase == TN_FAIL) {
		b->phase = TN_LOGIN;
		b->step = 0;
		b->http.len = 0;
		return put_str(out, "\r\nLogin incorrect\r\n\r\n");
	}
	if (b->step < strlen(prompts[b->phase])) {
		out[0] = prompts[b->phase][b->step++];
		return 1;
	}
	if (now - b->last_tx >= NOP_EVERY_MS) {
		out[0] = 0xff;
		out[1] = 0xf1;
		return 2;
	}
	return 0;
}

/* Returns true for bytes that belong to Telnet option negotiation. */
static bool telnet_command(struct bot *b, uint8_t c)
{
	enum { DATA, IAC, OPTION, SUB, SUB_IAC };

	switch (b->iac) {
	case IAC:
		b->iac = c == 0xfa ? SUB : (c >= 0xfb && c <= 0xfe) ? OPTION : DATA;
		return true;
	case OPTION:
		b->iac = DATA;
		return true;
	case SUB:
		b->iac = c == 0xff ? SUB_IAC : SUB;
		return true;
	case SUB_IAC:
		b->iac = c == 0xf0 ? DATA : SUB;
		return true;
	default:
		if (c == 0xff) {
			b->iac = IAC;
			return true;
		}
		return false;
	}
}

static void telnet_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	for (size_t i = 0; i < len; i++) {
		uint8_t c = in[i];
		bool after_cr = b->last_cr;

		if (telnet_command(b, c)) {
			continue;
		}
		b->last_cr = c == '\r';
		if (after_cr && (c == '\n' || c == 0)) {
			continue; /* second half of a line end */
		}

		if (b->phase == TN_SHELL) {
			if (c != '\r' && c != '\n') {
				line_char(&b->line, c);
			} else {
				line_done(b, now);
				b->step = 0; /* show the prompt again */
			}
		} else if (b->phase == TN_LOGIN) {
			/* Ignore what arrives before the prompt: it may be a late password. */
			if (b->step < strlen("login:")) {
				continue;
			}
			if (c != '\r' && c != '\n') {
				if (b->http.len < TEXT_MAX - 1) {
					b->http.path[b->http.len++] = clean_char(c);
				}
			} else if (b->http.len > 0) {
				b->http.path[b->http.len] = 0;
				stats_log(LOG_NAME, b, now, b->http.path);
				b->http.len = 0;
				b->phase = TN_PASSWORD;
				b->step = 0;
				b->secret_hash = HASH_START;
				b->secret_len = 0;
			}
		} else if (b->phase == TN_PASSWORD) {
			if (c != '\r' && c != '\n') {
				b->secret_hash = hash_step(b->secret_hash, c);
				b->secret_len += b->secret_len < 255;
				continue;
			}
			stats_password(b->secret_hash, b->secret_len);
			b->secret_hash = 0;
			b->phase = ++b->tries >= GOOD_TRY ? TN_SHELL : TN_FAIL;
			b->step = 0;
		}
	}
}

/* Web */

/*
 * The one header line that opens the stats page. Requests are compared with it
 * byte by byte, so a password someone sends is never stored.
 */
#define AUTH_NAME "authorization: basic "
#define AUTH_USER "sinkr:"
#define LOGIN_SIZE sizeof(AUTH_USER CONFIG_SINKR_PASSWORD)
static char auth_line[sizeof(AUTH_NAME) + (LOGIN_SIZE + 2) / 3 * 4 + 1] = AUTH_NAME;
static uint8_t auth_len;
BUILD_ASSERT(sizeof(auth_line) < 200, "CONFIG_SINKR_PASSWORD is too long");

void http_init(void)
{
	size_t n = 0;

	base64_encode((uint8_t *)auth_line + strlen(AUTH_NAME),
		      sizeof(auth_line) - strlen(AUTH_NAME), &n,
		      (const uint8_t *)AUTH_USER CONFIG_SINKR_PASSWORD, LOGIN_SIZE - 1);
	auth_len = strlen(AUTH_NAME) + n;
}

static void auth_feed(struct http *h, uint8_t c)
{
	if (c == '\r' || c == '\n') {
		h->auth = h->auth || (auth_len > 0 && h->auth_pos == auth_len);
		h->auth_pos = c == '\n' ? 0 : 255;
	} else if (h->auth_pos < auth_len) {
		/* The name and "Basic" in any case, the rest exactly. */
		uint8_t got = h->auth_pos < strlen(AUTH_NAME) ? lower(c) : c;

		h->auth_pos = got == (uint8_t)auth_line[h->auth_pos] ? h->auth_pos + 1 : 255;
	} else {
		h->auth_pos = 255;
	}
}

void http_feed(struct http *h, const uint8_t *in, size_t len)
{
	static const char get[] = "GET ";
	static const char agent[] = "user-agent:";
	enum { METHOD, PATH, REST };

	h->total += len;
	for (size_t i = 0; i < len && !h->done; i++) {
		uint8_t c = in[i];

		auth_feed(h, c);
		if (c == '\n') {
			h->newlines++;
			h->state = REST;
			h->header_pos = 0;
			h->done = h->newlines == 2;
			continue;
		}
		if (c != '\r') {
			h->newlines = 0;
		}
		if (h->state == METHOD) {
			if (h->method_len >= 4 || c != get[h->method_len]) {
				h->not_get = true;
			}
			if (h->method_len < 255) {
				h->method_len++;
			}
			if (c == ' ') {
				h->state = PATH;
			}
		} else if (h->state == PATH) {
			if (c == ' ' || c == '\r') {
				h->state = REST;
			} else if (h->len < TEXT_MAX - 1) {
				h->path[h->len++] = clean_char(c);
			} else {
				h->too_long = true;
			}
		} else if (h->header_pos < sizeof(agent) - 1) {
			/* 255: some other header, wait for the next line */
			h->header_pos = lower(c) == agent[h->header_pos] ? h->header_pos + 1 : 255;
			if (h->header_pos == sizeof(agent) - 1) {
				h->agent_len = 0;
			}
		} else if (h->header_pos == sizeof(agent) - 1 && c != '\r' &&
			   h->agent_len < AGENT_MAX - 1 && (c != ' ' || h->agent_len > 0)) {
			h->agent[h->agent_len++] = c == ' ' ? ' ' : clean_char(c);
		}
	}
	h->path[h->len] = 0;
	h->agent[h->agent_len] = 0;
}

static size_t web_next(struct bot *b, uint8_t *out, int64_t now)
{
	size_t n;

	if (b->step == 0) {
		if (!b->http.done && now - b->since < HTTP_WAIT_MS) {
			return 0;
		}
		b->step = 1;
		return put_str(out, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
				    "Connection: close\r\n\r\n"
				    "<!DOCTYPE html>\n<html><head><title>Index</title></head><body>\n");
	}
	n = put_str(out, "<p>");
	n += put_hex(out + n, 4, 24);
	return n + put_str(out + n, "</p>\n");
}

static void web_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	if (!b->http.done) {
		http_feed(&b->http, in, len);
		if (b->http.done) {
			b->next = now;
		}
	}
}

/* PostgreSQL */

/* An error message of 30000 bytes, the longest that clients accept */
static const uint8_t pg_hello[] = {'E', 0x00, 0x00, 0x75, 0x30};

enum { PG_WAIT, PG_REFUSE, PG_GO };

/*
 * Clients first ask for encryption and wait for a one byte answer. Then comes
 * the startup message: length, version, and pairs of zero-terminated strings.
 * words_left counts the 8 header bytes, line.hide_next marks the user name.
 */
static void pg_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	const uint32_t want_tls = 80877103, want_gss = 80877104;
	struct line *l = &b->line;

	for (size_t i = 0; i < len && b->phase != PG_GO; i++) {
		uint8_t c = in[i];

		if (b->words_left < 8) {
			b->number = b->number << 8 | c;
			if (++b->words_left == 8 &&
			    (b->number == want_tls || b->number == want_gss)) {
				b->words_left = 0;
				b->phase = PG_REFUSE;
				b->next = now;
			}
		} else if (c != 0) {
			if (l->len < TEXT_MAX - 1) {
				l->text[l->len++] = clean_char(c);
			}
		} else {
			l->text[l->len] = 0;
			if (l->hide_next && l->len > 0) {
				stats_log(LOG_NAME, b, now, l->text);
			}
			if (l->hide_next || l->len == 0) {
				b->phase = PG_GO;
				b->next = now;
			}
			l->hide_next = strcmp(l->text, "user") == 0;
			l->len = 0;
		}
	}
}

static size_t pg_next(struct bot *b, uint8_t *out, int64_t now)
{
	if (b->phase == PG_REFUSE) {
		b->phase = PG_WAIT;
		out[0] = 'N'; /* no encryption here */
		return 1;
	}
	/* Someone who says nothing gets the error anyway. */
	if (b->phase == PG_WAIT && now - b->since < 10000) {
		return 0;
	}
	b->phase = PG_GO;
	return trickle_next(b, out, now);
}

#define HELLO(bytes) .next = trickle_next, .hello = bytes, .hello_len = sizeof(bytes)

const struct trap traps[TRAPS] = {
	[T_SSH] = {"SSH", {22, 2222}, 8000, ssh_next, ssh_input},
	[T_TELNET] = {"Telnet", {23, 2323}, 1500, telnet_next, telnet_input},
	[T_WEB] = {"Web", {80, 8080}, 5000, web_next, web_input, .http = true},
	[T_FTP] = {"FTP", {21}, 8000, greeting_next},
	[T_SMTP] = {"Email", {25}, 8000, greeting_next},
	[T_MYSQL] = {"MySQL", {3306}, 5000, HELLO(mysql_hello)},
	[T_REDIS] = {"Redis", {6379}, 5000, HELLO(redis_hello), .input = redis_input},
	[T_VNC] = {"VNC", {5900}, 8000, vnc_next},
	[T_TLS] = {"HTTPS", {443}, 5000, HELLO(tls_hello)},
	[T_SMB] = {"Windows files", {445}, 5000, HELLO(smb_hello)},
	[T_RDP] = {"Remote Desktop", {3389}, 5000, HELLO(rdp_hello)},
	[T_ADB] = {"Android debug", {5555}, 5000, HELLO(adb_hello)},
	[T_POSTGRES] = {"PostgreSQL", {5432}, 5000, pg_next, pg_input, .hello = pg_hello,
			.hello_len = sizeof(pg_hello)},
	[T_DOCKER] = {"Docker", {2375}, 5000, web_next, web_input, .http = true},
};
