/* What each trap says. Every function hands out a few harmless bytes and never finishes. */

#include <string.h>
#include <zephyr/sys/base64.h>
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/printk.h>

#include "sinkr.h"

#define HTTP_WAIT_MS 5000
#define NOP_EVERY_MS 20000
#define FORM_WAIT_MS 1500 /* a form often comes in a second packet */

static uint8_t lower(uint8_t c)
{
	return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

char clean_char(uint8_t c)
{
	if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
		return c;
	}
	return (c != 0 && strchr("/._-+=?@:", c) != NULL) ? c : '_';
}

/* Lower-case hex, so a line can never start with "SSH-". */
size_t put_hex(uint8_t *out, size_t min, size_t max)
{
	size_t n = min + sys_rand32_get() % (max - min + 1);

	for (size_t i = 0; i < n; i++) {
		out[i] = "0123456789abcdef"[sys_rand8_get() & 15];
	}
	return n;
}

size_t put_str(uint8_t *out, const char *s)
{
	size_t n = strlen(s);

	memcpy(out, s, n);
	return n;
}

size_t unbase64(const char *in, char *out, size_t size)
{
	size_t n = 0;

	if (base64_decode((uint8_t *)out, size - 1, &n, (const uint8_t *)in,
			  strlen(in) & ~3) != 0) {
		n = 0;
	}
	out[n] = 0;
	return n;
}

size_t put_random(uint8_t *out)
{
	size_t n = 1 + (sys_rand8_get() & 3);

	for (size_t i = 0; i < n; i++) {
		out[i] = 'a' + sys_rand8_get() % 26; /* never a zero byte */
	}
	return n;
}

/* SSH, when there is no room for a real conversation: lines before the version */
size_t banner_next(struct bot *b, uint8_t *out, int64_t now)
{
	size_t n = put_hex(out, 4, 24);

	return n + put_str(out + n, "\r\n");
}

/*
 * For protocols where the bot speaks first. A quick odd answer makes it leave,
 * so wait a bit, then promise a long answer, one byte at a time.
 */
#define FIRST_BYTE_MS 4000
#define SILENT_MS 20000

static void trickle_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	if (!b->heard) {
		b->heard = true;
		b->next = now + FIRST_BYTE_MS;
	}
}

static size_t trickle_next(struct bot *b, uint8_t *out, int64_t now)
{
	const struct trap *t = &traps[b->trap];

	if (!b->heard && now - b->since < SILENT_MS) {
		b->pace = 1000;
		return 0;
	}
	b->heard = true;
	if (b->step < t->hello_len) {
		out[0] = t->hello[b->step++];
		return 1;
	}
	return put_random(out);
}

/* The largest TLS record there is, with one ServerHello that fills it */
static const uint8_t tls_hello[] = {0x16, 0x03, 0x03, 0x40, 0x00, 0x02, 0x00, 0x3f, 0xfc, 0x03, 0x03};
/* 128 KB, the most that old clients accept, then an SMB2 header */
static const uint8_t smb_hello[] = {0x00, 0x01, 0xff, 0xff, 0xfe, 'S', 'M', 'B', 0x40, 0x00};

/* Telnet */

/*
 * Quick at first: bots leave after a few seconds without a prompt. They may also
 * send everything at once, so input counts even before its prompt went out.
 */
enum { TN_LOGIN, TN_PASSWORD, TN_FAIL, TN_SHELL };

static size_t telnet_next(struct bot *b, uint8_t *out, int64_t now)
{
	size_t n = 0;

	switch (b->phase) {
	case TN_FAIL:
		b->phase = TN_LOGIN;
		b->step = 1;
		return put_str(out, "\r\nLogin incorrect\r\nlogin: ");
	case TN_SHELL:
		n = shell_next(b, (char *)out);
		break;
	default:
		if (b->step == 0) {
			b->step = 1;
			return put_str(out, b->phase == TN_LOGIN ? "login: " : "Password: ");
		}
	}
	if (n == 0 && now - b->last_tx >= NOP_EVERY_MS) {
		out[0] = 0xff;
		out[1] = 0xf1;
		return 2;
	}
	return n;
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

static void telnet_line(struct bot *b, int64_t now)
{
	static const char hello[] = "\r\n\r\nBusyBox v1.19.4 built-in shell (ash)\r\n\r\n";
	static char out[512] BIG_TABLE;
	struct typed *t = &b->typed;

	switch (b->phase) {
	case TN_LOGIN:
	case TN_FAIL:
		if (t->text[0] == 0) {
			b->step = 0; /* only pressed return: ask again */
			b->next = now;
			break;
		}
		strncpy(t->user, t->text, sizeof(t->user) - 1);
		b->phase = TN_PASSWORD;
		b->step = 0;
		b->next = now + 200;
		break;
	case TN_PASSWORD:
		if (shell_login(b, now, t->user, t->text)) {
			b->phase = TN_SHELL;
			b->shell = SHELL_PROMPT;
			bot_send(b, hello, sizeof(hello) - 1, now);
			b->next = now + 300;
		} else {
			b->phase = TN_FAIL;
			b->next = now + 2000;
		}
		memset(t->user, 0, sizeof(t->user));
		break;
	case TN_SHELL:
		if (b->commands < COMMANDS_PER_BOT) {
			bot_send(b, out, shell_run(b, t->text, out, sizeof(out), now), now);
		}
		break;
	}
}

static void telnet_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	for (size_t i = 0; i < len; i++) {
		if (!telnet_command(b, in[i]) && typed_feed(b, in[i])) {
			telnet_line(b, now);
		}
	}
}

/* Web */

/*
 * The one header line that opens the stats page. Requests are compared with it
 * byte by byte. Logins are only logged by the traps, never on the stats page.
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

static void login_feed(struct http *h, uint8_t c)
{
	const uint8_t start = sizeof(AUTH_NAME) - 1;
	uint8_t n = h->login_pos;

	if (c == '\n') {
		h->login_pos = 0;
	} else if (n < start) {
		h->login_pos = lower(c) == (uint8_t)AUTH_NAME[n] ? n + 1 : 255;
	} else if (n < start + sizeof(h->login) - 1 && c > ' ') {
		h->login[n - start] = c;
		h->login[n - start + 1] = 0;
		h->login_pos++;
	} else {
		h->login_pos = 255;
	}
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

size_t http_feed(struct http *h, const uint8_t *in, size_t len)
{
	static const char get[] = "GET ";
	static const char agent[] = "user-agent:";
	enum { METHOD, PATH, REST };

	size_t i;

	h->total += len;
	for (i = 0; i < len && !h->done; i++) {
		uint8_t c = in[i];

		auth_feed(h, c);
		login_feed(h, c);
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
			if (h->method_len < sizeof(h->method) - 1 && c != ' ') {
				h->method[h->method_len] = clean_char(c);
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
	return i;
}

/* step: 0 waits for the request, 1 for a form, 2 sends the endless page */
static size_t web_next(struct bot *b, uint8_t *out, int64_t now)
{
	size_t n;

	if (b->step < 2) {
		if (b->step == 1 && b->typed.len > 0) {
			b->typed.text[b->typed.len] = 0;
			typed_command(b, now, b->typed.text);
		}
		b->step = 2;
		return put_str(out, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
				    "Connection: close\r\n\r\n"
				    "<!DOCTYPE html>\n<html><head><title>Index</title></head><body>\n");
	}
	n = put_str(out, "<p>");
	n += put_hex(out + n, 4, 24);
	return n + put_str(out + n, "</p>\n");
}

/* The request is complete. Logs it, and makes room for a form that may follow. */
static void web_request(struct bot *b, int64_t now)
{
	struct http h = b->http;
	struct typed *t = &b->typed;
	char login[sizeof(h.login)];
	char *pass;

	log_catch(b, now);
	h.login[sizeof(h.login) - 1] = 0;
	if (h.login[0] != 0 && unbase64(h.login, login, sizeof(login)) > 0) {
		for (char *c = login; *c != 0; c++) {
			*c = typed_char(*c);
		}
		pass = strchr(login, ':');
		if (pass != NULL) {
			*pass++ = 0;
			typed_login(b, now, login, pass);
		}
	}
	memset(t, 0, sizeof(*t));
	b->step = 1;
	b->next = now;
	if (h.not_get) {
		t->len = snprintk(t->text, sizeof(t->text), "%s %s ", h.method, h.path);
		b->next = now + FORM_WAIT_MS;
	}
}

static void web_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	struct typed *t = &b->typed;
	size_t used = 0;

	if (b->step == 0 && !b->http.done) {
		used = http_feed(&b->http, in, len);
		if (b->http.done) {
			web_request(b, now);
		}
	}
	if (b->step == 1 && t->len > 0) {
		for (; used < len && t->len < sizeof(t->text) - 1; used++) {
			t->text[t->len++] = typed_char(in[used]);
		}
	}
}

#define HELLO(bytes) .next = trickle_next, .input = trickle_input, .hello = bytes, .hello_len = sizeof(bytes)

const struct trap traps[TRAPS] = {
	[T_SSH] = {"SSH", {22, 2222}, 8000, ssh_next, ssh_input, .gone = ssh_gone},
	[T_TELNET] = {"Telnet", {23, 2323}, 1500, telnet_next, telnet_input},
	[T_WEB] = {"Web", {80, 8080}, 5000, web_next, web_input, .http = true},
	[T_FTP] = {"FTP", {21}, 8000, ftp_next, ftp_input},
	[T_SMTP] = {"Email", {25}, 8000, smtp_next, smtp_input},
	[T_MYSQL] = {"MySQL", {3306}, 5000, mysql_next, mysql_input},
	[T_REDIS] = {"Redis", {6379}, 5000, redis_next, redis_input},
	[T_VNC] = {"VNC", {5900}, 8000, vnc_next, vnc_input},
	[T_TLS] = {"HTTPS", {443}, 5000, HELLO(tls_hello)},
	[T_SMB] = {"Windows files", {445}, 5000, HELLO(smb_hello)},
	[T_RDP] = {"Remote Desktop", {3389}, 5000, rdp_next, rdp_input},
	[T_ADB] = {"Android debug", {5555}, 5000, adb_next, adb_input},
	[T_POSTGRES] = {"PostgreSQL", {5432}, 5000, pg_next, pg_input},
	[T_DOCKER] = {"Docker", {2375}, 5000, web_next, web_input, .http = true},
};
