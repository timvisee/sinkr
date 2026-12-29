/*
 * Traps that hold a conversation: they accept every login and answer the first
 * questions, so that the bot stays and shows what it came for. Then comes an
 * answer that never ends. All lengths from the bot only count bytes down, and
 * what does not fit in the fixed buffers is thrown away.
 */

#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/printk.h>

#include "sinkr.h"

#define SILENT_MS 20000 /* start talking to bots that say nothing */
#define THINK_MS 2500   /* before an answer */

static char lower(char c)
{
	return c >= 'A' && c <= 'Z' ? c + 32 : c;
}

static bool starts(const char *text, const char *word)
{
	while (*word != 0 && lower(*text) == *word) {
		text++;
		word++;
	}
	return *word == 0;
}

static void collect(struct bot *b, uint8_t c)
{
	struct typed *t = &b->typed;

	if (t->len < sizeof(t->text) - 1) {
		t->text[t->len++] = typed_char(c);
	}
	t->text[t->len] = 0;
}

static void answer_soon(struct bot *b, int64_t now)
{
	b->next = now + THINK_MS;
}

static bool silent(const struct bot *b, int64_t now)
{
	return !b->heard && now - b->since >= SILENT_MS;
}

/* Some bots try HTTP on every port. The first line says enough. */
static bool is_http(const char *line)
{
	return strstr(line, " HTTP/1.") != NULL;
}

/*
 * FTP and Email. Both answer each line with a number and a text, and a dash
 * after the number promises another line. So every end is an endless answer.
 * queue keeps the answers owed, four bits each.
 */

enum { L_END, L_OK, L_WELCOME, L_REFUSED, L_NEED_PASS, L_SYSTEM, L_PWD, L_NO_TLS,
       L_EHLO, L_ASK_USER, L_ASK_PASS, L_ASK, L_MAIL_IN };

static const char *const lines[] = {
	[L_WELCOME] = "230 Login successful.\r\n",
	[L_REFUSED] = "530 Login incorrect.\r\n",
	[L_NEED_PASS] = "331 Please specify the password.\r\n",
	[L_SYSTEM] = "215 UNIX Type: L8\r\n",
	[L_PWD] = "257 \"/\" is the current directory\r\n",
	[L_NO_TLS] = "502 Command not implemented.\r\n",
	[L_EHLO] = "250-mail\r\n250-SIZE 10240000\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n",
	[L_ASK_USER] = "334 VXNlcm5hbWU6\r\n",
	[L_ASK_PASS] = "334 UGFzc3dvcmQ6\r\n",
	[L_ASK] = "334 \r\n",
	[L_MAIL_IN] = "235 2.7.0 Authentication successful\r\n",
};

static void set_user(struct bot *b, const char *name)
{
	size_t n = strlen(name);

	n = n < USER_MAX ? n : USER_MAX - 1;
	memmove(b->typed.user, name, n);
	b->typed.user[n] = 0;
}

/* What to say next. L_END: the answer with this number never ends. */
static void owe_line(struct bot *b, int64_t now, uint32_t line, uint32_t number)
{
	if (b->shell == SHELL_BUSY || b->owed >= 8 || b->number != 0) {
		return; /* already at the last one */
	}
	b->queue &= ~(15u << (4 * b->owed));
	b->queue |= line << (4 * b->owed);
	if (line == L_END) {
		b->number = number;
	}
	if (b->owed++ == 0) {
		b->next = now + 500;
	}
}

static size_t line_next(struct bot *b, uint8_t *out, int64_t now, const char *hello, bool talk)
{
	uint32_t line = L_END;
	size_t n;

	if (b->step == 0) {
		b->step = 1;
		if (talk) {
			b->pace = 1000;
			return put_str(out, hello);
		}
		b->number = 220;
		b->shell = SHELL_BUSY;
	}
	if (b->shell != SHELL_BUSY) {
		b->pace = 500;
		if (b->owed > 0) {
			line = b->queue & 15;
			b->queue >>= 4;
			b->owed--;
		} else if (now - b->last_tx < SILENT_MS) {
			return 0;
		}
		if (line == L_OK) {
			return put_str(out, b->trap == T_FTP ? "200 OK\r\n" : "250 2.0.0 Ok\r\n");
		}
		if (line != L_END) {
			return put_str(out, lines[line]);
		}
		b->number = b->number != 0 ? b->number : 220;
		b->shell = SHELL_BUSY;
		b->pace = 0;
	}
	n = snprintk((char *)out, 8, "%u-", b->number);
	n += put_hex(out + n, 4, 24);
	return n + put_str(out + n, "\r\n");
}

size_t ftp_next(struct bot *b, uint8_t *out, int64_t now)
{
	return line_next(b, out, now, "220 (vsFTPd 3.0.3)\r\n",
			 sys_rand32_get() % 100 < CONFIG_SINKR_FTP_TALK_PERCENT);
}

size_t smtp_next(struct bot *b, uint8_t *out, int64_t now)
{
	return line_next(b, out, now, "220 mail ESMTP Postfix\r\n", true);
}

/* Logs a command. False when this bot sent more than enough. */
static bool line_command(struct bot *b, int64_t now, const char *line)
{
	if (b->commands >= COMMANDS_PER_BOT) {
		return false;
	}
	b->commands++;
	typed_command(b, now, line);
	return true;
}

static void ftp_line(struct bot *b, int64_t now)
{
	static const struct {
		const char *word;
		uint8_t line;
		uint16_t number;
	} answers[] = {
		{"syst", L_SYSTEM, 0}, {"pwd", L_PWD, 0},     {"xpwd", L_PWD, 0},
		{"auth", L_NO_TLS, 0}, {"feat", L_NO_TLS, 0}, {"pasv", L_END, 227},
		{"epsv", L_END, 229},  {"list", L_END, 150},  {"nlst", L_END, 150},
		{"mlsd", L_END, 150},  {"retr", L_END, 150},  {"stor", L_END, 150},
		{"stat", L_END, 211},  {"help", L_END, 214},  {"site", L_END, 200},
		{"cwd", L_OK, 0},      {"mkd", L_END, 257},   {"dele", L_END, 250},
	};
	struct typed *t = &b->typed;
	uint32_t line = L_OK, number = 0;

	if (starts(t->text, "user ")) {
		set_user(b, t->text + 5);
		owe_line(b, now, L_NEED_PASS, 0);
	} else if (starts(t->text, "pass ")) {
		owe_line(b, now, shell_login(b, now, t->user, t->text + 5) ? L_WELCOME : L_REFUSED, 0);
	} else if (starts(t->text, "quit")) {
		owe_line(b, now, L_END, 221);
	} else if (line_command(b, now, t->text)) {
		for (size_t i = 0; i < ARRAY_SIZE(answers); i++) {
			if (starts(t->text, answers[i].word)) {
				line = answers[i].line;
				number = answers[i].number;
			}
		}
		owe_line(b, now, line, number);
	}
}

/* Email logins come in base64: in one piece (user and password after zeros), or in two. */
enum { MAIL_COMMAND, MAIL_PLAIN, MAIL_USER, MAIL_PASS };

static void smtp_login(struct bot *b, int64_t now, const char *text)
{
	char plain[TYPED_MAX * 3 / 4 + 1];
	const char *pass = plain;
	size_t n = unbase64(text, plain, sizeof(plain)), parts = 0;

	for (size_t i = 0; i < n; i++) {
		if (plain[i] != 0) {
			plain[i] = typed_char(plain[i]);
		} else if (b->phase == MAIL_PLAIN && parts++ < 2) {
			if (parts == 1) {
				set_user(b, plain + i + 1);
			} else {
				pass = plain + i + 1;
			}
		}
	}
	if (b->phase == MAIL_USER) {
		set_user(b, plain);
		b->phase = MAIL_PASS;
		owe_line(b, now, L_ASK_PASS, 0);
		return;
	}
	b->phase = MAIL_COMMAND;
	if (n == 0) { /* not a login at all */
		owe_line(b, now, L_REFUSED, 0);
		return;
	}
	owe_line(b, now, shell_login(b, now, b->typed.user, pass) ? L_MAIL_IN : L_REFUSED, 0);
}

static void smtp_line(struct bot *b, int64_t now)
{
	char *text = b->typed.text;

	if (b->phase != MAIL_COMMAND) {
		smtp_login(b, now, text);
	} else if (starts(text, "auth plain")) {
		b->phase = MAIL_PLAIN;
		if (text[10] == ' ' && text[11] != 0) {
			smtp_login(b, now, text + 11);
		} else {
			owe_line(b, now, L_ASK, 0);
		}
	} else if (starts(text, "auth login")) {
		b->phase = MAIL_USER;
		if (text[10] == ' ' && text[11] != 0) {
			smtp_login(b, now, text + 11);
		} else {
			owe_line(b, now, L_ASK_USER, 0);
		}
	} else if (starts(text, "quit")) {
		owe_line(b, now, L_END, 221);
	} else if (line_command(b, now, text)) {
		if (starts(text, "ehlo")) {
			owe_line(b, now, L_EHLO, 0);
		} else if (starts(text, "data")) {
			owe_line(b, now, L_END, 354); /* so there is never a mail to pass on */
		} else if (starts(text, "starttls") || starts(text, "auth")) {
			owe_line(b, now, L_NO_TLS, 0);
		} else {
			owe_line(b, now, L_OK, 0);
		}
	}
}

static void line_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	for (size_t i = 0; i < len && !b->dull; i++) {
		if (!typed_feed(b, in[i]) || b->typed.text[0] == 0) {
			continue;
		}
		if (is_http(b->typed.text)) {
			line_command(b, now, b->typed.text);
			owe_line(b, now, L_END, 500);
			b->dull = true;
		} else if (b->trap == T_FTP) {
			ftp_line(b, now);
		} else {
			smtp_line(b, now);
		}
	}
}

void ftp_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	line_input(b, in, len, now);
}

void smtp_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	line_input(b, in, len, now);
}

/* Redis */

enum { R_OK, R_PONG, R_ENDLESS, R_ERROR };

static void redis_command(struct bot *b, int64_t now)
{
	struct typed *t = &b->typed;
	uint32_t reply = R_OK;
	static const char *const endless[] = {"info", "keys", "get", "scan", "config get", "lrange", "hget", "dbsize", "type", "eval", "smembers"};

	while (t->len > 0 && t->text[t->len - 1] == ' ') {
		t->text[--t->len] = 0;
	}
	if (t->len == 0) {
		return;
	}
	if (starts(t->text, "auth ")) {
		char *pass = strrchr(t->text, ' ');

		*pass++ = 0;
		typed_login(b, now, strlen(t->text) > 5 ? t->text + 5 : "default", pass);
	} else if (!starts(t->text, "client ")) { /* libraries introduce themselves */
		typed_command(b, now, t->text);
	}
	if (starts(t->text, "ping")) {
		reply = R_PONG;
	} else if (starts(t->text, "hello") || starts(t->text, "command")) {
		reply = R_ERROR;
	}
	for (size_t i = 0; i < ARRAY_SIZE(endless); i++) {
		reply = starts(t->text, endless[i]) ? R_ENDLESS : reply;
	}
	if (is_http(t->text)) {
		b->dull = true;
		reply = R_ENDLESS;
	}
	t->len = 0;

	if (b->owed < 16) {
		b->queue &= ~(3u << (2 * b->owed));
		b->queue |= reply << (2 * b->owed);
		if (b->owed++ == 0) {
			answer_soon(b, now);
		}
	}
}

/*
 * Commands come as a plain line, or as "*2" (two words follow) and then "$4"
 * (four bytes follow) before each word. number counts the words.
 */
void redis_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	enum { START, WORDS, SIZE, PLAIN };

	b->heard = true;
	for (size_t i = 0; i < len && !b->dull; i++) {
		uint8_t c = in[i];

		if (b->left > 0) {
			collect(b, c);
			if (--b->left == 0) {
				collect(b, ' ');
				if (b->number > 0 && --b->number == 0) {
					redis_command(b, now);
				}
			}
		} else if (c == '\n') {
			if (b->phase == PLAIN) {
				redis_command(b, now);
			} else if (b->phase == SIZE) {
				b->left = b->step;
			}
			b->phase = START;
		} else if (c == '\r') {
			continue;
		} else if (b->phase == START) {
			b->step = 0;
			if (c == '*') {
				b->phase = WORDS;
				b->number = 0;
			} else if (c == '$') {
				b->phase = SIZE;
			} else {
				b->phase = PLAIN;
				collect(b, c);
			}
		} else if (b->phase == PLAIN) {
			collect(b, c);
		} else if (c >= '0' && c <= '9') {
			uint32_t *n = b->phase == WORDS ? &b->number : &b->step;

			*n = *n < 100000000 ? *n * 10 + (c - '0') : *n;
		}
	}
}

size_t redis_next(struct bot *b, uint8_t *out, int64_t now)
{
	uint32_t reply = b->queue & 3;

	if (b->shell == SHELL_BUSY) {
		return put_random(out);
	}
	if (b->owed == 0) {
		if (now - b->last_tx < SILENT_MS) {
			b->pace = 1000;
			return 0;
		}
		reply = R_ENDLESS;
	} else {
		b->owed--;
		b->queue >>= 2;
	}
	b->pace = THINK_MS;
	switch (reply) {
	case R_OK:
		return put_str(out, "+OK\r\n");
	case R_PONG:
		return put_str(out, "+PONG\r\n");
	case R_ERROR:
		return put_str(out, "-ERR unknown command\r\n");
	}
	b->shell = SHELL_BUSY;
	return put_str(out, "$536870912\r\n# Server\r\nredis_version:5.0.7\r\nredis_mode:standalone\r\n"
			    "os:Linux 5.4.0-42-generic x86_64\r\n");
}

/* MySQL. head_len counts the 4 header bytes, number is the size of the packet. */

enum { MY_LOGIN, MY_QUERY };
enum { MY_NOTHING, MY_OK, MY_ENDLESS };

static void mysql_packet(struct bot *b, int64_t now)
{
	struct typed *t = &b->typed;
	uint8_t command = b->last_cr; /* the first byte, see below */

	if (b->phase == MY_LOGIN) {
		if (t->len > 0) {
			typed_name(b, now, t->text);
		}
		b->phase = MY_QUERY;
		b->owed = MY_OK;
	} else if (command == 0) {
		b->owed = starts(t->text, "set ") || starts(t->text, "use ") ? MY_OK : MY_ENDLESS;
		if (t->len > 0 && b->owed == MY_ENDLESS) { /* "set" is housekeeping */
			typed_command(b, now, t->text);
		}
	} else {
		b->owed = MY_OK;
	}
	t->len = 0;
	t->text[0] = 0;
	answer_soon(b, now);
}

void mysql_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	const uint32_t name_at = 32;

	b->heard = true;
	for (size_t i = 0; i < len; i++) {
		uint8_t c = in[i];

		if (b->head_len < 4) {
			if (b->head_len == 3) {
				b->iac = c; /* packet number, the answer has the next one */
				b->left = b->number;
				b->last_cr = false;
			} else {
				b->number = b->head_len == 0 ? c : b->number | (uint32_t)c << (8 * b->head_len);
			}
			b->head_len++;
			if (b->head_len == 4 && b->left == 0) {
				b->head_len = 0;
			}
			continue;
		}

		uint32_t at = b->number - b->left;

		if (b->phase == MY_LOGIN) {
			if (at == name_at) {
				b->tries = 1; /* inside the name */
			}
			if (c == 0) {
				b->tries = at >= name_at ? 0 : b->tries;
			} else if (b->tries == 1) {
				collect(b, c);
			}
		} else if (at == 0) {
			b->last_cr = c != 3; /* 3: a query, anything else is housekeeping */
		} else if (!b->last_cr) {
			collect(b, c);
		}
		if (--b->left == 0) {
			b->head_len = 0;
			mysql_packet(b, now);
		}
	}
}

size_t mysql_next(struct bot *b, uint8_t *out, int64_t now)
{
	static const uint8_t hello[] =
		"\x4e\0\0\0\x0a" "5.7.38-log\0" "\x2a\1\0\0" "k3J#x9Qz\0" "\xff\xf7\x21\2\0\x0f\x80\x15"
		"\0\0\0\0\0\0\0\0\0\0" "r7Lw2Vb8Tn4M\0" "mysql_native_password";
	uint8_t owed = b->owed;

	BUILD_ASSERT(sizeof(hello) == 4 + 0x4e, "MySQL greeting has a wrong length");
	if (b->step == 0) {
		b->step = 1;
		b->pace = 1000;
		memcpy(out, hello, sizeof(hello));
		return sizeof(hello);
	}
	b->owed = MY_NOTHING;
	if (b->shell == SHELL_BUSY) {
		return put_random(out);
	}
	if (owed == MY_OK) {
		static const uint8_t ok[] = {7, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0};

		b->pace = 1000;
		memcpy(out, ok, sizeof(ok));
		out[3] = b->iac + 1;
		return sizeof(ok);
	}
	if (owed == MY_ENDLESS || now - b->last_tx >= SILENT_MS) {
		/* One column, and its description is 16 MB long. */
		static const uint8_t column[] = {1, 0, 0, 1, 1, 0xff, 0xff, 0xff, 2, 3, 'd', 'e', 'f'};

		b->shell = SHELL_BUSY;
		memcpy(out, column, sizeof(column));
		out[3] = b->iac + 1;
		out[8] = b->iac + 2;
		return sizeof(column);
	}
	b->pace = 1000;
	return 0;
}

/*
 * PostgreSQL. Clients first ask for encryption and wait for a one byte answer.
 * Then comes the startup message: length, version, and pairs of strings. After
 * that every message has a type, a length and a body.
 */

enum { PG_START, PG_MESSAGES };
enum { PG_NOTHING, PG_REFUSE, PG_ASK, PG_WELCOME, PG_DONE, PG_ENDLESS };

static void pg_owe(struct bot *b, int64_t now, uint8_t what)
{
	b->owed = what;
	b->next = what == PG_REFUSE || what == PG_ASK ? now : now + THINK_MS;
}

static void pg_message(struct bot *b, int64_t now)
{
	struct typed *t = &b->typed;

	if (b->phase == PG_START) {
		typed_name(b, now, t->user);
		b->phase = PG_MESSAGES;
		pg_owe(b, now, PG_ASK);
	} else if (b->iac == 'p') {
		typed_login(b, now, t->user, t->text);
		pg_owe(b, now, PG_WELCOME);
	} else if (b->iac == 'Q' && (starts(t->text, "set ") || starts(t->text, "begin"))) {
		pg_owe(b, now, PG_DONE); /* housekeeping of libraries */
	} else if (b->iac == 'Q' || b->iac == 'P') {
		if (t->text[0] != 0) {
			typed_command(b, now, t->text);
		}
		pg_owe(b, now, PG_ENDLESS);
	}
}

void pg_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	const uint32_t want_tls = 80877103, want_gss = 80877104;
	struct typed *t = &b->typed;

	b->heard = true;
	for (size_t i = 0; i < len; i++) {
		uint8_t c = in[i];
		uint8_t head = b->phase == PG_START ? 8 : 5;

		if (b->head_len < head) {
			if (b->phase == PG_MESSAGES && b->head_len == 0) {
				b->iac = c;
			} else {
				b->number = b->number << 8 | c;
			}
			b->head_len++;
			if (b->phase == PG_START && b->head_len == 4) {
				b->left = b->number > 8 ? b->number - 8 : 0;
			}
			if (b->head_len < head) {
				continue;
			}
			t->len = 0;
			t->text[0] = 0;
			b->last_cr = false; /* true: this body has had its zero byte */
			if (b->phase == PG_START) {
				if (b->number == want_tls || b->number == want_gss) {
					b->head_len = 0;
					pg_owe(b, now, PG_REFUSE);
					continue;
				}
			} else {
				b->left = b->number > 4 ? b->number - 4 : 0;
			}
		} else {
			if (b->phase == PG_START) {
				if (c != 0) {
					collect(b, c);
				} else {
					if (b->last_cr) { /* the value after "user" */
						snprintk(t->user, sizeof(t->user), "%.*s",
							 (int)sizeof(t->user) - 1, t->text);
					}
					b->last_cr = !b->last_cr && strcmp(t->text, "user") == 0;
					t->len = 0;
					t->text[0] = 0;
				}
			} else if (c == 0) {
				/* A prepared query has its name first, usually empty. */
				b->last_cr = b->iac != 'P' || t->len > 0;
			} else if (!b->last_cr) {
				collect(b, c);
			}
			b->left--;
		}
		if (b->left == 0) {
			b->head_len = 0;
			pg_message(b, now);
		}
	}
}

/* A notice may come at any time, and clients read as many as they get. */
static size_t pg_notice(uint8_t *out)
{
	static const char fields[] = "\0\0\0\0SNOTICE\0C00000\0Mstill working, ";
	size_t n = sizeof(fields) - 1;

	out[0] = 'N';
	memcpy(out + 1, fields, n);
	n = 1 + n + put_random(out + 1 + n);
	out[n++] = 0;
	out[n++] = 0;
	sys_put_be32(n - 1, out + 1);
	return n;
}

size_t pg_next(struct bot *b, uint8_t *out, int64_t now)
{
	static const uint8_t ask[] = {'R', 0, 0, 0, 8, 0, 0, 0, 3};
	static const uint8_t welcome[] =
		"R\0\0\0\x08\0\0\0\0" "S\0\0\0\x18server_version\00012.4\0"
		"S\0\0\0\x19" "client_encoding\0UTF8\0" "S\0\0\0\x23standard_conforming_strings\0on\0"
		"Z\0\0\0\x05I";
	static const uint8_t done[] = "C\0\0\0\x08SET\0" "Z\0\0\0\x05I";
	uint8_t owed = b->owed;

	b->owed = PG_NOTHING;
	switch (owed) {
	case PG_REFUSE:
		b->pace = 1000;
		out[0] = 'N'; /* no encryption here */
		return 1;
	case PG_ASK:
		memcpy(out, ask, sizeof(ask));
		return sizeof(ask);
	case PG_WELCOME:
		memcpy(out, welcome, sizeof(welcome) - 1);
		return sizeof(welcome) - 1;
	case PG_DONE:
		memcpy(out, done, sizeof(done) - 1);
		return sizeof(done) - 1;
	}
	if (owed == PG_ENDLESS || now - b->last_tx >= SILENT_MS) {
		b->shell = SHELL_BUSY;
	}
	if (b->shell == SHELL_BUSY) {
		return pg_notice(out);
	}
	b->pace = 1000;
	return 0;
}

/*
 * VNC. No password needed, and then a picture that takes forever to arrive.
 * The client sends 12 bytes, 1 byte and 1 byte. number counts them.
 */

void vnc_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	uint32_t before = b->number;

	if (before == 0 && len >= 11) {
		b->iac = in[10]; /* the last digit of the version */
	}
	b->number = MIN(before + len, 1000);
	if ((before < 12 && b->number >= 12) || (before < 13 && b->number >= 13) ||
	    (before < 14 && b->number >= 14)) {
		answer_soon(b, now);
	}
}

size_t vnc_next(struct bot *b, uint8_t *out, int64_t now)
{
	static const uint8_t screen[] = {4,  0, 3, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0,
					 0,  0, 0, 0, 0,  0,  4, 'x', '1', '1', ' ',
					 /* one rectangle, the whole screen, no compression */
					 0,  0, 0, 1, 0,  0,  0, 0, 4, 0, 3, 0, 0, 0, 0, 0};
	bool old = b->iac == '3'; /* such clients do not choose, and get no result */
	uint8_t step = b->step;

	b->pace = 1000;
	if (step == 0) {
		b->step = 1;
		return put_str(out, "RFB 003.008\n");
	}
	if (step == 1 && b->number >= 12) {
		static const uint8_t types[] = {1, 1}, only[] = {0, 0, 0, 1};

		b->step = old ? 3 : 2;
		memcpy(out, old ? only : types, old ? 4 : 2);
		return old ? 4 : 2;
	}
	if (step == 2 && b->number >= 13) {
		b->step = 3;
		memset(out, 0, 4); /* welcome */
		return b->iac == '7' ? 0 : 4;
	}
	if (step == 3 && b->number >= (old ? 13 : 14)) {
		b->step = 4;
		memcpy(out, screen, sizeof(screen));
		return sizeof(screen);
	}
	b->pace = 0;
	if (step == 4) {
		out[0] = sys_rand8_get();
		return 1;
	}
	if (now - b->last_tx < SILENT_MS) {
		b->pace = 1000;
		return 0;
	}
	/* Stuck halfway. Another byte shows whether it is still there. */
	out[0] = 1;
	return 1;
}

/* Remote Desktop. The first packet often has a user name, and says which encryption it knows. */

void rdp_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	static const char mark[] = "mstshash=";
	struct typed *t = &b->typed;

	if (b->step > 0) {
		b->heard = true;
		return;
	}
	for (size_t i = 0; i < len; i++) {
		/* The packet ends with 01 00 08 00 and four bytes of flags. */
		b->number = b->number >> 8 | (uint32_t)in[i] << 24;
		if (b->number == 0x00080001) {
			b->left = 5;
		}
		if (b->left > 0 && --b->left == 3) {
			b->iac = 1 + (in[i] & 1);
		}
		if (b->head_len < sizeof(mark) - 1) {
			b->head_len = in[i] == mark[b->head_len] ? b->head_len + 1 : in[i] == 'm';
		} else if (in[i] == '\r' || in[i] == '\n') {
			b->head_len = 0;
			if (t->len > 0) {
				typed_name(b, now, t->text);
			}
			t->len = 0;
		} else {
			collect(b, in[i]);
		}
	}
	if (!b->heard) {
		answer_soon(b, now);
	}
	b->heard = true;
}

size_t rdp_next(struct bot *b, uint8_t *out, int64_t now)
{
	static const uint8_t confirm[] = {3, 0, 0, 0x13, 0x0e, 0xd0, 0, 0, 0x12, 0x34, 0,
					  2, 0, 8, 0,    0,    0,    0, 0};

	if (b->step == 0) {
		if (!b->heard && !silent(b, now)) {
			b->pace = 1000;
			return 0;
		}
		b->step = 1;
		b->heard = false;
		b->pace = 1000;
		memcpy(out, confirm, sizeof(confirm));
		if (b->iac == 0) { /* did not ask for anything */
			out[3] = 11;
			out[4] = 6;
			return 11;
		}
		out[15] = b->iac - 1; /* 1: encryption, as asked */
		return sizeof(confirm);
	}
	if (b->step == 1 && !b->heard && now - b->last_tx < SILENT_MS) {
		b->pace = 1000;
		return 0;
	}
	/* Then a huge packet, encrypted or not, one byte at a time. */
	static const uint8_t tls[] = {0x16, 3, 3, 0x40, 0, 2, 0, 0x3f, 0xfc, 3, 3};
	static const uint8_t plain[] = {3, 0, 0xff, 0xff, 2, 0xf0, 0x80};
	const uint8_t *hello = b->iac == 2 ? tls : plain;
	uint32_t size = b->iac == 2 ? sizeof(tls) : sizeof(plain);

	if (b->step - 1 < size) {
		out[0] = hello[b->step++ - 1];
		return 1;
	}
	return put_random(out);
}

/* Android debugging: a packet has a header of six numbers, then data. */

#define ADB_CNXN 0x4e584e43
#define ADB_OPEN 0x4e45504f
#define ADB_OKAY 0x59414b4f
#define ADB_WRTE 0x45545257

static size_t adb_packet(uint8_t *out, uint32_t cmd, uint32_t a, uint32_t c, uint32_t len, uint32_t sum)
{
	const uint32_t head[] = {cmd, a, c, len, sum, ~cmd};

	for (int i = 0; i < 6; i++) {
		sys_put_le32(head[i], out + 4 * i);
	}
	return sizeof(head);
}

void adb_input(struct bot *b, const uint8_t *in, size_t len, int64_t now)
{
	struct typed *t = &b->typed;
	uint8_t *head = (uint8_t *)t->user;

	BUILD_ASSERT(USER_MAX >= 24, "no room for an ADB header");
	b->heard = true;
	for (size_t i = 0; i < len; i++) {
		if (b->head_len < 24) {
			head[b->head_len++] = in[i];
			if (b->head_len < 24) {
				continue;
			}
			b->left = sys_get_le32(head + 12);
			t->len = 0;
			t->text[0] = 0;
		} else {
			if (in[i] != 0) {
				collect(b, in[i]);
			}
			b->left--;
		}
		if (b->left > 0) {
			continue;
		}
		b->head_len = 0;
		switch (sys_get_le32(head)) {
		case ADB_CNXN:
			b->owed = 1;
			b->next = now + 1000;
			break;
		case ADB_OPEN:
			b->number = sys_get_le32(head + 4); /* the bot's channel */
			b->owed = 2;
			answer_soon(b, now);
			typed_command(b, now, t->text);
			break;
		case ADB_WRTE:
			if (t->len > 0) {
				typed_command(b, now, t->text);
			}
			break;
		}
	}
}

size_t adb_next(struct bot *b, uint8_t *out, int64_t now)
{
	static const char name[] = "device::ro.product.name=rk3288;ro.product.model=TVBOX;";
	uint8_t owed = b->owed;
	uint32_t sum = 0;
	size_t n;

	b->owed = 0;
	if (b->shell == SHELL_BUSY) {
		return put_random(out);
	}
	if (owed == 1 || silent(b, now)) {
		b->heard = true;
		b->pace = 1000;
		for (size_t i = 0; i < sizeof(name); i++) {
			sum += (uint8_t)name[i];
		}
		n = adb_packet(out, ADB_CNXN, 0x01000000, 256 * 1024, sizeof(name), sum);
		memcpy(out + n, name, sizeof(name));
		return n + sizeof(name);
	}
	if (owed == 2 || now - b->last_tx >= SILENT_MS) {
		/* The command "runs", and 256 KB of output is on its way. */
		b->shell = SHELL_BUSY;
		n = adb_packet(out, ADB_OKAY, 1, b->number, 0, 0);
		return n + adb_packet(out + n, ADB_WRTE, 1, b->number, 256 * 1024, 0);
	}
	b->pace = 1000;
	return 0;
}
