#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <zephyr/devicetree.h>
#include <zephyr/linker/devicetree_regions.h>
#include <zephyr/net/net_ip.h>

#define BOTS CONFIG_SINKR_BOTS
#define TEXT_MAX 40
#define ADDR_TEXT_MAX NET_INET6_ADDRSTRLEN
#define TX_MAX 640

/* Big tables go to a separate RAM bank, if there is one. It is not zeroed at start. */
#if DT_NODE_EXISTS(DT_NODELABEL(sramx))
#define BIG_TABLE Z_GENERIC_SECTION(LINKER_DT_NODE_REGION_NAME(DT_NODELABEL(sramx)))
#else
#define BIG_TABLE
#endif

enum trap_id { T_SSH, T_TELNET, T_WEB, T_FTP, T_SMTP, T_MYSQL, T_REDIS, T_VNC,
	       T_TLS, T_SMB, T_RDP, T_ADB, T_DOCKER, T_POSTGRES, TRAPS };

#define AGENT_MAX 52

/* Reads an HTTP request byte by byte. Keeps the path and the user agent. */
struct http {
	uint8_t state;
	uint8_t method_len;
	uint8_t newlines;
	bool not_get;
	bool too_long;
	bool done;
	uint8_t len;
	uint32_t total;
	char path[TEXT_MAX]; /* already filtered, zero terminated */
	uint8_t header_pos;  /* how much of "user-agent:" this header line matches */
	uint8_t agent_len;
	char agent[AGENT_MAX]; /* filtered as well */
	char method[8];
	uint8_t login_pos;     /* the same for "authorization: basic ", then the length of login */
	char login[36];        /* base64, only the first part of a long one */
	uint8_t auth_pos;      /* how much of the right password line this one matches */
	bool auth;             /* the right password was sent */
};

#define COMMANDS_PER_BOT 30 /* that we answer or log */
#define USER_MAX 24
#define TYPED_MAX 128

/* What a bot typed, or sent as a query. Printable characters only. */
struct typed {
	char user[USER_MAX]; /* Android debug keeps its packet header here */
	uint8_t len;
	char text[TYPED_MAX];
};

enum shell_state { SHELL_WAIT, SHELL_PROMPT, SHELL_BUSY };

struct bot {
	int fd; /* -1: free slot */
	uint8_t trap;
	bool logged;
	bool heard; /* it said something */
	bool dead;  /* sending failed, hang up */
	bool dull;  /* nothing worth logging follows */
	uint8_t phase;
	uint8_t iac;
	bool last_cr;
	uint8_t shell;
	uint8_t tries, commands;
	int8_t session; /* SSH, 0: none */
	uint32_t step;
	uint32_t pace; /* set by a trap: milliseconds until its next turn, 0: the usual */
	int64_t since;
	int64_t next;
	int64_t last_tx;
	int64_t blocked; /* since when nothing could be sent, 0: not blocked */
	struct net_in6_addr addr;
	union {
		struct http http; /* web traps */
		struct typed typed; /* all others */
	};
	/* For the binary protocols: position in the header, bytes left, a number, replies owed */
	uint8_t head_len, owed;
	uint32_t left, number, queue;
};

struct trap {
	const char *name;
	uint16_t port[2];
	uint16_t delay_ms;
	/* Writes the next bytes to out (TX_MAX long), returns how many. */
	size_t (*next)(struct bot *b, uint8_t *out, int64_t now);
	/* Optional. Without it, input is thrown away. */
	void (*input)(struct bot *b, const uint8_t *in, size_t len, int64_t now);
	bool http; /* wait for the request before answering */
	/* Optional, called before the bot is dropped. */
	void (*gone)(struct bot *b);
	/* First bytes, for traps that promise a lot and then trickle. */
	const uint8_t *hello;
	uint8_t hello_len;
};

extern const struct trap traps[TRAPS];

/* traps.c */
char clean_char(uint8_t c);
size_t put_str(uint8_t *out, const char *s);
size_t put_random(uint8_t *out);
size_t put_hex(uint8_t *out, size_t min, size_t max);
/* Returns the length, 0 if it is not base64. The text gets a zero at the end. */
size_t unbase64(const char *in, char *out, size_t size);
size_t banner_next(struct bot *b, uint8_t *out, int64_t now);
void http_init(void);
/* Returns how many bytes belong to the request. A form may follow. */
size_t http_feed(struct http *h, const uint8_t *in, size_t len);

/* talk.c */
void redis_input(struct bot *b, const uint8_t *in, size_t len, int64_t now);
size_t redis_next(struct bot *b, uint8_t *out, int64_t now);
void mysql_input(struct bot *b, const uint8_t *in, size_t len, int64_t now);
size_t mysql_next(struct bot *b, uint8_t *out, int64_t now);
void pg_input(struct bot *b, const uint8_t *in, size_t len, int64_t now);
size_t pg_next(struct bot *b, uint8_t *out, int64_t now);
void vnc_input(struct bot *b, const uint8_t *in, size_t len, int64_t now);
size_t vnc_next(struct bot *b, uint8_t *out, int64_t now);
void rdp_input(struct bot *b, const uint8_t *in, size_t len, int64_t now);
size_t rdp_next(struct bot *b, uint8_t *out, int64_t now);
void ftp_input(struct bot *b, const uint8_t *in, size_t len, int64_t now);
size_t ftp_next(struct bot *b, uint8_t *out, int64_t now);
void smtp_input(struct bot *b, const uint8_t *in, size_t len, int64_t now);
size_t smtp_next(struct bot *b, uint8_t *out, int64_t now);
void adb_input(struct bot *b, const uint8_t *in, size_t len, int64_t now);
size_t adb_next(struct bot *b, uint8_t *out, int64_t now);

/* ssh.c */
void ssh_init(void);
void ssh_input(struct bot *b, const uint8_t *in, size_t len, int64_t now);
size_t ssh_next(struct bot *b, uint8_t *out, int64_t now);
void ssh_gone(struct bot *b);

/* shell.c */
bool shell_login(struct bot *b, int64_t now, const char *user, const char *pass);
size_t shell_run(struct bot *b, const char *line, char *out, size_t max, int64_t now);
bool typed_feed(struct bot *b, uint8_t c);
size_t shell_next(struct bot *b, char *out);

/* main.c */
/* Sends right away, from an input function. Marks the bot dead if not all of it fits. */
void bot_send(struct bot *b, const void *data, size_t len, int64_t now);
/* Puts the catch in the log, once. b->http is free for other use after that. */
void log_catch(struct bot *b, int64_t now);

/* lights.c */
void lights_init(void);
void lights_caught(int64_t now);
void lights_typed(int64_t now);
/* Shows the right colour and returns when to call this again. */
int64_t lights_update(int64_t now, bool online, int stuck);

/* stats.c */
enum log_kind { LOG_CAUGHT, LOG_LEFT, LOG_NAME, LOG_COMMAND, LOG_CLIENT }; /* name, command: old saves only */

extern struct bot bots[BOTS];

void stats_caught(const struct bot *b);
void stats_away(void);
void stats_log(enum log_kind kind, const struct bot *b, int64_t now, const char *detail);
/* Logins, names and commands get their own log. The texts must be printable. */
char typed_char(uint8_t c);
void typed_login(const struct bot *b, int64_t now, const char *user, const char *pass);
void typed_name(const struct bot *b, int64_t now, const char *name);
void typed_command(const struct bot *b, int64_t now, const char *text);
void stats_left(const struct bot *b, int64_t now);
void stats_summary(int *stuck, uint32_t *caught, uint32_t *away);

void stats_load(void);
void stats_save(int64_t now);
void stats_clear(int64_t now);

/* store.c */
void store_init(void);
enum record { RECORD_STATS = 1, RECORD_COUNTS, RECORD_TYPED, RECORD_HOST_KEY, RECORD_RUNS };
int store_read(enum record id, void *data, size_t len);
void store_write(enum record id, const void *data, size_t len);

struct json_cursor {
	uint16_t item;
	bool comma;
};
/* Fills buf with the next part of stats.json. Returns 0 at the end. */
size_t stats_json(struct json_cursor *c, char *buf, size_t size, int64_t now);
