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
#define TX_MAX 192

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
	uint8_t auth_pos;      /* how much of the right password line this one matches */
	bool auth;             /* the right password was sent */
};

/* One command line from a bot, filtered, without anything that follows a password word. */
struct line {
	uint8_t len;
	uint8_t first_len; /* length of the first word, 0 while reading it */
	uint8_t pass_match, auth_match;
	bool hide;
	bool hide_next; /* the line after "su" may be a password */
	uint8_t logged; /* commands logged for this bot */
	char text[TEXT_MAX];
};

struct bot {
	int fd; /* -1: free slot */
	uint8_t trap;
	bool logged;
	uint8_t phase;
	uint8_t iac;
	bool last_cr;
	uint32_t step;
	int64_t since;
	int64_t next;
	int64_t last_tx;
	struct net_in6_addr addr;
	struct http http; /* Telnet borrows http.path for the login name */
	struct line line;
	uint8_t tries;      /* Telnet logins */
	uint8_t secret_len; /* a password is only ever hashed, never kept */
	uint32_t secret_hash;
	uint32_t words_left, bulk_left, number; /* Redis protocol */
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
	/* First bytes, for traps that promise a lot and then trickle. */
	const uint8_t *hello;
	uint8_t hello_len;
};

extern const struct trap traps[TRAPS];

/* traps.c */
char clean_char(uint8_t c);
void http_init(void);
void http_feed(struct http *h, const uint8_t *in, size_t len);

/* lights.c */
void lights_init(void);
void lights_caught(int64_t now);
void lights_typed(int64_t now);
/* Shows the right colour and returns when to call this again. */
int64_t lights_update(int64_t now, bool online, int stuck);

/* stats.c */
enum log_kind { LOG_CAUGHT, LOG_LEFT, LOG_NAME, LOG_COMMAND, LOG_CLIENT };

extern struct bot bots[BOTS];

void stats_caught(const struct bot *b);
void stats_away(void);
void stats_log(enum log_kind kind, const struct bot *b, int64_t now, const char *detail);
void stats_password(uint32_t hash, uint8_t len);
uint32_t hash_step(uint32_t hash, uint8_t c);
#define HASH_START 2166136261u
void stats_left(const struct bot *b, int64_t now);
void stats_summary(int *stuck, uint32_t *caught, uint32_t *away);

void stats_load(void);
void stats_save(int64_t now);
void stats_clear(int64_t now);

/* store.c */
void store_init(void);
bool store_read(void *data, size_t len);
void store_write(const void *data, size_t len);

struct json_cursor {
	uint16_t item;
	bool comma;
};
/* Fills buf with the next part of stats.json. Returns 0 at the end. */
size_t stats_json(struct json_cursor *c, char *buf, size_t size, int64_t now);
