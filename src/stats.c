/* Counters, the event log and stats.json. A copy in flash survives restarts. */

#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/net/socket.h>
#include <zephyr/sys/printk.h>

#include "sinkr.h"

#define TOP 5
#define LOGS 16
#define PASSWORDS 8 /* shown */
#define ITEM_MAX 160 /* no JSON item is longer than this */

struct event {
	int64_t at;
	uint8_t kind;
	uint8_t trap;
	uint32_t secs;
	char addr[ADDR_TEXT_MAX];
	char detail[TEXT_MAX];
};

struct visit {
	uint8_t trap;
	uint32_t secs;
	char addr[ADDR_TEXT_MAX];
};

struct bot bots[BOTS] BIG_TABLE;

/*
 * Factory defaults that worms try. Only these are ever shown. A visitor's real
 * password counts as "other", and it is not kept anywhere.
 */
static const char *const known[] = {
	"",	    "admin",	"root",	      "123456",	    "12345",	  "1234",     "password",
	"xc3511",   "vizxv",	"default",    "888888",	    "666666",	  "54321",    "xmhdipc",
	"juantech", "support",	"user",	      "guest",	    "pass",	  "1111",     "0000",
	"1111111",  "00000000", "admin1234",  "admin123",   "smcadmin",	  "klv123",   "klv1234",
	"Zte521",   "hi3518",	"jvbzd",      "anko",	    "zlxx.",	  "system",   "ikwb",
	"dreambox", "realtek",	"ubnt",	      "123456789",  "12345678",	  "qwerty",   "raspberry",
	"toor",	    "test",	"oracle",     "service",    "tech",	  "cat1029",  "GM8182",
	"changeme", "supervisor", "7ujMko0vizxv", "7ujMko0admin", "tlJwpbo6", "password1", "abc123",
};

/* Raise VERSION when the meaning of a field changes. Old saves are then ignored. */
#define VERSION 1

static struct state {
	uint32_t version;
	uint32_t caught_total, away_total;
	uint32_t caught[TRAPS];
	uint32_t longest[TRAPS]; /* seconds, finished visits */
	int64_t wasted_ms;       /* finished visits */
	struct visit top[TOP];   /* longest first, secs 0: empty */
	struct event events[LOGS];
	uint32_t event_count;
	uint32_t tried[ARRAY_SIZE(known)];
	uint32_t tried_other;
	/* Added later, so older saves end here. Only ever add fields at the end. */
	int64_t trap_ms[TRAPS]; /* finished visits */
} st BIG_TABLE;

static void addr_text(const struct net_in6_addr *a, char *out)
{
	if (net_ipv6_addr_is_v4_mapped(a)) {
		zsock_inet_ntop(NET_AF_INET, &a->s6_addr[12], out, ADDR_TEXT_MAX);
	} else {
		zsock_inet_ntop(NET_AF_INET6, a, out, ADDR_TEXT_MAX);
	}
}

uint32_t hash_step(uint32_t hash, uint8_t c)
{
	return (hash ^ c) * 16777619u; /* FNV-1a */
}

void stats_password(uint32_t hash, uint8_t len)
{
	for (size_t i = 0; i < ARRAY_SIZE(known); i++) {
		uint32_t h = HASH_START;

		for (const char *c = known[i]; *c != 0; c++) {
			h = hash_step(h, *c);
		}
		if (h == hash && strlen(known[i]) == len) {
			st.tried[i]++;
			return;
		}
	}
	st.tried_other++;
}

/* The password at this place in the ranking, or -1. */
static int ranked(int place)
{
	for (size_t i = 0; i < ARRAY_SIZE(known); i++) {
		int better = 0;

		for (size_t j = 0; j < ARRAY_SIZE(known); j++) {
			better += st.tried[j] > st.tried[i] || (st.tried[j] == st.tried[i] && j < i);
		}
		if (better == place) {
			return st.tried[i] > 0 ? (int)i : -1;
		}
	}
	return -1;
}

static uint32_t stuck_secs(const struct bot *b, int64_t now)
{
	return (now - b->since) / 1000;
}

void stats_caught(const struct bot *b)
{
	st.caught_total++;
	st.caught[b->trap]++;
}

void stats_away(void)
{
	st.away_total++;
}

void stats_log(enum log_kind kind, const struct bot *b, int64_t now, const char *detail)
{
	struct event *e = &st.events[st.event_count++ % LOGS];

	if (kind == LOG_NAME || kind == LOG_COMMAND) {
		lights_typed(now);
	}

	e->at = now;
	e->kind = kind;
	e->trap = b->trap;
	e->secs = kind == LOG_CAUGHT ? 0 : stuck_secs(b, now);
	addr_text(&b->addr, e->addr);
	snprintk(e->detail, sizeof(e->detail), "%s", detail);
}

void stats_left(const struct bot *b, int64_t now)
{
	uint32_t secs = stuck_secs(b, now);
	int i = TOP;

	stats_log(LOG_LEFT, b, now, "");
	st.wasted_ms += now - b->since;
	st.trap_ms[b->trap] += now - b->since;
	if (secs > st.longest[b->trap]) {
		st.longest[b->trap] = secs;
	}

	while (i > 0 && secs > st.top[i - 1].secs) {
		i--;
	}
	if (i < TOP) {
		memmove(&st.top[i + 1], &st.top[i], (TOP - 1 - i) * sizeof(st.top[0]));
		st.top[i].trap = b->trap;
		st.top[i].secs = secs;
		addr_text(&b->addr, st.top[i].addr);
	}
}

void stats_summary(int *stuck, uint32_t *caught_out, uint32_t *away)
{
	*stuck = 0;
	for (int i = 0; i < BOTS; i++) {
		*stuck += bots[i].fd >= 0;
	}
	*caught_out = st.caught_total;
	*away = st.away_total;
}

static int head_item(char *buf, int64_t now)
{
	int64_t wasted = st.wasted_ms;
	int stuck = 0;

	for (int i = 0; i < BOTS; i++) {
		if (bots[i].fd >= 0) {
			stuck++;
			wasted += now - bots[i].since;
		}
	}
	return snprintk(buf, ITEM_MAX,
			"{\"up\":%u,\"now\":%d,\"max\":%d,\"caught\":%u,\"away\":%u,"
			"\"wasted\":%llu,\"traps\":[",
			(uint32_t)(now / 1000), stuck, BOTS, st.caught_total, st.away_total,
			(unsigned long long)(wasted / 1000));
}

static int trap_item(char *buf, int t, int64_t now)
{
	uint32_t best = st.longest[t];
	int64_t total = st.trap_ms[t];
	int stuck = 0;

	for (int i = 0; i < BOTS; i++) {
		if (bots[i].fd >= 0 && bots[i].trap == t) {
			uint32_t secs = stuck_secs(&bots[i], now);

			stuck++;
			best = secs > best ? secs : best;
			total += now - bots[i].since;
		}
	}
	return snprintk(buf, ITEM_MAX, "[\"%s\",%u,%u,%d,%u,%u,%u]", traps[t].name,
			traps[t].port[0], traps[t].port[1], stuck, st.caught[t], best,
			(uint32_t)(total / 1000));
}

/*
 * The items, in order. Each call writes one, so a slow reader only ever needs
 * a small buffer. Bot text was filtered when stored and cannot break the JSON.
 */
enum {
	I_HEAD,
	I_TRAPS,
	I_TOP_OPEN = I_TRAPS + TRAPS,
	I_TOP,
	I_LOG_OPEN = I_TOP + TOP,
	I_LOG,
	I_BOTS_OPEN = I_LOG + LOGS,
	I_BOTS,
	I_PASS_OPEN = I_BOTS + BOTS,
	I_PASS,
	I_CLOSE = I_PASS + PASSWORDS,
	I_END,
};

static int one_item(int item, char *buf, int64_t now, bool *is_element)
{
	*is_element = false;
	switch (item) {
	case I_HEAD:
		return head_item(buf, now);
	case I_TOP_OPEN:
		return snprintk(buf, ITEM_MAX, "],\"top\":[");
	case I_LOG_OPEN:
		return snprintk(buf, ITEM_MAX, "],\"log\":[");
	case I_BOTS_OPEN:
		return snprintk(buf, ITEM_MAX, "],\"bots\":[");
	case I_CLOSE:
		return snprintk(buf, ITEM_MAX, "],\"other\":%u}\n", st.tried_other);
	case I_PASS_OPEN:
		return snprintk(buf, ITEM_MAX, "],\"pass\":[");
	}

	*is_element = true;
	if (item < I_TOP_OPEN) {
		return trap_item(buf, item - I_TRAPS, now);
	}
	if (item < I_LOG_OPEN) {
		const struct visit *v = &st.top[item - I_TOP];

		return v->secs == 0 ? 0
				    : snprintk(buf, ITEM_MAX, "[%u,\"%s\",%u]", v->trap, v->addr,
					       v->secs);
	}
	if (item < I_BOTS_OPEN) {
		uint32_t age = item - I_LOG; /* 0: newest */
		const struct event *e;

		if (age >= st.event_count) {
			return 0;
		}
		e = &st.events[(st.event_count - 1 - age) % LOGS];
		return snprintk(buf, ITEM_MAX, "[%u,%u,%u,\"%s\",%u,\"%s\"]",
				(uint32_t)((now - e->at) / 1000), e->kind, e->trap, e->addr,
				e->secs, e->detail);
	}
	if (item > I_PASS_OPEN) {
		int i = ranked(item - I_PASS);

		return i < 0 ? 0 : snprintk(buf, ITEM_MAX, "[\"%s\",%u]", known[i], st.tried[i]);
	}

	const struct bot *b = &bots[item - I_BOTS];
	char addr[ADDR_TEXT_MAX];

	if (b->fd < 0) {
		return 0;
	}
	addr_text(&b->addr, addr);
	return snprintk(buf, ITEM_MAX, "[%d,%u,%u,\"%s\"]", item - I_BOTS, b->trap,
			stuck_secs(b, now), addr);
}

size_t stats_json(struct json_cursor *c, char *buf, size_t size, int64_t now)
{
	size_t len = 0;

	while (c->item < I_END && size - len > ITEM_MAX) {
		bool element;
		int n = one_item(c->item++, buf + len + 1, now, &element);

		if (n <= 0) {
			continue;
		}
		if (element && c->comma) {
			buf[len] = ',';
			n++;
		} else {
			memmove(buf + len, buf + len + 1, n);
		}
		c->comma = element;
		len += n;
	}
	return len;
}

/* Saving */

void stats_load(void)
{
	int size;

	memset(&st, 0, sizeof(st));
	size = store_read(&st, sizeof(st));
	if ((size != sizeof(st) && size != offsetof(struct state, trap_ms)) ||
	    st.version != VERSION) {
		memset(&st, 0, sizeof(st));
		st.version = VERSION;
		return;
	}
	/* Saved as age. The time without power is unknown and does not count. */
	for (int i = 0; i < LOGS; i++) {
		st.events[i].at = -st.events[i].at;
	}
	printk("Stats restored: %u caught\n", st.caught_total);
}

static void save(int64_t now)
{
	static struct state copy BIG_TABLE;

	copy = st;
	for (int i = 0; i < LOGS; i++) {
		copy.events[i].at = now - st.events[i].at;
	}
	/* Bots stuck now would be gone after a restart. Count their time so far. */
	for (int i = 0; i < BOTS; i++) {
		if (bots[i].fd >= 0) {
			uint32_t secs = stuck_secs(&bots[i], now);

			copy.wasted_ms += now - bots[i].since;
			copy.trap_ms[bots[i].trap] += now - bots[i].since;
			copy.longest[bots[i].trap] = MAX(copy.longest[bots[i].trap], secs);
		}
	}
	store_write(&copy, sizeof(copy));
}

/* Skips the write when nothing happened, to spare the flash. */
void stats_save(int64_t now)
{
	static uint32_t events_saved, away_saved;
	bool busy = st.event_count != events_saved || st.away_total != away_saved;

	for (int i = 0; i < BOTS; i++) {
		busy = busy || bots[i].fd >= 0;
	}
	if (busy) {
		save(now);
		events_saved = st.event_count;
		away_saved = st.away_total;
	}
}

/* Everything back to zero, also in flash. Stuck bots stay and count as new. */
void stats_clear(int64_t now)
{
	memset(&st, 0, sizeof(st));
	st.version = VERSION;
	for (int i = 0; i < BOTS; i++) {
		if (bots[i].fd >= 0) {
			bots[i].since = now;
			stats_caught(&bots[i]);
		}
	}
	save(now);
}
