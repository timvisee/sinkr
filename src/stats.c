/* Counters, the event log and stats.json. A copy in flash survives restarts. */

#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/net/socket.h>
#include <zephyr/sys/printk.h>

#include "sinkr.h"

#define TOP 5
#define LOGS 16
#define TYPED 20
#define PASSWORDS 48
#define COMMANDS 24
#define SHOWN 8 /* of the most tried */
#define ITEM_MAX 340 /* no JSON item is longer than this */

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
	uint32_t unused[57]; /* was: counts of well-known passwords */
	/* Added later, so older saves end here. Only ever add fields at the end. */
	int64_t trap_ms[TRAPS]; /* finished visits */
} st BIG_TABLE;

/* What was tried most. When a table is full, the rarest and oldest entry goes. */
struct tried {
	uint32_t count, last;
	char user[USER_MAX]; /* passwords: the name it came with last */
	char text[32];
};

struct ran {
	uint32_t count, last;
	char text[72];
};

static struct counts {
	uint32_t version;
	uint32_t logins; /* all of them */
	struct tried pass[PASSWORDS];
} counts BIG_TABLE;

static struct runs {
	uint32_t version;
	uint32_t commands;
	struct ran ran[COMMANDS];
} runs BIG_TABLE;

enum typed_kind { TYPED_LOGIN, TYPED_NAME, TYPED_COMMAND };

struct typed_event {
	int64_t at;
	uint8_t kind, trap;
	struct net_in6_addr addr;
	char user[USER_MAX];
	char text[TYPED_MAX];
};

static struct typed_log {
	uint32_t version, count;
	struct typed_event events[TYPED];
} typed BIG_TABLE;

static void addr_text(const struct net_in6_addr *a, char *out)
{
	if (net_ipv6_addr_is_v4_mapped(a)) {
		zsock_inet_ntop(NET_AF_INET, &a->s6_addr[12], out, ADDR_TEXT_MAX);
	} else {
		zsock_inet_ntop(NET_AF_INET6, a, out, ADDR_TEXT_MAX);
	}
}

char typed_char(uint8_t c)
{
	return c >= ' ' && c <= '~' ? c : '?';
}

/* Binary data, such as an attempt to start encryption. It says nothing to people. */
static bool junk(const char *text)
{
	size_t n = 0, bad = 0;

	for (; text[n] != 0; n++) {
		bad += text[n] == '?';
	}
	return bad > 2 && bad * 4 > n;
}

static struct typed_event *typed_add(const struct bot *b, int64_t now, enum typed_kind kind)
{
	struct typed_event *e = &typed.events[typed.count++ % TYPED];

	lights_typed(now);
	memset(e, 0, sizeof(*e));
	e->at = now;
	e->kind = kind;
	e->trap = b->trap;
	e->addr = b->addr;
	return e;
}

void typed_login(const struct bot *b, int64_t now, const char *user, const char *pass)
{
	struct typed_event *e;
	struct tried *slot = &counts.pass[0];
	char text[sizeof(slot->text)];

	if (junk(user) || junk(pass)) {
		return;
	}
	e = typed_add(b, now, TYPED_LOGIN);
	snprintk(e->user, sizeof(e->user), "%s", user);
	snprintk(e->text, sizeof(e->text), "%s", pass);

	counts.logins++;
	snprintk(text, sizeof(text), "%s", pass);
	for (int i = 0; i < PASSWORDS; i++) {
		struct tried *p = &counts.pass[i];

		if (p->count > 0 && strcmp(p->text, text) == 0) {
			slot = p;
			break;
		}
		if (p->count < slot->count || (p->count == slot->count && p->last < slot->last)) {
			slot = p;
		}
	}
	if (strcmp(slot->text, text) != 0) {
		slot->count = 0;
	}
	strcpy(slot->text, text);
	snprintk(slot->user, sizeof(slot->user), "%s", user);
	slot->count++;
	slot->last = counts.logins;
}

void typed_name(const struct bot *b, int64_t now, const char *name)
{
	struct typed_event *e;

	if (junk(name)) {
		return;
	}
	e = typed_add(b, now, TYPED_NAME);
	snprintk(e->user, sizeof(e->user), "%s", name);
}

void typed_command(const struct bot *b, int64_t now, const char *line)
{
	struct typed_event *e;
	struct ran *slot = &runs.ran[0];
	char text[sizeof(slot->text)];

	if (junk(line)) {
		return;
	}
	e = typed_add(b, now, TYPED_COMMAND);
	snprintk(e->text, sizeof(e->text), "%s", line);

	runs.commands++;
	snprintk(text, sizeof(text), "%s", line);
	for (int i = 0; i < COMMANDS; i++) {
		struct ran *p = &runs.ran[i];

		if (p->count > 0 && strcmp(p->text, text) == 0) {
			slot = p;
			break;
		}
		if (p->count < slot->count || (p->count == slot->count && p->last < slot->last)) {
			slot = p;
		}
	}
	if (strcmp(slot->text, text) != 0) {
		slot->count = 0;
	}
	strcpy(slot->text, text);
	slot->count++;
	slot->last = runs.commands;
}

/* Finds the entry at this place in the ranking, or NULL. Ties: the latest first. */
#define RANKED(name, type, table)                                                                  \
	static const type *name(int place)                                                         \
	{                                                                                          \
		for (size_t i = 0; i < ARRAY_SIZE(table); i++) {                                   \
			int better = 0;                                                            \
                                                                                                   \
			for (size_t j = 0; j < ARRAY_SIZE(table); j++) {                           \
				better += table[j].count > table[i].count ||                       \
					  (table[j].count == table[i].count &&                     \
					   table[j].last > table[i].last);                         \
			}                                                                          \
			if (table[i].count > 0 && better == place) {                               \
				return &table[i];                                                  \
			}                                                                          \
		}                                                                                  \
		return NULL;                                                                       \
	}
RANKED(top_pass, struct tried, counts.pass)
RANKED(top_ran, struct ran, runs.ran)

/* Copies text and escapes what would end a JSON string. */
static const char *escaped(const char *text, char *out, size_t size)
{
	size_t n = 0;

	for (; *text != 0 && n + 2 < size; text++) {
		if (*text == '"' || *text == '\\') {
			out[n++] = '\\';
		}
		out[n++] = *text;
	}
	out[n] = 0;
	return out;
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
	I_RAN_OPEN = I_PASS + SHOWN,
	I_RAN,
	I_TYPED_OPEN = I_RAN + SHOWN,
	I_TYPED,
	I_CLOSE = I_TYPED + TYPED,
	I_END,
};

static int one_item(int item, char *buf, int64_t now, bool *is_element)
{
	char addr[ADDR_TEXT_MAX], user[2 * USER_MAX], text[2 * TYPED_MAX];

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
		return snprintk(buf, ITEM_MAX, "],\"logins\":%u,\"commands\":%u}\n",
				counts.logins, runs.commands);
	case I_RAN_OPEN:
		return snprintk(buf, ITEM_MAX, "],\"ran\":[");
	case I_TYPED_OPEN:
		return snprintk(buf, ITEM_MAX, "],\"typed\":[");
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
	if (item > I_TYPED_OPEN) {
		uint32_t age = item - I_TYPED;
		const struct typed_event *e;

		if (age >= typed.count) {
			return 0;
		}
		e = &typed.events[(typed.count - 1 - age) % TYPED];
		addr_text(&e->addr, addr);
		return snprintk(buf, ITEM_MAX, "[%u,%u,%u,\"%s\",\"%s\",\"%s\"]",
				(uint32_t)((now - e->at) / 1000), e->kind, e->trap, addr,
				escaped(e->user, user, sizeof(user)),
				escaped(e->text, text, sizeof(text)));
	}
	if (item > I_RAN_OPEN) {
		const struct ran *r = top_ran(item - I_RAN);

		return r == NULL ? 0
				 : snprintk(buf, ITEM_MAX, "[\"%s\",%u]",
					    escaped(r->text, text, sizeof(text)), r->count);
	}
	if (item > I_PASS_OPEN) {
		const struct tried *p = top_pass(item - I_PASS);

		return p == NULL ? 0
				 : snprintk(buf, ITEM_MAX, "[\"%s\",%u,\"%s\"]",
					    escaped(p->text, text, sizeof(text)), p->count,
					    escaped(p->user, user, sizeof(user)));
	}

	const struct bot *b = &bots[item - I_BOTS];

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

static void flip_times(int64_t now)
{
	for (int i = 0; i < TYPED; i++) {
		typed.events[i].at = now - typed.events[i].at;
	}
}

/* What bots typed is kept apart from the counters, which are older. */
static void typed_load(void)
{
	memset(&counts, 0, sizeof(counts));
	memset(&typed, 0, sizeof(typed));
	if (store_read(RECORD_COUNTS, &counts, sizeof(counts)) != sizeof(counts) ||
	    counts.version != VERSION) {
		memset(&counts, 0, sizeof(counts));
		counts.version = VERSION;
	}
	if (store_read(RECORD_TYPED, &typed, sizeof(typed)) != sizeof(typed) ||
	    typed.version != VERSION) {
		memset(&typed, 0, sizeof(typed));
		typed.version = VERSION;
	}
	if (store_read(RECORD_RUNS, &runs, sizeof(runs)) != sizeof(runs) ||
	    runs.version != VERSION) {
		memset(&runs, 0, sizeof(runs));
		runs.version = VERSION;
	}
	flip_times(0);
}

/* A record must fit in one 4 KB flash sector, together with its administration. */
BUILD_ASSERT(sizeof(counts) < 4000 && sizeof(runs) < 4000 && sizeof(typed) < 4000);

static void typed_save(int64_t now, bool always)
{
	static uint32_t saved = UINT32_MAX;

	if (typed.count == saved && !always) {
		return;
	}
	saved = typed.count;
	store_write(RECORD_COUNTS, &counts, sizeof(counts));
	store_write(RECORD_RUNS, &runs, sizeof(runs));
	flip_times(now); /* saved as age */
	store_write(RECORD_TYPED, &typed, sizeof(typed));
	flip_times(now);
}

void stats_load(void)
{
	int size;

	typed_load();
	memset(&st, 0, sizeof(st));
	size = store_read(RECORD_STATS, &st, sizeof(st));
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

	/* Older versions also saved binary data. */
	for (int i = 0; i < PASSWORDS; i++) {
		if (junk(counts.pass[i].text) || junk(counts.pass[i].user)) {
			memset(&counts.pass[i], 0, sizeof(counts.pass[i]));
		}
	}
	for (int i = 0; i < COMMANDS; i++) {
		if (junk(runs.ran[i].text)) {
			memset(&runs.ran[i], 0, sizeof(runs.ran[i]));
		}
	}
}

static void save(int64_t now, bool always)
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
	store_write(RECORD_STATS, &copy, sizeof(copy));
	typed_save(now, always);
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
		save(now, false);
		events_saved = st.event_count;
		away_saved = st.away_total;
	}
}

/* Everything back to zero, also in flash. Stuck bots stay and count as new. */
void stats_clear(int64_t now)
{
	memset(&st, 0, sizeof(st));
	st.version = VERSION;
	memset(&counts, 0, sizeof(counts));
	memset(&typed, 0, sizeof(typed));
	counts.version = VERSION;
	typed.version = VERSION;
	memset(&runs, 0, sizeof(runs));
	runs.version = VERSION;
	for (int i = 0; i < BOTS; i++) {
		if (bots[i].fd >= 0) {
			bots[i].since = now;
			stats_caught(&bots[i]);
		}
	}
	save(now, true);
}
