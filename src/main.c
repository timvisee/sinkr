/*
 * sinkr: keeps bots busy. One thread, one poll() loop, fixed tables, no heap.
 *
 * A connection is either a bot (stuck in a trap) or a web client (reading the
 * stats page). The page has its own port. A visitor there who asks for anything
 * other than the page becomes a bot. On all other ports everyone is a bot.
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <zephyr/device.h>
#include <zephyr/drivers/watchdog.h>
#include <zephyr/fatal.h>
#include <zephyr/kernel.h>
#include <zephyr/net/net_if.h>
#include <zephyr/net/dhcpv4.h>
#include <zephyr/net/socket.h>
#include <zephyr/random/random.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/reboot.h>

#include "sinkr.h"

#define WEB CONFIG_SINKR_WEB
#define PAGE_PORT CONFIG_SINKR_PAGE_PORT
#define LISTENERS (TRAPS * 2 + 1)
#define REQUEST_MS 5000    /* time to send a full request */
#define ANSWER_MS 20000    /* time to read the answer */
#define REQUEST_MAX 8192   /* header bytes before we hang up */
#define RETRY_MS 20        /* when the network stack has no room */
#define WATCHDOG_MS 8000
#define BLOCKED_MS (CONFIG_SINKR_BLOCKED_SECONDS * 1000)
#define SAVE_MS (CONFIG_SINKR_SAVE_SECONDS * 1000)

struct web {
	int fd; /* -1: free slot */
	int64_t since;
	int64_t next;
	struct net_in6_addr addr;
	struct http http;
	bool answering;
	const uint8_t *page; /* rest of the page in flash, or NULL */
	size_t page_len;
	bool json;
	struct json_cursor cursor;
	uint16_t len, sent;
	char buf[1280];
};

static struct web webs[WEB] BIG_TABLE;
static struct {
	int fd;
	uint8_t trap;
	uint16_t port;
} listeners[LISTENERS];
static int listener_count;
static struct zsock_pollfd fds[LISTENERS + BOTS + WEB] BIG_TABLE;
static int64_t next_light;

static const uint8_t page_gz[] = {
#include "index.html.gz.inc"
};

/* Watchdog, missing on native_sim */

#if defined(CONFIG_WATCHDOG) && DT_NODE_HAS_STATUS(DT_ALIAS(watchdog0), okay)
static const struct device *const wdt = DEVICE_DT_GET(DT_ALIAS(watchdog0));
static int wdt_channel = -1;

static void watchdog_init(void)
{
	struct wdt_timeout_cfg cfg = {
		.window = {.max = WATCHDOG_MS},
		.flags = WDT_FLAG_RESET_SOC,
	};
	int ret;

	wdt_channel = wdt_install_timeout(wdt, &cfg);
	ret = wdt_channel < 0 ? wdt_channel : wdt_setup(wdt, WDT_OPT_PAUSE_HALTED_BY_DBG);
	if (ret < 0) {
		printk("Watchdog not running: %d\n", ret);
		wdt_channel = -1;
	}
}

static void watchdog_feed(void)
{
	if (wdt_channel >= 0) {
		wdt_feed(wdt, wdt_channel);
	}
}
#else
static void watchdog_init(void) {}
static void watchdog_feed(void) {}
#endif

/* Any crash restarts the board. */
void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	printk("Fatal error %u, restarting\n", reason);
#if defined(CONFIG_ARCH_POSIX)
	abort();
#else
	sys_reboot(SYS_REBOOT_COLD);
#endif
	CODE_UNREACHABLE;
}

/* Sockets */

/* Hang up at once. A normal close would wait for the other side. */
static void hang_up(int fd)
{
	struct net_linger now = {.l_onoff = 1, .l_linger = 0};

	zsock_setsockopt(fd, ZSOCK_SOL_SOCKET, ZSOCK_SO_LINGER, &now, sizeof(now));
	zsock_close(fd);
}

/* Returns bytes sent, 0 to try again later, or -1 when the connection is dead. */
static int send_some(int fd, const void *data, size_t len)
{
	int n = zsock_send(fd, data, len, ZSOCK_MSG_DONTWAIT);

	if (n >= 0) {
		return n;
	}
	return (errno == EAGAIN || errno == ENOBUFS || errno == ENOMEM) ? 0 : -1;
}

/* Bytes read, 0 when there is nothing yet, or -1 when the other side is gone. */
static int recv_some(int fd, void *data, size_t len)
{
	int n = zsock_recv(fd, data, len, ZSOCK_MSG_DONTWAIT);

	if (n > 0) {
		return n;
	}
	return (n < 0 && errno == EAGAIN) ? 0 : -1;
}

static void open_listener(uint8_t trap, uint16_t port)
{
	struct net_sockaddr_in6 addr = {
		.sin6_family = NET_AF_INET6,
		.sin6_port = net_htons(port),
	};
	int off = 0;
	int fd = zsock_socket(NET_AF_INET6, NET_SOCK_STREAM, NET_IPPROTO_TCP);

	if (fd < 0 ||
	    zsock_setsockopt(fd, NET_IPPROTO_IPV6, ZSOCK_IPV6_V6ONLY, &off, sizeof(off)) < 0 ||
	    zsock_bind(fd, (struct net_sockaddr *)&addr, sizeof(addr)) < 0 ||
	    zsock_listen(fd, 8) < 0 ||
	    zsock_fcntl(fd, ZVFS_F_SETFL, ZVFS_O_NONBLOCK) < 0) {
		printk("Port %u failed: %d\n", port, errno);
		if (fd >= 0) {
			zsock_close(fd);
		}
		return;
	}
	listeners[listener_count].fd = fd;
	listeners[listener_count].trap = trap;
	listeners[listener_count].port = port;
	listener_count++;
}

/* Bots */

/* Up to 25% extra, so the bots are not all served at the same moment. */
static int64_t next_turn(const struct bot *b, int64_t now)
{
	uint32_t delay = b->pace != 0 ? b->pace : traps[b->trap].delay_ms;

	return now + delay + sys_rand32_get() % (delay / 4 + 1);
}

void bot_send(struct bot *b, const void *data, size_t len, int64_t now)
{
	if (len > 0 && !b->dead) {
		b->dead = send_some(b->fd, data, len) != (int)len;
		b->last_tx = now;
	}
}

static bool same_source(const struct net_in6_addr *a, const struct net_in6_addr *b)
{
	bool v4 = net_ipv6_addr_is_v4_mapped(a);

	/* An IPv6 visitor owns a whole /64, so count that as one address. */
	return v4 == net_ipv6_addr_is_v4_mapped(b) && memcmp(a, b, v4 ? 16 : 8) == 0;
}

static struct bot *add_bot(int fd, uint8_t trap, const struct net_in6_addr *addr, int64_t now)
{
	struct bot *slot = NULL;
	int same = 0;

	for (int i = 0; i < BOTS; i++) {
		if (bots[i].fd < 0) {
			slot = slot != NULL ? slot : &bots[i];
		} else if (same_source(&bots[i].addr, addr)) {
			same++;
		}
	}
	if (slot == NULL || same >= CONFIG_SINKR_PER_ADDRESS) {
		stats_away();
		hang_up(fd);
		return NULL;
	}

	memset(slot, 0, sizeof(*slot));
	slot->fd = fd;
	slot->trap = trap;
	slot->addr = *addr;
	slot->since = now;
	slot->next = now;
	slot->last_tx = now;
	stats_caught(slot);
	lights_caught(now);
	return slot;
}

static void log_catch(struct bot *b, int64_t now)
{
	static const char browser[] = "Mozilla/5.0 ";
	const char *agent = b->http.agent;

	if (b->logged) {
		return;
	}
	b->logged = true;
	stats_log(LOG_CAUGHT, b, now, traps[b->trap].http ? b->http.path : "");
	if (strncmp(agent, browser, strlen(browser)) == 0) {
		agent += strlen(browser); /* everyone says that, the rest is telling */
	}
	if (traps[b->trap].http && *agent != 0) {
		stats_log(LOG_CLIENT, b, now, agent);
	}
}

static void drop_bot(struct bot *b, int64_t now)
{
	if (traps[b->trap].gone != NULL) {
		traps[b->trap].gone(b);
	}
	log_catch(b, now);
	stats_left(b, now);
	hang_up(b->fd);
	b->fd = -1;
}

static void bot_input(struct bot *b, int64_t now)
{
	uint8_t in[256];
	int n = recv_some(b->fd, in, sizeof(in));

	if (n < 0) {
		drop_bot(b, now);
		return;
	}
	if (n > 0) {
		b->blocked = 0; /* does not read, but it is there */
	}
	if (n > 0 && traps[b->trap].input != NULL) {
		traps[b->trap].input(b, in, n, now);
		if (b->dead) {
			drop_bot(b, now);
		}
	}
}

static void bot_turn(struct bot *b, int64_t now)
{
	static uint8_t out[TX_MAX] BIG_TABLE;
	size_t len;

	/* The web trap waits for the request, so that the log can show the path. */
	if (traps[b->trap].http && b->step == 0 && !b->http.done && now - b->since < REQUEST_MS) {
		b->next = b->since + REQUEST_MS;
		return;
	}
	log_catch(b, now);

	b->pace = 0;
	len = b->dead ? 0 : traps[b->trap].next(b, out, now);
	if (b->dead) {
		drop_bot(b, now);
		return;
	}
	b->next = next_turn(b, now);
	if (len > 0) {
		/* A part that does not fit is lost. Nobody will miss it. */
		int n = send_some(b->fd, out, len);

		/*
		 * TCP drops a bot that does not confirm what we send. But when a
		 * bot stops reading, nothing is sent any more, and TCP would wait
		 * forever, even if the bot is long gone.
		 */
		if (n > 0) {
			b->blocked = 0;
		} else if (b->blocked == 0) {
			b->blocked = now;
		}
		if (n < 0 || (n == 0 && now - b->blocked >= BLOCKED_MS)) {
			drop_bot(b, now);
			return;
		}
		b->last_tx = now;
	}
}

/* Stats page */

static struct web *add_web(int fd, const struct net_in6_addr *addr, int64_t now)
{
	struct web *slot = &webs[0];
	int on = 1;

	for (int i = 0; i < WEB; i++) {
		if (webs[i].fd < 0) {
			slot = &webs[i];
			break;
		}
		if (webs[i].since < slot->since) {
			slot = &webs[i];
		}
	}
	if (slot->fd >= 0) {
		hang_up(slot->fd); /* all busy: replace the oldest */
	}
	/* Otherwise each part of the answer waits for the one before to arrive. */
	zsock_setsockopt(fd, NET_IPPROTO_TCP, ZSOCK_TCP_NODELAY, &on, sizeof(on));

	memset(slot, 0, sizeof(*slot));
	slot->fd = fd;
	slot->addr = *addr;
	slot->since = now;
	return slot;
}

static void end_web(struct web *w)
{
	hang_up(w->fd);
	w->fd = -1;
}

static void web_answer(struct web *w, int64_t now)
{
	const char *path = w->http.path;
	bool known = !w->http.not_get && !w->http.too_long;

	bool ours = known && (strcmp(path, "/") == 0 || strcmp(path, "/stats.json") == 0 ||
			      strcmp(path, CONFIG_SINKR_RESET_PATH) == 0);

	if (ours && sizeof(CONFIG_SINKR_PASSWORD) > 1 && !w->http.auth) {
		w->len = snprintk(w->buf, sizeof(w->buf),
				  "HTTP/1.1 401 Unauthorized\r\n"
				  "WWW-Authenticate: Basic realm=\"sinkr\"\r\n"
				  "Content-Length: 0\r\nConnection: close\r\n\r\n");
	} else if (known && strcmp(path, "/") == 0) {
		w->page = page_gz;
		w->page_len = sizeof(page_gz);
		w->len = snprintk(w->buf, sizeof(w->buf),
				  "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
				  "Content-Encoding: gzip\r\nContent-Length: %u\r\n"
				  "Cache-Control: no-cache\r\nConnection: close\r\n\r\n",
				  (unsigned int)sizeof(page_gz));
	} else if (known && strcmp(path, "/stats.json") == 0) {
		w->json = true;
		w->len = snprintk(w->buf, sizeof(w->buf),
				  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
				  "Cache-Control: no-store\r\nConnection: close\r\n\r\n");
	} else if (known && strcmp(path, CONFIG_SINKR_RESET_PATH) == 0) {
		stats_clear(now);
		printk("Stats reset from the page\n");
		w->len = snprintk(w->buf, sizeof(w->buf),
				  "HTTP/1.1 303 See Other\r\nLocation: /\r\nContent-Length: 0\r\n"
				  "Cache-Control: no-store\r\nConnection: close\r\n\r\n");
	} else if (known && strcmp(path, "/favicon.ico") == 0) {
		w->len = snprintk(w->buf, sizeof(w->buf),
				  "HTTP/1.1 204 No Content\r\nCache-Control: max-age=86400\r\n"
				  "Connection: close\r\n\r\n");
	} else {
		struct bot *b = add_bot(w->fd, T_WEB, &w->addr, now);

		if (b != NULL) {
			b->http = w->http;
		}
		w->fd = -1; /* the socket now belongs to the bot, or is closed */
		return;
	}
	w->answering = true;
	w->since = now;
	w->next = now;
}

static void web_input(struct web *w, int64_t now)
{
	uint8_t in[256];
	int n = recv_some(w->fd, in, sizeof(in));

	if (n < 0) {
		end_web(w);
	} else if (n > 0 && !w->answering) {
		http_feed(&w->http, in, n);
		if (w->http.done) {
			web_answer(w, now);
		} else if (w->http.total > REQUEST_MAX) {
			end_web(w);
		}
	}
}

static void web_turn(struct web *w, int64_t now)
{
	if (now - w->since >= (w->answering ? ANSWER_MS : REQUEST_MS)) {
		end_web(w);
		return;
	}
	if (!w->answering || now < w->next) {
		return;
	}

	for (;;) {
		const uint8_t *data = (const uint8_t *)w->buf + w->sent;
		size_t len = w->len - w->sent;
		int n;

		if (len == 0 && w->json) {
			w->sent = 0;
			w->len = stats_json(&w->cursor, w->buf, sizeof(w->buf), now);
			w->json = w->len > 0;
			continue;
		}
		if (len == 0) {
			data = w->page;
			len = w->page_len;
		}
		if (len == 0) {
			/* Close normally: the stack still delivers what is queued. */
			zsock_close(w->fd);
			w->fd = -1;
			return;
		}

		n = send_some(w->fd, data, len);
		if (n < 0) {
			end_web(w);
			return;
		}
		if (n == 0) {
			w->next = now + RETRY_MS;
			return;
		}
		if (w->sent < w->len) {
			w->sent += n;
		} else {
			w->page += n;
			w->page_len -= n;
		}
	}
}

/* Main loop */

static void accept_one(int i, int64_t now)
{
	struct net_sockaddr_in6 from = {0};
	net_socklen_t len = sizeof(from);
	int fd = zsock_accept(listeners[i].fd, (struct net_sockaddr *)&from, &len);

	if (fd < 0) {
		return;
	}
	if (from.sin6_family == NET_AF_INET) {
		struct net_in_addr v4 = ((struct net_sockaddr_in *)&from)->sin_addr;

		net_ipv6_addr_create_v4_mapped(&v4, &from.sin6_addr);
	}
	if (listeners[i].port == PAGE_PORT) {
		add_web(fd, &from.sin6_addr, now);
	} else {
		add_bot(fd, listeners[i].trap, &from.sin6_addr, now);
	}
}

/* Prints the page address whenever it changes. Returns whether we are online. */
static bool check_online(void)
{
	static struct net_in_addr shown4;
	static struct net_in6_addr shown6;
	struct net_if *iface = net_if_get_default();
	struct net_in_addr *v4 = net_if_ipv4_get_global_addr(iface, NET_ADDR_PREFERRED);
	struct net_in6_addr *v6 = net_if_ipv6_get_global_addr(NET_ADDR_PREFERRED, &iface);
	char text[NET_INET6_ADDRSTRLEN];

	if (v4 != NULL && !net_ipv4_addr_cmp(v4, &shown4)) {
		shown4 = *v4;
		printk("Page: http://%s:%d/\n",
		       zsock_inet_ntop(NET_AF_INET, v4, text, sizeof(text)), PAGE_PORT);
	}
	if (v6 != NULL && !net_ipv6_addr_cmp(v6, &shown6)) {
		shown6 = *v6;
		printk("Page: http://[%s]:%d/\n",
		       zsock_inet_ntop(NET_AF_INET6, v6, text, sizeof(text)), PAGE_PORT);
	}
	return net_if_is_up(iface) && (v4 != NULL || v6 != NULL);
}

static int build_poll_set(void)
{
	int n = 0;

	/* Only ever wait for input. Output runs on timers, so poll() cannot spin. */
	for (int i = 0; i < listener_count; i++) {
		fds[n++] = (struct zsock_pollfd){.fd = listeners[i].fd, .events = ZSOCK_POLLIN};
	}
	for (int i = 0; i < BOTS; i++) {
		fds[n++] = (struct zsock_pollfd){.fd = bots[i].fd, .events = ZSOCK_POLLIN};
	}
	for (int i = 0; i < WEB; i++) {
		fds[n++] = (struct zsock_pollfd){.fd = webs[i].fd, .events = ZSOCK_POLLIN};
	}
	return n;
}

static int time_to_wait(int64_t now)
{
	int64_t until = now + 1000;

	if (next_light < until) {
		until = next_light;
	}
	for (int i = 0; i < BOTS; i++) {
		if (bots[i].fd >= 0 && bots[i].next < until) {
			until = bots[i].next;
		}
	}
	for (int i = 0; i < WEB; i++) {
		if (webs[i].fd >= 0 && webs[i].answering && webs[i].next < until) {
			until = webs[i].next;
		}
	}
	return until > now ? until - now : 0;
}

int main(void)
{
	int64_t next_check = 0, next_report = 60000, next_save = SAVE_MS;
	uint32_t caught, away;
	bool online = false;
	int stuck;

	memset(bots, 0, sizeof(bots));
	memset(webs, 0, sizeof(webs));
	for (int i = 0; i < BOTS; i++) {
		bots[i].fd = -1;
	}
	for (int i = 0; i < WEB; i++) {
		webs[i].fd = -1;
	}
	lights_init();
	http_init();
	store_init();
	stats_load();
	ssh_init();
	watchdog_init();

	open_listener(T_WEB, PAGE_PORT);
	for (int t = 0; t < TRAPS; t++) {
		for (int p = 0; p < 2; p++) {
			if (traps[t].port[p] != 0) {
				open_listener(t, traps[t].port[p]);
			}
		}
	}
	printk("sinkr: %d ports open, room for %d bots\n", listener_count, BOTS);
	net_dhcpv4_start(net_if_get_default());

	for (;;) {
		int64_t now = k_uptime_get();
		int count = build_poll_set();
		int ready = zsock_poll(fds, count, time_to_wait(now));
		struct zsock_pollfd *bot_fds = &fds[listener_count];
		struct zsock_pollfd *web_fds = &bot_fds[BOTS];

		watchdog_feed();
		now = k_uptime_get();
		if (ready < 0) {
			printk("poll failed: %d\n", errno);
			k_msleep(100);
		}

		/*
		 * Existing connections first, new ones last: a slot freed and
		 * filled in this round must not see the old connection's events.
		 */
		for (int i = 0; i < WEB; i++) {
			if (webs[i].fd >= 0 && ready > 0 && web_fds[i].revents != 0) {
				web_input(&webs[i], now);
			}
			if (webs[i].fd >= 0) {
				web_turn(&webs[i], now);
			}
		}
		for (int i = 0; i < BOTS; i++) {
			if (bots[i].fd >= 0 && ready > 0 && bot_fds[i].fd == bots[i].fd &&
			    bot_fds[i].revents != 0) {
				bot_input(&bots[i], now);
			}
			if (bots[i].fd >= 0 && now >= bots[i].next) {
				bot_turn(&bots[i], now);
			}
		}
		for (int i = 0; i < listener_count; i++) {
			if (ready > 0 && fds[i].revents != 0) {
				accept_one(i, now);
			}
		}

		if (now >= next_check) {
			next_check = now + 1000;
			online = check_online();
		}
		stats_summary(&stuck, &caught, &away);
		if (now >= next_save) {
			next_save = now + SAVE_MS;
			stats_save(now);
		}
		if (now >= next_report) {
			next_report = now + 60000;
			printk("up %us, %d stuck, %u caught, %u turned away\n",
			       (uint32_t)(now / 1000), stuck, caught, away);
		}
		next_light = lights_update(now, online, stuck);
	}
}
