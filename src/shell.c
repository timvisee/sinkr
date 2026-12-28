/*
 * A fake shell for Telnet and SSH. It runs nothing: a few commands that bots use
 * to look around get a canned answer. The first ones are answered quickly, so
 * the bot goes on. After that every prompt takes longer.
 */

#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "sinkr.h"

#define PROMPT_MS 300
#define PROMPT_MAX_MS 20000

/* Some logins work at once, always the same ones: worms come back with what worked. */
#define GOOD_TRY 3

bool shell_login(struct bot *b, int64_t now, const char *user, const char *pass)
{
	uint32_t hash = 2166136261u; /* FNV-1a */

	typed_login(b, now, user, pass);
	for (const char *c = user; *c != 0; c++) {
		hash = (hash ^ (uint8_t)*c) * 16777619u;
	}
	for (const char *c = pass; *c != 0; c++) {
		hash = (hash ^ (uint8_t)*c) * 16777619u;
	}
	b->tries += b->tries < 255;
	return b->tries >= GOOD_TRY || (hash >> 8) % 3 == 0;
}

struct answer {
	char *out;
	size_t len, max;
};

static void put(struct answer *a, const char *s, size_t n)
{
	n = MIN(n, a->max - a->len);
	memcpy(a->out + a->len, s, n);
	a->len += n;
}

static void puts_(struct answer *a, const char *s)
{
	put(a, s, strlen(s));
}

static const struct {
	const char *command, *answer;
} canned[] = {
	{"uname -a", "Linux router 3.10.14 #1 SMP Mon Mar 7 09:12:44 CST 2016 armv7l GNU/Linux\r\n"},
	{"uname -m", "armv7l\r\n"},
	{"uname", "Linux\r\n"},
	{"whoami", "root\r\n"},
	{"id", "uid=0(root) gid=0(root)\r\n"},
	{"nproc", "1\r\n"},
	{"pwd", "/\r\n"},
	{"hostname", "router\r\n"},
	{"uptime", " 09:41:07 up 212 days,  3:18, load average: 0.08, 0.03, 0.01\r\n"},
	{"cat /proc/cpuinfo", "Processor\t: ARMv7 Processor rev 5 (v7l)\r\nBogoMIPS\t: 38.40\r\n"},
	{"cat /proc/mounts", "rootfs / rootfs rw 0 0\r\ntmpfs /tmp tmpfs rw 0 0\r\n"},
	{"cat /etc/passwd", "root:x:0:0:root:/root:/bin/sh\r\n"},
	{"ls", "bin   dev   etc   lib   proc  tmp   usr   var\r\n"},
	{"ps", "  PID USER       VSZ STAT COMMAND\r\n    1 root      1512 S    init\r\n"},
};

/* These say nothing when they work. */
static const char *const quiet[] = {
	"cd",	 "enable", "system", "shell", "sh",	"linuxshell", "config", "export", "chmod",
	"rm",	 "mkdir",  "cp",     "mv",    "kill",	"killall",    "pkill",	"unset",  "exit",
	"su",	 "sudo",   "history", "touch", "sleep", "ulimit",     "true",	">",	  "iptables",
	"nohup", "bash",   "while",  "done",  "logout", "passwd",     "chpasswd", "crontab",
};

static const char *const downloads[] = {"wget", "curl", "tftp", "ftpget", "scp", "nc"};

static int hex(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10
	       : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* Bots print a word in \x form and look for it, to tell a shell from a login prompt. */
static void echo(struct answer *a, const char *s, size_t n)
{
	if (memchr(s, '>', n) != NULL) {
		return;
	}
	if (n >= 3 && memcmp(s, "-e ", 3) == 0) {
		s += 3;
		n -= 3;
	}
	for (size_t i = 0; i < n; i++) {
		char c = s[i];

		if (c == '"' || c == '\'') {
			continue;
		}
		if (c == '\\' && i + 3 < n && s[i + 1] == 'x' && hex(s[i + 2]) >= 0 &&
		    hex(s[i + 3]) >= 0) {
			c = hex(s[i + 2]) * 16 + hex(s[i + 3]);
			i += 3;
			if (c < ' ' || c > '~') {
				continue;
			}
		}
		put(a, &c, 1);
	}
	puts_(a, "\r\n");
}

static bool in_list(const char *const *list, size_t count, const char *s, size_t n)
{
	for (size_t i = 0; i < count; i++) {
		if (strlen(list[i]) == n && memcmp(list[i], s, n) == 0) {
			return true;
		}
	}
	return false;
}

/* One command. Returns true if it is a download, which never finishes. */
static bool run_one(struct answer *a, const char *s, size_t n)
{
	bool busybox = false;
	size_t word, name;

	for (;;) {
		while (n > 0 && *s == ' ') {
			s++;
			n--;
		}
		while (n > 0 && s[n - 1] == ' ') {
			n--;
		}
		if (n == 0) {
			return false;
		}
		word = 0;
		name = 0;
		while (word < n && s[word] != ' ') {
			word++;
			name = s[word - 1] == '/' ? word : name;
		}
		if (word - name == 7 && memcmp(s + name, "busybox", 7) == 0 && word < n) {
			busybox = true;
			s += word;
			n -= word;
			continue;
		}
		break;
	}
	for (size_t i = 0; i < ARRAY_SIZE(canned); i++) {
		const char *c = canned[i].command;
		size_t len = strlen(c);

		/* Exactly this, or with more behind it, like "ls /tmp" */
		if (n - name >= len && memcmp(s + name, c, len) == 0 &&
		    (n - name == len || s[name + len] == ' ')) {
			puts_(a, canned[i].answer);
			return false;
		}
	}
	if (word - name == 4 && memcmp(s + name, "echo", 4) == 0) {
		echo(a, s + word + (word < n), n - word - (word < n));
		return false;
	}
	if (in_list(downloads, ARRAY_SIZE(downloads), s + name, word - name)) {
		puts_(a, "Connecting...\r\n");
		return true;
	}
	if (word - name == 3 && memcmp(s + name, "cat", 3) == 0) {
		static const char elf[] = "\x7f" "ELF\1\1\1\0\0\0\0\0\0\0\0\0\2\0\x28\0\1\0\0\0";

		/* They read the first bytes of a program to learn the processor type. */
		if (n > 8 && memcmp(s + word, " /bin/", 6) == 0) {
			put(a, elf, sizeof(elf) - 1);
			puts_(a, "\r\n");
		} else {
			puts_(a, "cat: can't open file: No such file or directory\r\n");
		}
		return false;
	}
	if (in_list(quiet, ARRAY_SIZE(quiet), s + name, word - name) || *s == '>') {
		return false;
	}
	if (busybox) { /* the usual test for a real busybox */
		put(a, s, word);
		puts_(a, ": applet not found\r\n");
	} else {
		puts_(a, "sh: ");
		put(a, s, word);
		puts_(a, ": not found\r\n");
	}
	return false;
}

/* A whole line. Writes the answer to out, and decides what comes after it. */
size_t shell_run(struct bot *b, const char *line, char *out, size_t max, int64_t now)
{
	struct answer a = {.out = out, .max = max};
	uint32_t wait = PROMPT_MS;
	const char *start = line;
	bool stuck = false;
	char quote = 0;

	if (*line != 0) {
		typed_command(b, now, line);
		b->commands += b->commands < 255;
	}
	for (const char *c = line;; c++) {
		if (quote != 0 && *c != 0) {
			quote = *c == quote ? 0 : quote;
		} else if (*c == '"' || *c == '\'') {
			quote = *c;
		} else if (*c == 0 || *c == ';' || *c == '|' || *c == '&') {
			stuck = run_one(&a, start, c - start) || stuck;
			start = c + 1;
			if (*c == 0) {
				break;
			}
		}
	}
	for (int i = 0; i < b->commands / 2 && wait < PROMPT_MAX_MS; i++) {
		wait *= 2;
	}
	b->shell = stuck ? SHELL_BUSY : SHELL_PROMPT;
	b->next = now + MIN(wait, PROMPT_MAX_MS);
	return a.len;
}

/* Collects typed characters. Returns true when the line in b->typed.text is complete. */
bool typed_feed(struct bot *b, uint8_t c)
{
	struct typed *t = &b->typed;
	bool after_cr = b->last_cr;

	b->last_cr = c == '\r';
	if (after_cr && (c == '\n' || c == 0)) {
		return false; /* second half of a line end */
	}
	if (c == '\r' || c == '\n') {
		t->text[t->len] = 0;
		t->len = 0;
		return true;
	}
	if (c == 0x7f || c == '\b') {
		t->len -= t->len > 0;
	} else if (t->len < sizeof(t->text) - 1) {
		t->text[t->len++] = typed_char(c);
	}
	return false;
}

/* What the shell says by itself. 0: nothing, it waits for a command. */
size_t shell_next(struct bot *b, char *out)
{
	if (b->shell == SHELL_PROMPT) {
		b->shell = SHELL_WAIT;
		memcpy(out, "# ", 2);
		return 2;
	}
	if (b->shell == SHELL_BUSY) {
		out[0] = '.'; /* a download that gets nowhere */
		return 1;
	}
	return 0;
}
