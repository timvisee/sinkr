/*
 * The RGB light.
 *
 * Steady colour: how full the trap is. Short flashes: something happened.
 *   blinking blue   no network address yet
 *   green           online, less than half full
 *   yellow          at least half full
 *   purple          full
 *   red flash       caught a bot
 *   white flash     a bot typed a login name or a command
 */

#include <zephyr/drivers/gpio.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "sinkr.h"

#define FLASH_MS 80
#define GAP_MS 80 /* keeps flashes apart when many bots arrive at once */

enum { OFF = 0, RED = 1, GREEN = 2, BLUE = 4, YELLOW = 3, PURPLE = 5, WHITE = 7 };

static uint8_t flash_color;
static int64_t flash_end;
static int shown = -1;

#if DT_NODE_EXISTS(DT_ALIAS(led0)) && DT_NODE_EXISTS(DT_ALIAS(led1)) &&                           \
	DT_NODE_EXISTS(DT_ALIAS(led2))
static const struct gpio_dt_spec leds[] = {
	GPIO_DT_SPEC_GET(DT_ALIAS(led0), gpios), /* red */
	GPIO_DT_SPEC_GET(DT_ALIAS(led1), gpios), /* green */
	GPIO_DT_SPEC_GET(DT_ALIAS(led2), gpios), /* blue */
};

void lights_init(void)
{
	for (int i = 0; i < 3; i++) {
		gpio_pin_configure_dt(&leds[i], GPIO_OUTPUT_INACTIVE);
	}
}

static void show(int color)
{
	for (int i = 0; i < 3; i++) {
		gpio_pin_set_dt(&leds[i], (color >> i) & 1);
	}
}
#else
void lights_init(void) {}

static void show(int color)
{
	printk("light %d\n", color); /* lets the tests see it */
}
#endif

static void flash(uint8_t color, int64_t now)
{
	if (now >= flash_end + GAP_MS) {
		flash_color = color;
		flash_end = now + FLASH_MS;
	}
}

void lights_caught(int64_t now)
{
	flash(RED, now);
}

void lights_typed(int64_t now)
{
	flash(WHITE, now);
}

int64_t lights_update(int64_t now, bool online, int stuck)
{
	int64_t next = now + 1000;
	int color;

	if (now < flash_end) {
		color = flash_color;
		next = flash_end;
	} else if (!online) {
		color = (now / 500) % 2 ? BLUE : OFF;
		next = (now / 500 + 1) * 500;
	} else if (now < flash_end + GAP_MS && flash_end > 0) {
		color = OFF; /* a dark moment makes each flash stand out */
		next = flash_end + GAP_MS;
	} else {
		color = stuck >= BOTS ? PURPLE : stuck * 2 >= BOTS ? YELLOW : GREEN;
	}
	if (color != shown) {
		shown = color;
		show(color);
	}
	return next;
}
