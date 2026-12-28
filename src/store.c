/* Keeps a few records in flash, so the stats survive a restart. */

#include <zephyr/device.h>
#include <zephyr/drivers/flash.h>
#include <zephyr/kvss/nvs.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/printk.h>

#include "sinkr.h"

#define PART DT_CHOSEN(sinkr_stats)

static struct nvs_fs fs = {
	.flash_device = PARTITION_NODE_DEVICE(PART),
	.offset = PARTITION_NODE_OFFSET(PART),
};
static bool ready;

void store_init(void)
{
	struct flash_pages_info page;
	int ret = device_is_ready(fs.flash_device)
			  ? flash_get_page_info_by_offs(fs.flash_device, fs.offset, &page)
			  : -ENODEV;

	if (ret == 0) {
		fs.sector_size = page.size;
		fs.sector_count = PARTITION_NODE_SIZE(PART) / page.size;
		ret = nvs_mount(&fs);
		if (ret < 0) {
			/* Unreadable, for example after a power cut: start over. */
			printk("Saved stats unreadable (%d), erasing\n", ret);
			ret = flash_erase(fs.flash_device, fs.offset, PARTITION_NODE_SIZE(PART));
			ret = ret < 0 ? ret : nvs_mount(&fs);
		}
	}
	ready = ret == 0;
	if (!ready) {
		printk("Stats will not be saved: %d\n", ret);
	}
}

/* Returns the size of the saved record, or a negative number. */
int store_read(enum record id, void *data, size_t len)
{
	return ready ? nvs_read(&fs, id, data, len) : -ENODEV;
}

void store_write(enum record id, const void *data, size_t len)
{
	ssize_t ret = ready ? nvs_write(&fs, id, data, len) : 0;

	if (ret < 0) {
		printk("Saving stats failed: %d\n", (int)ret);
	}
}
