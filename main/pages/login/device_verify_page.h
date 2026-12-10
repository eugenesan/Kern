// Analyze Device State page - hashes the flashed partitions with the
// words/short ids the user compares against expected values.

#ifndef DEVICE_VERIFY_PAGE_H
#define DEVICE_VERIFY_PAGE_H

#include <lvgl.h>

void device_verify_page_create(lv_obj_t *parent, void (*return_cb)(void));
void device_verify_page_show(void);
void device_verify_page_destroy(void);

#endif
