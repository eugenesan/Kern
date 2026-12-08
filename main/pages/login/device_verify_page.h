// Verify Device State page - hashes the flashed partitions with the
// words/short ids the user compares against expected values.

#ifndef DEVICE_VERIFY_PAGE_H
#define DEVICE_VERIFY_PAGE_H

#include <lvgl.h>

void device_verify_page_create(lv_obj_t *parent, void (*return_cb)(void));

/* Power-off variant: measure first, show the state words for the
 * user to write down, then a "Power off" button runs done_cb (the
 * caller destroys the page and powers off).  Back runs cancel_cb
 * (power-off aborted).  Either callback may be NULL. */
void device_verify_page_create_poweroff(lv_obj_t *parent,
                                        void (*done_cb)(void),
                                        void (*cancel_cb)(void));

void device_verify_page_show(void);
void device_verify_page_destroy(void);

#endif
