/*
 * Verify Device State page: measures the flashed partitions (aboot,
 * boot, recovery, cache, misc) and the kern file manifest on a
 * worker task, then shows per-partition words, short ids and full
 * hashes for comparison against expected values.
 *
 * This is tamper-evidence for a human checker, not verification:
 * on an unlocked bootloader, trojan firmware can display anything.
 * The words are derived from the measured hashes, so a swapped
 * recovery (or aboot/cache) changes them; the user compares against
 * pinned expected values (release page / notebook) and does not
 * enter a PIN on mismatch.
 */

#include "device_verify_page.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/worker_task.h"
#include "device_verify.h"
#include <stdio.h>
#include <string.h>

#define TASK_STACK_SIZE 24576

static void (*return_callback)(void) = NULL;
static void (*save_callback)(void) = NULL;   /* poweroff mode: proceed */
static void (*cancel_callback)(void) = NULL; /* poweroff mode: abort */
static bool poweroff_mode = false;
static lv_obj_t *screen = NULL;
static lv_obj_t *body = NULL;
static lv_obj_t *progress = NULL;
static lv_timer_t *poll_timer = NULL;
static volatile bool done = false;
static bool running = false;

static device_verify_result_t result;

/* Weak platform hooks: defined by components/nexus5/platform/. */
extern int device_verify_measure(device_verify_result_t *out)
    __attribute__((weak));
extern void device_verify_words(const uint8_t sha[32], char w1[32],
                                char w2[32], char short_id[9])
    __attribute__((weak));

static void poweroff_confirm_event_cb(lv_event_t *e);

static void measure_work(void) {
  if (device_verify_measure)
    device_verify_measure(&result);
  else
    memset(&result, 0, sizeof(result));
}

static lv_obj_t *text(const char *msg, bool secondary) {
  lv_obj_t *label = theme_create_label(body, msg, secondary);
  lv_obj_set_width(label, LV_PCT(100));
  lv_obj_set_style_text_font(label, theme_font_small(), 0);
  return label;
}

static void heading(const char *msg, lv_color_t color) {
  lv_obj_t *label = text(msg, false);
  lv_obj_set_style_text_font(label, theme_font_medium(), 0);
  lv_obj_set_style_text_color(label, color, 0);
  lv_obj_set_style_margin_top(label, theme_default_padding(), 0);
}

static void hash_row(const char *name, const uint8_t sha[32], int present) {
  char buf[160];
  char w1[32] = "", w2[32] = "", short_id[9] = "--------";
  static const char HEX[] = "0123456789abcdef";

  if (present && device_verify_words)
    device_verify_words(sha, w1, w2, short_id);
  snprintf(buf, sizeof(buf), "%s  %s %s", name, w1, w2);
  heading(buf, secondary_color());
  text(short_id, true);

  if (!present) {
    text("(unavailable)", true);
    return;
  }
  /* Full hash in 8 groups of 8 hex for transcription. */
  size_t n = 0;
  buf[n++] = 's'; buf[n++] = 'h'; buf[n++] = 'a'; buf[n++] = '2';
  buf[n++] = '5'; buf[n++] = '6'; buf[n++] = ' ';
  for (int b = 0; b < 32; b++) {
    if (b && b % 4 == 0)
      buf[n++] = ' ';
    buf[n++] = HEX[sha[b] >> 4];
    buf[n++] = HEX[sha[b] & 0x0f];
  }
  buf[n] = '\0';
  text(buf, true);
}

static int sha_is_zero(const uint8_t sha[32]) {
  for (int i = 0; i < 32; i++)
    if (sha[i])
      return 0;
  return 1;
}

static void render(void) {
  lv_obj_clean(body);

  if (!result.ok) {
    heading("Measurement incomplete", error_color());
    text("Some partitions could not be read. Treat the device as "
         "suspect and do not enter a PIN.",
         true);
  }

  const char *src = "neither/boot mismatch";
  if (result.running_source == 1)
    src = "boot";
  else if (result.running_source == 2)
    src = "recovery";
  {
    char buf[128];
    snprintf(buf, sizeof(buf), "Running kern matches: %s", src);
    heading(buf, good_color());
  }

  text(result.unlocked == 1   ? "Bootloader: unlocked"
       : result.unlocked == 0 ? "Bootloader: locked"
                              : "Bootloader lock: unknown",
       true);

  hash_row("Bootloader (aboot)", result.aboot_sha,
           !sha_is_zero(result.aboot_sha));
  hash_row("Recovery (logical)", result.recovery_logical_sha,
           !sha_is_zero(result.recovery_logical_sha));
  hash_row("Boot (logical)", result.boot_logical_sha,
           !sha_is_zero(result.boot_logical_sha));
  hash_row("Cache (raw)", result.cache_sha,
           !sha_is_zero(result.cache_sha));
  hash_row("Misc / BCB", result.misc_sha, !sha_is_zero(result.misc_sha));

  {
    char buf[160];
    snprintf(buf, sizeof(buf), "Kern files (%d)", result.kern_file_count);
    hash_row(buf, result.kern_files_sha, 1);
  }

  if (result.manifest_present) {
    hash_row("Manifest kernel", result.manifest_kernel_sha, 1);
    hash_row("Manifest kern", result.manifest_kern_sha, 1);
  } else {
    text("No /kern_manifest in ramdisk (recovery/TWRP image).", true);
  }

  text("Compare the words and hashes with the values published for "
       "your release. Any mismatch: do not enter a PIN.",
       true);

  if (poweroff_mode) {
    text("Write down the words above before powering off. Next boot, "
         "run Verify Device State again (or check the recovery words "
         "against your note) before entering a PIN.",
         true);
    lv_obj_t *btn = theme_create_button(body, "Power off", true);
    lv_obj_set_style_margin_top(btn, theme_default_padding(), 0);
    lv_obj_add_event_cb(btn, poweroff_confirm_event_cb, LV_EVENT_CLICKED,
                        NULL);
  }
}

static void poll_cb(lv_timer_t *timer) {
  (void)timer;
  if (!done)
    return;
  worker_task_wait();
  running = false;
  lv_timer_del(poll_timer);
  poll_timer = NULL;
  if (progress) {
    lv_obj_del(progress);
    progress = NULL;
  }
  render();
}

static void poweroff_confirm_event_cb(lv_event_t *e) {
  (void)e;
  if (save_callback)
    save_callback();
}

static void back_cb(lv_event_t *e) {
  (void)e;
  if (running)
    return;
  if (poweroff_mode && cancel_callback) {
    cancel_callback();
    return;
  }
  if (return_callback)
    return_callback();
}

static void page_create_inner(bool poweroff, lv_obj_t *parent,
                              void (*return_cb)(void),
                              void (*done_cb)(void),
                              void (*cancel_cb)(void)) {
  session_cleanup_register(device_verify_page_destroy);
  poweroff_mode = poweroff;
  return_callback = return_cb;
  save_callback = done_cb;
  cancel_callback = cancel_cb;

  screen = theme_create_page_container(parent);
  ui_create_back_button(screen, back_cb);
  theme_create_page_title(screen, "Verify Device State");

  int32_t top_h = theme_corner_button_height() + theme_default_padding();
  body = theme_create_page_container(screen);
  lv_obj_set_size(body, LV_PCT(100), theme_screen_height() - top_h);
  lv_obj_align(body, LV_ALIGN_BOTTOM_MID, 0, 0);
  lv_obj_set_style_pad_all(body, theme_default_padding(), 0);
  lv_obj_set_style_pad_gap(body, theme_small_padding(), 0);
  lv_obj_set_flex_flow(body, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(body, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_add_flag(body, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_set_scrollbar_mode(body, LV_SCROLLBAR_MODE_AUTO);

  text("Measuring...", true);
  progress = dialog_show_progress("Verify Device State",
                                   "Hashing partitions...\nDo not disturb",
                                   DIALOG_STYLE_FULLSCREEN);
  done = false;
  if (!worker_task_start_io("dev_verify", TASK_STACK_SIZE, measure_work,
                             &done)) {
    if (progress) {
      lv_obj_del(progress);
      progress = NULL;
    }
    memset(&result, 0, sizeof(result));
    render();
    return;
  }
  running = true;
  poll_timer = lv_timer_create(poll_cb, 100, NULL);
}

void device_verify_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  page_create_inner(false, parent, return_cb, NULL, NULL);
}

void device_verify_page_create_poweroff(lv_obj_t *parent,
                                        void (*done_cb)(void),
                                        void (*cancel_cb)(void)) {
  page_create_inner(true, parent, NULL, done_cb, cancel_cb);
}

void device_verify_page_show(void) { ui_show(screen); }

void device_verify_page_destroy(void) {
  session_cleanup_unregister(device_verify_page_destroy);
  if (running) {
    worker_task_wait();
    running = false;
  }
  if (poll_timer) {
    lv_timer_del(poll_timer);
    poll_timer = NULL;
  }
  if (progress) {
    lv_obj_del(progress);
    progress = NULL;
  }
  if (screen) {
    lv_obj_del(screen);
    screen = NULL;
  }
  body = NULL;
  return_callback = NULL;
  save_callback = NULL;
  cancel_callback = NULL;
  poweroff_mode = false;
}
