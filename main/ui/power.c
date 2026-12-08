#include "power.h"

#include "../pages/session_lock.h"
#include "../utils/worker_task.h"
#include "dialog.h"
#include "theme_widgets.h"

#include <bsp/pmic.h>
#include <device_verify.h>
#include <esp_system.h>
#include <lvgl.h>
#include <stdio.h>
#include <string.h>

/* Power-off confirmation with a light device fingerprint.
 *
 * Tapping Yes powers off immediately -- emergency shutdown is never
 * blocked by measurement.  While the dialog is up, a worker hashes
 * the recovery image and the kern file manifest and the result is
 * written into the dialog text (two words + short id per value) for
 * the user to note down; next boot's Verify Device State run (or a
 * light check against the note) compares.  Tapping Yes first joins
 * the worker via session_lock_now(), so no LVGL object is touched
 * after the screen is cleaned. */

#define TASK_STACK_SIZE 16384
#define POLL_MS 100

static bool s_unload_key = false;
static lv_obj_t *s_msg_label = NULL;
static lv_timer_t *s_poll = NULL;
static volatile bool s_done = false;
static bool s_running = false;

static uint8_t s_recovery_sha[32];
static uint8_t s_kern_files_sha[32];
static int s_kern_file_count = 0;
static int s_measure_rc = -1;

/* Weak platform hooks: defined by components/nexus5/platform/. */
extern int device_verify_light_fingerprint(uint8_t recovery_sha[32],
                                           uint8_t kern_files_sha[32],
                                           int *kern_file_count)
    __attribute__((weak));
extern void device_verify_words(const uint8_t sha[32], char w1[32],
                                char w2[32], char short_id[9])
    __attribute__((weak));

static void measure_work(void) {
  memset(s_recovery_sha, 0, sizeof(s_recovery_sha));
  memset(s_kern_files_sha, 0, sizeof(s_kern_files_sha));
  s_kern_file_count = 0;
  if (device_verify_light_fingerprint)
    s_measure_rc = device_verify_light_fingerprint(
        s_recovery_sha, s_kern_files_sha, &s_kern_file_count);
}

static void format_fingerprint(void) {
  char text[384];
  char r1[32] = "", r2[32] = "", rid[9] = "--------";
  char k1[32] = "", k2[32] = "", kid[9] = "--------";

  if (s_measure_rc != 0 || !device_verify_words) {
    snprintf(text, sizeof(text),
             "Power off?\n\n(state fingerprint unavailable)");
    if (s_msg_label)
      lv_label_set_text(s_msg_label, text);
    return;
  }
  device_verify_words(s_recovery_sha, r1, r2, rid);
  device_verify_words(s_kern_files_sha, k1, k2, kid);
  snprintf(text, sizeof(text),
           "Power off?\n\n"
           "Recovery %s %s (%s)\n"
           "Kern files %s %s (%s, %d files)\n\n"
           "Note these down; compare next boot before entering a PIN.",
           r1, r2, rid, k1, k2, kid, s_kern_file_count);
  if (s_msg_label)
    lv_label_set_text(s_msg_label, text);
}

static void fingerprint_stop(void) {
  if (s_poll) {
    lv_timer_del(s_poll);
    s_poll = NULL;
  }
  if (s_running) {
    worker_task_wait();
    s_running = false;
  }
  s_msg_label = NULL;
}

static void poll_cb(lv_timer_t *timer) {
  (void)timer;
  if (!s_done)
    return;
  fingerprint_stop();
  format_fingerprint();
}

static void power_off_now(void) {
  bool unload_key = s_unload_key;
  fingerprint_stop();
  /* The dialog root is deleted by the confirm callback before this
   * runs; session_lock_now() joins any still-running worker before
   * cleaning the screen. */
  session_lock_now();

  if (bsp_pmic_power_off() != ESP_OK) {
    if (unload_key) {
      esp_restart();
    } else {
      // Nothing was loaded: put the user back on the gate page they came
      // from instead of leaving them on the lock face.
      session_lock_dismiss();
      dialog_show_error_timeout("Power off failed", NULL, 2000);
    }
  }
}

static void power_confirmed_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    fingerprint_stop();
    return;
  }
  /* Dialog is already deleted by confirm_finish; the label handle
   * must not be touched again.  Joining happens in session_lock_now. */
  s_msg_label = NULL;
  if (s_poll) {
    lv_timer_del(s_poll);
    s_poll = NULL;
  }
  power_off_now();
}

void ui_power_off_confirmed_cb(bool confirmed, void *user_data) {
  /* Entry point retained for existing callers: the power buttons now
   * raise the fingerprint dialog via ui_power_off_show_confirm().
   * A direct confirm here powers off immediately. */
  (void)confirmed;
  s_unload_key = (user_data != NULL);
  power_off_now();
}

void ui_power_off_show_confirm(void *user_data) {
  const char *msg;

  s_unload_key = (user_data != NULL);
  s_measure_rc = -1;
  s_done = false;
  s_running = false;
  msg = bsp_pmic_can_power_off() ? "Power off?\n\n(measuring state...)"
                                 : "Unload key and reboot?\n\n"
                                   "(measuring state...)";
  /* Reuse the standard confirm dialog; the message label is updated
   * in place once the light fingerprint lands. */
  dialog_show_confirm_ex(msg, power_confirmed_cb, NULL,
                         DIALOG_STYLE_OVERLAY, &s_msg_label);
  if (device_verify_light_fingerprint &&
      worker_task_start_io("power_verify", TASK_STACK_SIZE, measure_work,
                           &s_done)) {
    s_running = true;
    s_poll = lv_timer_create(poll_cb, POLL_MS, NULL);
  } else {
    format_fingerprint();
  }
}
