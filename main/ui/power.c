#include "power.h"

#include "../pages/login/device_verify_page.h"
#include "../pages/session_lock.h"
#include "dialog.h"

#include <bsp/pmic.h>
#include <esp_system.h>
#include <lvgl.h>

/* Pre-power-off device-state check: before the device goes dark the
 * user measures the flashed state and writes down the words, so the
 * next boot can be compared (full Verify Device State run, or the
 * recovery words against the note).  The measurement is shown on the
 * device's own UI; on an unlocked bootloader this remains
 * tamper-evidence only -- a swapped firmware can display anything --
 * but it gives the honest-firmware path a cheap continuity check
 * and forces a pause before shutdown. */
static bool s_unload_key = false;

static void poweroff_after_verify(void) {
  bool unload_key = s_unload_key;
  device_verify_page_destroy();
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

static void poweroff_aborted(void) {
  /* Back out to the page the power dialog was raised from.  The
   * verify page sits on the active screen; destroying it returns
   * to the underlying page. */
  device_verify_page_destroy();
}

void ui_power_off_confirmed_cb(bool confirmed, void *user_data) {
  if (!confirmed)
    return;

  s_unload_key = (user_data != NULL);
  device_verify_page_create_poweroff(lv_screen_active(),
                                     poweroff_after_verify,
                                     poweroff_aborted);
  device_verify_page_show();
}
