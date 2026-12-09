#include "advanced_tools.h"
#include "../../ui/dialog.h"
#include "../../ui/menu.h"
#include "../../ui/nav.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/session_cleanup.h"
#include "../session_lock.h"
#include "bip85.h"
#include <lvgl.h>
#include <string.h>

static struct {
  ui_menu_t *menu;
  lv_obj_t *screen;
  void (*return_callback)(void);
} s;

static void bip85_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                             void *arg) {
  (void)arg;
  bip85_page_create(parent, return_cb, ui_nav_pop_to_root);
}

static const ui_page_ops_t bip85_ops = {
    .create = bip85_nav_create,
    .show = bip85_page_show,
    .hide = bip85_page_hide,
    .destroy = bip85_page_destroy,
};

static void bip85_cb(void) { ui_nav_push(&bip85_ops, NULL); }

/* Seed reset without power-off: lock the session (which unloads
 * the wallet/key and tears down every page) and return to the
 * login gate.  Scrubbing is best-effort -- on the Linux port the
 * unused stack is not scrubbed -- so copies of the seed may remain
 * in RAM until power-off; the warning says so plainly. */
static void unload_seed_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (confirmed)
    session_lock_now();
}

static void unload_seed_cb(void) {
  dialog_show_danger_confirm(
      "Unload the loaded seed?\n\n"
      "The wallet session will lock and the seed will be removed "
      "from memory on a best-effort basis. Copies may remain in RAM "
      "until power-off.",
      unload_seed_confirm_cb, NULL, DIALOG_STYLE_OVERLAY);
}

static void back_cb(void) {
  void (*callback)(void) = s.return_callback;
  advanced_tools_page_hide();
  if (callback)
    callback();
}

void advanced_tools_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(advanced_tools_page_destroy);
  if (!parent)
    return;

  s.return_callback = return_cb;
  s.screen = theme_create_page_container(parent);

  s.menu = ui_menu_create(s.screen, "Advanced Tools", back_cb);
  if (!s.menu) {
    lv_obj_del(s.screen);
    memset(&s, 0, sizeof(s));
    return;
  }

  ui_menu_add_entry(s.menu, "Derive BIP85>BIP39", bip85_cb);
  ui_menu_add_entry(s.menu, "Unload Seed", unload_seed_cb);
  ui_menu_show(s.menu);
}

void advanced_tools_page_show(void) {
  ui_show(s.screen);
  ui_menu_show(s.menu);
}

void advanced_tools_page_hide(void) {
  ui_hide(s.screen);
  ui_menu_hide(s.menu);
}

void advanced_tools_page_destroy(void) {
  session_cleanup_unregister(advanced_tools_page_destroy);
  if (s.menu)
    ui_menu_destroy(s.menu);
  if (s.screen)
    lv_obj_del(s.screen);
  memset(&s, 0, sizeof(s));
}
