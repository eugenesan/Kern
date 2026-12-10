// Backup Menu Page

#include "backup_menu.h"
#include "../../../core/storage.h"
#include "../../../ui/assets/icons.h"
#include "../../../ui/dialog.h"
#include "../../../ui/menu.h"
#include "../../../ui/nav.h"
#include "../../../ui/theme_widgets.h"
#include "../../../utils/session_cleanup.h"
#include "../../store_mnemonic.h"
#include "../../../core/key.h"
#include "../../../utils/secure_mem.h"
#include "../../seedkeeper/seedkeeper_backup.h"
#include "../../shared/mnemonic_editor.h"
#include "mnemonic_qr.h"
#include <lvgl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static struct {
  ui_menu_t *menu;
  lv_obj_t *screen;
  void (*return_callback)(void);
} s;

/* --- Child page adapters --- */

/* Words uses the mnemonic editor page in display-only mode (the same
 * word-list screen as New -> From SeedKeeper): fingerprint header,
 * no editing, no Load. */
static void words_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                             void *arg) {
  (void)arg;
  if (!parent || !key_is_loaded())
    return;

  char **words = NULL;
  size_t word_count = 0;
  if (!key_get_mnemonic_words(&words, &word_count)) {
    dialog_show_error_timeout("Not enough internal RAM for mnemonic",
                              return_cb, 0);
    return;
  }

  char joined[512];
  joined[0] = '\0';
  for (size_t i = 0; i < word_count; i++) {
    if (i > 0)
      strncat(joined, " ", sizeof(joined) - strlen(joined) - 1);
    strncat(joined, words[i], sizeof(joined) - strlen(joined) - 1);
    SECURE_FREE_STRING(words[i]);
  }
  free(words);

  mnemonic_editor_page_create_display(parent, return_cb, joined);
  secure_memzero(joined, sizeof(joined));
}

static const ui_page_ops_t mnemonic_words_ops = {
    .create = words_nav_create,
    .show = mnemonic_editor_page_show,
    .hide = mnemonic_editor_page_hide,
    .destroy = mnemonic_editor_page_destroy,
};
UI_NAV_SIMPLE_OPS(mnemonic_qr_ops, mnemonic_qr_page);
UI_NAV_SIMPLE_OPS(seedkeeper_backup_ops, seedkeeper_backup_page);

static void store_mnemonic_nav_create(lv_obj_t *parent, void (*return_cb)(void),
                                      void *arg) {
  storage_location_t loc = (storage_location_t)(uintptr_t)arg;
  store_mnemonic_page_create(parent, return_cb, loc);
}
static const ui_page_ops_t store_mnemonic_ops = {
    .create = store_mnemonic_nav_create,
    .show = store_mnemonic_page_show,
    .hide = store_mnemonic_page_hide,
    .destroy = store_mnemonic_page_destroy,
};

/* --- Menu callbacks --- */

static void danger_confirm_cb(bool confirmed, void *user_data) {
  if (!confirmed || !user_data)
    return;
  ui_nav_push((const ui_page_ops_t *)user_data, NULL);
}

static void warn_and_push(const ui_page_ops_t *ops) {
  dialog_show_danger_confirm(DIALOG_SENSITIVE_DATA_WARNING, danger_confirm_cb,
                             (void *)ops, DIALOG_STYLE_OVERLAY);
}

static void menu_words_cb(void) { warn_and_push(&mnemonic_words_ops); }
static void menu_qr_cb(void) { warn_and_push(&mnemonic_qr_ops); }

static void menu_save_flash_cb(void) {
  ui_nav_push(&store_mnemonic_ops, (void *)(uintptr_t)STORAGE_FLASH);
}

static void menu_save_sd_cb(void) {
  ui_nav_push(&store_mnemonic_ops, (void *)(uintptr_t)STORAGE_SD);
}

static void menu_seedkeeper_cb(void) {
  ui_nav_push(&seedkeeper_backup_ops, NULL);
}

/* --- Back --- */

static void back_cb(void) {
  if (s.return_callback)
    s.return_callback();
}

void backup_menu_page_create(lv_obj_t *parent, void (*return_cb)(void)) {
  session_cleanup_register(backup_menu_page_destroy);
  if (!parent)
    return;

  s.return_callback = return_cb;
  s.screen = theme_create_page_container(parent);

  s.menu = ui_menu_create(s.screen, "Back Up", back_cb);
  if (!s.menu)
    return;

  ui_menu_add_entry_with_icon(s.menu, LV_SYMBOL_LIST, "Words", menu_words_cb);
  ui_menu_add_entry_with_icon(s.menu, ICON_QR_CODE, "QR Code", menu_qr_cb);
  ui_menu_add_entry_with_icon(s.menu, LV_SYMBOL_DRIVE, "Save to Flash",
                              menu_save_flash_cb);
  ui_menu_add_entry_with_icon(s.menu, ICON_SD_CARD, "Save to SD",
                              menu_save_sd_cb);
  ui_menu_add_entry_with_icon(s.menu, ICON_KEY, "To SeedKeeper",
                              menu_seedkeeper_cb);
}

void backup_menu_page_show(void) {
  ui_show(s.screen);
  ui_menu_show(s.menu);
}

void backup_menu_page_hide(void) {
  ui_hide(s.screen);
  ui_menu_hide(s.menu);
}

void backup_menu_page_destroy(void) {
  session_cleanup_unregister(backup_menu_page_destroy);
  if (s.menu)
    ui_menu_destroy(s.menu);
  if (s.screen)
    lv_obj_del(s.screen);
  memset(&s, 0, sizeof(s));
}
