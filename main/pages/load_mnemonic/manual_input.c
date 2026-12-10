// Manual Mnemonic Input Page - BIP39 word entry with smart filtering

#include "manual_input.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/keyboard.h"
#include "../../ui/menu.h"
#include "../../ui/theme_widgets.h"
#include "../../ui/word_selector.h"
#include "../../utils/bip39_filter.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../shared/mnemonic_editor.h"
#include "kern_wally.h"
#include <wally_bip39.h>
#include <wally_core.h>
#include <lvgl.h>
#include <stdio.h>
#include <string.h>

typedef enum {
  MODE_WORD_COUNT_SELECT,
  MODE_KEYBOARD_INPUT
} input_mode_t;

#define MAX_MNEMONIC_LEN 256

static struct {
  lv_obj_t *screen;
  lv_obj_t *back_btn;
  ui_menu_t *current_menu;
  ui_keyboard_t *keyboard;
  lv_obj_t *entered_panel;
  bool chip_long_press_done;
  void (*return_callback)(void);
  void (*success_callback)(void);

  int total_words;
  int current_word_index;
  /* Words in the entered list.  current_word_index is the frontier
   * (== entered_count) while typing a new word, or the index of an
   * existing word while editing_existing. */
  int entered_count;
  bool editing_existing;
  char entered_words[24][16];
  char current_prefix[BIP39_MAX_PREFIX_LEN + 1];
  int prefix_len;

  const char *filtered_words[BIP39_MAX_FILTERED_WORDS];
  int filtered_count;
  input_mode_t current_mode;
  bool checksum_filter_mode;
  bool word_count_preselected;
} s;

static void create_word_count_menu(void);
static void create_keyboard_input(void);
static void update_keyboard_state(void);
static void filter_words_by_prefix(void);
static void on_word_count_selected(int word_count);
static void keyboard_callback(char key);
static void apply_current_word(const char *word);
static void suggestion_cb(const char *word);
static void back_cb(void);
static void finish_mnemonic(void);
static void cleanup_ui(void);
static void jump_to_word(int index);
static void cancel_edit(void);
static void delete_current_word(void);
static void refresh_entered_panel(void);
static void insert_empty_before(int index);
static int first_hole(void);

static void filter_words_by_prefix(void) {
  if (s.checksum_filter_mode && s.current_word_index == s.total_words - 1) {
    s.filtered_count = bip39_filter_last_word_by_prefix(
        s.entered_words, s.total_words, s.current_prefix, s.prefix_len,
        s.filtered_words, BIP39_MAX_FILTERED_WORDS);
  } else {
    s.filtered_count =
        bip39_filter_by_prefix(s.current_prefix, s.prefix_len, s.filtered_words,
                               BIP39_MAX_FILTERED_WORDS);
  }
}

static void cleanup_ui(void) {
  if (s.entered_panel) {
    lv_obj_del(s.entered_panel);
    s.entered_panel = NULL;
  }
  if (s.back_btn) {
    lv_obj_del(s.back_btn);
    s.back_btn = NULL;
  }
  if (s.current_menu) {
    ui_menu_destroy(s.current_menu);
    s.current_menu = NULL;
  }
  if (s.keyboard) {
    ui_keyboard_destroy(s.keyboard);
    s.keyboard = NULL;
  }
}

/* ---------- Entered-words panel (above the edit line) ---------- */

static void entered_chip_clicked_cb(lv_event_t *e) {
  /* The release after a long-press can deliver a click on the
   * recreated chip under the finger (the delete handler rebuilds
   * the panel, resetting LVGL's press tracking); swallow it so a
   * delete never turns into a second-tap insert.  Cleared on the
   * next press, so genuine taps are unaffected. */
  if (s.chip_long_press_done) {
    s.chip_long_press_done = false;
    return;
  }
  int idx = (int)(intptr_t)lv_event_get_user_data(e);
  /* Second tap on the selected word inserts an empty word before
   * it and starts editing the inserted slot. */
  if (s.editing_existing && idx == s.current_word_index &&
      s.entered_words[idx][0] != '\0') {
    insert_empty_before(idx);
    return;
  }
  jump_to_word(idx);
}

/* Long-press on a word removes it from the list.  (Long-press
 * rather than swipe: slower touch panels may not register fast
 * swipes reliably.) */
static void entered_chip_pressed_cb(lv_event_t *e) {
  (void)e;
  s.chip_long_press_done = false;
}

static void entered_chip_long_cb(lv_event_t *e) {
  s.chip_long_press_done = true;
  jump_to_word((int)(intptr_t)lv_event_get_user_data(e));
  delete_current_word();
}

static void create_entered_panel(void) {
  s.entered_panel = lv_obj_create(s.screen);
  lv_obj_set_width(s.entered_panel, LV_PCT(96));
  lv_obj_set_flex_flow(s.entered_panel, LV_FLEX_FLOW_ROW_WRAP);
  lv_obj_set_style_pad_all(s.entered_panel, theme_key_gap(), 0);
  lv_obj_set_style_pad_column(s.entered_panel, theme_button_spacing(), 0);
  lv_obj_set_style_pad_row(s.entered_panel, theme_button_spacing(), 0);
  lv_obj_set_style_border_width(s.entered_panel, 0, 0);
  theme_apply_transparent_container(s.entered_panel);
  lv_obj_set_scroll_dir(s.entered_panel, LV_DIR_VER);
  lv_obj_set_scrollbar_mode(s.entered_panel, LV_SCROLLBAR_MODE_OFF);

  /* Fill the whole gap between title and edit line, anchored
   * below the title (set height before aligning so the panel can
   * never grow down over the edit line).  Content scrolls when
   * it exceeds the gap. */
  lv_obj_update_layout(s.screen);
  lv_obj_t *input = ui_keyboard_get_input_obj(s.keyboard);
  int32_t chip_h = theme_chip_height();
  /* Panel top must also clear the corner back button (bottom edge at
   * small_padding + corner height): the panel spans 96% of the width,
   * so its first chip row would otherwise graze the button. */
  int32_t panel_top = lv_obj_get_y(s.keyboard->title_label) +
                      lv_obj_get_height(s.keyboard->title_label) +
                      theme_default_padding();
  int32_t corner_bottom = theme_small_padding() +
                          theme_corner_button_height() +
                          theme_small_padding();
  if (panel_top < corner_bottom)
    panel_top = corner_bottom;
  int32_t gap = lv_obj_get_y(input) - theme_default_padding() - panel_top;

  if (gap < chip_h) {
    lv_obj_add_flag(s.entered_panel, LV_OBJ_FLAG_HIDDEN);
    lv_obj_set_height(s.entered_panel, 0);
  } else {
    lv_obj_set_height(s.entered_panel, gap);
    /* Anchor to the edit line (screen-centred), not the title
     * (which sits right of the back button and would shift the
     * whole panel ~7% sideways). */
    lv_obj_align_to(s.entered_panel, input, LV_ALIGN_OUT_TOP_MID, 0,
                    -theme_default_padding());
  }
}

static void refresh_entered_panel(void) {
  if (!s.entered_panel)
    return;

  while (lv_obj_get_child_count(s.entered_panel) > 0)
    lv_obj_del(lv_obj_get_child(s.entered_panel, 0));

  for (int i = 0; i < s.entered_count; i++) {
    lv_obj_t *btn = lv_btn_create(s.entered_panel);
    lv_obj_set_height(btn, theme_chip_height());
    theme_apply_touch_button(btn, false);
    lv_obj_set_style_pad_all(btn, 0, 0);
    lv_obj_set_style_border_width(btn, 0, 0);
    bool highlighted = s.editing_existing && i == s.current_word_index;
    if (highlighted)
      lv_obj_set_style_bg_color(btn, highlight_color(), 0);
    lv_obj_add_event_cb(btn, entered_chip_pressed_cb, LV_EVENT_PRESSED, NULL);
    lv_obj_add_event_cb(btn, entered_chip_clicked_cb, LV_EVENT_CLICKED,
                        (void *)(intptr_t)i);
    lv_obj_add_event_cb(btn, entered_chip_long_cb, LV_EVENT_LONG_PRESSED,
                        (void *)(intptr_t)i);

    lv_obj_t *label = lv_label_create(btn);
    lv_label_set_text(label, s.entered_words[i][0] ? s.entered_words[i] : "_ _");
    lv_obj_set_style_text_font(label, theme_font_small(), 0);
    lv_obj_set_style_text_color(label,
                                highlighted ? bg_color() : primary_color(), 0);
    lv_obj_center(label);
  }
}

/* ---------- Editing entered words ---------- */

/* First empty slot inside the entered list (an inserted word not
 * yet filled), or -1. */
static int first_hole(void) {
  for (int i = 0; i < s.entered_count; i++)
    if (!s.entered_words[i][0])
      return i;
  return -1;
}

/* Second tap on the selected word: insert an empty word before it
 * (later words shift right) and start editing the inserted slot.
 * Only while the list is still growing towards total_words. */
static void insert_empty_before(int index) {
  if (!s.editing_existing || s.current_word_index != index ||
      s.entered_count >= s.total_words)
    return;

  for (int i = s.entered_count; i > index; i--)
    snprintf(s.entered_words[i], sizeof(s.entered_words[0]), "%s",
             s.entered_words[i - 1]);
  secure_memzero(s.entered_words[index], sizeof(s.entered_words[0]));
  s.entered_count++;

  bip39_filter_clear_last_word_cache();
  secure_memzero(s.current_prefix, sizeof(s.current_prefix));
  s.prefix_len = 0;
  update_keyboard_state();
}

/* Tap an entered word: load it into the edit line.  The stored word
 * is untouched until a candidate/OK applies, so Cancel (or jumping
 * to another word) discards the in-progress edit cleanly. */
static void jump_to_word(int index) {
  if (index < 0 || index >= s.entered_count)
    return;
  if (s.editing_existing && index == s.current_word_index)
    return;

  s.editing_existing = true;
  s.current_word_index = index;
  bip39_filter_clear_last_word_cache();
  strncpy(s.current_prefix, s.entered_words[index], BIP39_MAX_PREFIX_LEN);
  s.current_prefix[BIP39_MAX_PREFIX_LEN] = '\0';
  s.prefix_len = (int)strlen(s.current_prefix);
  update_keyboard_state();
}

/* Cancel: restore the original word (it was never overwritten) and
 * return to the frontier word; on a new word just clear the line. */
static void cancel_edit(void) {
  if (s.editing_existing) {
    s.editing_existing = false;
    secure_memzero(s.current_prefix, sizeof(s.current_prefix));
    s.prefix_len = 0;
    if (s.entered_count >= s.total_words) {
      int hole = first_hole();
      if (hole >= 0) {
        /* An inserted empty word still needs filling. */
        s.editing_existing = true;
        s.current_word_index = hole;
      } else {
        cleanup_ui();
        finish_mnemonic();
        return;
      }
    } else {
      s.current_word_index = s.entered_count;
    }
  } else {
    secure_memzero(s.current_prefix, sizeof(s.current_prefix));
    s.prefix_len = 0;
  }
  update_keyboard_state();
}

/* Delete: remove the edited word from the entered list (later
 * words shift up) and clear the edit line; on a new word just
 * clear the line. */
static void delete_current_word(void) {
  if (s.editing_existing) {
    int idx = s.current_word_index;
    for (int i = idx; i + 1 < s.entered_count; i++)
      snprintf(s.entered_words[i], sizeof(s.entered_words[0]), "%s",
               s.entered_words[i + 1]);
    s.entered_count--;
    secure_memzero(s.entered_words[s.entered_count],
                   sizeof(s.entered_words[0]));
    s.editing_existing = false;
    s.current_word_index = s.entered_count;
    bip39_filter_clear_last_word_cache();
  }
  secure_memzero(s.current_prefix, sizeof(s.current_prefix));
  s.prefix_len = 0;
  update_keyboard_state();
}

/* A candidate tap (or OK on an unambiguous prefix) sets the word
 * and advances immediately -- no confirmation dialog.  Mistaps are
 * corrected by tapping the word in the entered panel (or stepping
 * back with backspace) and editing it in place. */
static void apply_current_word(const char *word) {
  if (!word || s.current_word_index < 0 ||
      s.current_word_index >= s.total_words)
    return;

  bool was_editing = s.editing_existing;
  snprintf(s.entered_words[s.current_word_index], sizeof(s.entered_words[0]),
           "%s", word);
  s.prefix_len = 0;
  secure_memzero(s.current_prefix, sizeof(s.current_prefix));

  if (was_editing) {
    /* Replace in place, then return to the frontier (or finish
     * when the list was already complete, holes filled first). */
    s.editing_existing = false;
    cleanup_ui();
    int hole = first_hole();
    if (s.entered_count >= s.total_words && hole < 0) {
      finish_mnemonic();
    } else if (hole >= 0 && s.entered_count >= s.total_words) {
      s.editing_existing = true;
      s.current_word_index = hole;
      create_keyboard_input();
    } else {
      bip39_filter_clear_last_word_cache();
      s.current_word_index = s.entered_count;
      create_keyboard_input();
    }
    return;
  }

  s.entered_count = s.current_word_index + 1;
  s.current_word_index++;
  cleanup_ui();

  if (s.current_word_index >= s.total_words && first_hole() < 0) {
    finish_mnemonic();
  } else if (s.current_word_index >= s.total_words) {
    s.editing_existing = true;
    s.current_word_index = first_hole();
    create_keyboard_input();
  } else {
    // Clear cache when moving to last word so it gets recalculated
    if (s.checksum_filter_mode && s.current_word_index == s.total_words - 1) {
      bip39_filter_clear_last_word_cache();
    }
    create_keyboard_input();
  }
}

static void suggestion_cb(const char *word) { apply_current_word(word); }

static void create_word_count_menu(void) {
  cleanup_ui();
  s.current_mode = MODE_WORD_COUNT_SELECT;
  ui_word_count_selector_create(s.screen, back_cb, on_word_count_selected);
}

/* Checksum validity of the entered list (complete lists only). */
static bool entered_list_valid(void) {
  char mnemonic[MAX_MNEMONIC_LEN];
  mnemonic[0] = '\0';
  for (int i = 0; i < s.total_words; i++) {
    if (i > 0)
      strncat(mnemonic, " ", sizeof(mnemonic) - strlen(mnemonic) - 1);
    strncat(mnemonic, s.entered_words[i],
            sizeof(mnemonic) - strlen(mnemonic) - 1);
  }
  bool valid = kern_bip39_mnemonic_validate(NULL, mnemonic) == WALLY_OK;
  secure_memzero(mnemonic, sizeof(mnemonic));
  return valid;
}

static void update_keyboard_state(void) {
  if (!s.keyboard)
    return;

  char title[48];
  bool is_last_word =
      s.checksum_filter_mode && s.current_word_index == s.total_words - 1;
  /* Once the list is complete, mark checksum validity in the title. */
  const char *valid_mark = "";
  if (s.entered_count >= s.total_words && s.total_words > 0)
    valid_mark = entered_list_valid() ? " " LV_SYMBOL_OK : " " LV_SYMBOL_CLOSE;
  if (is_last_word) {
    snprintf(title, sizeof(title), "Word %d/%d (chk)%s",
             s.current_word_index + 1, s.total_words, valid_mark);
  } else {
    snprintf(title, sizeof(title), "Word %d/%d%s", s.current_word_index + 1,
             s.total_words, valid_mark);
  }
  ui_keyboard_set_title(s.keyboard, title);
  ui_keyboard_set_input_text(s.keyboard, s.current_prefix);

  uint32_t valid_letters;
  int match_count;
  if (is_last_word) {
    valid_letters = bip39_filter_get_valid_letters_for_last_word(
        s.entered_words, s.total_words, s.current_prefix, s.prefix_len);
    match_count = bip39_filter_count_last_word_matches(
        s.entered_words, s.total_words, s.current_prefix, s.prefix_len);
  } else {
    valid_letters =
        bip39_filter_get_valid_letters(s.current_prefix, s.prefix_len);
    match_count = bip39_filter_count_matches(s.current_prefix, s.prefix_len);
  }

  ui_keyboard_set_letters_enabled(s.keyboard, valid_letters);
  ui_keyboard_set_key_enabled(s.keyboard, UI_KB_KEY_BACKSPACE,
                              s.prefix_len > 0 || s.editing_existing ||
                                  s.entered_count > 0);
  /* OK applies the word only when the prefix is unambiguous;
   * otherwise the candidate strip below is the selection path. */
  ui_keyboard_set_ok_enabled(s.keyboard,
                             s.prefix_len > 0 && match_count == 1);

  /* Live Electrum-style candidates: every match (tap applies it
   * immediately).  Above the displayable cap, keep typing. */
  filter_words_by_prefix();
  if (s.prefix_len > 0 && match_count > 0 &&
      match_count <= BIP39_MAX_FILTERED_WORDS)
    ui_keyboard_set_suggestions(s.keyboard, s.filtered_words,
                                s.filtered_count);
  else
    ui_keyboard_set_suggestions(s.keyboard, NULL, 0);

  refresh_entered_panel();
}

static void back_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (confirmed && s.return_callback)
    s.return_callback();
}

static void back_btn_cb(lv_event_t *e) {
  (void)e;
  dialog_show_confirm("Are you sure?", back_confirm_cb, NULL,
                      DIALOG_STYLE_OVERLAY);
}

static void create_keyboard_input(void) {
  cleanup_ui();
  s.current_mode = MODE_KEYBOARD_INPUT;

  char title[48];
  snprintf(title, sizeof(title), "Word %d/%d", s.current_word_index + 1,
           s.total_words);

  s.keyboard = ui_keyboard_create(s.screen, title, keyboard_callback);
  if (!s.keyboard)
    return;
  ui_keyboard_set_suggestion_cb(s.keyboard, suggestion_cb);

  // Back button top-left
  s.back_btn = ui_create_back_button(s.screen, back_btn_cb);

  create_entered_panel();

  update_keyboard_state();
  ui_keyboard_show(s.keyboard);
}

static void on_word_count_selected(int word_count) {
  s.total_words = word_count;
  s.current_word_index = 0;
  s.entered_count = 0;
  s.editing_existing = false;
  s.prefix_len = 0;
  secure_memzero(s.current_prefix, sizeof(s.current_prefix));
  secure_memzero(s.entered_words, sizeof(s.entered_words));
  create_keyboard_input();
}

static void keyboard_callback(char key) {
  if (key >= 'a' && key <= 'z') {
    if (s.prefix_len < BIP39_MAX_PREFIX_LEN) {
      s.current_prefix[s.prefix_len++] = key;
      s.current_prefix[s.prefix_len] = '\0';
      update_keyboard_state();
    }
  } else if (key == UI_KB_BACKSPACE) {
    if (s.prefix_len > 0) {
      s.prefix_len--;
      s.current_prefix[s.prefix_len] = '\0';
      update_keyboard_state();
    } else if (s.editing_existing) {
      /* Backspacing past the loaded word cancels the edit. */
      cancel_edit();
    } else if (s.entered_count > 0) {
      jump_to_word(s.entered_count - 1);
    }
  } else if (key == UI_KB_OK) {
    /* Enabled only on an unambiguous prefix (see
     * update_keyboard_state). */
    filter_words_by_prefix();
    if (s.filtered_count == 1)
      apply_current_word(s.filtered_words[0]);
  }
}

static void back_cb(void) {
  switch (s.current_mode) {
  case MODE_WORD_COUNT_SELECT:
    if (s.return_callback)
      s.return_callback();
    break;

  case MODE_KEYBOARD_INPUT:
    if (s.editing_existing) {
      cancel_edit();
    } else if (s.prefix_len > 0) {
      s.prefix_len = 0;
      secure_memzero(s.current_prefix, sizeof(s.current_prefix));
      update_keyboard_state();
    } else if (s.entered_count > 0) {
      jump_to_word(s.entered_count - 1);
    } else {
      if (s.word_count_preselected) {
        if (s.return_callback)
          s.return_callback();
      } else {
        create_word_count_menu();
      }
    }
    break;
  }
}

static void finish_mnemonic(void) {
  char mnemonic[MAX_MNEMONIC_LEN];
  mnemonic[0] = '\0';

  for (int i = 0; i < s.total_words; i++) {
    if (i > 0)
      strncat(mnemonic, " ", sizeof(mnemonic) - strlen(mnemonic) - 1);
    strncat(mnemonic, s.entered_words[i],
            sizeof(mnemonic) - strlen(mnemonic) - 1);
  }

  manual_input_page_hide();
  mnemonic_editor_page_create(lv_screen_active(), s.return_callback,
                              s.success_callback, mnemonic,
                              s.checksum_filter_mode);
  mnemonic_editor_page_show();
  secure_memzero(mnemonic, sizeof(mnemonic));
}

static bool create_page(lv_obj_t *parent, void (*return_cb)(void),
                        void (*success_cb)(void),
                        bool checksum_filter_last_word, bool preselected) {
  if (!parent)
    return false;

  secure_memzero(&s, sizeof(s));
  s.return_callback = return_cb;
  s.success_callback = success_cb;
  s.checksum_filter_mode = checksum_filter_last_word;
  s.word_count_preselected = preselected;

  if (!bip39_filter_init()) {
    dialog_show_error_timeout("Failed to load wordlist", return_cb, 0);
    return false;
  }

  bip39_filter_clear_last_word_cache();

  s.screen = theme_create_page_container(parent);
  return s.screen != NULL;
}

void manual_input_page_create(lv_obj_t *parent, void (*return_cb)(void),
                              void (*success_cb)(void),
                              bool checksum_filter_last_word) {
  session_cleanup_register(manual_input_page_destroy);
  if (!create_page(parent, return_cb, success_cb, checksum_filter_last_word,
                   false))
    return;

  create_word_count_menu();
}

void manual_input_page_create_with_word_count(lv_obj_t *parent,
                                              void (*return_cb)(void),
                                              void (*success_cb)(void),
                                              bool checksum_filter_last_word,
                                              int word_count) {
  session_cleanup_register(manual_input_page_destroy);
  if (word_count != 12 && word_count != 24)
    return;

  if (!create_page(parent, return_cb, success_cb, checksum_filter_last_word,
                   true))
    return;

  on_word_count_selected(word_count);
}

void manual_input_page_show(void) {
  ui_show(s.screen);
  if (s.current_mode == MODE_KEYBOARD_INPUT && s.keyboard) {
    ui_keyboard_show(s.keyboard);
  } else if (s.current_menu) {
    ui_menu_show(s.current_menu);
  }
}

void manual_input_page_hide(void) {
  ui_hide(s.screen);
  ui_keyboard_hide(s.keyboard);
  ui_menu_hide(s.current_menu);
}

void manual_input_page_destroy(void) {
  session_cleanup_unregister(manual_input_page_destroy);
  cleanup_ui();

  if (s.screen)
    lv_obj_del(s.screen);

  secure_memzero(&s, sizeof(s));
  bip39_filter_clear_last_word_cache();
}
