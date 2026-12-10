// Mnemonic Editor Page - Review and edit mnemonic words before loading

#include "mnemonic_editor.h"
#include "../../core/key.h"
#include "../../ui/assets/icons.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/keyboard.h"
#include "../../ui/menu.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/bip39_filter.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "kern_wally.h"
#include "key_confirmation.h"
#include "secure_memory.h"
#include <lvgl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_bip39.h>
#include <wally_core.h>
#include <wally_crypto.h>

#define MAX_MNEMONIC_LEN 256

typedef enum {
  MODE_WORD_GRID,
  MODE_KEYBOARD_INPUT
} editor_mode_t;

static struct {
  lv_obj_t *screen;
  lv_obj_t *word_grid_container;
  lv_obj_t *word_labels[24];
  lv_obj_t *grid_back_btn;
  lv_obj_t *keyboard_back_btn;
  lv_obj_t *load_btn;
  lv_obj_t *load_label;
  lv_obj_t *edit_btn;
  lv_obj_t *edit_label;
  lv_obj_t *header_container;
  lv_obj_t *fingerprint_label;
  ui_keyboard_t *keyboard;
  lv_obj_t *entered_panel;
  bool chip_long_press_done;
  ui_menu_t *current_menu;

  void (*return_callback)(void);
  void (*success_callback)(void);

  char entered_words[24][16];
  char original_words[24][16];
  int total_words;
  int editing_word_index;
  /* Word the Edit button reopens (last clicked/applied/jumped-to). */
  int last_edited_index;
  /* total_words when the grid was built (rebuild on change). */
  int grid_total_words;

  /* Snapshot of the word being edited (for Cancel).  The stored
   * word is only overwritten on apply, so cancel = discard prefix. */
  char edit_original[16];
  char current_prefix[BIP39_MAX_PREFIX_LEN + 1];
  int prefix_len;
  const char *filtered_words[BIP39_MAX_FILTERED_WORDS];
  int filtered_count;
  editor_mode_t current_mode;
  bool is_new_mnemonic;
  /* Display-only (Backup > Words): words are viewable but not
   * editable, and there is no Load/Edit affordance. */
  bool display_only;
  /* The fingerprint costs a PBKDF2 run, so it is computed once per word change.
   * An empty string means no fingerprint (invalid checksum). */
  bool fingerprint_cached;
  char cached_fingerprint[9];
} s;

static void create_ui(void);
static void create_word_grid(void);
static void cleanup_editing_ui(void);
static void show_keyboard_for_word(int index, bool load_word);
static void keyboard_callback(char key);
static void update_keyboard_state(void);
static void filter_words_by_prefix(void);
static void word_clicked_cb(lv_event_t *e);
static void back_btn_cb(lv_event_t *e);
static void load_btn_cb(lv_event_t *e);
static void edit_btn_cb(lv_event_t *e);
static void apply_edited_word(const char *word);
static void suggestion_cb(const char *word);
static void update_word_label(int index);
static void jump_to_word(int index);
static void cancel_edit(void);
static void delete_current_word(void);
static void refresh_entered_panel(void);
static bool is_checksum_valid(void);
static bool recalculate_last_word(void);
static void update_checksum_ui(void);

static bool is_checksum_valid(void) {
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

static bool get_mnemonic_fingerprint_hex(char *hex_out) {
  if (!hex_out)
    return false;

  char mnemonic[MAX_MNEMONIC_LEN];
  mnemonic[0] = '\0';
  for (int i = 0; i < s.total_words; i++) {
    if (i > 0)
      strncat(mnemonic, " ", sizeof(mnemonic) - strlen(mnemonic) - 1);
    strncat(mnemonic, s.entered_words[i],
            sizeof(mnemonic) - strlen(mnemonic) - 1);
  }

  bool ok = key_mnemonic_fingerprint_hex(mnemonic, hex_out);
  secure_memzero(mnemonic, sizeof(mnemonic));
  return ok;
}

static bool recalculate_last_word(void) {
  if (!bip39_filter_complete_last_word(s.entered_words, s.total_words))
    return false;
  s.fingerprint_cached = false;
  return true;
}

static void update_fingerprint_display(void) {
  if (!s.fingerprint_label)
    return;

  if (!s.fingerprint_cached) {
    if (!is_checksum_valid() ||
        !get_mnemonic_fingerprint_hex(s.cached_fingerprint))
      secure_memzero(s.cached_fingerprint, sizeof(s.cached_fingerprint));
    s.fingerprint_cached = true;
  }

  if (s.cached_fingerprint[0]) {
    char buf[24];
    snprintf(buf, sizeof(buf), ICON_FINGERPRINT " %s", s.cached_fingerprint);
    lv_label_set_text(s.fingerprint_label, buf);
    lv_obj_clear_flag(s.fingerprint_label, LV_OBJ_FLAG_HIDDEN);
  } else {
    lv_obj_add_flag(s.fingerprint_label, LV_OBJ_FLAG_HIDDEN);
  }
}

static void update_checksum_ui(void) {
  if (!s.load_btn || !s.load_label)
    return;

  bool valid = is_checksum_valid();

  if (valid) {
    lv_obj_clear_state(s.load_btn, LV_STATE_DISABLED);
    lv_obj_set_style_text_color(s.load_label, primary_color(), 0);
  } else {
    lv_obj_add_state(s.load_btn, LV_STATE_DISABLED);
    lv_obj_set_style_text_color(s.load_label, disabled_color(), 0);
  }

  if (s.total_words > 0 && s.word_labels[s.total_words - 1]) {
    bool changed = strcmp(s.entered_words[s.total_words - 1],
                          s.original_words[s.total_words - 1]) != 0;
    lv_color_t color = !valid    ? error_color()
                       : changed ? highlight_color()
                                 : primary_color();
    lv_obj_set_style_text_color(s.word_labels[s.total_words - 1], color, 0);
  }

  update_fingerprint_display();
}

/* Checksum-constrain last-word editing whenever the list is
 * otherwise complete and valid: 12/24-word counts (the last-word
 * filter's supported counts - for other counts it would return no
 * valid letters at all and dead-end the keyboard) with every
 * earlier word a valid BIP39 word.  This applies regardless of how
 * the list was loaded (new/generated or restored): offering plain
 * prefix matches for the last word lets the user pick e.g. "arch"
 * whose acceptance then invalidates the checksum, which reads as
 * the keyboard offering an invalid choice.  With the constraint,
 * any accepted last word keeps the seed valid. */
static bool checksum_constrained(void) {
  if (s.total_words != 12 && s.total_words != 24)
    return false;
  for (int i = 0; i + 1 < s.total_words; i++)
    if (!s.entered_words[i][0] ||
        bip39_filter_get_word_index(s.entered_words[i]) < 0)
      return false;
  return true;
}

static bool editing_checksum_word(void) {
  return checksum_constrained() &&
         s.editing_word_index == s.total_words - 1;
}

static void filter_words_by_prefix(void) {
  if (editing_checksum_word()) {
    s.filtered_count = bip39_filter_last_word_by_prefix(
        s.entered_words, s.total_words, s.current_prefix, s.prefix_len,
        s.filtered_words, BIP39_MAX_FILTERED_WORDS);
  } else {
    s.filtered_count =
        bip39_filter_by_prefix(s.current_prefix, s.prefix_len, s.filtered_words,
                               BIP39_MAX_FILTERED_WORDS);
  }
}

static void parse_mnemonic(const char *mnemonic) {
  s.total_words = 0;
  s.fingerprint_cached = false;
  secure_memzero(s.entered_words, sizeof(s.entered_words));
  secure_memzero(s.original_words, sizeof(s.original_words));

  if (!mnemonic || !*mnemonic)
    return;

  char mnemonic_copy[MAX_MNEMONIC_LEN];
  strncpy(mnemonic_copy, mnemonic, sizeof(mnemonic_copy) - 1);
  mnemonic_copy[sizeof(mnemonic_copy) - 1] = '\0';

  char *token = strtok(mnemonic_copy, " ");
  while (token && s.total_words < 24) {
    strncpy(s.entered_words[s.total_words], token,
            sizeof(s.entered_words[0]) - 1);
    s.entered_words[s.total_words][sizeof(s.entered_words[0]) - 1] = '\0';
    strncpy(s.original_words[s.total_words], token,
            sizeof(s.original_words[0]) - 1);
    s.original_words[s.total_words][sizeof(s.original_words[0]) - 1] = '\0';
    s.total_words++;
    token = strtok(NULL, " ");
  }
  secure_memzero(mnemonic_copy, sizeof(mnemonic_copy));
}

static void cleanup_editing_ui(void) {
  if (s.entered_panel) {
    lv_obj_del(s.entered_panel);
    s.entered_panel = NULL;
  }
  if (s.current_menu) {
    ui_menu_destroy(s.current_menu);
    s.current_menu = NULL;
  }
  if (s.keyboard) {
    ui_keyboard_destroy(s.keyboard);
    s.keyboard = NULL;
  }
  if (s.keyboard_back_btn) {
    lv_obj_del(s.keyboard_back_btn);
    s.keyboard_back_btn = NULL;
  }
}

static void update_word_label(int index) {
  if (index < 0 || index >= s.total_words || !s.word_labels[index])
    return;

  char text[32];
  snprintf(text, sizeof(text), "%2d. %s", index + 1, s.entered_words[index]);
  lv_label_set_text(s.word_labels[index], text);
  secure_memzero(text, sizeof(text));

  bool changed = strcmp(s.entered_words[index], s.original_words[index]) != 0;
  lv_obj_set_style_text_color(s.word_labels[index],
                              changed ? highlight_color() : primary_color(), 0);
}

static void show_word_grid(void) {
  ui_show(s.word_grid_container);
  ui_show(s.grid_back_btn);
  if (!s.display_only) {
    ui_show(s.load_btn);
    ui_show(s.edit_btn);
  }
  ui_show(s.header_container);
  /* Always refresh: load-button state, last-word colour and the
   * fingerprint must reflect deletes/inserts done in the keyboard
   * (previously skipped in new-mnemonic mode, leaving Load enabled
   * with an empty word). */
  update_checksum_ui();
}

static void hide_word_grid(void) {
  ui_hide(s.word_grid_container);
  ui_hide(s.grid_back_btn);
  ui_hide(s.header_container);
  ui_hide(s.load_btn);
  ui_hide(s.edit_btn);
}

static void return_to_word_grid(void) {
  cleanup_editing_ui();
  s.editing_word_index = -1;
  s.prefix_len = 0;
  secure_memzero(s.current_prefix, sizeof(s.current_prefix));
  s.current_mode = MODE_WORD_GRID;

  if (s.total_words != s.grid_total_words) {
    if (s.word_grid_container) {
      lv_obj_del(s.word_grid_container);
      s.word_grid_container = NULL;
    }
    secure_memzero(s.word_labels, sizeof(s.word_labels));
    create_word_grid();
    s.grid_total_words = s.total_words;
    for (int i = 0; i < s.total_words; i++)
      update_word_label(i);
  }
  show_word_grid();
}

static void word_clicked_cb(lv_event_t *e) {
  if (s.display_only)
    return;
  int index = (int)(intptr_t)lv_event_get_user_data(e);
  if (index < 0 || index >= s.total_words)
    return;

  s.editing_word_index = index;
  s.last_edited_index = index;
  bip39_filter_clear_last_word_cache();
  // Load the existing word into the edit line (like tapping it in
  // the entered panel): OK/back returns unchanged, a hint pick
  // replaces it.
  hide_word_grid();
  show_keyboard_for_word(index, true);
}

static void update_keyboard_state(void) {
  if (!s.keyboard)
    return;

  bool checksum_word = editing_checksum_word();
  char title[48];
  snprintf(title, sizeof(title), "Word %d/%d%s %s",
           s.editing_word_index + 1, s.total_words,
           checksum_word ? " (chk)" : "",
           is_checksum_valid() ? LV_SYMBOL_OK : LV_SYMBOL_CLOSE);
  ui_keyboard_set_title(s.keyboard, title);
  ui_keyboard_set_input_text(s.keyboard, s.current_prefix);

  uint32_t valid_letters;
  int match_count;
  if (checksum_word) {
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
                              s.prefix_len > 0);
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

static void keyboard_back_btn_cb(lv_event_t *e) {
  (void)e;
  return_to_word_grid();
}

/* ---------- Entered-words panel (above the edit line) ---------- */

static void entered_chip_clicked_cb(lv_event_t *e) {
  /* The release after a long-press can deliver a click on the
   * recreated chip under the finger (the delete handler rebuilds
   * the panel, resetting LVGL's press tracking); swallow it so a
   * delete never turns into an unwanted jump.  Cleared on the
   * next press, so genuine taps are unaffected. */
  if (s.chip_long_press_done) {
    s.chip_long_press_done = false;
    return;
  }
  /* No insert-on-second-tap in the editor: the selected chip staying
   * tap-active after a delete-last-clear made accidental inserts
   * (list growing 12 -> 13) too easy.  Insert remains available
   * during manual entry, where a forgotten word is the use case. */
  jump_to_word((int)(intptr_t)lv_event_get_user_data(e));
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

  for (int i = 0; i < s.total_words; i++) {
    lv_obj_t *btn = lv_btn_create(s.entered_panel);
    lv_obj_set_height(btn, theme_chip_height());
    theme_apply_touch_button(btn, false);
    lv_obj_set_style_pad_all(btn, 0, 0);
    lv_obj_set_style_border_width(btn, 0, 0);
    bool highlighted = i == s.editing_word_index;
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

/* ---------- Editing words from the panel ---------- */

/* Tap an entered word: bring it into the edit line and make it the
 * editing target.  The stored word is untouched until apply. */
static void jump_to_word(int index) {
  if (index < 0 || index >= s.total_words ||
      index == s.editing_word_index)
    return;

  s.editing_word_index = index;
  s.last_edited_index = index;
  snprintf(s.edit_original, sizeof(s.edit_original), "%s",
           s.entered_words[index]);
  bip39_filter_clear_last_word_cache();
  strncpy(s.current_prefix, s.entered_words[index], BIP39_MAX_PREFIX_LEN);
  s.current_prefix[BIP39_MAX_PREFIX_LEN] = '\0';
  s.prefix_len = (int)strlen(s.current_prefix);
  update_keyboard_state();
}

/* Cancel: discard the in-progress edit (the stored word still
 * holds the original) and return to the grid. */
static void cancel_edit(void) { return_to_word_grid(); }

/* Delete: remove the edited word from the list; later words
 * shift up and the list shrinks by one (no placeholder).  Editing
 * stays on the same index (now holding the former next word) with
 * a cleared edit line; the grid rebuilds on return. */
static void delete_current_word(void) {
  int idx = s.editing_word_index;
  if (idx < 0 || idx >= s.total_words)
    return;

  /* Deleting the last word clears its slot instead of shrinking
   * the list: the count stays valid and the user immediately
   * retypes the last word (with checksum candidates in new-mnemonic
   * mode).  Shrinking here would park editing on the before-last
   * word with an invalid count and no way forward. */
  if (idx == s.total_words - 1) {
    secure_memzero(s.entered_words[idx], sizeof(s.entered_words[0]));
    s.fingerprint_cached = false;
    update_word_label(idx);
    s.last_edited_index = idx;
    secure_memzero(s.edit_original, sizeof(s.edit_original));
    bip39_filter_clear_last_word_cache();
    secure_memzero(s.current_prefix, sizeof(s.current_prefix));
    s.prefix_len = 0;
    update_keyboard_state();
    return;
  }

  if (s.total_words <= 1)
    return;

  for (int i = idx; i + 1 < s.total_words; i++)
    snprintf(s.entered_words[i], sizeof(s.entered_words[0]), "%s",
             s.entered_words[i + 1]);
  s.total_words--;
  secure_memzero(s.entered_words[s.total_words],
                 sizeof(s.entered_words[0]));
  s.fingerprint_cached = false;
  for (int i = 0; i < s.total_words; i++)
    update_word_label(i);

  if (idx >= s.total_words)
    idx = s.total_words - 1;
  s.editing_word_index = idx;
  s.last_edited_index = idx;
  snprintf(s.edit_original, sizeof(s.edit_original), "%s",
           s.entered_words[idx]);
  bip39_filter_clear_last_word_cache();
  secure_memzero(s.current_prefix, sizeof(s.current_prefix));
  s.prefix_len = 0;
  update_keyboard_state();
}

static void show_keyboard_for_word(int index, bool load_word) {
  cleanup_editing_ui();
  s.current_mode = MODE_KEYBOARD_INPUT;
  bip39_filter_clear_last_word_cache();
  if (load_word) {
    strncpy(s.current_prefix, s.entered_words[index], BIP39_MAX_PREFIX_LEN);
    s.current_prefix[BIP39_MAX_PREFIX_LEN] = '\0';
    s.prefix_len = (int)strlen(s.current_prefix);
  } else {
    secure_memzero(s.current_prefix, sizeof(s.current_prefix));
    s.prefix_len = 0;
  }

  char title[32];
  snprintf(title, sizeof(title), "Word %d/%d", index + 1, s.total_words);

  s.keyboard = ui_keyboard_create(s.screen, title, keyboard_callback);
  if (!s.keyboard) {
    return_to_word_grid();
    return;
  }
  ui_keyboard_set_suggestion_cb(s.keyboard, suggestion_cb);
  snprintf(s.edit_original, sizeof(s.edit_original), "%s",
           s.entered_words[index]);

  s.keyboard_back_btn = ui_create_back_button(s.screen, keyboard_back_btn_cb);

  create_entered_panel();

  update_keyboard_state();
  ui_keyboard_show(s.keyboard);
}

/* A candidate tap (or OK on an unambiguous prefix) sets the word
 * immediately and returns to the grid -- no confirmation dialog:
 * the word stays visible/editable in the grid, which is the review
 * surface. */
static void apply_edited_word(const char *word) {
  if (!word || s.editing_word_index < 0 ||
      s.editing_word_index >= s.total_words)
    return;

  s.last_edited_index = s.editing_word_index;
  snprintf(s.entered_words[s.editing_word_index], sizeof(s.entered_words[0]),
           "%s", word);
  s.fingerprint_cached = false;
  update_word_label(s.editing_word_index);

  if (s.is_new_mnemonic || checksum_constrained()) {
    // Auto-update last word if a different word was edited
    if (s.editing_word_index != s.total_words - 1) {
      if (recalculate_last_word()) {
        update_word_label(s.total_words - 1);
      }
    }
  } else {
    update_checksum_ui();
  }

  return_to_word_grid();
}

static void suggestion_cb(const char *word) { apply_edited_word(word); }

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
    }
  } else if (key == UI_KB_OK) {
    /* Enabled only on an unambiguous prefix (see
     * update_keyboard_state). */
    filter_words_by_prefix();
    if (s.filtered_count == 1)
      apply_edited_word(s.filtered_words[0]);
  }
}

static void back_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (confirmed && s.return_callback)
    s.return_callback();
}

static void back_btn_cb(lv_event_t *e) {
  (void)e;
  if (s.display_only) {
    /* Nothing to lose in display mode: no confirmation needed. */
    if (s.return_callback)
      s.return_callback();
    return;
  }
  dialog_show_confirm("Are you sure?", back_confirm_cb, NULL,
                      DIALOG_STYLE_OVERLAY);
}

static void return_from_key_confirmation_cb(void) {
  key_confirmation_page_destroy();
  mnemonic_editor_page_show();
}

static void edit_btn_cb(lv_event_t *e) {
  (void)e;
  if (s.display_only)
    return;
  int index = s.last_edited_index;
  if (index < 0 || index >= s.total_words)
    index = 0;
  if (s.total_words <= 0)
    return;

  s.editing_word_index = index;
  hide_word_grid();
  show_keyboard_for_word(index, true);
}

static void load_btn_cb(lv_event_t *e) {
  (void)e;
  if (s.display_only)
    return;

  char mnemonic[MAX_MNEMONIC_LEN];
  mnemonic[0] = '\0';

  for (int i = 0; i < s.total_words; i++) {
    if (i > 0)
      strncat(mnemonic, " ", sizeof(mnemonic) - strlen(mnemonic) - 1);
    strncat(mnemonic, s.entered_words[i],
            sizeof(mnemonic) - strlen(mnemonic) - 1);
  }

  if (kern_bip39_mnemonic_validate(NULL, mnemonic) != WALLY_OK) {
    secure_memzero(mnemonic, sizeof(mnemonic));
    dialog_show_error_timeout("Invalid mnemonic", NULL, 0);
    return;
  }

  mnemonic_editor_page_hide();
  key_confirmation_page_create(lv_screen_active(),
                               return_from_key_confirmation_cb,
                               s.success_callback, mnemonic, strlen(mnemonic));
  key_confirmation_page_show();
  secure_memzero(mnemonic, sizeof(mnemonic));
}

static lv_obj_t *create_column(lv_obj_t *parent, int x, int width, int height) {
  lv_obj_t *col = lv_obj_create(parent);
  lv_obj_set_pos(col, x, 0);
  lv_obj_set_size(col, width, height);
  lv_obj_set_style_bg_opa(col, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(col, 0, 0);
  lv_obj_set_style_pad_all(col, 0, 0);
  lv_obj_set_style_pad_row(col, 0, 0);
  lv_obj_set_style_pad_column(col, 0, 0);
  lv_obj_set_style_radius(col, 0, 0);
  lv_obj_set_flex_flow(col, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(col, LV_FLEX_ALIGN_SPACE_BETWEEN, LV_FLEX_ALIGN_START,
                        LV_FLEX_ALIGN_START);
  lv_obj_clear_flag(col, LV_OBJ_FLAG_SCROLLABLE);
  return col;
}

static lv_obj_t *create_word_button(lv_obj_t *parent, int index, int height,
                                    lv_color_t bg) {
  char text[32];
  snprintf(text, sizeof(text), "%2d. %s", index + 1, s.entered_words[index]);

  lv_obj_t *btn = lv_btn_create(parent);
  lv_obj_set_size(btn, LV_PCT(100), height);
  theme_apply_touch_button(btn, false);
  lv_obj_set_style_radius(btn, 0, LV_STATE_DEFAULT);
  lv_obj_set_style_bg_color(btn, bg, LV_STATE_DEFAULT);
  lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, LV_STATE_DEFAULT);
  lv_obj_add_event_cb(btn, word_clicked_cb, LV_EVENT_CLICKED,
                      (void *)(intptr_t)index);

  lv_obj_t *label = lv_label_create(btn);
  lv_label_set_text(label, text);
  secure_memzero(text, sizeof(text));
  lv_obj_align(label, LV_ALIGN_LEFT_MID, -10, 0);
  lv_obj_set_style_text_font(label, theme_font_small(), 0);
  lv_obj_set_style_text_color(label, primary_color(), 0);

  s.word_labels[index] = label;
  return btn;
}

static void create_word_grid(void) {
  int screen_width = theme_screen_width();
  int screen_height = theme_screen_height();
  int margin_h = theme_small_padding();
  // Clear the corner back button on top and the load button at the bottom,
  // both sized proportionally to the screen, leaving a small gap each side.
  int top_offset = theme_corner_button_height() + 2 * theme_small_padding() +
                   lv_font_get_line_height(theme_font_small()) +
                   theme_small_padding();
  int bottom_offset = theme_min_touch_size() + theme_default_padding();
  int grid_width = screen_width - (2 * margin_h);
  int grid_height = screen_height - top_offset - bottom_offset;

  s.word_grid_container = lv_obj_create(s.screen);
  lv_obj_set_pos(s.word_grid_container, margin_h, top_offset);
  lv_obj_set_size(s.word_grid_container, grid_width, grid_height);
  lv_obj_set_style_bg_opa(s.word_grid_container, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(s.word_grid_container, 0, 0);
  lv_obj_set_style_pad_all(s.word_grid_container, 0, 0);
  lv_obj_set_style_radius(s.word_grid_container, 0, 0);
  lv_obj_clear_flag(s.word_grid_container, LV_OBJ_FLAG_SCROLLABLE);

  /* Adaptive columns: wide/square/landscape panels fit 3 across
   * for long mnemonics (words stay legible at medium font); narrow
   * portrait keeps 2 across (1 for short phrases).  Column-major
   * order (down, then across) preserves reading order. */
  int cols;
  if (s.total_words > 12)
    cols = screen_width >= 700 ? 3 : 2;
  else
    cols = theme_is_landscape() ? 2 : 1;

  int rows = (s.total_words + cols - 1) / cols;
  int col_width = grid_width / cols;
  int btn_height = grid_height / rows;

  for (int c = 0; c < cols; c++) {
    lv_obj_t *col = create_column(s.word_grid_container, c * col_width,
                                  col_width, grid_height);
    for (int r = 0; r < rows; r++) {
      int i = c * rows + r;
      if (i >= s.total_words)
        break;
      lv_color_t cell_bg =
          ((c + r) % 2 == 0) ? bg_color() : panel_color();
      create_word_button(col, i, btn_height, cell_bg);
    }
  }
}

static void create_ui(void) {
  /* Title over fingerprint: a side-by-side row overflows under
   * the corner back button on narrow panels when the fingerprint
   * is shown. */
  s.header_container = theme_create_flex_row(s.screen);
  lv_obj_set_flex_flow(s.header_container, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(s.header_container, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_row(s.header_container, theme_small_padding(), 0);
  lv_obj_align(s.header_container, LV_ALIGN_TOP_MID, 0,
               theme_default_padding());

  lv_obj_t *title = lv_label_create(s.header_container);
  lv_label_set_text(title, "Mnemonic");
  lv_obj_set_style_text_font(title, theme_font_large(), 0);
  lv_obj_set_style_text_color(title, accent_color(), 0);

  s.fingerprint_label = lv_label_create(s.header_container);
  lv_label_set_text(s.fingerprint_label, "");
  lv_obj_set_style_text_font(s.fingerprint_label, theme_font_small(), 0);
  lv_obj_set_style_text_color(s.fingerprint_label, highlight_color(), 0);
  lv_obj_add_flag(s.fingerprint_label, LV_OBJ_FLAG_HIDDEN);

  update_fingerprint_display();

  s.grid_back_btn = ui_create_back_button(s.screen, back_btn_cb);
  create_word_grid();

  int32_t pad = theme_default_padding();
  s.load_btn = lv_btn_create(s.screen);
  lv_obj_set_size(s.load_btn, 140, theme_min_touch_size());
  lv_obj_align(s.load_btn, LV_ALIGN_BOTTOM_RIGHT, -pad / 3, -pad / 3);
  theme_apply_touch_button(s.load_btn, true);
  lv_obj_add_event_cb(s.load_btn, load_btn_cb, LV_EVENT_CLICKED, NULL);

  s.load_label = lv_label_create(s.load_btn);
  lv_label_set_text(s.load_label, "Load");
  lv_obj_center(s.load_label);
  theme_apply_button_label(s.load_label, false);
  if (s.display_only) {
    /* Created visible by default: hide now (show_word_grid also
     * skips them in display mode). */
    lv_obj_add_flag(s.load_btn, LV_OBJ_FLAG_HIDDEN);
  }

  /* Bottom-left counterpart to Load: reopen editing at the last
   * edited word (word loaded into the edit line). */
  s.edit_btn = lv_btn_create(s.screen);
  lv_obj_set_size(s.edit_btn, 140, theme_min_touch_size());
  lv_obj_align(s.edit_btn, LV_ALIGN_BOTTOM_LEFT, pad / 3, -pad / 3);
  theme_apply_touch_button(s.edit_btn, false);
  lv_obj_add_event_cb(s.edit_btn, edit_btn_cb, LV_EVENT_CLICKED, NULL);

  s.edit_label = lv_label_create(s.edit_btn);
  lv_label_set_text(s.edit_label, "Edit");
  lv_obj_center(s.edit_label);
  theme_apply_button_label(s.edit_label, false);
  if (s.display_only)
    lv_obj_add_flag(s.edit_btn, LV_OBJ_FLAG_HIDDEN);

  if (!s.is_new_mnemonic)
    update_checksum_ui();
}

static void mnemonic_editor_create_impl(lv_obj_t *parent,
                                        void (*return_cb)(void),
                                        void (*success_cb)(void),
                                        const char *mnemonic,
                                        bool new_mnemonic, bool display_only) {
  session_cleanup_register(mnemonic_editor_page_destroy);
  if (!parent)
    return;

  secure_memzero(&s, sizeof(s));
  s.return_callback = return_cb;
  s.success_callback = success_cb;
  s.is_new_mnemonic = new_mnemonic;
  s.display_only = display_only;
  s.editing_word_index = -1;

  if (!bip39_filter_init()) {
    dialog_show_error_timeout("Failed to load wordlist", return_cb, 0);
    return;
  }

  parse_mnemonic(mnemonic);

  if (s.total_words == 0) {
    dialog_show_error_timeout("No words in mnemonic", return_cb, 0);
    return;
  }

  s.current_mode = MODE_WORD_GRID;
  s.screen = theme_create_page_container(parent);
  create_ui();
  s.grid_total_words = s.total_words;
  s.last_edited_index = s.total_words > 0 ? s.total_words - 1 : 0;
}

void mnemonic_editor_page_create(lv_obj_t *parent, void (*return_cb)(void),
                                 void (*success_cb)(void), const char *mnemonic,
                                 bool new_mnemonic) {
  mnemonic_editor_create_impl(parent, return_cb, success_cb, mnemonic,
                              new_mnemonic, false);
}

/* Display-only variant (Backup > Words): same word grid, but words
 * cannot be edited and there is no Load/Edit button. */
void mnemonic_editor_page_create_display(lv_obj_t *parent,
                                         void (*return_cb)(void),
                                         const char *mnemonic) {
  mnemonic_editor_create_impl(parent, return_cb, NULL, mnemonic, false, true);
}

void mnemonic_editor_page_show(void) {
  ui_show(s.screen);

  if (s.current_mode == MODE_WORD_GRID) {
    show_word_grid();
  } else if (s.current_mode == MODE_KEYBOARD_INPUT && s.keyboard) {
    ui_keyboard_show(s.keyboard);
  } else if (s.current_menu) {
    ui_menu_show(s.current_menu);
  }
}

void mnemonic_editor_page_hide(void) {
  ui_hide(s.screen);
  ui_keyboard_hide(s.keyboard);
  ui_menu_hide(s.current_menu);
}

void mnemonic_editor_page_destroy(void) {
  session_cleanup_unregister(mnemonic_editor_page_destroy);
  cleanup_editing_ui();

  if (s.screen)
    lv_obj_del(s.screen);

  secure_memzero(&s, sizeof(s));
  bip39_filter_clear_last_word_cache();
}

char *mnemonic_editor_get_mnemonic(void) {
  if (s.total_words == 0)
    return NULL;

  char *mnemonic = kern_secret_alloc(MAX_MNEMONIC_LEN);
  if (!mnemonic)
    return NULL;

  size_t pos = 0;
  for (int i = 0; i < s.total_words && pos < MAX_MNEMONIC_LEN - 1; i++) {
    if (i > 0 && pos < MAX_MNEMONIC_LEN - 1) {
      mnemonic[pos++] = ' ';
    }
    size_t word_len = strlen(s.entered_words[i]);
    size_t copy_len = (pos + word_len < MAX_MNEMONIC_LEN)
                          ? word_len
                          : MAX_MNEMONIC_LEN - 1 - pos;
    memcpy(mnemonic + pos, s.entered_words[i], copy_len);
    pos += copy_len;
  }
  mnemonic[pos] = '\0';

  return mnemonic;
}
