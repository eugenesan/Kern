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
  void (*return_callback)(void);
  void (*success_callback)(void);

  int total_words;
  int current_word_index;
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

/* A candidate tap (or OK on an unambiguous prefix) sets the word
 * and advances immediately -- no confirmation dialog.  Mistaps are
 * corrected with backspace (which steps back into the previous
 * word) or by editing in the mnemonic editor after entry. */
static void apply_current_word(const char *word) {
  if (!word || s.current_word_index < 0 ||
      s.current_word_index >= s.total_words)
    return;

  snprintf(s.entered_words[s.current_word_index], sizeof(s.entered_words[0]),
           "%s", word);
  s.current_word_index++;
  s.prefix_len = 0;
  secure_memzero(s.current_prefix, sizeof(s.current_prefix));
  cleanup_ui();

  if (s.current_word_index >= s.total_words) {
    finish_mnemonic();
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

static void update_keyboard_state(void) {
  if (!s.keyboard)
    return;

  char title[48];
  bool is_last_word =
      s.checksum_filter_mode && s.current_word_index == s.total_words - 1;
  if (is_last_word) {
    snprintf(title, sizeof(title), "Word %d/%d (checksum)",
             s.current_word_index + 1, s.total_words);
  } else {
    snprintf(title, sizeof(title), "Word %d/%d", s.current_word_index + 1,
             s.total_words);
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
                              s.prefix_len > 0 || s.current_word_index > 0);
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

  update_keyboard_state();
  ui_keyboard_show(s.keyboard);
}

static void on_word_count_selected(int word_count) {
  s.total_words = word_count;
  s.current_word_index = 0;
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
    } else if (s.current_word_index > 0) {
      s.current_word_index--;
      strncpy(s.current_prefix, s.entered_words[s.current_word_index],
              BIP39_MAX_PREFIX_LEN);
      s.current_prefix[BIP39_MAX_PREFIX_LEN] = '\0';
      s.prefix_len = strlen(s.current_prefix);
      secure_memzero(s.entered_words[s.current_word_index],
                     sizeof(s.entered_words[0]));
      update_keyboard_state();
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
    if (s.prefix_len > 0) {
      s.prefix_len = 0;
      secure_memzero(s.current_prefix, sizeof(s.current_prefix));
      update_keyboard_state();
    } else if (s.current_word_index > 0) {
      s.current_word_index--;
      strncpy(s.current_prefix, s.entered_words[s.current_word_index],
              BIP39_MAX_PREFIX_LEN);
      s.current_prefix[BIP39_MAX_PREFIX_LEN] = '\0';
      s.prefix_len = strlen(s.current_prefix);
      secure_memzero(s.entered_words[s.current_word_index],
                     sizeof(s.entered_words[0]));
      update_keyboard_state();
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
