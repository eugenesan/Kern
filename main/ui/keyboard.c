// UI Keyboard - QWERTY grid using lv_buttonmatrix

#include "keyboard.h"
#include "theme_widgets.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *kb_map[] = {"q",
                               "w",
                               "e",
                               "r",
                               "t",
                               "y",
                               "u",
                               "i",
                               "o",
                               "p",
                               "\n",
                               "a",
                               "s",
                               "d",
                               "f",
                               "g",
                               "h",
                               "j",
                               "k",
                               "l",
                               "\n",
                               "z",
                               "x",
                               "c",
                               "v",
                               "b",
                               "n",
                               "m",
                               LV_SYMBOL_BACKSPACE,
                               LV_SYMBOL_OK,
                               ""};

static const char btn_to_char[] = {
    'q',     'w', 'e', 'r', 't', 'y', 'u', 'i', 'o',
    'p',     'a', 's', 'd', 'f', 'g', 'h', 'j', 'k',
    'l',     'z', 'x', 'c', 'v', 'b', 'n', 'm', UI_KB_BACKSPACE,
    UI_KB_OK};

#define BTN_COUNT (sizeof(btn_to_char) / sizeof((btn_to_char)[0]))

static int get_key_index_from_btn(uint32_t btn_id) {
  if (btn_id >= BTN_COUNT)
    return -1;
  char c = btn_to_char[btn_id];
  if (c >= 'a' && c <= 'z')
    return c - 'a';
  if (c == UI_KB_BACKSPACE)
    return UI_KB_KEY_BACKSPACE;
  if (c == UI_KB_OK)
    return UI_KB_KEY_OK;
  return -1;
}

static inline char get_char_for_btn(uint32_t btn_id) {
  return (btn_id < BTN_COUNT) ? btn_to_char[btn_id] : 0;
}

static int get_btn_for_key_index(int key_index) {
  if (key_index == UI_KB_KEY_BACKSPACE)
    return 26;
  if (key_index == UI_KB_KEY_OK)
    return 27;
  if (key_index >= UI_KB_KEY_A && key_index <= UI_KB_KEY_Z) {
    char target = 'a' + key_index;
    for (size_t i = 0; i < BTN_COUNT; i++) {
      if (btn_to_char[i] == target)
        return (int)i;
    }
  }
  return -1;
}

static inline bool is_key_enabled(ui_keyboard_t *kb, int key_index) {
  return (key_index >= 0 && key_index < UI_KB_KEY_COUNT) &&
         kb->enabled_keys[key_index];
}

static void kb_event_handler(lv_event_t *e) {
  lv_event_code_t code = lv_event_get_code(e);
  lv_obj_t *btnm = lv_event_get_target(e);
  ui_keyboard_t *kb = (ui_keyboard_t *)lv_event_get_user_data(e);

  if (code == LV_EVENT_VALUE_CHANGED) {
    uint32_t btn_id = lv_buttonmatrix_get_selected_button(btnm);
    if (btn_id == LV_BUTTONMATRIX_BUTTON_NONE)
      return;

    int key_index = get_key_index_from_btn(btn_id);
    if (key_index < 0 || !is_key_enabled(kb, key_index))
      return;

    char key_char = get_char_for_btn(btn_id);
    if (kb->callback && key_char != 0)
      kb->callback(key_char);
  }
}

static void tool_btn_cb(lv_event_t *e) {
  ui_keyboard_t *kb = (ui_keyboard_t *)lv_event_get_user_data(e);
  lv_obj_t *btn = lv_event_get_target(e);
  int tool_id = (int)(intptr_t)lv_obj_get_user_data(btn);

  if (kb && kb->tool_cb)
    kb->tool_cb(tool_id);
}

ui_keyboard_t *ui_keyboard_create(lv_obj_t *parent, const char *title,
                                  ui_keyboard_callback_t callback) {
  if (!parent)
    return NULL;

  ui_keyboard_t *kb = (ui_keyboard_t *)malloc(sizeof(ui_keyboard_t));
  if (!kb)
    return NULL;
  memset(kb, 0, sizeof(ui_keyboard_t));

  kb->callback = callback;
  kb->container = parent;

  for (int i = 0; i < UI_KB_KEY_COUNT; i++) {
    kb->enabled_keys[i] = (i != UI_KB_KEY_OK);
  }

  kb->title_label = lv_label_create(parent);
  lv_label_set_text(kb->title_label, title ? title : "");
  lv_obj_set_style_text_color(kb->title_label, accent_color(), 0);
  lv_obj_set_style_text_font(kb->title_label, theme_font_large(), 0);
  lv_obj_align(kb->title_label, LV_ALIGN_TOP_MID, 0, theme_default_padding());

  kb->input_label = lv_label_create(parent);
  lv_label_set_text(kb->input_label, "_");
  lv_obj_set_style_text_color(kb->input_label, highlight_color(), 0);
  lv_obj_set_style_text_font(kb->input_label, theme_font_medium(), 0);

  /* Candidate-word strip above the keypad (hidden until
   * ui_keyboard_set_suggestions() populates it). */
  kb->suggest_row = lv_obj_create(parent);
  lv_obj_set_size(kb->suggest_row, LV_PCT(100), theme_button_height());
  lv_obj_set_flex_flow(kb->suggest_row, LV_FLEX_FLOW_ROW);
  lv_obj_set_style_pad_all(kb->suggest_row, 0, 0);
  lv_obj_set_style_pad_column(kb->suggest_row, theme_small_padding(), 0);
  lv_obj_set_style_border_width(kb->suggest_row, 0, 0);
  theme_apply_transparent_container(kb->suggest_row);
  lv_obj_add_flag(kb->suggest_row, LV_OBJ_FLAG_HIDDEN);

  /* Tool row above the suggestion strip: Cancel / Delete buttons
   * and a validity indicator.  Hidden until ui_keyboard_set_tool_cb()
   * registers a callback. */
  kb->tool_row = lv_obj_create(parent);
  lv_obj_set_size(kb->tool_row, LV_PCT(100), theme_button_height());
  lv_obj_set_flex_flow(kb->tool_row, LV_FLEX_FLOW_ROW);
  lv_obj_set_style_pad_all(kb->tool_row, 0, 0);
  lv_obj_set_style_pad_column(kb->tool_row, theme_small_padding(), 0);
  lv_obj_set_style_border_width(kb->tool_row, 0, 0);
  theme_apply_transparent_container(kb->tool_row);
  lv_obj_add_flag(kb->tool_row, LV_OBJ_FLAG_HIDDEN);

  {
    static const struct {
      const char *label;
      int tool_id;
    } tools[] = {
        {"Cancel", UI_KB_TOOL_CANCEL},
        {"Delete", UI_KB_TOOL_DELETE},
    };
    for (size_t i = 0; i < sizeof(tools) / sizeof(tools[0]); i++) {
      lv_obj_t *btn = lv_btn_create(kb->tool_row);
      lv_obj_set_height(btn, LV_PCT(100));
      theme_apply_touch_button(btn, false);
      lv_obj_set_user_data(btn, (void *)(intptr_t)tools[i].tool_id);
      lv_obj_add_event_cb(btn, tool_btn_cb, LV_EVENT_CLICKED, kb);
      lv_obj_t *label = lv_label_create(btn);
      lv_label_set_text(label, tools[i].label);
      lv_obj_set_style_text_font(label, theme_font_small(), 0);
      lv_obj_set_style_text_color(label,
                                  tools[i].tool_id == UI_KB_TOOL_DELETE
                                      ? error_color()
                                      : primary_color(),
                                  0);
      lv_obj_center(label);
    }
  }

  kb->validity_label = lv_label_create(kb->tool_row);
  lv_label_set_text(kb->validity_label, "");
  lv_obj_set_style_text_font(kb->validity_label, theme_font_small(), 0);
  lv_obj_set_style_text_color(kb->validity_label, secondary_color(), 0);
  lv_obj_set_style_text_align(kb->validity_label, LV_TEXT_ALIGN_RIGHT, 0);
  lv_obj_set_flex_grow(kb->validity_label, 1);

  kb->btnmatrix = lv_buttonmatrix_create(parent);
  lv_buttonmatrix_set_map(kb->btnmatrix, kb_map);
  /* Three rows of standard button height (see
   * theme_keyboard_height).  The reserved band also covers the
   * suggestion strip, tool row, and one line of any page-owned
   * entered-words panel above the edit line, so the keypad
   * shrinks instead of overlapping them on short displays. */
  lv_obj_set_size(
      kb->btnmatrix, LV_PCT(100),
      theme_keyboard_height(theme_corner_button_height() +
                                theme_default_padding() * 2 +
                                theme_button_height() * 2 +
                                theme_small_padding() * 2 +
                                lv_font_get_line_height(theme_font_medium()),
                            3));
  lv_obj_align(kb->btnmatrix, LV_ALIGN_BOTTOM_MID, 0, 0);
  theme_apply_btnmatrix(kb->btnmatrix);
  theme_set_btnmatrix_action(kb->btnmatrix, 26);
  theme_set_btnmatrix_action(kb->btnmatrix, 27);

  /* Bottom-up stack above the keypad: suggestion strip, tool row,
   * then the edit line (input label) directly above the tools so
   * the word being typed sits next to the keys.  Page content
   * (entered-words panel) anchors above the edit line. */
  lv_obj_align_to(kb->suggest_row, kb->btnmatrix, LV_ALIGN_OUT_TOP_MID, 0,
                  -theme_small_padding());
  lv_obj_align_to(kb->tool_row, kb->suggest_row, LV_ALIGN_OUT_TOP_MID, 0,
                  -theme_small_padding());
  lv_obj_align_to(kb->input_label, kb->tool_row, LV_ALIGN_OUT_TOP_MID, 0,
                  -theme_default_padding());

  lv_obj_add_event_cb(kb->btnmatrix, kb_event_handler, LV_EVENT_VALUE_CHANGED,
                      kb);
  lv_buttonmatrix_set_selected_button(kb->btnmatrix, 0);
  lv_buttonmatrix_set_button_ctrl(kb->btnmatrix, 27,
                                  LV_BUTTONMATRIX_CTRL_DISABLED);

  return kb;
}

void ui_keyboard_set_title(ui_keyboard_t *kb, const char *title) {
  if (kb && kb->title_label)
    lv_label_set_text(kb->title_label, title ? title : "");
}

void ui_keyboard_set_input_text(ui_keyboard_t *kb, const char *text) {
  if (!kb || !kb->input_label)
    return;
  if (text && text[0] != '\0') {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s_", text);
    lv_label_set_text(kb->input_label, buf);
  } else {
    lv_label_set_text(kb->input_label, "_");
  }
}

void ui_keyboard_set_key_enabled(ui_keyboard_t *kb, int key_index,
                                 bool enabled) {
  if (!kb || key_index < 0 || key_index >= UI_KB_KEY_COUNT)
    return;

  kb->enabled_keys[key_index] = enabled;

  if (kb->btnmatrix) {
    int btn_pos = get_btn_for_key_index(key_index);
    if (btn_pos < 0)
      return;

    if (enabled) {
      lv_buttonmatrix_clear_button_ctrl(kb->btnmatrix, (uint32_t)btn_pos,
                                        LV_BUTTONMATRIX_CTRL_DISABLED);
    } else {
      lv_buttonmatrix_set_button_ctrl(kb->btnmatrix, (uint32_t)btn_pos,
                                      LV_BUTTONMATRIX_CTRL_DISABLED);
    }
  }
}

void ui_keyboard_set_letters_enabled(ui_keyboard_t *kb, uint32_t letter_mask) {
  if (!kb)
    return;
  for (int i = 0; i < 26; i++) {
    ui_keyboard_set_key_enabled(kb, UI_KB_KEY_A + i,
                                (letter_mask & (1u << i)) != 0);
  }
}

void ui_keyboard_set_ok_enabled(ui_keyboard_t *kb, bool enabled) {
  ui_keyboard_set_key_enabled(kb, UI_KB_KEY_OK, enabled);
}

static void suggestion_chip_cb(lv_event_t *e) {
  ui_keyboard_t *kb = (ui_keyboard_t *)lv_event_get_user_data(e);
  lv_obj_t *btn = lv_event_get_target(e);
  lv_obj_t *label = btn ? lv_obj_get_child(btn, 0) : NULL;

  if (!kb || !kb->suggestion_cb || !label)
    return;
  kb->suggestion_cb(lv_label_get_text(label));
}

void ui_keyboard_set_suggestion_cb(ui_keyboard_t *kb,
                                   ui_keyboard_suggestion_cb_t callback) {
  if (!kb)
    return;
  kb->suggestion_cb = callback;
  if (!callback && kb->suggest_row)
    lv_obj_add_flag(kb->suggest_row, LV_OBJ_FLAG_HIDDEN);
}

void ui_keyboard_set_suggestions(ui_keyboard_t *kb, const char *const *words,
                                 int count) {
  if (!kb || !kb->suggest_row)
    return;

  lv_obj_t *row = kb->suggest_row;
  while (lv_obj_get_child_count(row) > 0)
    lv_obj_del(lv_obj_get_child(row, 0));

  if (!kb->suggestion_cb || !words || count <= 0) {
    lv_obj_add_flag(row, LV_OBJ_FLAG_HIDDEN);
    return;
  }
  if (count > 96)
    count = 96;

  lv_obj_set_scroll_dir(row, LV_DIR_HOR);
  lv_obj_set_scrollbar_mode(row, LV_SCROLLBAR_MODE_OFF);
  lv_obj_clear_flag(row, LV_OBJ_FLAG_HIDDEN);

  for (int i = 0; i < count; i++) {
    if (!words[i] || !words[i][0])
      continue;
    lv_obj_t *btn = lv_btn_create(row);
    lv_obj_set_height(btn, LV_PCT(100));
    theme_apply_touch_button(btn, false);
    lv_obj_add_event_cb(btn, suggestion_chip_cb, LV_EVENT_CLICKED, kb);

    lv_obj_t *label = lv_label_create(btn);
    lv_label_set_text(label, words[i]);
    lv_obj_set_style_text_font(label, theme_font_medium(), 0);
    lv_obj_set_style_text_color(label, primary_color(), 0);
    lv_obj_center(label);
  }
}

void ui_keyboard_set_tool_cb(ui_keyboard_t *kb, ui_keyboard_tool_cb_t callback) {
  if (!kb)
    return;
  kb->tool_cb = callback;
  if (!kb->tool_row)
    return;
  if (callback)
    lv_obj_clear_flag(kb->tool_row, LV_OBJ_FLAG_HIDDEN);
  else
    lv_obj_add_flag(kb->tool_row, LV_OBJ_FLAG_HIDDEN);
}

void ui_keyboard_set_validity(ui_keyboard_t *kb, const char *text,
                              lv_color_t color) {
  if (!kb || !kb->validity_label)
    return;
  lv_label_set_text(kb->validity_label, text ? text : "");
  lv_obj_set_style_text_color(kb->validity_label, color, 0);
}

lv_obj_t *ui_keyboard_get_input_obj(ui_keyboard_t *kb) {
  return kb ? kb->input_label : NULL;
}

void ui_keyboard_show(ui_keyboard_t *kb) {
  if (!kb)
    return;
  ui_show(kb->title_label);
  ui_show(kb->input_label);
  ui_show(kb->btnmatrix);
  if (kb->suggest_row && kb->suggestion_cb &&
      lv_obj_get_child_count(kb->suggest_row) > 0)
    ui_show(kb->suggest_row);
  if (kb->tool_row && kb->tool_cb)
    ui_show(kb->tool_row);
}

void ui_keyboard_hide(ui_keyboard_t *kb) {
  if (!kb)
    return;
  ui_hide(kb->title_label);
  ui_hide(kb->input_label);
  ui_hide(kb->btnmatrix);
  ui_hide(kb->suggest_row);
  ui_hide(kb->tool_row);
}

void ui_keyboard_destroy(ui_keyboard_t *kb) {
  if (!kb)
    return;
  if (kb->tool_row)
    lv_obj_del(kb->tool_row);
  if (kb->suggest_row)
    lv_obj_del(kb->suggest_row);
  if (kb->btnmatrix)
    lv_obj_del(kb->btnmatrix);
  if (kb->input_label)
    lv_obj_del(kb->input_label);
  if (kb->title_label)
    lv_obj_del(kb->title_label);
  free(kb);
}
