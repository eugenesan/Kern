/*
 * UI Keyboard Component
 * A grid-based keyboard using lv_buttonmatrix for letter input
 * with support for enabling/disabling individual keys
 */

#ifndef KEYBOARD_H
#define KEYBOARD_H

#include <lvgl.h>
#include <stdbool.h>

// Keyboard key indices (for enable/disable)
#define UI_KB_KEY_A 0
#define UI_KB_KEY_B 1
#define UI_KB_KEY_C 2
#define UI_KB_KEY_D 3
#define UI_KB_KEY_E 4
#define UI_KB_KEY_F 5
#define UI_KB_KEY_G 6
#define UI_KB_KEY_H 7
#define UI_KB_KEY_I 8
#define UI_KB_KEY_J 9
#define UI_KB_KEY_K 10
#define UI_KB_KEY_L 11
#define UI_KB_KEY_M 12
#define UI_KB_KEY_N 13
#define UI_KB_KEY_O 14
#define UI_KB_KEY_P 15
#define UI_KB_KEY_Q 16
#define UI_KB_KEY_R 17
#define UI_KB_KEY_S 18
#define UI_KB_KEY_T 19
#define UI_KB_KEY_U 20
#define UI_KB_KEY_V 21
#define UI_KB_KEY_W 22
#define UI_KB_KEY_X 23
#define UI_KB_KEY_Y 24
#define UI_KB_KEY_Z 25
#define UI_KB_KEY_BACKSPACE 26
#define UI_KB_KEY_OK 27
#define UI_KB_KEY_COUNT 28

// Special key values returned by callbacks
#define UI_KB_BACKSPACE '\b'
#define UI_KB_OK '\n'

// Callback function type for key presses
// Returns the character pressed ('a'-'z', UI_KB_BACKSPACE, or UI_KB_OK)
typedef void (*ui_keyboard_callback_t)(char key);

// Callback for suggestion-chip taps (candidate words for the
// current prefix, e.g. BIP39 completions).
typedef void (*ui_keyboard_suggestion_cb_t)(const char *word);

// Tool-row action ids (ui_keyboard_set_tool_cb).
#define UI_KB_TOOL_CANCEL 1
#define UI_KB_TOOL_DELETE 2

// Callback for tool-row button taps (Cancel / Delete).
typedef void (*ui_keyboard_tool_cb_t)(int tool_id);

// Keyboard structure
typedef struct {
  lv_obj_t *container;
  lv_obj_t *btnmatrix;
  lv_obj_t *title_label;
  lv_obj_t *input_label;
  lv_obj_t *suggest_row;
  lv_obj_t *tool_row;
  lv_obj_t *validity_label;
  ui_keyboard_callback_t callback;
  ui_keyboard_suggestion_cb_t suggestion_cb;
  ui_keyboard_tool_cb_t tool_cb;
  bool enabled_keys[UI_KB_KEY_COUNT]; // Revert to simple bool array
} ui_keyboard_t;

/**
 * @brief Create a keyboard
 *
 * @param parent Parent LVGL object
 * @param title Title to display above keyboard (e.g., "Word 1/12")
 * @param callback Function to call when a key is pressed
 * @return ui_keyboard_t* Pointer to created keyboard, NULL on failure
 */
ui_keyboard_t *ui_keyboard_create(lv_obj_t *parent, const char *title,
                                  ui_keyboard_callback_t callback);

/**
 * @brief Update the keyboard title
 *
 * @param kb Pointer to keyboard
 * @param title New title text
 */
void ui_keyboard_set_title(ui_keyboard_t *kb, const char *title);

/**
 * @brief Update the input display text (shows current prefix)
 *
 * @param kb Pointer to keyboard
 * @param text Text to display (current input)
 */
void ui_keyboard_set_input_text(ui_keyboard_t *kb, const char *text);

/**
 * @brief Enable or disable a specific key
 *
 * @param kb Pointer to keyboard
 * @param key_index Key index (UI_KB_KEY_A to UI_KB_KEY_OK)
 * @param enabled true to enable, false to disable
 */
void ui_keyboard_set_key_enabled(ui_keyboard_t *kb, int key_index,
                                 bool enabled);

/**
 * @brief Enable or disable all letter keys based on a bitmask
 * Bit 0 = 'a', Bit 25 = 'z'
 *
 * @param kb Pointer to keyboard
 * @param letter_mask 26-bit mask where bit N enables letter 'a'+N
 */
void ui_keyboard_set_letters_enabled(ui_keyboard_t *kb, uint32_t letter_mask);

/**
 * @brief Set the OK button visibility/enabled state
 *
 * @param kb Pointer to keyboard
 * @param enabled true to enable, false to disable
 */
void ui_keyboard_set_ok_enabled(ui_keyboard_t *kb, bool enabled);

/**
 * @brief Register the suggestion-chip tap callback (candidate words
 * shown above the keypad).  Chips are only shown while a callback
 * is registered.
 */
void ui_keyboard_set_suggestion_cb(ui_keyboard_t *kb,
                                   ui_keyboard_suggestion_cb_t callback);

/**
 * @brief Replace the candidate-word strip above the keypad.
 * Horizontal scrollable row of word chips; rebuilt on every call
 * (callers invoke it when their filtered candidate list changes).
 * At most 96 chips are created.
 */
void ui_keyboard_set_suggestions(ui_keyboard_t *kb, const char *const *words,
                                 int count);

/**
 * @brief Register the tool-row callback.  While registered the
 * keyboard shows a Cancel/Delete tool row with a validity label
 * above the suggestion strip; NULL hides the row.
 */
void ui_keyboard_set_tool_cb(ui_keyboard_t *kb, ui_keyboard_tool_cb_t callback);

/**
 * @brief Set the tool-row validity indicator text/color (e.g. seed
 * validation state).  Empty text clears the indicator.
 */
void ui_keyboard_set_validity(ui_keyboard_t *kb, const char *text,
                              lv_color_t color);

/**
 * @brief The input (edit-line) label object, for anchoring page
 * content (e.g. an entered-words panel) directly above the edit
 * line.  NULL when kb is NULL.
 */
lv_obj_t *ui_keyboard_get_input_obj(ui_keyboard_t *kb);

/**
 * @brief Show the keyboard
 *
 * @param kb Pointer to keyboard
 */
void ui_keyboard_show(ui_keyboard_t *kb);

/**
 * @brief Hide the keyboard
 *
 * @param kb Pointer to keyboard
 */
void ui_keyboard_hide(ui_keyboard_t *kb);

/**
 * @brief Destroy the keyboard and free resources
 *
 * @param kb Pointer to keyboard
 */
void ui_keyboard_destroy(ui_keyboard_t *kb);

#endif
