#ifndef THEME_H
#define THEME_H

#include <lvgl.h>
#include <stdbool.h>

void theme_init(void);
lv_color_t bg_color(void);
lv_color_t primary_color(void);
lv_color_t secondary_color(void);
lv_color_t highlight_color(void);
lv_color_t disabled_color(void);
lv_color_t panel_color(void);
lv_color_t error_color(void);
// Action-choice colors (encourage = green, discourage = red), independent of
// the button's "Yes"/"No" label.
lv_color_t encourage_color(void);
lv_color_t discourage_color(void);
// State/value color (good = green) for indicators like battery level or
// password strength.
lv_color_t good_color(void);
lv_color_t accent_color(void);

// Theme fonts
const lv_font_t *theme_font_small(void);
const lv_font_t *theme_font_medium(void);
/* Largest text size (Montserrat 48), for security-critical copy the
 * user must read accurately at arm's length: seed words, PIN tip. */
const lv_font_t *theme_font_large(void);

/* Keyboard height for `min_rows` rows below a reserved header band
 * at `top_y`: rows of standard button height (theme metrics, scaled
 * by min_dim like every other control), shrunk only when they would
 * not fit in the space below `top_y`.  Screen-fraction sizing made
 * keys enormous on tall portrait panels and squeezed them on short
 * landscape ones; row sizing keeps key height identical to buttons
 * everywhere.  Single source for every keyboard surface. */
int32_t theme_keyboard_height(int32_t top_y, int min_rows);

// Screen dimensions (cached, never changes at runtime)
int theme_screen_width(void);
int theme_screen_height(void);
// Smaller of width/height — use as the sizing reference for content that must
// fit both directions (logos, QR codes) so landscape displays don't overflow.
int theme_min_dim(void);
// True when the display is wider than tall.
bool theme_is_landscape(void);
// True on compact displays (e.g. 320x480) where vertical height cannot fit an
// auxiliary reveal band above the full keyboard simultaneously.
bool theme_is_compact_display(void);

// Theme sizing constants, all proportional to min_dim (the shorter screen
// axis) so they stay compact and tappable in either orientation.
int theme_button_width(void);
int theme_button_height(void);
int theme_button_spacing(void);
int theme_default_padding(void);
int theme_min_touch_size(void);
int theme_corner_button_width(void);
int theme_corner_button_height(void);
int theme_small_padding(void);
int theme_logo_size(void);
int theme_key_gap(void);
/* Minimal chip height for word chips in hint/entered lists: small
 * font line + key-gap padding top/bottom.  Small font (one step
 * below keyboard text) so 24 words fit 4-per-line even on the
 * smallest panels; tight margins save the remaining space. */
int theme_chip_height(void);
int theme_slider_height(void);
// Knob padding that grows the knob to min_touch size; also the knob's
// overhang past the track, so use it as vertical clearance around sliders.
int theme_slider_knob_pad(void);

// Widget builders (theme_create_*/theme_apply_*) live in theme_widgets.h.

#endif // THEME_H
