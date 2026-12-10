#include "theme.h"
#include "font_policy.h"
#include "theme_palette.h"
#include "theme_widgets.h"

// Mutable font copies with icon fallbacks
static lv_font_t font_small;
static lv_font_t font_medium;
static lv_font_t font_large;

// Cached screen dimensions and derived sizes (set once in theme_init)
static int32_t scr_w;
static int32_t scr_h;
static int32_t scr_min_dim;
static int sz_button_width;
static int sz_button_height;
static int sz_button_spacing;
static int sz_default_padding;
static int sz_min_touch;
static int sz_corner_button_width;
static int sz_corner_button_height;
static int sz_small_padding;
static int sz_logo;
static int sz_key_gap;
static int sz_chip_height;
static int sz_slider_height;
static int sz_slider_knob_pad;

typedef struct {
  const lv_font_t *text;
  const lv_font_t *icon;
} theme_font_pair_t;

// Icon font includes and font_pair_for_size() are generated from the
// tools/bake_icons.py SIZES list. Retune fonts via tools/derive_font_sizes.py,
// never here.
#include "assets/icons_fonts.h"

/* Smallest enabled baked size strictly above px, or px itself when
 * none is enabled.  Boards compile in only their small/medium fonts,
 * and font_pair_for_size() falls back to the smallest enabled font
 * for a missing size -- so probing arithmetic "next baked size"
 * would silently shrink text on pruned boards.  The guards mirror
 * font_pair_for_size()'s per-size conditions exactly. */
static uint16_t next_enabled_font_size(uint16_t px) {
#if LV_FONT_MONTSERRAT_16 && (!defined(ICONS_16) || ICONS_16)
  if (16 > px)
    return 16;
#endif
#if LV_FONT_MONTSERRAT_22 && (!defined(ICONS_22) || ICONS_22)
  if (22 > px)
    return 22;
#endif
#if LV_FONT_MONTSERRAT_24 && (!defined(ICONS_24) || ICONS_24)
  if (24 > px)
    return 24;
#endif
#if LV_FONT_MONTSERRAT_28 && (!defined(ICONS_28) || ICONS_28)
  if (28 > px)
    return 28;
#endif
#if LV_FONT_MONTSERRAT_30 && (!defined(ICONS_30) || ICONS_30)
  if (30 > px)
    return 30;
#endif
#if LV_FONT_MONTSERRAT_32 && (!defined(ICONS_32) || ICONS_32)
  if (32 > px)
    return 32;
#endif
#if LV_FONT_MONTSERRAT_34 && (!defined(ICONS_34) || ICONS_34)
  if (34 > px)
    return 34;
#endif
#if LV_FONT_MONTSERRAT_40 && (!defined(ICONS_40) || ICONS_40)
  if (40 > px)
    return 40;
#endif
#if LV_FONT_MONTSERRAT_48 && (!defined(ICONS_48) || ICONS_48)
  if (48 > px)
    return 48;
#endif
  return px;
}

void theme_init(void) {
  scr_w = lv_disp_get_hor_res(NULL);
  scr_h = lv_disp_get_ver_res(NULL);
  scr_min_dim = scr_w < scr_h ? scr_w : scr_h;

  // All sizes scale with min_dim, the shorter axis: in portrait it is the width
  // (so portrait boards keep their sizes), while on landscape it caps paddings
  // and controls to the short side rather than letting the wide axis bloat
  // them.
  sz_button_width = scr_min_dim * 5 / 24;    // 150
  sz_button_height = scr_min_dim * 5 / 36;   // 100
  sz_button_spacing = scr_min_dim / 36;      //  20
  sz_default_padding = scr_min_dim / 24;     //  30
  sz_min_touch = scr_min_dim / 8;            //  90
  sz_corner_button_width = scr_min_dim / 6;  // 120
  sz_corner_button_height = scr_min_dim / 8; //  90
  sz_small_padding = scr_min_dim / 72;       //  10
  sz_logo = scr_min_dim * 5 / 18;            // 200
  sz_key_gap = scr_min_dim / 120;            //   6
  sz_slider_height = scr_min_dim / 36;       //  20
  // Grows the knob to min_touch: track + 2 * pad == sz_min_touch
  sz_slider_knob_pad = (sz_min_touch - sz_slider_height) / 2; // 35

  ui_font_policy_t policy = ui_font_policy_for_display(scr_w, scr_h);
  uint16_t small_px = policy.small_px;
  uint16_t medium_px = policy.medium_px;

  /* Displays larger than every policy board (min_dim > 720, e.g.
   * Nexus 5 at 1080) otherwise fall into the catch-all band while
   * the min_dim-scaled controls keep growing, so text ends up
   * proportionally far smaller than on the policy boards.  Bump one
   * enabled baked size up on such displays; policy boards are
   * unaffected. */
  if (scr_min_dim > 720) {
    small_px = next_enabled_font_size(small_px);
    medium_px = next_enabled_font_size(medium_px);
  }

  theme_font_pair_t small = font_pair_for_size(small_px);
  theme_font_pair_t medium = font_pair_for_size(medium_px);

  font_small = *small.text;
  font_small.fallback = small.icon;

  font_medium = *medium.text;
  font_medium.fallback = medium.icon;

  sz_chip_height = (int)lv_font_get_line_height(&font_small) + 2 * sz_key_gap;

  /* Large = smallest enabled baked size above this board's medium
   * (== medium when none is enabled), so the enlargement ratio holds
   * on small panels too without ever selecting a pruned size. */
  uint16_t large_px = next_enabled_font_size(medium_px);
  theme_font_pair_t large = font_pair_for_size(large_px);
  font_large = *large.text;
  font_large.fallback = large.icon;

  theme_widgets_init();
}

lv_color_t bg_color(void) { return COLOR_BG; }

lv_color_t primary_color(void) { return COLOR_WHITE; }

lv_color_t secondary_color(void) { return COLOR_GRAY; }

lv_color_t highlight_color(void) { return COLOR_ORANGE; }

lv_color_t disabled_color(void) { return COLOR_SURFACE; }

lv_color_t panel_color(void) { return COLOR_PANEL; }

lv_color_t error_color(void) { return COLOR_RED; }

// Action-choice colors: green encourages a choice, red discourages it. The
// label ("Yes"/"No") is independent of which choice is encouraged — e.g. a
// danger dialog encourages "No" and discourages "Yes".
lv_color_t encourage_color(void) { return COLOR_GREEN; }

lv_color_t discourage_color(void) { return COLOR_RED; }

// State/value color: green for a good value (battery level, password strength,
// change outputs, etc.).
lv_color_t good_color(void) { return COLOR_GREEN; }

lv_color_t accent_color(void) { return COLOR_CYAN; }

// Theme fonts
const lv_font_t *theme_font_small(void) { return &font_small; }

const lv_font_t *theme_font_medium(void) { return &font_medium; }

const lv_font_t *theme_font_large(void) { return &font_large; }

int32_t theme_keyboard_height(int32_t top_y, int min_rows) {
  /* Rows of standard button height: key size follows the theme
   * metrics (min_dim-scaled), not a fraction of screen height, so
   * tall portrait panels don't get enormous keys and short
   * landscape panels don't get squeezed.  Shrunk only when the
   * rows would not fit below `top_y`. */
  int32_t avail = scr_h - top_y;
  int32_t desired = theme_button_height() * (min_rows > 0 ? min_rows : 1);

  if (avail >= 0 && desired > avail)
    desired = avail;
  return desired;
}

int theme_screen_width(void) { return scr_w; }
int theme_screen_height(void) { return scr_h; }
int theme_min_dim(void) { return scr_min_dim; }
bool theme_is_landscape(void) { return scr_w >= scr_h; }
bool theme_is_compact_display(void) { return scr_min_dim < 480 || scr_h < 600; }

int theme_button_width(void) { return sz_button_width; }
int theme_button_height(void) { return sz_button_height; }
int theme_button_spacing(void) { return sz_button_spacing; }
int theme_default_padding(void) { return sz_default_padding; }
int theme_min_touch_size(void) { return sz_min_touch; }
int theme_corner_button_width(void) { return sz_corner_button_width; }
int theme_corner_button_height(void) { return sz_corner_button_height; }
int theme_small_padding(void) { return sz_small_padding; }
int theme_logo_size(void) { return sz_logo; }
int theme_key_gap(void) { return sz_key_gap; }
int theme_chip_height(void) { return sz_chip_height; }
int theme_slider_height(void) { return sz_slider_height; }
int theme_slider_knob_pad(void) { return sz_slider_knob_pad; }
