/*
 * The shared SeedKeeper card page.
 *
 * See seedkeeper_page.h for the shape of this module.
 */

#include "seedkeeper_page.h"

#include "../../core/crypto_utils.h"
#include "../../core/settings.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/menu.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "../../utils/worker_task.h"
#include <wally_bip39.h>
#include <esp_log.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define WORKER_STACK 12288
#define ERR_LEN 96

static lv_obj_t *sk_screen = NULL;
static ui_text_input_t pin_input = {0};
static lv_obj_t *pin_hint = NULL;
static lv_obj_t *progress_dialog = NULL;
static lv_obj_t *error_panel = NULL;
static void (*error_retry_cb)(void) = NULL;

static seedkeeper_card_t card;
/* The PIN the user typed, kept between the keyboard callback and the
 * worker step that opens the card. */
static char pin_text[SEEDKEEPER_PIN_MAX + 1];
static void (*return_callback)(void) = NULL;
static void (*opened_callback)(void) = NULL;
static void (*cleanup_callback)(void) = NULL;

static bool defer_card_open = false;
static lv_timer_t *poll_timer = NULL;
static volatile bool work_done = false;
static bool working = false;
static volatile bool cancel_requested = false;
/* Progress phases set by the worker, applied by the 100 ms poll
 * timer: 1 = preparing (field starting), 2 = tap (field polling,
 * card may be presented), 3 = detected (tag activated; the SC
 * handshake still needs the card held for ~1 s, and without this
 * cue users lift the card the moment it is found). */
static volatile int progress_phase = 0;
static lv_obj_t *progress_label = NULL;

/* The step that is running, kept so that Retry can run it again. */
static seedkeeper_op_fn last_step = NULL;
static bool last_retry_on_link_loss = false;
static void (*last_done)(void *ctx) = NULL;
static void *last_ctx = NULL;
static char last_progress[64];

static void retry_last_step(void);
static int step_open(seedkeeper_card_t *c, void *ctx, char *err,
                     size_t err_cap);
static int step_identify(seedkeeper_card_t *c, void *ctx, char *err,
                         size_t err_cap);
static void done_open(void *ctx);
static void done_identify_only(void *ctx);
static void finish_return(void);
static void show_pin_input(void);
static void pin_ready_cb(lv_event_t *e);

void seedkeeper_page_log(const char *fmt, ...) {
  va_list ap;
#if defined(ESP_PLATFORM)
  char line[192];
  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);
  ESP_LOGI("SEEDKEEPER", "%s", line);
#else
  int fd = open("/dev/kmsg", O_WRONLY);
  if (fd >= 0) {
    va_start(ap, fmt);
    vdprintf(fd, fmt, ap);
    va_end(ap);
    close(fd);
  }
#endif
}

void seedkeeper_page_describe_status(uint16_t sw, char *buf, size_t cap) {
  if (sw == 0 || sw == 0x9000) {
    /* 0x9000 here means the last APDU succeeded but a later step
     * failed without a card status (e.g. link lost mid-operation):
     * never present that as "Success". */
    snprintf(buf, cap, "Card communication failed");
    return;
  }
  seedkeeper_describe_status(sw, buf, cap);
}

/* --- the card session -------------------------------------------------- */

static int nfc_transmit(void *ctx, const uint8_t *apdu, size_t apdu_len,
                        uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                        uint8_t *sw2) {
  return kern_nfc_transceive((kern_nfc_t *)ctx, apdu, apdu_len, resp, resp_len,
                             sw1, sw2);
}

static int nfc_reactivate(void *ctx) {
  /* SC-init retries: try the light-touch reactivation first (no
   * power cycle; the field stays almost continuously on, so a held
   * card stays coupled and attempts cycle in ~1 s).  Only when the
   * chip is unconfigured or the card is gone do we stake a bounded
   * full prepare + one poll window.  Phase cues keep the user
   * holding/tapping through the retries. */
  kern_nfc_t *nfc = (kern_nfc_t *)ctx;
  int rc = kern_nfc_reactivate(nfc);

  if (rc != 0) {
    progress_phase = 1;
    rc = kern_nfc_prepare(nfc);
    if (rc == 0) {
      progress_phase = 2;
      rc = kern_nfc_wait_card_ms(nfc, 8000);
    }
  }
  if (rc == 0)
    progress_phase = 3;
  return rc;
}

static int nfc_cancelled(void *ctx) {
  (void)ctx;
  return cancel_requested ? 1 : 0;
}

#define SK_TRANSPORT                                                          \
  ((kern_seedkeeper_transport_t){.transmit = nfc_transmit,                    \
                                 .reactivate = nfc_reactivate,                \
                                 .cancelled = nfc_cancelled})

/* Runtime seen-set of card authentikey fingerprints.  Cards are
 * trusted, so this never blocks a login; it only drives the
 * words/NEW display.  Volatile on purpose: the set dies with the
 * runtime, so after a reboot every card is NEW again. */
#define SEEN_CARDS_MAX 8
static uint8_t seen_card_fps[SEEN_CARDS_MAX][32];
static size_t seen_card_count = 0;

static int card_seen_before(const uint8_t fp[32]) {
  for (size_t i = 0; i < seen_card_count; i++)
    if (memcmp(seen_card_fps[i], fp, 32) == 0)
      return 1;
  return 0;
}

static void card_remember(const uint8_t fp[32]) {
  if (card_seen_before(fp))
    return;
  if (seen_card_count < SEEN_CARDS_MAX) {
    memcpy(seen_card_fps[seen_card_count++], fp, 32);
  } else {
    /* Full: forget the oldest entry (ring). */
    memmove(seen_card_fps[0], seen_card_fps[1],
            (SEEN_CARDS_MAX - 1) * 32);
    memcpy(seen_card_fps[SEEN_CARDS_MAX - 1], fp, 32);
  }
}

/* Brings the applet up, reads status, refuses plaintext cards,
 * establishes the secure channel and records the authentikey
 * fingerprint.  No PIN is involved.  With `remember`, the
 * fingerprint also enters the runtime seen-set (standalone Identify
 * Card only): login-internal identifications must not mark the card
 * "seen", or the PIN-screen tip and the NEW flag would be consumed
 * by an login the user never consciously identified.
 * Runs on the worker task. */
static int card_identify(seedkeeper_card_t *c, char *err, size_t err_cap,
                         int remember) {
  kern_seedkeeper_card_status_t status;
  uint8_t fp[32];

  if (cancel_requested) {
    snprintf(err, err_cap, "Cancelled");
    return -1;
  }
  c->card_identified = 0;
  c->card_is_new = 0;
  memset(c->card_fp, 0, sizeof(c->card_fp));

  if (seedkeeper_refresh(&c->sk) != 0) {
    seedkeeper_page_describe_status(c->sk.last_sw, err, err_cap);
    return -1;
  }
  /* Plaintext communication is never allowed for PIN/secret work:
   * the latch is always on, whatever a previous card set. */
  seedkeeper_require_secure_channel(&c->sk, 1);
  if (seedkeeper_card_status(&c->sk, &status) != 0) {
    seedkeeper_page_describe_status(c->sk.last_sw, err, err_cap);
    return -1;
  }
  seedkeeper_page_log("kern-nexus seedkeeper: applet v%u.%u, setup=%d, sc=%d\n",
       status.applet_major, status.applet_minor, status.setup_done,
       status.needs_secure_channel);
  if (!status.setup_done) {
    snprintf(err, err_cap, "Card is not set up");
    return -1;
  }
  if (!status.needs_secure_channel) {
    snprintf(err, err_cap, "Secure-channel card required");
    return -1;
  }
  if (seedkeeper_sc_identify(&c->sk) != 0) {
    seedkeeper_page_describe_status(c->sk.last_sw, err, err_cap);
    return -1;
  }
  if (seedkeeper_authentikey_fingerprint(&c->sk, fp) != 0) {
    snprintf(err, err_cap, "Could not read card identity");
    return -1;
  }
  c->card_is_new = remember && !card_seen_before(fp);
  if (remember)
    card_remember(fp);
  memcpy(c->card_fp, fp, sizeof(c->card_fp));
  c->card_identified = 1;
  {
    char hex[17];
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
      hex[2 * i] = hexd[fp[i] >> 4];
      hex[2 * i + 1] = hexd[fp[i] & 0xF];
    }
    hex[16] = '\0';
    seedkeeper_page_log("kern-nexus seedkeeper: card identified fp %s%s\n",
                        hex, c->card_is_new ? " (new)" : "");
  }
  return 0;
}

/* Verifies the PIN on the identified session.  When the card was
 * identified, the library pins the identified fingerprint: secure
 * channel init must reproduce it before VERIFY_PIN is sent, so a
 * card swapped between identification and PIN entry is refused
 * without the PIN ever reaching it. */
static int card_login(seedkeeper_card_t *c, char *err, size_t err_cap) {
  int rc;

  if (c->card_identified)
    seedkeeper_set_expected_authentikey_fp(&c->sk, c->card_fp);
  else
    seedkeeper_set_expected_authentikey_fp(&c->sk, NULL);

  rc = seedkeeper_verify_pin(&c->sk, c->pin);
  if (rc != 0) {
    if (rc == SEEDKEEPER_ERR_AUTHFP && c->card_identified)
      snprintf(err, err_cap, "Card changed; tap it again");
    else if (rc == SEEDKEEPER_ERR_IO || c->sk.last_sw == 0)
      snprintf(err, err_cap, "Card communication failed");
    else
      seedkeeper_page_describe_status(c->sk.last_sw, err, err_cap);
    return -1;
  }
  c->logged_in = 1;
  return 0;
}

/* Power the chip and start polling BEFORE the tap prompt flips to
 * "Tap the card...": on this phone a card tapped during bring-up
 * setup (field still off, ~1-2 s) is reliably missed, and the user
 * cannot hold it through the touchscreen steps anyway.  This is
 * krux's prepare() pattern. */
static int card_wait_for_card(seedkeeper_card_t *c, char *err,
                              size_t err_cap) {
  progress_phase = 1;
  if (kern_nfc_prepare(&c->nfc) != 0) {
    snprintf(err, err_cap, "NFC device unavailable");
    return -1;
  }
  progress_phase = 2;
  if (kern_nfc_wait_card(&c->nfc) != 0) {
    seedkeeper_page_log("kern-nexus seedkeeper: no tag\n");
    snprintf(err, err_cap, "No card found");
    return -1;
  }
  progress_phase = 3;
  return 0;
}

/* Full open for callers that have no identification step: identify,
 * then verify the PIN just entered. */
static int card_open_full(seedkeeper_card_t *c, char *err, size_t err_cap) {
  if (card_identify(c, err, err_cap, 0) != 0)
    return -1;
  return card_login(c, err, err_cap);
}

int seedkeeper_card_identify(seedkeeper_card_t *c, char *err,
                             size_t err_cap) {
  if (!c) {
    snprintf(err, err_cap, "Bad argument");
    return -1;
  }
  c->logged_in = 0;

  if (card_wait_for_card(c, err, err_cap) != 0)
    return -1;
  seedkeeper_page_log("kern-nexus seedkeeper: tag active\n");
  seedkeeper_init(&c->sk,
                   SK_TRANSPORT,
                   &c->nfc);
  return card_identify(c, err, err_cap, 1);
}

int seedkeeper_card_login(seedkeeper_card_t *c, char *err, size_t err_cap) {
  if (!c) {
    snprintf(err, err_cap, "Bad argument");
    return -1;
  }
  if (!c->card_identified)
    return card_open_full(c, err, err_cap);
  return card_login(c, err, err_cap);
}

int seedkeeper_card_open(seedkeeper_card_t *c, const char *pin, char *err,
                         size_t err_cap) {
  char copy[SEEDKEEPER_PIN_MAX + 1];
  size_t len;

  if (!c || !pin) {
    snprintf(err, err_cap, "Bad argument");
    return -1;
  }
  /* The page passes c->pin back in, so copy before clearing the field. */
  len = strlen(pin);
  if (len < SEEDKEEPER_PIN_MIN || len > SEEDKEEPER_PIN_MAX) {
    snprintf(err, err_cap, "PIN must be %d to %d characters",
             SEEDKEEPER_PIN_MIN, SEEDKEEPER_PIN_MAX);
    return -1;
  }
  memcpy(copy, pin, len + 1);
  memset(c->pin, 0, sizeof(c->pin));
  memcpy(c->pin, copy, len + 1);
  secure_memzero(copy, sizeof(copy));
  c->logged_in = 0;

  /* One presentation per operation: PIN first, then a fresh
   * bring-up + identify + login below, all while the card is held.
   * No earlier identification (standalone or otherwise) is reused
   * across presentations -- the user must detach the card to work
   * the touchscreen, so any earlier SC session is dead by now. */
  c->card_identified = 0;

  if (card_wait_for_card(c, err, err_cap) != 0)
    return -1;
  seedkeeper_page_log("kern-nexus seedkeeper: tag active\n");
  seedkeeper_init(&c->sk,
                   SK_TRANSPORT,
                   &c->nfc);
  return card_open_full(c, err, err_cap);
}

int seedkeeper_card_relogin(seedkeeper_card_t *c, char *err, size_t err_cap) {
  if (!c) {
    snprintf(err, err_cap, "Bad argument");
    return -1;
  }
  seedkeeper_page_log("kern-nexus seedkeeper: link lost, re-activating\n");
  if (card_wait_for_card(c, err, err_cap) != 0)
    return -1;
  seedkeeper_init(&c->sk,
                   SK_TRANSPORT,
                   &c->nfc);
  /* The link dropped, so the secure channel is gone: fresh
   * bring-up, re-identify and login before the PIN goes out. */
  return card_open_full(c, err, err_cap);
}

int seedkeeper_card_run(seedkeeper_card_t *c, seedkeeper_op_fn op, void *ctx,
                        bool retry_on_link_loss, char *err, size_t err_cap) {
  int rc;

  if (!c || !op) {
    snprintf(err, err_cap, "Bad argument");
    return -1;
  }
  err[0] = '\0';
  rc = op(c, ctx, err, err_cap);
  if (rc == 0)
    return 0;
  /* A card status word is final; only a lost session is worth
   * retrying.  That covers a lost link (last_sw==0), a card that
   * came back without the applet selected (6E00/6D00: the command
   * went to the card manager), and PIN-required answers (9C06 /
   * 6982): the applet drops its PIN-verified state whenever the
   * session resets, so a secured command can legitimately meet
   * "PIN required" mid-operation (observed on export after list).
   * All three recover the same way: relogin re-verifies the PIN
   * (the page still holds it) and the operation reruns.  Without
   * the 9C06 case, an error-panel Retry just re-asked the export
   * on the unverified session and failed identically forever. */
  if (!retry_on_link_loss ||
      (c->sk.last_sw != 0 && c->sk.last_sw != 0x6E00 &&
       c->sk.last_sw != 0x6D00 && c->sk.last_sw != 0x9C06 &&
       c->sk.last_sw != 0x6982))
    return rc;
  /* Cancelled: do not resurrect the operation via relogin. */
  if (cancel_requested)
    return rc;
  if (seedkeeper_card_relogin(c, err, err_cap) != 0)
    return rc;
  return op(c, ctx, err, err_cap);
}

/* --- the page ---------------------------------------------------------- */

static void hide_progress(void) {
  if (progress_dialog) {
    lv_obj_del(progress_dialog);
    progress_dialog = NULL;
  }
  progress_label = NULL;
}

static void back_cb(lv_event_t *e);

static void show_progress(const char *title, const char *text) {
  hide_progress();
  progress_label = NULL;
  progress_phase = 0;
  progress_dialog =
      dialog_show_progress_ex(title, text, DIALOG_STYLE_OVERLAY, &progress_label);
  if (!progress_dialog)
    return;
  /* The overlay hides the page's back arrow; give the user a way out of a
   * blocking NFC bring-up. */
  lv_obj_t *cancel =
      theme_create_button(progress_dialog, "Cancel", true);
  if (cancel) {
    lv_obj_set_size(cancel, theme_button_width(), theme_button_height());
    lv_obj_align(cancel, LV_ALIGN_BOTTOM_MID, 0, -40);
    lv_obj_add_event_cb(cancel, back_cb, LV_EVENT_CLICKED, NULL);
  }
}

void seedkeeper_page_hide_error(void) {
  if (error_panel) {
    lv_obj_del(error_panel);
    error_panel = NULL;
  }
  error_retry_cb = NULL;
}

static void finish_return(void);

static void error_back_cb(lv_event_t *e) {
  (void)e;
  finish_return();
}

static void error_retry_event_cb(lv_event_t *e) {
  (void)e;
  void (*retry)(void) = error_retry_cb;
  seedkeeper_page_hide_error();
  if (retry)
    retry();
}

/* Errors stay on the page.  A modal dialog can outlive the page and then
 * call back into deleted LVGL objects, which freezes the UI. */
void seedkeeper_page_error(const char *text, void (*retry)(void)) {
  seedkeeper_page_hide_error();
  if (!sk_screen)
    return;
  error_retry_cb = retry;

  error_panel = lv_obj_create(sk_screen);
  lv_obj_remove_style_all(error_panel);
  lv_obj_set_size(error_panel, LV_PCT(100), LV_PCT(100));
  lv_obj_set_style_bg_color(error_panel, bg_color(), 0);
  lv_obj_set_style_bg_opa(error_panel, LV_OPA_COVER, 0);
  lv_obj_clear_flag(error_panel, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *label = lv_label_create(error_panel);
  lv_label_set_text(label, text ? text : "Card error");
  lv_label_set_long_mode(label, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(label, LV_PCT(80));
  lv_obj_set_style_text_align(label, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_style_text_font(label, theme_font_medium(), 0);
  lv_obj_set_style_text_color(label, error_color(), 0);
  lv_obj_align(label, LV_ALIGN_CENTER, 0, -80);

  lv_obj_t *row = lv_obj_create(error_panel);
  lv_obj_remove_style_all(row);
  lv_obj_set_size(row, LV_PCT(80), 90);
  lv_obj_align(row, LV_ALIGN_CENTER, 0, 100);
  lv_obj_set_flex_flow(row, LV_FLEX_FLOW_ROW);
  lv_obj_set_flex_align(row, LV_FLEX_ALIGN_SPACE_EVENLY,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_clear_flag(row, LV_OBJ_FLAG_SCROLLABLE);

  lv_obj_t *back = lv_button_create(row);
  lv_obj_set_size(back, 220, 80);
  lv_obj_add_event_cb(back, error_back_cb, LV_EVENT_CLICKED, NULL);
  lv_obj_t *back_label = lv_label_create(back);
  lv_label_set_text(back_label, "Back");
  lv_obj_center(back_label);

  if (retry) {
    lv_obj_t *again = lv_button_create(row);
    lv_obj_set_size(again, 220, 80);
    lv_obj_add_event_cb(again, error_retry_event_cb, LV_EVENT_CLICKED, NULL);
    lv_obj_t *again_label = lv_label_create(again);
    lv_label_set_text(again_label, "Retry");
    lv_obj_center(again_label);
  }
}

lv_obj_t *seedkeeper_page_text(const char *text) {
  lv_obj_t *box;
  lv_obj_t *label;

  if (!sk_screen)
    return NULL;
  /* A card can hold a long list, so the text goes into a scrollable box
   * instead of running off the screen. */
  box = lv_obj_create(sk_screen);
  lv_obj_set_size(box, LV_PCT(94), LV_PCT(80));
  lv_obj_align(box, LV_ALIGN_CENTER, 0, 20);
  lv_obj_set_style_bg_opa(box, LV_OPA_TRANSP, 0);
  lv_obj_set_style_border_width(box, 0, 0);
  lv_obj_set_style_pad_all(box, 4, 0);
  lv_obj_set_scrollbar_mode(box, LV_SCROLLBAR_MODE_AUTO);
  lv_obj_set_scroll_dir(box, LV_DIR_VER);
  lv_obj_set_flex_flow(box, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(box, LV_FLEX_ALIGN_START, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_START);

  label = lv_label_create(box);
  lv_label_set_text(label, text ? text : "");
  lv_label_set_long_mode(label, LV_LABEL_LONG_WRAP);
  lv_obj_set_width(label, LV_PCT(96));
  lv_obj_set_style_text_align(label, LV_TEXT_ALIGN_LEFT, 0);
  /* The theme's default label colour is the dim one; a result the user has
   * to read uses the normal foreground. */
  theme_apply_label(label, false);
  lv_obj_set_style_text_font(label, theme_font_medium(), 0);
  return label;
}

/* --- the worker -------------------------------------------------------- */

static char work_error[ERR_LEN];

/* Runs on the worker task; never touches LVGL. */
static void card_work(void) {
  char err[ERR_LEN] = {0};

  /* New top-level operation: clear any sticky NFC cancel left by a
   * previous one (the page flag was already reset by page_run). */
  kern_nfc_reset_cancel();
  work_error[0] = '\0';
  if (seedkeeper_card_run(&card, last_step, last_ctx, last_retry_on_link_loss,
                          err, sizeof(err)) != 0) {
    snprintf(work_error, sizeof(work_error), "%s",
             err[0] ? err : "Card error");
  }
  work_done = true;
}

static void poll_cb(lv_timer_t *timer) {
  (void)timer;
  if (!work_done) {
    if (progress_phase && progress_label) {
      const char *text =
          progress_phase == 1
              ? "Preparing NFC..."
          : progress_phase == 2
              ? "Tap the card, hold ~3 cm from the back..."
              : "Card detected - keep holding...";
      lv_label_set_text(progress_label, text);
      progress_phase = 0;
    }
    return;
  }
  worker_task_wait();
  if (poll_timer) {
    lv_timer_del(poll_timer);
    poll_timer = NULL;
  }
  hide_progress();
  working = false;

  if (cancel_requested) {
    finish_return();
    return;
  }
  if (work_error[0]) {
    char text[ERR_LEN];
    snprintf(text, sizeof(text), "%s", work_error);
    seedkeeper_page_error(text, last_step ? retry_last_step : NULL);
    return;
  }
  if (last_done)
    last_done(last_ctx);
}

static void retry_last_step(void) {
  seedkeeper_page_run(last_progress, last_step, last_retry_on_link_loss,
                       last_done, last_ctx);
}

void seedkeeper_page_run(const char *progress_text, seedkeeper_op_fn step,
                         bool retry_on_link_loss, void (*done)(void *ctx),
                         void *ctx) {
  char text[64];

  last_step = step;
  last_retry_on_link_loss = retry_on_link_loss;
  last_done = done;
  last_ctx = ctx;
  /* The retry path passes last_progress back in, so copy through a
   * scratch buffer instead of formatting onto itself. */
  snprintf(text, sizeof(text), "%s",
           progress_text ? progress_text : "SeedKeeper");
  memcpy(last_progress, text, sizeof(text));

  work_done = false;
  working = true;
  cancel_requested = false;
  show_progress("SeedKeeper", last_progress);
  if (!worker_task_start("seedkeeper", WORKER_STACK, card_work, &work_done)) {
    hide_progress();
    working = false;
    seedkeeper_page_error("Task creation failed", NULL);
    return;
  }
  poll_timer = lv_timer_create(poll_cb, 100, NULL);
}

/* --- the PIN ------------------------------------------------------------ */

static void show_pin_input(void) {
  if (!pin_input.textarea)
    ui_text_input_create(&pin_input, sk_screen, "PIN", true, pin_ready_cb);
  /* Card PINs are opaque 4..16-byte strings (Krux PIN_KEYSETS =
   * digits/letters/uppercase; the applet stores raw bytes), so the
   * PIN screen uses the standard kern text keyboard, not a numeric
   * pad.  Set explicitly on every show: the keyboard object is
   * created once and reused. */
  if (pin_input.keyboard)
    lv_keyboard_set_mode(pin_input.keyboard, LV_KEYBOARD_MODE_TEXT_LOWER);
  ui_text_input_show(&pin_input);

  /* Identification is opt-in (SeedKeeper > Identify Card) and no
   * longer runs automatically before the PIN.  The recommendation
   * stays on every PIN screen at large size: at PIN entry we
   * cannot know whether the card about to be used is the one
   * identified earlier -- a different card may have been swapped
   * in since. */
  if (sk_screen) {
    if (!pin_hint) {
      pin_hint = lv_label_create(sk_screen);
      lv_label_set_long_mode(pin_hint, LV_LABEL_LONG_WRAP);
      lv_obj_set_width(pin_hint, LV_PCT(85));
      lv_obj_align_to(pin_hint, pin_input.textarea,
                      LV_ALIGN_OUT_BOTTOM_MID, 0, 10);
      theme_apply_label(pin_hint, false);
      lv_obj_set_style_text_font(pin_hint, theme_font_large(), 0);
    }
    lv_label_set_text(pin_hint,
                      "Before using a card: SeedKeeper > Identify Card "
                      "to check its words.");
    lv_obj_clear_flag(pin_hint, LV_OBJ_FLAG_HIDDEN);
  }
}

/* Ask for the PIN again: shows the PIN field and makes the next entry
 * run the full card-open step in one fresh presentation.  Flows call
 * this after a PIN error or when the user comes back from a later
 * screen. */
void seedkeeper_page_show_pin(void) {
  defer_card_open = false;
  seedkeeper_page_hide_error();
  show_pin_input();
}

void seedkeeper_page_forget_card(void) {
  card.card_identified = 0;
  card.card_is_new = 0;
  memset(card.card_fp, 0, sizeof(card.card_fp));
}

/* Two BIP39 words from the card fingerprint: 22 bits of SHA-256(fp)
 * as two 11-bit indices, like the PIN anti-phishing words.  The
 * words identify the card to the user (checked before the PIN is
 * typed); they are not a secret and prove nothing on their own. */
static void card_words(const uint8_t fp[32], char w1[32], size_t w1_cap,
                       char w2[32], size_t w2_cap) {
  uint8_t digest[32];
  struct words *wordlist = NULL;
  const char *a = NULL, *b = NULL;
  uint32_t val;

  w1[0] = '\0';
  w2[0] = '\0';
  if (crypto_sha256(fp, 32, digest) != CRYPTO_OK)
    return;
  if (bip39_get_wordlist(NULL, &wordlist) != WALLY_OK || !wordlist) {
    secure_memzero(digest, sizeof(digest));
    return;
  }
  val = ((uint32_t)digest[0] << 16) | ((uint32_t)digest[1] << 8) | digest[2];
  a = bip39_get_word_by_index(wordlist, (val >> 11) & 0x7FF);
  b = bip39_get_word_by_index(wordlist, val & 0x7FF);
  secure_memzero(digest, sizeof(digest));
  if (a)
    snprintf(w1, w1_cap, "%s", a);
  if (b)
    snprintf(w2, w2_cap, "%s", b);
}

/* --- identification dialog --------------------------------------------- */

/* Standalone identification only (SeedKeeper > Identify Card).
 * Operations no longer identify before the PIN: they run PIN-first
 * in a single presentation (see seedkeeper_card_open). */
static void identify_only_ack_cb(void *user_data) {
  (void)user_data;
  finish_return();
}

static void pin_ready_cb(lv_event_t *e) {
  (void)e;
  const char *text = lv_textarea_get_text(pin_input.textarea);
  size_t len = text ? strlen(text) : 0;

  if (len < SEEDKEEPER_PIN_MIN || len > SEEDKEEPER_PIN_MAX) {
    seedkeeper_page_error("PIN must be 4 to 16 characters", show_pin_input);
    return;
  }
  memcpy(pin_text, text, len + 1);
  ui_secure_clear_textarea(pin_input.textarea);
  ui_text_input_hide(&pin_input);
  /* The hint lives below the textarea; hide it with the PIN field
   * or it stays drawn over whatever the flow shows next on this
   * screen (backup result text overlapped it visibly). */
  if (pin_hint)
    lv_obj_add_flag(pin_hint, LV_OBJ_FLAG_HIDDEN);

  if (defer_card_open) {
    /* Keep the PIN for the login that the flow will run when it is ready
     * to write; the card is not touched here.  The write's relogin
     * identifies and verifies the PIN in its one presentation. */
    memset(card.pin, 0, sizeof(card.pin));
    memcpy(card.pin, pin_text, len + 1);
    done_open(NULL);
    return;
  }

  seedkeeper_page_run("Preparing...", step_open, false, done_open, NULL);
}

/* Runs on the worker task. */
static int step_open(seedkeeper_card_t *c, void *ctx, char *err,
                     size_t err_cap) {
  (void)ctx;
  return seedkeeper_card_open(c, pin_text, err, err_cap);
}

/* Runs on the worker task: identify the card, no PIN involved. */
static int step_identify(seedkeeper_card_t *c, void *ctx, char *err,
                         size_t err_cap) {
  (void)ctx;
  return seedkeeper_card_identify(c, err, err_cap);
}

/* Runs on the UI thread once standalone identification succeeded:
 * always show the words -- showing them is the point of the entry --
 * and return to the hub afterwards.  No PIN is involved. */
static void done_identify_only(void *ctx) {
  (void)ctx;
  char w1[32], w2[32], hex[17], text[256];
  static const char hexd[] = "0123456789abcdef";

  if (!card.card_identified) {
    seedkeeper_page_error("Card identification failed", retry_last_step);
    return;
  }
  card_words(card.card_fp, w1, sizeof(w1), w2, sizeof(w2));
  for (int i = 0; i < 8; i++) {
    hex[2 * i] = hexd[card.card_fp[i] >> 4];
    hex[2 * i + 1] = hexd[card.card_fp[i] & 0xF];
  }
  hex[16] = '\0';
  snprintf(text, sizeof(text),
           "%s\n\n%s  %s\nCard %s\n\n"
           "Check the words match the card in your hand.",
           card.card_is_new ? "NEW CARD" : "Card", w1, w2, hex);
  dialog_show_acknowledge("SeedKeeper", text, "Done",
                          identify_only_ack_cb, NULL,
                          DIALOG_STYLE_FULLSCREEN);
}

/* Runs on the UI thread. */
static void done_open(void *ctx) {
  (void)ctx;
  if (opened_callback)
    opened_callback();
}

/* --- lifecycle ---------------------------------------------------------- */

static void finish_return(void) {
  void (*callback)(void) = return_callback;
  seedkeeper_page_destroy();
  if (callback)
    callback();
}

static void back_cb(lv_event_t *e) {
  (void)e;
  if (working) {
    cancel_requested = true;
    kern_nfc_cancel();
    show_progress("SeedKeeper", "Cancelling...");
    return;
  }
  finish_return();
}

static void page_create_inner(bool deferred, bool identify_only,
                              const char *title,
                              void (*return_cb)(void),
                              void (*opened_cb)(void)) {
  session_cleanup_register(seedkeeper_page_destroy);
  defer_card_open = deferred;
  cleanup_callback = NULL;
  return_callback = return_cb;
  opened_callback = opened_cb;

  memset(&card, 0, sizeof(card));
  card.nfc.fd = -1;
  secure_memzero(pin_text, sizeof(pin_text));
  work_done = false;
  working = false;
  cancel_requested = false;
  last_step = NULL;
  last_done = NULL;
  last_ctx = NULL;
  pin_hint = NULL;
  work_error[0] = '\0';

  sk_screen = theme_create_page_container(lv_screen_active());
  if (!sk_screen)
    return;
  theme_create_page_title(sk_screen, title ? title : "SeedKeeper");
  ui_create_back_button(sk_screen, back_cb);

  if (identify_only) {
    /* Standalone identification (SeedKeeper > Identify Card): no
     * PIN field; the words dialog returns to the hub. */
    seedkeeper_page_run("Preparing NFC...", step_identify,
                        false, done_identify_only, NULL);
  } else {
    /* PIN first, card second, in one presentation: the touchscreen
     * is on the same face as the NFC coil, so any flow that makes
     * the user release the card mid-operation (words dialog, then
     * PIN typing, then a second tap) compounds RF failures.  The
     * optional pre-check lives in Identify Card, recommended from
     * the PIN screen until a card was identified this runtime. */
    show_pin_input();
  }
}

void seedkeeper_page_create(lv_obj_t *parent, const char *title,
                            void (*return_cb)(void), void (*opened_cb)(void)) {
  (void)parent;
  page_create_inner(false, false, title, return_cb, opened_cb);
}

void seedkeeper_page_create_deferred(lv_obj_t *parent, const char *title,
                                     void (*return_cb)(void),
                                     void (*opened_cb)(void)) {
  (void)parent;
  page_create_inner(true, false, title, return_cb, opened_cb);
}

void seedkeeper_page_create_identify(lv_obj_t *parent, const char *title,
                                     void (*return_cb)(void)) {
  (void)parent;
  page_create_inner(false, true, title, return_cb, NULL);
}

void seedkeeper_page_set_cleanup(void (*cleanup)(void)) {
  cleanup_callback = cleanup;
}

void seedkeeper_page_show(void) {
  if (sk_screen)
    lv_obj_clear_flag(sk_screen, LV_OBJ_FLAG_HIDDEN);
}

void seedkeeper_page_hide(void) {
  if (sk_screen)
    lv_obj_add_flag(sk_screen, LV_OBJ_FLAG_HIDDEN);
}

void seedkeeper_page_destroy(void) {
  session_cleanup_unregister(seedkeeper_page_destroy);
  /* The flow's own view goes first: its objects are children of the
   * screen below, and destroying them after the screen would touch freed
   * memory. */
  if (cleanup_callback) {
    void (*cleanup)(void) = cleanup_callback;
    cleanup_callback = NULL;
    cleanup();
  }
  kern_nfc_cancel();
  worker_task_wait();
  if (poll_timer) {
    lv_timer_del(poll_timer);
    poll_timer = NULL;
  }
  hide_progress();
  seedkeeper_page_hide_error();
  if (pin_input.textarea)
    ui_text_input_destroy(&pin_input);
  if (sk_screen) {
    lv_obj_del(sk_screen);
    sk_screen = NULL;
  }
  pin_hint = NULL;
  kern_nfc_close(&card.nfc);
  memset(&card, 0, sizeof(card));
  secure_memzero(pin_text, sizeof(pin_text));
  card.nfc.fd = -1;
  memset(card.pin, 0, sizeof(card.pin));
  memset(work_error, 0, sizeof(work_error));
  return_callback = NULL;
  opened_callback = NULL;
  cleanup_callback = NULL;
  defer_card_open = false;
  last_step = NULL;
  last_done = NULL;
  last_ctx = NULL;
}

seedkeeper_card_t *seedkeeper_page_card(void) { return &card; }

lv_obj_t *seedkeeper_page_container(void) { return sk_screen; }
