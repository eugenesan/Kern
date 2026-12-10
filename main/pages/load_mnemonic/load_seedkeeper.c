/*
 * Load a BIP39 mnemonic from a SeedKeeper card.
 *
 * The PIN entry, card session, worker plumbing and progress/error UI are
 * the shared seedkeeper page's (seedkeeper_page.c): it asks for the PIN
 * before anything touches the card, opens the card on the worker task and
 * shows errors inline.  This file owns only what is specific to loading:
 * listing the card's secrets, exporting the chosen BIP39 Masterseed and
 * handing it to key confirmation.
 *
 * Flow: PIN -> card open -> list headers -> (choose a secret) -> export
 * -> unpack the BIP39 payload -> key confirmation, which asks for a
 * passphrase only when the secret did not carry one.
 */

#include "load_seedkeeper.h"
#include "../seedkeeper/seedkeeper_page.h"
#include "../shared/key_confirmation.h"
#include "../../ui/menu.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include <kern_wally.h>
#include <stdio.h>
#include <string.h>

#define MAX_SECRETS 64

static lv_obj_t *sk_menu_screen = NULL;
static ui_menu_t *sk_menu = NULL;
static kern_seedkeeper_header_t headers[MAX_SECRETS];
static size_t header_count = 0;
static size_t selected_header = 0;
static char *work_mnemonic = NULL;
static char work_passphrase[256];
static bool work_has_passphrase = false;
static bool alive = false;

static void (*return_callback)(void) = NULL;
static void (*success_callback)(void) = NULL;

/* --- the secret menu ----------------------------------------------------- */

static void menu_destroy(void) {
  if (sk_menu) {
    ui_menu_destroy(sk_menu);
    sk_menu = NULL;
  }
  if (sk_menu_screen) {
    lv_obj_del(sk_menu_screen);
    sk_menu_screen = NULL;
  }
}

static void menu_back_cb(void) {
  menu_destroy();
  seedkeeper_page_show_pin();
}

static void start_export(void);

static void choose_header(size_t index) {
  selected_header = index;
  /* Destroy the menu screen outright, don't just hide the menu
   * container: the fullscreen screen (and its back button, a
   * sibling of the container) would otherwise stay on top of every
   * later screen -- the PIN screen shown when backing out of key
   * confirmation, and error panels (children of the seedkeeper
   * screen) -- leaving a blank screen that needs a second back
   * press (the stale menu's) to dismiss. */
  menu_destroy();
  start_export();
}

#define SELECT_CB(n)                                                           \
  static void select_##n(void) { choose_header(n); }
SELECT_CB(0)
SELECT_CB(1)
SELECT_CB(2)
SELECT_CB(3)
SELECT_CB(4)
SELECT_CB(5)
SELECT_CB(6)
SELECT_CB(7)
SELECT_CB(8)
SELECT_CB(9)
SELECT_CB(10)
SELECT_CB(11)
SELECT_CB(12)
SELECT_CB(13)
SELECT_CB(14)
SELECT_CB(15)

static ui_menu_callback_t select_cb(size_t index) {
  static ui_menu_callback_t callbacks[16] = {
      select_0,  select_1,  select_2,  select_3,  select_4,  select_5,
      select_6,  select_7,  select_8,  select_9,  select_10, select_11,
      select_12, select_13, select_14, select_15};
  return index < 16 ? callbacks[index] : NULL;
}

static void menu_show(void) {
  if (!sk_menu_screen) {
    sk_menu_screen = theme_create_page_container(lv_screen_active());
    if (!sk_menu_screen)
      return;
    sk_menu = ui_menu_create(sk_menu_screen, "Select Seed", menu_back_cb);
    if (!sk_menu) {
      lv_obj_del(sk_menu_screen);
      sk_menu_screen = NULL;
      return;
    }
    for (size_t i = 0; i < header_count && i < MAX_SECRETS; i++) {
      char label[SEEDKEEPER_MAX_LABEL + 16];
      if (headers[i].label_valid && headers[i].label[0])
        snprintf(label, sizeof(label), "%s", headers[i].label);
      else
        snprintf(label, sizeof(label), "Secret %04x", headers[i].id);
      ui_menu_add_entry(sk_menu, label, select_cb(i));
    }
  }
  ui_menu_show(sk_menu);
}

/* --- card work (worker task; never touches LVGL) ------------------------- */

/* Runs after the shared page has opened the card and verified the PIN. */
static int step_list(seedkeeper_card_t *c, void *ctx, char *err,
                     size_t err_cap) {
  size_t found = MAX_SECRETS;

  (void)ctx;
  if (seedkeeper_list_headers(&c->sk, headers, &found) != 0) {
    seedkeeper_page_log("kern-nexus seedkeeper: list failed sw=%04x\n",
                        c->sk.last_sw);
    if (c->sk.last_sw && c->sk.last_sw != SEEDKEEPER_SW_OK)
      seedkeeper_page_describe_status(c->sk.last_sw, err, err_cap);
    else
      snprintf(err, err_cap, "Card communication failed");
    header_count = 0;
    return -1;
  }
  seedkeeper_page_log("kern-nexus seedkeeper: %zu headers\n", found);
  for (size_t i = 0; i < found; i++)
    seedkeeper_page_log(
        "kern-nexus seedkeeper: header %04x type=%02x subtype=%02x label=%s\n",
        headers[i].id, headers[i].type, headers[i].subtype,
        headers[i].label_valid ? headers[i].label : "?");
  header_count = found;
  return 0;
}

/* Export the chosen secret and turn it into a mnemonic.  The shared page
 * retries this once after a lost link (re-activating the card and
 * re-verifying the PIN it already holds). */
static int step_export(seedkeeper_card_t *c, void *ctx, char *err,
                       size_t err_cap) {
  uint8_t secret[512];
  size_t secret_len = sizeof(secret);
  uint8_t entropy[64];
  size_t entropy_len = 0;
  char passphrase[256];
  size_t passphrase_len = 0;
  uint8_t stored_seed[64];
  size_t stored_len = 0;
  uint8_t derived[64];

  (void)ctx;
  seedkeeper_page_log("kern-nexus seedkeeper: exporting id=%04x\n",
                      headers[selected_header].id);
  if (seedkeeper_export_secret(&c->sk, headers[selected_header].id, secret,
                               &secret_len) != 0) {
    if (c->sk.last_sw && c->sk.last_sw != SEEDKEEPER_SW_OK)
      seedkeeper_page_describe_status(c->sk.last_sw, err, err_cap);
    else
      snprintf(err, err_cap, "Card communication failed");
    secure_memzero(secret, sizeof(secret));
    return -1;
  }
  seedkeeper_page_log("kern-nexus seedkeeper: exported %zu bytes\n",
                      secret_len);
  if (seedkeeper_unpack_bip39(secret, secret_len, entropy, sizeof(entropy),
                              &entropy_len, passphrase, sizeof(passphrase),
                              &passphrase_len) != 0 ||
      seedkeeper_bip39_master_seed(secret, secret_len, stored_seed,
                                   sizeof(stored_seed), &stored_len) !=
          SEEDKEEPER_OK) {
    snprintf(err, err_cap, "Secret is not a BIP39 Masterseed");
    secure_memzero(secret, sizeof(secret));
    return -1;
  }
  secure_memzero(secret, sizeof(secret));

  work_has_passphrase = passphrase_len > 0;
  if (work_has_passphrase)
    memcpy(work_passphrase, passphrase, passphrase_len + 1);
  else
    work_passphrase[0] = '\0';
  secure_memzero(passphrase, sizeof(passphrase));

  SECURE_FREE_STRING(work_mnemonic);
  if (kern_bip39_mnemonic_from_bytes(NULL, entropy, entropy_len,
                                     &work_mnemonic) != WALLY_OK ||
      !work_mnemonic) {
    snprintf(err, err_cap, "Could not encode the mnemonic");
    secure_memzero(entropy, sizeof(entropy));
    return -1;
  }
  secure_memzero(entropy, sizeof(entropy));

  /* The card stores the master seed, mnemonic and passphrase together.
   * Re-derive it here so a wrong passphrase cannot silently load a
   * different wallet. */
  if (stored_len != sizeof(derived) ||
      kern_bip39_mnemonic_to_seed512(work_mnemonic,
                                     work_has_passphrase ? work_passphrase
                                                         : NULL,
                                     derived, sizeof(derived)) != WALLY_OK ||
      memcmp(stored_seed, derived, sizeof(derived)) != 0) {
    snprintf(err, err_cap, "Card secret does not match its seed");
    secure_memzero(stored_seed, sizeof(stored_seed));
    secure_memzero(derived, sizeof(derived));
    return -1;
  }
  secure_memzero(stored_seed, sizeof(stored_seed));
  secure_memzero(derived, sizeof(derived));
  return 0;
}

/* --- flow glue (UI thread) ----------------------------------------------- */

static void done_export(void *ctx);

static void start_export(void) {
  seedkeeper_page_run("Reading secret...", step_export, true, done_export,
                      NULL);
}

static void show_pin_again(void) {
  menu_destroy();
  seedkeeper_page_show_pin();
}

static void done_list(void *ctx) {
  (void)ctx;
  if (header_count == 0) {
    seedkeeper_page_error("No secrets on the card", show_pin_again);
  } else if (header_count == 1) {
    selected_header = 0;
    start_export();
  } else {
    menu_show();
  }
}

static void key_success_cb(void);
static void key_return_cb(void);

static void done_export(void *ctx) {
  (void)ctx;
  seedkeeper_page_hide();
  key_confirmation_page_create_passphrase(
      lv_screen_active(), key_return_cb, key_success_cb, work_mnemonic,
      strlen(work_mnemonic), work_passphrase, work_has_passphrase);
}

/* The shared page has opened the card and verified the PIN; list it. */
static void card_opened(void) {
  seedkeeper_page_run("Reading the card...", step_list, true, done_list, NULL);
}

static void card_return_cb(void) {
  void (*callback)(void) = return_callback;

  load_seedkeeper_page_destroy();
  if (callback)
    callback();
}

static void key_success_cb(void) {
  void (*callback)(void) = success_callback;

  load_seedkeeper_page_destroy();
  if (callback)
    callback();
}

static void key_return_cb(void) {
  seedkeeper_page_show();
  seedkeeper_page_show_pin();
}

/* --- lifecycle ------------------------------------------------------------- */

void load_seedkeeper_page_create(lv_obj_t *parent, void (*return_cb)(void),
                                 void (*success_cb)(void)) {
  (void)parent;
  session_cleanup_register(load_seedkeeper_page_destroy);
  return_callback = return_cb;
  success_callback = success_cb;
  alive = true;
  header_count = 0;
  selected_header = 0;
  memset(headers, 0, sizeof(headers));
  SECURE_FREE_STRING(work_mnemonic);
  secure_memzero(work_passphrase, sizeof(work_passphrase));
  work_has_passphrase = false;

  /* The shared page owns the PIN field, the card session, the worker and
   * the progress/error UI, and registers its own destroy for session
   * cleanup.  Our cleanup hook destroys the secret menu first: it is a
   * sibling container, not a child of the page screen. */
  seedkeeper_page_create(lv_screen_active(), "SeedKeeper", card_return_cb,
                         card_opened);
  seedkeeper_page_set_cleanup(menu_destroy);
}

void load_seedkeeper_page_show(void) { seedkeeper_page_show(); }

void load_seedkeeper_page_hide(void) { seedkeeper_page_hide(); }

void load_seedkeeper_page_destroy(void) {
  if (!alive)
    return;
  alive = false;
  session_cleanup_unregister(load_seedkeeper_page_destroy);
  seedkeeper_page_destroy();
  memset(headers, 0, sizeof(headers));
  header_count = 0;
  secure_memzero(work_passphrase, sizeof(work_passphrase));
  SECURE_FREE_STRING(work_mnemonic);
  work_has_passphrase = false;
  return_callback = NULL;
  success_callback = NULL;
}
