/*
 * New seed from a SeedKeeper card.
 *
 * INS A3 asks the card to generate the secret from its RNG plus 32
 * bytes of device randomness supplied here (save_entropy off, so no
 * separate entropy secret is stored; A3 still hashes it in).  The
 * mixing happens on the card: an honest card that honors the device
 * entropy makes the result unknowable to a fake-card attacker, but a
 * backdoored card can ignore the supplied entropy entirely (the
 * saved entropy is not verified back) and return a seed the attacker
 * knows.  Cards are trusted by policy (design §11); this is not a
 * defense against a malicious card.  The device turns the exported
 * bytes into a 24-word BIP-39 mnemonic and loads it in RAM only,
 * like the dice/manual/camera generators: the wallet is lost on
 * power-off unless the user backs it up with "Back Up ->
 * To SeedKeeper".  Nothing further is stored on the card.
 *
 * A generated seed carries no passphrase.
 */

#include "seedkeeper_new_seed.h"

#include "../shared/key_confirmation.h"
#include "../shared/mnemonic_editor.h"
#include "../../ui/dialog.h"
#include "../../ui/input_helpers.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../../utils/session_cleanup.h"
#include "seedkeeper_page.h"
#include "../../core/crypto_utils.h"
#include <kern_wally.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SEED_BYTES 32 /* 256 bits of entropy -> 24 words */
#define RAW_LABEL "kern-entropy"

static char *new_mnemonic = NULL;
static uint8_t new_entropy[SEED_BYTES];

/* Temp-secret orphan cleanup: a generate/export response lost to
 * a B2 timeout still leaves the temp secret stored on the card,
 * and the host never learns its id.  RAW_LABEL is this flow's
 * deterministic temp namespace (never a user backup label in
 * practice), so every attempt first deletes all instances of it
 * (and the legacy type-0x80 "entropy" companion) left by earlier
 * interrupted attempts, in any page life. */
static kern_seedkeeper_header_t temp_hdrs[64];
static void (*return_callback)(void) = NULL;
static void (*success_callback)(void) = NULL;

/* --- generated-seed review -------------------------------------------------
 * The generated mnemonic goes through the shared mnemonic editor
 * (the same screen the camera generator uses): word grid with
 * fingerprint header, tap a word to edit it, Load runs key
 * confirmation.  Backing out abandons the flow (the wallet was
 * never loaded); success unwinds via the menu's callback. */

static void editor_return_cb(void) {
  void (*callback)(void) = return_callback;

  seedkeeper_page_log("kern-nexus newseed: editor returned\n");
  mnemonic_editor_page_destroy();
  seedkeeper_new_seed_page_destroy();
  if (callback)
    callback();
}

static void editor_success_cb(void) {
  void (*callback)(void) = success_callback;

  seedkeeper_page_log("kern-nexus newseed: wallet loaded\n");
  key_confirmation_page_destroy();
  mnemonic_editor_page_destroy();
  seedkeeper_new_seed_page_destroy();
  if (callback)
    callback();
}

static void show_generated_editor(void) {
  mnemonic_editor_page_create(lv_screen_active(), editor_return_cb,
                              editor_success_cb, new_mnemonic, true);
  mnemonic_editor_page_show();
}

/* --- the card work ------------------------------------------------------ */

static int is_temp_header(const kern_seedkeeper_header_t *h) {
  if (!h->label_valid)
    return 0;
  if (strcmp(h->label, RAW_LABEL) == 0)
    return 1;
  return h->type == 0x80 && strcmp(h->label, "entropy") == 0;
}

/* Best-effort: list the card and delete every temp-labelled
 * secret (orphans of interrupted attempts, any page life). */
static void temp_cleanup(seedkeeper_card_t *c) {
  size_t n = sizeof(temp_hdrs) / sizeof(temp_hdrs[0]);

  if (seedkeeper_list_headers(&c->sk, temp_hdrs, &n) != 0)
    return;
  for (size_t i = 0; i < n; i++) {
    if (is_temp_header(&temp_hdrs[i]))
      (void)seedkeeper_reset_secret(&c->sk, temp_hdrs[i].id);
  }
}

/* Runs on the worker task.  Generates the entropy on the card,
 * exports it, deletes the temp secret, and leaves the mnemonic in
 * RAM for the words/key-confirmation screens. */
static int step_generate(seedkeeper_card_t *c, void *ctx, char *err,
                         size_t err_cap) {
  uint8_t secret[128];
  size_t secret_len = sizeof(secret);
  uint16_t id = 0;
  uint8_t fingerprint[SEEDKEEPER_FINGERPRINT_SIZE];
  size_t entropy_len = 0;
  int rc;

  (void)ctx;

  /* Remove temp orphans from earlier interrupted attempts before
   * generating again (deterministic RAW_LABEL namespace). */
  temp_cleanup(c);

  {
    uint8_t device_entropy[SEED_BYTES];
    if (crypto_random_bytes(device_entropy, sizeof(device_entropy)) !=
        CRYPTO_OK) {
      snprintf(err, err_cap, "Device randomness unavailable");
      return -1;
    }
    /* Subtype 0 (raw): the temp secret is plain [size|bytes] entropy
     * that we convert to a mnemonic host-side.  Subtype BIP39 made
     * the applet derive the 512-bit seed on-card (PBKDF2, ~seconds):
     * the response routinely died B2 after the card had already
     * stored the secret pair, orphaning both secrets per attempt
     * (host never learned the id to delete).  save_entropy off for
     * the same reason: no companion entropy secret is stored (one
     * less on-card write inside the timed exchange); A3 still
     * hashes the supplied device entropy into the secret. */
    rc = seedkeeper_generate_random_secret(
        &c->sk, SEED_BYTES, RAW_LABEL, SEEDKEEPER_EXPORT_PLAINTEXT_ALLOWED,
        SEEDKEEPER_TYPE_MASTERSEED, 0x00, device_entropy,
        sizeof(device_entropy), 0, &id, fingerprint);
    secure_memzero(device_entropy, sizeof(device_entropy));
  }
  if (rc != 0) {
    seedkeeper_page_describe_status(c->sk.last_sw, err, err_cap);
    return -1;
  }
  seedkeeper_page_log("kern-nexus seedkeeper: generated raw secret\n");

  secret_len = sizeof(secret);
  rc = seedkeeper_export_secret(&c->sk, id, secret, &secret_len);
  if (rc != 0) {
    seedkeeper_page_describe_status(c->sk.last_sw, err, err_cap);
    seedkeeper_reset_secret(&c->sk, id);
    return -1;
  }
  rc = seedkeeper_plain_secret_bytes(secret, secret_len, new_entropy,
                                      sizeof(new_entropy), &entropy_len);
  memset(secret, 0, sizeof(secret));
  if (rc != 0 || entropy_len != SEED_BYTES) {
    snprintf(err, err_cap, "The card returned an unusable secret");
    memset(new_entropy, 0, sizeof(new_entropy));
    seedkeeper_reset_secret(&c->sk, id);
    return -1;
  }

  /* The entropy is in RAM now, so the raw secret can go: if anything
   * below fails, the card is left exactly as it was rather than holding a
   * half-finished copy. */
  if (seedkeeper_reset_secret(&c->sk, id) != 0) {
    seedkeeper_page_describe_status(c->sk.last_sw, err, err_cap);
    memset(new_entropy, 0, sizeof(new_entropy));
    return -1;
  }

  /* An entropy companion (type 0x80, label "entropy", id right after
   * the raw secret) may still have been stored by this attempt on
   * applets that ignore the save flag: remove it if present.  Best
   * effort -- the raw secret is already gone and the entropy is in
   * RAM, so a cleanup failure must not fail the flow. */
  {
    kern_seedkeeper_header_t hdrs[16];
    size_t n = 16;

    if (seedkeeper_list_headers(&c->sk, hdrs, &n) == 0) {
      for (size_t i = 0; i < n; i++) {
        if (hdrs[i].type == 0x80 && hdrs[i].id == id + 1 &&
            hdrs[i].label_valid && strcmp(hdrs[i].label, "entropy") == 0)
          (void)seedkeeper_reset_secret(&c->sk, hdrs[i].id);
      }
    }
  }

  SECURE_FREE_STRING(new_mnemonic);
  if (kern_bip39_mnemonic_from_bytes(NULL, new_entropy, SEED_BYTES,
                                     &new_mnemonic) != WALLY_OK ||
      !new_mnemonic) {
    snprintf(err, err_cap, "Could not encode the mnemonic");
    memset(new_entropy, 0, sizeof(new_entropy));
    return -1;
  }

  /* Deliberately no seed derivation or import back to the card:
   * the wallet lives in RAM only (lost on power-off), exactly like
   * the dice/manual/camera generators.  Storing it is the explicit
   * act of Back Up -> To SeedKeeper. */


  memset(new_entropy, 0, sizeof(new_entropy));
  return 0;
}

static void done_generate(void *ctx) {
  (void)ctx;
  seedkeeper_page_log("kern-nexus newseed: generated, showing words\n");
  show_generated_editor();
}

/* --- lifecycle ---------------------------------------------------------- */

static void card_return_cb(void) {
  /* Save first: the destroy below clears return_callback, and reading it
   * afterwards (as this used to) silently dropped the return, leaving
   * the parent menu hidden under a bare back button. */
  void (*callback)(void) = return_callback;

  seedkeeper_page_log("kern-nexus newseed: card page returned\n");
  seedkeeper_new_seed_page_destroy();
  if (callback)
    callback();
}

static void card_opened(void) {
  /* Link-loss retry on: a mid-generate B2 kills the session, and a
   * plain rerun of step_generate would then fail instantly on the
   * dead session ("comm error" on Retry before the card is even
   * presented).  With the retry, card_run relogins (fresh tap) and
   * reruns the generation, for both the automatic and the manual
   * (error-panel) retry. */
  seedkeeper_page_run("Generating a seed on the card...", step_generate, true,
                       done_generate, NULL);
}

void seedkeeper_new_seed_page_create(lv_obj_t *parent, void (*return_cb)(void),
                                     void (*success_cb)(void)) {
  session_cleanup_register(seedkeeper_new_seed_page_destroy);
  (void)parent;
  return_callback = return_cb;
  success_callback = success_cb;

  SECURE_FREE_STRING(new_mnemonic);
  memset(new_entropy, 0, sizeof(new_entropy));

  seedkeeper_page_create(lv_screen_active(), "New Seed", card_return_cb,
                          card_opened);
}

void seedkeeper_new_seed_page_show(void) { seedkeeper_page_show(); }

void seedkeeper_new_seed_page_hide(void) { seedkeeper_page_hide(); }

void seedkeeper_new_seed_page_destroy(void) {
  session_cleanup_unregister(seedkeeper_new_seed_page_destroy);
  mnemonic_editor_page_destroy();
  seedkeeper_page_destroy();
  SECURE_FREE_STRING(new_mnemonic);
  memset(new_entropy, 0, sizeof(new_entropy));
  return_callback = NULL;
  success_callback = NULL;
}
