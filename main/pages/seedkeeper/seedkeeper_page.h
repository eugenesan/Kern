/*
 * The shared SeedKeeper card page.
 *
 * Every SeedKeeper flow (load, new seed, backup, list, delete, card info)
 * needs the same two things: a PIN-first, single-presentation card
 * session, and a way to run a blocking card command off the LVGL
 * thread.  This module owns both.
 *
 * Identification is opt-in, not part of operations: SeedKeeper >
 * Identify Card touches the card read-only (select, status,
 * secure-channel init), turns its authentikey fingerprint into two
 * words plus a short hex id (flagged NEW on first contact this
 * runtime), and returns.  The PIN screen recommends running it
 * until some card was identified this runtime.  Operations type the
 * PIN first, then tap once: bring-up, identify and login happen in
 * that one presentation.  (The touchscreen shares a face with the
 * NFC coil, so flows that make the user release the card between
 * identification and PIN entry compound RF failures.)  Cards are
 * trusted -- there is no pairing enforcement.  Only secure-channel
 * cards are accepted; plaintext-mode cards are refused before any
 * PIN or secret command.
 *
 * The card work runs on the shared worker task and an LVGL timer polls it,
 * so the UI thread never touches the NFC fd and never blocks on an APDU.
 */

#ifndef SEEDKEEPER_PAGE_H
#define SEEDKEEPER_PAGE_H

#include <lvgl.h>
#include <stdbool.h>
#include <stddef.h>

#include "nfc.h"
#include "seedkeeper.h"

/* --- the card session -------------------------------------------------- */

/* The NFC handle, the applet session and the PIN the user typed.  One
 * session is live at a time: the page owns it. */
typedef struct {
  kern_nfc_t nfc;
  kern_seedkeeper_t sk;
  char pin[SEEDKEEPER_PIN_MAX + 1];
  int logged_in;
  /* Authentikey fingerprint from the most recent identification
   * (standalone Identify Card, or the identify half of the current
   * presentation's login).  Within one presentation the login pins
   * it so VERIFY_PIN is only sent on the secure channel that
   * reproduced it; it is never carried across presentations. */
  uint8_t card_fp[32];
  int card_identified;
  int card_is_new; /* fingerprint unseen so far this runtime */
} seedkeeper_card_t;

/* A card command.  Runs on the worker task, so it may block.  Returns 0
 * on success; on failure it fills `err` with a short, user-readable
 * reason. */
typedef int (*seedkeeper_op_fn)(seedkeeper_card_t *card, void *ctx, char *err,
                                size_t err_cap);

/* Identifies the card on the reader without any PIN: brings NFC up,
 * selects the applet, reads status, refuses plaintext-mode cards,
 * establishes the secure channel and records the authentikey
 * fingerprint (plus whether the card is new this runtime).
 * Blocking: run it on the worker task. */
int seedkeeper_card_identify(seedkeeper_card_t *card, char *err,
                             size_t err_cap);

/* Verifies the PIN on the current session, opening the card fully
 * first when it was not identified in this presentation.  Within a
 * presentation the secure channel must reproduce the identified
 * authentikey fingerprint before the PIN command is sent.
 * Blocking: run it on the worker task. */
int seedkeeper_card_login(seedkeeper_card_t *card, char *err,
                          size_t err_cap);

/* Brings the card up, selects the applet, reads its status and verifies
 * the PIN.  Blocking: run it on the worker task. */
int seedkeeper_card_open(seedkeeper_card_t *card, const char *pin, char *err,
                          size_t err_cap);

/* Selects the applet again and re-verifies the PIN already in hand.  Used
 * when the ISO-DEP link idled out while the user was reading a menu.
 * Blocking: run it on the worker task. */
int seedkeeper_card_relogin(seedkeeper_card_t *card, char *err, size_t err_cap);

/* Runs `op`, and when it fails on a lost link, brings the card back and
 * runs it once more.  Only pass retry_on_link_loss for commands that can
 * safely be repeated; an import or a delete must not be.  Blocking: run it
 * on the worker task. */
int seedkeeper_card_run(seedkeeper_card_t *card, seedkeeper_op_fn op, void *ctx,
                        bool retry_on_link_loss, char *err, size_t err_cap);

/* --- the page ----------------------------------------------------------- */

/* Creates the page: a title, a back arrow and the PIN field.  The PIN is
 * asked for before any card command is sent.  `opened_cb` runs on the UI
 * thread once the card is open and the PIN is verified. */
void seedkeeper_page_create(lv_obj_t *parent, const char *title,
                             void (*return_cb)(void), void (*opened_cb)(void));

/* The same, but the PIN is not checked against the card yet: nothing is
 * sent until the flow calls seedkeeper_card_relogin().  A flow that has
 * questions to ask -- a label, a passphrase -- collects them first, so
 * the card is asked for once, when the write is ready, instead of being
 * held to the phone while the user types and then found gone. */
void seedkeeper_page_create_deferred(lv_obj_t *parent, const char *title,
                                     void (*return_cb)(void),
                                     void (*opened_cb)(void));

/* Standalone identification (SeedKeeper > Identify Card): no PIN
 * field.  Tapping the card shows its two words plus short hex id
 * (NEW on first contact this runtime); Done returns via return_cb. */
void seedkeeper_page_create_identify(lv_obj_t *parent, const char *title,
                                     void (*return_cb)(void));

/* Runs the flow's own cleanup on the UI thread before the page deletes its
 * screen, so a view the flow added to the page (a text field, say) is
 * destroyed while it is still alive.  Set it once, after create. */
void seedkeeper_page_set_cleanup(void (*cleanup)(void));

void seedkeeper_page_show(void);
void seedkeeper_page_hide(void);
void seedkeeper_page_destroy(void);

/* The card session of the live page. */
seedkeeper_card_t *seedkeeper_page_card(void);

/* The page container, so a flow can add its own view to it. */
lv_obj_t *seedkeeper_page_container(void);

/* Runs a card command: shows the progress dialog, runs `step` on the
 * worker task and calls `done` on the UI thread when it succeeded.  When it
 * fails, the page shows an error panel with Back and Retry; Retry runs the
 * step again.  Pass retry_on_link_loss only for commands that can safely be
 * repeated after the ISO-DEP link dropped. */
void seedkeeper_page_run(const char *progress_text, seedkeeper_op_fn step,
                         bool retry_on_link_loss, void (*done)(void *ctx),
                         void *ctx);

/* Ask for the PIN again (shows the PIN field; the next entry re-opens
 * the card in a fresh presentation).  Used after a PIN error or on
 * return from a later screen. */
void seedkeeper_page_show_pin(void);

/* Forget the identified card (runtime seen-set entry kept; the next
 * identification of the same card is not flagged NEW).  The session
 * fingerprint binding is dropped, so the next login identifies first. */
void seedkeeper_page_forget_card(void);

/* Shows an error panel on the page.  `retry` may be NULL for an error
 * without a way forward. */
void seedkeeper_page_error(const char *text, void (*retry)(void));

/* Hides the error panel, if any. */
void seedkeeper_page_hide_error(void);

/* A read-only block of text on the page, for card info and results. */
lv_obj_t *seedkeeper_page_text(const char *text);

/* Turns a card status word into a user-readable reason, using the card's
 * own wording where it has one. */
void seedkeeper_page_describe_status(uint16_t sw, char *buf, size_t cap);

/* Writes a line to the kernel log. */
void seedkeeper_page_log(const char *fmt, ...);

#endif /* SEEDKEEPER_PAGE_H */
