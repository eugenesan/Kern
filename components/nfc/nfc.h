#ifndef KERN_NFC_H
#define KERN_NFC_H

#include <stddef.h>
#include <stdint.h>

#define KERN_NFC_DEV "/dev/bcm2079x" /* BCM2079x backend device node */
#define KERN_NFC_MAX_PACKET 259

typedef struct kern_nfc_reader kern_nfc_t;

/*
 * Reader lifecycle.  The implementation is selected at build time
 * (PN532 over I2C on ESP-IDF, PC/SC in the simulator, or none).
 * SeedKeeper only needs the APDU exchange, so the public
 * kern_nfc_* functions below are thin dispatchers.
 */
typedef struct kern_nfc_reader_ops {
  int (*open)(kern_nfc_t *r);
  int (*bring_up)(kern_nfc_t *r); /* discover and activate ISO-DEP */
  /* Optional split of bring_up (krux prepare()/connect()): prepare
   * powers the chip and starts polling, wait_card then discovers and
   * activates.  Callers show the "tap now" prompt between the two so
   * the card enters a field that is already on -- on this phone a
   * card tapped during bring-up setup is reliably missed. */
  int (*prepare)(kern_nfc_t *r);
  int (*wait_card)(kern_nfc_t *r);
  int (*wait_card_ms)(kern_nfc_t *r, int timeout_ms);
  /* Optional light-touch reactivation on an already-configured chip
   * (rediscover + activate, no power cycle) for handshake retries
   * while the card stays in the field.  Returns -1 when the chip is
   * not configured or the card is gone; callers fall back to
   * prepare + wait_card. */
  int (*reactivate)(kern_nfc_t *r);
  int (*transmit)(kern_nfc_t *r, const uint8_t *apdu, size_t apdu_len,
                  uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                  uint8_t *sw2);
  void (*cancel)(void);
  void (*reset_cancel)(void);
  void (*close)(kern_nfc_t *r);
} kern_nfc_reader_ops_t;

struct kern_nfc_reader {
  const kern_nfc_reader_ops_t *ops;
  void *impl;
  int fd; /* >= 0 once open; kept for the existing page checks */
};

int kern_nfc_open(kern_nfc_t *nfc);
void kern_nfc_close(kern_nfc_t *nfc);

/* Ask a bring-up/discovery loop to stop at its next read.  The
 * request is sticky: every later bring-up in the same operation
 * also aborts, until kern_nfc_reset_cancel() starts a new one. */
void kern_nfc_cancel(void);
void kern_nfc_reset_cancel(void);
int kern_nfc_bring_up(kern_nfc_t *nfc);
/* prepare() + wait_card() split of kern_nfc_bring_up(); backends
 * without the split fall back (prepare is a no-op, wait_card is
 * bring_up). */
int kern_nfc_prepare(kern_nfc_t *nfc);
int kern_nfc_wait_card(kern_nfc_t *nfc);
/* wait_card with a bounded poll (short retries inside a handshake
 * must not each stake a full TAG_TIMEOUT). */
int kern_nfc_wait_card_ms(kern_nfc_t *nfc, int timeout_ms);
/* Light reactivation (see ops.reactivate); -1 if unsupported. */
int kern_nfc_reactivate(kern_nfc_t *nfc);
int kern_nfc_transceive(kern_nfc_t *nfc, const uint8_t *apdu, size_t apdu_len,
                        uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                        uint8_t *sw2);

#endif // KERN_NFC_H
