#ifndef KERN_NFC_BACKEND_H
#define KERN_NFC_BACKEND_H

#include "nfc.h"

/*
 * Backend-private entry points.  Exactly one implementation is linked
 * (see nfc.c selected_backend()):
 *
 *   KERN_NFC_BACKEND_PN532     nfc_pn532.c (reference stub)
 *   KERN_NFC_BACKEND_PCSC      nfc_pcsc.c (host simulator only)
 *   (none)                     null ops in nfc.c: every call fails
 */

#if defined(KERN_NFC_BACKEND_PN532)
extern const kern_nfc_reader_ops_t kern_nfc_pn532_ops;
#endif
#if defined(KERN_NFC_BACKEND_PCSC)
extern const kern_nfc_reader_ops_t kern_nfc_pcsc_ops;
#endif
#if defined(KERN_NFC_BACKEND_BCM2079X)
extern const kern_nfc_reader_ops_t kern_nfc_bcm2079x_ops;

/* BCM2079x low-level transport (nfc_bcm2079x.c) and NCI protocol
 * (nfc_nci.c).  Public only inside the component. */
int bcm2079x_open(kern_nfc_t *nfc);
void bcm2079x_close(kern_nfc_t *nfc);
int bcm2079x_power(kern_nfc_t *nfc, int on);
int bcm2079x_wake(kern_nfc_t *nfc, int state);
int bcm2079x_write(kern_nfc_t *nfc, const uint8_t *data, size_t len);
int bcm2079x_read(kern_nfc_t *nfc, uint8_t *buf, size_t cap, int timeout_ms);
int bcm2079x_bring_up(kern_nfc_t *nfc);
int bcm2079x_prepare(kern_nfc_t *nfc);
int bcm2079x_wait_card(kern_nfc_t *nfc);
int bcm2079x_wait_card_timeout(kern_nfc_t *nfc, int timeout_ms);
int bcm2079x_reactivate(kern_nfc_t *nfc);
int bcm2079x_transceive(kern_nfc_t *nfc, const uint8_t *apdu, size_t apdu_len,
                        uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                        uint8_t *sw2);
void bcm2079x_cancel(void);
void bcm2079x_reset_cancel(void);
#endif

#endif // KERN_NFC_BACKEND_H
