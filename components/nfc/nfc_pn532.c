/*
 * PN532 reader backend -- reference stub.
 *
 * PN532 is a full ISO14443-4 reader, so it implements the ISO-DEP block
 * protocol the SeedKeeper applet needs.  A real backend needs:
 *
 *   1. I2C at 7-bit 0x24 plus IRQ and RSTPDN GPIOs.
 *   2. Wake-up frame 55 55 00 00 00 00 00 00 00 00 00, then
 *      SAMConfiguration (0x14) in normal mode.
 *   3. bring_up: InListPassiveTarget (0x4A), BrTy=106 kbps type A.  A SAK
 *      with bit 0x20 means ISO14443-4; the target number comes back in the
 *      response.  Re-poll on timeout or RF loss.
 *   4. transmit: InDataExchange (0x40), Tg=target number, data=APDU.
 *      The response body is the ISO-DEP payload; the last two bytes are
 *      SW1/SW2.  Verify whether this firmware strips the I-block PCB; if
 *      not, strip it here.  SeedKeeper's 128-byte chunks fit one frame, so
 *      extended APDU chaining is not required.
 *   5. cancel: set a flag the blocking InDataExchange/InListPassiveTarget
 *      loop checks, so the worker task can stop from the UI thread.
 *
 * The applet layer and the pages do not change when this is filled in.
 */
#if defined(KERN_NFC_BACKEND_PN532)

#include "nfc_backend.h"

static int pn532_open(kern_nfc_t *r) {
  (void)r;
  return -1;
}

static int pn532_bring_up(kern_nfc_t *r) {
  (void)r;
  return -1;
}

static int pn532_transmit(kern_nfc_t *r, const uint8_t *apdu, size_t apdu_len,
                          uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                          uint8_t *sw2) {
  (void)r;
  (void)apdu;
  (void)apdu_len;
  (void)resp;
  (void)resp_len;
  (void)sw1;
  (void)sw2;
  return -1;
}

static void pn532_cancel(void) {}

static void pn532_close(kern_nfc_t *r) { (void)r; }

const kern_nfc_reader_ops_t kern_nfc_pn532_ops = {
    .open = pn532_open,
    .bring_up = pn532_bring_up,
    .transmit = pn532_transmit,
    .cancel = pn532_cancel,
    .close = pn532_close,
};

#endif // KERN_NFC_BACKEND_PN532
