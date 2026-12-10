#ifndef KERN_SEEDKEEPER_TRANSPORT_H
#define KERN_SEEDKEEPER_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

/*
 * The one interface the SeedKeeper applet layer needs from a card reader:
 * send one APDU, return the response body and its status word.
 *
 * It is deliberately transport-agnostic.  The BCM2079x/NCI, PN532 and RC522
 * backends all implement this; the applet layer never sees NCI, I2C or
 * ISO-DEP framing.
 */

/* One APDU is at most 5 + 255 bytes; leave room for a full response. */
#define KERN_SEEDKEEPER_MAX_APDU 259

typedef struct {
  int (*transmit)(void *ctx, const uint8_t *apdu, size_t apdu_len,
                  uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                  uint8_t *sw2);
  /* Optional: re-run RF discovery and ISO-DEP activation after the link
   * drops.  The applet layer calls it before retrying an interrupted
   * command; NULL means the transport recovers on its own. */
  int (*reactivate)(void *ctx);
  /* Optional: return nonzero when the caller has cancelled the
   * operation.  Checked between secure-channel init retries so
   * Cancel cannot stall behind several long APDU timeouts. */
  int (*cancelled)(void *ctx);
} kern_seedkeeper_transport_t;

#endif // KERN_SEEDKEEPER_TRANSPORT_H
