#if defined(KERN_NFC_BACKEND_BCM2079X)
/*
 * BCM2079x NFC transport for the Nexus 5 (hammerhead).
 *
 * The chip is on I2C bus 0 at 0x77, but the vendor driver owns that
 * address.  Userspace reaches it through /dev/bcm2079x and seven ioctls;
 * the driver delivers one whole framed packet per read().
 *
 * Protocol (NCI bring-up, ISO-DEP, APDUs) is layered in nfc_nci.c.  The
 * reference is krux-nexus/krux/src/nfc.py and docs/nfc-transport.md.
 */
#include "nfc.h"
#include "nfc_backend.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define BCMNFC_MAGIC 0xFA
#define BCMNFC_POWER_CTL 0xFA01
#define BCMNFC_CHANGE_ADDR 0xFA02
#define BCMNFC_READ_FULL_PACKET 0xFA03
#define BCMNFC_SET_WAKE_ACTIVE_STATE 0xFA04
#define BCMNFC_WAKE_CTL 0xFA05
#define BCMNFC_READ_MULTI_PACKETS 0xFA06
#define BCMNFC_SET_CLIENT_ADDR 0xFA07

int bcm2079x_open(kern_nfc_t *nfc) {
  if (!nfc)
    return -1;
  nfc->fd = open(KERN_NFC_DEV, O_RDWR | O_NOCTTY);
  return nfc->fd < 0 ? -1 : 0;
}

void bcm2079x_close(kern_nfc_t *nfc) {
  if (nfc && nfc->fd >= 0) {
    /* Power the chip down first (krux Chip.close): leaving it
     * powered with stale RF state makes the next bring-up's first
     * poll miss a card that a cold reopen would see. */
    (void)ioctl(nfc->fd, BCMNFC_POWER_CTL, 0);
    close(nfc->fd);
    nfc->fd = -1;
  }
}

int bcm2079x_power(kern_nfc_t *nfc, int on) {
  return ioctl(nfc->fd, BCMNFC_POWER_CTL, on);
}

int bcm2079x_wake(kern_nfc_t *nfc, int state) {
  return ioctl(nfc->fd, BCMNFC_WAKE_CTL, state);
}

int bcm2079x_write(kern_nfc_t *nfc, const uint8_t *data, size_t len) {
  ssize_t n = write(nfc->fd, data, len);
  return n < 0 ? -1 : (int)n;
}

int bcm2079x_read(kern_nfc_t *nfc, uint8_t *buf, size_t cap, int timeout_ms) {
  struct pollfd pfd = {.fd = nfc->fd, .events = POLLIN};
  int ready = poll(&pfd, 1, timeout_ms);
  if (ready < 0)
    return errno == EINTR ? 0 : -1;
  if (ready == 0)
    return 0;
  ssize_t n = read(nfc->fd, buf, cap);
  if (n < 0)
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? 0 : -1;
  return (int)n;
}

const kern_nfc_reader_ops_t kern_nfc_bcm2079x_ops = {
    .open = bcm2079x_open,
    .bring_up = bcm2079x_bring_up,
    .prepare = bcm2079x_prepare,
    .wait_card = bcm2079x_wait_card,
    .wait_card_ms = bcm2079x_wait_card_timeout,
    .reactivate = bcm2079x_reactivate,
    .transmit = bcm2079x_transceive,
    .cancel = bcm2079x_cancel,
    .reset_cancel = bcm2079x_reset_cancel,
    .close = bcm2079x_close,
};

#endif /* KERN_NFC_BACKEND_BCM2079X */
