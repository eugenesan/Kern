/*
 * PC/SC host backend (simulator only).
 *
 * Lets the simulator run the SeedKeeper pages against a real card in a
 * standard CCID reader attached to the host (with pcscd running): any
 * PC/SC reader + ISO14443-4 card works, no reader-specific protocol
 * code needed -- the reader firmware presents an APDU interface (T=1
 * over contactless).  Build with -DKERN_SIM_PCSC=ON (links libpcsclite);
 * ESP-IDF builds never define KERN_NFC_BACKEND_PCSC.
 *
 * Mapping onto the backend contract:
 *   open        establish context, pick the first listed reader
 *   prepare     no-op (the PC/SC reader field is always on; the card
 *               connects in wait_card)
 *   wait_card   SCardGetStatusChange + SCardConnect on card present
 *   reactivate  SCardReconnect (legacy reset: applet stays selected
 *               state is the caller's to re-establish)
 *   transmit    SCardTransmit; response SW1/SW2 split off the APDU
 *               response, matching the other backends
 *   cancel      flag + SCardCancel (wakes a blocking status wait)
 */
#if defined(KERN_NFC_BACKEND_PCSC)

#include "nfc_backend.h"

#include <winscard.h>

/* pcsc-lite's winscard.h omits a few Windows-isms we use as sentinels. */
#ifndef INVALID_HANDLE_VALUE
#define INVALID_HANDLE_VALUE ((SCARDHANDLE)0)
#endif
#ifndef SCARD_ALL_READERS_STRING
#define SCARD_ALL_READERS_STRING "SCard$AllReaders"
#endif

#include <esp_log.h>
#include <stdlib.h>
#include <string.h>

static const char *TAG = "NFC_PCSC";

#define PCSC_MAX_READERS 4

typedef struct {
  SCARDCONTEXT ctx;
  SCARDHANDLE card; /* INVALID_HANDLE_VALUE when not connected */
  DWORD protocol;   /* active protocol of the current connection */
  /* Some devices enumerate several PC/SC readers (e.g. contact +
   * contactless interfaces of one enclosure); only one of them has
   * the card, so connect/wait iterate over all of them. */
  char readers[PCSC_MAX_READERS][128];
  int nreaders;
  volatile int cancelled;
} pcsc_impl_t;

/* kern_nfc_cancel() carries no reader pointer; the dispatcher has
 * exactly one active reader at a time (mirrors bcm2079x_cancel). */
static pcsc_impl_t *active_impl;

static int pcsc_connect(pcsc_impl_t *impl) {
  if (impl->card != INVALID_HANDLE_VALUE)
    return 0;
  /* Some contactless readers reject combined protocol masks; try the
   * common ones in order per reader. */
  static const DWORD masks[] = {SCARD_PROTOCOL_T1,
                                SCARD_PROTOCOL_T1 | SCARD_PROTOCOL_T0,
                                SCARD_PROTOCOL_RAW /* T=CL on pcsc-lite */};
  for (int i = 0; i < impl->nreaders; i++) {
    for (size_t m = 0; m < sizeof(masks) / sizeof(masks[0]); m++) {
      DWORD proto = 0;
      LONG rc = SCardConnect(impl->ctx, impl->readers[i], SCARD_SHARE_SHARED,
                             masks[m], &impl->card, &proto);
      if (rc == SCARD_S_SUCCESS) {
        impl->protocol = proto;
        ESP_LOGI(TAG, "connected via reader: %s (protocol %lu)",
                 impl->readers[i], (unsigned long)proto);
        return 0;
      }
    }
  }
  impl->card = INVALID_HANDLE_VALUE;
  return -1;
}

static int pcsc_open(kern_nfc_t *r);

static int pcsc_ensure(kern_nfc_t *r) {
  if (!r->impl)
    return pcsc_open(r);
  return 0;
}

static int pcsc_open(kern_nfc_t *r) {
  pcsc_impl_t *impl = calloc(1, sizeof(*impl));
  if (!impl)
    return -1;
  impl->card = INVALID_HANDLE_VALUE;
  impl->protocol = 0; /* set by the first successful connect */

  LONG rc = SCardEstablishContext(SCARD_SCOPE_USER, NULL, NULL, &impl->ctx);
  if (rc != SCARD_S_SUCCESS) {
    ESP_LOGE(TAG, "SCardEstablishContext failed: 0x%08lx", (unsigned long)rc);
    free(impl);
    return -1;
  }

  char readers[1024];
  DWORD readers_len = sizeof(readers);
  rc = SCardListReaders(impl->ctx, SCARD_ALL_READERS_STRING, readers,
                        &readers_len);
  if (rc != SCARD_S_SUCCESS || readers_len <= 1 || readers[0] == '\0') {
    ESP_LOGE(TAG, "no PC/SC readers available (0x%08lx)", (unsigned long)rc);
    SCardReleaseContext(impl->ctx);
    free(impl);
    return -1;
  }
  for (char *p = readers; p < readers + readers_len - 1 && *p &&
                         impl->nreaders < PCSC_MAX_READERS;
       p += strlen(p) + 1) {
    strncpy(impl->readers[impl->nreaders], p,
            sizeof(impl->readers[impl->nreaders]) - 1);
    ESP_LOGI(TAG, "reader %d: %s", impl->nreaders,
             impl->readers[impl->nreaders]);
    impl->nreaders++;
  }

  r->impl = impl;
  r->fd = 0;
  active_impl = impl;
  return 0;
}

static void pcsc_close(kern_nfc_t *r) {
  pcsc_impl_t *impl = r->impl;
  if (!impl)
    return;
  if (impl->card != INVALID_HANDLE_VALUE)
    SCardDisconnect(impl->card, SCARD_LEAVE_CARD);
  SCardReleaseContext(impl->ctx);
  if (active_impl == impl)
    active_impl = NULL;
  free(impl);
  r->impl = NULL;
  r->fd = -1;
}

static int pcsc_prepare(kern_nfc_t *r) {
  /* The page flow prepares before any explicit open (the BCM backend's
   * prepare opens its fd itself); do the same: establish the context
   * and enumerate readers now.  The field itself is always on; the
   * card connection happens in wait_card. */
  if (!r->impl)
    return pcsc_open(r);
  return 0;
}

static int pcsc_wait_card_ms(kern_nfc_t *r, int timeout_ms) {
  if (pcsc_ensure(r) != 0)
    return -1;
  pcsc_impl_t *impl = r->impl;
  if (pcsc_connect(impl) == 0)
    return 0;

  SCARD_READERSTATE states[PCSC_MAX_READERS];
  memset(states, 0, sizeof(states));
  for (int i = 0; i < impl->nreaders; i++) {
    states[i].szReader = impl->readers[i]; /* pcsc-lite: LPCSTR */
    states[i].dwCurrentState = SCARD_STATE_UNAWARE;
  }
  DWORD timeout = timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms;
  LONG rc = SCardGetStatusChange(impl->ctx, timeout, states,
                                 (DWORD)impl->nreaders);
  if (impl->cancelled || rc != SCARD_S_SUCCESS)
    return -1;
  return pcsc_connect(impl); /* tries every reader in turn */
}

static int pcsc_wait_card(kern_nfc_t *r) {
  return pcsc_wait_card_ms(r, -1);
}

static int pcsc_bring_up(kern_nfc_t *r) { return pcsc_wait_card_ms(r, -1); }

static int pcsc_reactivate(kern_nfc_t *r) {
  if (pcsc_ensure(r) != 0)
    return -1;
  pcsc_impl_t *impl = r->impl;
  if (impl->card == INVALID_HANDLE_VALUE)
    return -1;
  DWORD proto = impl->protocol;
  LONG rc = SCardReconnect(impl->card, SCARD_SHARE_SHARED, proto,
                           SCARD_LEAVE_CARD, &proto);
  if (rc != SCARD_S_SUCCESS) {
    impl->card = INVALID_HANDLE_VALUE;
    return -1;
  }
  impl->protocol = proto;
  return 0;
}

static int pcsc_transmit(kern_nfc_t *r, const uint8_t *apdu, size_t apdu_len,
                         uint8_t *resp, size_t *resp_len, uint8_t *sw1,
                         uint8_t *sw2) {
  if (pcsc_ensure(r) != 0 || !apdu || !resp || !resp_len || !sw1 || !sw2)
    return -1;
  pcsc_impl_t *impl = r->impl;
  if (impl->cancelled)
    return -1;
  if (pcsc_connect(impl) != 0)
    return -1;

  SCARD_IO_REQUEST send_pci = {
      .dwProtocol = impl->protocol == SCARD_PROTOCOL_T0 ? SCARD_PROTOCOL_T0
                                                        : SCARD_PROTOCOL_T1,
      .cbPciLength = sizeof(send_pci),
  };
  SCARD_IO_REQUEST recv_pci = {.cbPciLength = sizeof(recv_pci)};
  DWORD recv_len = (DWORD)*resp_len;
  LONG rc = SCardTransmit(
      impl->card, &send_pci, apdu, (DWORD)apdu_len, &recv_pci, resp, &recv_len);
  if (rc != SCARD_S_SUCCESS || recv_len < 2) {
    ESP_LOGE(TAG, "SCardTransmit failed: 0x%08lx (resp %lu)",
             (unsigned long)rc, (unsigned long)recv_len);
    return -1;
  }
  *sw1 = resp[recv_len - 2];
  *sw2 = resp[recv_len - 1];
  *resp_len = recv_len - 2;
  return 0;
}

static void pcsc_cancel(void) {
  if (active_impl) {
    active_impl->cancelled = 1;
    SCardCancel(active_impl->ctx);
  }
}

static void pcsc_reset_cancel(void) {
  if (active_impl)
    active_impl->cancelled = 0;
}

const kern_nfc_reader_ops_t kern_nfc_pcsc_ops = {
    .open = pcsc_open,
    .bring_up = pcsc_bring_up,
    .prepare = pcsc_prepare,
    .wait_card = pcsc_wait_card,
    .wait_card_ms = pcsc_wait_card_ms,
    .reactivate = pcsc_reactivate,
    .transmit = pcsc_transmit,
    .cancel = pcsc_cancel,
    .reset_cancel = pcsc_reset_cancel,
    .close = pcsc_close,
};

#endif // KERN_NFC_BACKEND_PCSC
