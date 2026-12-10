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

#endif // KERN_NFC_BACKEND_H
