# components/nfc

NFC reader dispatcher for the SeedKeeper card stack. The pages see one
interface (`nfc.h`): open a reader, bring up one ISO-DEP card, exchange
APDUs. Which chip does that is a build-time backend choice behind
`kern_nfc_reader_ops_t` (`nfc_backend.h`); exactly one backend is linked,
selected by `KERN_NFC_BACKEND_*` (Kconfig/CMakeLists wire it for ESP-IDF).

Backends:

* `nfc_pn532.c` — PN532 over I2C, a documented reference stub. The file
  header lists the exact command layer to fill in
  (`InListPassiveTarget`/`InDataExchange`); the applet layer and pages
  do not change when it is implemented.
* `nfc_pcsc.c` — host PC/SC backend (simulator only, never in ESP-IDF
  builds): lets the simulator run the pages against a real card in any
  CCID reader via pcscd. Enable with `-DKERN_SIM_PCSC=ON`.
* No backend (`KERN_NFC_BACKEND_NONE`) — dispatcher only; card
  operations fail cleanly so the pages stay usable for identification
  of the failure.

Backend contract notes:

* `prepare`/`wait_card` split `bring_up` so the UI can show the
  "tap now" prompt between powering the field and discovering the
  card; backends without the split fall back (`prepare` no-op,
  `wait_card` = `bring_up`).
* `reactivate` is an optional light-touch rediscover for handshake
  retries while the card stays in the field; `-1` means unsupported
  and callers fall back to a full prepare+wait.
* `cancel` must make a blocking bring-up/wait/transceive stop at its
  next step; the request is sticky until `reset_cancel`.
