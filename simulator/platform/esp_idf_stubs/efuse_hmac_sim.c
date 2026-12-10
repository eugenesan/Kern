/*
 * eFuse and HMAC simulator stubs
 *
 * Simulates eFuse KEY5 as "always provisioned for HMAC_UP".
 *
 * The HMAC key is a per-device random secret: generated on first use
 * (or supplied by pin.c's provisioning path via esp_efuse_write_key)
 * and persisted next to the other simulator state.  On the Nexus 5
 * this file lives in kern's state directory -- readable by anyone with
 * /data access, so it provides per-device uniqueness (no universal
 * precomputed PIN table, device-bound anti-phishing words), NOT
 * protection against an attacker who copies the whole state.  Without
 * hardware-backed secret storage no stronger property is available;
 * see docs/design.md (threat model).
 */

#include "esp_efuse.h"
#include "esp_hmac.h"
#include "esp_random.h"
#include "sim_nvs.h"
#include <errno.h>
#include <fcntl.h>
#include <mbedtls/md.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Per-block keys (KEY4 for NVS encryption, KEY5 for PIN/words).
 * A single shared slot let KEY4 provisioning overwrite the KEY5
 * secret -- slots are independent files: KEY5 keeps the legacy
 * efuse_hmac.key name, others are efuse_hmac_key<N>.key. */
#define SIM_HMAC_SLOTS 6
static uint8_t s_hmac_keys[SIM_HMAC_SLOTS][32];
static bool s_hmac_loaded[SIM_HMAC_SLOTS];

static void hmac_key_path(int slot, char *buf, size_t n) {
  if (slot == EFUSE_BLK_KEY5)
    snprintf(buf, n, "%s/efuse_hmac.key", sim_nvs_get_data_dir());
  else
    snprintf(buf, n, "%s/efuse_hmac_key%d.key", sim_nvs_get_data_dir(), slot);
}

/* Persist a key slot atomically: write tmp, fsync, rename.  A power
 * cut mid-write must never leave a truncated key file behind --
 * reloading a truncated file would silently regenerate the key and
 * lock out the PIN. */
static int hmac_key_save(int slot) {
  char path[512], tmp[512];
  int fd;
  ssize_t w;

  hmac_key_path(slot, path, sizeof(path));
  snprintf(tmp, sizeof(tmp), "%s.tmp", path);
  fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0)
    return -1;
  w = write(fd, s_hmac_keys[slot], 32);
  if (w != 32 || fsync(fd) != 0) {
    close(fd);
    unlink(tmp);
    return -1;
  }
  close(fd);
  if (rename(tmp, path) != 0) {
    unlink(tmp);
    return -1;
  }
  chmod(path, 0600);
  return 0;
}

static const uint8_t *hmac_key(int slot) {
  char path[512];
  int fd;
  ssize_t n;

  if (slot < 0 || slot >= SIM_HMAC_SLOTS)
    slot = EFUSE_BLK_KEY5;
  if (s_hmac_loaded[slot])
    return s_hmac_keys[slot];

  hmac_key_path(slot, path, sizeof(path));
  fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    n = read(fd, s_hmac_keys[slot], 32);
    close(fd);
    if (n == 32) {
      s_hmac_loaded[slot] = true;
      return s_hmac_keys[slot];
    }
    /* Present but unreadable/short: fail closed.  Regenerating here
     * would silently change the PIN salt and lock the user out. */
    fprintf(stderr,
            "[SIM] FATAL: HMAC key file %s corrupt (read %zd); "
            "refusing to regenerate\n",
            path, n);
    abort();
  }
  if (errno != ENOENT) {
    fprintf(stderr,
            "[SIM] FATAL: cannot open HMAC key file %s: %s\n", path,
            strerror(errno));
    abort();
  }
  /* Genuinely first use: generate and persist atomically. */
  esp_fill_random(s_hmac_keys[slot], 32);
  if (hmac_key_save(slot) != 0) {
    fprintf(stderr, "[SIM] FATAL: cannot persist HMAC key %s: %s\n",
            path, strerror(errno));
    abort();
  }
  s_hmac_loaded[slot] = true;
  return s_hmac_keys[slot];
}

/* Per-block state. KEY5 starts provisioned so pin.c uses the HMAC path by
 * default; KEY4 starts unprovisioned so the NVS-encryption consent flow in
 * PIN setup is exercisable in the simulator. Burns persist to
 * <nvs-data-dir>/efuse.sim, which nvs_flash_erase() does not remove — burned
 * blocks survive an NVS wipe, matching real eFuse semantics. */
#define SIM_EFUSE_BLOCKS 6
static bool s_provisioned[SIM_EFUSE_BLOCKS] = {
    [EFUSE_BLK_KEY5] = true,
};
static esp_efuse_purpose_t s_purpose[SIM_EFUSE_BLOCKS] = {
    [EFUSE_BLK_KEY5] = ESP_EFUSE_KEY_PURPOSE_HMAC_UP,
};
static bool s_loaded = false;

static void efuse_path(char *buf, size_t n) {
    snprintf(buf, n, "%s/efuse.sim", sim_nvs_get_data_dir());
}

static void efuse_load(void) {
    if (s_loaded)
        return;
    s_loaded = true;
    char path[512];
    efuse_path(path, sizeof(path));
    FILE *f = fopen(path, "rb");
    if (!f)
        return;
    if (fread(s_provisioned, sizeof(s_provisioned[0]), SIM_EFUSE_BLOCKS, f) ==
        SIM_EFUSE_BLOCKS)
        fread(s_purpose, sizeof(s_purpose[0]), SIM_EFUSE_BLOCKS, f);
    fclose(f);
}

static void efuse_save(void) {
    char path[512];
    efuse_path(path, sizeof(path));
    FILE *f = fopen(path, "wb");
    if (!f)
        return;
    fwrite(s_provisioned, sizeof(s_provisioned[0]), SIM_EFUSE_BLOCKS, f);
    fwrite(s_purpose, sizeof(s_purpose[0]), SIM_EFUSE_BLOCKS, f);
    fclose(f);
}

/* -------------------------------------------------------------------------- */
/* eFuse stubs                                                                 */
/* -------------------------------------------------------------------------- */

esp_efuse_purpose_t esp_efuse_get_key_purpose(esp_efuse_block_t block) {
    efuse_load();
    if (block >= 0 && block < SIM_EFUSE_BLOCKS && s_provisioned[block])
        return s_purpose[block];
    return ESP_EFUSE_KEY_PURPOSE_USER;
}

bool esp_efuse_key_block_unused(esp_efuse_block_t block) {
    efuse_load();
    if (block >= 0 && block < SIM_EFUSE_BLOCKS)
        return !s_provisioned[block];
    return true;
}

esp_err_t esp_efuse_write_key(esp_efuse_block_t block,
                               esp_efuse_purpose_t purpose,
                               const void *key, size_t key_size) {
    /* Provisioning path (pin.c supplies a fresh random key): persist
     * it as the device HMAC secret. */
    if (key && block >= 0 && block < SIM_HMAC_SLOTS && key_size >= 32) {
      memcpy(s_hmac_keys[block], key, 32);
      s_hmac_loaded[block] = true;
      hmac_key_save(block);
    }
    efuse_load();
    if (block >= 0 && block < SIM_EFUSE_BLOCKS) {
        s_purpose[block]     = purpose;
        s_provisioned[block] = true;
        efuse_save();
    }
    return ESP_OK;
}

esp_err_t esp_efuse_set_key_dis_read(esp_efuse_block_t block) {
    (void)block;
    return ESP_OK; /* No-op in simulator */
}

esp_err_t esp_efuse_set_key_dis_write(esp_efuse_block_t block) {
    (void)block;
    return ESP_OK; /* No-op in simulator */
}

/* -------------------------------------------------------------------------- */
/* HMAC stub                                                                   */
/* -------------------------------------------------------------------------- */

esp_err_t esp_hmac_calculate(hmac_key_id_t key_id,
                              const void *message, size_t message_len,
                              uint8_t *hmac) {
    (void)key_id;
    if (!message || !hmac) return ESP_ERR_INVALID_ARG;

    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return ESP_FAIL;

    int ret = mbedtls_md_hmac(md,
                               hmac_key((int)key_id), 32,
                               (const unsigned char *)message, message_len,
                               (unsigned char *)hmac);
    return (ret == 0) ? ESP_OK : ESP_FAIL;
}
