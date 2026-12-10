#include "bip32_path.h"
#include "key.h"
#include "psbt.h"
#include "unified_sighash.h"
#include <wally_transaction.h>
#include <esp_log.h>
#include <stdlib.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_map.h>
#include <wally_psbt_members.h>
#include <wally_script.h>

static const char *TAG = "PSBT";

/* Every place libwally can park a signature for one input: the ECDSA map, the
 * taproot key-path field, and the taproot script-path leaf map. Counted before
 * and after each signing call so `signed_ok` reflects signatures that actually
 * landed, not calls that merely returned WALLY_OK. */
static bool tap_key_sig_present(const struct wally_psbt *psbt, size_t i) {
  size_t n = 0;
  return wally_psbt_get_input_taproot_signature_len(psbt, i, &n) == WALLY_OK &&
         n;
}

static size_t input_signature_count(const struct wally_psbt *psbt, size_t i) {
  size_t count = 0;
  size_t n = 0;

  if (wally_psbt_get_input_signatures_size(psbt, i, &n) == WALLY_OK)
    count += n;
  if (tap_key_sig_present(psbt, i))
    count++;
  count += psbt->inputs[i].taproot_leaf_signatures.num_items;

  return count;
}

/* How one input classified, whether the policy refused it, and -- for a
 * refused input -- the signature state to hand back exactly as it arrived.
 *
 * wally_psbt_sign() walks every input in the PSBT and signs any whose keypath
 * map names the public key it was handed, so classifying an input per-loop
 * does not by itself decide what gets signed. An input we refused -- including
 * one classified EXTERNAL because its fingerprint is wrong -- still picks up a
 * signature if it lists a key used elsewhere in the same transaction. Signing
 * a whole PSBT cannot enforce a per-input gate, so snapshot before and restore
 * after. */
typedef struct {
  input_ownership_t owner;
  bool denied;    /* policy refused this input */
  bool tracked;   /* a snapshot was taken (denied and it names some key) */
  bool attempted; /* policy cleared it and a signing key was derived */
  /* Signature count before the pass began. One wally_psbt_sign() call signs
   * every input naming the key it was given, so an input can already be
   * signed by the time its own turn comes round -- two inputs on one address
   * are the common case. Only a baseline taken before any signing can tell
   * "already signed by us" from "never signed". */
  size_t sig_baseline;
  size_t sig_count;
  struct wally_map signatures;
  struct wally_map leaf_signatures;
  struct wally_map fields;
  /* Every key this input was signed with, for the completeness check. */
  unsigned char signing_pubkeys[REGISTRY_MAX_OWN_KEYS][EC_PUBLIC_KEY_LEN];
  size_t num_signing_pubkeys;
} input_plan_t;

/* Safe on an untouched plan, and safe twice, so every exit can run it over
 * the whole array without tracking how far the classify loop got. */
static void release_input_state(input_plan_t *plan) {
  wally_map_clear(&plan->signatures);
  wally_map_clear(&plan->leaf_signatures);
  wally_map_clear(&plan->fields);
  plan->tracked = false;
}

static bool capture_input_state(const struct wally_psbt *psbt, size_t i,
                                input_plan_t *plan) {
  const struct wally_psbt_input *inp = &psbt->inputs[i];

  /* With no derivation info there is no public key for libwally to match on,
   * so the input cannot pick up a signature and needs no snapshot. */
  if (!inp->keypaths.num_items && !inp->taproot_leaf_paths.num_items)
    return true;

  if (wally_map_assign(&plan->signatures, &inp->signatures) != WALLY_OK ||
      wally_map_assign(&plan->leaf_signatures, &inp->taproot_leaf_signatures) !=
          WALLY_OK ||
      wally_map_assign(&plan->fields, &inp->psbt_fields) != WALLY_OK) {
    release_input_state(plan);
    return false;
  }

  plan->sig_count = input_signature_count(psbt, i);
  plan->tracked = true;
  return true;
}

/* Puts the snapshot back by exchanging the maps, which allocates nothing: a
 * copy back could fail for want of memory and leave our signature in place.
 * The snapshot was copied without the live map's verifier, so it takes it. */
static void swap_back(struct wally_map *live, struct wally_map *saved) {
  saved->verify_fn = live->verify_fn;
  struct wally_map tmp = *live;
  *live = *saved;
  *saved = tmp;
}

static void restore_input_state(struct wally_psbt *psbt, size_t i,
                                input_plan_t *plan,
                                psbt_sign_result_t *result) {
  if (!plan->tracked)
    return;

  if (input_signature_count(psbt, i) != plan->sig_count) {
    ESP_LOGW(TAG, "Discarding signature added to policy-denied input %zu", i);
    if (result)
      result->blocked++;
  }

  struct wally_psbt_input *inp = &psbt->inputs[i];
  swap_back(&inp->signatures, &plan->signatures);
  swap_back(&inp->taproot_leaf_signatures, &plan->leaf_signatures);
  swap_back(&inp->psbt_fields, &plan->fields);
  release_input_state(plan); /* frees what signing added */
}

typedef struct {
  uint32_t path[MAX_KEYPATH_TOTAL_DEPTH];
  size_t len;
} signing_path_t;

static bool add_signing_path(signing_path_t *paths, size_t *count,
                             const uint32_t *path, size_t len) {
  if (*count >= REGISTRY_MAX_OWN_KEYS || len > MAX_KEYPATH_TOTAL_DEPTH)
    return false;
  for (size_t i = 0; i < *count; i++)
    if (paths[i].len == len &&
        memcmp(paths[i].path, path, len * sizeof(uint32_t)) == 0)
      return false;
  memcpy(paths[*count].path, path, len * sizeof(uint32_t));
  paths[*count].len = len;
  (*count)++;
  return true;
}

/* The keys to sign an input with. A registry claim proves every own key of
 * its descriptor at the claim's (multi_index, child_num), not only the one
 * whose keypath matched: when one seed holds keys in two multipath groups
 * (a primary <0;1> and a recovery <2;3> path), both are in the script. Keys
 * the PSBT merely lists are never signed with. */
static size_t input_signing_paths(const input_ownership_t *own,
                                  signing_path_t *paths) {
  size_t count = 0;
  if (own->ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    /* OWNED_UNSAFE / EXPECTED_OWNED: the policy already vetted the raw path
     * supplied in the PSBT. */
    uint32_t raw[MAX_KEYPATH_TOTAL_DEPTH];
    size_t len = 0;
    if (bip32_path_from_keypath(own->raw_keypath, own->raw_keypath_len, raw,
                                &len, MAX_KEYPATH_TOTAL_DEPTH))
      add_signing_path(paths, &count, raw, len);
    return count;
  }

  add_signing_path(paths, &count, own->claim.derived_path,
                   own->claim.derived_path_len);
  if (own->claim.kind != CLAIM_REGISTRY || !own->claim.registry.entry)
    return count;
  const registry_entry_t *e = own->claim.registry.entry;
  for (size_t k = 0; k < e->num_own_keys; k++) {
    uint32_t path[MAX_KEYPATH_TOTAL_DEPTH];
    size_t len = 0;
    if (registry_own_key_path(&e->own_keys[k], own->claim.registry.multi_index,
                              own->claim.registry.child_num, path, &len))
      add_signing_path(paths, &count, path, len);
  }
  return count;
}

static bool map_has_key(const struct wally_map *map, const unsigned char *key,
                        size_t key_len) {
  size_t idx = 0;
  return wally_map_find(map, key, key_len, &idx) == WALLY_OK && idx != 0;
}


/* --- unified opt-in signing ------------------------------------------- */

/* PSBT input field types used below (BIP174/BIP371).  libwally keeps them
 * in psbt_fields rather than named members. */
#define PSBT_IN_REDEEM_SCRIPT_FIELD 0x04
#define PSBT_IN_WITNESS_SCRIPT_FIELD 0x05
#define PSBT_IN_TAP_MERKLE_ROOT_FIELD 0x18

typedef struct {
  struct wally_tx *tx;
  uint8_t *raw;
  size_t raw_len;
  ush_spent *spent;
  uint8_t **scripts;
  size_t num_inputs;
} unified_ctx_t;

static void unified_ctx_free(unified_ctx_t *ctx) {
  if (!ctx)
    return;
  if (ctx->scripts) {
    for (size_t i = 0; i < ctx->num_inputs; i++)
      free(ctx->scripts[i]);
  }
  free(ctx->scripts);
  free(ctx->spent);
  free(ctx->raw);
  if (ctx->tx)
    wally_tx_free(ctx->tx);
  memset(ctx, 0, sizeof(*ctx));
}

/* The digest commits to every input's amount and script, so the PSBT must
 * carry a trustworthy utxo for all of them. */
static bool unified_ctx_build(const struct wally_psbt *psbt,
                              unified_ctx_t *ctx) {
  size_t num_inputs = 0;

  memset(ctx, 0, sizeof(*ctx));
  if (wally_psbt_get_num_inputs(psbt, &num_inputs) != WALLY_OK || !num_inputs)
    return false;
  ctx->num_inputs = num_inputs;
  ctx->tx = psbt_tx_alloc(psbt);
  if (!ctx->tx)
    return false;
  if (wally_tx_get_length(ctx->tx, 0, &ctx->raw_len) != WALLY_OK ||
      !ctx->raw_len)
    return false;
  ctx->raw = malloc(ctx->raw_len);
  ctx->spent = calloc(num_inputs, sizeof(*ctx->spent));
  ctx->scripts = calloc(num_inputs, sizeof(*ctx->scripts));
  if (!ctx->raw || !ctx->spent || !ctx->scripts)
    return false;
  if (wally_tx_to_bytes(ctx->tx, 0, ctx->raw, ctx->raw_len, &ctx->raw_len) !=
      WALLY_OK)
    return false;

  for (size_t i = 0; i < num_inputs; i++) {
    psbt_input_amount_t amount = psbt_get_input_amount(psbt, i);
    unsigned char script[128];
    size_t script_len = 0;

    if (amount.status == PSBT_AMOUNT_MISSING ||
        amount.status == PSBT_AMOUNT_INVALID)
      return false;
    if (!psbt_input_utxo_script(psbt, i, script, sizeof(script), &script_len))
      return false;
    ctx->scripts[i] = malloc(script_len ? script_len : 1);
    if (!ctx->scripts[i])
      return false;
    memcpy(ctx->scripts[i], script, script_len);
    ctx->spent[i].value = amount.value;
    ctx->spent[i].script = ctx->scripts[i];
    ctx->spent[i].script_len = script_len;
  }
  return true;
}

static const uint8_t *input_field(const struct wally_psbt_input *inp,
                                  uint32_t field, size_t *len) {
  const struct wally_map_item *item =
      wally_map_get_integer(&inp->psbt_fields, field);
  if (!item || !item->value_len)
    return NULL;
  *len = item->value_len;
  return item->value;
}

/* BIP143 scriptCode for the input, or the legacy script being signed. */
static bool unified_script_code(const struct wally_psbt_input *inp,
                                const ush_spent *spent, bool segwit,
                                const uint8_t **code, size_t *code_len,
                                uint8_t wpkh[25]) {
  const uint8_t *script = spent->script;
  size_t len = spent->script_len;

  if (len == 23 && script[0] == OP_HASH160 && script[1] == 20 &&
      script[22] == OP_EQUAL) {
    const uint8_t *redeem =
        input_field(inp, PSBT_IN_REDEEM_SCRIPT_FIELD, &len);
    if (!redeem)
      return false;
    /* The redeem script must hash to the P2SH scriptPubKey it is
     * spent through; signing an attacker-substituted scriptCode is a
     * plain signature under the wrong conditions. */
    {
      uint8_t h160[HASH160_LEN];
      if (wally_hash160(redeem, len, h160, sizeof(h160)) != WALLY_OK ||
          memcmp(h160, script + 2, HASH160_LEN) != 0)
        return false;
    }
    script = redeem;
    /* Nested P2SH-P2WPKH: scriptCode is the P2PKH inside the redeem script. */
    if (segwit && len == 22 && script[0] == OP_0 && script[1] == 20) {
      wpkh[0] = OP_DUP;
      wpkh[1] = OP_HASH160;
      wpkh[2] = 20;
      memcpy(wpkh + 3, script + 2, 20);
      wpkh[23] = OP_EQUALVERIFY;
      wpkh[24] = OP_CHECKSIG;
      *code = wpkh;
      *code_len = 25;
      return true;
    }
    /* Nested P2SH-P2WSH: use the witness script itself. */
    if (segwit && len == 34 && script[0] == OP_0 && script[1] == 32) {
      const uint8_t *witness =
          input_field(inp, PSBT_IN_WITNESS_SCRIPT_FIELD, &len);
      if (!witness)
        return false;
      {
        uint8_t h256[SHA256_LEN];
        if (wally_sha256(witness, len, h256, sizeof(h256)) != WALLY_OK ||
            memcmp(h256, script + 2, SHA256_LEN) != 0)
          return false;
      }
      *code = witness;
      *code_len = len;
      return true;
    }
    /* Plain P2SH: the redeem script is what gets signed. */
    *code = script;
    *code_len = len;
    return true;
  }

  if (segwit) {
    if (len == 22 && script[0] == OP_0 && script[1] == 20) {
      wpkh[0] = OP_DUP;
      wpkh[1] = OP_HASH160;
      wpkh[2] = 20;
      memcpy(wpkh + 3, script + 2, 20);
      wpkh[23] = OP_EQUALVERIFY;
      wpkh[24] = OP_CHECKSIG;
      *code = wpkh;
      *code_len = 25;
      return true;
    }
    if (len == 34 && script[0] == OP_0 && script[1] == 32) {
      const uint8_t *witness =
          input_field(inp, PSBT_IN_WITNESS_SCRIPT_FIELD, &len);
      if (!witness)
        return false;
      {
        uint8_t h256[SHA256_LEN];
        if (wally_sha256(witness, len, h256, sizeof(h256)) != WALLY_OK ||
            memcmp(h256, script + 2, SHA256_LEN) != 0)
          return false;
      }
      *code = witness;
      *code_len = len;
      return true;
    }
  }

  *code = script;
  *code_len = len;
  return true;
}

/* Find the leaf script whose TapLeaf hash is leaf_hash.  The pinned
 * libwally already strips the BIP371 trailing leaf-version byte at
 * parse time (pull_taproot_leaf_script) and stores the bare script;
 * the version lives in the control block (the map key), whose low
 * byte with the parity bit masked must be 0xC0 for tapscript.
 * ush_tapleaf_hash prepends the version itself, so hash the bare
 * script as stored. */
static const uint8_t *unified_leaf_script(const struct wally_psbt_input *inp,
                                          const uint8_t leaf_hash[32],
                                          size_t *len) {
  for (size_t i = 0; i < inp->taproot_leaf_scripts.num_items; i++) {
    const struct wally_map_item *item = &inp->taproot_leaf_scripts.items[i];
    const uint8_t *script = item->value;
    size_t script_len = item->value_len;
    uint8_t hash[32];
    if (!item->key_len || (item->key[0] & 0xFE) != 0xC0)
      continue; /* not a tapscript leaf */
    if (ush_tapleaf_hash(script, script_len, hash) != 0)
      continue; /* hash failure: treat as no match */
    if (memcmp(hash, leaf_hash, sizeof(hash)) == 0) {
      *len = script_len;
      return script;
    }
  }
  return NULL;
}

static size_t unified_sign_input(struct wally_psbt *psbt, size_t i,
                                 struct ext_key **keys, size_t num_keys,
                                 const unified_ctx_t *ctx) {
  struct wally_psbt_input *inp = &psbt->inputs[i];
  uint32_t sigtype = 0;
  unsigned hash_type = inp->sighash & 0xff;
  size_t added = 0;
  bool taproot;

  if (wally_psbt_get_input_signature_type(psbt, i, &sigtype) != WALLY_OK)
    sigtype = 0;
  taproot = sigtype == WALLY_SIGTYPE_SW_V1;

  for (size_t k = 0; k < num_keys; k++) {
    const struct ext_key *key = keys[k];
    const uint8_t *pub = key->pub_key;
    const uint8_t *xonly = pub + 1;
    uint8_t digest[32];
    char err[64];

    if (taproot) {
      unsigned char internal[EC_XONLY_PUBLIC_KEY_LEN];
      size_t internal_len = 0;
      bool is_internal =
          wally_psbt_get_input_taproot_internal_key(
              psbt, i, internal, sizeof(internal), &internal_len) == WALLY_OK &&
          internal_len == sizeof(internal) &&
          memcmp(internal, xonly, sizeof(internal)) == 0;

      if (is_internal && !tap_key_sig_present(psbt, i)) {
        const struct wally_map_item *root =
            wally_map_get_integer(&inp->psbt_fields,
                                  PSBT_IN_TAP_MERKLE_ROOT_FIELD);
        /* The tweaked key must be the output key actually being spent
         * (libwally's own taproot path checks this; the unified path
         * must not sign under an attacker-chosen tweaked key). */
        {
          uint8_t tweaked_pub[EC_PUBLIC_KEY_LEN];
          const ush_spent *sp = &ctx->spent[i];
          if (sp->script_len != 34 || sp->script[0] != 0x51 ||
              sp->script[1] != 32)
            continue;
          if (wally_ec_public_key_bip341_tweak(
                  pub, EC_PUBLIC_KEY_LEN,
                  root ? root->value : NULL, root ? root->value_len : 0, 0,
                  tweaked_pub, sizeof(tweaked_pub)) != WALLY_OK ||
              memcmp(tweaked_pub + 1, sp->script + 2,
                     EC_XONLY_PUBLIC_KEY_LEN) != 0)
            continue;
        }
        uint8_t tweaked[EC_PRIVATE_KEY_LEN];
        uint8_t sig[EC_SIGNATURE_LEN + 1];
        size_t sig_len = EC_SIGNATURE_LEN;

        if (wally_ec_private_key_bip341_tweak(
                key->priv_key + 1, EC_PRIVATE_KEY_LEN,
                root ? root->value : NULL, root ? root->value_len : 0, 0,
                tweaked, sizeof(tweaked)) != WALLY_OK)
          continue;
        if (ush_sighash(ctx->raw, ctx->raw_len, (unsigned)i, 2, hash_type,
                        NULL, 0, ctx->spent, ctx->num_inputs, digest, err,
                        sizeof(err)) != 0)
          continue;
        if (wally_ec_sig_from_bytes(tweaked, sizeof(tweaked), digest,
                                    sizeof(digest), EC_FLAG_SCHNORR, sig,
                                    sig_len) != WALLY_OK)
          continue;
        sig[sig_len++] = (uint8_t)hash_type;
        if (wally_psbt_input_set_taproot_signature(inp, sig, sig_len) ==
            WALLY_OK)
          added++;
      }

      /* Script-path signatures: key = xonly || leaf_hash. */
      const struct wally_map_item *hashes =
          wally_map_get(&inp->taproot_leaf_hashes, xonly,
                        EC_XONLY_PUBLIC_KEY_LEN);
      if (hashes && hashes->value_len % SHA256_LEN == 0) {
        for (size_t h = 0; h < hashes->value_len / SHA256_LEN; h++) {
          const uint8_t *leaf_hash = hashes->value + h * SHA256_LEN;
          uint8_t sig_key[EC_XONLY_PUBLIC_KEY_LEN + SHA256_LEN];
          uint8_t sig[EC_SIGNATURE_LEN + 1];
          size_t sig_len = EC_SIGNATURE_LEN;
          size_t leaf_len = 0;
          const uint8_t *leaf =
              unified_leaf_script(inp, leaf_hash, &leaf_len);

          if (!leaf)
            continue;
          memcpy(sig_key, xonly, EC_XONLY_PUBLIC_KEY_LEN);
          memcpy(sig_key + EC_XONLY_PUBLIC_KEY_LEN, leaf_hash, SHA256_LEN);
          if (wally_map_get(&inp->taproot_leaf_signatures, sig_key,
                            sizeof(sig_key)))
            continue;
          if (ush_sighash(ctx->raw, ctx->raw_len, (unsigned)i, 3, hash_type,
                          leaf, leaf_len, ctx->spent, ctx->num_inputs, digest,
                          err, sizeof(err)) != 0)
            continue;
          if (wally_ec_sig_from_bytes(key->priv_key + 1, EC_PRIVATE_KEY_LEN,
                                      digest, sizeof(digest), EC_FLAG_SCHNORR,
                                      sig, sig_len) != WALLY_OK)
            continue;
          sig[sig_len++] = (uint8_t)hash_type;
          if (wally_map_add(&inp->taproot_leaf_signatures, sig_key,
                            sizeof(sig_key), sig, sig_len) == WALLY_OK)
            added++;
        }
      }
      continue;
    }

    if (!map_has_key(&inp->keypaths, pub, EC_PUBLIC_KEY_LEN) ||
        map_has_key(&inp->signatures, pub, EC_PUBLIC_KEY_LEN))
      continue;

    uint8_t wpkh[25];
    const uint8_t *code = NULL;
    size_t code_len = 0;
    unsigned script_type = sigtype == WALLY_SIGTYPE_SW_V0 ? 1 : 0;
    if (!unified_script_code(inp, &ctx->spent[i], script_type == 1, &code,
                             &code_len, wpkh))
      continue;

    uint8_t compact[EC_SIGNATURE_LEN];
    size_t compact_len = sizeof(compact);
    uint8_t der[EC_SIGNATURE_LEN + 16];
    size_t der_len = sizeof(der);

    if (ush_sighash(ctx->raw, ctx->raw_len, (unsigned)i, script_type,
                    hash_type, code, code_len, ctx->spent, ctx->num_inputs,
                    digest, err, sizeof(err)) != 0)
      continue;
    if (wally_ec_sig_from_bytes(key->priv_key + 1, EC_PRIVATE_KEY_LEN, digest,
                                sizeof(digest), EC_FLAG_ECDSA | EC_FLAG_GRIND_R,
                                compact, compact_len) != WALLY_OK)
      continue;
    if (wally_ec_sig_to_der(compact, compact_len, der, sizeof(der), &der_len) !=
        WALLY_OK)
      continue;
    der[der_len++] = (uint8_t)hash_type;
    if (wally_psbt_input_add_signature(inp, pub, EC_PUBLIC_KEY_LEN, der,
                                       der_len) == WALLY_OK)
      added++;
  }
  return added;
}

static bool leaf_signed_by(const struct wally_psbt_input *inp,
                           const unsigned char *xonly) {
  const struct wally_map *sigs = &inp->taproot_leaf_signatures;
  for (size_t i = 0; i < sigs->num_items; i++)
    if (sigs->items[i].key_len > EC_XONLY_PUBLIC_KEY_LEN &&
        memcmp(sigs->items[i].key, xonly, EC_XONLY_PUBLIC_KEY_LEN) == 0)
      return true;
  return false;
}

/* Whether every key this input was signed with that the PSBT also lists for
 * it now has a signature there. A listed key left unsigned means part of the
 * policy, a second multipath group say, could not be signed. */
static bool input_signed_by_listed_keys(const struct wally_psbt *psbt, size_t i,
                                        const input_plan_t *plan) {
  const struct wally_psbt_input *inp = &psbt->inputs[i];
  unsigned char internal[EC_XONLY_PUBLIC_KEY_LEN];
  size_t internal_len = 0;
  bool has_internal =
      wally_psbt_get_input_taproot_internal_key(
          psbt, i, internal, sizeof(internal), &internal_len) == WALLY_OK &&
      internal_len == sizeof(internal);
  for (size_t k = 0; k < plan->num_signing_pubkeys; k++) {
    const unsigned char *pub = plan->signing_pubkeys[k];
    const unsigned char *xonly = pub + 1;
    if (map_has_key(&inp->keypaths, pub, EC_PUBLIC_KEY_LEN) &&
        !map_has_key(&inp->signatures, pub, EC_PUBLIC_KEY_LEN))
      return false;
    if (map_has_key(&inp->taproot_leaf_paths, xonly, EC_XONLY_PUBLIC_KEY_LEN) &&
        !leaf_signed_by(inp, xonly) &&
        !(has_internal && memcmp(internal, xonly, sizeof(internal)) == 0 &&
          tap_key_sig_present(psbt, i)))
      return false;
  }
  return true;
}

/* True when `policy` clears this input for signing. */
static bool input_is_signable(const struct wally_psbt *psbt, size_t i,
                              psbt_ownership_t ownership,
                              psbt_sign_policy_t policy) {
  if (ownership == PSBT_OWNERSHIP_EXTERNAL)
    return false;

  /* libwally honours whatever sighash byte the PSBT declares. Under anything
   * but ALL/DEFAULT the signature outlives the transaction that was reviewed,
   * so refuse here as well as in the UI gate. */
  size_t sighash = 0;
  if (wally_psbt_get_input_sighash(psbt, i, &sighash) != WALLY_OK)
    sighash = 0;
  if (!psbt_sighash_is_supported((uint32_t)sighash)) {
    ESP_LOGW(TAG, "Skipping input %zu: unsupported sighash 0x%02x", i,
             (unsigned)sighash);
    return false;
  }

  /* A witness_utxo that contradicts the verified previous transaction beside
   * it carries an amount the review never showed. libwally refuses it only by
   * aborting the signing pass there, and signs a taproot script path from it
   * regardless, so it is refused here as well as in the UI gate. */
  if (psbt_get_input_amount(psbt, i).status == PSBT_AMOUNT_INVALID) {
    ESP_LOGW(TAG, "Skipping input %zu: utxo data contradicts the prevout", i);
    return false;
  }

  if (ownership == PSBT_OWNERSHIP_OWNED_UNSAFE && !policy.allow_unsafe) {
    ESP_LOGW(TAG, "Skipping input %zu: OWNED_UNSAFE without permissive policy",
             i);
    return false;
  }
  if (ownership == PSBT_OWNERSHIP_EXPECTED_OWNED &&
      !policy.allow_expected_owned) {
    ESP_LOGW(TAG,
             "Skipping input %zu: EXPECTED_OWNED without expected-owned policy",
             i);
    return false;
  }
  return true;
}

size_t psbt_sign(struct wally_psbt *psbt, bool is_testnet,
                 psbt_sign_policy_t policy, psbt_sign_result_t *result) {
  if (result)
    memset(result, 0, sizeof(*result));

  if (!psbt) {
    ESP_LOGE(TAG, "Invalid PSBT");
    return 0;
  }

  size_t num_inputs = 0;
  if (wally_psbt_get_num_inputs(psbt, &num_inputs) != WALLY_OK || !num_inputs) {
    ESP_LOGE(TAG, "Failed to get number of inputs");
    return 0;
  }

  input_plan_t *plan = calloc(num_inputs, sizeof(*plan));
  if (!plan) {
    ESP_LOGE(TAG, "Out of memory classifying %zu inputs", num_inputs);
    return 0;
  }

  size_t signatures_added = 0;
  unified_ctx_t unified = {0};
  bool have_unified = false;

  for (size_t i = 0; i < num_inputs; i++) {
    size_t sighash = 0;
    if (wally_psbt_get_input_sighash(psbt, i, &sighash) == WALLY_OK &&
        psbt_sighash_is_unified((uint32_t)sighash)) {
      have_unified = true;
      break;
    }
  }
  if (have_unified && !unified_ctx_build(psbt, &unified)) {
    ESP_LOGE(TAG, "Missing utxo data for a unified-sighash signature");
    goto cleanup;
  }

  /* Classify everything up front, then freeze the inputs we will not sign.
   * Bailing on a snapshot failure rather than signing unprotected. */
  bool signable_any = false;
  for (size_t i = 0; i < num_inputs; i++) {
    plan[i].owner = psbt_classify_input(psbt, i, is_testnet);
    if (input_is_signable(psbt, i, plan[i].owner.ownership, policy)) {
      signable_any = true;
      plan[i].sig_baseline = input_signature_count(psbt, i);
      continue;
    }
    plan[i].denied = true;
    if (!capture_input_state(psbt, i, &plan[i])) {
      ESP_LOGE(TAG, "Failed to snapshot denied input %zu; refusing to sign", i);
      goto cleanup;
    }
  }

  if (!signable_any)
    goto cleanup;

  /* Cache shared sighash midstates so per-input signing is O(n), not O(n^2). */
  wally_psbt_signing_cache_enable(psbt, 0);

  for (size_t i = 0; i < num_inputs; i++) {
    input_ownership_t ownership = plan[i].owner;

    if (plan[i].denied)
      continue;

    signing_path_t paths[REGISTRY_MAX_OWN_KEYS];
    size_t num_paths = input_signing_paths(&ownership, paths);
    if (!num_paths)
      ESP_LOGE(TAG, "Invalid signing path for input %zu", i);

    struct ext_key *keys[REGISTRY_MAX_OWN_KEYS] = {0};
    for (size_t p = 0; p < num_paths; p++) {
      if (!key_get_derived_key_components(paths[p].path, paths[p].len,
                                          &keys[p])) {
        ESP_LOGE(TAG, "Failed to derive key %zu for input %zu", p, i);
        continue;
      }
      plan[i].attempted = true;
      memcpy(plan[i].signing_pubkeys[plan[i].num_signing_pubkeys++],
             keys[p]->pub_key, EC_PUBLIC_KEY_LEN);
    }

    size_t input_sighash = 0;
    if (wally_psbt_get_input_sighash(psbt, i, &input_sighash) != WALLY_OK)
      input_sighash = 0;
    if (psbt_sighash_is_unified((uint32_t)input_sighash)) {
      signatures_added += unified_sign_input(psbt, i, keys, num_paths,
                                             &unified);
      for (size_t p = 0; p < num_paths; p++)
        bip32_key_free(keys[p]);
      continue;
    }

    for (size_t p = 0; p < num_paths; p++) {
      if (!keys[p])
        continue;
      /* With no chain code libwally matches the key by its public key, as
       * wally_psbt_sign does, without recomputing that public key. */
      memset(keys[p]->chain_code, 0, sizeof(keys[p]->chain_code));
      int ret = wally_psbt_sign_bip32(psbt, keys[p], EC_FLAG_GRIND_R);
      if (ret == WALLY_OK)
        signatures_added++;
      else
        ESP_LOGE(TAG, "Failed to sign input %zu: %d", i, ret);
    }
    for (size_t p = 0; p < num_paths; p++)
      bip32_key_free(keys[p]);
  }

  wally_psbt_signing_cache_disable(psbt);

  for (size_t i = 0; i < num_inputs; i++)
    restore_input_state(psbt, i, &plan[i], result);

  /* Tally against the final PSBT rather than per call: what matters is
   * whether an input we cleared ended the pass holding a new signature, by
   * every key of ours it lists. */
  if (result) {
    for (size_t i = 0; i < num_inputs; i++) {
      if (!plan[i].attempted)
        continue;
      result->attempted++;
      if (input_signature_count(psbt, i) <= plan[i].sig_baseline)
        continue;
      if (input_signed_by_listed_keys(psbt, i, &plan[i]))
        result->signed_ok++;
      else
        result->missing_keys++;
    }
  }

cleanup:
  unified_ctx_free(&unified);
  for (size_t i = 0; i < num_inputs; i++)
    release_input_state(&plan[i]);
  free(plan);

  return signatures_added;
}

/* BIP-174 input field types. */
#define PSBT_IN_REDEEM_SCRIPT 0x04
#define PSBT_IN_WITNESS_SCRIPT 0x05

/* A key hash as miniscript's pk_h compiles it: OP_DUP OP_HASH160 <20 bytes>
 * OP_EQUALVERIFY. A match inside other pushed data only keeps key origins
 * that were not needed. */
static bool script_has_key_hash(const unsigned char *script, size_t len) {
  static const unsigned char prefix[] = {OP_DUP, OP_HASH160, HASH160_LEN};
  const size_t pattern_len = sizeof(prefix) + HASH160_LEN + 1;
  for (size_t i = 0; i + pattern_len <= len; i++)
    if (memcmp(script + i, prefix, sizeof(prefix)) == 0 &&
        script[i + pattern_len - 1] == OP_EQUALVERIFY)
      return true;
  return false;
}

static bool input_has_key_hash(const struct wally_psbt_input *in) {
  static const uint32_t script_fields[] = {PSBT_IN_REDEEM_SCRIPT,
                                           PSBT_IN_WITNESS_SCRIPT};
  for (size_t i = 0; i < sizeof(script_fields) / sizeof(script_fields[0]);
       i++) {
    const struct wally_map_item *script =
        wally_map_get_integer(&in->psbt_fields, script_fields[i]);
    if (script && script_has_key_hash(script->value, script->value_len))
      return true;
  }
  for (size_t i = 0; i < in->taproot_leaf_scripts.num_items; i++) {
    const struct wally_map_item *leaf = &in->taproot_leaf_scripts.items[i];
    if (script_has_key_hash(leaf->value, leaf->value_len))
      return true;
  }
  return false;
}

/* Trimmed in place of what only a signer needs and the coordinator still
 * holds: previous transactions, key origins, taproot internal keys, output
 * scripts and unknown fields. What a finalizer needs stays, so the result
 * finalizes on its own as well as combined with the PSBT that was sent: a
 * previous transaction that is the only record of the script and amount an
 * input spends, leaf scripts under a script-path signature, and key origins
 * beside a key hash, where a finalizer finds the public key it stands for.
 * The transaction stays in the version the PSBT came in: a v2 PSBT carries it
 * in its inputs and outputs, sequences and required locktimes included, and
 * its tx-modifiable flags as the signer rules left them. Nothing is
 * allocated, so nothing can fail. */
void psbt_trim(struct wally_psbt *psbt) {
  if (!psbt)
    return;

  wally_map_clear(&psbt->global_xpubs);
  wally_map_clear(&psbt->unknowns);

  for (size_t i = 0; i < psbt->num_inputs; i++) {
    struct wally_psbt_input *in = &psbt->inputs[i];
    if (in->witness_utxo)
      wally_psbt_input_set_utxo(in, NULL);
    wally_psbt_input_set_taproot_internal_key(in, NULL, 0);
    if (!in->taproot_leaf_signatures.num_items)
      wally_map_clear(&in->taproot_leaf_scripts);
    if (!input_has_key_hash(in)) {
      wally_map_clear(&in->keypaths);
      wally_map_clear(&in->taproot_leaf_hashes);
      wally_map_clear(&in->taproot_leaf_paths);
    }
    wally_map_clear(&in->unknowns);
  }

  for (size_t i = 0; i < psbt->num_outputs; i++) {
    struct wally_psbt_output *out = &psbt->outputs[i];
    wally_psbt_output_set_redeem_script(out, NULL, 0);
    wally_psbt_output_set_witness_script(out, NULL, 0);
    wally_psbt_output_set_taproot_internal_key(out, NULL, 0);
    wally_map_clear(&out->keypaths);
    wally_map_clear(&out->taproot_leaf_hashes);
    wally_map_clear(&out->taproot_leaf_paths);
    wally_map_clear(&out->taproot_tree);
    wally_map_clear(&out->unknowns);
  }
}
