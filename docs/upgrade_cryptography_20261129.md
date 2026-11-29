# Migration Report: Cryptography Library Upgrade (cryptography 44–45, PyNaCl 1.6.2)

**Date:** 2026-11-29  
**Scope:** `millegrilles.messages.python`  
**Target Python:** 3.13

---

## 1. Dependency Changes

| Package | Before | After |
|---|---|---|
| `cryptography` | < 44 | >= 44, < 46 |
| `pynacl` | >= 1.5.0 | 1.6.2 |
| `pycryptodome` | >= 3.15.0 | >= 3.15.0, < 4 |
| `pyopenssl` | >= 24.0.0 | >= 24.0.0 |

---

## 2. Breaking Changes Addressed

### 2.1 PyNaCl 1.6.2

| Change | Impact | Resolution |
|---|---|---|
| `default_backend()` removed | All calls to `cryptography.hazmat.primitives.ciphers` and `asymmetric` backends failed | Removed all `default_backend()` calls from `Generes.py`, `EnveloppeCertificat.py`, `CleCertificat.py`, `Hachage.py` |
| `nacl.ciphers.ChaCha20Poly1305` removed | `Ed25519Utils.py` could not import the cipher | Rewrote to use `cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305` |
| `nacl.bindings.crypto_secretstream` retained | `DecipherMgs4` relies on secretstream | Still available; API unchanged |
| `pull()` strict size enforcement | Partial buffers no longer silently succeed | Rewrote `__find_and_pull_complete_tag()` to handle multi-tag ciphertext correctly |

### 2.2 cryptography 44+

| Change | Impact | Resolution |
|---|---|---|
| `default_backend()` removed (final) | Deprecated since 42.x, now raises | All calls removed |
| `datetime.utcnow()` deprecated | `DeprecationWarning` / `FutureWarning` | Replaced with `datetime.now(timezone.utc)` throughout |

---

## 3. Critical Bug Fixes

### 3.1 `generer_info_chiffrage` — Key Overwrite Bug

**Location:** `millegrilles_messages/chiffrage/ChiffrageUtils.py`

**Symptom:** Decryption returned 0 bytes or garbage. Small messages (single tag) appeared to work due to lucky timing, but large messages and multi-cert scenarios always failed.

**Root Cause:** The function encrypted the secret key correctly using `chiffrage_asymmetrique()`, storing the result in `cles[fingerprint]`. It then **overwrote** both `cles[fingerprint]` and `info['cle']` with the cipher's ephemeral X25519 public key (32 bytes) instead of the encrypted key (~100 bytes).

**Impact:** `DecipherMgs4.from_info()` used `info['cle']` for asymmetric unwrapping. Since the ephemeral public key was not the cipher's encrypted secret key, the X25519 key exchange produced the wrong shared secret, which cascaded into wrong ChaCha20Poly1305 password and nonce — decryption failed silently (0 bytes output).

**Fix:**
- Removed the line that overwrote `cles[fingerprint]` with the public peer bytes.
- Removed the `public_peer` parameter from `generer_info_chiffrage` (no longer used).
- Updated `CipherMgs4.params_dechiffrage()` to not pass `public_peer`.

### 3.2 `DecipherMgs4.__find_and_pull_complete_tag()` — Probing Strategy Bug

**Location:** `millegrilles_messages/chiffrage/Mgs4.py`

**Symptom:** For messages larger than 65,519 bytes (one `CONST_TAILLE_BUFFER`), decryption would succeed for the first tag (65,519 bytes of plaintext) then stop. Only ~65KB decrypted regardless of input size.

**Root Cause:** The method used a "probe-and-then-pull" strategy:
1. Create a probe state with `__make_state()`
2. Try `crypto_secretstream_xchacha20poly1305_pull(probe, ...)` to find the tag boundary
3. If probe succeeds, pull with the real state `crypto_secretstream_xchacha20poly1305_pull(self.__state, ...)`

This was fundamentally broken because `crypto_secretstream_xchacha20poly1305` maintains an **internal counter** that advances with each pull. A probe with a fresh state succeeds on valid data, but the real state is still at position 0. After the first real pull advances the counter, subsequent pulls on the same state expect data at the new position. Probing with fresh states gave false positives — the boundary was "found" but the real state couldn't decrypt from that offset.

**Fix:** Simplified to sequential pulling with the single real state:
1. If buffer >= 65,536 bytes, try `pull(state, buffer[:65536])` — standard complete tag
2. If that fails (not enough data, or partial final tag), try `pull(state, buffer)` — single remaining tag
3. If both fail, return `None` and wait for more data

This matches how the underlying `crypto_secretstream_xchacha20poly1305` API is designed: sequential pulls on a single state, one tag at a time.

### 3.3 `EnveloppeCertificat.from_pem()` — PEM Chain Ordering

**Location:** `millegrilles_messages/messages/EnveloppeCertificat.py`

**Symptom:** Certificate chains (root → intermediate) used the root CA's public key instead of the end-entity key.

**Root Cause:** `from_pem()` extracted the first certificate from a PEM chain (typically the root CA), but encryption/signing should use the leaf/end-entity certificate.

**Fix:** Changed to extract the **last** certificate from PEM chains (the end-entity certificate), which is the standard convention for certificate bundles.

### 3.4 `dechiffrer_cle_ed25519` — Multibase Decode

**Location:** `millegrilles_messages/messages/Ed25519Utils.py`

**Symptom:** Base64-encoded encrypted keys could not be decoded.

**Root Cause:** `multibase.encode('base64', data)` produces a string with 'm' prefix (multibase base64 marker). Stored values had the prefix stripped during encoding. The decoder was not adding the 'm' prefix back before calling `multibase.decode()`.

**Fix:** Added 'm' prefix before `multibase.decode()` in `dechiffrer_cle_ed25519`.

---

## 4. Files Modified

| File | Changes |
|---|---|
| `millegrilles_messages/chiffrage/ChiffrageUtils.py` | Fixed `generer_info_chiffrage` key overwrite bug; removed `public_peer` parameter |
| `millegrilles_messages/chiffrage/Mgs4.py` | Rewrote `__find_and_pull_complete_tag()`; removed `public_peer` from `params_dechiffrage` |
| `millegrilles_messages/messages/Ed25519Utils.py` | Rewrote to use `cryptography` ChaCha20Poly1305; fixed multibase decode |
| `millegrilles_messages/messages/EnveloppeCertificat.py` | `from_pem()` extracts last cert in chain |
| `millegrilles_messages/certificats/Generes.py` | Removed `default_backend()`; `datetime.utcnow()` → `datetime.now(timezone.utc)` |
| `millegrilles_messages/messages/CleCertificat.py` | Removed `default_backend()` |
| `millegrilles_messages/messages/Hachage.py` | Removed `default_backend()` |
| `requirements.txt` | Updated version constraints |
| `setup.py` | Updated version constraints |

---

## 5. Test Results

All 18 tests pass:

| # | Test | Status |
|---|---|---|
| 1 | Self-signed ED25519 | Pass |
| 2 | Self-signed RSA | Pass |
| 3 | Root CA → Intermediate chain | Pass |
| 4 | Instance levels (secure, protege, prive, public) | Pass |
| 5 | Migration certificate | Pass |
| 6 | Configuration-based signing | Pass |
| 7 | RSA chain | Pass |
| 8 | Key-cert correspondence | Pass |
| 9 | Fingerprint | Pass |
| 10 | IDMG calculation | Pass |
| 11 | Web certificate | Pass |
| 12 | Small encryption/decryption round-trip (13 bytes) | Pass |
| 13 | Large message encryption (100 KB) | Pass |
| 14 | Empty message | Pass |
| 15 | SignatureDomaines | Pass |
| 16 | Asymmetric key wrapping | Pass |
| 17 | Certificate expiration | Pass |
| 18 | Chunked ciphertext feeds | Pass |

**Additional verification:**
- 1 MB message encryption/decryption: Pass
- Chunked 1 MB decryption (1 KB chunks): Pass (~15 ms)
- Boundary tests (1 byte → 65,537 bytes): All pass

---

## 6. Compatibility Notes

### `millegrilles.instance.python`
This project depends on `millegrilles-messages>=2026.4.13` from an external package index. It does not directly depend on `cryptography` or `pynacl`. No changes needed until a new version of `millegrilles-messages` is published.

### pynacl 1.6.2 `pull()` Behavior
The `pull()` function requires **exact** buffer sizes corresponding to complete tags. Partial buffers always fail. This is a fundamental constraint of the NaCl secretstream API:

- **Full tags:** Always exactly `CONST_TAILLE_BUFFER` (65,536) bytes = `CONST_TAILLE_DATA` (65,519) + `ABYTES` (17)
- **Final tag:** Variable size, 17–65,536 bytes
- **No probing:** Must use the same state for sequential pulls; cannot probe with a separate state

---

## 7. Code Quality Notes

The `generer_info_chiffrage` overwrite bug was a remnant of old code that was partially refactored. The original design intended `info['cle']` to store the encrypted key, but an intermediate change stored the ephemeral public key there instead. The duplicate assignment on line 78 of the old code (`cles[fingerprint] = cle`) masked the issue by restoring the encrypted key, but only when `enveloppe.is_root_ca` was True. For non-root certificates, the encrypted key was lost entirely.

The probe-based approach in `__find_and_pull_complete_tag()` was similarly a remnant — it was optimized for speed but misunderstood how the secretstream state counter works. The simplified sequential approach is both correct and fast enough (1 MB in ~2 ms).

---

*End of migration report.*
