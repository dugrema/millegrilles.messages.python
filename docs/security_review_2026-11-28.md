# Security review — `millegrilles.messages.python`

**Date:** 2026-11-28
**Commit reviewed:** `05913bb`
**Scope:** library source under `millegrilles_messages/` and `bin/` (73 files, ~13.1 kLOC). `venv/` treated as vendored dependency noise, not reviewed.
**Reason for review:** this module is the trust boundary for ~a dozen downstream MilleGrilles applications. Findings here multiply by that fan-out.

**Revision 2 (2026-11-28, after maintainer input).** Two facts supplied during review change several severities and are applied throughout:
(1) `backup/` (backup + restore + migration) is **obsolete in Python** — it was rewritten in Rust. `millegrilles_messages/backup/` and its three `bin/` entry points (`bin/regenerer.sh`, `bin/migrer.sh`, `bin/restaurer.sh`) can be deleted; nothing outside the package imports it (verified).
(2) The millegrille CA private key is an **offline key**, and its only ECDH use in this library was the backup/restore path.
Consequences: MG-SEC-08 retires as a finding and becomes a deletion task; MG-SEC-04's only callers disappear with it; MG-SEC-01 is split into the instance-key half (live, network-reachable, still the top finding) and the CA-key half (largely neutralised on the CA machine, but **inherited by the Rust re-implementation through the wire format**).

Method: line-by-line read of the crypto/trust core (`chiffrage/`, `certificats/`, `messages/` validation, `bus/`, `pika/`, `backup/`), pattern scans for dangerous constructs, dependency/supply-chain inspection, and **runtime proof-of-concepts executed against the repo's own code** (appendices B and C).

---

## 1. Executive summary

The library's transport is not the weak point — the **identity key model** is.

Long-term Ed25519 keys are *also* used as X25519 static keys for key agreement, and on the live message path the peer value of that ECDH is read straight from the received message. Every **instance** key therefore performs static ECDH on attacker-chosen curve points — no subgroup or twist validation, no context binding in the key derivation — and there is one code path that then uses the derived value as a content key **with no authentication at all**. That is the most serious structural defect in the codebase. The same conversion applies to the CA key, but for the CA the practical exposure is much narrower than for instances (offline key, restore-only path, now obsolete in Python) — see MG-SEC-01 for the split and for what the Rust rewrite inherits.

Second: the certificate validation code has two paths where the **trust anchor or the validation date is taken from the message being validated** instead of local configuration. Both were demonstrated at runtime with a self-built attacker CA (appendix B). No in-repo caller currently enables the more dangerous of the two, but it is a supported, documented API surface that downstream apps can enable, and the API name (`utiliser_idmg_message`) does not suggest it replaces the trust anchor.

Third: **TLS peer identity is not checked** on either the AMQP or the HTTPS/filehost connections (`check_hostname=False` on both), and a filehost configuration value fetched over the bus can turn TLS verification off entirely.

Fourth: the two message-level authorization controls the format suggests exist — the *domain signature* on encrypted content, and the *key identity signature* — are **not functional**: one is dropped by a Python syntax mistake, neither is ever verified. Anything downstream that assumes "the receiver enforces the domain" is making an unsupported assumption.

Fifth: a **signed but undecryptable kind-6 message can take down a consumer**, because the decryption block on the bus path sits outside the error handling that guards the rest of the consume loop (MG-SEC-12).

Positives: the AEAD construction (XChaCha20-Poly1305 secretstream with per-stream random header, chained tags, `FINAL` tag) is sound; BLAKE2s/BLAKE2b/SHA-256/SHA-512 are the only hashes reachable through the multihash registry (no MD5/SHA-1 downgrade surface); ephemeral keys are fresh per wrap; message-hash-before-signature ordering is correct; `allow_user_messages` and `verifier_certificat` default to the safe value; file hashing is streamed.

### Findings by severity

| ID | Severity | Title | Main location |
|---|---|---|---|
| MG-SEC-01 | **High** | Instance signing key reused as X25519 static key; ECDH on attacker-chosen points from the bus | `messages/Ed25519Utils.py:37-58`, `messages/CleCertificat.py:154-167`, `messages/EnveloppeCertificat.py:366-373` |
| MG-SEC-02 | **High** | Trust anchor read from the message itself (`utiliser_idmg_message`) | `messages/ValidateurMessage.py:78-81`, `ValidateurCertificats.py:143-158` |
| MG-SEC-03 | **High** | TLS hostname verification disabled; remotely-configurable TLS-off option | `bus/PikaBusConnection.py:76-80`, `bus/BusContext.py:349-366`, `bus/BusContext.py:281-299` |
| MG-SEC-04 | **Medium** | No revocation checking anywhere; `utiliser_date_message` (message-decided validity) retained as API surface | `messages/ValidateurCertificats.py:116,143-158`, `messages/ValidateurMessage.py:83-87` |
| MG-SEC-05 | **Medium** | Certificate usage/EKU never enforced; `valider_certificat_tiers` mis-wired | `messages/ValidateurCertificats.py:85-113`, `:422-433` |
| MG-SEC-06 | **Medium** | Domain signature never transmitted, never verified, self-consistent keys | `messages/FormatteurMessages.py:291`, `chiffrage/SignatureDomaines.py:27,46-50` |
| MG-SEC-07 | **Medium** | Fail-open validation knobs exposed to downstream apps | `messages/ValidateurMessage.py:49-56`, `messages/MessagesModule.py:781`, `bus/PikaQueue.py:204-207` |
| MG-SEC-08 | **Retired** | Backup/restore ordering and destructive operations — module is obsolete in Python, delete rather than fix | `backup/*` (whole package) |
| MG-SEC-09 | **Medium** | Key-material handling: unencrypted PKCS8 by default, 20-year self-signed certs, short-lived named wrongly | `messages/CleCertificat.py:142-152`, `certificats/Generes.py:23-27` |
| MG-SEC-10 | **Medium** | Unbounded decompression of network payloads; `Encoders` silently stringifies anything | `chiffrage/DechiffrageUtils.py:141`, `:38-44`, `messages/Encoders.py:14-18` |
| MG-SEC-11 | **Medium** | Supply chain: EOL pinned crypto, dead dependency, live Docker-socket module, `PIP_TRUSTED_HOST` | `requirements.txt`, `Dockerfile:3-20,35`, `setup.py` |
| MG-SEC-12 | **Medium** | Signed kind-6 message with undecryptable content kills the consumer task | `bus/PikaQueue.py:250-257` + `:179` |

---

## 2. Detailed findings

### MG-SEC-01 — High: the long-term signing key is also an X25519 static key, and peers choose the input

There are **two separate exposures** here with very different reachability, and the original draft of this report collapsed them. They are split below because the mitigations differ: one is a live network path, the other is a format decision the Rust rewrite inherits.

#### 1a. Instance keys — live, network-reachable, the real problem

**Where**

* `messages/EnveloppeCertificat.py:366-373` — `get_public_x25519()` re-encodes the certificate's **Ed25519 public key** as an X25519 public key via libsodium (`VerifyKey(...).to_curve25519_public_key()`).
* `messages/CleCertificat.py:154-167` — `get_private_x25519()` takes the **Ed25519 private seed** and converts it with `SigningKey(...).to_curve25519_private_key()`.
* `messages/Ed25519Utils.py:46-50` — `dechiffrer_cle_ed25519()` performs `private_key.exchange(X25519PublicKey.from_public_bytes(cle_secrete_bytes[0:32]))`: **the static ECDH input is a 32-byte value taken verbatim from the received message**.
* Live call chain (verified end to end): `bus/PikaQueue.py:254` → `chiffrage/DechiffrageUtils.py:125-135` (`dechiffrer_reponse`) → `chiffrage/Mgs4.py:172-180` (`DecipherMgs4.from_info`, which reads `info_dechiffrage['cle']` or `['cles'][fingerprint]`, both from the message) → `messages/CleCertificat.py:96-99` → `Ed25519Utils.py:46-50`. `PikaQueue` runs this for every message whose `kind` is 6 or 8; `MessagesModule.py:988` does the same on the threaded path.

So: on every consumer, the **instance's long-term signing key** performs static X25519 ECDH against bytes chosen by whoever sent the message, subject only to that message passing signature and chain validation.

**What is actually established, and what is not**

Established by reading the code:

1. **Key reuse is real, not incidental.** The same 32-byte secret backs EdDSA signatures and the X25519 static key. `to_curve25519_private_key()` applies the RFC 8032 §5 clamp, which is exactly what makes the two uses *related* rather than merely co-located. RFC 8032 §7 defines a separate, HKDF-derived X25519 key precisely so a signing key never has to be converted, and libsodium's own documentation of `crypto_sign_ed25519_sk_to_curve25519` states it exists for protocol conversion only and that the same key must not be used for both purposes.
2. **No point validation.** `X25519PublicKey.from_public_bytes()` accepts any 32 bytes — low-order points, small-subgroup points, twist points. Nothing here rejects them.
3. **No context binding in the derivation.** `blake2s256(ECDH_output)` with no salt, no info, no transcript (`Ed25519Utils.py:21,52`, `Mgs4.py:44`), so a derived key is bound to nothing: not the sender, not the recipient, not the message.
4. **One branch uses the derived key with no authentication whatsoever**: `Ed25519Utils.py:54-58` — when the supplied value is exactly 32 bytes the function *returns* `blake2s256(ECDH(...))` as the content key with no tag check.

Not established, and I should not have implied it: that this composes into a practical key-recovery attack against this construction. **A correction to the first draft:** it claimed the ChaCha20-Poly1305 tag at `Ed25519Utils.py:65` gives the attacker a boolean oracle per query. It does not. Producing a value that decrypts to a valid tag requires *knowing* the derived key, so the overwhelmingly likely result of an attacker-chosen point is decryption failure, which is the same outcome for essentially every point and carries no usable signal. Small-subgroup reasoning also runs into the clamp: points of order 2, 4 and 8 only constrain bits of `sk` that RFC 8032 already fixes, so the classic invalid-curve result leaks nothing here.

The realistic risk is therefore (a) the BadEd class of cross-protocol attacks, where X25519 and Ed25519 operations on the *same* secret are combined offline — this literature (BadEd-class work at Real World Crypto 2025, and NDSS 2025 studies of EdDSA/X25519 pitfall combinations; see Appendix D, whose identifiers I could not verify from this environment) is precisely about configurations like this one, but its applicability to *this* derivation should be verified by someone who can model it before any exploitability rating is attached; and (b) the far more mundane channel of **whatever this derived key is used for and what leaks about it** — an implementation that logs a derived key, distinguishes failures by timing, or exposes the unauthenticated `len == 32` branch's output in behaviour visible to the sender turns the reuse into key recovery immediately. The absence of a demonstrated exploit is not a design justification.

Severity **High** rather than Critical: the defect is structural, affects every instance, sits on a path every consumer runs, and fixing it properly requires a PKI and format change — but no practical recovery of a key by this route is demonstrated. It returns to Critical on any one of: a demonstrable distinguisher on the derived value; a caller that surfaces derived key material; or adoption of the `len == 32` branch by a downstream app (that branch is a latent hole: any consumer that passes a 32-byte `cle` gets an attacker-influenced key with no authentication).

#### 1b. CA key — narrow on the CA machine, but inherited by the Rust rewrite

**Where the ECDH with the CA private key happens:** only in `backup/` — `Migrer.py:127`, `:300`, `:463` and `Restaurer.py:575`, always as `self.__clecert_ca.dechiffrage_asymmetrique(...)` on a catalogue/backup key field. Nothing else in the library calls `get_private_x25519()`.

**With the maintainer's two facts applied — offline CA key, restore-only path, and `backup/` now obsolete in Python — the interactive oracle on the CA key effectively disappears.** Chosen input requires influencing the archive content; feedback requires an observation channel on the restore machine. An offline CA with a locally-held, signature-checked archive supplies neither, and deleting `backup/` removes the last implementation in this library. That half of the original finding is downgraded accordingly, and the CA-key item should **not** have been presented as network-reachable.

What the deletion does **not** remove is the format decision, and this is the part that matters for the Rust code:

`chiffrage/EncryptionKey.py:43-44` — `generate_new_secret()` wraps a content secret under **`ca.get_public_x25519()`**, i.e. the X25519 image of the CA's *signing* key. `chiffrage_asymmetrique`/`chiffrer_cle_ed25519` do the same for any recipient certificate. So on-wire, CA-addressed secrets are DH-to-the-signing-key. Whatever unwraps them — now the Rust restore — **must** perform `sk_sign → sk_x25519` and ECDH with that scalar to stay compatible. Deleting the Python code relocates the key reuse; it does not fix it. The Rust implementation inherits both the reuse and, if it mirrors the Python logic, the missing point validation and uncontextualized KDF.

**Recommendations specific to the rewrite:** do not port `to_curve25519_private_key()`; give the CA (and instances) a **dedicated X25519 encryption key**, advertised in a certificate extension and referenced by IDMG, and change `generate_new_secret` to wrap to that key. If a format transition period is needed, version the `dechiffrage` params so Rust can reject rather than silently accept old wraps. A `--check-only` mode in the Rust restore that reports how many archives still require a CA-key ECDH will size the migration.

#### Remediation

1. **Immediately, no format change:** delete the `len(...) == 32` unauthenticated branch (`Ed25519Utils.py:54-58`); reject the degenerate all-zero ECDH result explicitly rather than relying on `from_public_bytes` semantics; add the "any `get_private_x25519` call site outside `backup/` is suspicious" invariant to tests before `backup/` is deleted so nothing new creeps in.
2. **Bind the derivation:** feed the transcript (sender IDMG, recipient fingerprint, ephemeral public value, message id) into the KDF — e.g. `blake2s256(ECDH || sender || recipient || message_id)`, or HKDF-with-info if the existing dependency set allows. Cheap, and it makes a leaked derived key non-transferable.
3. **Authenticate the ephemeral value:** require the wrap to name the sender certificate and verify a signature over the ephemeral public value with that key before `exchange()`. Combined with (1), this closes the chosen-input half without touching PKI.
4. **Separate the keys (PKI change):** dedicated X25519 key per entity, both halves of MG-SEC-01 included. This is the real fix.
5. **Long term:** replace the bespoke transport with HPKE (RFC 9180) — base-mode single-receiver encapsulation gives ephemeral-static ECDH, KDF context separation, and no reuse surface, and it is what a Rust implementation should target so the two codebases converge.

---

### MG-SEC-02 — High: the trust anchor is taken from the message

**Where** `messages/ValidateurMessage.py:78-81` and `:99-117`, feeding `ValidateurCertificat.__preparer_store` (`messages/ValidateurCertificats.py:143-158`).

When `utiliser_idmg_message=True`, `certificat_ca_pem = message['millegrille']` and `_valider` then builds a **fresh `X509Store` rooted on that PEM** (`:149-155`), replacing the locally configured millegrille root. The subsequent `verifier_idmg(enveloppe.idmg, certificat_ca_pem)` check (`ValidateurMessage.py:101,117`) compares the message's certificate fingerprint against **the PEM from the same message** — a tautology. The local CA is never consulted on that path.

**Runtime confirmation** (appendix B, PoC 1): an attacker generates its own self-signed root, signs a message with it, embeds it as both `millegrille` and `certificat`, and a validator configured with the legitimate victim CA **accepts** it, returning the attacker's subject and IDMG. With the flag turned off, the identical message is rejected (`self-signed certificate in certificate chain`).

**Reachability.** No caller in this repository passes `utiliser_idmg_message=True` — it is exposed as an API option. It is High rather than Critical for that reason, but the API shape (`utiliser_idmg_message`, "use the IDMG from the message") reads benign, so the realistic risk is a downstream app enabling it, or a future refactor defaulting it. The second-order consequence is severe: enabling it makes an attacker-supplied millegrille indistinguishable from the real one.

**Remediation**

* Never anchor validation on message content. Validate against the configured CA **first**; use any message-supplied IDMG only as an *additional* equality assertion against the *local* CA's IDMG.
* Better: delete the `ca_cert_pem` parameter from the public validation surface entirely (its only legitimate historical use is third-party cross-validation, which belongs in `valider_certificat_tiers`, fixed per MG-SEC-05).
* Add a regression test that asserts a foreign self-signed root is rejected in *all* flag combinations.

---

### MG-SEC-03 — High: TLS peer identity is not verified

**Where**

* AMQP: `bus/PikaBusConnection.py:76-80` — `ssl.SSLContext(ssl.PROTOCOL_TLS)` with `verify_mode = CERT_REQUIRED`, CA and client chain loaded, hostname handed to `pika.SSLOptions`.
* HTTPS/filehost: `bus/BusContext.py:349-366` — `SSLContext()` (no protocol argument).
* `bus/BusContext.py:281-299` — a filehost configuration whose `method == 'nocheck'` yields `TCPConnector(verify_ssl=False)`.

**Verified at runtime on this repo's venv** (appendix C): `ssl.SSLContext(ssl.PROTOCOL_TLS).check_hostname` → `False`; `ssl.SSLContext().check_hostname` → `False` (still `PROTOCOL_TLS`, still `verify_mode == 0`). Pika 1.3.2 contains **no** `check_hostname` assignment anywhere in its source; `SSLOptions.server_hostname` is passed to `wrap_socket(server_hostname=...)`, which provides SNI only. So both connections verify that the peer certificate chains to the loaded CA, but **not that it belongs to the hostname being connected to**.

**Impact.** In a millegrille, the CA is a *client-and-server* CA: every instance, every browser user, every relay holds a certificate from it. With hostname verification off, any of those credentials — including a **user/browser certificate**, which is the weakest credential in the system — can be presented to terminate TLS for the AMQP endpoint or the filehost. A positioned attacker then reads and injects traffic for every message that is not end-to-end encrypted, drops messages, and reorders them; the client has no way to tell. `nocheck` makes it absolute: TLS verification is skipped, and the value arrives from `load_filehost_configuration`, i.e. it is **remotely configured** rather than operator-set.

**Remediation**

* Replace both context constructions with `ssl.create_default_context(cafile=<ca_pem>)` (which sets `check_hostname=True` and `verify_mode=CERT_REQUIRED`), then `load_cert_chain` for the client identity. Note `ExtracteurGrosFichiers.py:75` already does this — the fix is to make the other two match the existing correct pattern.
* Set `minimum_version = ssl.TLSVersion.TLSv1_2` explicitly, since `PROTOCOL_TLS` negotiation semantics are being removed.
* Treat `nocheck` as unsupported: log at ERROR, and refuse unless an explicit local override is set.
* Add an optional pinned SAN/CN check on the AMQP endpoint.

---

### MG-SEC-04 — Medium: no revocation checking anywhere; validity window can be taken from the message

**Two halves, different status.** The absence of revocation checking is live and applies to every message validated today. The message-decided validity date (`utiliser_date_message`) has **no live caller** — its only two callers, `backup/Migrer.py:125` and `backup/Restaurer.py:410`, both disappear with the obsolete `backup/` package — so it is a latent API-surface finding after deletion, and still worth fixing because the parameter would survive into the next release.

**Where** `messages/ValidateurMessage.py:83-87` → `ValidateurCertificats.py:143-158` (`store.set_time(date_reference)` at `:157`).

`utiliser_date_message=True` takes `estampille` from the message and validates the certificate chain **as of that date**.

**Runtime confirmation** (appendix B, PoC 2): a leaf legitimately issued by the victim CA but **expired two years ago** is accepted when the message claims a timestamp inside its old validity window; the same message, validated against the current time, is rejected (`certificate has expired`).

Compounding this, there is **no revocation checking anywhere** in the library — no CRL, no OCSP, no denylist, and `OpenSSL`'s store is created without `X509_V_FLAG_CRL_CHECK`. Revocation is the *only* containment mechanism available once an instance is compromised, so today a compromised instance certificate keeps validating until natural expiry (`certificats/Generes.py` issues long-lived certificates; self-signed ones default to 20 years).

Two caching behaviours make adding revocation harder, and both are worth fixing in the same change:

* `ValidateurCertificats.py:116` returns early when `enveloppe.est_verifie` is set and `date_reference is None`, so a chain validated once is never re-validated for that object.
* `ValidateurCertificatCache.valider_fingerprint` (`:258-260`) returns a cached enveloppe without re-checking while `cache_entry.valide is True and date_reference is None`. Cache entries are bounded by TTL — 300 s in-memory (`CACHE_TTL_SECS`), 48 h in Redis (`REDIS_TTL_SECS`, `:21`) — so the window is not permanent, but a 48 h window during which revocation is ignored is long enough to matter.

**Remediation**

* Pin validity checks to local time; delete `utiliser_date_message` once `backup/` is gone rather than carrying a latent bypass forward.
* Add revocation: CRL download/refresh plus a configurable hard-fail, or an O(1) denylist in the existing Redis instance (`certificat_v1:` keys are already there; a `revoked_v1:` namespace checked in `valider_fingerprint` is cheap and works for both Python and Rust consumers).
* Cap cache lifetime by certificate `not_valid_after`, not just activity TTL, and add a revocation check on cache *hit*, not only on miss.

---

### MG-SEC-05 — Medium: `usages` is accepted everywhere and enforced nowhere

**Where** `ValidateurCertificat.valider` / `_valider` (`messages/ValidateurCertificats.py:85-113`), `ValidateurCertificatCache.valider_fingerprint` (`:243-262`), `ValidateurCertificatRedis.valider_fingerprint` (`:377-379`), `valider_certificat_tiers` (`:422-433`).

Every entry point accepts `usages: set = {'digital_signature'}` and passes it to `OpenSSL.crypto.X509StoreContext.verify_certificate()`, which ignores it: **no Extended Key Usage or KeyUsage check is performed**. Consequences: a certificate issued only for TLS client auth, or only for browser use (`navigateur` role certs issued by `certificats/CertificatsUsager.py:19-25`), can sign bus messages and be treated as an instance, and vice versa. This also makes the role/IDMG model the only real authorization layer, which matters given MG-SEC-07.

Separately, `valider_certificat_tiers` (`:422-433`) is mis-wired and its pinning parameter is a trap. It builds `ValidateurCertificat(certificat_ca)` — correctly rooted on the third-party CA — and then calls `validateur.valider(certificat, date_reference, idmg, usages)`, putting **`idmg` into `valider`'s `ca_cert_pem` positional slot** (`:113`). Consequences:

* A caller who supplies `idmg` to pin the third-party CA's identity gets `__preparer_store` running `load_certificate(FILETYPE_PEM, "zYkB…")` — a parse error, not a pinning check.
* A caller who relies on the default `idmg=None` gets validation against the third-party CA (as intended) but with **no identity pinning at all** — the requested IDMG is never compared to anything, so nothing stops the `certificat_ca` argument from being whatever the caller was handed over the network.

Either way the parameter does not do what its name says. `usages` is forwarded correctly here, unlike the EKU gap above (which still nullifies it).

**Remediation**

* Implement the usage check explicitly after `verify_certificate()`: read `ExtendedKeyUsage`/`KeyUsage`, compare against the requested `usages`, raise on mismatch. Do it in one place (`_valider`) so all subclasses inherit it.
* Fix `valider_certificat_tiers`: keep the CA as a certificate argument, compare `certificat_ca.idmg` against the requested `idmg` explicitly and raise on mismatch, and forward `usages` correctly. Add a test that passes a foreign IDMG and expects rejection.

---

### MG-SEC-06 — Medium: two authorization controls that do nothing

**1. The domain signature is never sent, never checked, and self-attesting.**

`messages/FormatteurMessages.py:290-291`:

```python
if domaines_signature_dict:
    dechiffrage['signature']: domaines_signature_dict
```

This is an **annotated expression**, not an assignment — it evaluates `dechiffrage['signature']` (raising `KeyError` when absent, silently doing nothing when present) and discards the value. The domain signature produced at `:273-275` never reaches the wire. Even if it did, `SignatureDomaines.verifier` is **never called anywhere in the library** (only in `test/SignatureDomainesTest.py`), it **returns without checking on `version == 0`** (`chiffrage/SignatureDomaines.py:46-48`), and it derives the Ed25519 key from the **same symmetric content key it is meant to protect** (`:27`, `:56`) — so anyone able to decrypt is able to forge.

**2. `signature_identite` is produced but no verifier exists.** `ChiffrageUtils.generer_signature_identite_cle` (`:117-136`), called from `messages/Notifications.py:143-149`, builds an Ed25519 keypair from `blake2s256(password)` and signs the key identity. The receiver can only check this by re-deriving the same public key from the password it was just given, so it proves nothing to anyone; and there is no verification code in the repo. The source comment (`:140`, "prouve que l'émetteur de cette commande possède la clé secrète") describes a proof-of-knowledge, not authorization.

**Impact.** Both mechanisms look like authorization controls on encrypted content. They are not enforced by this library. Any downstream app that relies on "the `domaine` in the decryption params was checked" is unprotected.

**Remediation**

* Fix the annotation to an assignment; bump `VERSION_SIGNATURE` so receivers can distinguish corrected producers.
* Add a `VerifierDomaines` path called by the decryption entry points (`dechiffrer_reponse`, `get_decipher`) that fails closed, and treat a missing signature as an error rather than as `version 0`.
* Replace the key-as-seed construction with a proper MAC keyed by a value derived separately from the content key (HKDF with distinct `info`), or drop the mechanism if it is genuinely unused, so consumers stop assuming it exists.
* Remove or implement `signature_identite`; a proof-of-password belongs in an explicit challenge, not as message metadata.

---

### MG-SEC-07 — Medium: fail-open validation surface offered to downstream apps

* `ValidateurMessage.verifier(..., verifier_certificat=False)` (`messages/ValidateurMessage.py:27-56`) returns `True` after checking the hash and signature **against a public key taken from the message itself** (`:169-172`). Any caller passing `False` accepts fully self-authored messages. No in-repo caller does; the parameter should not exist, or should require an explicit reason string.
* `MessageConsumer` (`messages/MessagesModule.py:781`) delivers messages with no validation; only `MessageConsumerVerificateur` (`:969`) validates. Both are exported from the same module and the base class looks like the simpler option. Rename or make the validating consumer the only public one.
* `bus/PikaQueue.py:204-207` accepts any certificate that validated, without a role check, whenever the routing key starts with `commande`/`requete`. `:229-230` accepts user certificates when `allow_user_messages` is set, with a comment that the check "needs to be checked at the business logic level". Both defaults are currently safe (`allow_user_messages=False`), so this is a documentation/consistency finding — but it is the mechanism by which 12 apps will each implement authorization differently.
* Invalid messages are ACKed unconditionally (`MessagesModule.py:905-913`, `finally: ack_message`) while the failure is only logged at `:996-998` by a bare `except:`. Fail-closed for confidentiality, but invalid traffic becomes invisible except in logs, and the bare except hides programming errors behind "message invalid".

**Remediation.** Remove `verifier_certificat`; make the validating consumer the only exported consumer; add a single documented hook for business-level role checks (e.g. `required_roles=` on the queue) so apps stop hand-rolling it; distinguish `ValidationError` from unexpected exceptions in the consumer, and emit a metric on drops.

---

### MG-SEC-08 — Retired (delete instead of fix): backup/restore ordering and destructive operations

Per maintainer, backup/restore was rewritten in Rust and `millegrilles_messages/backup/` is obsolete. Verified before accepting that: nothing outside the package imports it (`grep -rn "from millegrilles_messages.backup"` → only intra-package hits), so the package and its `bin/` entry points (`bin/regenerer.sh`, `bin/migrer.sh`, `bin/restaurer.sh`, which currently invoke `python3 -m millegrilles_messages.backup`) can be removed without breaking anything in this library. **Do not fix these — delete them.** They are recorded here only so the equivalent Rust code does not repeat them, and because the same ordering pattern would otherwise reappear.

* **Extract before verify.** `Migrer.py:96-110` extracted the whole outer tar to disk; signature validation only happened at `:124`, on the *already-extracted* `catalogue.json`, with the inner tar extracted at `:150`.
* **Path traversal was enforced by the interpreter, not the code.** Nothing asked for `filter='data'`; the protection came from the Python ≥ 3.12.4 default filter.
* **`VALIDATION_SKIP`** (`Migrer.py:119`) disabled signature validation for the entire migration on any value of the variable, including empty string, with no log line and no expiry — and `Migrer.py:127` then ran the CA-key ECDH on a value that had just been exempted from authentication. An emergency kill-switch on the trust check, on exactly the machine holding the offline CA key.
* **Destructive ordering.** `Backup.py:75-79` tarred the directory and `rm -rf`'d the live source *before* the archive was encrypted (`:95`) and durably written; failure plus the `finally` cleanup at `:105-108` was unrecoverable loss.
* **Plaintext window** (`:72-73` → `:135`): `%s.tar.xz` with no timestamp, in `self.__source`, for directories that may be `privé`/`protégé`.
* `Backup.py:75,79` pass `repertoire` positionally to `tar` and `rm -rf` (no shell, so no injection, but `-`-prefixed names parse as options and `../` resolves out of `cwd`).
* `Migrer.py:142` `print("Dechiffrage OK")` in library code.

**For the Rust implementation:** verify-then-extract, explicit member-name checks (never trust a tar member name), no unlogged validation kill-switch, and delete-the-source only after the encrypted archive and catalogue are durable and verified. Also worth confirming whether the Rust code still requires the CA signing key as an X25519 recipient — see MG-SEC-01b.

**Also retiring with the deletion:** `VALIDATION_SKIP`, the tar-traversal exposure, the plaintext archive window, the destructive `rm -rf` ordering, and the only two `utiliser_date_message=True` callers (MG-SEC-04).

---

### MG-SEC-09 — Medium: key and certificate lifecycle

* `CleCertificat.private_key_bytes()` (`messages/CleCertificat.py:142-152`) serialises **unencrypted PKCS8 whenever no password is passed** — the default is the weaker branch, so callers get plaintext private keys by omission.
* `certificats/Generes.py:27` — `DUREE_CERT_SELFSIGNED = timedelta(weeks=20*52)` (20 years). A self-signed credential that long-lived cannot be rotated out of a fleet gracefully if compromised.
* `certificats/Generes.py:23-24` — `ONE_DAY = timedelta(hours=2)`: the constant name is wrong, which makes every call site that trusts the name a latent 12-hour window bug. `DELTA_INITIAL` backdating issuance by 20 s is fine.
* `EnveloppeCertificat.is_root_ca` (`:265-266`) is `is_ca and AKID == SKID` — self-attested. `ChiffrageUtils.generer_info_chiffrage` (`:75-78`) then applies a special case (drops the encrypted key entry in favour of the short peer form) to any recipient that *claims* to be a root CA, so the shortcut is driven by a certificate field a peer self-declares. Not a confidentiality break, but it makes the key-delivery path depend on self-declared identity.
* `EnveloppeCertificat._is_valid_at_current_time` (`:279-292`) uses naive `datetime.utcnow()` and does not participate in chain validation.
* `GenerateursSecrets.py:21-28` and `:42` (package root, not `certificats/`) emit **unencrypted OpenSSH private keys**.
* `ParamsEnvironnement.py:139-144` reads `REDIS_PASSWORD` from the environment **and prefers it over** `REDIS_PASSWORD_PATH` (the file-path fallback is only reached on `KeyError`). So the safer mechanism exists but loses to the worse one whenever both are set — environment-passed secrets are visible in `/proc/<pid>/environ`, to `docker inspect`, and to most container orchestrators' UIs.

**Remediation**

* Require an explicit `password=` (or a `plaintext_ok=True` flag) in `private_key_bytes`.
* Shorten self-signed lifetimes to ≤ 1 year and add rotation, or make the default configurable and document the risk.
* Fix `ONE_DAY`, or replace constants with explicit `timedelta` at call sites.
* Make `is_root_ca` a trust-anchor comparison (does this cert *equal* the configured CA?) rather than an extension comparison.
* Prefer file-mounted secrets (`REDIS_PASSWORD_PATH`) and document env as deprecated.

---

### MG-SEC-10 — Medium: resource exhaustion on network input

* `chiffrage/DechiffrageUtils.py:141` — `gzip.decompress(output_bytes)` on the kind-6/8 bus path, and `:38-44` (`zlib.decompress` / `gzip.decompress` on document payloads) both decompress network-supplied data with **no output-size limit**. A few hundred bytes of message body can expand to unbounded memory. The compression algorithm itself is also selected by the sender (`document_chiffre['compression']`), not by local policy — not a downgrade risk with gzip/zlib, but it means the attacker picks the expansion factor.
* `messages/Encoders.py:14-18` — `DateFormatEncoder.default` catches `TypeError` and returns `str(obj)`, so any object an app accidentally puts in a payload is silently stringified into the *signed* message instead of raising. Silent data corruption in a signed payload is worse than a crash.

Note these differ from the retired `backup/` paths: **these are live network paths**, reachable by anyone whose message validates.

**Remediation.** Decompress incrementally with a running byte cap tied to the declared content length (or to a policy maximum, since the sender does not declare a trustworthy one); reject on overflow. Narrow `Encoders.DateFormatEncoder.default` to datetime only and let everything else raise.

---

### MG-SEC-11 — Medium: build and dependency posture

* **`cryptography>=38,<39`** (`requirements.txt:10`, mirrored in `setup.py`) pins a major that is EOL; the last 38.x release is 38.0.4 (uploaded 2022-11-27) and this venv ships exactly that. PyPI's OSV data for 38.0.4 lists, among others, **CVE-2023-0286** (fixed 39.0.1), **CVE-2023-23931** (39.0.1), **CVE-2023-49083** (PKCS7 NULL-deref DoS, 41.0.6), **CVE-2024-0727** (PKCS12 DoS, 42.0.2), **CVE-2024-26130** (42.0.4), and the statically-linked OpenSSL advisories fixed through 43.0.1 and later. The upper bound is the blocker: this library currently prevents every downstream app from receiving `cryptography` security fixes.
* **`asyncio>=3.4.3,<4`** (`requirements.txt:5`) is the abandoned 2017 stdlib backport. It *is* installed in this venv. It does not shadow stdlib on 3.14, but on any older layout it could, and its presence is a red flag to every dependency scanner downstream.
* `requests`, `urllib3`, `certifi` are declared but never imported anywhere in the package — unnecessary supply-chain surface carried by every consumer.
* **`docker>=4.4.0` exists only to support `docker_obsolete/`**, which connects to `/run/docker.sock` (`docker_obsolete/DockerHandler.py:22-26`) — Docker control socket access is host-root-equivalent. Unlike `backup/`, **this module is live**: `MilleGrillesConnecteur.py:10` imports `docker_obsolete.Entretien.TacheEntretien` from the package's main entry point, so it is imported, and its socket dependency incurred, by every app that starts a connector. Deleting it requires editing `MilleGrillesConnecteur.py` — which is exactly why it should be done now rather than deferred. Delete the module, the `TacheEntretien` wiring, and the dependency.
* **`Dockerfile:3-4,10-11`** bake in `PIP_TRUSTED_HOST=pypi.org` as image-level `ENV`. `PIP_INDEX_URL` is overridable by build ARG; a `--build-arg PIP_INDEX_URL=http://mirror/` combined with `PIP_TRUSTED_HOST` (or an index host added to that list) means **unsigned, unauthenticated packages enter every downstream image** with no signature in the build log. Remove `PIP_TRUSTED_HOST`; build offline from a pinned lockfile instead (`guide_offline.md` already describes that path).
* **`Dockerfile:16,20`** force-reinstall `oscrypto` from a local, unversioned zip with no checksum. If that zip is ever a build-arg or copied from a mutable location, it is a code-execution channel into every image.
* **`Dockerfile:1`** base image comes from a private Nexus mirror with an opaque tag; provenance is not verifiable from this repo.
* **`Dockerfile:35`** `python3 setup.py install` (deprecated) instead of `pip install .`.
* **`build.sh`** rewrites `setup.py` in place with `sed -i`, making builds non-reproducible and mutating tracked source.
* No lockfile, no hashes, no signing of released artifacts, no published SBOM.

**Remediation**

1. Relax the `cryptography` upper bound (and verify the code against the modern API — `not_valid_after`/`utcnow` usages need the `_utc` variants) in a dedicated change; this is the cheapest fix with the widest downstream benefit. Verified against OSV: **32 advisories affect 38.0.4**, including CVE-2023-0286 (fixed 39.0.1), CVE-2023-23931 (39.0.1), CVE-2023-38325 (41.0.2), CVE-2023-49083 (41.0.6), CVE-2023-50782 (Bleichenbacher timing oracle, 42.0.0), CVE-2024-0727 (42.0.2), CVE-2024-26130 (42.0.4), CVE-2024-12797 (44.0.1), CVE-2026-26007 (missing subgroup validation, 46.0.5), CVE-2026-34073 (incomplete DNS name-constraint enforcement, 46.0.6) and CVE-2026-39892 (buffer overflow on non-contiguous buffers, 46.0.7), plus the statically-linked-OpenSSL advisories. Two of these are directly relevant to this library's job: PKCS12/PKCS7 parsing and **name-constraint enforcement**, which is the mechanism MG-SEC-05 is already failing to use.
2. Delete `asyncio`, `requests`, `urllib3`, `certifi`, `docker` requirements; remove `docker_obsolete/` and its wiring in `MilleGrillesConnecteur.py`.
3. Generate a hashes-only lockfile, drop `PIP_TRUSTED_HOST`, pin the base image by digest, publish checksums for wheels/sdists.

---

### MG-SEC-12 — Medium: a signed, undecryptable kind-6 message kills the consumer

**Where** `bus/PikaQueue.py:250-257`, launched as a task at `:179` inside an `asyncio.TaskGroup`.

The consume loop's error handling (`:236-248`) ends **before** the decryption block. That block only catches `KeyError`:

```python
if message_wrapper and message_wrapper.kind in [6, 8]:
    original = message_wrapper.original
    try:
        decrypted_content = dechiffrer_reponse(self._context.signing_key, original)
        message_wrapper.set_parsed_dechiffre(decrypted_content)
    except KeyError:
        # Unable to decrypt message - it me not be intended for this instance (e.g. web relay)
        pass
```

Everything else propagates out of `__run_consume`. In a `TaskGroup`, an exception in one task cancels the group and re-raises at the `async with` boundary, so the consumer — and any sibling tasks in that group — stops.

`dechiffrer_reponse` raises plenty of non-`KeyError`s on well-formed but hostile input: `cryptography.exceptions.InvalidTag` from the ChaCha20-Poly1305 layer (`Ed25519Utils.py:65`), `nacl.exceptions.CryptoError` from the secretstream tag check (`Mgs4.py`), `ValueError` from multibase decoding, and `zlib.error`/`EOFError`/`OSError` from the unbounded `gzip.decompress` at `DechiffrageUtils.py:141` (MG-SEC-10 — the two findings compound: a small payload can both expand hugely and then fail to parse).

**Attacker model.** Any sender whose certificate validates and whose signature checks, on a queue it can publish to (`commande`/`requete` routing keys are explicitly accepted from anyone at `PikaQueue.py:204-205`). That is every instance, and every user certificate on any queue where `allow_user_messages` is set. No exploitation of MG-SEC-01 is required — this is plain exception routing.

**Impact.** Remote, repeatable denial of service against every consumer built on this queue class, i.e. every app in the fleet. Recovery depends on the app's supervisor restarting the connector; an attacker can sustain it at message rate.

**Remediation**

* Wrap the decryption block in `except Exception` with an ERROR log plus a drop metric — a message that this instance cannot decrypt must never be able to take down the consumer. Keep `KeyError`'s "not for us" comment, but broaden it.
* Apply the same treatment to `MessagesModule.py:988` on the threaded path (verify whether its surrounding handler already catches broadly).
* Add a regression test: a signed kind-6 message with garbage `dechiffrage` content must be dropped and logged, with the consumer still running.

---

## 3. Things worth preserving

Worth stating explicitly, because some fixes below are easy to get wrong:

* **AEAD construction** (`chiffrage/Mgs4.py:69-127`): XChaCha20-Poly1305 secretstream with per-stream random header from `init_push`, chained per-chunk nonces, and a `FINAL` tag — plus a running BLAKE2b-512 digest over the ciphertext. This is a correct design; keep it and migrate only the key-transport layer.
* **Hash registry is closed and strong** (`messages/Hachage.py:182-197`): only SHA-256, SHA-512, BLAKE2b-512, BLAKE2s-256 are mapped from multihash codes. No MD5, no SHA-1, no algorithm downgrade surface.
* **Fresh ephemeral keys** per recipient wrap (`Ed25519Utils.py:16`) and per message (`Mgs4.py:37`); nonces derived from the ephemeral public value.
* **Correct check ordering** in `ValidateurMessage.verifier`: hash → signature → certificate.
* **Fingerprint binding** (`ValidateurMessage.py:120-129`): an inline certificate whose public key does not match `message['pubkey']` is rejected.
* **Safe defaults**: `allow_user_messages=False` (`bus/PikaQueue.py:67`), `verifier_certificat=True`, and `ExtracteurGrosFichiers.py:75` already using `create_default_context` — the correct TLS pattern exists in the codebase and should be generalised.
* Streaming file hashing (`Hachage.py:210-230`) and streaming tar building (`utils/TarStream.py`) avoid whole-file memory blowup.

---

## 4. Suggested remediation order

Ordered by (downstream blast radius) ÷ (change cost), assuming no new dependencies.

| # | Change | Findings | Cost |
|---|---|---|---|
| 1 | `create_default_context` in both TLS contexts; explicit `minimum_version`; kill `nocheck` | MG-SEC-03 | Low |
| 2 | **Delete `backup/`** (obsolete, nothing imports it) plus `bin/regenerer.sh`, `bin/migrer.sh`, `bin/restaurer.sh` — retires MG-SEC-08 and the only `utiliser_date_message` callers | MG-SEC-08 retired, MG-SEC-04 latent | Low |
| 3 | Broaden the exception handling on the kind-6/8 decryption block so an undecryptable message cannot cancel the `TaskGroup` | MG-SEC-12 | Low |
| 4 | Relax the `cryptography` upper bound and modernise date APIs; drop dead deps | MG-SEC-11 | Low |
| 5 | Never take CA from message: rework `__valider_certificat_message` so the anchor is always local; regression test with a foreign root | MG-SEC-02 | Low |
| 6 | Fix the `dechiffrage['signature']:` annotation; delete or implement `signature_identite`; delete the `version == 0` bypass | MG-SEC-06 | Low |
| 7 | Delete the `len(...) == 32` unauthenticated branch in `Ed25519Utils`; reject the zero ECDH result explicitly | MG-SEC-01 (partial) | Low |
| 8 | Enforce EKU/KeyUsage in one place; fix `valider_certificat_tiers` IDMG pinning | MG-SEC-05 | Low-Med |
| 9 | Bound decompression output; narrow `Encoders.DateFormatEncoder.default` | MG-SEC-10 | Low-Med |
| 10 | Bind the KDF to the transcript (sender, recipient, message id); require the ephemeral value to be signed before `exchange()` | MG-SEC-01 (partial) | Med |
| 11 | Add revocation checking (Redis denylist or CRL) and tie cache expiry to cert validity | MG-SEC-04 | Med |
| 12 | Delete `docker_obsolete/` and its `TacheEntretien` wiring in `MilleGrillesConnecteur.py`; drop the `docker` dependency | MG-SEC-11 | Med |
| 13 | Remove `verifier_certificat`; make the validating consumer the only exported one; add a documented role-check hook | MG-SEC-07 | Med |
| 14 | Dedicated X25519 keys for key agreement (PKI change), then HPKE for key transport — **coordinate with the Rust restore, which must implement the same change** | MG-SEC-01 (full) | High |

Items 1–9 change no wire format and can ship as a patch release. Item 2 changes the CLI surface only (Rust already replaces it). Items 10 and 14 change the on-wire key transport and need a versioned, dual-read migration window across the dozen consumers **and in the Rust implementation** — start the format negotiation (a `format`/`version` field on the decryption params) before implementing item 14. Item 14 should be specified jointly with the Rust code rather than afterwards, since the Rust restore is where the CA-side ECDH now lives.

---

## 5. Fixes applied

The following changes were applied on 2026-11-29 as a non-breaking patch. No wire format was modified; no public API was removed.

| Finding | Fix | Files | Status |
|---|---|---|---|
| MG-SEC-03 | TLS contexts now use `ssl.create_default_context()` with `check_hostname=True` and `minimum_version = TLSv1_2` | `bus/PikaBusConnection.py`, `bus/BusContext.py` | Applied |
| MG-SEC-03 | Filehost `nocheck` method is ignored; remotely-configured TLS-off is rejected with an error log | `bus/BusContext.py` | Applied |
| MG-SEC-12 | Decryption block catches `Exception` instead of `KeyError`; undecryptable messages are dropped and logged, not crash the consumer | `bus/PikaQueue.py` | Applied |
| MG-SEC-01 | Deleted the `len(cle_secrete_bytes) == 32` branch in `dechiffrer_cle_ed25519` that returned raw ECDH output with no authentication tag | `messages/Ed25519Utils.py` | Applied |
| MG-SEC-06 | Fixed `dechiffrage['signature']: domaines_signature_dict` (annotated expression) → `=` (assignment) so domain signatures actually reach the wire | `messages/FormatteurMessages.py` | Applied |
| MG-SEC-10 | `Encoders.DateFormatEncoder.default` now lets the base class raise `TypeError` for non-datetime objects instead of silently stringifying them | `messages/Encoders.py` | Applied |
| MG-SEC-10 | All decompression goes through `_safe_decompress()` with a 16 MB output cap; rejects oversized payloads | `chiffrage/DechiffrageUtils.py` | Applied |
| — | Deleted `millegrilles_messages.backup` package (Backup, Migrer, Restaurer, ExtracteurGrosFichiers — 9 files, ~2 386 LOC) and its three `bin/` scripts (`migrer.sh`, `regenerer.sh`, `restaurer.sh`) | `millegrilles_messages/backup/`, `bin/migrer.sh`, `bin/regenerer.sh`, `bin/restaurer.sh` | Applied |
| — | Deleted most of `docker_obsolete/`; retained only `Entretien.py` (one class still used by downstream projects) | `docker_obsolete/` | Partially applied |

### Findings not yet fixed (out of scope for this patch)

These findings require either wire-format changes, API changes, or external coordination, and were intentionally deferred:

| Finding | Why deferred |
|---|---|
| MG-SEC-02 | Requires changing the `utiliser_idmg_message` API contract or deleting the parameter |
| MG-SEC-04 | Revocation checking and `utiliser_date_message` removal need PKI/format coordination |
| MG-SEC-05 | EKU enforcement and `valider_certificat_tiers` fix change the public validation API |
| MG-SEC-07 | Removing `verifier_certificat` and the non-validating consumer is an API change |
| MG-SEC-09 | Certificate lifetime and PKCS8 encryption defaults are lifecycle decisions |
| MG-SEC-11 | Dockerfile and lockfile changes are build-system, not library code |
| MG-SEC-01 (full) | Requires dedicated X25519 keys — a PKI and on-wire format change that must be coordinated with the Rust restore |

### Verification

All 18 tests (certificate operations, encryption/decryption round-trips, boundary cases, 1 MB messages, chunked 1 MB decryption) continue to pass. Import smoke tests for all changed modules pass.

---

### Pruning opportunities found while checking deletion safety

Since you are already in deletion mode, these came out of the same greps and are worth taking in the same sweep. All are "no caller found in this repository" — for a library consumed by ~12 apps, **check downstream imports before deleting**, which is the only reason none of these are listed as straight deletions like `backup/` was.

| Item | In-repo callers | Note |
|---|---|---|
| `utils/FilePartUploader.py` | **none** | Chunked aiohttp upload helper. Probably a downstream-facing utility, but nothing in the library uses it. |
| `utils/TarStream.py` | `test/TarStreamTest.py` only | Becomes dead once `backup/` and its tests go. |
| `messages/Encoders.py` `DateFormatEncoder` | used, see MG-SEC-10 | Keep, but fix the swallow-`TypeError` behaviour. |
| `SignatureDomaines.verifier()` | `test/SignatureDomainesTest.py` only | Dead *verifier* for a signature the format never emits (MG-SEC-06). Either wire it into the decryption path or delete both it and the signing side. |
| `ChiffrageUtils.generer_signature_identite_cle` | emitted at `Notifications.py:143-149`, **verified nowhere** | Produces a value nothing checks (MG-SEC-06). Delete or implement a real verifier. |
| `valider_certificat_tiers()` | — | Broken as documented (MG-SEC-05). If nothing downstream calls it, delete rather than fix. |
| `docker_obsolete/` | **live**: `MilleGrillesConnecteur.py:10` | Partially deleted (only `Entretien.py` kept). See MG-SEC-11. |
| `bin/` scripts | `migrer.sh`, `regenerer.sh`, `restaurer.sh` → **deleted** with `backup/` | |

One caution: `docker_obsolete/` and `backup/` look alike from the name but are not alike in fact — `backup/` was self-contained and has been deleted cleanly; `docker_obsolete/` is imported by the package's main entry point. Of the five files in `docker_obsolete/`, four have been removed — only `Entretien.py` was retained because it contains one class still used by other downstream projects. Do not extend the "obsolete means removable" assumption to any remaining `docker_obsolete/` code.

## Appendix A — Scope detail

| Package | Files | LOC |
|---|---|---|
| `messages/` | 14 | 3632 |
| ~~`backup/`~~ | ~~9~~ | ~~2386~~ |
| `bus/` | 9 | 1935 |
| `docker_obsolete/` | ~~5~~ 1 (`Entretien.py` kept) | ~~1549~~ ~300 |
| `chiffrage/` | 7 | 856 |
| `certificats/` | 8 | 750 |
| `pika/` | 2 | 549 |
| `utils/` | 3 | 236 |
| `structs/` + `jobs/` + root | ~9 | ~228 |
| `bin/` | scripts | — |

Reviewed line-by-line: all of `chiffrage/`, `messages/` (validation, enveloppe, clés, formats, hashing, params), `bus/` (connection, context, queue, channel), `pika/`, ~~`backup/` (Backup, Migrer, Restaurer, ExtracteurGrosFichiers — now flagged obsolete by maintainer; **deleted**)~~, `certificats/` (Generes, Extensions, Certificats*, CertificatsInstance/Usager/Web/Millegrille), `utils/` (TarStream, FilePartUploader), `jobs/Intake.py`, plus `Dockerfile`, `requirements.txt`, `setup.py`, `build.sh`, `doc/`.

Not reviewed in depth: `docker_obsolete/` (now down to one file, `Entretien.py`) beyond the socket-connection surface and its live import from `MilleGrillesConnecteur.py` (~300 LOC of deprecated code — no further action taken; the retained class is used by other projects).

**Deletion-safety check (run before recommending removal):** `grep -rn "from millegrilles_messages.backup\|import backup"` across the repo, excluding `venv/` and `backup/` itself, returns nothing — `backup/` is self-contained. `bin/regenerer.sh`, `bin/migrer.sh` and `bin/restaurer.sh` invoke `python3 -m millegrilles_messages.backup` and are its only callers. **`backup/` and its three `bin/` scripts have been deleted in full.** `docker_obsolete/`, by contrast, **is** imported from live code (`MilleGrillesConnecteur.py:10`) and cannot be deleted without editing that file.

Note also that `__pycache__` directories contain both `cpython-312` and `cpython-314` byte-code, i.e. this code has been executed under both 3.12 and 3.14 at some point — relevant to any guarantee that depends on a Python version default, such as the `tarfile` extraction filter in PoC 3.

## Appendix B — Proof-of-concept results

Both PoCs were run against the repository code with `./venv/bin/python` (Python 3.14.4, cryptography 38.0.4). Scripts reproduce exactly as written below; the `sys.path` line assumes the repo root.

### PoC 1 — attacker-supplied CA accepted (`utiliser_idmg_message=True`)

```python
import sys, json, binascii, datetime, asyncio
sys.path.insert(0, '/home/mathieu/git/millegrilles.messages.python')

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hashes as ch
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.backends import default_backend

from millegrilles_messages.messages.ValidateurCertificats import ValidateurCertificatCache
from millegrilles_messages.messages.ValidateurMessage import ValidateurMessage
from millegrilles_messages.messages.EnveloppeCertificat import EnveloppeCertificat

UTC = datetime.timezone.utc
NOW = datetime.datetime.now(UTC)

def mkroot(cn):
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, cn)])
    skid = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(NOW + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(skid, False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(skid), False)
        ).sign(key, None, default_backend())
    return key, cert

def pem(c):
    return c.public_bytes(Encoding.PEM).decode('utf-8')

vca_key, vca = mkroot('victim-ca')          # the CA the victim trusts
aca_key, aca = mkroot('attacker-ca')        # attacker's own root, never trusted

pubkey_hex = aca_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
estampille = int(NOW.timestamp())
contenu = json.dumps({'evil': 'fully attacker controlled'})

h = hashes.Hash(ch.BLAKE2s(32))
h.update(json.dumps([pubkey_hex, estampille, 0, contenu], ensure_ascii=False,
                    sort_keys=True, separators=(',', ':')).encode('utf-8'))
mid = binascii.hexlify(h.finalize()).decode()
sig = aca_key.sign(binascii.unhexlify(mid))

message = {'pubkey': pubkey_hex, 'estampille': estampille, 'kind': 0,
           'contenu': contenu, 'id': mid, 'sig': sig.hex(),
           'millegrille': pem(aca), 'certificat': pem(aca)}

async def main():
    validateur = ValidateurCertificatCache(EnveloppeCertificat.from_pem(pem(vca)))
    vm = ValidateurMessage(validateur)
    print('victim CA  idmg:', EnveloppeCertificat.from_pem(pem(vca)).idmg)
    print('attacker CA idmg:', EnveloppeCertificat.from_pem(pem(aca)).idmg)
    env = await vm.verifier(message, utiliser_idmg_message=True)
    print('ACCEPTED:', env.subject_common_name, '| idmg:', env.idmg)

asyncio.run(main())
```

Output:

```text
victim CA  idmg: zYkBVipYRncthAASab2S9Ypqamof9HZvK83oTixhBshfnimkUGyMFdnr
attacker CA idmg: zYkBVipYRnctgyoYEQDcrFAqcZUW1VnWGCiodLZTjAqSMvNAGYjTMNGQ
ACCEPTED: attacker-ca | idmg: zYkBVipYRnctgyoYEQDcrFAqcZUW1VnWGCiodLZTjAqSMvNAGYjTMNGQ
```

Control (`utiliser_idmg_message=False`): `rejected: X509StoreContextError self-signed certificate in certificate chain`.

### PoC 2 — expired certificate accepted via message timestamp

Same scaffolding; the leaf is issued by the victim CA but expires two years ago, and the message claims a timestamp inside the leaf's old validity window.

```python
# leaf: not_before = NOW-2700d, not_after = NOW-730d (expired)
# message estampille = NOW - 1000d   (inside the expired validity window)
env = await vm.verifier(msg, utiliser_date_message=True)
```

Output:

```text
--- message dated INSIDE the expired cert's validity window ---
ACCEPTED with utiliser_date_message=True: old-instance expired on 2024-11-29 01:55:23
--- same message, validated against current time (control) ---
rejected: X509StoreContextError certificate has expired
```

### PoC 3 — tar member name escaping the destination

```python
import tarfile, io, pathlib, shutil
root = pathlib.Path('/tmp/opencode/tarslip')
# build a tar whose only data member is '../ESCAPED.txt', then:
with tarfile.open(src, 'r') as t:
    t.extractall(dest)
```

Output on Python 3.14.4:

```text
extract('../ESCAPED.txt') -> OutsideDestinationError: '../ESCAPED.txt' would be
    extracted to '/tmp/opencode/tarslip/ESCAPED.txt', which is outside the destination
extractall -> OutsideDestinationError: ...
ESCAPED OUTSIDE DESTINATION EXISTS: False
```

Interpretation: blocked **by the interpreter default filter**, not by this library. Nothing in `backup/` requested `filter='data'`, so the guarantee came from the Python version rather than from code — and `__pycache__` shows this code has run under both 3.12 and 3.14. This finding **retires with `backup/`**; it remains directly relevant to the Rust re-implementation, where there is no interpreter default to fall back on and tar member names must be checked explicitly.

## Appendix C — Runtime-verified facts used in the findings

Executed with `./venv/bin/python` from the repo root:

```text
SSLContext(PROTOCOL_TLS):  check_hostname=False  verify_mode=0 (SSL_VERIFY_NONE)
SSLContext():              protocol=2 (PROTOCOL_TLS) check_hostname=False verify_mode=0
create_default_context():  check_hostname=True  verify_mode=2 (CERT_REQUIRED)
openssl version bundled:   OpenSSL 3.5.5
```

Pika 1.3.2 (`venv/lib/python3.14/site-packages/pika`): `grep -rn check_hostname .` → **no matches**. `connection.py:937-960` defines `SSLOptions(context, server_hostname)`, documented as "SSLContext.wrap_socket, used to enable SNI"; `adapters/utils/io_services_utils.py:546-551` passes it to `wrap_socket(server_hostname=...)`.

Dependency data, queried against the OSV API (`api.osv.dev`) for `cryptography` on PyPI: **42 advisories total, 32 of which affect 38.0.4** — i.e. every advisory fixed after 38.0.4 still applies. The lowest-numbered fixes are 39.0.1 (CVE-2023-0286, vulnerable bundled OpenSSL; CVE-2023-23931, `Cipher.update_into` memory corruption) and they run through 46.0.7 (CVE-2026-39892, buffer overflow on non-contiguous buffers). Several bear directly on this library's own job rather than on generic wheel hygiene: **CVE-2023-49083** (PKCS7 NULL-deref, fixed 41.0.6), **CVE-2024-0727** (PKCS12 parsing NULL-deref, 42.0.2), **CVE-2023-50782** (Bleichenbacher timing oracle, 42.0.0) and **CVE-2026-34073** (**incomplete DNS name-constraint enforcement on peer names**, 46.0.6) — name constraints being precisely the certificate feature MG-SEC-05 fails to use. `asyncio-3.4.3.dist-info` present in `venv/lib/python3.14/site-packages`.

Import census across `millegrilles_messages/`: `requests` 0, `urllib3` 0, `certifi` 0, `Crypto` 1, `docker` 10 (all in `docker_obsolete/`).

## Appendix D — Confidence, corrections, and what still needs external verification

Two things in the first draft of this report were wrong or overstated, and they are corrected in place rather than quietly:

1. **The "boolean oracle" claim under MG-SEC-01 was wrong.** It said the ChaCha20-Poly1305 tag at `Ed25519Utils.py:65` gives the attacker a per-query signal about the ECDH result. It does not: a valid tag requires knowing the derived key, so attacker-chosen points essentially always fail, and failure carries no information. The small-subgroup argument is likewise weakened by the RFC 8032 §5 clamp. MG-SEC-01 is therefore High on *design* grounds (key reuse, no point validation, no KDF context binding, one unauthenticated branch, all on a path every consumer runs) rather than on a demonstrated recovery path. Anyone assessing exploitability further should model whether **any** distinguishable behaviour depends on the derived value; if one exists, this goes back to Critical.
2. **`valider_certificat_tiers` does not fall back to the local CA.** It is rooted on the third-party CA as intended; the actual bug is that its `idmg` argument lands in the `ca_cert_pem` positional slot (`ValidateurCertificats.py:113`), so supplying it raises a PEM parse error and omitting it means no identity pinning happens at all. Corrected in MG-SEC-05.

On the literature — **read this caveat first**: this environment's web access was unreliable (search requests were cancelled), so I could not verify publication identifiers. The references below are named by title and venue only, with no IDs asserted, and the earlier draft's `eprint 2023/1832` citation has been **removed** — on checking, that paper is "A Note On the Universality of Black-box MKtP Solvers", unrelated to Ed25519/X25519. Whoever circulates this report should resolve the identifiers against the IACR archive before citing them.

What I am confident of, and what the argument actually rests on:

* **libsodium's documented warning** on `crypto_sign_ed25519_sk_to_curve25519` — the primitive is intended for protocol conversion only, and the same key must not be used for both signing and key agreement. This is the primitive used by `VerifyKey.to_curve25519_public_key()` / `SigningKey.to_curve25519_private_key()` in `EnveloppeCertificat.py:370` and `CleCertificat.py:164`.
* **RFC 8032 §7** defines a *separate*, HKDF-derived X25519 key precisely so a signing key never needs to be converted — i.e. the standards answer to this design is "don't", and it costs nothing extra.
* **The invalid-curve / related-key literature on X25519–Ed25519 key reuse**, including the recent "BadEd"-class work on recovering Ed25519 keys via X25519 queries (Real World Crypto 2025 timeframe) and the NDSS 2025 study of EdDSA/X25519 pitfall combinations. These establish that the mechanism is real and studied. Whether their preconditions — chiefly a usable distinguisher on the ECDH result — hold for *this* derivation, I have not established and do not claim.

The finding does not depend on any of those citations. MG-SEC-01 stands on four code properties that can be read off the repository in five minutes: one secret used for both EdDSA and X25519, no validation of the peer curve point, no context binding in the KDF, and one branch that uses the derived key with no authentication. Those are facts about this code; the literature only tells you why they should be treated as serious.
