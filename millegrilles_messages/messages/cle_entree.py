"""
Primitives canoniques d'entree de cle V2 (docs/pqc_design.md §4, §9, §16).

Une `CleEntreeV2` est un dictionnaire JSON a plat — pas de blob binaire, pas de
marqueurs multibase. Tous les champs binaires sont en base64url (RFC 4648, sans
remplissage). Le `keyId` EST la signature Ed25519 de
`blake2s-256("mg-key-" || json(domaines) || encPub)`, servant a la fois de
signature et d'identifiant de cle (non-repudiation de domaine, §4.4).

Ce module reproduit `millegrilles_cryptographie::cle_entree` (Rust) octet par octet.
Les noms de champs suivent exactement la serialisation serde du struct Rust
`CleEntreeV2` (messages wire: `encPub`, `encAlgo`, `pqcEncPub`, `pqcEncAlgo`).
Voir docs/decisions.md D-001..D-009.

=== Matrice de support des algorithmes ===

| Fonctionnalite        | Python (server) | Rust (KeyMaster) |
|-----------------------|-----------------|------------------|
| Classique X25519      | ✓               | ✓                |
| Classique X448        | ✓               | ✓                |
| ML-KEM (PQC)          | ✗ (no client KEM) | ✓ (OpenSSL FFI) |
| Hybride V2 (X+PQC)    | ✗               | ✓                |

ML-KEM/PQC client-side requiert un module natif (OpenSSL 3.5+ FFI).
La dechiffrement hybride est gere exclusivement par le KeyMaster (serveur).
"""
import base64
import json
import os
from typing import List, Optional, TypedDict, Union, Literal

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey, X448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from millegrilles_messages.messages.Hachage import hacher_to_digest

CLE_ENTREE_VERSION = 2
SIGNATURE_PREFIX = b"mg-key-"
TAILLE_CLE_SECRETE = 32
TAILLE_NONCE = 12
TAILLE_KEYID = 64

# Algo constants
ALGO_X25519 = "x25519"
ALGO_X448 = "x448"
TAILLE_PUB_X25519 = 32
TAILLE_PUB_X448 = 56


def algo_nom_vers_longueur(algo: str) -> int:
    """Retourne la taille en octets de la cle publique pour l'algorithme specifie."""
    if algo == ALGO_X25519:
        return TAILLE_PUB_X25519
    elif algo == ALGO_X448:
        return TAILLE_PUB_X448
    raise ValueError(f"cle_entree: algorithme inconnu '{algo}'")


class CleEntreeV2(TypedDict, total=False):
    # Champs en ordre alphabetique — aligne sur la declaration serde Rust
    # CleEntreeV2 (validation JSON du message; cf. docs/issues.md Issue 1).
    ct: str       # base64url ciphertext + tag
    domaines: List[str]
    encAlgo: str  # "x25519" | "x448"
    encPub: str   # base64url cle publique ephemere (32B X25519, 56B X448)
    keyId: str
    nonce: str    # base64url 12-byte ChaCha20-Poly1305 nonce (random, CSPRNG, D-004)
    pqcEncAlgo: Optional[str]  # hybride seulement: "mlkem-512" | "mlkem-768" | "mlkem-1024"
    pqcEncPub: Optional[str]   # hybride seulement: base64url ML-KEM ciphertext
    version: int


# ---------------------------------------------------------------------------
# Helpers base64url (§4.6)
# ---------------------------------------------------------------------------

def b64url_encode(donnees: bytes) -> str:
    return base64.urlsafe_b64encode(donnees).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    padding = b"=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode("ascii") + padding)


def est_hybride(entry: CleEntreeV2) -> bool:
    return entry.get("pqcEncPub") is not None and entry.get("pqcEncAlgo") is not None


# ---------------------------------------------------------------------------
# Signature (keyId) — §4.4
# ---------------------------------------------------------------------------

def construire_input_signe(domaines: List[str], eph_pub: bytes) -> bytes:
    """`"mg-key-" || json(domaines) || ephPub_raw` (compact, comme serde_json).

    json.dumps(ensure_ascii=True, separators=(',',':')) produit la forme compacte
    identique a serde_json (sans espace, echappement unicode identique).
    """
    json_domaines = json.dumps(domaines, separators=(",", ":")).encode("utf-8")
    return SIGNATURE_PREFIX + json_domaines + eph_pub


def hacher_input_signe(domaines: List[str], eph_pub: bytes) -> bytes:
    """`blake2s-256("mg-key-" || json(domaines) || ephPub)`"""
    return hacher_to_digest(construire_input_signe(domaines, eph_pub), "blake2s-256")


def calculer_keyid(
    cle_ed25519_privee: Ed25519PrivateKey,
    domaines: List[str],
    eph_pub: bytes,
) -> bytes:
    """`keyId` : signature Ed25519 de `blake2s-256(signed_input)` (§4.4)."""
    h = hacher_input_signe(domaines, eph_pub)
    return cle_ed25519_privee.sign(h)


def verifier_keyid(
    cle_ed25519_publique: Ed25519PublicKey,
    keyid_b64url: str,
    domaines: List[str],
    eph_pub: bytes,
) -> None:
    """Verifie la signature `keyId` (base64url) contre le payload reconstruit (§4.4)."""
    sig_bytes = b64url_decode(keyid_b64url)
    if len(sig_bytes) != TAILLE_KEYID:
        raise ValueError("cle_entree: taille keyId invalide (64 octets attendus)")
    h = hacher_input_signe(domaines, eph_pub)
    try:
        cle_ed25519_publique.verify(sig_bytes, h)
    except Exception:
        raise ValueError("cle_entree: signature keyId invalide")


# ---------------------------------------------------------------------------
# KDF classique (§9.1, D-004)
# ---------------------------------------------------------------------------

def kdf_classique(shared: bytes, eph_pub: bytes):
    """KDF classique : `blake2s-256(shared || ephPub)` -> chacha_key (nonce is random, D-004)."""
    h = hacher_to_digest(shared + eph_pub, "blake2s-256")
    return h


# ---------------------------------------------------------------------------
# Chiffrement classique (§9.1) — X25519
# ---------------------------------------------------------------------------

def chiffrer_cle_secrete_v2(
    cle_secrete: bytes,
    recipient_x_pub: X25519PublicKey,
    sender_ed25519_privee: Ed25519PrivateKey,
    domaines: List[str],
) -> CleEntreeV2:
    """Chiffre un secret de 32 octets vers la cle publique X25519 independante du
    destinataire (OID 1.2.3.4.7, §7.2). Entree classique (sans pqcEncPub)."""
    return _chiffrer_cle_secrete_v2_generic(cle_secrete, recipient_x_pub, sender_ed25519_privee, domaines, ALGO_X25519)


# ---------------------------------------------------------------------------
# Chiffrement — X448 (backup keys, §9.2)
# ---------------------------------------------------------------------------

def chiffrer_cle_secrete_v2_x448(
    cle_secrete: bytes,
    recipient_x448_pub: X448PublicKey,
    sender_ed25519_privee: Ed25519PrivateKey,
    domaines: List[str],
) -> CleEntreeV2:
    """Chiffre un secret de 32 octets vers la cle publique X448 independante du
    destinataire. Entree classique (sans pqcEncPub)."""
    return _chiffrer_cle_secrete_v2_generic(cle_secrete, recipient_x448_pub, sender_ed25519_privee, domaines, ALGO_X448)


def _chiffrer_cle_secrete_v2_generic(
    cle_secrete: bytes,
    recipient_x_pub,  # X25519PublicKey | X448PublicKey
    sender_ed25519_privee: Ed25519PrivateKey,
    domaines: List[str],
    algo: str,
) -> CleEntreeV2:
    """Generique: chiffre avec X25519 ou X448 (algo determine)."""
    assert len(cle_secrete) == TAILLE_CLE_SECRETE, "cle_secrete doit faire 32 octets"

    # 1-2. Paire ephemere (meme courbe que le destinataire).
    if algo == ALGO_X25519:
        eph_privee = X25519PrivateKey.generate()
        eph_pub_raw = eph_privee.public_key().public_bytes_raw()
        shared = eph_privee.exchange(recipient_x_pub)
    elif algo == ALGO_X448:
        eph_privee = X448PrivateKey.generate()
        eph_pub_raw = eph_privee.public_key().public_bytes_raw()
        shared = eph_privee.exchange(recipient_x_pub)
    else:
        raise ValueError(f"cle_entree: algorithme inconnu '{algo}'")

    # 4. Signature du payload -> keyId.
    keyid = calculer_keyid(sender_ed25519_privee, domaines, eph_pub_raw)

    # 5. KDF (key only) + 6. Random nonce + 7. Chiffrement.
    chacha_key = kdf_classique(shared, eph_pub_raw)
    nonce = os.urandom(TAILLE_NONCE)  # Random nonce (D-004)
    ct = ChaCha20Poly1305(chacha_key).encrypt(nonce, cle_secrete, None)

    # 7. Dictionnaire d'entree — champs en ordre alphabetique (aligne sur la
    # declaration serde Rust CleEntreeV2 — requis pour la validation JSON du
    # message; le digest trie deja les cles, ici alignment visuel + fil
    # octet-pour-octet identique au serde).
    return {
        "ct": b64url_encode(ct),
        "domaines": list(domaines),
        "encAlgo": algo,
        "encPub": b64url_encode(eph_pub_raw),
        "keyId": b64url_encode(keyid),
        "nonce": b64url_encode(nonce),
        "version": CLE_ENTREE_VERSION,
    }


# ---------------------------------------------------------------------------
# Dechiffrement classique (§9.3) — X25519
# ---------------------------------------------------------------------------

def dechiffrer_cle_secrete_v2(
    entry: CleEntreeV2,
    recipient_x_privee: X25519PrivateKey,
    cle_ed25519_duv: Ed25519PublicKey,
) -> bytes:
    """Dechiffre une entree V2 classique avec la cle privee X25519 du destinataire."""
    return _dechiffrer_cle_secrete_v2_generic(entry, recipient_x_privee, cle_ed25519_duv, ALGO_X25519)


# ---------------------------------------------------------------------------
# Dechiffrement — X448 (backup keys, §9.3)
# ---------------------------------------------------------------------------

def dechiffrer_cle_secrete_v2_x448(
    entry: CleEntreeV2,
    recipient_x448_privee: X448PrivateKey,
    cle_ed25519_duv: Ed25519PublicKey,
) -> bytes:
    """Dechiffre une entree V2 classique avec la cle privee X448 du destinataire."""
    return _dechiffrer_cle_secrete_v2_generic(entry, recipient_x448_privee, cle_ed25519_duv, ALGO_X448)


def _dechiffrer_cle_secrete_v2_generic(
    entry: CleEntreeV2,
    recipient_x_privee,  # X25519PrivateKey | X448PrivateKey
    cle_ed25519_duv: Ed25519PublicKey,
    attendu_algo: str,
) -> bytes:
    """Generique: dechiffre avec X25519 ou X448 (algo determine)."""
    if entry.get("version") != CLE_ENTREE_VERSION:
        raise ValueError("cle_entree: version d'entree de cle inattendue")
    if est_hybride(entry):
        raise ValueError("cle_entree: entree hybride — dechiffrer_cle_secrete_v2 non supportee")

    algo = entry.get("encAlgo")
    if algo not in (ALGO_X25519, ALGO_X448):
        raise ValueError(f"cle_entree: algorithme ephemere inconnu '{algo}'")

    eph_pub_raw = b64url_decode(entry["encPub"])
    nonce = b64url_decode(entry["nonce"])
    ct = b64url_decode(entry["ct"])

    # 1. Verifier la signature keyId contre le payload reconstruit.
    verifier_keyid(cle_ed25519_duv, entry["keyId"], entry["domaines"], eph_pub_raw)

    if len(nonce) != TAILLE_NONCE:
        raise ValueError("cle_entree: taille nonce invalide (12 octets attendus)")

    # 2. ECDH + KDF.
    if algo == ALGO_X25519:
        if attendu_algo != ALGO_X25519:
            raise ValueError("cle_entree: encAlgo ne correspond pas a la cle privee")
        peer_pub = X25519PublicKey.from_public_bytes(eph_pub_raw)
    elif algo == ALGO_X448:
        if attendu_algo != ALGO_X448:
            raise ValueError("cle_entree: encAlgo ne correspond pas a la cle privee")
        peer_pub = X448PublicKey.from_public_bytes(eph_pub_raw)
    else:
        raise ValueError(f"cle_entree: algorithme inconnu '{algo}'")

    shared = recipient_x_privee.exchange(peer_pub)
    chacha_key = kdf_classique(shared, eph_pub_raw)
    # Nonce is random (D-004), read from entry and used directly — no verification.

    # 3. Dechiffrement.
    plaintext = ChaCha20Poly1305(chacha_key).decrypt(nonce, ct, None)
    assert len(plaintext) == TAILLE_CLE_SECRETE, "cle secrete dechiffree de taille inattendue"
    return plaintext


# ---------------------------------------------------------------------------
# backupKeyId (§6.2.6, §11.6.2, D-008)
# ---------------------------------------------------------------------------

def calculer_backup_key_id(pub_key_bytes: bytes) -> str:
    """`backupKeyId = base64url(16 premiers octets de BLAKE2s-256(pub_key_bytes))` — 22 car.

    BLAKE2s par choix (D-008 : BLAKE partout ou possible).
    """
    h = hacher_to_digest(pub_key_bytes, "blake2s-256")
    return b64url_encode(h[:16])