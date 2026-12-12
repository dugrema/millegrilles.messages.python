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
| Classique P-384       | ✓               | ✓                |
| Classique P-521       | ✓               | ✓                |
| ML-KEM-768 / -1024    | ✓ (cryptography 51+) | ✓ (OpenSSL FFI) |
| ML-KEM-512            | ✗ (absent de cryptography 51.0.1) | ✓ |
| Hybride V2 (X+PQC)    | ✓               | ✓                |

ML-KEM requiert le module `cryptography.hazmat.primitives.asymmetric.mlkem`
(OpenSSL 3.5+, cryptography 45+). ML-KEM-512 n'est pas disponible dans
cryptography 51.0.1 — une entree hybride mlkem-512 est rejetee franchement au
dechiffrement; a l'emission, le repli classique-seul s'applique (avertissement).

Le dechiffrement hybride est gere par tout destinataire possedant la cle privee
ML-KEM correspondante (le KeyMaster la porte via PQCKEYFILE).
"""
import base64
import json
import logging
import os
from dataclasses import dataclass
from typing import List, Optional, TypedDict, Union, Literal

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey, X448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

from millegrilles_messages.messages.Hachage import hacher_to_digest

LOGGER = logging.getLogger(__name__)

# Module ML-KEM (cryptography 45+, OpenSSL 3.5+). Absence = PQC indisponible:
# a l'emission repli classique-seul (avertissement), au dechiffrement echec franc.
try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem
    MLKEM_DISPONIBLE = True
except ImportError:  # pragma: no cover
    _mlkem = None
    MLKEM_DISPONIBLE = False

CLE_ENTREE_VERSION = 2
SIGNATURE_PREFIX = b"mg-key-"
TAILLE_CLE_SECRETE = 32
TAILLE_NONCE = 12
TAILLE_KEYID = 64

# Algo constants
ALGO_X25519 = "x25519"
ALGO_X448 = "x448"
ALGO_SECP384R1 = "secp384r1"
ALGO_SECP521R1 = "secp521r1"
ALGORITHMES_CLASSIQUES = (ALGO_X25519, ALGO_X448, ALGO_SECP384R1, ALGO_SECP521R1)

# Noms PQC (champs d'entree `pqcEncAlgo`)
ALGO_MLKEM_512 = "mlkem-512"
ALGO_MLKEM_768 = "mlkem-768"
ALGO_MLKEM_1024 = "mlkem-1024"

TAILLE_PUB_X25519 = 32
TAILLE_PUB_X448 = 56
TAILLE_PUB_SECP384R1 = 96    # X||Y (48+48), SEC1 uncompressed sans prefixe 0x04
TAILLE_PUB_SECP521R1 = 132   # X||Y (66+66)
TAILLE_ECDH_X25519 = 32
TAILLE_ECDH_X448 = 56
TAILLE_ECDH_SECP384R1 = 48   # coordonnee X
TAILLE_ECDH_SECP521R1 = 66

# Codes d'algorithme (1er octet des extensions de certificat X-Key / X-PQC-Key)
CODE_X25519 = 0x01
CODE_X448 = 0x02
CODE_SECP384R1 = 0x03
CODE_SECP521R1 = 0x04
CODE_MLKEM_512 = 0x01
CODE_MLKEM_768 = 0x02
CODE_MLKEM_1024 = 0x03

CODE_VERS_NOM_X = {
    CODE_X25519: ALGO_X25519,
    CODE_X448: ALGO_X448,
    CODE_SECP384R1: ALGO_SECP384R1,
    CODE_SECP521R1: ALGO_SECP521R1,
}
NOM_VERS_CODE_X = {v: k for k, v in CODE_VERS_NOM_X.items()}

CODE_VERS_NOM_PQ = {
    CODE_MLKEM_512: ALGO_MLKEM_512,
    CODE_MLKEM_768: ALGO_MLKEM_768,
    CODE_MLKEM_1024: ALGO_MLKEM_1024,
}
NOM_VERS_CODE_PQ = {v: k for k, v in CODE_VERS_NOM_PQ.items()}

TAILLE_PUB_MLKEM = {
    ALGO_MLKEM_512: 800,
    ALGO_MLKEM_768: 1184,
    ALGO_MLKEM_1024: 1568,
}

# Parametres ML-KEM supportes par la version installee de cryptography.
# ML-KEM-512 absent de cryptography 51.0.1 (seuls 768/1024 exposes).
if MLKEM_DISPONIBLE:
    MLKEM_PARAMS_DISPONIBLES = {
        nom for nom, classe in (
            (ALGO_MLKEM_512, "MLKEM512PublicKey"),
            (ALGO_MLKEM_768, "MLKEM768PublicKey"),
            (ALGO_MLKEM_1024, "MLKEM1024PublicKey"),
        ) if hasattr(_mlkem, classe)
    }
else:
    MLKEM_PARAMS_DISPONIBLES = set()


class MlkemIndisponibleError(ValueError):
    """Le module ML-KEM (ou le parametre demande) n'est pas disponible.

    A l'emission: l'appelant peut basculer en classique-seul (avertissement).
    Au dechiffrement: l'erreur doit etre propagee (echec franc).
    """


def algo_nom_vers_longueur(algo: str) -> int:
    """Retourne la taille en octets de la cle publique pour l'algorithme specifie."""
    longueurs = {
        ALGO_X25519: TAILLE_PUB_X25519,
        ALGO_X448: TAILLE_PUB_X448,
        ALGO_SECP384R1: TAILLE_PUB_SECP384R1,
        ALGO_SECP521R1: TAILLE_PUB_SECP521R1,
    }
    if algo in longueurs:
        return longueurs[algo]
    raise ValueError(f"cle_entree: algorithme inconnu '{algo}'")


# ---------------------------------------------------------------------------
# Codecs de cles publiques (format brut des extensions — docs/key_handling.md §3.1)
# ---------------------------------------------------------------------------

def _courbe_ec(algo: str):
    if algo == ALGO_SECP384R1:
        return ec.SECP384R1()
    if algo == ALGO_SECP521R1:
        return ec.SECP521R1()
    raise ValueError(f"cle_entree: algorithme EC inattendu '{algo}'")


def pkey_publique_depuis_brut(algo: str, brut: bytes):
    """Reconstruit un objet cle publique `cryptography` depuis la valeur brute
    de l'extension X-Key (X25519/X448: bytes bruts; EC: X||Y sans prefixe 0x04)."""
    if algo == ALGO_X25519:
        return X25519PublicKey.from_public_bytes(brut)
    if algo == ALGO_X448:
        return X448PublicKey.from_public_bytes(brut)
    if algo in (ALGO_SECP384R1, ALGO_SECP521R1):
        if len(brut) != algo_nom_vers_longueur(algo):
            raise ValueError(f"cle_entree: cle publique {algo} de {len(brut)} octets au lieu de {algo_nom_vers_longueur(algo)}")
        # SEC1 uncompressed = 0x04 || X || Y — le prefixe est retire dans l'extension.
        point = b"\x04" + brut
        return ec.EllipticCurvePublicKey.from_encoded_point(_courbe_ec(algo), point)
    raise ValueError(f"cle_entree: algorithme inconnu '{algo}'")


def cle_publique_brute(cle_publique) -> bytes:
    """Valeur brute de la cle publique (format extension X-Key)."""
    if isinstance(cle_publique, (X25519PublicKey, X448PublicKey)):
        return cle_publique.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if isinstance(cle_publique, ec.EllipticCurvePublicKey):
        point = cle_publique.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        return point[1:]  # Retire le prefixe 0x04 SEC1
    raise ValueError(f"cle_entree: type de cle publique non supporte: {type(cle_publique)}")


def algo_depuis_cle_privee(cle_privee) -> str:
    """Detecte l'algorithme (nom fil) d'une cle privee de chiffrage chargee."""
    if isinstance(cle_privee, X25519PrivateKey):
        return ALGO_X25519
    if isinstance(cle_privee, X448PrivateKey):
        return ALGO_X448
    if isinstance(cle_privee, ec.EllipticCurvePrivateKey):
        curve = cle_privee.curve
        if isinstance(curve, ec.SECP384R1):
            return ALGO_SECP384R1
        if isinstance(curve, ec.SECP521R1):
            return ALGO_SECP521R1
        raise ValueError(f"cle_entree: courbe EC non supportee: {curve.name}")
    raise ValueError(f"cle_entree: cle privee de chiffrage non supportee: {type(cle_privee)}")


def algo_depuis_cle_publique(cle_publique) -> str:
    """Detecte le nom fil (x25519/x448/secp384r1/secp521r1) d'une cle publique de chiffrage."""
    if isinstance(cle_publique, X25519PublicKey):
        return ALGO_X25519
    if isinstance(cle_publique, X448PublicKey):
        return ALGO_X448
    if isinstance(cle_publique, ec.EllipticCurvePublicKey):
        curve = cle_publique.curve
        if isinstance(curve, ec.SECP384R1):
            return ALGO_SECP384R1
        if isinstance(curve, ec.SECP521R1):
            return ALGO_SECP521R1
        raise ValueError(f"cle_entree: courbe EC non supportee: {curve.name}")
    raise ValueError(f"cle_entree: cle publique de chiffrage non supportee: {type(cle_publique)}")


class CleEntreeV2(TypedDict, total=False):
    # Champs en ordre alphabetique — aligne sur la declaration serde Rust
    # CleEntreeV2 (validation JSON du message; cf. docs/issues.md Issue 1).
    ct: str       # base64url ciphertext + tag
    domaines: List[str]
    encAlgo: str  # "x25519" | "x448" | "secp384r1" | "secp521r1"
    encPub: str   # base64url cle publique ephemere (brute, format extension X-Key)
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


def kdf_hybride(shared_pqckey: bytes, shared_x: bytes, enc_pqc: bytes, eph_pub: bytes) -> bytes:
    """KDF hybride : `blake2s-256(mlkem_shared || x_shared || enc_pqc || ephPub)` (§9.2).

    Ordre de concaténation figé — identique au Rust `kdf_hybride`.
    """
    return hacher_to_digest(shared_pqckey + shared_x + enc_pqc + eph_pub, "blake2s-256")


# ---------------------------------------------------------------------------
# PAire ephemere + ECDH (tous algorithmes classiques)
# ---------------------------------------------------------------------------

def _generer_eph_et_shared(algo: str, recipient_x_pub) -> tuple:
    """Genere la paire ephemere (algo = cle du destinataire) et calcule le secret ECDH.

    Retourne (eph_pub_raw, shared). `recipient_x_pub` est un objet cle publique
    `cryptography` (X25519/X448/EC).
    """
    if algo == ALGO_X25519:
        eph_privee = X25519PrivateKey.generate()
        shared = eph_privee.exchange(recipient_x_pub)
        eph_pub_raw = eph_privee.public_key().public_bytes_raw()
    elif algo == ALGO_X448:
        eph_privee = X448PrivateKey.generate()
        shared = eph_privee.exchange(recipient_x_pub)
        eph_pub_raw = eph_privee.public_key().public_bytes_raw()
    elif algo in (ALGO_SECP384R1, ALGO_SECP521R1):
        eph_privee = ec.generate_private_key(_courbe_ec(algo))
        shared = eph_privee.exchange(ec.ECDH(), recipient_x_pub)
        eph_pub_raw = cle_publique_brute(eph_privee.public_key())
    else:
        raise ValueError(f"cle_entree: algorithme inconnu '{algo}'")
    return eph_pub_raw, shared


def _ecdH_shared(algo: str, recipient_x_privee, eph_pub_raw: bytes) -> bytes:
    """Secret ECDH au dechiffrement (cle privee du destinataire + cle ephemere)."""
    if algo == ALGO_X25519:
        peer_pub = X25519PublicKey.from_public_bytes(eph_pub_raw)
        return recipient_x_privee.exchange(peer_pub)
    if algo == ALGO_X448:
        peer_pub = X448PublicKey.from_public_bytes(eph_pub_raw)
        return recipient_x_privee.exchange(peer_pub)
    if algo in (ALGO_SECP384R1, ALGO_SECP521R1):
        peer_pub = pkey_publique_depuis_brut(algo, eph_pub_raw)
        return recipient_x_privee.exchange(ec.ECDH(), peer_pub)
    raise ValueError(f"cle_entree: algorithme inconnu '{algo}'")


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
    recipient_x_pub,  # X25519PublicKey | X448PublicKey | ec.EllipticCurvePublicKey
    sender_ed25519_privee: Ed25519PrivateKey,
    domaines: List[str],
    algo: str,
) -> CleEntreeV2:
    """Generique: chiffre avec X25519, X448, P-384 ou P-521 (algo determine)."""
    assert len(cle_secrete) == TAILLE_CLE_SECRETE, "cle_secrete doit faire 32 octets"

    # 1-2-3. Paire ephemere (meme courbe que le destinataire) + ECDH.
    eph_pub_raw, shared = _generer_eph_et_shared(algo, recipient_x_pub)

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
# Chiffrement hybride (§9.2) — ECDH classique + encapsulation ML-KEM
# ---------------------------------------------------------------------------

def _mlkem_public_key(pqc_algo: str, pq_pub_brut: bytes):
    """Objet cle publique ML-KEM depuis la valeur brute de l'extension X-PQC-Key."""
    if not MLKEM_DISPONIBLE:
        raise MlkemIndisponibleError(
            "cle_entree: module ML-KEM indisponible (cryptography.hazmat.primitives.asymmetric.mlkem, cryptography 45+)")
    if pqc_algo not in MLKEM_PARAMS_DISPONIBLES:
        raise MlkemIndisponibleError(
            f"cle_entree: {pqc_algo} non supporte par cryptography installee (disponibles: {sorted(MLKEM_PARAMS_DISPONIBLES)})")
    classe = getattr(_mlkem, pqc_algo.replace("-", "").replace("mlkem", "MLKEM") + "PublicKey")
    attente = TAILLE_PUB_MLKEM[pqc_algo]
    if len(pq_pub_brut) != attente:
        raise ValueError(f"cle_entree: cle publique {pqc_algo} de {len(pq_pub_brut)} octets au lieu de {attente}")
    return classe.from_public_bytes(pq_pub_brut)


def chiffrer_cle_secrete_v2_hybride(
    cle_secrete: bytes,
    recipient_x_pub,
    recipient_pq_pub_raw: bytes,
    pqc_algo: str,
    sender_ed25519_privee: Ed25519PrivateKey,
    domaines: List[str],
) -> CleEntreeV2:
    """Chiffre un secret de 32 octets en entree HYBRIDE: ECDH classique (cle X-Key
    du destinataire) + encapsulation ML-KEM (cle X-PQC-Key du destinataire).

    KDF: `blake2s-256(mlkem_shared || x_shared || enc_pqc || ephPub)` (§9.2).
    Le keyId couvre `encPub` uniquement (pas `pqcEncPub`, §14.4).
    """
    assert len(cle_secrete) == TAILLE_CLE_SECRETE, "cle_secrete doit faire 32 octets"

    algo = algo_depuis_cle_publique(recipient_x_pub)

    # 2. Paire ephemere classique.
    eph_pub_raw, shared_x = _generer_eph_et_shared(algo, recipient_x_pub)

    # 3. Encapsulation ML-KEM.
    cle_pq_pub = _mlkem_public_key(pqc_algo, recipient_pq_pub_raw)
    shared_pqckey, enc_pqc = cle_pq_pub.encapsulate()

    # 5. Signature du payload -> keyId (couvre ephPub seulement).
    keyid = calculer_keyid(sender_ed25519_privee, domaines, eph_pub_raw)

    # 6. KDF hybride + 7. Random nonce + 8. Chiffrement.
    chacha_key = kdf_hybride(shared_pqckey, shared_x, enc_pqc, eph_pub_raw)
    nonce = os.urandom(TAILLE_NONCE)  # Random nonce (D-004)
    ct = ChaCha20Poly1305(chacha_key).encrypt(nonce, cle_secrete, None)

    return {
        "ct": b64url_encode(ct),
        "domaines": list(domaines),
        "encAlgo": algo,
        "encPub": b64url_encode(eph_pub_raw),
        "keyId": b64url_encode(keyid),
        "nonce": b64url_encode(nonce),
        "pqcEncAlgo": pqc_algo,
        "pqcEncPub": b64url_encode(enc_pqc),
        "version": CLE_ENTREE_VERSION,
    }


# ---------------------------------------------------------------------------
# Selecteur de plan (aligne Rust chiffrage_cles.rs::selectionner_plan_chiffrage)
# ---------------------------------------------------------------------------

@dataclass
class PlanChiffrage:
    """Plan de chiffrement d'un destinataire — extensions du certificat
    (X-Key OID 1.2.3.4.7 requise; X-PQC-Key OID 1.2.3.4.8 → entree hybride)."""
    algo_classique: str           # "x25519" | "x448" | "secp384r1" | "secp521r1"
    cle_classique_pub: bytes      # cle publique brute (format extension X-Key)
    algo_pqc: Optional[str] = None        # "mlkem-512" | "mlkem-768" | "mlkem-1024"
    cle_pqc_pub: Optional[bytes] = None   # cle publique ML-KEM brute


def selectionner_plan_chiffrage(
    algo_x: Optional[int],
    x_brut: Optional[bytes],
    algo_pq: Optional[int] = None,
    pq_brut: Optional[bytes] = None,
    hybride: Optional[bool] = None,
) -> PlanChiffrage:
    """Selectionne le plan de chiffrement d'un destinataire **fail-closed**:
    aucune cle publique classique → erreur (D-029, pas de repli legacy).

    `algo_x`/`algo_pq` sont les codes du 1er octet des extensions de certificat
    (voir CODE_VERS_NOM_X / CODE_VERS_NOM_PQ). Politique hybride:
    - `hybride=None` (defaut): hybride si X-PQC-Key declaree, sinon classique-seul;
    - `hybride=True`: hybride requis — erreur si pas de cle PQC;
    - `hybride=False`: classique-seul force (X-PQC-Key ignoree).
    """
    # ── Moitie classique (requise) ──
    if algo_x is None or x_brut is None:
        raise ValueError("Missing X-Key from certificate")
    if algo_x not in CODE_VERS_NOM_X:
        raise ValueError(f"cle_entree: code X-Key inconnu 0x{algo_x:02x}")
    algo_classique = CODE_VERS_NOM_X[algo_x]
    attente = algo_nom_vers_longueur(algo_classique)
    if len(x_brut) != attente:
        raise ValueError(
            f"cle_entree: cle X-Key {algo_classique} de {len(x_brut)} octets au lieu de {attente}")

    # ─… PQC (politique hybride) ──
    algo_pqc: Optional[str] = None
    cle_pqc_pub: Optional[bytes] = None
    if hybride is False:
        pass  # Classique-seul force — X-PQC-Key ignoree.
    else:
        if hybride is True and (algo_pq is None or pq_brut is None):
            raise ValueError(
                "cle_entree: hybride requis mais le destinataire n'a pas d'extension X-PQC-Key (OID 1.2.3.4.8)")
        if algo_pq is not None and pq_brut is not None:
            if algo_pq not in CODE_VERS_NOM_PQ:
                raise ValueError(f"cle_entree: code X-PQC-Key inconnu 0x{algo_pq:02x}")
            algo_pqc = CODE_VERS_NOM_PQ[algo_pq]
            attente = TAILLE_PUB_MLKEM[algo_pqc]
            if len(pq_brut) != attente:
                raise ValueError(
                    f"cle_entree: cle X-PQC-Key {algo_pqc} de {len(pq_brut)} octets au lieu de {attente}")
            cle_pqc_pub = pq_brut

    return PlanChiffrage(
        algo_classique=algo_classique,
        cle_classique_pub=x_brut,
        algo_pqc=algo_pqc,
        cle_pqc_pub=cle_pqc_pub,
    )


def chiffrer_cle_secrete_v2_depuis_plan(
    cle_secrete: bytes,
    plan: PlanChiffrage,
    sender_ed25519_privee: Ed25519PrivateKey,
    domaines: List[str],
) -> CleEntreeV2:
    """Wrapping d'un secret selon un plan pre-selectionne
    ([`selectionner_plan_chiffrage`]). Entree hybride si `plan.algo_pqc`,
    classique-seul sinon (tout algo X-Key: X25519, X448, P-384, P-521)."""
    x_pub = pkey_publique_depuis_brut(plan.algo_classique, plan.cle_classique_pub)
    if plan.algo_pqc is not None and plan.cle_pqc_pub is not None:
        return chiffrer_cle_secrete_v2_hybride(
            cle_secrete, x_pub, plan.cle_pqc_pub, plan.algo_pqc, sender_ed25519_privee, domaines)
    return _chiffrer_cle_secrete_v2_generic(
        cle_secrete, x_pub, sender_ed25519_privee, domaines, plan.algo_classique)


# ---------------------------------------------------------------------------
# Dechiffrement classique (§9.3) — API specifiques par algorithme
# (le dispatch automatique recommande est dechiffrer_cle_secrete_v2_auto)
# ---------------------------------------------------------------------------

def dechiffrer_cle_secrete_v2(
    entry: CleEntreeV2,
    recipient_x_privee: X25519PrivateKey,
    cle_ed25519_duv: Ed25519PublicKey,
) -> bytes:
    """Dechiffre une entree V2 classique avec la cle privee X25519 du destinataire."""
    return _dechiffrer_cle_secrete_v2_generic(entry, recipient_x_privee, cle_ed25519_duv, ALGO_X25519)


# ---------------------------------------------------------------------------
# Dechiffrement X448 specifique (cles de backup, §9.3)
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
    recipient_x_privee,  # X25519PrivateKey | X448PrivateKey | ec.EllipticCurvePrivateKey
    cle_ed25519_duv: Ed25519PublicKey,
    attendu_algo: Optional[str] = None,
) -> bytes:
    """Generique: dechiffre avec X25519, X448, P-384 ou P-521.

    `attendu_algo` optionnel — force un algorithme (sinon detecte depuis la cle
    privee du destinataire).
    """
    algo, eph_pub_raw, nonce, ct = _valider_entree_commune(entry, cle_ed25519_duv)
    if est_hybride(entry):
        raise ValueError("cle_entree: entree hybride — utiliser dechiffrer_cle_secrete_v2_hybride")

    if attendu_algo is not None and attendu_algo != algo:
        raise ValueError("cle_entree: encAlgo ne correspond pas a la cle privee")
    algo_privee = algo_depuis_cle_privee(recipient_x_privee)
    if algo_privee != algo:
        raise ValueError(
            f"cle_entree: entree en '{algo}' mais cle privee en '{algo_privee}' — "
            "aucune cle privee correspondante chargee")

    shared = _ecdH_shared(algo, recipient_x_privee, eph_pub_raw)
    chacha_key = kdf_classique(shared, eph_pub_raw)
    # Nonce is random (D-004), read from entry and used directly — no verification.

    plaintext = ChaCha20Poly1305(chacha_key).decrypt(nonce, ct, None)
    assert len(plaintext) == TAILLE_CLE_SECRETE, "cle secrete dechiffree de taille inattendue"
    return plaintext


def _valider_entree_commune(entry: CleEntreeV2, cle_ed25519_duv: Ed25519PublicKey) -> tuple:
    """Checks structurels communs (toutes variantes): version, decodage des
    champs, verification de la signature `keyId`, taille du nonce.

    Retourne (algo, eph_pub_raw, nonce, ct).
    """
    if entry.get("version") != CLE_ENTREE_VERSION:
        raise ValueError("cle_entree: version d'entree de cle inattendue")

    algo = entry.get("encAlgo")
    if algo not in ALGORITHMES_CLASSIQUES:
        raise ValueError(f"cle_entree: algorithme ephemere inconnu '{algo}'")

    eph_pub_raw = b64url_decode(entry["encPub"])
    nonce = b64url_decode(entry["nonce"])
    ct = b64url_decode(entry["ct"])

    # 1. Verifier la signature keyId contre le payload reconstruit.
    verifier_keyid(cle_ed25519_duv, entry["keyId"], entry["domaines"], eph_pub_raw)

    if len(nonce) != TAILLE_NONCE:
        raise ValueError("cle_entree: taille nonce invalide (12 octets attendus)")

    return algo, eph_pub_raw, nonce, ct


# ---------------------------------------------------------------------------
# Dechiffrement hybride (§9.3) — ECDH classique + decapsulation ML-KEM
# ---------------------------------------------------------------------------

def algo_depuis_cle_privee_mlkem(cle_pqckey_privee) -> Optional[str]:
    """Detecte le parametre ML-KEM (nom fil) d'une cle privee ML-KEM."""
    if not MLKEM_DISPONIBLE:
        return None
    for nom, classe in (
        (ALGO_MLKEM_512, "MLKEM512PrivateKey"),
        (ALGO_MLKEM_768, "MLKEM768PrivateKey"),
        (ALGO_MLKEM_1024, "MLKEM1024PrivateKey"),
    ):
        if hasattr(_mlkem, classe) and isinstance(cle_pqckey_privee, getattr(_mlkem, classe)):
            return nom
    return None


def dechiffrer_cle_secrete_v2_hybride(
    entry: CleEntreeV2,
    recipient_x_privee,
    cle_pqckey_privee,
    cle_ed25519_duv: Ed25519PublicKey,
) -> bytes:
    """Dechiffre une entree V2 HYBRIDE avec la cle privee classique du destinataire
    et sa cle privee ML-KEM (parametre determine depuis `pqcEncAlgo`). Verifie la
    signature `keyId` contre la cle Ed25519 de l'emetteur.
    """
    algo, eph_pub_raw, nonce, ct = _valider_entree_commune(entry, cle_ed25519_duv)
    if not est_hybride(entry):
        raise ValueError(
            "cle_entree: entree sans champs PQC — utiliser dechiffrer_cle_secrete_v2")

    pqc_algo = entry.get("pqcEncAlgo")
    if pqc_algo not in CODE_VERS_NOM_PQ.values():
        raise ValueError(f"cle_entree: algorithme PQC inconnu '{pqc_algo}'")

    # Cle privee ML-KEM du bon parametre (echec franc sinon — pas de repli).
    algo_pqckey = algo_depuis_cle_privee_mlkem(cle_pqckey_privee)
    if algo_pqckey is None:
        raise ValueError(
            "cle_entree: cle privee ML-KEM requise pour cette entree hybride mais aucune "
            "cle ML-KEM chargee (ou module mlkem indisponible — cryptography 45+)")
    if algo_pqckey != pqc_algo:
        raise ValueError(
            f"cle_entree: entree hybride en '{pqc_algo}' mais cle privee ML-KEM en '{algo_pqckey}'")

    algo_privee = algo_depuis_cle_privee(recipient_x_privee)
    if algo_privee != algo:
        raise ValueError(
            f"cle_entree: entree en '{algo}' mais cle privee classique en '{algo_privee}'")

    # 1. Decapsulation ML-KEM + ECDH classique.
    enc_pqc = b64url_decode(entry["pqcEncPub"])
    shared_pqckey = cle_pqckey_privee.decapsulate(enc_pqc)
    shared_x = _ecdH_shared(algo, recipient_x_privee, eph_pub_raw)

    # 2. KDF hybride + dechiffrement.
    chacha_key = kdf_hybride(shared_pqckey, shared_x, enc_pqc, eph_pub_raw)
    plaintext = ChaCha20Poly1305(chacha_key).decrypt(nonce, ct, None)
    assert len(plaintext) == TAILLE_CLE_SECRETE, "cle secrete dechiffree de taille inattendue"
    return plaintext


# ---------------------------------------------------------------------------
# Dechiffrement avec dispatch automatique (types de cle du destinataire)
# ---------------------------------------------------------------------------

@dataclass
class ClesPriveesChiffrement:
    """Cles privees de chiffrage disponibles pour un destinataire (dispatch
    automatique des entrees V2 par `encAlgo`/`pqcEncAlgo`)."""
    x25519: Optional[X25519PrivateKey] = None
    x448: Optional[X448PrivateKey] = None
    p384: Optional[ec.EllipticCurvePrivateKey] = None
    p521: Optional[ec.EllipticCurvePrivateKey] = None
    mlkem: Optional[object] = None  # MLKEM768PrivateKey | MLKEM1024PrivateKey (cryptography 51+)

    def privee_pour_algo(self, algo: str):
        """Cle privee classique pour un algo (nom fil), None si absente."""
        return {
            ALGO_X25519: self.x25519,
            ALGO_X448: self.x448,
            ALGO_SECP384R1: self.p384,
            ALGO_SECP521R1: self.p521,
        }.get(algo)

    def algo_pqckey(self) -> Optional[str]:
        """Parametre ML-KEM de la cle privee chargee (None si absente)."""
        if self.mlkem is None:
            return None
        return algo_depuis_cle_privee_mlkem(self.mlkem)


def dechiffrer_cle_secrete_v2_auto(
    entry: CleEntreeV2,
    cles_privees: ClesPriveesChiffrement,
    cle_ed25519_duv: Ed25519PublicKey,
) -> bytes:
    """Dechiffre une entree V2 en detectant le type de cle depuis l'entree
    (`encAlgo` + `pqcEncAlgo`) et en utilisant la cle privee correspondante.

    **Echec franc** (exigence 2026-12-11): si la cle privee requise n'est pas
    chargee ou si l'algorithme n'est pas supporte, une ValueError descriptive
    est levee — jamais de passthrough silencieux ni de repli.
    """
    algo, eph_pub_raw, nonce, ct = _valider_entree_commune(entry, cle_ed25519_duv)

    if est_hybride(entry):
        pqc_algo = entry.get("pqcEncAlgo")
        if pqc_algo not in CODE_VERS_NOM_PQ.values():
            raise ValueError(f"cle_entree: algorithme PQC inconnu '{pqc_algo}'")

        cle_x_privee = cles_privees.privee_pour_algo(algo)
        if cle_x_privee is None:
            raise ValueError(
                f"cle_entree: entree hybride '{algo}+{pqc_algo}' adressee a ce destinataire mais "
                f"aucune cle privee {algo} chargee — dechiffrement impossible (echec franc)")
        cle_pqckey = cles_privees.mlkem
        if cle_pqckey is None:
            raise ValueError(
                f"cle_entree: entree hybride '{algo}+{pqc_algo}' adressee a ce destinataire mais "
                "aucune cle privee ML-KEM chargee (PQCKEY_PEM) — dechiffrement impossible (echec franc)")
        algo_pqckey = algo_depuis_cle_privee_mlkem(cle_pqckey)
        if algo_pqckey != pqc_algo:
            raise ValueError(
                f"cle_entree: entree hybride en '{pqc_algo}' mais cle privee ML-KEM en "
                f"'{algo_pqckey}' — dechiffrement impossible (echec franc)")

        enc_pqc = b64url_decode(entry["pqcEncPub"])
        shared_pqckey = cle_pqckey.decapsulate(enc_pqc)
        shared_x = _ecdH_shared(algo, cle_x_privee, eph_pub_raw)
        chacha_key = kdf_hybride(shared_pqckey, shared_x, enc_pqc, eph_pub_raw)
    else:
        cle_x_privee = cles_privees.privee_pour_algo(algo)
        if cle_x_privee is None:
            raise ValueError(
                f"cle_entree: entree classique '{algo}' adressee a ce destinataire mais "
                f"aucune cle privee {algo} chargee — dechiffrement impossible (echec franc)")
        shared_x = _ecdH_shared(algo, cle_x_privee, eph_pub_raw)
        chacha_key = kdf_classique(shared_x, eph_pub_raw)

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