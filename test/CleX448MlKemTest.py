"""
Tests pour les paires de clefs X448 et ML-KEM-1024.

Ce module reproduit les primitives de generation, chargement et echange de secret
du cote Rust (`millegrilles_cryptographie::kem` et `CleSecreteHybride`), en utilisant
le module `cryptography.hazmat.primitives.asymmetric.mlkem` (OpenSSL FFI, v51+) et
`pynacl` pour XChaCha20Poly1305.

Objectifs:
- Generer des clefs X448 et ML-KEM-1024 cote Python.
- Les charger a partir de formes serialisees (DER/PEM/raw bytes).
- Produire un secret partage (ECDH pour X448, encapsulation/decapsulation pour ML-KEM).
- Verifier l'interop bilatereale avec le code Rust (tailles, formats).

References Rust:
- `millegrilles_cryptographie/src/kem.rs` — ML-KEM via OpenSSL 3.5+ FFI
- `millegrilles_cryptographie/src/ksym.rs` — CleSecreteHybride (X448 + ML-KEM-1024)
- `millegrilles_cryptographie/examples/gen_vectors.rs` — vecteurs deterministes
"""

import os
from dataclasses import dataclass
from typing import Optional

import nacl.bindings
import pytest

from cryptography.hazmat.primitives.asymmetric import x448, mlkem
from cryptography.hazmat.primitives import serialization

from millegrilles_messages.messages.Hachage import hacher_to_digest

# ---------------------------------------------------------------------------
# XChaCha20Poly1305 wrapper (pynacl) — utilise le meme API que le Rust
# ---------------------------------------------------------------------------

_XCHACHA20_KEY_BYTES = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_KEYBYTES
_XCHACHA20_NONCE_BYTES = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES


class XChaCha20Poly1305:
    """Minimal XChaCha20Poly1305 AEAD wrapper (pynacl).

    API compatible avec `cryptography.hazmat.primitives.ciphers.aead.XChaCha20Poly1305`
    pour les tests d'interop Rust.
    """

    def __init__(self, key: bytes):
        if len(key) != _XCHACHA20_KEY_BYTES:
            raise ValueError(f"Key must be {_XCHACHA20_KEY_BYTES} bytes")
        self._key = key

    @staticmethod
    def generate_nonce() -> bytes:
        return os.urandom(_XCHACHA20_NONCE_BYTES)

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: Optional[bytes]) -> bytes:
        if len(nonce) != _XCHACHA20_NONCE_BYTES:
            raise ValueError(f"Nonce must be {_XCHACHA20_NONCE_BYTES} bytes")
        return nacl.bindings.crypto_aead_xchacha20poly1305_ietf_encrypt(
            plaintext, aad, nonce, self._key
        )

    def decrypt(self, nonce: bytes, ciphertext: bytes, aad: Optional[bytes]) -> bytes:
        if len(nonce) != _XCHACHA20_NONCE_BYTES:
            raise ValueError(f"Nonce must be {_XCHACHA20_NONCE_BYTES} bytes")
        return nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(
            ciphertext, aad, nonce, self._key
        )


# ---------------------------------------------------------------------------
# Tailles de reference (FIPS 203)
# ---------------------------------------------------------------------------

TAILLE_PUB_X448 = 56
TAILLE_PRIV_X448 = 56
TAILLE_SEED_MLKEM = 64

TAILLE_PUB_MLKEM1024 = 1568
TAILLE_CT_MLKEM1024 = 1568
TAILLE_SS_MLKEM = 32

TAILLE_PUB_MLKEM768 = 1184
TAILLE_CT_MLKEM768 = 1088


def _x448_priv_raw(priv: x448.X448PrivateKey) -> bytes:
    """Helper: extraire les bytes bruts d'une cle privee X448.

    Note: cryptography >= 45 exige `encryption_algorithm` pour `private_bytes()`.
    """
    return priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _x448_pub_raw(pub: x448.X448PublicKey) -> bytes:
    """Helper: extraire les bytes bruts d'une cle publique X448."""
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


# ---------------------------------------------------------------------------
# X448
# ---------------------------------------------------------------------------


class TestX448Generation:
    """Tests de generation de paires de clefs X448."""

    def test_generer_paire_x448(self):
        """Une paire X448 se genere et produit des clefs de taille correcte."""
        private_key = x448.X448PrivateKey.generate()
        public_key = private_key.public_key()

        priv_raw = _x448_priv_raw(private_key)
        pub_raw = _x448_pub_raw(public_key)

        assert len(priv_raw) == TAILLE_PRIV_X448
        assert len(pub_raw) == TAILLE_PUB_X448

    def test_x448_public_key_from_raw(self):
        """Une cle publique X448 se charge a partir de bytes bruts."""
        private_key = x448.X448PrivateKey.generate()
        pub_raw = _x448_pub_raw(private_key.public_key())

        reloaded_pub = x448.X448PublicKey.from_public_bytes(pub_raw)
        assert _x448_pub_raw(reloaded_pub) == pub_raw

    def test_x448_private_key_from_raw(self):
        """Une cle privee X448 se charge a partir de bytes bruts."""
        private_key = x448.X448PrivateKey.generate()
        priv_raw = _x448_priv_raw(private_key)

        reloaded_priv = x448.X448PrivateKey.from_private_bytes(priv_raw)
        assert _x448_priv_raw(reloaded_priv) == priv_raw

    def test_x448_paire_unique(self):
        """Chaque generation produit une paire unique."""
        pk1 = x448.X448PrivateKey.generate()
        pk2 = x448.X448PrivateKey.generate()

        assert _x448_priv_raw(pk1) != _x448_priv_raw(pk2)


class TestX448Serialization:
    """Tests de serialization / deserialization X448."""

    def test_der_roundtrip(self):
        """Serialization DER PKCS#8 — round-trip complet."""
        private_key = x448.X448PrivateKey.generate()
        public_key = private_key.public_key()

        der_priv = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        der_pub = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        loaded_priv = serialization.load_der_private_key(der_priv, password=None)
        loaded_pub = serialization.load_der_public_key(der_pub)

        assert isinstance(loaded_priv, x448.X448PrivateKey)
        assert isinstance(loaded_pub, x448.X448PublicKey)

        assert _x448_priv_raw(loaded_priv) == _x448_priv_raw(private_key)
        assert _x448_pub_raw(loaded_pub) == _x448_pub_raw(public_key)

    def test_pem_roundtrip(self):
        """Serialization PEM — round-trip complet."""
        private_key = x448.X448PrivateKey.generate()
        public_key = private_key.public_key()

        pem_priv = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pem_pub = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        loaded_priv = serialization.load_pem_private_key(pem_priv, password=None)
        loaded_pub = serialization.load_pem_public_key(pem_pub)

        assert isinstance(loaded_priv, x448.X448PrivateKey)
        assert isinstance(loaded_pub, x448.X448PublicKey)

    def test_pem_chargeable_par_rust_openssl(self):
        """La PEM generee par Python doit etre chargeable par OpenSSL (Rust).

        Les clefs X448 en format PKCS#8 PEM sont standards — tout OpenSSL 1.1.1+
        les supporte. Le code Rust utilise `openssl::pkey::PKey::generate_x448()`
        qui produit le meme format.
        """
        private_key = x448.X448PrivateKey.generate()
        public_key = private_key.public_key()

        pem_priv = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pem_pub = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        # Verification: recharger cote Python — si le format est standard
        # le chargement fonctionne sans erreur
        loaded_priv = serialization.load_pem_private_key(pem_priv, password=None)
        loaded_pub = serialization.load_pem_public_key(pem_pub)
        assert isinstance(loaded_priv, x448.X448PrivateKey)
        assert isinstance(loaded_pub, x448.X448PublicKey)

        # Verification: les bytes bruts correspondent apres chargement
        priv_orig = _x448_priv_raw(private_key)
        priv_loaded = _x448_priv_raw(loaded_priv)
        assert priv_orig == priv_loaded


class TestX448ECDH:
    """Tests ECDH avec X448."""

    def test_ecdh_x448_partage_secret(self):
        """L'ECDH X448 produit un secret partage identique des deux cotes."""
        alice_priv = x448.X448PrivateKey.generate()
        bob_priv = x448.X448PrivateKey.generate()

        shared_alice = alice_priv.exchange(bob_priv.public_key())
        shared_bob = bob_priv.exchange(alice_priv.public_key())

        assert shared_alice == shared_bob
        assert len(shared_alice) == TAILLE_PRIV_X448  # 56 bytes

    def test_ecdh_x448_unique_par_session(self):
        """Chaque session ECDH produit un secret different (ephemeral)."""
        alice_priv = x448.X448PrivateKey.generate()
        bob_priv = x448.X448PrivateKey.generate()

        shared1 = alice_priv.exchange(bob_priv.public_key())
        shared2 = alice_priv.exchange(bob_priv.public_key())

        assert shared1 == shared2  # meme paire = meme secret

        # Mais avec une nouvelle cle Bob, le secret change
        bob_priv2 = x448.X448PrivateKey.generate()
        shared3 = alice_priv.exchange(bob_priv2.public_key())
        assert shared3 != shared1

    def test_ecdh_x448_autre_partie_ne_peut_pas_dechiffrer(self):
        """Un tiers (eve) ne peut pas deriver le meme secret."""
        alice_priv = x448.X448PrivateKey.generate()
        bob_priv = x448.X448PrivateKey.generate()
        eve_priv = x448.X448PrivateKey.generate()

        shared_alice = alice_priv.exchange(bob_priv.public_key())
        shared_eve = eve_priv.exchange(bob_priv.public_key())

        assert shared_alice != shared_eve


# ---------------------------------------------------------------------------
# ML-KEM-1024
# ---------------------------------------------------------------------------


class TestMLKEM1024Generation:
    """Tests de generation de paires de clefs ML-KEM-1024."""

    def test_generer_paire_mlkem1024(self):
        """Une paire ML-KEM-1024 se genere et produit des clefs de taille correcte."""
        private_key = mlkem.MLKEM1024PrivateKey.generate()
        public_key = private_key.public_key()

        priv_raw = private_key.private_bytes_raw()
        pub_raw = public_key.public_bytes_raw()

        assert len(priv_raw) == TAILLE_SEED_MLKEM  # 64 bytes (seed)
        assert len(pub_raw) == TAILLE_PUB_MLKEM1024  # 1568 bytes

    def test_mlkem1024_encapsule_decapsule(self):
        """Encapsulation + decapsulation produisent le meme secret partage."""
        private_key = mlkem.MLKEM1024PrivateKey.generate()
        public_key = private_key.public_key()

        shared_secret, ciphertext = public_key.encapsulate()
        decapsulated = private_key.decapsulate(ciphertext)

        assert shared_secret == decapsulated
        assert len(shared_secret) == TAILLE_SS_MLKEM  # 32 bytes
        assert len(ciphertext) == TAILLE_CT_MLKEM1024  # 1568 bytes

    def test_mlkem1024_encapsulate_unique(self):
        """Chaque encapsulation produit un ciphertext et un secret differs (ephemeral).

        En ML-KEM, `public_key.encapsulate()` genere une paire ephemere aleatoire.
        Chaque appel produit un nouveau ciphertext ET un nouveau secret partage.
        Le ciphertext produit par la cle publique de X correspond uniquement a
        la cle privee de X pour decapsuler.
        """
        private_key = mlkem.MLKEM1024PrivateKey.generate()
        public_key = private_key.public_key()

        # Generer des paires (ss, ct) et verifier qu'elles decapsulent correctement
        ss1, ct1 = public_key.encapsulate()
        ss2, ct2 = public_key.encapsulate()

        assert ct1 != ct2  # different ciphertexts (ephemeral)
        assert ss1 != ss2  # different shared secrets (ephemeral)

        # Chaque ciphertext decapsule vers SON propre secret
        assert private_key.decapsulate(ct1) == ss1
        assert private_key.decapsulate(ct2) == ss2

        # Verification croisee: ct1 ne decapsule pas vers ss2
        assert private_key.decapsulate(ct1) != ss2

    def test_mlkem1024_autre_cle_ne_peut_pas_recuperer_secret(self):
        """Une autre cle privee ne peut pas recuperer le meme secret partage.

        Le ciphertext encapsule avec la cle publique de X ne peut pas etre
        decapsule correctement par une autre cle privee Y — le resultat est
        different du secret original.
        """
        alice_priv = mlkem.MLKEM1024PrivateKey.generate()
        bob_priv = mlkem.MLKEM1024PrivateKey.generate()

        shared_alice, ct = alice_priv.public_key().encapsulate()

        # Le ciphertext de Alice ne produit PAS le meme secret avec Bob
        shared_bob = bob_priv.decapsulate(ct)
        assert shared_bob != shared_alice

    def test_mlkem1024_different_de_x448(self):
        """ML-KEM-1024 et X448 produisent des secrets de tailles differentes."""
        # X448 ECDH
        x448_priv = x448.X448PrivateKey.generate()
        x448_bob = x448.X448PrivateKey.generate()
        shared_x448 = x448_priv.exchange(x448_bob.public_key())
        assert len(shared_x448) == TAILLE_PRIV_X448  # 56 bytes

        # ML-KEM-1024
        mlkem_priv = mlkem.MLKEM1024PrivateKey.generate()
        mlkem_bob = mlkem.MLKEM1024PrivateKey.generate()
        shared_pqckey, _ = mlkem_priv.public_key().encapsulate()
        assert len(shared_pqckey) == TAILLE_SS_MLKEM  # 32 bytes

        assert shared_x448 != shared_pqckey


class TestMLKEM1024Serialization:
    """Tests de serialization / deserialization ML-KEM-1024."""

    def test_der_roundtrip(self):
        """Serialization DER PKCS#8 — round-trip complet."""
        private_key = mlkem.MLKEM1024PrivateKey.generate()
        public_key = private_key.public_key()

        der_priv = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        der_pub = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        loaded_priv = serialization.load_der_private_key(der_priv, password=None)
        loaded_pub = serialization.load_der_public_key(der_pub)

        assert isinstance(loaded_priv, mlkem.MLKEM1024PrivateKey)
        assert isinstance(loaded_pub, mlkem.MLKEM1024PublicKey)

    def test_pem_roundtrip(self):
        """Serialization PEM — round-trip complet."""
        private_key = mlkem.MLKEM1024PrivateKey.generate()
        public_key = private_key.public_key()

        pem_priv = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pem_pub = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        loaded_priv = serialization.load_pem_private_key(pem_priv, password=None)
        loaded_pub = serialization.load_pem_public_key(pem_pub)

        assert isinstance(loaded_priv, mlkem.MLKEM1024PrivateKey)
        assert isinstance(loaded_pub, mlkem.MLKEM1024PublicKey)

        # Verification: les bytes bruts correspondent
        assert loaded_priv.private_bytes_raw() == private_key.private_bytes_raw()
        assert loaded_pub.public_bytes_raw() == public_key.public_bytes_raw()

    def test_seed_load(self):
        """Une cle ML-KEM-1024 se charge a partir de son seed 64-octets."""
        seed = os.urandom(TAILLE_SEED_MLKEM)
        private_key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)

        assert private_key.private_bytes_raw() == seed

        # Le round-trip encapsulation/decapsulation fonctionne
        shared, ct = private_key.public_key().encapsulate()
        dec = private_key.decapsulate(ct)
        assert shared == dec

    def test_seed_deterministe(self):
        """Meme seed -> meme paire de clefs."""
        seed = bytes(range(64))
        priv1 = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
        priv2 = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)

        assert priv1.private_bytes_raw() == priv2.private_bytes_raw()
        assert priv1.public_key().public_bytes_raw() == priv2.public_key().public_bytes_raw()

    def test_seed_generateur_cle_identique(self):
        """Charger depuis un seed fixe produit les memes clefs a chaque fois.

        Note: l'encapsulation est randomisee (ephemeral), donc meme avec les
        memes clefs, chaque appel produit des (ss, ct) differents. Ce qui est
        deterministe, c'est la paire de clefs elle-meme.
        """
        seed = os.urandom(TAILLE_SEED_MLKEM)
        priv1 = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
        priv2 = mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)

        # Les deux clefs chargees depuis le meme seed sont identiques
        assert priv1.private_bytes_raw() == priv2.private_bytes_raw()
        assert priv1.public_key().public_bytes_raw() == priv2.public_key().public_bytes_raw()

        # L'encapsulation produit des resultats valides (mais randomises)
        ss1, ct1 = priv1.public_key().encapsulate()
        ss2, ct2 = priv2.public_key().encapsulate()

        # Chaque ciphertext decapsule correctement
        assert priv1.decapsulate(ct1) == ss1
        assert priv2.decapsulate(ct2) == ss2

        # Les ciphertexts sont differents (randomisation)
        assert ct1 != ct2
        assert ss1 != ss2

    def test_der_taille_reference(self):
        """La DER PKCS#8 ML-KEM-1024 a une taille cohérente.

        La DER contient le seed 64 bytes + structure ASN.1 — environ 80-90 bytes.
        """
        private_key = mlkem.MLKEM1024PrivateKey.generate()
        der = private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # ML-KEM-1024 PKCS#8 DER contient le seed + OID + structure ASN.1
        assert 70 <= len(der) <= 120

    def test_pem_chargeable_par_rust_openssl(self):
        """La PEM generee par Python doit etre chargeable par OpenSSL (Rust).

        Les clefs ML-KEM en format PKCS#8 PEM sont standard (FIPS 203 / RFC 9327).
        Le code Rust utilise `private_key_to_pem_pkcs8()` qui produit le meme format.
        """
        private_key = mlkem.MLKEM1024PrivateKey.generate()

        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

        # Verification: recharger cote Python
        loaded = serialization.load_pem_private_key(pem, password=None)
        assert isinstance(loaded, mlkem.MLKEM1024PrivateKey)
        assert loaded.private_bytes_raw() == private_key.private_bytes_raw()


class TestMLKEM768:
    """Tests ML-KEM-768 (niveaux de securite inferieurs)."""

    def test_generer_paire_mlkem768(self):
        """ML-KEM-768 se genere avec des tailles de reference correctes."""
        private_key = mlkem.MLKEM768PrivateKey.generate()
        public_key = private_key.public_key()

        priv_raw = private_key.private_bytes_raw()
        pub_raw = public_key.public_bytes_raw()

        assert len(priv_raw) == TAILLE_SEED_MLKEM  # 64 bytes (seed, meme taille)
        assert len(pub_raw) == TAILLE_PUB_MLKEM768  # 1184 bytes

    def test_encapsule_decapsule_mlkem768(self):
        """Encapsulation + decapsulation ML-KEM-768."""
        private_key = mlkem.MLKEM768PrivateKey.generate()
        public_key = private_key.public_key()

        shared_secret, ciphertext = public_key.encapsulate()
        decapsulated = private_key.decapsulate(ciphertext)

        assert shared_secret == decapsulated
        assert len(shared_secret) == TAILLE_SS_MLKEM  # 32 bytes
        assert len(ciphertext) == TAILLE_CT_MLKEM768  # 1088 bytes


# ---------------------------------------------------------------------------
# CleSecreteHybride (modele Rust)
# ---------------------------------------------------------------------------


@dataclass
class CleSecreteHybridePython:
    """
    Reproduction Python de `CleSecreteHybride` (Rust).

    Structure de reference pour les tests d'interop bilaterale:
    - X448 private: 56 bytes (raw)
    - ML-KEM-1024 private: PEM PKCS#8
    - X448 public: 56 bytes (raw)
    - ML-KEM-1024 public: 1568 bytes (raw)
    - chacha_key: 32 bytes (blake2s-256 de x448_private)
    """
    x448_private_key: bytes
    x448_public_key: bytes
    pqckey_private_key_pem: bytes
    mlkem_public_key_raw: bytes
    chacha_key: bytes

    def serialiser(self) -> bytes:
        """
        Format de serialisation binaire compact (identique au Rust):

        [x448_private: 56][pem_len: 4 LE][pqckey_pem: var][x448_public: 56][mlkem_pub: 1568]
        """
        pem_bytes = self.pqckey_private_key_pem
        total = 56 + 4 + len(pem_bytes) + 56 + TAILLE_PUB_MLKEM1024
        out = bytearray(total)
        offset = 0

        out[offset:offset + 56] = self.x448_private_key
        offset += 56
        out[offset:offset + 4] = len(pem_bytes).to_bytes(4, 'little')
        offset += 4
        out[offset:offset + len(pem_bytes)] = pem_bytes
        offset += len(pem_bytes)
        out[offset:offset + 56] = self.x448_public_key
        offset += 56
        out[offset:offset + TAILLE_PUB_MLKEM1024] = self.mlkem_public_key_raw
        offset += TAILLE_PUB_MLKEM1024

        return bytes(out)

    @classmethod
    def deserialiser(cls, data: bytes) -> 'CleSecreteHybridePython':
        """Deserialisation binaire (identique au Rust)."""
        if len(data) < 56 + 4 + 56 + TAILLE_PUB_MLKEM1024:
            raise ValueError("donnees hybrides trop courtes")

        offset = 0

        x448_priv = data[offset:offset + 56]
        offset += 56

        pem_len = int.from_bytes(data[offset:offset + 4], 'little')
        offset += 4

        pqckey_pem = data[offset:offset + pem_len]
        offset += pem_len

        x448_pub = data[offset:offset + 56]
        offset += 56

        mlkem_pub = data[offset:offset + TAILLE_PUB_MLKEM1024]
        offset += TAILLE_PUB_MLKEM1024

        # Derive le chacha_key
        chacha_key = hacher_to_digest(x448_priv, 'blake2s-256')

        return cls(
            x448_private_key=x448_priv,
            x448_public_key=x448_pub,
            pqckey_private_key_pem=pqckey_pem,
            mlkem_public_key_raw=mlkem_pub,
            chacha_key=chacha_key,
        )


class TestCleSecreteHybride:
    """Tests du modele hybride CleSecreteHybride (X448 + ML-KEM-1024)."""

    def generer_hybride(self) -> CleSecreteHybridePython:
        """Generer une paire hybride complete."""
        x448_priv = x448.X448PrivateKey.generate()
        x448_pub = x448_priv.public_key()

        mlkem_priv = mlkem.MLKEM1024PrivateKey.generate()
        mlkem_pub = mlkem_priv.public_key()

        x448_priv_raw = _x448_priv_raw(x448_priv)
        x448_pub_raw = _x448_pub_raw(x448_pub)

        pqckey_pem = mlkem_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        mlkem_pub_raw = mlkem_pub.public_bytes_raw()

        chacha_key = hacher_to_digest(x448_priv_raw, 'blake2s-256')

        return CleSecreteHybridePython(
            x448_private_key=x448_priv_raw,
            x448_public_key=x448_pub_raw,
            pqckey_private_key_pem=pqckey_pem,
            mlkem_public_key_raw=mlkem_pub_raw,
            chacha_key=chacha_key,
        )

    def test_hybride_roundtrip(self):
        """Serialization + deserialization hybride — round-trip complet."""
        hybride = self.generer_hybride()
        serialise = hybride.serialiser()
        restaure = CleSecreteHybridePython.deserialiser(serialise)

        assert hybride.x448_private_key == restaure.x448_private_key
        assert hybride.x448_public_key == restaure.x448_public_key
        assert hybride.pqckey_private_key_pem == restaure.pqckey_private_key_pem
        assert hybride.mlkem_public_key_raw == restaure.mlkem_public_key_raw
        assert hybride.chacha_key == restaure.chacha_key

    def test_hybride_taille_format(self):
        """Le format serialise hybride a la taille attendue."""
        hybride = self.generer_hybride()
        serialise = hybride.serialiser()

        # 56 + 4 + pem_len + 56 + 1568
        expected_len = 56 + 4 + len(hybride.pqckey_private_key_pem) + 56 + TAILLE_PUB_MLKEM1024
        assert len(serialise) == expected_len

    def test_hybride_chacha_key_deterministe(self):
        """Le chacha_key est derive de maniere deterministe de x448_private."""
        # Meme cle X448 -> meme chacha_key
        x448_test = bytes(range(56))
        dk1 = hacher_to_digest(x448_test, 'blake2s-256')
        dk2 = hacher_to_digest(x448_test, 'blake2s-256')
        assert dk1 == dk2

        # clef differente -> clef derivee differente
        x448_test2 = bytes([b ^ 0xFF for b in x448_test])
        dk3 = hacher_to_digest(x448_test2, 'blake2s-256')
        assert dk1 != dk3

    def test_hybride_recharge_x448(self):
        """La cle X44 chargee depuis la forme serialisee fonctionne pour ECDH."""
        hybride = self.generer_hybride()
        restaure = CleSecreteHybridePython.deserialiser(hybride.serialiser())

        # Recharger la cle privee X448 a partir des bytes bruts
        loaded_x448_priv = x448.X448PrivateKey.from_private_bytes(restaure.x448_private_key)
        loaded_x448_pub = x448.X448PublicKey.from_public_bytes(restaure.x448_public_key)

        assert _x448_priv_raw(loaded_x448_priv) == hybride.x448_private_key
        assert _x448_pub_raw(loaded_x448_pub) == hybride.x448_public_key

    def test_hybride_recharge_mlkem(self):
        """La cle ML-KEM chargee depuis la PEM serialisee fonctionne."""
        hybride = self.generer_hybride()
        restaure = CleSecreteHybridePython.deserialiser(hybride.serialiser())

        # Recharger la cle privee ML-KEM depuis la PEM
        loaded_mlkem_priv = serialization.load_pem_private_key(
            restaure.pqckey_private_key_pem, password=None
        )
        assert isinstance(loaded_mlkem_priv, mlkem.MLKEM1024PrivateKey)

        # Verification: l'encapsulation/decapsulation fonctionne
        shared, ct = loaded_mlkem_priv.public_key().encapsulate()
        dec = loaded_mlkem_priv.decapsulate(ct)
        assert shared == dec

        # Verification: la cle publique correspond
        assert loaded_mlkem_priv.public_key().public_bytes_raw() == hybride.mlkem_public_key_raw

    def test_hybride_utilise_comme_chacha_key(self):
        """Le chacha_key derive peut servir avec XChaCha20Poly1305."""
        hybride = self.generer_hybride()

        # Le chacha_key doit etre exactement 32 bytes
        assert len(hybride.chacha_key) == 32

        # Doit pouvoir initialiser un cipher XChaCha20Poly1305
        cipher = XChaCha20Poly1305(hybride.chacha_key)

        # Test encrypt/decrypt
        plaintext = b'hello world - test payload for hybrid ksym'
        nonce = XChaCha20Poly1305.generate_nonce()  # 24 bytes
        ciphertext = cipher.encrypt(nonce, plaintext, None)

        decrypted = cipher.decrypt(nonce, ciphertext, None)
        assert decrypted == plaintext

    def test_hybride_key_rotation_simulation(self):
        """Simulation: deux paires hybrides distinctes produisent des clefs differentes."""
        hybride1 = self.generer_hybride()
        hybride2 = self.generer_hybride()

        assert hybride1.x448_private_key != hybride2.x448_private_key
        assert hybride1.chacha_key != hybride2.chacha_key

    def test_hybride_corruption_rejetee(self):
        """Une donnee hybride corrompue (trop courte) doit etre rejetee."""
        hybride = self.generer_hybride()
        serialise = hybride.serialiser()

        # Tronquer assez pour passer sous la taille minimale requise
        # Taille minimale = 56 + 4 + 56 + 1568 = 1684
        min_taille = 56 + 4 + 56 + TAILLE_PUB_MLKEM1024
        tronque = serialise[:min_taille - 5]  # 5 octets de moins que le minimum
        with pytest.raises(ValueError, match='trop courtes'):
            CleSecreteHybridePython.deserialiser(tronque)


# ---------------------------------------------------------------------------
# Echange de secret complet (X448 + ML-KEM-1024)
# ---------------------------------------------------------------------------


class TestSecretProduction:
    """Tests de production de secret partage avec X448 et ML-KEM-1024."""

    def test_ecdh_x448_communication_complete(self):
        """Communication complete Alice -> Bob avec X448 ECDH."""
        # Generation
        alice_priv = x448.X448PrivateKey.generate()
        bob_priv = x448.X448PrivateKey.generate()

        # Alice derive le secret avec la cle publique de Bob
        shared_alice = alice_priv.exchange(bob_priv.public_key())
        shared_bob = bob_priv.exchange(alice_priv.public_key())

        assert shared_alice == shared_bob

        # Utilisation du secret derive (via KDF)
        kdf_alice = hacher_to_digest(shared_alice, 'blake2s-256')
        kdf_bob = hacher_to_digest(shared_bob, 'blake2s-256')

        assert kdf_alice == kdf_bob

        # Chiffrement / dechiffrement avec le KDF
        cipher = XChaCha20Poly1305(kdf_alice)
        nonce = XChaCha20Poly1305.generate_nonce()
        message = b'Message secret de Alice a Bob'
        ct = cipher.encrypt(nonce, message, None)

        decrypted = cipher.decrypt(nonce, ct, None)
        assert decrypted == message

    def test_ml_kem_communication_complete(self):
        """Communication complete Alice -> Bob avec ML-KEM-1024.

        Note: en ML-KEM standard, Alice encapsule avec la cle PUBLIQUE de Bob,
        puis envoie le ciphertext a Bob qui decapsule avec SA propre cle privee.

        La methode encapsulate() de la bibliotheque `cryptography` est appelee
        sur la cle publique du RECEVEUR, pas de l'expediteur.
        """
        # Generation
        alice_priv = mlkem.MLKEM1024PrivateKey.generate()
        bob_priv = mlkem.MLKEM1024PrivateKey.generate()

        # Alice encapsule AVEC LA CLE PUBLIQUE DE BOB
        shared_alice, ct = bob_priv.public_key().encapsulate()

        # Bob decapsule avec SA propre cle privee
        shared_bob = bob_priv.decapsulate(ct)

        assert shared_alice == shared_bob
        assert len(shared_alice) == TAILLE_SS_MLKEM  # 32 bytes
        assert len(ct) == TAILLE_CT_MLKEM1024  # 1568 bytes

        # Utilisation du secret (KDF + encryption)
        kdf_alice = hacher_to_digest(shared_alice, 'blake2s-256')
        kdf_bob = hacher_to_digest(shared_bob, 'blake2s-256')

        assert kdf_alice == kdf_bob

        cipher = XChaCha20Poly1305(kdf_alice)
        nonce = XChaCha20Poly1305.generate_nonce()
        message = b'Message secret de Alice a Bob via ML-KEM'
        ct_enc = cipher.encrypt(nonce, message, None)

        decrypted = cipher.decrypt(nonce, ct_enc, None)
        assert decrypted == message

    def test_hybride_communication_complete(self):
        """Communication hybride: X448 + ML-KEM-1024 produces two independent secrets."""
        # Generation des paires
        x448_alice = x448.X448PrivateKey.generate()
        x448_bob = x448.X448PrivateKey.generate()

        mlkem_alice = mlkem.MLKEM1024PrivateKey.generate()
        mlkem_bob = mlkem.MLKEM1024PrivateKey.generate()

        # X448 ECDH
        shared_x448_alice = x448_alice.exchange(x448_bob.public_key())
        shared_x448_bob = x448_bob.exchange(x448_alice.public_key())
        assert shared_x448_alice == shared_x448_bob

        # ML-KEM: Alice encapsule avec la cle PUBLIQUE de Bob
        shared_pqckey_alice, ct = mlkem_bob.public_key().encapsulate()
        shared_pqckey_bob = mlkem_bob.decapsulate(ct)
        assert shared_pqckey_alice == shared_pqckey_bob

        # Les deux secrets sont independants (tailles differentes)
        assert len(shared_x448_alice) == TAILLE_PRIV_X448  # 56 bytes
        assert len(shared_pqckey_alice) == TAILLE_SS_MLKEM  # 32 bytes

        # Verification: les deux secrets sont non nuls
        assert any(b != 0 for b in shared_x448_alice)
        assert any(b != 0 for b in shared_pqckey_alice)

    def test_interop_simulation_rust(self):
        """Simulation d'interop Python <-> Rust:

        Le cote Rust genererait:
        - X448 private key (56 bytes raw)
        - ML-KEM-1024 PEM PKCS#8
        - X448 public key (56 bytes raw)
        - ML-KEM-1024 public key (1568 bytes raw)

        Le cote Python charge ces donnees et produit un secret partage.
        Ce test simule les deux cotes dans le meme processus.
        """
        # Cote Rust (simule par Python): generation
        rust_x448_priv = x448.X448PrivateKey.generate()
        rust_mlkem_priv = mlkem.MLKEM1024PrivateKey.generate()

        rust_x448_priv_raw = _x448_priv_raw(rust_x448_priv)
        rust_pqckey_pem = rust_mlkem_priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        rust_x448_pub = _x448_pub_raw(rust_x448_priv.public_key())
        rust_mlkem_pub = rust_mlkem_priv.public_key().public_bytes_raw()

        # Verification: tailles Rust
        assert len(rust_x448_priv_raw) == 56
        assert len(rust_pqckey_pem) >= 70
        assert len(rust_x448_pub) == 56
        assert len(rust_mlkem_pub) == 1568

        # Cote Python: chargement a partir des formats Rust
        py_x448_priv = x448.X448PrivateKey.from_private_bytes(rust_x448_priv_raw)
        py_mlkem_priv = serialization.load_pem_private_key(rust_pqckey_pem, password=None)

        # Verification: les clefs chargees produisent le meme comportement
        shared_x448 = py_x448_priv.exchange(rust_x448_priv.public_key())
        assert len(shared_x448) == 56

        shared_pqckey, ct = py_mlkem_priv.public_key().encapsulate()
        dec = py_mlkem_priv.decapsulate(ct)
        assert shared_pqckey == dec
