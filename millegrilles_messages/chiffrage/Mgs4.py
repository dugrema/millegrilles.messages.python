import multibase

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import rsa

from nacl.bindings.crypto_secretstream import (
    crypto_secretstream_xchacha20poly1305_ABYTES,
    crypto_secretstream_xchacha20poly1305_init_pull,
    crypto_secretstream_xchacha20poly1305_pull,
    crypto_secretstream_xchacha20poly1305_state,
    crypto_secretstream_xchacha20poly1305_init_push,
    crypto_secretstream_xchacha20poly1305_push,
    crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
    crypto_secretstream_xchacha20poly1305_TAG_FINAL,
)

from typing import Optional, Union

from millegrilles_messages.messages.Hachage import Hacheur
from millegrilles_messages.messages.EnveloppeCertificat import EnveloppeCertificat
from millegrilles_messages.chiffrage.ChiffrageUtils import generer_info_chiffrage

# Taille maximale d'un bloc de donnees chiffrees (65536 = 64 KiB)
CONST_TAILLE_BUFFER = 65536
# Taille maximale de donnees dans un bloc (65536 - ABYTES)
CONST_TAILLE_DATA = CONST_TAILLE_BUFFER - crypto_secretstream_xchacha20poly1305_ABYTES


def generer_cle_secrete(public_key: x25519.X25519PublicKey) -> tuple:
    """
    Genere une cle secrete X25519 a partir d'une cle publique.
    @param public_key: Cle publique du pair
    :return: tuple (cle publique, cle secrete)
    """
    private_key = x25519.X25519PrivateKey.generate()
    shared_key = private_key.exchange(public_key)
    return private_key.public_key(), shared_key


class CipherMgs4WithSecret:
    """
    Classe generique pour le chiffrement et le dechiffrement
    de messages avec une cle secrete donnee.
    """

    def __init__(self, cle_secrete: bytes):
        self.__cle_secrete = cle_secrete

        self.__tag: Optional[bytes] = None
        self.__hachage: Optional[str] = None
        self.__buffer = bytes()

        self.__taille_dechiffree = 0
        self.__taille_chiffree = 0

        # Generer cipher, hachage
        self.__state, self.__header = CipherMgs4WithSecret.__generer_cipher(self.__cle_secrete)
        self.__hacheur = Hacheur('blake2b-512', 'base58btc')

    @property
    def cle_secrete(self) -> bytes:
        return self.__cle_secrete

    @staticmethod
    def __generer_cipher(cle_secrete: bytes):
        """
        Generer la cle secrete a partir d'une cle publique
        """
        state = crypto_secretstream_xchacha20poly1305_state()

        # Creer cipher (inclus nonce)
        header = crypto_secretstream_xchacha20poly1305_init_push(state, cle_secrete)

        return state, header

    @property
    def header(self) -> bytes:
        return self.__header

    @property
    def hachage(self) -> Optional[str]:
        return self.__hachage

    def update(self, data: bytes) -> Optional[bytes]:
        data_out = bytes()

        self.__taille_dechiffree += len(data)

        while len(data) > 0:
            taille_max = CONST_TAILLE_DATA - len(self.__buffer)
            taille_chunk = min(taille_max, len(data))

            self.__buffer = self.__buffer + data[:taille_chunk]
            data = data[taille_chunk:]

            if len(self.__buffer) == CONST_TAILLE_DATA:
                data_chiffre = crypto_secretstream_xchacha20poly1305_push(
                    self.__state, self.__buffer, tag=crypto_secretstream_xchacha20poly1305_TAG_MESSAGE)
                self.__hacheur.update(data_chiffre)
                data_out = data_out + data_chiffre

                self.__buffer = bytes()  # Clear buffer

        self.__taille_chiffree += len(data_out)
        return data_out

    def finalize(self) -> bytes:
        if self.__hachage is not None:
            raise Exception('Already finalized')

        data_out = bytes()
        if len(self.__buffer) > 0:
            data_out = crypto_secretstream_xchacha20poly1305_push(
                self.__state, self.__buffer, tag=crypto_secretstream_xchacha20poly1305_TAG_FINAL)

            if len(data_out) > 0:
                self.__hacheur.update(data_out)

        self.__hachage = self.__hacheur.finalize()

        self.__taille_chiffree += len(data_out)
        return data_out

    def params_dechiffrage(self, public_peer_x25519: x25519.X25519PublicKey, enveloppes: Optional[list[EnveloppeCertificat]] = None) -> dict:
        return generer_info_chiffrage(self.__cle_secrete, None, None, self.__header, self.__hachage,
                                      enveloppes)

    @property
    def taille_dechiffree(self):
        return self.__taille_dechiffree

    @property
    def taille_chiffree(self):
        return self.__taille_chiffree


class CipherMgs4(CipherMgs4WithSecret):

    def __init__(self, public_key: x25519.X25519PublicKey):
        self.__public_peer_x25519, cle_secrete = generer_cle_secrete(public_key)
        super().__init__(cle_secrete)

    def get_info_dechiffrage(self, enveloppes: Optional[list[EnveloppeCertificat]] = None) -> dict:
        return self.params_dechiffrage(self.__public_peer_x25519, enveloppes)


class DecipherMgs4:
    """
    Classe de dechiffrement des messages MGS4.
    """

    def __init__(self, cle_secrete: bytes, header: Union[str, bytes]):

        if header is not None:
            if isinstance(header, str):
                header = multibase.decode('m' + header)
            elif isinstance(header, bytes):
                pass  # Ok
            else:
                raise TypeError('type tag non supporte (valides: str, bytes)')

        self.__key = cle_secrete
        self.__header = header
        self.__state = crypto_secretstream_xchacha20poly1305_state()
        crypto_secretstream_xchacha20poly1305_init_pull(self.__state, header, cle_secrete)

        self.__buffer = bytes()

    def __make_state(self):
        """Create a fresh decryption state (for probing without affecting real state)."""
        state = crypto_secretstream_xchacha20poly1305_state()
        crypto_secretstream_xchacha20poly1305_init_pull(state, self.__header, self.__key)
        return state

    def __find_and_pull_complete_tag(self) -> Optional[tuple]:
        """
        Find the size of the first complete tag in the buffer AND pull it.
        Handles cases where the buffer contains multiple concatenated tags.

        Strategy:
        1. Try pulling at CONST_TAILLE_BUFFER (65536) - the standard complete tag
        2. If that fails, try the full buffer (single small tag)
        3. If that also fails, there's not enough data yet
        """
        buf_len = len(self.__buffer)
        if buf_len < crypto_secretstream_xchacha20poly1305_ABYTES:
            return None  # Not enough data for even a minimal tag

        # Try complete tag first (standard 65536-byte tag)
        if buf_len >= CONST_TAILLE_BUFFER:
            try:
                result = crypto_secretstream_xchacha20poly1305_pull(
                    self.__state, self.__buffer[:CONST_TAILLE_BUFFER])
                return result + (CONST_TAILLE_BUFFER,)
            except Exception:
                pass

        # Try full buffer as one tag (handles single small message or final partial tag)
        try:
            result = crypto_secretstream_xchacha20poly1305_pull(
                self.__state, self.__buffer)
            return result + (buf_len,)
        except Exception:
            pass

        return None

    @staticmethod
    def from_info(clecert, info_dechiffrage: dict):

        # Dechiffrer cle — prefer fingerprint-specific key, fall back to generic 'cle'
        fingerprint = clecert.enveloppe.fingerprint
        if fingerprint in info_dechiffrage.get('cles', {}):
            cle_chiffree = info_dechiffrage['cles'][fingerprint]
        elif 'cle' in info_dechiffrage:
            cle_chiffree = info_dechiffrage['cle']
        else:
            raise KeyError("No encrypted key found for fingerprint %s or generic 'cle'" % fingerprint)

        cle_secrete = clecert.dechiffrage_asymmetrique(cle_chiffree)

        # nonce = info_dechiffrage.get('nonce') or info_dechiffrage['header']
        # return DecipherMgs4(cle_secrete, nonce)

        return DecipherMgs4.from_info_with_key(cle_secrete, info_dechiffrage)

    @staticmethod
    def from_info_with_key(cle_secrete: bytes, info_dechiffrage: dict):
        nonce = info_dechiffrage.get('nonce') or info_dechiffrage['header']
        return DecipherMgs4(cle_secrete, nonce)

    def update(self, data: bytes) -> bytes:
        data_out = bytes()

        # Append new data to buffer
        self.__buffer = self.__buffer + data

        # Try to pull complete tagged segments from buffer
        while len(self.__buffer) > 0:
            result = self.__find_and_pull_complete_tag()
            if result is None:
                break  # Not enough data for a complete tag

            data_dechiffre, tag, tag_size = result

            if tag == crypto_secretstream_xchacha20poly1305_TAG_MESSAGE:
                data_out = data_out + data_dechiffre
            elif tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL:
                data_out = data_out + data_dechiffre
                break  # Final tag - no more data
            else:
                raise RuntimeError(f'Tag non supporte: {tag}')

            # Remove the processed part from buffer
            self.__buffer = self.__buffer[tag_size:]

        return data_out

    def finalize(self) -> bytes:
        return bytes()
