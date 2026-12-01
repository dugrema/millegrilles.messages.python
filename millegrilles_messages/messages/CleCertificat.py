import pathlib

import multibase

from typing import Optional, Union

from cryptography.hazmat.primitives.serialization import load_pem_private_key, Encoding, PublicFormat, PrivateFormat, \
    BestAvailableEncryption, NoEncryption
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from nacl.signing import SigningKey

from millegrilles_messages.messages.EnveloppeCertificat import EnveloppeCertificat
from millegrilles_messages.messages.Ed25519Utils import chiffrer_cle_ed25519, dechiffrer_cle_ed25519, \
    chiffrer_cle_ed25519_v2, dechiffrer_cle_ed25519_v2, V2_TOTAL_LEN


class CleCertificat:

    def __init__(self, private_key, enveloppe: EnveloppeCertificat, cle_x25519_privee: Optional[X25519PrivateKey] = None):
        self.__private_key = private_key
        self.__enveloppe = enveloppe
        self.__cle_x25519_privee = cle_x25519_privee  # Independent X25519 private key for v2

    @staticmethod
    def from_pems(pem_key: Union[str, bytes], pem_certificat: Union[str, bytes], password: Union[str, bytes] = None,
                  cle_x25519_privee: Optional[X25519PrivateKey] = None):
        """
        Creer CleCertificat depuis des chaines PEM.
        :param pem_key: Ed25519 private key PEM (PKCS#8)
        :param pem_certificat: Certificate chain PEM
        :param password: Optional password for the private key
        :param cle_x25519_privee: Independent X25519 private key for v2 encryption (optional)
        """
        if isinstance(pem_key, str):
            pem_key = pem_key.encode('utf-8')

        if isinstance(password, str):
            password = password.encode('utf-8')

        private_key = load_pem_private_key(
            pem_key,
            password=password,
        )

        enveloppe = EnveloppeCertificat.from_pem(pem_certificat)

        return CleCertificat(private_key, enveloppe, cle_x25519_privee)

    @staticmethod
    def from_files(path_key: pathlib.Path, path_certificat: Optional[pathlib.Path], path_password=None, password=None,
                   path_x25519_key: Optional[pathlib.Path] = None):
        """
        Creer CleCertificat depuis des fichiers.
        :param path_key: Key file, may include cert chain
        :param path_certificat: Optional - when None certificate must be included in key file
        :param path_password: Optional password file
        :param password: Optional password for the private key
        :param path_x25519_key: Optional - path to separate X25519 private key PEM file
        """
        if path_certificat and path_key != path_certificat:
            with open(path_key, 'rb') as fichier:
                cle = fichier.read()
            with open(path_certificat, 'rb') as fichier:
                cert = fichier.read()
        else:
            import re
            with open(path_key, 'r') as fichier:
                value = fichier.read()
            key_match = re.search(r'-----BEGIN\s+PRIVATE\s+KEY-----.*?-----END\s+PRIVATE\s+KEY-----', value, re.DOTALL)
            cert_match = re.findall(r'-----BEGIN\s+CERTIFICATE-----.*?-----END\s+CERTIFICATE-----', value, re.DOTALL)

            if not key_match or not cert_match:
                raise ValueError("Error: Could not find both Key and Certificate in the PEM")

            cle = key_match.group(0)
            cert = '\n'.join(cert_match)

        if path_password is not None:
            with open(path_password, 'rb') as fichier:
                password = fichier.read()

        # Load X25519 private key if available
        cle_x25519_privee = None
        if path_x25519_key is not None:
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            with open(path_x25519_key, 'rb') as xkey_file:
                x25519_pem = xkey_file.read()
            cle_x25519_privee = load_pem_private_key(x25519_pem, password=None)

        return CleCertificat.from_pems(cle, cert, password, cle_x25519_privee=cle_x25519_privee)

    def cle_correspondent(self):
        # Determiner format
        if self.is_rsa():
            public1 = self.private_key.public_key().public_numbers()
            public2 = self.enveloppe.certificat.public_key().public_numbers()

            n1 = public1.n
            n2 = public2.n

            return n1 == n2
        elif self.is_ed25519():
            if self.__private_key is not None and self.__enveloppe is not None:
                public1_bytes = self.__private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                public2_bytes = self.__enveloppe.get_public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                return public1_bytes == public2_bytes

        elif self.is_ecc():
            return True  # Todo, comparer cles. Utilise pour web.

        else:
            raise ValueError('Type de cle non supporte')

        return False

    def chiffrage_asymmetrique(self, cle_secrete):
        cle_asym = chiffrer_cle_ed25519(self.__enveloppe, cle_secrete)
        fingerprint = self.fingerprint
        return cle_asym, fingerprint

    def chiffrage_asymmetrique_v2(self, cle_secrete: bytes, sender_idmg: str) -> str:
        """
        Chiffrer avec le format v2 (cle X25519 independante).
        """
        # Require independent X25519 key — certificate must be re-issued with X25519 extension.
        # This blocks v2 encryption for legacy certificates that don't have an independent key.
        if self.__cle_x25519_privee is None:
            raise ValueError(
                "Chiffrage v2 bloque : le certificat emetteur n'a pas de cle X25519 independante. "
                "Le certificat doit etre re-emet avec l'extension de cle X25519 (1.2.3.4.7). "
                "Les anciens certificats ne peuvent pas utiliser le chiffrage v2."
            )

        recipient_x25519_pub = self.__enveloppe.get_x25519_public_key_from_cert()
        if recipient_x25519_pub is None:
            raise ValueError(
                "Le certificat destinataire n'a pas d'extension de cle X25519 independante. "
                "Utilisez chiffrage_asymmetrique() pour les certificats legaux."
            )

        # Extraire la cle privee Ed25519 pour la signature
        sender_ed25519_priv_bytes = self.__private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=PrivateFormat.Raw,
            encryption_algorithm=NoEncryption()
        )

        return chiffrer_cle_ed25519_v2(
            self.__enveloppe, cle_secrete, recipient_x25519_pub,
            sender_ed25519_priv_bytes, sender_idmg
        )

    def dechiffrage_asymmetrique(self, cle_chiffree: Union[bytes, str]):
        if isinstance(cle_chiffree, str):
            cle_chiffree = multibase.decode('m' + cle_chiffree)

        # Detect v2 format by length (156 bytes = 32B eph_pub + 64B sig + 12B nonce + 48B ct)
        if len(cle_chiffree) == V2_TOTAL_LEN:
            # v2 format - requires sender Ed25519 pub key and IDMG for signature verification
            # This should be called via the dedicated v2 method with proper parameters
            raise ValueError(
                "Clé au format v2 détectée (156 bytes). "
                "Utilisez dechiffrage_asymmetrique_v2() avec la clé publique Ed25519 de l'expéditeur."
            )

        return dechiffrer_cle_ed25519(self, cle_chiffree)

    def dechiffrage_asymmetrique_v2(
        self, cle_chiffree: Union[bytes, str], sender_ed25519_pub: X25519PublicKey, sender_idmg: str
    ) -> bytes:
        """
        Dechiffrer avec le format v2 (cle X25519 independante).
        """
        recipient_x25519_priv = self.get_private_x25519()
        return dechiffrer_cle_ed25519_v2(
            cle_chiffree, recipient_x25519_priv, sender_ed25519_pub, sender_idmg
        )

    def signer(self, message_bytes: bytes):
        signature = self.__private_key.sign(message_bytes)
        return signature

    def is_rsa(self):
        return self.enveloppe.is_rsa()

    def is_ed25519(self):
        return self.enveloppe.is_ed25519()

    def is_ecc(self):
        return self.enveloppe.is_ecc()

    @property
    def private_key(self):
        return self.__private_key

    @property
    def enveloppe(self) -> EnveloppeCertificat:
        return self.__enveloppe

    @property
    def get_roles(self):
        return self.__enveloppe.get_roles

    @property
    def get_exchanges(self):
        return self.__enveloppe.get_exchanges

    @property
    def get_domaines(self):
        return self.__enveloppe.get_domaines

    @property
    def get_user_id(self) -> str:
        return self.__enveloppe.get_user_id

    @property
    def fingerprint(self) -> str:
        return self.__enveloppe.fingerprint

    def private_key_bytes(self, password: Optional[Union[str, bytes]] = None) -> bytes:

        if password is not None:
            if isinstance(password, str):
                password = password.encode('utf-8')
            cle_privee_bytes = self.__private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8,
                                                                BestAvailableEncryption(password))
        else:
            cle_privee_bytes = self.__private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())

        return cle_privee_bytes

    def private_x25519_bytes(self) -> Optional[bytes]:
        """Get the independent X25519 private key as PKCS#8 PEM. Returns None if no independent key."""
        if self.__cle_x25519_privee is None:
            return None
        return self.__cle_x25519_privee.private_bytes(
            encoding=Encoding.PEM,
            format=PrivateFormat.PKCS8,
            encryption_algorithm=NoEncryption()
        )

    def get_private_x25519(self) -> X25519PrivateKey:
        """
        Get the independent X25519 private key for v2 decryption.
        Falls back to Ed25519-derived X25519 key for legacy compatibility.
        """
        # Return independent X25519 private key if available (v2)
        if self.__cle_x25519_privee is not None:
            return self.__cle_x25519_privee

        # Legacy: derive from Ed25519 private key (v1)
        if self.__private_key is not None:
            private_key = self.__private_key
        else:
            raise Exception("Cle privee non disponible")

        cle_private_bytes = private_key.private_bytes(encoding=Encoding.Raw, format=PrivateFormat.Raw,
                                                      encryption_algorithm=NoEncryption())

        cle_nacl_signingkey = SigningKey(cle_private_bytes)
        cle_x25519_prive = cle_nacl_signingkey.to_curve25519_private_key()
        x25519_private_key = X25519PrivateKey.from_private_bytes(cle_x25519_prive.encode())

        return x25519_private_key

    def get_private_x25519_strict(self) -> X25519PrivateKey:
        """
        Get the independent X25519 private key for v2 encryption.
        Does NOT fall back to Ed25519-derived key — must be a proper independent key.
        Raises ValueError if no independent key is stored (certificate not yet re-issued).
        """
        if self.__cle_x25519_privee is not None:
            return self.__cle_x25519_privee

        raise ValueError(
            "Cle X25519 independante non disponible. "
            "Le certificat doit etre re-emet avec l'extension de cle X25519 pour le chiffrage v2. "
            "Utilisez get_private_x25519() pour la decryption avec compatibilite retroactive."
        )

    def __str__(self):
        return 'CleCertificat %s (CN=%s)' % (self.fingerprint, self.enveloppe.subject_common_name)
