import pathlib

import multibase

from typing import List, Optional, Union

from cryptography.hazmat.primitives.serialization import load_pem_private_key, Encoding, PublicFormat, PrivateFormat, \
    BestAvailableEncryption, NoEncryption
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from nacl.signing import SigningKey

from millegrilles_messages.messages.EnveloppeCertificat import EnveloppeCertificat
from millegrilles_messages.messages.Ed25519Utils import chiffrer_cle_ed25519, dechiffrer_cle_ed25519
from millegrilles_messages.messages.cle_entree import (
    chiffrer_cle_secrete_v2, dechiffrer_cle_secrete_v2, CleEntreeV2,
    ClesPriveesChiffrement, algo_depuis_cle_privee, dechiffrer_cle_secrete_v2_auto,
)


class CleCertificat:

    def __init__(self, private_key, enveloppe: EnveloppeCertificat, cle_x25519_privee: Optional[X25519PrivateKey] = None,
                 cle_mlkem_privee: Optional[object] = None):
        self.__private_key = private_key
        self.__enveloppe = enveloppe
        # Cle privee de chiffrage independante (V2) — X25519 historiquement, mais
        # le format du fichier est generique (X25519/X448/P-384/P-521, PEM PKCS#8):
        # l'algorithme est detecte au chargement (`algo_cle_chiffrement`).
        self.__cle_x25519_privee = cle_x25519_privee
        self.__algo_cle_chiffrement: Optional[str] = None
        if cle_x25519_privee is not None:
            self.__algo_cle_chiffrement = algo_depuis_cle_privee(cle_x25519_privee)
        self.__cle_mlkem_privee = cle_mlkem_privee  # Cle privee ML-KEM (entrees hybrides)

    @staticmethod
    def from_pems(pem_key: Union[str, bytes], pem_certificat: Union[str, bytes], password: Union[str, bytes] = None,
                  cle_x25519_privee: Optional[X25519PrivateKey] = None,
                  cle_mlkem_privee: Optional[object] = None):
        """
        Creer CleCertificat depuis des chaines PEM.
        :param pem_key: Ed25519 private key PEM (PKCS#8)
        :param pem_certificat: Certificate chain PEM
        :param password: Optional password for the private key
        :param cle_x25519_privee: Cle privee de chiffrage independante V2 (X25519/X448/P-384/P-521 —
            l'algorithme est detecte depuis l'objet), optionnelle
        :param cle_mlkem_privee: Cle privee ML-KEM (dechiffrement des entrees hybrides), optionnelle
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

        return CleCertificat(private_key, enveloppe, cle_x25519_privee, cle_mlkem_privee=cle_mlkem_privee)

    @staticmethod
    def from_files(path_key: pathlib.Path, path_certificat: Optional[pathlib.Path], path_password=None, password=None,
                   path_x25519_key: Optional[pathlib.Path] = None,
                   path_mlkem_key: Optional[pathlib.Path] = None):
        """
        Creer CleCertificat depuis des fichiers.
        :param path_key: Key file, may include cert chain
        :param path_certificat: Optional - when None certificate must be included in key file
        :param path_password: Optional password file
        :param password: Optional password for the private key
        :param path_x25519_key: Optional - chemin vers la cle privee de chiffrage independante
            (V2, OID 1.2.3.4.7). Le format du PEM est generique: X25519, X448, P-384 ou
            P-521 — l'algorithme est detecte au chargement (nom du parametre heritage).
        :param path_mlkem_key: Optional - chemin vers la cle privee ML-KEM (PEM PKCS#8),
            necessaire au dechiffrement des entrees hybrides (X-PQC-Key).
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

        # Cle privee de chiffrage independante (V2) si disponible
        cle_x25519_privee = None
        if path_x25519_key is not None:
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            with open(path_x25519_key, 'rb') as xkey_file:
                x25519_pem = xkey_file.read()
            cle_x25519_privee = load_pem_private_key(x25519_pem, password=None)

        # Cle privee ML-KEM (entrees hybrides) si disponible
        cle_mlkem_privee = None
        if path_mlkem_key is not None:
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            with open(path_mlkem_key, 'rb') as mlkem_file:
                mlkem_pem = mlkem_file.read()
            cle_mlkem_privee = load_pem_private_key(mlkem_pem, password=None)

        return CleCertificat.from_pems(cle, cert, password, cle_x25519_privee=cle_x25519_privee,
                                       cle_mlkem_privee=cle_mlkem_privee)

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

    def chiffrage_asymmetrique_v2(self, cle_secrete: bytes, domaines: List[str]) -> CleEntreeV2:
        """
        Chiffrer avec le format canonique V2 (cle de chiffrage independante, entree JSON a plat).

        Selection automatique d'apres les extensions du certificat (X-Key:
        X25519/X448/P-384/P-521; X-PQC-Key → entree hybride). Retourne un
        dictionnaire `CleEntreeV2` (docs/pqc_design.md §4). Le `keyId` est la
        signature Ed25519 de `blake2s-256("mg-key-" || json(domaines) || ephPub)`, liee aux
        domaines (non-repudiation, §4.4). L'emetteur est la cle Ed25519 de ce certificat.
        """
        # Require independent encryption key — certificate must be re-issued with X extension.
        # This blocks v2 encryption for legacy certificates that don't have an independent key.
        if self.__cle_x25519_privee is None:
            raise ValueError(
                "Chiffrage v2 bloque : le certificat emetteur n'a pas de cle de chiffrage independante. "
                "Le certificat doit etre re-emis avec l'extension de cle de chiffrage (1.2.3.4.7). "
                "Les anciens certificats ne peuvent pas utiliser le chiffrage v2."
            )

        # Plan depuis les extensions de ce certificat (ValueError si pas de X-Key — D-029).
        plan = self.__enveloppe.get_plan_chiffrage()

        # L'emetteur signe avec sa propre cle privee Ed25519 (cle du certificat).
        from millegrilles_messages.messages.cle_entree import (
            MlkemIndisponibleError, chiffrer_cle_secrete_v2_depuis_plan,
        )
        try:
            return chiffrer_cle_secrete_v2_depuis_plan(
                cle_secrete, plan, self.__private_key, domaines
            )
        except MlkemIndisponibleError as e:
            # Exception approuvee (2026-12-11): PQC indisponible → repli
            # classique-seul avec avertissement. Jamais de repli au dechiffrement.
            import logging
            logging.getLogger(__name__).warning(
                "chiffrage_asymmetrique_v2: PQC indisponible (%s) — repli classique-seul (%s)",
                e, plan.algo_classique)
            plan = self.__enveloppe.get_plan_chiffrage(hybride=False)
            return chiffrer_cle_secrete_v2_depuis_plan(
                cle_secrete, plan, self.__private_key, domaines
            )

    def dechiffrage_asymmetrique(self, cle_chiffree: Union[bytes, str]):
        if isinstance(cle_chiffree, str):
            cle_chiffree = multibase.decode('m' + cle_chiffree)

        return dechiffrer_cle_ed25519(self, cle_chiffree)

    def dechiffrage_asymmetrique_v2(
        self, entry: CleEntreeV2, sender_ed25519_pub: Ed25519PublicKey
    ) -> bytes:
        """
        Dechiffrer une entree canonique V2 (docs/pqc_design.md §4) avec les cles
        privees de ce certificat. Le type de cle est detecte depuis l'entree
        (`encAlgo` + `pqcEncAlgo`) — X25519, X448, P-384, P-521, ou hybride
        (ECDH + ML-KEM). Verifie la signature `keyId` contre la cle Ed25519 de
        l'emetteur. **Echec franc** si la cle privee requise n'est pas chargee.
        """
        return dechiffrer_cle_secrete_v2_auto(
            entry, self.get_cles_privees_chiffrement(), sender_ed25519_pub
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
        Raises ValueError if no independent key is stored (certificate not yet re-issued)
        or if the stored key uses another algorithm (X448/P-384/P-521 — utilisez
        `get_cles_privees_chiffrement()` pour le dispatch automatique).
        """
        if self.__cle_x25519_privee is not None:
            if self.__algo_cle_chiffrement != 'x25519':
                raise ValueError(
                    f"cle_entree: la cle de chiffrage chargee est en '{self.__algo_cle_chiffrement}' "
                    "(pas X25519) — utilisez get_cles_privees_chiffrement() pour le dispatch automatique")
            return self.__cle_x25519_privee

        raise ValueError(
            "Cle X25519 independante non disponible. "
            "Le certificat doit etre re-emet avec l'extension de cle X25519 pour le chiffrage v2. "
            "Utilisez get_private_x25519() pour la decryption avec compatibilite retroactive."
        )

    @property
    def algo_cle_chiffrement(self) -> Optional[str]:
        """Algorithme (nom fil) de la cle de chiffrage independante chargee, None si absente."""
        return self.__algo_cle_chiffrement

    def get_cle_privee_chiffrement_strict(self):
        """Cle privee de chiffrage independante (tout algorithme), echec franc si absente."""
        if self.__cle_x25519_privee is not None:
            return self.__cle_x25519_privee
        raise ValueError(
            "Cle de chiffrage independante non disponible — le certificat doit porter "
            "l'extension X-Key (OID 1.2.3.4.7) et la cle privee correspondante doit etre chargee.")

    def get_private_mlkem_strict(self):
        """Cle privee ML-KEM (echec franc si absente — necessaire aux entrees hybrides)."""
        if self.__cle_mlkem_privee is not None:
            return self.__cle_mlkem_privee
        raise ValueError(
            "Cle privee ML-KEM non chargee (MLKEM_PEM / path_mlkem_key) — "
            "le dechiffrement des entrees hybrides (X-PQC-Key) est impossible.")

    def get_cles_privees_chiffrement(self) -> ClesPriveesChiffrement:
        """Toutes les cles privees de chiffrage chargees — pour le dispatch
        automatique des entrees V2 (`dechiffrer_cle_secrete_v2_auto`)."""
        from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey as _X448
        from cryptography.hazmat.primitives.asymmetric import ec as _ec

        x25519 = x448 = p384 = p521 = None
        cle = self.__cle_x25519_privee
        if cle is not None:
            algo = self.__algo_cle_chiffrement
            if algo == 'x25519':
                x25519 = cle
            elif algo == 'x448' and isinstance(cle, _X448):
                x448 = cle
            elif algo == 'secp384r1' and isinstance(cle, _ec.EllipticCurvePrivateKey):
                p384 = cle
            elif algo == 'secp521r1' and isinstance(cle, _ec.EllipticCurvePrivateKey):
                p521 = cle

        return ClesPriveesChiffrement(x25519=x25519, x448=x448, p384=p384, p521=p521,
                                      mlkem=self.__cle_mlkem_privee)

    def __str__(self):
        return 'CleCertificat %s (CN=%s)' % (self.fingerprint, self.enveloppe.subject_common_name)
