# Utilitaires pour les certificats X.509
import pathlib

import base58
import base64
import binascii
import datetime
import logging
import math
import struct
import pytz
import os

from dataclasses import dataclass
from typing import List, Union, Optional

import multibase
import multihash

from cryptography.hazmat.primitives import hashes
from cryptography.x509 import load_pem_x509_certificate, load_pem_x509_certificates, ObjectIdentifier, NameOID, SubjectKeyIdentifier, \
    AuthorityKeyIdentifier, BasicConstraints, load_der_x509_certificate
from cryptography.x509.base import Certificate
from cryptography.x509.extensions import ExtensionNotFound
from multihash.constants import HASH_CODES
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey, X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PublicKey, X448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, ec
from nacl.signing import VerifyKey

from millegrilles_messages.messages import Constantes
from millegrilles_messages.messages.Hachage import hacher, map_code_to_hashes
from millegrilles_messages.messages.Ed25519Utils import chiffrer_cle_ed25519
from millegrilles_messages.messages.cle_entree import CleEntreeV2
from millegrilles_messages.certificats.Extensions import ENC_X25519_OID, OID_X_KEY, OID_X_PQC_KEY

LOGGER = logging.getLogger(__name__)

BEGIN_CERTIFICATE = '-----BEGIN CERTIFICATE-----'
END_CERTIFICATE = '-----END CERTIFICATE-----'

# ---- Code algorithmes pour les extensions de certificat ----

# Algorithmes de chiffrage classique (X-Key, OID 1.2.3.4.7)
ALGO_X25519 = 0x01
ALGO_X448 = 0x02
ALGO_SECP384R1 = 0x03
ALGO_SECP521R1 = 0x04

# Algorithmes PQC (X-PQC-Key, OID 1.2.3.4.8)
ALGO_MLKEM_512 = 0x01
ALGO_MLKEM_768 = 0x02
ALGO_MLKEM_1024 = 0x03


@dataclass
class CleChiffrementResult:
    """Resultat de l'extraction d'une cle de chiffrage depuis une extension de certificat.

    Contient l'identifiant de l'algorithme et la cle publique du destinataire.
    Pour les algorithmes classiques (X25519/X448/P-384/P-521), `cle_publique` est un
    objet `cryptography` directement utilisable. Pour PQC, c'est bytes brut.
    `cle_publique_brute` porte toujours la valeur brute de l'extension (sans
    l'octet d'algorithme) — format attendu par les selecteurs de plan.
    """
    algo_id: int
    cle_publique: Union['X25519PublicKey', 'X448PublicKey', 'ec.EllipticCurvePublicKey', bytes]
    cle_publique_brute: bytes = b""

    @property
    def est_classique(self) -> bool:
        """Vrai pour les algorithmes classiques (X25519, X448, P-384, P-521)."""
        return self.algo_id in (ALGO_X25519, ALGO_X448, ALGO_SECP384R1, ALGO_SECP521R1)

    @property
    def est_pqc(self) -> bool:
        """Vrai pour les algorithmes PQC (ML-KEM)."""
        return self.algo_id in (ALGO_MLKEM_512, ALGO_MLKEM_768, ALGO_MLKEM_1024)


class EnveloppeCertificat:
    """ Encapsule un certificat. """

    ENCODING_FINGERPRINT = 'base58btc'
    HASH_FINGERPRINT = 'blake2s-256'

    def __init__(self, certificat: Certificate, pems: Union[str, bytes, list]):
        self.__logger = logging.getLogger(__name__ + '.' + self.__class__.__name__)
        self.__certificat = certificat

        self.__est_verifie = False  # Flag qui est change une fois la chaine verifiee
        self.__chaine_pem = preparer_chaine_certificats(pems)  # Chaine certificats, moins root
        self.__millegrille_pem: Optional[str] = None  # PEM du certificat de la millegrille

        self.__fingerprint = calculer_fingerprint(certificat)
        self.__pubkey_str = None
        self.__idmg = trouver_idmg(self)

    @staticmethod
    def from_pem(pem: Union[str, bytes, list]):
        if isinstance(pem, str):
            pem = pem.encode('utf-8')
        elif isinstance(pem, list):
            pem = '\n'.join(pem).encode('utf-8')

        # load_pem_x509_certificates returns ALL certificates in the PEM.
        # We want the end-entity cert (first non-CA cert).
        # This handles both common orderings:
        #   end-entity → CA  (pick first non-CA = end-entity)
        #   CA → end-entity  (skip CA, pick end-entity)
        try:
            all_certs = load_pem_x509_certificates(pem)
        except ValueError:
            # Fallback for single cert (load_pem_x509_certificates may raise
            # on some edge cases in older cryptography versions).
            all_certs = [load_pem_x509_certificate(pem)]

        # Prefer first non-CA certificate (end-entity cert).
        # This handles PEMs where the root CA is appended after the signed cert.
        end_entity_cert = None
        for c in all_certs:
            try:
                bc = c.extensions.get_extension_for_class(BasicConstraints)
                if not bc.value.ca:
                    end_entity_cert = c
                    break
            except ExtensionNotFound:
                # No BasicConstraints = treat as non-CA (end-entity)
                end_entity_cert = c
                break

        if end_entity_cert is None:
            # Fallback: last cert (original behavior for edge cases)
            end_entity_cert = all_certs[-1]

        certificat = end_entity_cert
        enveloppe = EnveloppeCertificat(certificat, pem)
        return enveloppe

    @staticmethod
    def from_der(der: bytes):
        certificat = load_der_x509_certificate(der)
        pem = str(certificat.public_bytes(serialization.Encoding.PEM), 'utf-8')
        enveloppe = EnveloppeCertificat(certificat, pem)
        return enveloppe

    @staticmethod
    def from_certificate(certificat: Certificate, intermediaires_pem: Optional[list] = None):
        pem_certificat = str(certificat.public_bytes(serialization.Encoding.PEM), 'utf-8')
        if 'PRIVATE' in pem_certificat:
            raise ValueError("Private key present in certificate PEM")
        chaine_pems = [pem_certificat]
        if intermediaires_pem is not None:
            if 'PRIVATE' in pem_certificat:
                raise ValueError("Private key present in certificate PEM")
            chaine_pems.extend(intermediaires_pem)
        enveloppe = EnveloppeCertificat(certificat, chaine_pems)
        return enveloppe

    @staticmethod
    def from_file(file_path: Union[str, pathlib.Path]):
        with open(file_path, 'r') as fichier:
            pem = fichier.read()

        import re
        cert_match = re.findall(r'-----BEGIN\s+CERTIFICATE-----.*?-----END\s+CERTIFICATE-----', pem, re.DOTALL)
        cert = '\n'.join(cert_match)

        return EnveloppeCertificat.from_pem(cert)

    @property
    def fingerprint(self) -> str:
        if self.is_ed25519():
            if self.__pubkey_str is None:
                self.__pubkey_str = binascii.hexlify(self.get_public_key_bytes()).decode('utf-8')
            return self.__pubkey_str
        else:
            return self.__fingerprint

    @property
    def idmg(self) -> str:
        """
        Retourne le idmg du certificat.
        """
        if self.__idmg is None:
            # Verifier si cert est root CA
            if self.is_root_ca:
                # Calculer IDMG
                self.__idmg = encoder_idmg_cert(self.__certificat)
            else:
                # Utiliser SKID Organization
                self.__idmg = self.subject_organization_name

        return self.__idmg

    @property
    def certificat(self) -> Certificate:
        return self.__certificat

    @property
    def certificat_pem(self):
        if self.__chaine_pem is not None:
            return self.__chaine_pem[0]

        return str(self.certificat.public_bytes(serialization.Encoding.PEM), 'utf-8')

    def get_public_key(self):
        return self.certificat.public_key()

    def get_public_key_bytes(self):
        return self.certificat.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)

    def public_key_str(self):
        public_key = self.certificat.public_key().public_bytes(
            encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
        public_key_str = str(public_key, 'utf-8')
        return public_key_str

    @property
    def get_roles(self):
        MQ_ROLES_OID = ObjectIdentifier('1.2.3.4.1')
        extensions = self.__certificat.extensions
        oid_attribute = extensions.get_extension_for_oid(MQ_ROLES_OID)
        oid_value = oid_attribute.value
        oid_value = oid_value.value.decode('utf-8')
        attribute_values = oid_value.split(',')
        return attribute_values

    @property
    def get_exchanges(self):
        MQ_EXCHANGES_OID = ObjectIdentifier('1.2.3.4.0')
        extensions = self.__certificat.extensions
        oid_attribute = extensions.get_extension_for_oid(MQ_EXCHANGES_OID)
        oid_value = oid_attribute.value
        oid_value = oid_value.value.decode('utf-8')
        attribute_values = oid_value.split(',')
        return attribute_values

    @property
    def get_domaines(self):
        MQ_DOMAINES_OID = ObjectIdentifier('1.2.3.4.2')
        extensions = self.__certificat.extensions
        oid_attribute = extensions.get_extension_for_oid(MQ_DOMAINES_OID)
        oid_value = oid_attribute.value
        oid_value = oid_value.value.decode('utf-8')
        attribute_values = oid_value.split(',')
        return attribute_values

    @property
    def get_user_id(self) -> str:
        MQ_USERID_OID = ObjectIdentifier('1.2.3.4.3')
        extensions = self.__certificat.extensions
        oid_attribute = extensions.get_extension_for_oid(MQ_USERID_OID)
        oid_value = oid_attribute.value
        oid_value = oid_value.value.decode('utf-8')
        return oid_value

    @property
    def get_delegation_globale(self) -> str:
        MQ_DELEGATION_GLOBALE_OID = ObjectIdentifier('1.2.3.4.4')
        extensions = self.__certificat.extensions
        oid_attribute = extensions.get_extension_for_oid(MQ_DELEGATION_GLOBALE_OID)
        oid_value = oid_attribute.value
        oid_value = oid_value.value.decode('utf-8')
        return oid_value

    @property
    def get_delegations_domaines(self) -> list:
        MQ_DOMAINES_OID = ObjectIdentifier('1.2.3.4.5')
        extensions = self.__certificat.extensions
        oid_attribute = extensions.get_extension_for_oid(MQ_DOMAINES_OID)
        oid_value = oid_attribute.value
        oid_value = oid_value.value.decode('utf-8')
        attribute_values = oid_value.split(',')
        return attribute_values

    @property
    def subject_organization_name(self):
        organization = self.__certificat.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        if len(organization) > 0:
            return organization[0].value
        return None

    @property
    def subject_organizational_unit_name(self):
        org = self.__certificat.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        if org is not None and len(org) > 0:
            return org[0].value
        return None

    @property
    def subject_common_name(self):
        sujet = self.certificat.subject
        cn = sujet.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        return cn

    @property
    def not_valid_before(self) -> datetime.datetime:
        # not_valid_before_utc returns a timezone-aware UTC datetime (cryptography ≥ 42.x).
        return self.__certificat.not_valid_before_utc.replace(tzinfo=datetime.timezone.utc)

    @property
    def not_valid_after(self) -> datetime.datetime:
        # not_valid_after_utc returns a timezone-aware UTC datetime (cryptography ≥ 42.x).
        return self.__certificat.not_valid_after_utc.replace(tzinfo=datetime.timezone.utc)

    @property
    def subject_key_identifier(self):
        subjectKeyIdentifier = self.__certificat.extensions.get_extension_for_class(SubjectKeyIdentifier)
        key_id = bytes.hex(subjectKeyIdentifier.value.digest)
        return key_id

    def subject_rfc4514_string(self):
        return self.__certificat.subject.rfc4514_string()

    def subject_rfc4514_string_mq(self):
        """
        Subject avec ordre inverse pour RabbitMQ EXTERNAL
        :return:
        """
        subject = self.subject_rfc4514_string()
        subject_list = subject.split(',')
        subject_list.reverse()
        return ','.join(subject_list)

    @property
    def authority_key_identifier(self):
        authorityKeyIdentifier = self.certificat.extensions.get_extension_for_class(AuthorityKeyIdentifier)
        key_id = bytes.hex(authorityKeyIdentifier.value.key_identifier)
        return key_id

    @property
    def is_root_ca(self):
        return self.is_ca and self.authority_key_identifier == self.subject_key_identifier

    @property
    def is_ca(self):
        try:
            basic_constraints = self.certificat.extensions.get_extension_for_class(BasicConstraints)
            if basic_constraints is not None:
                return basic_constraints.value.ca
            return False
        except ExtensionNotFound:
            return False

    @property
    def _is_valid_at_current_time(self):
        now = datetime.datetime.now(datetime.timezone.utc)

        # The .not_valid_before_utc / .not_valid_after_utc attributes return
        # timezone-aware datetimes in UTC (cryptography ≥ 42.x), so no
        # pytz.localize() is needed.
        is_valid_from = (now > self.__certificat.not_valid_before_utc)
        is_valid_to = (now < self.__certificat.not_valid_after_utc)

        return is_valid_from and is_valid_to

    def date_valide_concat(self):
        date_brute = self.__certificat.not_valid_before_utc
        date_formatte = date_brute.strftime('%Y%m%d%H%M%S')
        return date_formatte

    def date_valide(self):
        return self._is_valid_at_current_time

    @property
    def est_verifie(self):
        return self.__est_verifie

    def set_est_verifie(self, flag):
        self.__est_verifie = flag

    def formatter_subject(self):
        sujet_dict = {}

        sujet = self.__certificat.subject
        for elem in sujet:
            sujet_dict[elem.oid._name] = elem.value

        return sujet_dict

    def chaine_enveloppes(self):
        enveloppes = []

        for p in self.__chaine_pem:
            enveloppe = EnveloppeCertificat.from_pem(p)
            enveloppes.append(enveloppe)

        return enveloppes

    def chaine_pem(self):
        return self.__chaine_pem

    @property
    def fingerprint_cle_publique(self) -> str:
        pk = self.certificat.public_key()
        pem = pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        pem_bytes = ''.join(pem.strip().decode('utf-8').split('\n')[1:-1]).encode('utf-8')
        pk_bytes = base64.b64decode(pem_bytes)
        return hacher(pk_bytes, hashing_code=EnveloppeCertificat.HASH_FINGERPRINT, encoding=EnveloppeCertificat.ENCODING_FINGERPRINT)

    def calculer_expiration(self):
        date_expiration = self.not_valid_after

        if date_expiration is None:
            # Le certificat n'a pas de date d'expiration
            return {'expire': False, 'renouveler': False}

        date_courante = datetime.datetime.now(tz=pytz.UTC)
        est_expire = date_expiration < date_courante

        # Calculer duree restante du certificat
        not_valid_before = self.not_valid_before
        if not_valid_before is None:
            date_renouvellement = date_expiration - datetime.timedelta(days=2)
        else:
            try:
                fraction_renouveller = float(os.environ[Constantes.ENV_CERT_RENOUVELER])
            except (KeyError, ValueError):
                fraction_renouveller = 2/3

            delta_fin_debut = date_expiration.timestamp() - not_valid_before.timestamp()
            epoch_renouveler = int(fraction_renouveller * delta_fin_debut) + not_valid_before.timestamp()
            date_renouvellement = datetime.datetime.fromtimestamp(epoch_renouveler, tz=pytz.UTC)

        peut_renouveler = date_renouvellement < date_courante

        return {'expire': est_expire, 'renouveler': peut_renouveler}

    def get_public_x25519(self) -> X25519PublicKey:
        public_key = self.certificat.public_key().public_bytes(encoding=serialization.Encoding.Raw,
                                                               format=serialization.PublicFormat.Raw)

        cle_nacl_verifykey = VerifyKey(public_key).to_curve25519_public_key()
        x25519_public_key = X25519PublicKey.from_public_bytes(cle_nacl_verifykey.encode())

        return x25519_public_key

    def get_encryption_public_key_from_cert(self) -> CleChiffrementResult:
        """
        Extraire la cle publique de chiffrage classique depuis l'extension X-Key
        (OID 1.2.3.4.7).

        Format de la valeur : [algo: 1 byte][public_key: variable]
        - 0x01 = X25519 (32 bytes de cle)
        - 0x02 = X448 (56 bytes de cle)
        - 0x03 = P-384/secp384r1 (96 bytes, X||Y SEC1 uncompressed sans prefixe 0x04)
        - 0x04 = P-521/secp521r1 (132 bytes, X||Y)

        Cette methode est obligatoire pour les certificats V2.
        Lance ValueError si l'extension est absente ou invalide.
        """
        try:
            ext = self.certificat.extensions.get_extension_for_oid(OID_X_KEY)
            value = ext.value.value

            if len(value) < 2:
                raise ValueError("Valeur extension X-Key trop courte")

            algo_id = value[0]
            cle_pub_bytes = value[1:]

            if algo_id == ALGO_X25519:
                cle_obj = X25519PublicKey.from_public_bytes(cle_pub_bytes)
            elif algo_id == ALGO_X448:
                cle_obj = X448PublicKey.from_public_bytes(cle_pub_bytes)
            elif algo_id in (ALGO_SECP384R1, ALGO_SECP521R1):
                attente = 96 if algo_id == ALGO_SECP384R1 else 132
                if len(cle_pub_bytes) != attente:
                    raise ValueError(
                        f"Extension X-Key EC de {len(cle_pub_bytes)} octets au lieu de {attente}")
                curve = ec.SECP384R1() if algo_id == ALGO_SECP384R1 else ec.SECP521R1()
                # SEC1 uncompressed = 0x04 || X || Y — le prefixe est retire dans l'extension.
                cle_obj = ec.EllipticCurvePublicKey.from_encoded_point(curve, b"\x04" + cle_pub_bytes)
            else:
                raise ValueError(f"Algorithme de chiffrage non supporte: 0x{algo_id:02x}")

            return CleChiffrementResult(algo_id=algo_id, cle_publique=cle_obj, cle_publique_brute=cle_pub_bytes)

        except ExtensionNotFound:
            raise ValueError(
                "Le certificat n'a pas d'extension de cle X-Key (OID 1.2.3.4.7). "
                "Les certificats V2 doivent porter cette extension obligatoire."
            )

    def get_encryption_pqc_public_key_from_cert(self) -> Optional[CleChiffrementResult]:
        """
        Extraire la cle publique PQC de chiffrage depuis l'extension X-PQC-Key
        (OID 1.2.3.4.8). Retourne None si l'extension est absente (certificat sans
        composante quantique).

        Format de la valeur : [algo: 1 byte][public_key: variable]
        - 0x01 = ML-KEM-512 (800 bytes de cle)
        - 0x02 = ML-KEM-768 (1184 bytes de cle)
        - 0x03 = ML-KEM-1024 (1568 bytes de cle)
        """
        try:
            ext = self.certificat.extensions.get_extension_for_oid(OID_X_PQC_KEY)
            value = ext.value.value

            if len(value) < 2:
                return None

            algo_id = value[0]
            cle_pub_bytes = value[1:]

            if algo_id not in (ALGO_MLKEM_512, ALGO_MLKEM_768, ALGO_MLKEM_1024):
                return None

            return CleChiffrementResult(algo_id=algo_id, cle_publique=cle_pub_bytes, cle_publique_brute=cle_pub_bytes)

        except ExtensionNotFound:
            return None

    # Alias de compatibilite avec l'ancien nom (renommee pour genericite)
    get_x25519_public_key_from_cert = get_encryption_public_key_from_cert

    def get_plan_chiffrage(self, hybride: Optional[bool] = None):
        """Plan de chiffrement pour ce destinataire d'apres ses extensions
        (X-Key OID 1.2.3.4.7 requise; X-PQC-Key OID 1.2.3.4.8 → entree hybride).

        Fail-closed: certificat sans X-Key → ValueError (D-029). `hybride`:
        None = automatique, True = hybride requis, False = classique-seul force.
        Aligne sur Rust `selectionner_plan_chiffrage`.
        """
        from millegrilles_messages.messages.cle_entree import selectionner_plan_chiffrage

        classique = self.get_encryption_public_key_from_cert()  # ValueError si absente
        pqc = self.get_encryption_pqc_public_key_from_cert()
        return selectionner_plan_chiffrage(
            classique.algo_id,
            classique.cle_publique_brute,
            pqc.algo_id if pqc is not None else None,
            pqc.cle_publique_brute if pqc is not None else None,
            hybride=hybride,
        )

    def chiffrage_asymmetrique(self, cle_secrete):
        cle_asym = chiffrer_cle_ed25519(self, cle_secrete)
        fingerprint = self.fingerprint
        return cle_asym, fingerprint

    def chiffrage_asymmetrique_v2(self, cle_secrete: bytes, sender_ed25519_privee: Ed25519PrivateKey, domaines: List[str]) -> CleEntreeV2:
        """
        Chiffrer avec le format canonique V2 (cle de chiffrage independante, entree JSON a plat).

        Selection automatique d'apres les extensions de ce certificat (X-Key:
        X25519/X448/P-384/P-521; X-PQC-Key → entree hybride). Retourne un
        dictionnaire `CleEntreeV2` (docs/pqc_design.md §4).
        """
        from millegrilles_messages.messages.cle_entree import (
            MlkemIndisponibleError, chiffrer_cle_secrete_v2_depuis_plan,
        )

        plan = self.get_plan_chiffrage()  # ValueError si pas de X-Key (D-029)
        try:
            return chiffrer_cle_secrete_v2_depuis_plan(cle_secrete, plan, sender_ed25519_privee, domaines)
        except MlkemIndisponibleError as e:
            # Exception approuvee (2026-12-11): PQC indisponible → repli
            # classique-seul avec avertissement (le destinataire Rust dechiffre
            # les deux formes). Jamais de repli au dechiffrement.
            LOGGER.warning(
                "chiffrage_asymmetrique_v2: PQC indisponible (%s) — repli classique-seul (%s)",
                e, plan.algo_classique)
            plan = self.get_plan_chiffrage(hybride=False)
            return chiffrer_cle_secrete_v2_depuis_plan(cle_secrete, plan, sender_ed25519_privee, domaines)

    def is_rsa(self):
        public_key = self.__certificat.public_key()
        est_rsa = isinstance(public_key, rsa.RSAPublicKey)
        return est_rsa

    def is_ed25519(self):
        public_key = self.__certificat.public_key()
        est_ed25519 = isinstance(public_key, ed25519.Ed25519PublicKey)
        return est_ed25519

    def is_ecc(self):
        public_key = self.__certificat.public_key()
        if public_key.curve is not None:
            return True
        return False

    def __str__(self):
        return 'EnveloppeCertificat %s (%s) ' % (self.fingerprint, self.subject_rfc4514_string())

    def __hash__(self):
        return hash(self.__fingerprint)

    def __eq__(self, other):
        if isinstance(other, EnveloppeCertificat):
            return other.__fingerprint == self.__fingerprint
        else:
            return False


def trouver_idmg(enveloppe: EnveloppeCertificat) -> str:

    # Verifier si cert est root CA (doit calculer idmg)
    if enveloppe.is_root_ca:
        # Calculer IDMG
        idmg = encoder_idmg_cert(enveloppe.certificat)
    else:
        # Utiliser SKID Organization
        idmg = enveloppe.subject_organization_name

    return idmg


def calculer_fingerprint(certificat):
    """
    Calcule le fingerprint d'un certificat.
    :param certificat:
    :return:
    """

    hashing_code = HASH_CODES[EnveloppeCertificat.HASH_FINGERPRINT]
    hash_method = map_code_to_hashes(hashing_code)
    digest = certificat.fingerprint(hash_method)
    mh = multihash.encode(digest, EnveloppeCertificat.HASH_FINGERPRINT)
    mb = multibase.encode(EnveloppeCertificat.ENCODING_FINGERPRINT, mh)
    return mb.decode('utf-8')


def split_chaine_certificats(pem_str: Union[str, bytes]):
    """
    Split une chaine de certificats (PEM format str)
    :param pem_str:
    :return:
    """
    if isinstance(pem_str, bytes):
        pem_str = pem_str.decode('utf-8')
    chaine_certs = [c.strip() + '\n' + END_CERTIFICATE for c in pem_str.split(END_CERTIFICATE)]
    return chaine_certs[0:-1]  # Dernier est juste un END CERTIFICATE


# ---- IDMG ----

# Version courante de IDMG
IDMG_VERSION_ACTIVE = 2
IDMG_VERSION_PACK = {
    1: '=B28sI',
    2: {'header': '=BI'}
}

IDMG_ENCODING = 'base58btc'
IDMG_HASH_FUNCTION = 'blake2s-256'


# def encoder_idmg(certificat_pem: str, version=IDMG_VERSION_ACTIVE):
#     return _encoder_idmg(certificat_pem, version)


def encoder_idmg_cert(cert_x509: Certificate, version=IDMG_VERSION_ACTIVE):
    return _encoder_idmg_cert(cert_x509, version, IDMG_HASH_FUNCTION)


def verifier_idmg(idmg: str, certificat_pem: str):
    return _verifier_idmg(idmg, certificat_pem)


def _encoder_idmg(certificat_pem: str, version=IDMG_VERSION_ACTIVE):
    cert_x509 = load_pem_x509_certificate(certificat_pem.encode('utf-8'))
    return encoder_idmg_cert(cert_x509, version)


def _encoder_idmg_cert(cert_x509: Certificate, version=IDMG_VERSION_ACTIVE, hashing_code: Union[int, str] = IDMG_HASH_FUNCTION):
    if isinstance(hashing_code, str):
        hashing_code = HASH_CODES[hashing_code]
    hashing_function = map_code_to_hashes(hashing_code)
    digest_fingerprint = cert_x509.fingerprint(hashing_function)

    # Encoder hachage dans un multihash
    mh = multihash.encode(digest_fingerprint, hashing_code)

    # not_valid_after_utc returns a timezone-aware datetime in UTC.
    date_exp = cert_x509.not_valid_after_utc
    date_exp_int = int(math.ceil(float(date_exp.timestamp()) / 1000.0))

    version_info = IDMG_VERSION_PACK[version]
    header_struct = version_info['header']

    valeur_combinee = struct.pack(header_struct, version, date_exp_int)
    valeur_combinee = valeur_combinee + mh

    mb = multibase.encode(IDMG_ENCODING, valeur_combinee)

    return mb.decode('utf-8')


def _verifier_idmg(idmg: str, certificat_pem: str):
    """
    Verifie la correspondance du idmg avec un certificat
    :param idmg: IDMG a verifier
    :param certificat_pem: Certificat qui devrait correspondre au IDMG
    :return:
    :raises: IdmgInvalide si le Idmg ne correspond pas au certificat
    """
    # Extraire la version
    # valeur = base58.b58decode(idmg)
    try:
        valeur = multibase.decode(idmg)
    except ValueError:
        # Probablement version 1 sans multibase
        # Tenter d'extraire directement en base58
        valeur = base58.b58decode(idmg)

    version = int(valeur[0])

    version_info = IDMG_VERSION_PACK[version]

    if version == 1:
        # Version 1 - 33 bytes en base58, hachage SHA512_224
        (version, digest_recu, date_exp_int_recu) = struct.unpack(version_info, valeur)
        hashing_function = hashes.SHA512_224()
    elif version == 2:
        # Version 2 - encodage multibase, 5 bytes header + multihash
        header_struct = version_info['header']
        header_size = struct.Struct(header_struct).size
        (version, date_exp_int_recu) = struct.unpack(header_struct, valeur[0:header_size])
        mh_bytes = valeur[header_size:]
        mh = multihash.decode(mh_bytes)
        hashing_code = mh.code
        hashing_function = map_code_to_hashes(hashing_code)
        digest_recu = mh.digest
    else:
        raise IdmgInvalide("Version non supportee : %d" % version)

    cert_x509 = load_pem_x509_certificate(certificat_pem.encode('utf-8'))
    digest_fingerprint_calcule = cert_x509.fingerprint(hashing_function)
    if digest_recu != digest_fingerprint_calcule:
        raise IdmgInvalide("IDMG ne correspond pas au certificat")

    # not_valid_after_utc returns a timezone-aware datetime in UTC.
    date_exp = cert_x509.not_valid_after_utc
    date_exp_int = int(math.ceil(float(date_exp.timestamp()) / 1000.0))

    if date_exp_int_recu != date_exp_int:
        raise IdmgInvalide("IDMG fourni en parametre est invalide - date expiration mismatch")


def expiration_idmg(idmg: str):
    """
    Retourne la date d'expiration du IDMG
    :param idmg: IDMG a verifier
    :return:
    :raises: IdmgInvalide si version non supportee
    """
    # Extraire la version
    # valeur = base58.b58decode(idmg)
    try:
        valeur = multibase.decode(idmg)
    except ValueError:
        # Probablement version 1 sans multibase
        # Tenter d'extraire directement en base58
        valeur = base58.b58decode(idmg)

    version = int(valeur[0])

    version_info = IDMG_VERSION_PACK[version]

    if version == 1:
        # Version 1 - 33 bytes en base58, hachage SHA512_224
        (version, digest_recu, date_exp_int_recu) = struct.unpack(version_info, valeur)
    elif version == 2:
        # Version 2 - encodage multibase, 5 bytes header + multihash
        header_struct = version_info['header']
        header_size = struct.Struct(header_struct).size
        (version, date_exp_int_recu) = struct.unpack(header_struct, valeur[0:header_size])
    else:
        raise IdmgInvalide("Version non supportee : %d" % version)

    date_expiration = datetime.datetime.fromtimestamp(date_exp_int_recu * 1000, pytz.UTC)

    return date_expiration


def preparer_chaine_certificats(pems: Union[str, bytes, list]):
    if isinstance(pems, bytes):
        pems = pems.decode('utf-8')
    if isinstance(pems, str):
        if 'PRIVATE' in pems:
            raise ValueError("PRIVATE key in certificate pem")
        return split_chaine_certificats(pems)
    else:
        if any([p for p in pems if 'PRIVATE' in p]):
            raise ValueError("PRIVATE key in certificate pem")
        return pems


class IdmgInvalide(BaseException):
    pass


class CertificatExpire(BaseException):
    pass
