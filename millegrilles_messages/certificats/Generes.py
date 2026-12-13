# Elements generes
import binascii
import base64
import datetime
import secrets

from enum import Enum
from ipaddress import IPv4Address, IPv6Address
from typing import Optional, Union

from cryptography import x509
from cryptography.x509 import ExtensionNotFound
from cryptography.x509.base import CertificateBuilder, CertificateSigningRequestBuilder, CertificateSigningRequest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey

from millegrilles_messages.certificats import Extensions
from millegrilles_messages.messages.EnveloppeCertificat import EnveloppeCertificat
from millegrilles_messages.messages.CleCertificat import CleCertificat
from millegrilles_messages.messages.cle_entree import (
    ALGO_X25519, ALGO_X448, ALGO_SECP384R1, ALGO_SECP521R1,
    ALGORITHMES_CLASSIQUES, NOM_VERS_CODE_X, CODE_VERS_NOM_X,
    TAILLE_PUB_X25519, TAILLE_PUB_X448, TAILLE_PUB_SECP384R1, TAILLE_PUB_SECP521R1,
    cle_publique_brute, algo_depuis_cle_privee,
)

# Taille de la cle publique brute (format extension X-Key) par algorithme
TAILLE_PUB_X_KEY = {
    ALGO_X25519: TAILLE_PUB_X25519,
    ALGO_X448: TAILLE_PUB_X448,
    ALGO_SECP384R1: TAILLE_PUB_SECP384R1,
    ALGO_SECP521R1: TAILLE_PUB_SECP521R1,
}

DELTA_INITIAL = datetime.timedelta(seconds=20)  # Initialiser a 20 secondes avant temps courant
ONE_DAY = datetime.timedelta(hours=2)

DUREE_CERT_DEFAUT = datetime.timedelta(days=31)
DUREE_CERT_SELFSIGNED = datetime.timedelta(weeks=20*52)  # 20 ans


class TypeGenere(Enum):
    RSA = 1,
    ED25519 = 2


class EnveloppeCsr:

    def __init__(self, csr_request: CertificateSigningRequest):
        self.__csr_request = csr_request

    @staticmethod
    def from_str(csr_str: str):
        csr = x509.load_pem_x509_csr(csr_str.encode('utf-8'))
        if csr.is_signature_valid is False:
            raise Exception('Signature CSR invalide')
        return EnveloppeCsr(csr)

    @staticmethod
    def from_file(path_csr: str):
        with open(path_csr, 'r') as fichier:
            csr_str = fichier.read()
        return EnveloppeCsr.from_str(csr_str)

    @property
    def csr(self):
        return self.__csr_request

    @property
    def cn(self):
        cn_val = self.__csr_request.subject.get_attributes_for_oid(x509.name.NameOID.COMMON_NAME)
        val = cn_val.pop()
        return val.value

    def get_pem(self) -> str:
        return self.csr.public_bytes(serialization.Encoding.PEM).decode('utf-8')

    @property
    def cle_publique(self) -> bytes:
        return self.__csr_request.public_key().public_bytes(serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)

    def get_fingerprint_pk(self) -> str:
        return binascii.hexlify(self.cle_publique).decode('utf-8')

    def signer(self, cle_signature: CleCertificat, role: str,
               builder: Optional[CertificateBuilder] = None, duree=DUREE_CERT_DEFAUT, not_before: Optional[datetime.datetime] = None) -> EnveloppeCertificat:

        if builder is None:
            builder = CertificateBuilder()

        idmg = cle_signature.enveloppe.idmg
        subject = self.__csr_request.subject
        cle_publique = self.__csr_request.public_key()

        autorite = cle_signature.enveloppe.certificat

        cn = subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        subject = x509.Name([
            x509.NameAttribute(x509.name.NameOID.COMMON_NAME, cn),
            x509.NameAttribute(x509.name.NameOID.ORGANIZATIONAL_UNIT_NAME, role),
            x509.NameAttribute(x509.name.NameOID.ORGANIZATION_NAME, idmg),
        ])

        now = datetime.datetime.now(datetime.timezone.utc)

        if not not_before:
            not_before = now - DELTA_INITIAL

        builder = builder.subject_name(subject)
        builder = builder.issuer_name(autorite.subject)
        builder = builder.not_valid_before(not_before)
        builder = builder.not_valid_after(now + duree)
        builder = builder.serial_number(x509.random_serial_number())
        builder = builder.public_key(cle_publique)

        cle_publique_signature = cle_signature.enveloppe.certificat.public_key()
        aki = x509.SubjectKeyIdentifier.from_public_key(cle_publique_signature)
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier(aki.digest, None, None),
            critical=False
        )

        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(cle_publique),
            critical=False
        )

        # Copy X-Key encryption key extension from CSR (if present) with strict validation
        try:
            x_key_ext = self.__csr_request.extensions.get_extension_for_oid(Extensions.OID_X_KEY)
        except ExtensionNotFound:
            x_key_ext = None  # No X-Key extension in CSR (legacy)

        if x_key_ext is not None:
            valider_valeur_extension_x_key(bytes(x_key_ext.value.value))
            builder = builder.add_extension(x_key_ext.value, critical=False)

        if cle_signature.enveloppe.is_root_ca is False:
            chaine = cle_signature.enveloppe.chaine_pem()
        else:
            chaine = None
        enveloppe = signer_certificat(builder, cle_signature.private_key, chaine)

        return enveloppe


class CleCsrGenere:

    def __init__(self, csr_request: CertificateSigningRequest, cle_privee, password: Optional[str] = None,
                 cle_x25519_privee: Optional[X25519PrivateKey] = None):
        self.__enveloppe_csr = EnveloppeCsr(csr_request)
        self.__cle_privee = cle_privee
        self.__password = password
        # Cle privee de chiffrage independante (V2) — nom hérité: le format est
        # generique (X25519/X448/P-384/P-521), algo detecte au chargement.
        self.__cle_x25519_privee = cle_x25519_privee

    @staticmethod
    def build(cn: str, idmg: Optional[str] = None, builder: Optional[CertificateSigningRequestBuilder] = None, generer_password=False,
              type_genere=TypeGenere.ED25519, keysize=2048, generer_x25519=False,
              algo_classique: Optional[str] = None):

        # Determine l'algorithme de la cle de chiffrage (extension X-Key).
        # `generer_x25519` est un alias deprecated de `algo_classique='x25519'`.
        if algo_classique is None:
            algo_classique = ALGO_X25519 if generer_x25519 else None
        elif generer_x25519 and algo_classique != ALGO_X25519:
            raise ValueError("CleCsrGenere.build: parametres incoherents — generer_x25519=True avec algo_classique='%s'" % algo_classique)
        if algo_classique is not None and algo_classique not in ALGORITHMES_CLASSIQUES:
            raise ValueError("CleCsrGenere.build: algo_classique inconnu '%s' — valeurs supportees: %s" % (algo_classique, ', '.join(ALGORITHMES_CLASSIQUES)))

        if builder is None:
            builder = CertificateSigningRequestBuilder()

        # Generer une cle
        if type_genere == TypeGenere.RSA:
            cle_privee, password = generer_cle_rsa(generer_password=generer_password, keysize=keysize)
            algorithm = hashes.SHA512()
        elif type_genere == TypeGenere.ED25519:
            # Va utilise type par defaut (EdDSA25519)
            cle_privee, password = generer_cle_ed25519(generer_password=generer_password)
            algorithm = None
        else:
            raise TypeAlgorithmeInconnu()
            algorithm = None

        subject = [x509.NameAttribute(x509.name.NameOID.COMMON_NAME, cn)]
        if idmg is not None:
            subject.append(x509.NameAttribute(x509.name.NameOID.ORGANIZATION_NAME, idmg))
        builder = builder.subject_name(x509.Name(subject))

        # Generate independent encryption key (X-Key extension) if requested
        cle_xkey_privee = None
        if algo_classique is not None:
            cle_xkey_privee = generer_cle_chiffrement(algo_classique)
            builder = ajouter_cle_x_key_csr(builder, algo_classique, cle_xkey_privee)

        request = builder.sign(cle_privee, algorithm)

        return CleCsrGenere(request, cle_privee, password, cle_xkey_privee)

    @staticmethod
    def from_str(csr_str: str, cle: str, password: Optional[str] = None):
        password_bytes = None
        if password is not None:
            password_bytes = password.encode('utf-8')

        csr = x509.load_pem_x509_csr(csr_str.encode('utf-8'))

        cle_privee = serialization.load_pem_private_key(
            cle.encode('utf-8'),
            password=password_bytes
        )

        return CleCsrGenere(csr, cle_privee, password)

    @staticmethod
    def from_files(path_csr: str, path_cle: str, password: Optional[str], path_password: Optional[str] = None):
        with open(path_csr, 'r') as fichier:
            csr_str = fichier.read()

        with open(path_cle, 'r') as fichier:
            cle_str = fichier.read()

        if path_password is not None:
            with open(path_password, 'r') as fichier:
                password = fichier.read().strip()

        return CleCsrGenere.from_str(csr_str, cle_str, password)

    def get_pem_csr(self) -> str:
        return self.__enveloppe_csr.get_pem()

    def get_pem_cle(self) -> str:
        if self.__password is not None:
            cle_privee_bytes = self.__cle_privee.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(self.__password.encode('utf-8'))
            )
        else:
            cle_privee_bytes = self.__cle_privee.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()
            )

        return cle_privee_bytes.decode('utf-8')

    def get_pem_cle_chiffrement(self) -> Optional[str]:
        """Get the independent encryption private key as PKCS#8 PEM. Returns None if not present.

        La cle est generique (X25519/X448/P-384/P-521) — l'algorithme est detecte au chargement.
        """
        if self.__cle_x25519_privee is None:
            return None
        cle_xkey_bytes = self.__cle_x25519_privee.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        return cle_xkey_bytes.decode('utf-8')

    def get_pem_cle_x25519(self) -> Optional[str]:
        """Deprecated alias de get_pem_cle_chiffrement()."""
        return self.get_pem_cle_chiffrement()

    @property
    def cle_privee(self):
        return self.__cle_privee

    @property
    def cle_xkey_privee(self):
        """Cle privee de chiffrage independante (V2) — generique (X25519/X448/P-384/P-521)."""
        return self.__cle_x25519_privee

    @property
    def cle_x25519_privee(self):
        """Deprecated alias de cle_xkey_privee — nom hérité, la cle est generique."""
        return self.__cle_x25519_privee

    @property
    def cle_publique(self):
        return self.__enveloppe_csr.cle_publique

    @property
    def password(self) -> Optional[str]:
        return self.__password

    def signer(self, cle_signature: CleCertificat, role: str,
               builder: Optional[CertificateBuilder] = None, duree=DUREE_CERT_DEFAUT, not_before: Optional[datetime.datetime] = None):

        enveloppe = self.__enveloppe_csr.signer(cle_signature, role, builder, duree, not_before)
        clecertificat = CleCertificat(self.__cle_privee, enveloppe, self.__cle_x25519_privee)
        clecertificat_genere = CleCertificatGenere(clecertificat, self.__password)

        return clecertificat_genere


class CleCertificatGenere:

    def __init__(self, clecertificat: CleCertificat, password: Optional[str]):
        self.__clecert = clecertificat
        self.__password = password

    @property
    def clecertificat(self) -> CleCertificat:
        return self.__clecert

    @staticmethod
    def generer_certificat(builder: CertificateBuilder, type_genere=TypeGenere.ED25519, generer_password=False,
                           keysize=2048, not_valid_before=None, not_valid_after=None):
        """
        Generer un certificat self-signed
        :param builder:
        :param type_genere:
        :param generer_password:
        :param keysize:
        :param not_valid_before:
        :param not_valid_after:
        :return:
        """
        if not_valid_before is None:
            not_valid_before = datetime.datetime.now(datetime.timezone.utc) - DELTA_INITIAL
        if not_valid_after is None:
            not_valid_after = datetime.datetime.now(datetime.timezone.utc) + DUREE_CERT_DEFAUT
        builder = builder.not_valid_before(not_valid_before)
        builder = builder.not_valid_after(not_valid_after)
        builder = builder.serial_number(x509.random_serial_number())

        if type_genere == TypeGenere.RSA:
            cle_privee, password = generer_cle_rsa(generer_password=generer_password, keysize=keysize)
        elif type_genere == TypeGenere.ED25519:
            # Va utilise type par defaut (EdDSA25519)
            cle_privee, password = generer_cle_ed25519(generer_password=generer_password)
        else:
            raise TypeAlgorithmeInconnu()

        cle_publique = cle_privee.public_key()
        builder = builder.public_key(cle_publique)

        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(cle_publique),
            critical=False
        )

        ski = x509.SubjectKeyIdentifier.from_public_key(cle_publique)
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier(
                ski.digest,
                None,
                None
            ),
            critical=False
        )

        enveloppe = signer_certificat(builder, cle_privee, password)
        clecertificat = CleCertificat(cle_privee, enveloppe)
        return CleCertificatGenere(clecertificat, password)

    def get_pem_certificat(self) -> list:
        enveloppe = self.__clecert.enveloppe
        return enveloppe.chaine_pem()

    def get_pem_cle(self) -> str:
        return self.__clecert.private_key_bytes(self.__password).decode('utf-8')

    @property
    def password(self):
        return self.__password


def signer_certificat(builder: CertificateBuilder, cle_privee_signature,
                      chaine_intermediaire: Optional[list] = None) -> EnveloppeCertificat:

    if isinstance(cle_privee_signature, RSAPrivateKey):
        certificate = builder.sign(
            private_key=cle_privee_signature,
            algorithm=hashes.SHA512()
        )
    elif isinstance(cle_privee_signature, Ed25519PrivateKey):
        certificate = builder.sign(
            private_key=cle_privee_signature,
            algorithm=None
        )
    else:
        raise TypeAlgorithmeInconnu()

    enveloppe = EnveloppeCertificat.from_certificate(certificate, chaine_intermediaire)

    return enveloppe


def generer_cle_rsa(generer_password=False, keysize=2048, public_exponent=65537):
    if generer_password:
        password = base64.b64encode(secrets.token_bytes(32)).decode('utf-8').replace('=', '')
    else:
        password = None

    private_key = rsa.generate_private_key(
       public_exponent=public_exponent,
       key_size=keysize
    )

    return private_key, password


def generer_cle_ed25519(generer_password=False):
    if generer_password:
        password = base64.b64encode(secrets.token_bytes(32)).decode('utf-8').replace('=', '')
    else:
        password = None

    private_key = Ed25519PrivateKey.generate()

    return private_key, password


class TypeAlgorithmeInconnu(Exception):
    pass


def ajouter_exchanges(builder: CertificateBuilder, exchanges: Union[str, list]) -> CertificateBuilder:
    oid = Extensions.EXCHANGES_OID
    if isinstance(exchanges, str):
        exchanges = [exchanges]
    value = (','.join(exchanges).encode('utf-8'))
    return builder.add_extension(x509.UnrecognizedExtension(oid, value), critical=False)


def ajouter_roles(builder: CertificateBuilder, roles: Union[str, list]) -> CertificateBuilder:
    oid = Extensions.ROLES_OID
    if isinstance(roles, str):
        roles = [roles]
    value = (','.join(roles)).encode('utf-8')
    return builder.add_extension(x509.UnrecognizedExtension(oid, value), critical=False)


def ajouter_domaines(builder: CertificateBuilder, domaines: Union[str, list]) -> CertificateBuilder:
    oid = Extensions.DOMAINES_OID
    if isinstance(domaines, str):
        domaines = [domaines]
    value = (','.join(domaines)).encode('utf-8')
    return builder.add_extension(x509.UnrecognizedExtension(oid, value), critical=False)


def ajouter_dns(builder: CertificateBuilder, hostnames: list = None, localhost=False) -> CertificateBuilder:

    liste = list()

    if hostnames is not None:
        liste.extend([x509.DNSName(u'%s' % h) for h in hostnames])

    if localhost is True:
        liste.extend([
            x509.DNSName(u'localhost'),
            x509.IPAddress(IPv4Address('127.0.0.1')),
            x509.IPAddress(IPv6Address('::1')),
        ])

    # Ajouter noms DNS valides pour MQ
    if len(liste) > 0:
        builder = builder.add_extension(x509.SubjectAlternativeName(liste), critical=False)

    return builder


def ajouter_delegation_globale(builder: CertificateBuilder, delegation: str) -> CertificateBuilder:
    oid = Extensions.DELEGATION_GLOBALE_OID
    value = delegation.encode('utf-8')
    return builder.add_extension(x509.UnrecognizedExtension(oid, value), critical=False)


def ajouter_user_id(builder: CertificateBuilder, user_id: str) -> CertificateBuilder:
    oid = Extensions.USERID_OID
    value = user_id.encode('utf-8')
    return builder.add_extension(x509.UnrecognizedExtension(oid, value), critical=False)


# ---- Dual-Key: X-Key encryption key extension (OID 1.2.3.4.7) ----
# Valeur de l'extension: [encAlgo: 1 octet][cle publique brute] — cf. spec
# key_handling §3.1. Codes: 0x01 x25519, 0x02 x448, 0x03 secp384r1, 0x04 secp521r1.
# Les constantes de codes/longueurs sont partagees avec messages/cle_entree.py.

ENC_X25519_VERSION = 1  # Deprecated alias — l'octet "version" est le code algo x25519 (0x01)
ENC_X25519_PUB_LEN = 32  # Deprecated alias — longueur de la cle publique x25519


def generer_cle_chiffrement(algo: str):
    """
    Generer une cle secrete de chiffrage independante (non derivee d'Ed25519).
    :param algo: x25519 | x448 | secp384r1 | secp521r1
    :return: Cle privee (X25519PrivateKey, X448PrivateKey ou ec.EllipticCurvePrivateKey)
    """
    if algo == ALGO_X25519:
        return X25519PrivateKey.generate()
    if algo == ALGO_X448:
        return X448PrivateKey.generate()
    if algo == ALGO_SECP384R1:
        return ec.generate_private_key(ec.SECP384R1())
    if algo == ALGO_SECP521R1:
        return ec.generate_private_key(ec.SECP521R1())
    raise ValueError("generer_cle_chiffrement: algo inconnu '%s' — valeurs supportees: %s" % (algo, ', '.join(ALGORITHMES_CLASSIQUES)))


def generer_cle_x25519() -> X25519PrivateKey:
    """
    Deprecated alias de generer_cle_chiffrement('x25519').
    :return: Cle secrete X25519
    """
    return X25519PrivateKey.generate()


def construire_valeur_extension_x_key(algo: str, cle_publique) -> bytes:
    """
    Construire la valeur de l'extension X.509 X-Key (OID 1.2.3.4.7).
    Format : [code algo: 1 octet][cle publique brute]
    Pour les courbes EC: point SEC1 uncompressed sans le prefixe 0x04 (X||Y).
    :param algo: x25519 | x448 | secp384r1 | secp521r1
    :param cle_publique: Cle publique correspondante
    :return: Valeur de l'extension en bytes
    """
    if algo not in NOM_VERS_CODE_X:
        raise ValueError("construire_valeur_extension_x_key: algo inconnu '%s'" % algo)
    code = NOM_VERS_CODE_X[algo]
    pub_brute = cle_publique_brute(cle_publique)
    taille_attendue = TAILLE_PUB_X_KEY[algo]
    if len(pub_brute) != taille_attendue:
        raise ValueError("construire_valeur_extension_x_key: cle publique '%s' de %d octets — attendu %d" % (algo, len(pub_brute), taille_attendue))
    return bytes([code]) + pub_brute


def valider_valeur_extension_x_key(valeur: bytes) -> str:
    """
    Valider la valeur d'une extension X-Key [code: 1 octet][cle publique brute].
    Echec franc (ValueError) sur code inconnu ou longueur invalide.
    :param valeur: Valeur brute de l'extension
    :return: Nom de l'algorithme (x25519/x448/secp384r1/secp521r1)
    """
    if len(valeur) < 1:
        raise ValueError("Extension X-Key: valeur vide")
    code = valeur[0]
    algo = CODE_VERS_NOM_X.get(code)
    if algo is None:
        raise ValueError("Extension X-Key: code d'algorithme inconnu 0x%02x" % code)
    brute = valeur[1:]
    taille_attendue = TAILLE_PUB_X_KEY[algo]
    if len(brute) != taille_attendue:
        raise ValueError("Extension X-Key: cle '%s' de %d octets — attendu %d" % (algo, len(brute), taille_attendue))
    return algo


def construire_valeur_extension_x25519(cle_publique_x25519: X25519PublicKey) -> bytes:
    """
    Deprecated alias de construire_valeur_extension_x_key('x25519', ...).
    Format : [version: 1 byte][x25519_public: 32 bytes]
    """
    return construire_valeur_extension_x_key(ALGO_X25519, cle_publique_x25519)


def ajouter_cle_x_key_csr(
    builder: CertificateSigningRequestBuilder,
    algo: str,
    cle_privee
) -> CertificateSigningRequestBuilder:
    """
    Ajouter l'extension X-Key (cle publique de chiffrage) a un CSR builder.
    :param builder: CSR builder
    :param algo: x25519 | x448 | secp384r1 | secp521r1
    :param cle_privee: Cle privee de chiffrage pour extraire la cle publique
    :return: Builder mis a jour
    """
    valeur = construire_valeur_extension_x_key(algo, cle_privee.public_key())
    return builder.add_extension(
        x509.UnrecognizedExtension(Extensions.OID_X_KEY, valeur),
        critical=False
    )


def ajouter_cle_x25519_csr(
    builder: CertificateSigningRequestBuilder,
    cle_x25519: X25519PrivateKey
) -> CertificateSigningRequestBuilder:
    """
    Deprecated alias de ajouter_cle_x_key_csr(builder, 'x25519', cle_x25519).
    """
    return ajouter_cle_x_key_csr(builder, ALGO_X25519, cle_x25519)


def ajouter_cle_x_key_cert(
    builder: CertificateBuilder,
    algo: str,
    cle_privee
) -> CertificateBuilder:
    """
    Ajouter l'extension X-Key (cle publique de chiffrage) a un certificat builder.
    :param builder: Cert builder
    :param algo: x25519 | x448 | secp384r1 | secp521r1
    :param cle_privee: Cle privee de chiffrage pour extraire la cle publique
    :return: Builder mis a jour
    """
    valeur = construire_valeur_extension_x_key(algo, cle_privee.public_key())
    return builder.add_extension(
        x509.UnrecognizedExtension(Extensions.OID_X_KEY, valeur),
        critical=False
    )


def ajouter_cle_x25519_cert(
    builder: CertificateBuilder,
    cle_x25519: X25519PrivateKey
) -> CertificateBuilder:
    """
    Deprecated alias de ajouter_cle_x_key_cert(builder, 'x25519', cle_x25519).
    """
    return ajouter_cle_x_key_cert(builder, ALGO_X25519, cle_x25519)
