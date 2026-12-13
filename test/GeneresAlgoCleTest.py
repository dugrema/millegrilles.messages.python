"""
Tests pour la generation genérique de cles de chiffrage (extension X-Key, OID 1.2.3.4.7).

Couvre (branche x25519_refact2026):
- `CleCsrGenere.build(..., algo_classique=...)` pour x25519/x448/secp384r1/secp521r1
  — valeur de l'extension conforme a la spec key_handling §3.1 ([code][brute],
  point EC sans prefixe 0x04).
- `valider_valeur_extension_x_key` — echec franc sur code inconnu/longueur invalide.
- `EnveloppeCsr.signer()` — copie stricte de l'extension X-Key du CSR vers le
  certificat; rejet franc d'une extension malformee.
- Aliases retro-compatibles (`generer_x25519`, `get_pem_cle_x25519`, ...).
- Roundtrip `CleCertificat.from_pems` avec detection d'algorithme.
"""
import pytest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.x509.base import CertificateSigningRequestBuilder

from millegrilles_messages.certificats.Generes import (
    CleCsrGenere,
    generer_cle_chiffrement,
    construire_valeur_extension_x_key,
    valider_valeur_extension_x_key,
    ajouter_cle_x_key_csr,
)
from millegrilles_messages.certificats.Extensions import OID_X_KEY
from millegrilles_messages.certificats.CertificatsWeb import generer_self_signed_ed25519
from millegrilles_messages.messages.CleCertificat import CleCertificat
from millegrilles_messages.messages.cle_entree import (
    ALGORITHMES_CLASSIQUES,
    NOM_VERS_CODE_X,
    TAILLE_PUB_X25519,
    TAILLE_PUB_X448,
    TAILLE_PUB_SECP384R1,
    TAILLE_PUB_SECP521R1,
    algo_depuis_cle_privee,
    cle_publique_brute,
)

TAILLE_PUB_ATTENDUE = {
    'x25519': TAILLE_PUB_X25519,
    'x448': TAILLE_PUB_X448,
    'secp384r1': TAILLE_PUB_SECP384R1,
    'secp521r1': TAILLE_PUB_SECP521R1,
}

TOUTS_ALGOS = [
    ('x25519', 0x01),
    ('x448', 0x02),
    ('secp384r1', 0x03),
    ('secp521r1', 0x04),
]


def _ext_x_key_du_csr(csr_genere):
    csr = x509.load_pem_x509_csr(csr_genere.get_pem_csr().encode('utf-8'))
    return bytes(csr.extensions.get_extension_for_oid(OID_X_KEY).value.value)


@pytest.mark.parametrize('algo,code', TOUTS_ALGOS)
def test_csr_extension_x_key_conforme_spec(algo, code):
    """La valeur de l'extension X-Key suit [code][cle brute] — spec §3.1."""
    csr_genere = CleCsrGenere.build('module-test', 'IDMG-TEST', algo_classique=algo)

    valeur = _ext_x_key_du_csr(csr_genere)
    assert valeur[0] == code
    assert len(valeur) == 1 + TAILLE_PUB_ATTENDUE[algo]

    # La partie brute correspond a la cle publique de la cle privee PEM
    pem_xkey = csr_genere.get_pem_cle_chiffrement()
    assert pem_xkey is not None
    cle_privee = serialization.load_pem_private_key(pem_xkey.encode('utf-8'), password=None)
    assert algo_depuis_cle_privee(cle_privee) == algo
    assert valeur[1:] == cle_publique_brute(cle_privee.public_key())


@pytest.mark.parametrize('algo,code', TOUTS_ALGOS)
def test_cle_publique_ec_sans_prefixe_04(algo, code):
    """Les cles EC sont encodees X||Y sans le prefixe SEC1 0x04 (reconstruction possible)."""
    if not algo.startswith('secp'):
        pytest.skip('EC seulement')
    csr_genere = CleCsrGenere.build('module-test', 'IDMG-TEST', algo_classique=algo)
    valeur = _ext_x_key_du_csr(csr_genere)

    # Longueur exacte X||Y (pas de prefixe)
    assert len(valeur) - 1 == TAILLE_PUB_ATTENDUE[algo]

    # Reconstruction du point SEC1 uncompressed: prefixe 0x04 + X||Y
    pem_xkey = csr_genere.get_pem_cle_chiffrement()
    cle_privee = serialization.load_pem_private_key(pem_xkey.encode('utf-8'), password=None)
    point_sec1 = bytes([0x04]) + valeur[1:]
    cle_publique_reconstruite = ec.EllipticCurvePublicKey.from_encoded_point(cle_privee.curve, point_sec1)
    assert cle_publique_reconstruite == cle_privee.public_key()


@pytest.mark.parametrize('algo,code', TOUTS_ALGOS)
def test_signer_copie_extension_x_key(algo, code):
    """EnveloppeCsr.signer copie l'extension X-Key du CSR vers le certificat."""
    root = generer_self_signed_ed25519('MilleGrilles-TEST')
    csr_genere = CleCsrGenere.build('module-test', 'IDMG-TEST', algo_classique=algo)

    cle_certificat_genere = csr_genere.signer(root.clecertificat, role='test')
    enveloppe = cle_certificat_genere.clecertificat.enveloppe

    valeur_attendue = _ext_x_key_du_csr(csr_genere)
    ext = enveloppe.certificat.extensions.get_extension_for_oid(OID_X_KEY)
    assert bytes(ext.value.value) == valeur_attendue


def test_signer_csr_sans_extension_x_key():
    """Un CSR legacy sans extension X-Key est signe sans erreur."""
    root = generer_self_signed_ed25519('MilleGrilles-TEST')
    csr_genere = CleCsrGenere.build('module-test', 'IDMG-TEST')

    cle_certificat_genere = csr_genere.signer(root.clecertificat, role='test')
    enveloppe = cle_certificat_genere.clecertificat.enveloppe
    assert enveloppe is not None
    with pytest.raises(Exception):
        enveloppe.certificat.extensions.get_extension_for_oid(OID_X_KEY)


@pytest.mark.parametrize('valeur_mauvaise', [
    b'',                      # vide
    bytes([0x09]) + b'\x00' * 32,   # code inconnu
    bytes([0x01]) + b'\x00' * 31,   # x25519 trop court
    bytes([0x01]) + b'\x00' * 33,   # x25519 trop long
    bytes([0x03]) + b'\x00' * 95,   # secp384r1 trop court
    bytes([0x04]) + b'\x00' * 131,  # secp521r1 trop court
])
def test_signer_rejette_extension_x_key_malformee(valeur_mauvaise):
    """EnveloppeCsr.signer echoue franchement sur une extension X-Key invalide."""
    root = generer_self_signed_ed25519('MilleGrilles-TEST')

    builder = CertificateSigningRequestBuilder()
    builder = builder.add_extension(
        x509.UnrecognizedExtension(OID_X_KEY, valeur_mauvaise),
        critical=False
    )
    csr_genere = CleCsrGenere.build('module-test', 'IDMG-TEST', builder=builder)

    with pytest.raises(ValueError):
        csr_genere.signer(root.clecertificat, role='test')


@pytest.mark.parametrize('algo', ALGORITHMES_CLASSIQUES)
def test_valider_valeur_extension_x_key_valide(algo):
    cle_privee = generer_cle_chiffrement(algo)
    valeur = construire_valeur_extension_x_key(algo, cle_privee.public_key())
    assert valider_valeur_extension_x_key(valeur) == algo
    assert valeur[0] == NOM_VERS_CODE_X[algo]


def test_valider_valeur_extension_x_key_invalide():
    with pytest.raises(ValueError):
        valider_valeur_extension_x_key(b'')
    with pytest.raises(ValueError):
        valider_valeur_extension_x_key(bytes([0x7f]) + b'\x00' * 32)
    with pytest.raises(ValueError):
        valider_valeur_extension_x_key(bytes([0x02]) + b'\x00' * 10)


@pytest.mark.parametrize('algo', ALGORITHMES_CLASSIQUES)
def test_roundtrip_cle_certificat(algo):
    """CleCertificat.from_pems detecte l'algorithme de la cle de chiffrage."""
    root = generer_self_signed_ed25519('MilleGrilles-TEST')
    csr_genere = CleCsrGenere.build('module-test', 'IDMG-TEST', algo_classique=algo)

    cle_certificat_genere = csr_genere.signer(root.clecertificat, role='test')
    pem_cle = cle_certificat_genere.get_pem_cle()
    pem_certificat = ''.join(cle_certificat_genere.clecertificat.enveloppe.chaine_pem())
    pem_xkey = csr_genere.get_pem_cle_chiffrement()
    cle_xkey = serialization.load_pem_private_key(pem_xkey.encode('utf-8'), password=None)

    recree = CleCertificat.from_pems(pem_cle, pem_certificat, cle_xkey_privee=cle_xkey)
    assert recree.algo_cle_chiffrement == algo
    assert recree.cle_correspondent() is True


def test_alias_generer_x25519_retrocompatible():
    """generer_x25519=True equivaut a algo_classique='x25519' (alias deprecated)."""
    csr_genere = CleCsrGenere.build('module-test', 'IDMG-TEST', generer_x25519=True)

    valeur = _ext_x_key_du_csr(csr_genere)
    assert valeur[0] == 0x01
    assert len(valeur) == 33

    assert csr_genere.get_pem_cle_x25519() == csr_genere.get_pem_cle_chiffrement()
    assert csr_genere.cle_x25519_privee is csr_genere.cle_xkey_privee
    assert isinstance(csr_genere.cle_x25519_privee, X25519PrivateKey)


def test_build_algo_inconnu():
    with pytest.raises(ValueError):
        CleCsrGenere.build('module-test', 'IDMG-TEST', algo_classique='p384')  # nom non canonique
    with pytest.raises(ValueError):
        CleCsrGenere.build('module-test', 'IDMG-TEST', algo_classique='mlkem-768')


def test_build_parametres_incoherents():
    with pytest.raises(ValueError):
        CleCsrGenere.build('module-test', 'IDMG-TEST', generer_x25519=True, algo_classique='x448')


def test_generer_cle_chiffrement_types():
    assert isinstance(generer_cle_chiffrement('x25519'), X25519PrivateKey)
    assert isinstance(generer_cle_chiffrement('x448'), X448PrivateKey)
    assert isinstance(generer_cle_chiffrement('secp384r1'), ec.EllipticCurvePrivateKey)
    assert isinstance(generer_cle_chiffrement('secp521r1'), ec.EllipticCurvePrivateKey)
    with pytest.raises(ValueError):
        generer_cle_chiffrement('inconnu')


@pytest.mark.parametrize('algo,code', TOUTS_ALGOS)
def test_signer_configuration_chemin_certissuer(algo, code):
    """Chemin certissuer (CertificatsConfiguration.signer_configuration) —
    l'extension X-Key du CSR est coppee et verifiee pour tous les algorithmes."""
    from millegrilles_messages.certificats.CertificatsConfiguration import signer_configuration

    root = generer_self_signed_ed25519('MilleGrilles-TEST')
    csr_genere = CleCsrGenere.build('module-test', 'IDMG-TEST', algo_classique=algo)
    configuration = {'roles': ['test'], 'exchanges': ['3.protege']}

    enveloppe = signer_configuration(root.clecertificat, csr_genere.get_pem_csr(), configuration)
    ext = enveloppe.certificat.extensions.get_extension_for_oid(OID_X_KEY)
    assert bytes(ext.value.value) == _ext_x_key_du_csr(csr_genere)


def test_signer_configuration_rejette_extension_malformee():
    """Le chemin certissuer rejette une extension X-Key malformee (validation stricte)."""
    from millegrilles_messages.certificats.CertificatsConfiguration import signer_configuration

    root = generer_self_signed_ed25519('MilleGrilles-TEST')
    builder = CertificateSigningRequestBuilder()
    builder = builder.add_extension(
        x509.UnrecognizedExtension(OID_X_KEY, bytes([0x03]) + b'\x00' * 10),  # P-384 trop court
        critical=False
    )
    csr_genere = CleCsrGenere.build('module-test', 'IDMG-TEST', builder=builder)

    with pytest.raises(ValueError):
        signer_configuration(root.clecertificat, csr_genere.get_pem_csr(), {'roles': ['test']})


def test_ajouter_cle_x_key_csr_builder():
    """ajouter_cle_x_key_csr produit la meme extension que build()."""
    from cryptography.x509.oid import NameOID

    cle_privee = generer_cle_chiffrement('x448')
    builder = CertificateSigningRequestBuilder()
    builder = builder.subject_name(x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, 'module-test'),
    ]))
    builder = ajouter_cle_x_key_csr(builder, 'x448', cle_privee)

    cle_ed = generer_self_signed_ed25519('tmp').clecertificat
    request = builder.sign(cle_ed.private_key, None)
    csr = x509.load_pem_x509_csr(request.public_bytes(serialization.Encoding.PEM))
    valeur = bytes(csr.extensions.get_extension_for_oid(OID_X_KEY).value.value)

    assert valeur == construire_valeur_extension_x_key('x448', cle_privee.public_key())