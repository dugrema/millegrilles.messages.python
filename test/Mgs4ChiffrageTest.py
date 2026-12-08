"""
Test MGS4 encryption/decryption using programmatically generated test certificates.

Generates a root CA and an instance certificate in-memory using the library's
certificate generation utilities (no external certificate files needed).

NB: les certificats generes ici n'ont PAS d'extension X-Key — ces tests exercent
le chemin legacy V1 (wrap Ed->X), conserve mais desactive par defaut
(ChiffrageUtils.V1_DUAL_USE_ACTIVE=False, aligne Rust chiffrer_cles_v2 a94b9c6).
Le fixture autouse ci-dessous reactive le flag pour eux.
"""
import pytest

from millegrilles_messages.chiffrage import ChiffrageUtils
from millegrilles_messages.chiffrage.Mgs4 import CipherMgs4, DecipherMgs4
from millegrilles_messages.certificats.Generes import (
    CleCertificatGenere,
    signer_certificat,
)
from millegrilles_messages.certificats.CertificatsMillegrille import (
    generer_csr_intermediaire,
    signer_csr_intermediaire,
)
from millegrilles_messages.messages.CleCertificat import CleCertificat
from cryptography.x509 import BasicConstraints


@pytest.fixture(autouse=True)
def _activer_v1_dual_use(monkeypatch):
    """Reactive le wrap legacy V1 pour ces tests (chemin conserve, desactive par defaut)."""
    monkeypatch.setattr(ChiffrageUtils, 'V1_DUAL_USE_ACTIVE', True)


def generer_ca_millegrilles(cn: str = 'MilleGrilles') -> CleCertificatGenere:
    """Generate a root CA certificate for MilleGrilles (Ed25519)."""
    import datetime
    from cryptography import x509
    from cryptography.x509 import CertificateBuilder
    from millegrilles_messages.certificats.Generes import (
        DELTA_INITIAL,
        DUREE_CERT_SELFSIGNED,
        generer_cle_ed25519,
    )

    builder = CertificateBuilder()

    now = datetime.datetime.now(datetime.timezone.utc)
    not_valid_before = now - DELTA_INITIAL
    not_valid_after = now + DUREE_CERT_SELFSIGNED

    name = x509.Name([
        x509.NameAttribute(x509.name.NameOID.COMMON_NAME, cn),
        x509.NameAttribute(x509.name.NameOID.ORGANIZATION_NAME, cn),
    ])
    builder = builder.subject_name(name)
    builder = builder.issuer_name(name)
    builder = builder.add_extension(
        BasicConstraints(ca=True, path_length=None),
        critical=True,
    )

    cle_privee, password = generer_cle_ed25519(generer_password=True)
    cle_publique = cle_privee.public_key()
    builder = builder.not_valid_before(not_valid_before)
    builder = builder.not_valid_after(not_valid_after)
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.public_key(cle_publique)
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(cle_publique),
        critical=False,
    )
    ski = x509.SubjectKeyIdentifier.from_public_key(cle_publique)
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier(ski.digest, None, None),
        critical=False,
    )

    enveloppe = signer_certificat(builder, cle_privee, chaine_intermediaire=None)
    clecert = CleCertificat(cle_privee, enveloppe)
    return CleCertificatGenere(clecert, password)


def generer_clecert_instance(
    cn: str = 'instance',
    ca_genere: CleCertificatGenere = None,
) -> CleCertificat:
    """Generate an instance certificate signed by the root CA."""
    if ca_genere is None:
        ca_genere = generer_ca_millegrilles()

    idmg = ca_genere.clecertificat.enveloppe.idmg

    csr_genere = generer_csr_intermediaire(idmg, '--instance-id--')
    enveloppe = signer_csr_intermediaire(csr_genere.get_pem_csr(), ca_genere.clecertificat)
    clecert = CleCertificat(csr_genere.cle_privee, enveloppe)
    return clecert


@pytest.mark.asyncio
async def test_chiffrage_round_trip():
    """Test MGS4 encryption/decryption round-trip with generated certificates."""
    ca_genere = generer_ca_millegrilles()
    clecert_instance = generer_clecert_instance(ca_genere=ca_genere)

    public_x25519 = ca_genere.clecertificat.enveloppe.get_public_x25519()

    cipher = CipherMgs4(public_x25519)
    data_original = b'Ceci est du data a chiffrer. Je devrais recuperer la meme chose a la fin.'
    data_chiffre = cipher.update(data_original[0:18])
    data_chiffre = data_chiffre + cipher.update(data_original[18:])
    data_chiffre = data_chiffre + cipher.finalize()

    info_dechiffrage = cipher.get_info_dechiffrage([clecert_instance.enveloppe, ca_genere.clecertificat.enveloppe])

    decipher = DecipherMgs4.from_info(clecert_instance, info_dechiffrage)
    data_dechiffre = decipher.update(data_chiffre)
    data_dechiffre = data_dechiffre + decipher.finalize()

    assert data_original == data_dechiffre


@pytest.mark.asyncio
async def test_chiffrage_block_stream():
    """Test MGS4 encryption/decryption with block-based (stream) processing (>64KB)."""
    ca_genere = generer_ca_millegrilles()
    clecert_instance = generer_clecert_instance(ca_genere=ca_genere)
    public_x25519 = ca_genere.clecertificat.enveloppe.get_public_x25519()

    # 200KB to test block processing (MGS4 uses 64KB blocks)
    data_original = b'X' * 200000
    data_chunk_size = 16384

    cipher = CipherMgs4(public_x25519)
    data_chiffre = bytes()
    for i in range(0, len(data_original), data_chunk_size):
        chunk = data_original[i:i + data_chunk_size]
        data_chiffre = data_chiffre + cipher.update(chunk)
    data_chiffre = data_chiffre + cipher.finalize()

    info_dechiffrage = cipher.get_info_dechiffrage([clecert_instance.enveloppe, ca_genere.clecertificat.enveloppe])

    decipher = DecipherMgs4.from_info(clecert_instance, info_dechiffrage)
    data_dechiffre = decipher.update(data_chiffre)
    data_dechiffre = data_dechiffre + decipher.finalize()

    assert data_original == data_dechiffre
    assert len(data_chiffre) > len(data_original)  # encryption adds overhead


@pytest.mark.asyncio
async def test_chiffrage_empty():
    """Test MGS4 encryption/decryption with empty data."""
    ca_genere = generer_ca_millegrilles()
    clecert_instance = generer_clecert_instance(ca_genere=ca_genere)
    public_x25519 = ca_genere.clecertificat.enveloppe.get_public_x25519()

    cipher = CipherMgs4(public_x25519)
    data_original = b''
    data_chiffre = cipher.finalize()

    info_dechiffrage = cipher.get_info_dechiffrage([clecert_instance.enveloppe, ca_genere.clecertificat.enveloppe])

    decipher = DecipherMgs4.from_info(clecert_instance, info_dechiffrage)
    data_dechiffre = decipher.update(data_chiffre)
    data_dechiffre = data_dechiffre + decipher.finalize()

    assert data_original == data_dechiffre


@pytest.mark.asyncio
async def test_chiffrage_small():
    """Test MGS4 encryption/decryption with a single byte."""
    ca_genere = generer_ca_millegrilles()
    clecert_instance = generer_clecert_instance(ca_genere=ca_genere)
    public_x25519 = ca_genere.clecertificat.enveloppe.get_public_x25519()

    cipher = CipherMgs4(public_x25519)
    data_original = b'\x42'
    data_chiffre = cipher.update(data_original) + cipher.finalize()

    info_dechiffrage = cipher.get_info_dechiffrage([clecert_instance.enveloppe, ca_genere.clecertificat.enveloppe])

    decipher = DecipherMgs4.from_info(clecert_instance, info_dechiffrage)
    data_dechiffre = decipher.update(data_chiffre) + decipher.finalize()

    assert data_original == data_dechiffre


@pytest.mark.asyncio
async def test_chiffrage_multiple_recipients():
    """Test MGS4 with multiple recipient certificates."""
    ca_genere = generer_ca_millegrilles()
    clecert1 = generer_clecert_instance(ca_genere=ca_genere)
    clecert2 = generer_clecert_instance(ca_genere=ca_genere)
    public_x25519 = ca_genere.clecertificat.enveloppe.get_public_x25519()

    cipher = CipherMgs4(public_x25519)
    data_original = b'Test multiple recipients'
    data_chiffre = cipher.update(data_original) + cipher.finalize()

    # Wrap for both instance certificates
    info_dechiffrage = cipher.get_info_dechiffrage([clecert1.enveloppe, clecert2.enveloppe, ca_genere.clecertificat.enveloppe])

    # Both should be able to decrypt
    for clecert in [clecert1, clecert2]:
        decipher = DecipherMgs4.from_info(clecert, info_dechiffrage)
        data_dechiffre = decipher.update(data_chiffre) + decipher.finalize()
        assert data_original == data_dechiffre


@pytest.mark.asyncio
async def test_v1_dual_use_desactive_refuse_wrap_legacy(monkeypatch):
    """Le wrap V1 dual-use est desactive par defaut: un destinataire sans X-Key
    doit faire echouer le chiffrage (aligne Rust chiffrer_cles_v2 a94b9c6)."""
    monkeypatch.setattr(ChiffrageUtils, 'V1_DUAL_USE_ACTIVE', False)

    ca_genere = generer_ca_millegrilles()
    clecert_instance = generer_clecert_instance(ca_genere=ca_genere)
    public_x25519 = ca_genere.clecertificat.enveloppe.get_public_x25519()

    cipher = CipherMgs4(public_x25519)
    cipher.update(b'data')
    cipher.finalize()

    with pytest.raises(ValueError, match="Missing X-Key"):
        cipher.get_info_dechiffrage([clecert_instance.enveloppe])
