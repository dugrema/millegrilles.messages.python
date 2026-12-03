"""Tests for self-signed certificate generation."""
import pytest

from millegrilles_messages.certificats.CertificatsWeb import generer_self_signed_rsa, generer_self_signed_ed25519


def test_generer_self_signed_rsa():
    """Test RSA self-signed certificate generation."""
    clecert_genere = generer_self_signed_rsa('localhost')

    # Check certificate PEM
    pem_certificat = clecert_genere.get_pem_certificat()
    assert len(pem_certificat) > 0
    assert any('-----BEGIN CERTIFICATE-----' in pem for pem in pem_certificat)

    # Check private key PEM (may be encrypted if password was set)
    pem_cle = clecert_genere.get_pem_cle()
    assert '-----BEGIN' in pem_cle and 'PRIVATE KEY-----' in pem_cle

    # Password may or may not be set (depends on generer_password flag)
    # Just check the key can be retrieved
    assert len(pem_cle) > 0

    # Check certificate properties
    assert clecert_genere.clecertificat.enveloppe.subject_common_name == 'localhost'
    assert clecert_genere.clecertificat.is_rsa() is True


def test_generer_self_signed_ed25519():
    """Test Ed25519 self-signed certificate generation."""
    clecert_genere = generer_self_signed_ed25519('localhost')

    # Check certificate PEM
    pem_certificat = clecert_genere.get_pem_certificat()
    assert len(pem_certificat) > 0
    assert any('-----BEGIN CERTIFICATE-----' in pem for pem in pem_certificat)

    # Check private key PEM
    pem_cle = clecert_genere.get_pem_cle()
    assert '-----BEGIN PRIVATE KEY-----' in pem_cle

    # Check certificate properties
    assert clecert_genere.clecertificat.enveloppe.subject_common_name == 'localhost'
    assert clecert_genere.clecertificat.is_ed25519() is True


def test_rsa_ed25519_different_keys():
    """Verify RSA and Ed25519 certificates use different key types."""
    rsa_cert = generer_self_signed_rsa('test')
    ed_cert = generer_self_signed_ed25519('test')

    assert rsa_cert.clecertificat.is_rsa() is True
    assert ed_cert.clecertificat.is_ed25519() is True
    assert rsa_cert.clecertificat.enveloppe.fingerprint != ed_cert.clecertificat.enveloppe.fingerprint


def test_self_signed_is_ca():
    """Verify self-signed certificates have CA flag set."""
    for gen_func in [generer_self_signed_rsa, generer_self_signed_ed25519]:
        clecert_genere = gen_func('test-ca')
        assert clecert_genere.clecertificat.enveloppe.is_ca is True
        assert clecert_genere.clecertificat.enveloppe.is_root_ca is True
