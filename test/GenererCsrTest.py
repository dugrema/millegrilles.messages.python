"""Tests for CSR (Certificate Signing Request) generation and signing."""
import pytest

from millegrilles_messages.certificats.CertificatsWeb import generer_self_signed_ed25519
from millegrilles_messages.certificats.CertificatsMillegrille import (
    generer_csr_intermediaire, signer_csr_intermediaire,
    generer_csr_leaf, signer_csr_leaf,
)
from millegrilles_messages.certificats.Generes import CleCertificat


def test_generer_csr_intermediaire():
    """Test intermediate CSR generation."""
    root = generer_self_signed_ed25519('MilleGrilles')
    idmg = root.clecertificat.enveloppe.idmg

    csr_genere = generer_csr_intermediaire(idmg, '--instance-id--')

    assert csr_genere is not None
    assert csr_genere.cle_privee is not None
    assert csr_genere.get_pem_csr() is not None
    assert '-----BEGIN CERTIFICATE REQUEST-----' in csr_genere.get_pem_csr()

    # Check password is generated
    assert csr_genere.password is not None
    assert len(csr_genere.password) > 0


def test_signer_csr_intermediaire():
    """Test intermediate CSR signing."""
    root = generer_self_signed_ed25519('MilleGrilles')
    idmg = root.clecertificat.enveloppe.idmg

    csr_genere = generer_csr_intermediaire(idmg, '--instance-id--')
    enveloppe = signer_csr_intermediaire(csr_genere.get_pem_csr(), root.clecertificat)

    assert enveloppe is not None
    assert enveloppe.chaine_pem() is not None

    # Verify certificate chain
    chaine = enveloppe.chaine_pem()
    assert len(chaine) > 0
    assert all('-----BEGIN CERTIFICATE-----' in p for p in chaine)


def test_generer_csr_leaf():
    """Test leaf CSR generation."""
    root = generer_self_signed_ed25519('MilleGrilles')
    idmg = root.clecertificat.enveloppe.idmg

    csr_genere = generer_csr_leaf(idmg, 'test-leaf')

    assert csr_genere is not None
    assert '-----BEGIN CERTIFICATE REQUEST-----' in csr_genere.get_pem_csr()


def test_signer_csr_leaf():
    """Test full chain: root → intermediate → leaf."""
    # Root CA
    root = generer_self_signed_ed25519('MilleGrilles')
    idmg = root.clecertificat.enveloppe.idmg

    # Intermediate CSR + signing
    csr_intermediaire = generer_csr_intermediaire(idmg, '--instance-id--')
    enveloppe_intermediaire = signer_csr_intermediaire(csr_intermediaire.get_pem_csr(), root.clecertificat)
    clecert_intermediaire = CleCertificat(csr_intermediaire.cle_privee, enveloppe_intermediaire)

    # Leaf CSR + signing
    csr_leaf = generer_csr_leaf(idmg, 'test-cert')
    enveloppe_leaf = signer_csr_leaf(csr_leaf.get_pem_csr(), clecert_intermediaire, '--leaf--')

    assert enveloppe_leaf is not None

    # Verify leaf certificate chain includes intermediate
    chaine_leaf = enveloppe_leaf.chaine_pem()
    assert len(chaine_leaf) >= 2  # leaf + intermediate

    # Verify certificate CN
    assert enveloppe_leaf.subject_common_name == 'test-cert'

    # Verify intermediate role
    assert enveloppe_intermediaire.subject_organizational_unit_name == 'intermediaire'

    # Verify leaf role
    assert enveloppe_leaf.subject_organizational_unit_name == '--leaf--'


def test_full_chain_certificate_properties():
    """Test that the full chain produces valid certificates with correct properties."""
    root = generer_self_signed_ed25519('MilleGrilles')
    idmg = root.clecertificat.enveloppe.idmg

    # Build full chain
    csr_inter = generer_csr_intermediaire(idmg, 'test-instance')
    env_inter = signer_csr_intermediaire(csr_inter.get_pem_csr(), root.clecertificat)
    clecert_inter = CleCertificat(csr_inter.cle_privee, env_inter)

    csr_leaf = generer_csr_leaf(idmg, 'app-test')
    env_leaf = signer_csr_leaf(csr_leaf.get_pem_csr(), clecert_inter, 'app')

    # Verify root is CA
    assert root.clecertificat.enveloppe.is_root_ca is True
    assert root.clecertificat.enveloppe.is_ca is True

    # Verify intermediate is CA
    assert env_inter.is_ca is True
    assert env_inter.is_root_ca is False

    # Verify leaf is NOT CA
    assert env_leaf.is_ca is False

    # Verify Ed25519 keys throughout
    assert root.clecertificat.is_ed25519() is True
    assert clecert_inter.is_ed25519() is True
    assert env_leaf.is_ed25519() is True
