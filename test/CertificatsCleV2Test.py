"""
Tests au niveau certificat/enveloppe (branche keymaster_ksym_pqc).

Couvre la chaine complete cote Python:
- Lecture des extensions X-Key (OID 1.2.3.4.7: X25519/X448/P-384/P-521) et
  X-PQC-Key (OID 1.2.3.4.8: ML-KEM) depuis un certificat.
- `EnveloppeCertificat.get_plan_chiffrage` (selecteur, fail-closed sans X-Key).
- `EnveloppeCertificat.chiffrage_asymmetrique_v2` — selection automatique
  (classique ou hybride selon les extensions).
- `CleCertificat.dechiffrage_asymmetrique_v2` — dispatch automatique par type
  de cle (encAlgo + pqcEncAlgo), echec franc si cle privee manquante.

Les certificats de test sont auto-signes Ed25519 avec les extensions sous test
(meme encodage DER que tmp/gen_test_certs.py et le KeyMaster Rust).
"""
import datetime

import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519, x448, mlkem
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, NoEncryption,
)
from cryptography.x509.oid import NameOID

from millegrilles_messages.messages.EnveloppeCertificat import (
    EnveloppeCertificat, ALGO_X25519 as CODE_X25519, ALGO_X448 as CODE_X448,
    ALGO_SECP384R1 as CODE_SECP384R1, ALGO_SECP521R1 as CODE_SECP521R1,
    ALGO_MLKEM_768 as CODE_MLKEM_768, ALGO_MLKEM_1024 as CODE_MLKEM_1024,
)
from millegrilles_messages.messages.CleCertificat import CleCertificat
from millegrilles_messages.certificats.Extensions import OID_X_KEY, OID_X_PQC_KEY
from millegrilles_messages.messages.cle_entree import (
    ALGO_X25519, ALGO_X448, ALGO_SECP384R1, ALGO_SECP521R1,
    ALGO_MLKEM_768, ALGO_MLKEM_1024, est_hybride,
)


# ---------------------------------------------------------------------------
# Construction de certificats de test (auto-signes Ed25519 + extensions)
# ---------------------------------------------------------------------------

def _cle_brute_x(algo, cle_privee):
    """Valeur brute (sans octet d'algorithme) pour une cle privee classique."""
    from millegrilles_messages.messages.cle_entree import cle_publique_brute
    return cle_publique_brute(cle_privee.public_key())


def _generer_certificat(cle_ed_priv: Ed25519PrivateKey,
                        cle_x_privee=None,
                        cle_pq_pub_raw: bytes = None,
                        code_pq: int = None,
                        cn: str = "mg-test-v2") -> x509.Certificate:
    nom = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(nom)
        .issuer_name(nom)
        .public_key(cle_ed_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2026, 1, 1))
        .not_valid_after(datetime.datetime(2027, 1, 1))
    )
    if cle_x_privee is not None:
        from millegrilles_messages.messages import cle_entree as ce
        algo = ce.algo_depuis_cle_privee(cle_x_privee)
        code = ce.NOM_VERS_CODE_X[algo]
        brut = _cle_brute_x(algo, cle_x_privee)
        builder = builder.add_extension(
            x509.UnrecognizedExtension(OID_X_KEY, bytes([code]) + brut), critical=False)
    if cle_pq_pub_raw is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(OID_X_PQC_KEY, bytes([code_pq]) + cle_pq_pub_raw), critical=False)
    return builder.sign(cle_ed_priv, None)  # Ed25519: pas d'argument hash


def _paire_classique(algo):
    if algo == ALGO_X25519:
        return x25519.X25519PrivateKey.generate()
    if algo == ALGO_X448:
        return x448.X448PrivateKey.generate()
    if algo == ALGO_SECP384R1:
        return ec.generate_private_key(ec.SECP384R1())
    if algo == ALGO_SECP521R1:
        return ec.generate_private_key(ec.SECP521R1())
    raise ValueError(algo)


def _mlkem_pair(pqc_algo):
    classe = getattr(mlkem, pqc_algo.replace("-", "").replace("mlkem", "MLKEM") + "PrivateKey")
    priv = classe.generate()
    return priv, priv.public_key()


def _enveloppe_avec(algo_x=None, avec_pqc=None):
    """(EnveloppeCertificat, cle_x_privee, cle_pq_privee) — certificat de test."""
    cle_ed = ed25519.Ed25519PrivateKey.generate()
    cle_x = _paire_classique(algo_x) if algo_x else None
    cle_pq = None
    pq_pub_raw = None
    code_pq = None
    if avec_pqc:
        cle_pq, pq_pub = _mlkem_pair(avec_pqc)
        pq_pub_raw = pq_pub.public_bytes_raw()
        from millegrilles_messages.messages import cle_entree as ce
        code_pq = ce.NOM_VERS_CODE_PQ[avec_pqc]

    cert = _generer_certificat(cle_ed, cle_x, pq_pub_raw, code_pq)
    pem = cert.public_bytes(Encoding.PEM)
    enveloppe = EnveloppeCertificat.from_pem(pem)
    return enveloppe, cle_x, cle_pq


# ---------------------------------------------------------------------------
# Lecture des extensions
# ---------------------------------------------------------------------------

class TestLectureExtensions:

    @pytest.mark.parametrize("algo,code", [
        (ALGO_X25519, CODE_X25519), (ALGO_X448, CODE_X448),
        (ALGO_SECP384R1, CODE_SECP384R1), (ALGO_SECP521R1, CODE_SECP521R1),
    ])
    def test_x_key_tous_algorithmes(self, algo, code):
        enveloppe, cle_x, _ = _enveloppe_avec(algo_x=algo)
        result = enveloppe.get_encryption_public_key_from_cert()
        assert result.algo_id == code
        assert result.est_classique
        assert len(result.cle_publique_brute) == ce_longueur(algo)
        # Reconstruite depuis le brut — meme octets.
        from millegrilles_messages.messages.cle_entree import cle_publique_brute
        assert cle_publique_brute(result.cle_publique) == result.cle_publique_brute

    def test_x_pqc_key(self):
        enveloppe, _, cle_pq = _enveloppe_avec(algo_x=ALGO_X25519, avec_pqc=ALGO_MLKEM_768)
        pqc = enveloppe.get_encryption_pqc_public_key_from_cert()
        assert pqc is not None
        assert pqc.algo_id == CODE_MLKEM_768
        assert pqc.est_pqc
        assert len(pqc.cle_publique_brute) == 1184

    def test_sans_extension_x_key(self):
        cle_ed = ed25519.Ed25519PrivateKey.generate()
        cert = _generer_certificat(cle_ed)  # pas de X-Key
        enveloppe = EnveloppeCertificat.from_pem(cert.public_bytes(Encoding.PEM))
        with pytest.raises(ValueError):
            enveloppe.get_encryption_public_key_from_cert()
        with pytest.raises(ValueError, match="X-Key"):
            enveloppe.get_plan_chiffrage()  # ValueError avant le selecteur (extension absente)


def ce_longueur(algo):
    from millegrilles_messages.messages.cle_entree import algo_nom_vers_longueur
    return algo_nom_vers_longueur(algo)


# ---------------------------------------------------------------------------
# Selecteur via le certificat
# ---------------------------------------------------------------------------

class TestPlanViaCertificat:

    def test_plan_classique_auto(self):
        enveloppe, _, _ = _enveloppe_avec(algo_x=ALGO_SECP384R1)
        plan = enveloppe.get_plan_chiffrage()
        assert plan.algo_classique == ALGO_SECP384R1
        assert plan.algo_pqc is None

    def test_plan_hybride_auto(self):
        enveloppe, _, _ = _enveloppe_avec(algo_x=ALGO_X25519, avec_pqc=ALGO_MLKEM_1024)
        plan = enveloppe.get_plan_chiffrage()
        assert plan.algo_classique == ALGO_X25519
        assert plan.algo_pqc == ALGO_MLKEM_1024
        assert len(plan.cle_pqc_pub) == 1568

    def test_plan_classique_force(self):
        enveloppe, _, _ = _enveloppe_avec(algo_x=ALGO_X25519, avec_pqc=ALGO_MLKEM_768)
        plan = enveloppe.get_plan_chiffrage(hybride=False)
        assert plan.algo_pqc is None


# ---------------------------------------------------------------------------
# Chiffrage-asymmetrique-v2 (emission) + dechiffrage-asymmetrique-v2 (reception)
# ---------------------------------------------------------------------------

class TestChiffrageV2Certificat:

    @pytest.mark.parametrize("algo", [ALGO_X25519, ALGO_X448, ALGO_SECP384R1, ALGO_SECP521R1])
    def test_roundtrip_classique(self, algo):
        # Destinataire: certificat avec X-Key <algo>. Expediteur: autre certificat
        # (sa cle Ed25519 signe le keyId).
        enveloppe_dest, cle_x_dest, _ = _enveloppe_avec(algo_x=algo)
        cle_ed_exp = ed25519.Ed25519PrivateKey.generate()
        secret = bytes(range(32))

        entry = enveloppe_dest.chiffrage_asymmetrique_v2(secret, cle_ed_exp, ["Test"])
        assert entry["encAlgo"] == algo
        assert not est_hybride(entry)

        # Dechiffrement cles privees du destinataire (dispatch automatique).
        from millegrilles_messages.messages.cle_entree import (
            ClesPriveesChiffrement, dechiffrer_cle_secrete_v2_auto,
        )
        champ = {ALGO_X25519: "x25519", ALGO_X448: "x448",
                 ALGO_SECP384R1: "p384", ALGO_SECP521R1: "p521"}[algo]
        cles = ClesPriveesChiffrement(**{champ: cle_x_dest})
        assert dechiffrer_cle_secrete_v2_auto(entry, cles, cle_ed_exp.public_key()) == secret

    @pytest.mark.parametrize("pqc_algo,code_pq", [
        (ALGO_MLKEM_768, CODE_MLKEM_768), (ALGO_MLKEM_1024, CODE_MLKEM_1024),
    ])
    def test_roundtrip_hybride(self, pqc_algo, code_pq):
        enveloppe_dest, cle_x_dest, cle_pq_dest = _enveloppe_avec(
            algo_x=ALGO_X25519, avec_pqc=pqc_algo)
        cle_ed_exp = ed25519.Ed25519PrivateKey.generate()
        secret = b"\x5a" * 32

        entry = enveloppe_dest.chiffrage_asymmetrique_v2(secret, cle_ed_exp, ["Test"])
        assert est_hybride(entry)
        assert entry["pqcEncAlgo"] == pqc_algo

        from millegrilles_messages.messages.cle_entree import (
            ClesPriveesChiffrement, dechiffrer_cle_secrete_v2_auto,
        )
        cles = ClesPriveesChiffrement(x25519=cle_x_dest, mlkem=cle_pq_dest)
        assert dechiffrer_cle_secrete_v2_auto(entry, cles, cle_ed_exp.public_key()) == secret

    def test_dechiffrage_echoue_sans_cle_mlkem(self):
        # Echec franc: entree hybride adressee, aucune cle ML-KEM chargee.
        enveloppe_dest, cle_x_dest, _cle_pq = _enveloppe_avec(
            algo_x=ALGO_X25519, avec_pqc=ALGO_MLKEM_768)
        cle_ed_exp = ed25519.Ed25519PrivateKey.generate()
        entry = enveloppe_dest.chiffrage_asymmetrique_v2(bytes(32), cle_ed_exp, ["Test"])

        clecert = CleCertificat.from_pems(
            _pem_cle_privee(cle_ed_exp),
            enveloppe_dest.certificat_pem,
            cle_x25519_privee=cle_x_dest,
            # pas de cle_mlkem_privee
        )
        with pytest.raises(ValueError, match="ML-KEM"):
            clecert.dechiffrage_asymmetrique_v2(entry, cle_ed_exp.public_key())


def _pem_cle_privee(cle) -> bytes:
    return cle.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


# ---------------------------------------------------------------------------
# CleCertificat (runtime) — chargement des cles de chiffrage
# ---------------------------------------------------------------------------

class TestCleCertificatRuntime:

    def test_chargement_x25519_et_dispatch_auto(self):
        cle_ed = ed25519.Ed25519PrivateKey.generate()
        cle_x = x25519.X25519PrivateKey.generate()
        cert = _generer_certificat(cle_ed, cle_x)
        pem_cert = cert.public_bytes(Encoding.PEM)

        clecert = CleCertificat.from_pems(_pem_cle_privee(cle_ed), pem_cert,
                                          cle_x25519_privee=cle_x)
        assert clecert.algo_cle_chiffrement == ALGO_X25519

        # Entry wrappee pour ce certificat, dechiffree via CleCertificat.
        secret = bytes(range(32))
        entry = clecert.chiffrage_asymmetrique_v2(secret, ["Test"])
        assert entry["encAlgo"] == ALGO_X25519
        assert clecert.dechiffrage_asymmetrique_v2(entry, cle_ed.public_key()) == secret

    def test_chargement_ec_p384(self):
        # Le fichier de cle de chiffrage est generique — P-384 detecte au chargement.
        cle_ed = ed25519.Ed25519PrivateKey.generate()
        cle_x = ec.generate_private_key(ec.SECP384R1())
        cert = _generer_certificat(cle_ed, cle_x)
        pem_cert = cert.public_bytes(Encoding.PEM)

        clecert = CleCertificat.from_pems(_pem_cle_privee(cle_ed), pem_cert,
                                          cle_x25519_privee=cle_x)
        assert clecert.algo_cle_chiffrement == ALGO_SECP384R1

        secret = b"\x33" * 32
        entry = clecert.chiffrage_asymmetrique_v2(secret, ["Test"])
        assert entry["encAlgo"] == ALGO_SECP384R1
        assert clecert.dechiffrage_asymmetrique_v2(entry, cle_ed.public_key()) == secret

        # get_private_x25519_strict refuse une cle non-X25519 (message clair).
        with pytest.raises(ValueError, match="secp384r1"):
            clecert.get_private_x25519_strict()

    def test_hybride_avec_cle_mlkem(self):
        # Certificat hybride + CleCertificat portant les deux cles privees.
        cle_ed = ed25519.Ed25519PrivateKey.generate()
        cle_x = x25519.X25519PrivateKey.generate()
        cle_pq, pq_pub = _mlkem_pair(ALGO_MLKEM_768)
        cert = _generer_certificat(cle_ed, cle_x, pq_pub.public_bytes_raw(), CODE_MLKEM_768)
        pem_cert = cert.public_bytes(Encoding.PEM)

        clecert = CleCertificat.from_pems(
            _pem_cle_privee(cle_ed), pem_cert,
            cle_x25519_privee=cle_x, cle_mlkem_privee=cle_pq)

        secret = b"\x77" * 32
        entry = clecert.chiffrage_asymmetrique_v2(secret, ["Test"])
        assert est_hybride(entry)
        assert entry["pqcEncAlgo"] == ALGO_MLKEM_768
        assert clecert.dechiffrage_asymmetrique_v2(entry, cle_ed.public_key()) == secret

    def test_sans_cle_privee_chiffrement_echoue(self):
        cle_ed = ed25519.Ed25519PrivateKey.generate()
        cert = _generer_certificat(cle_ed)
        pem_cert = cert.public_bytes(Encoding.PEM)
        clecert = CleCertificat.from_pems(_pem_cle_privee(cle_ed), pem_cert)
        with pytest.raises(ValueError, match="bloque"):
            clecert.chiffrage_asymmetrique_v2(bytes(32), ["Test"])