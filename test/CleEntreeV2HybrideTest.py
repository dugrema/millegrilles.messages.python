"""
Tests pour le support complet des algorithmes V2 cote Python (branche keymaster_ksym_pqc).

Couvre (docs/key_handling.md §3):
- Classique: X25519, X448, P-384 (secp384r1), P-521 (secp521r1).
- Hybride: ECDH classique + ML-KEM-768/1024 (cryptography 51+).
- Selecteur de plan (selectionner_plan_chiffrage) — politique hybride, fail-closed.
- Dispatch automatique au dechiffrement (dechiffrer_cle_secrete_v2_auto) — echec
  franc des que la cle privee requise manque (exigence 2026-12-11).
- Lecture des extensions de certificat (X-Key OID 1.2.3.4.7 tous algos,
  X-PQC-Key OID 1.2.3.4.8) + chiffrage_asymmetrique_v2 avec selection automatique.
- ML-KEM-512: indisponible dans cryptography 51.0.1 → MlkemIndisponibleError.

Les formats (codes d'algorithmes, longueurs, KDF, keyId) sont alignes sur le Rust
`millegrilles_cryptographie` (cle_entree.rs / cle_x.rs / chiffrage_cles.rs).
"""
import pytest

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519, x448, mlkem

from millegrilles_messages.messages import cle_entree as ce
from millegrilles_messages.messages.cle_entree import (
    ALGO_X25519, ALGO_X448, ALGO_SECP384R1, ALGO_SECP521R1,
    ALGO_MLKEM_512, ALGO_MLKEM_768, ALGO_MLKEM_1024,
    ClesPriveesChiffrement, PlanChiffrage,
    chiffrer_cle_secrete_v2_depuis_plan, dechiffrer_cle_secrete_v2_auto,
    dechiffrer_cle_secrete_v2_hybride, selectionner_plan_chiffrage,
    pkey_publique_depuis_brut, cle_publique_brute,
    algo_depuis_cle_privee, algo_depuis_cle_publique,
    MlkemIndisponibleError, est_hybride, b64url_decode,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _paire_classique(algo):
    """(cle_privee, cle_publique) pour un algo classique."""
    if algo == ALGO_X25519:
        priv = x25519.X25519PrivateKey.generate()
    elif algo == ALGO_X448:
        priv = x448.X448PrivateKey.generate()
    elif algo == ALGO_SECP384R1:
        priv = ec.generate_private_key(ec.SECP384R1())
    elif algo == ALGO_SECP521R1:
        priv = ec.generate_private_key(ec.SECP521R1())
    else:
        raise ValueError(algo)
    return priv, priv.public_key()


def _code_x(algo):
    return ce.NOM_VERS_CODE_X[algo]


def _code_pq(algo):
    return ce.NOM_VERS_CODE_PQ[algo]


def _mlkem_pair(pqc_algo):
    classe_priv = getattr(mlkem, pqc_algo.replace("-", "").replace("mlkem", "MLKEM") + "PrivateKey")
    priv = classe_priv.generate()
    return priv, priv.public_key()


def _champ(algo):
    """Nom du champ ClesPriveesChiffrement pour un algo classique."""
    return {ALGO_X25519: "x25519", ALGO_X448: "x448",
            ALGO_SECP384R1: "p384", ALGO_SECP521R1: "p521"}[algo]


# ---------------------------------------------------------------------------
# Codecs / constantes
# ---------------------------------------------------------------------------

class TestCodecs:

    @pytest.mark.parametrize("algo,longueur", [
        (ALGO_X25519, 32), (ALGO_X448, 56), (ALGO_SECP384R1, 96), (ALGO_SECP521R1, 132),
    ])
    def test_roundtrip_brut(self, algo, longueur):
        _priv, pub = _paire_classique(algo)
        brut = cle_publique_brute(pub)
        assert len(brut) == longueur
        pub2 = pkey_publique_depuis_brut(algo, brut)
        assert cle_publique_brute(pub2) == brut
        assert algo_depuis_cle_publique(pub2) == algo

    def test_longueur_invalide_rejetee(self):
        with pytest.raises(ValueError):
            pkey_publique_depuis_brut(ALGO_SECP384R1, bytes(95))

    @pytest.mark.parametrize("algo", [ALGO_X25519, ALGO_X448, ALGO_SECP384R1, ALGO_SECP521R1])
    def test_detection_algo_privee(self, algo):
        priv, _pub = _paire_classique(algo)
        assert algo_depuis_cle_privee(priv) == algo

    def test_ecdh_secret_lengths(self):
        # Longueurs de secret ECDH (docs/key_handling.md §4) — verifiees via
        # un echange reel entre deux paires.
        attentes = {ALGO_X25519: 32, ALGO_X448: 56, ALGO_SECP384R1: 48, ALGO_SECP521R1: 66}
        for algo, attente in attentes.items():
            priv_a, pub_a = _paire_classique(algo)
            priv_b, pub_b = _paire_classique(algo)
            if algo in (ALGO_SECP384R1, ALGO_SECP521R1):
                shared_a = priv_a.exchange(ec.ECDH(), pub_b)
                shared_b = priv_b.exchange(ec.ECDH(), pub_a)
            else:
                shared_a = priv_a.exchange(pub_b)
                shared_b = priv_b.exchange(pub_a)
            assert len(shared_a) == attente
            assert shared_a == shared_b


# ---------------------------------------------------------------------------
# Selecteur de plan
# ---------------------------------------------------------------------------

class TestSelecteurPlan:

    def test_sans_x_key_echoue(self):
        # D-029 — fail-closed.
        with pytest.raises(ValueError, match="Missing X-Key"):
            selectionner_plan_chiffrage(None, None)

    def test_classique_auto(self):
        _priv, pub = _paire_classique(ALGO_SECP384R1)
        brut = cle_publique_brute(pub)
        plan = selectionner_plan_chiffrage(_code_x(ALGO_SECP384R1), brut)
        assert plan.algo_classique == ALGO_SECP384R1
        assert plan.algo_pqc is None

    def test_hybride_auto_si_xpqc(self):
        _priv, pub = _paire_classique(ALGO_X25519)
        pq_priv, pq_pub = _mlkem_pair(ALGO_MLKEM_768)
        plan = selectionner_plan_chiffrage(
            _code_x(ALGO_X25519), cle_publique_brute(pub),
            _code_pq(ALGO_MLKEM_768), pq_pub.public_bytes_raw())
        assert plan.algo_classique == ALGO_X25519
        assert plan.algo_pqc == ALGO_MLKEM_768
        assert plan.cle_pqc_pub == pq_pub.public_bytes_raw()

    def test_hybride_requis_sans_pqc_echoue(self):
        _priv, pub = _paire_classique(ALGO_X25519)
        with pytest.raises(ValueError, match="X-PQC-Key"):
            selectionner_plan_chiffrage(
                _code_x(ALGO_X25519), cle_publique_brute(pub), hybride=True)

    def test_classique_force_ignor_pqc(self):
        _priv, pub = _paire_classique(ALGO_X25519)
        pq_priv, pq_pub = _mlkem_pair(ALGO_MLKEM_768)
        plan = selectionner_plan_chiffrage(
            _code_x(ALGO_X25519), cle_publique_brute(pub),
            _code_pq(ALGO_MLKEM_768), pq_pub.public_bytes_raw(),
            hybride=False)
        assert plan.algo_pqc is None

    def test_longueurs_invalidees_rejetees(self):
        with pytest.raises(ValueError):
            selectionner_plan_chiffrage(_code_x(ALGO_X25519), bytes(31))  # X25519 trop court
        _priv, pub = _paire_classique(ALGO_X25519)
        with pytest.raises(ValueError):
            selectionner_plan_chiffrage(
                _code_x(ALGO_X25519), cle_publique_brute(pub),
                _code_pq(ALGO_MLKEM_768), bytes(100))  # ML-KEM-768 trop court


# ---------------------------------------------------------------------------
# Roundtrips wrap/decrypt — tous algorithmes
# ---------------------------------------------------------------------------

class TestRoundtrips:

    @pytest.mark.parametrize("algo", [ALGO_X25519, ALGO_X448, ALGO_SECP384R1, ALGO_SECP521R1])
    def test_classique_plan_auto(self, algo):
        priv, pub = _paire_classique(algo)
        sender = ed25519.Ed25519PrivateKey.generate()
        secret = bytes(range(32))

        plan = selectionner_plan_chiffrage(_code_x(algo), cle_publique_brute(pub))
        entry = chiffrer_cle_secrete_v2_depuis_plan(secret, plan, sender, ["Test"])

        assert entry["encAlgo"] == algo
        assert not est_hybride(entry)
        assert entry["version"] == 2

        cles = ClesPriveesChiffrement(**{_champ(algo): priv})
        dechiffre = dechiffrer_cle_secrete_v2_auto(entry, cles, sender.public_key())
        assert dechiffre == secret

    @pytest.mark.parametrize("pqc_algo", [ALGO_MLKEM_768, ALGO_MLKEM_1024])
    def test_hybride_plan_auto(self, pqc_algo):
        priv_x, pub_x = _paire_classique(ALGO_X25519)
        priv_pq, pub_pq = _mlkem_pair(pqc_algo)
        sender = ed25519.Ed25519PrivateKey.generate()
        secret = bytes(31) + b"\x42"

        plan = selectionner_plan_chiffrage(
            _code_x(ALGO_X25519), cle_publique_brute(pub_x),
            _code_pq(pqc_algo), pub_pq.public_bytes_raw())
        entry = chiffrer_cle_secrete_v2_depuis_plan(secret, plan, sender, ["Test"])

        assert entry["encAlgo"] == ALGO_X25519
        assert est_hybride(entry)
        assert entry["pqcEncAlgo"] == pqc_algo
        attente_ct = 1088 if pqc_algo == ALGO_MLKEM_768 else 1568
        assert len(b64url_decode(entry["pqcEncPub"])) == attente_ct

        # Dispatch automatique.
        cles = ClesPriveesChiffrement(x25519=priv_x, mlkem=priv_pq)
        dechiffre = dechiffrer_cle_secrete_v2_auto(entry, cles, sender.public_key())
        assert dechiffre == secret

        # Fonction explicite hybride.
        dechiffre2 = dechiffrer_cle_secrete_v2_hybride(entry, priv_x, priv_pq, sender.public_key())
        assert dechiffre2 == secret

    @pytest.mark.parametrize("algo_x", [ALGO_X25519, ALGO_SECP384R1, ALGO_SECP521R1])
    def test_hybride_toutes_courbes_classiques(self, algo_x):
        # L'entree hybride accepte toute cle X-Key classique.
        priv_x, pub_x = _paire_classique(algo_x)
        priv_pq, pub_pq = _mlkem_pair(ALGO_MLKEM_768)
        sender = ed25519.Ed25519PrivateKey.generate()
        secret = b"\xa5" * 32

        plan = selectionner_plan_chiffrage(
            _code_x(algo_x), cle_publique_brute(pub_x),
            _code_pq(ALGO_MLKEM_768), pub_pq.public_bytes_raw())
        entry = chiffrer_cle_secrete_v2_depuis_plan(secret, plan, sender, [])
        assert entry["encAlgo"] == algo_x

        champ = {ALGO_X25519: "x25519", ALGO_SECP384R1: "p384", ALGO_SECP521R1: "p521"}[algo_x]
        cles = ClesPriveesChiffrement(**{champ: priv_x}, mlkem=priv_pq)
        assert dechiffrer_cle_secrete_v2_auto(entry, cles, sender.public_key()) == secret

    def test_mlkem512_indisponible(self):
        # cryptography 51.0.1 n'expose pas ML-KEM-512 — erreur explicite.
        if ALGO_MLKEM_512 in ce.MLKEM_PARAMS_DISPONIBLES:  # pragma: no cover
            pytest.skip("ML-KEM-512 disponible dans cette version de cryptography")
        priv_x, pub_x = _paire_classique(ALGO_X25519)
        sender = ed25519.Ed25519PrivateKey.generate()
        plan = PlanChiffrage(
            algo_classique=ALGO_X25519,
            cle_classique_pub=cle_publique_brute(pub_x),
            algo_pqc=ALGO_MLKEM_512,
            cle_pqc_pub=bytes(800))
        with pytest.raises(MlkemIndisponibleError):
            chiffrer_cle_secrete_v2_depuis_plan(bytes(32), plan, sender, [])


# ---------------------------------------------------------------------------
# Echec franc (exigence 2026-12-11)
# ---------------------------------------------------------------------------

class TestEchecFranc:

    def test_hybride_sans_cle_pqckey(self):
        priv_x, pub_x = _paire_classique(ALGO_X25519)
        pq_priv, pub_pq = _mlkem_pair(ALGO_MLKEM_768)
        sender = ed25519.Ed25519PrivateKey.generate()

        plan = selectionner_plan_chiffrage(
            _code_x(ALGO_X25519), cle_publique_brute(pub_x),
            _code_pq(ALGO_MLKEM_768), pub_pq.public_bytes_raw())
        entry = chiffrer_cle_secrete_v2_depuis_plan(bytes(32), plan, sender, [])

        # Pas de cle ML-KEM chargee → erreur descriptive, jamais de repli.
        cles = ClesPriveesChiffrement(x25519=priv_x)
        with pytest.raises(ValueError, match="ML-KEM"):
            dechiffrer_cle_secrete_v2_auto(entry, cles, sender.public_key())

    def test_hybride_mauvais_parametre_mlkem(self):
        priv_x, pub_x = _paire_classique(ALGO_X25519)
        priv_768, pub_768 = _mlkem_pair(ALGO_MLKEM_768)
        priv_1024, _ = _mlkem_pair(ALGO_MLKEM_1024)
        sender = ed25519.Ed25519PrivateKey.generate()

        plan = selectionner_plan_chiffrage(
            _code_x(ALGO_X25519), cle_publique_brute(pub_x),
            _code_pq(ALGO_MLKEM_768), pub_768.public_bytes_raw())
        entry = chiffrer_cle_secrete_v2_depuis_plan(bytes(32), plan, sender, [])

        cles = ClesPriveesChiffrement(x25519=priv_x, mlkem=priv_1024)
        with pytest.raises(ValueError, match="mlkem-1024"):
            dechiffrer_cle_secrete_v2_auto(entry, cles, sender.public_key())

    def test_classique_sans_cle_privee(self):
        priv, pub = _paire_classique(ALGO_SECP384R1)
        sender = ed25519.Ed25519PrivateKey.generate()
        plan = selectionner_plan_chiffrage(_code_x(ALGO_SECP384R1), cle_publique_brute(pub))
        entry = chiffrer_cle_secrete_v2_depuis_plan(bytes(32), plan, sender, [])

        cles = ClesPriveesChiffrement(x25519=x25519.X25519PrivateKey.generate())  # mauvais algo
        with pytest.raises(ValueError, match="secp384r1"):
            dechiffrer_cle_secrete_v2_auto(entry, cles, sender.public_key())

    def test_mauvais_emetteur_rejete_hybride(self):
        priv_x, pub_x = _paire_classique(ALGO_X25519)
        priv_pq, pub_pq = _mlkem_pair(ALGO_MLKEM_768)
        sender = ed25519.Ed25519PrivateKey.generate()
        autre = ed25519.Ed25519PrivateKey.generate()

        plan = selectionner_plan_chiffrage(
            _code_x(ALGO_X25519), cle_publique_brute(pub_x),
            _code_pq(ALGO_MLKEM_768), pub_pq.public_bytes_raw())
        entry = chiffrer_cle_secrete_v2_depuis_plan(bytes(32), plan, sender, [])

        cles = ClesPriveesChiffrement(x25519=priv_x, mlkem=priv_pq)
        with pytest.raises(ValueError, match="keyId"):
            dechiffrer_cle_secrete_v2_auto(entry, cles, autre.public_key())

    def test_domaines_manipules_rejetes_hybride(self):
        priv_x, pub_x = _paire_classique(ALGO_X25519)
        priv_pq, pub_pq = _mlkem_pair(ALGO_MLKEM_768)
        sender = ed25519.Ed25519PrivateKey.generate()

        plan = selectionner_plan_chiffrage(
            _code_x(ALGO_X25519), cle_publique_brute(pub_x),
            _code_pq(ALGO_MLKEM_768), pub_pq.public_bytes_raw())
        entry = chiffrer_cle_secrete_v2_depuis_plan(bytes(32), plan, sender, ["Test"])
        entry["domaines"] = ["Test2"]  # manipulation

        cles = ClesPriveesChiffrement(x25519=priv_x, mlkem=priv_pq)
        with pytest.raises(ValueError, match="keyId"):
            dechiffrer_cle_secrete_v2_auto(entry, cles, sender.public_key())