"""
Tests pour les primitives canoniques d'entree de cle V2 (cle_entree.py).

Les vecteurs deterministes sont generes depuis la source de verite Rust
(millegrilles_cryptographie/examples/gen_vectors.rs) — accord inter-langages octet
par octet.
"""
import binascii

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey, X448PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from millegrilles_messages.messages.cle_entree import (
    CLE_ENTREE_VERSION,
    construire_input_signe, hacher_input_signe, calculer_keyid, verifier_keyid,
    kdf_classique, chiffrer_cle_secrete_v2, dechiffrer_cle_secrete_v2,
    chiffrer_cle_secrete_v2_x448, dechiffrer_cle_secrete_v2_x448,
    calculer_backup_key_id, est_hybride, b64url_encode, b64url_decode,
)

# Vecteurs deterministes generes depuis la source de verite Rust.
DOMAINES = ['domaine1', 'domaine2']
EPH_PUB = bytes.fromhex('42' * 32)
SIGNED_INPUT = '6d672d6b65792d5b22646f6d61696e6531222c22646f6d61696e6532225d' + '42' * 32
HACHER_INPUT = 'a5035e6129376e9f285989161e11c9093344ba6e4fcb4cd73a3e679a72004ad5'
SEED = bytes.fromhex('01' * 32)
PUB = '8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c'
KEYID_B64URL = 'ntJbVdRZr09cNCIYvRfwrdQAxk1wXCIbve-CV5Z92R6tjLFyTRYKpDLhR1n3ls9h2jNQ172U1Kr0qZgwVb4FBA'
KDF_SHARED = bytes.fromhex('c3' * 32)
KDF_KEY = '43e4622b0b8f539fa8714fca63046fe3046611cdc65d0469f030c74637cc4f5d'
KDF_NONCE = '43e4622b0b8f539fa8714fca'
BACKUP_PUB = bytes.fromhex('ab' * 56)
BACKUP_KEY_ID = 'Jnh3uO2_ug6U0dbd9qLKsg'


def _hex(b: bytes) -> str:
    return binascii.hexlify(b).decode('ascii')


def test_construire_input_signe_parcite_rust():
    assert _hex(construire_input_signe(DOMAINES, EPH_PUB)) == SIGNED_INPUT


def test_hacher_input_signe_parcite_rust():
    assert _hex(hacher_input_signe(DOMAINES, EPH_PUB)) == HACHER_INPUT


def test_calculer_keyid_parcite_rust():
    sk = Ed25519PrivateKey.from_private_bytes(SEED)
    keyid = calculer_keyid(sk, DOMAINES, EPH_PUB)
    assert len(keyid) == 64
    assert b64url_encode(keyid) == KEYID_B64URL


def test_kdf_classique_parcite_rust():
    key, nonce = kdf_classique(KDF_SHARED, EPH_PUB)
    assert _hex(key) == KDF_KEY
    assert _hex(nonce) == KDF_NONCE


def test_calculer_backup_key_id_parcite_rust():
    bid = calculer_backup_key_id(BACKUP_PUB)
    assert bid == BACKUP_KEY_ID
    assert len(bid) == 22


def test_verifier_keyid_accepte_keyid_rust():
    pub = Ed25519PrivateKey.from_private_bytes(SEED).public_key()
    # Ne doit pas lever d'exception.
    verifier_keyid(pub, KEYID_B64URL, DOMAINES, EPH_PUB)


def test_round_trip_classique():
    sender = Ed25519PrivateKey.generate()
    recipient = X25519PrivateKey.generate()
    cle = bytes([0xa5]) * 32

    entry = chiffrer_cle_secrete_v2(cle, recipient.public_key(), sender, DOMAINES)
    assert entry['version'] == CLE_ENTREE_VERSION
    assert entry['ephAlgo'] == 'x25519'
    assert 'pqcPub' not in entry
    assert not est_hybride(entry)
    assert len(entry['keyId']) == 86  # 64 octets base64url sans remplissage

    dec = dechiffrer_cle_secrete_v2(entry, recipient, sender.public_key())
    assert dec == cle


def test_manipulation_domaines_casse_signature():
    sender = Ed25519PrivateKey.generate()
    recipient = X25519PrivateKey.generate()
    cle = bytes(32)

    entry = chiffrer_cle_secrete_v2(cle, recipient.public_key(), sender, DOMAINES)
    entry['domaines'] = ['domaine2']
    try:
        dechiffrer_cle_secrete_v2(entry, recipient, sender.public_key())
        assert False, "devrait lever"
    except ValueError as e:
        assert 'signature keyId invalide' in str(e)


def test_manipulation_ephpub_casse_signature():
    sender = Ed25519PrivateKey.generate()
    recipient = X25519PrivateKey.generate()
    cle = bytes(32)

    entry = chiffrer_cle_secrete_v2(cle, recipient.public_key(), sender, DOMAINES)
    entry['ephPub'] = b64url_encode(bytes(32))
    try:
        dechiffrer_cle_secrete_v2(entry, recipient, sender.public_key())
        assert False, "devrait lever"
    except ValueError as e:
        assert 'signature keyId invalide' in str(e)


def test_mauvais_emetteur_rejete():
    sender = Ed25519PrivateKey.generate()
    autre = Ed25519PrivateKey.generate()
    recipient = X25519PrivateKey.generate()
    cle = bytes(32)

    entry = chiffrer_cle_secrete_v2(cle, recipient.public_key(), sender, DOMAINES)
    try:
        dechiffrer_cle_secrete_v2(entry, recipient, autre.public_key())
        assert False, "devrait lever"
    except ValueError as e:
        assert 'signature keyId invalide' in str(e)


def test_json_wire_sans_pqc_round_trip():
    import json
    sender = Ed25519PrivateKey.generate()
    recipient = X25519PrivateKey.generate()
    cle = bytes([0x42]) * 32

    entry = chiffrer_cle_secrete_v2(cle, recipient.public_key(), sender, DOMAINES)
    s = json.dumps(entry)
    assert 'pqcPub' not in s
    parsed = json.loads(s)
    dec = dechiffrer_cle_secrete_v2(parsed, recipient, sender.public_key())
    assert dec == cle


def test_round_trip_x448():
    """X448 classical round-trip — matches Rust ephAlgo='x448' path."""
    sender = Ed25519PrivateKey.generate()
    recipient = X448PrivateKey.generate()
    cle = bytes([0xa5]) * 32

    entry = chiffrer_cle_secrete_v2_x448(cle, recipient.public_key(), sender, DOMAINES)
    assert entry['version'] == CLE_ENTREE_VERSION
    assert entry['ephAlgo'] == 'x448'
    # ephPub is the ephemeral key (56 bytes raw → 76 chars base64url no-pad)
    eph_pub_bytes = b64url_decode(entry['ephPub'])
    assert len(eph_pub_bytes) == 56
    assert 'pqcPub' not in entry
    assert not est_hybride(entry)

    dec = dechiffrer_cle_secrete_v2_x448(entry, recipient, sender.public_key())
    assert dec == cle


def test_x448_tampering_domaines_casse_signature():
    sender = Ed25519PrivateKey.generate()
    recipient = X448PrivateKey.generate()
    cle = bytes(32)

    entry = chiffrer_cle_secrete_v2_x448(cle, recipient.public_key(), sender, DOMAINES)
    entry['domaines'] = ['domaine2']
    try:
        dechiffrer_cle_secrete_v2_x448(entry, recipient, sender.public_key())
        assert False, "devrait lever"
    except ValueError as e:
        assert 'signature keyId invalide' in str(e)


def test_x448_wrong_curve_rejete():
    """Decrypting X448 entry with X25519 key must fail."""
    sender = Ed25519PrivateKey.generate()
    recipient_x448 = X448PrivateKey.generate()
    recipient_x25519 = X25519PrivateKey.generate()
    cle = bytes(32)

    entry = chiffrer_cle_secrete_v2_x448(cle, recipient_x448.public_key(), sender, DOMAINES)
    try:
        dechiffrer_cle_secrete_v2(entry, recipient_x25519, sender.public_key())
        assert False, "devrait lever — algorithme ne correspond pas"
    except ValueError as e:
        assert 'ne correspond pas' in str(e)


def test_mauvais_emetteur_rejete_x448():
    sender = Ed25519PrivateKey.generate()
    autre = Ed25519PrivateKey.generate()
    recipient = X448PrivateKey.generate()
    cle = bytes(32)

    entry = chiffrer_cle_secrete_v2_x448(cle, recipient.public_key(), sender, DOMAINES)
    try:
        dechiffrer_cle_secrete_v2_x448(entry, recipient, autre.public_key())
        assert False, "devrait lever"
    except ValueError as e:
        assert 'signature keyId invalide' in str(e)


if __name__ == '__main__':
    tests = [v for k, v in sorted(globals().items()) if k.startswith('test_')]
    for t in tests:
        t()
        print(f"OK {t.__name__}")
    print(f"\n{len(tests)} tests passes")
else:
    # pytest discovery — make sure all test functions are visible
    pass
