"""Tests for Hacheur (hashing utility)."""
import multibase

from millegrilles_messages.messages.Hachage import Hacheur


def test_hachage_blake2s_base58btc():
    """Test blake2s-256 hashing with base58btc encoding."""
    binput = bytearray(b"salut le monde des terres a courir pour des choses en entree")

    hacheur = Hacheur('blake2s-256', 'base58btc')
    hacheur.update(binput)
    res = hacheur.finalize()

    assert res is not None
    assert len(res) > 0

    # Decode and verify it produces multihash-encoded bytes (32 digest + 4 prefix = 36)
    decoded = multibase.decode(res)
    assert len(decoded) == 36  # blake2s-256 digest (32) + multihash prefix (4)


def test_hachage_blake2s_base64():
    """Test blake2s-256 hashing with base64 encoding."""
    binput = bytearray(b"salut le monde des terres a courir pour des choses en entree")

    hacheur = Hacheur('blake2s-256', 'base64')
    hacheur.update(binput)
    res = hacheur.finalize()

    assert res is not None
    assert len(res) > 0

    decoded = multibase.decode(res)
    assert len(decoded) == 36  # blake2s-256 digest (32) + multihash prefix (4)


def test_hachage_blake2b_base64():
    """Test blake2b-512 hashing with base64 encoding."""
    binput = bytearray(b"salut le monde des terres a courir pour des choses en entree")

    hacheur = Hacheur('blake2b-512', 'base64')
    hacheur.update(binput)
    res = hacheur.finalize()

    assert res is not None
    assert len(res) > 0

    decoded = multibase.decode(res)
    assert len(decoded) == 68  # blake2b-512 digest (64) + multihash prefix (4)


def test_hachage_incremental():
    """Test that incremental hashing matches one-shot hashing."""
    data = b"test data for incremental hashing verification"

    # One-shot
    hacheur_one = Hacheur('blake2s-256', 'base58btc')
    hacheur_one.update(data)
    res_one = hacheur_one.finalize()

    # Incremental
    hacheur_inc = Hacheur('blake2s-256', 'base58btc')
    for i in range(0, len(data), 5):
        hacheur_inc.update(data[i:i+5])
    res_inc = hacheur_inc.finalize()

    assert res_one == res_inc


def test_hachage_empty():
    """Test hashing empty input."""
    hacheur = Hacheur('blake2s-256', 'base58btc')
    res = hacheur.finalize()

    assert res is not None
    assert len(res) > 0
