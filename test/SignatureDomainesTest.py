"""Tests for SignatureDomaines (domain signature verification)."""
import pytest

from cryptography.exceptions import InvalidSignature

from millegrilles_messages.chiffrage.SignatureDomaines import SignatureDomaines

CLE_SECRETE = b"01234567890123456789012345678901"

SIGNATURE_SAMPLE1 = {
    'domaines': ['GrosFichiers'],
    'version': 1,
    'ca': '++W4t8wFP7Y31598yO/D25o8is6fnijE+wAFO1DN8G8',
    'signature': 'aGwfIQR7o2aHXEqkTO04cpXyszwKObigBTDc90G7B80ciTgs1Ir49BxbR588Iae51pzBFKhYPvY2wWKLfS6+CA'
}

SIGNATURE_HACHAGE_0x0 = {
    'ca': '5VqzX1kQkmxk7CNKVGiEngYLbz1w+dKNeK1WvJqIdXs',
    'domaines': [
        'GrosFichiers'
    ],
    'signature': 'h2nb4aqjhaU77mAWeowBcc+mRuNOautugmE6ciqo4zyxvz0rEM0yuclQ8k1AlQ9185cL0HXkvFpG0Q+18TM4Dw',
    'version': 1
}


def test_signer_domaines():
    """Test domaines signature generation."""
    domaines = ["Domaine 1", "Domaine 2"]
    cle_ca = "DUMMY VALEUR CA"

    signature = SignatureDomaines.signer_domaines(CLE_SECRETE, domaines, cle_ca)

    assert signature.signature == 'sWVbPAHZ2Xa9rjRtON4tB+Axt5IYI5DqXjmrhDYaClBrBliOtnFmchCufuW/Au46VRFIwJRwN+/oo6YOnVCmBQ'


def test_verifier_domaines():
    """Test domaines signature verification (valid)."""
    domaines = ["Domaine 1", "Domaine 2"]
    valeurs = {
        'domaines': domaines,
        'signature': 'sWVbPAHZ2Xa9rjRtON4tB+Axt5IYI5DqXjmrhDYaClBrBliOtnFmchCufuW/Au46VRFIwJRwN+/oo6YOnVCmBQ',
        'version': 1,
    }
    signature = SignatureDomaines.from_dict(valeurs)

    # Should not raise
    signature.verifier(CLE_SECRETE)


def test_verifier_invalide():
    """Test domaines signature verification (invalid — different domaines)."""
    domaines = ["Domaine 1"]
    valeurs = {
        'domaines': domaines,
        'signature': 'sWVbPAHZ2Xa9rjRtON4tB+Axt5IYI5DqXjmrhDYaClBrBliOtnFmchCufuW/Au46VRFIwJRwN+/oo6YOnVCmBQ',
        'version': 1,
    }
    signature = SignatureDomaines.from_dict(valeurs)

    with pytest.raises(InvalidSignature):
        signature.verifier(CLE_SECRETE)


def test_get_cle_ref():
    """Test reference key extraction from signature."""
    signature = SignatureDomaines.from_dict(SIGNATURE_SAMPLE1)
    cle_ref = signature.get_cle_ref()

    assert cle_ref == 'z27EKL3EpJgvf64jkkm5oajuczHgaBTKg4V1YydBJSwFV'


def test_signature_hachage_0x0():
    """Test multibase base58btc encoding with leading 0x0 byte.

    The base58btc encoding must include the '1' character prefix for
    data starting with 0x0 (base58btc identity character).
    """
    signature = SignatureDomaines.from_dict(SIGNATURE_HACHAGE_0x0)
    cle_ref = signature.get_cle_ref()

    # Verify the '1' prefix is present (base58btc handles leading zero bytes)
    assert cle_ref == 'z13yXNnBiBJLKmyqsUZS9bydXroW7ziQ2krYjZXEdHw7E'
    assert cle_ref.startswith('z1')  # base58btc prefix for data starting with 0x0
