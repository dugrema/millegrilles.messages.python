import multibase

from typing import Union

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization

from millegrilles_messages.messages.Hachage import hacher_to_digest


def chiffrer_cle_ed25519(enveloppe, cle_secrete: bytes) -> str:
    public_key: X25519PublicKey = enveloppe.get_public_x25519()

    # Generer peer pour chiffrer la cle
    key_x25519 = X25519PrivateKey.generate()

    # Extraire la cle secrete avec exchange
    cle_handshake = key_x25519.exchange(public_key)
    # Hacher avec blake2s-256
    password = hacher_to_digest(cle_handshake, 'blake2s-256')

    # Deriver le nonce a partir de la cle publique
    key_x25519_public_bytes = key_x25519.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    nonce = hacher_to_digest(key_x25519_public_bytes, 'blake2s-256')[0:12]

    # Chiffrer la cle secrete avec chacha20poly1305 (one pass)
    chacha = ChaCha20Poly1305(password)
    cyphertext_tag = chacha.encrypt(nonce, cle_secrete, None)

    cle_complete = key_x25519_public_bytes + cyphertext_tag
    cle_str = multibase.encode('base64', cle_complete).decode('utf-8')[1:]  # Retirer 'm' multibase

    return cle_str


def dechiffrer_cle_ed25519(enveloppe, cle_secrete: Union[bytes, str]) -> str:
    private_key: X25519PrivateKey = enveloppe.get_private_x25519()

    if isinstance(cle_secrete, str):
        cle_secrete_bytes = multibase.decode('m' + cle_secrete)
    else:
        cle_secrete_bytes = cle_secrete

    x25519_public_key = X25519PublicKey.from_public_bytes(cle_secrete_bytes[0:32])
    cle_chiffree_tag = cle_secrete_bytes[32:]

    # Extraire la cle secrete avec exchange
    cle_handshake = private_key.exchange(x25519_public_key)
    # Hacher avec blake2s-256
    password = hacher_to_digest(cle_handshake, 'blake2s-256')

    # Deriver le nonce a partir de la cle publique
    nonce = hacher_to_digest(cle_secrete_bytes[0:32], 'blake2s-256')[0:12]

    # Chiffrer la cle secrete avec chacha20poly1305 (one pass)
    chacha = ChaCha20Poly1305(password)
    password_dechiffre = chacha.decrypt(nonce, cle_chiffree_tag, None)

    return password_dechiffre


# ---- Dual-Key v2 Encryption (independent X25519, no Ed->X conversion) ----

V2_EPH_PUB_LEN = 32
V2_SIG_LEN = 64
V2_NONCE_LEN = 12
V2_CT_TAG_LEN = 48  # ChaCha20-Poly1305: 32 bytes secret + 16 bytes tag
V2_TOTAL_LEN = V2_EPH_PUB_LEN + V2_SIG_LEN + V2_NONCE_LEN + V2_CT_TAG_LEN  # 156


def chiffrer_cle_ed25519_v2(
    enveloppe: 'EnveloppeCertificat',  # Recipient's certificate (for fingerprint)
    cle_secrete: bytes,
    recipient_x25519_pub: X25519PublicKey,
    sender_ed25519_priv_bytes: bytes,  # Raw Ed25519 private key bytes (32 bytes)
    sender_idmg: str,
) -> str:
    """
    Chiffrer une cle secrete avec le format v2 (cle X25519 independante).
    Format: [ephemeral_pub: 32B | ephemeral_sig: 64B | nonce: 12B | ciphertext: 48B] = 156B

    Args:
        enveloppe: Certificate envelope of the recipient (for fingerprint).
        cle_secrete: 32-byte secret to encrypt.
        recipient_x25519_pub: Recipient's independent X25519 public key (from cert extension).
        sender_ed25519_priv_bytes: Sender's Ed25519 private key raw bytes (32 bytes).
        sender_idmg: Sender's IDMG (for context binding).
    """
    from nacl.signing import SigningKey

    assert len(sender_ed25519_priv_bytes) == 32, "Ed25519 private key must be 32 bytes"

    # 1. Generate ephemeral X25519 keypair
    ephemeral_private = X25519PrivateKey.generate()
    ephemeral_public = ephemeral_private.public_key()
    ephemeral_pub_bytes = ephemeral_public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert len(ephemeral_pub_bytes) == 32

    # 2. Sign ephemeral key with sender's Ed25519 key (context-bound)
    #    Context: sender_idmg + ephemeral_pub (prevents replay)
    context = sender_idmg.encode('utf-8') + ephemeral_pub_bytes

    signing_key = SigningKey(sender_ed25519_priv_bytes)
    ephemeral_sig = signing_key.sign(context)
    assert len(ephemeral_sig.signature) == 64

    # 3. Compute ECDH shared secret (direct X25519 — no conversion)
    shared_secret = ephemeral_private.exchange(recipient_x25519_pub)

    # 4. Context-bound KDF: BLAKE2s-256(shared || sender_idmg || ephemeral_pub)
    hash_input = shared_secret + sender_idmg.encode('utf-8') + ephemeral_pub_bytes
    context_hash = hacher_to_digest(hash_input, 'blake2s-256')  # 32 bytes
    assert len(context_hash) == 32

    # 5. Derive ChaCha20 key and nonce
    chacha_key = context_hash  # Full 32 bytes
    nonce = context_hash[:12]  # First 12 bytes as nonce

    # 6. Encrypt with ChaCha20-Poly1305
    chacha = ChaCha20Poly1305(chacha_key)
    ciphertext_tag = chacha.encrypt(nonce, cle_secrete, None)

    # 7. Build encrypted key blob
    cle_complete = ephemeral_pub_bytes + ephemeral_sig.signature + nonce + ciphertext_tag
    assert len(cle_complete) == V2_TOTAL_LEN

    return multibase.encode('base64', cle_complete).decode('utf-8')[1:]  # Remove 'm' prefix


def dechiffrer_cle_ed25519_v2(
    cle_chiffree: Union[bytes, str],
    recipient_x25519_priv: X25519PrivateKey,
    sender_ed25519_pub: X25519PublicKey,
    sender_idmg: str,
) -> bytes:
    """
    Dechiffrer une cle secrete avec le format v2 (cle X25519 independante).

    Args:
        cle_chiffree: Encrypted key (multibase-encoded or raw bytes).
        recipient_x25519_priv: Recipient's independent X25519 private key.
        sender_ed25519_pub: Sender's Ed25519 public key (for signature verification).
        sender_idmg: Sender's IDMG (for context binding and signature verification).
    """
    if isinstance(cle_chiffree, str):
        cle_bytes = multibase.decode('m' + cle_chiffree)
    else:
        cle_bytes = cle_chiffree

    # Parse the encrypted key
    ephemeral_pub_bytes = cle_bytes[0:V2_EPH_PUB_LEN]
    ephemeral_sig = cle_bytes[V2_EPH_PUB_LEN:V2_EPH_PUB_LEN + V2_SIG_LEN]
    nonce = cle_bytes[V2_EPH_PUB_LEN + V2_SIG_LEN:V2_EPH_PUB_LEN + V2_SIG_LEN + V2_NONCE_LEN]
    ciphertext_tag = cle_bytes[V2_EPH_PUB_LEN + V2_SIG_LEN + V2_NONCE_LEN:]

    # 1. Verify ephemeral key signature
    from nacl.signing import VerifyKey

    # Get the raw Ed25519 public key bytes for nacl VerifyKey
    sender_pub_bytes = sender_ed25519_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)

    verify_key = VerifyKey(sender_pub_bytes)
    context = sender_idmg.encode('utf-8') + ephemeral_pub_bytes
    try:
        verify_key.verify(context, ephemeral_sig)
    except Exception:
        raise ValueError("Signature de la cle ephemere invalide")

    # 2. Reconstruct ephemeral public key
    ephemeral_public = X25519PublicKey.from_public_bytes(ephemeral_pub_bytes)

    # 3. Compute ECDH shared secret (direct X25519 — no conversion)
    shared_secret = recipient_x25519_priv.exchange(ephemeral_public)

    # 4. Context-bound KDF (same as encryption)
    hash_input = shared_secret + sender_idmg.encode('utf-8') + ephemeral_pub_bytes
    context_hash = hacher_to_digest(hash_input, 'blake2s-256')

    # 5. Decrypt with ChaCha20-Poly1305
    chacha_key = context_hash
    chacha = ChaCha20Poly1305(chacha_key)
    cle_decrypted = chacha.decrypt(nonce, ciphertext_tag, None)

    return cle_decrypted
