import binascii
import gzip
import json
import zlib

import multibase

from typing import Optional, Union

from millegrilles_messages.messages.CleCertificat import CleCertificat
from millegrilles_messages.chiffrage.Mgs4 import DecipherMgs4

# Maximum decompressed size (16 MB) to prevent unbounded memory growth from network input.
# A few hundred bytes of compressed data should never expand beyond this.
CONST_MAX_DECOMPRESSED_SIZE = 16 * 1024 * 1024  # 16 MB


def _safe_decompress(data: bytes, method: str) -> bytes:
    """
    Decompress data with a size cap to prevent unbounded memory growth.
    :param data: Compressed data
    :param method: Compression method ('deflate', 'gz', 'gzip')
    :returns: Decompressed data
    :raises Exception: If decompression fails or output exceeds limit
    """
    if method == 'deflate':
        result = zlib.decompress(data)
    elif method in ('gz', 'gzip'):
        result = gzip.decompress(data)
    else:
        raise Exception('Unsupported compression %s' % method)

    if len(result) > CONST_MAX_DECOMPRESSED_SIZE:
        raise Exception(
            'Decompressed data (%d bytes) exceeds maximum allowed size (%d bytes)' % (
                len(result), CONST_MAX_DECOMPRESSED_SIZE))

    return result


def dechiffrer_document(clecert: CleCertificat, cle_secrete: str, document_chiffre: dict):
    decipher = get_decipher(clecert, cle_secrete, document_chiffre)

    contenu_chiffre = document_chiffre['data_chiffre']
    if isinstance(contenu_chiffre, str):
        try:
            contenu_chiffre = multibase.decode(contenu_chiffre)
        except ValueError:
            # Detect format
            contenu_chiffre = document_chiffre['data_chiffre']
            if isinstance(contenu_chiffre, str):
                if document_chiffre.get('nonce'):
                    if contenu_chiffre.endswith('='):
                        contenu_chiffre = binascii.a2b_base64(contenu_chiffre)
                    else:
                        # Nouveau format, ajouter 'm' pour multibase
                        contenu_chiffre = 'm' + contenu_chiffre
                        contenu_chiffre = multibase.decode(contenu_chiffre)
                else:
                    contenu_chiffre = multibase.decode(contenu_chiffre)

    contenu_dechiffre = decipher.update(contenu_chiffre)
    contenu_dechiffre += decipher.finalize()

    try:
        compression = document_chiffre['compression']
        contenu_dechiffre = _safe_decompress(contenu_dechiffre, compression)
    except KeyError:
        pass

    contenu_json = json.loads(contenu_dechiffre)

    return contenu_json


def dechiffrer_bytes_secrete(cle_secrete: bytes, document_chiffre: dict) -> bytes:
    decipher = get_decipher_cle_secrete(cle_secrete, document_chiffre)

    try:
        # Try to get explicit base64 (with padding) field
        contenu_chiffre = binascii.a2b_base64(document_chiffre['ciphertext_base64'])
    except KeyError:
        # Detect format
        contenu_chiffre = document_chiffre['data_chiffre']
        if isinstance(contenu_chiffre, str):
            if document_chiffre.get('nonce'):
                if contenu_chiffre.endswith('='):
                    contenu_chiffre = binascii.a2b_base64(contenu_chiffre)
                else:
                    # Nouveau format, ajouter 'm' pour multibase
                    contenu_chiffre = 'm' + contenu_chiffre
                    contenu_chiffre = multibase.decode(contenu_chiffre)
            else:
                contenu_chiffre = multibase.decode(contenu_chiffre)

    contenu_dechiffre = decipher.update(contenu_chiffre)
    contenu_dechiffre += decipher.finalize()

    try:
        compression = document_chiffre['compression']
        contenu_dechiffre = _safe_decompress(contenu_dechiffre, compression)
    except KeyError:
        pass

    return contenu_dechiffre


def dechiffrer_document_secrete(cle_secrete: bytes, document_chiffre: dict):
    contenu_dechiffre = dechiffrer_bytes_secrete(cle_secrete, document_chiffre)
    contenu_json = json.loads(contenu_dechiffre)
    return contenu_json


def get_decipher(clecert: CleCertificat, cle_secrete: str, document_chiffre: dict):
    doc_chiffre_info = document_chiffre.copy()
    doc_chiffre_info['cle'] = cle_secrete

    format_chiffrage = document_chiffre['format']
    if format_chiffrage == 'mgs4':
        decipher = DecipherMgs4.from_info(clecert, doc_chiffre_info)
    else:
        raise Exception("Format de chiffrage %s non supporte" % format_chiffrage)

    return decipher


def get_decipher_cle_secrete(cle_secrete: bytes, info_dechiffrage):
    format_chiffrage = info_dechiffrage['format']
    if format_chiffrage == 'mgs4':
        try:
            nonce = multibase.decode('m' + info_dechiffrage['nonce'])
        except KeyError:
            # Ancien format
            nonce = multibase.decode(info_dechiffrage['header'])
        decipher = DecipherMgs4(cle_secrete, nonce)
    else:
        raise Exception("Format de chiffrage %s non supporte" % format_chiffrage)

    return decipher


def dechiffrer_reponse(cle: Union[CleCertificat, bytes], message: dict,
                       sender_ed25519_pub: Optional[object] = None) -> dict:
    """
    Dechiffrer un message de reponse chiffre (kind 6/8).

    :param sender_ed25519_pub: Cle publique Ed25519 de l'emetteur du message (verifiee
        au prealable via le validateur de messages). Requise pour les entrees V2
        (verification du keyId). Optionnel pour les wraps legacy V1.
    """
    dechiffrage = message['dechiffrage']
    format_chiffrage = dechiffrage['format']
    if format_chiffrage == 'mgs4':
        if isinstance(cle, CleCertificat):
            decipher = DecipherMgs4.from_info(cle, dechiffrage, sender_ed25519_pub)
        elif isinstance(cle, bytes):
            decipher = DecipherMgs4.from_info_with_key(cle, dechiffrage)
        else:
            raise TypeError('Mayvais type pour la cle')
    else:
        raise Exception("Format de chiffrage %s non supporte" % format_chiffrage)

    output_bytes = multibase.decode('m' + message['contenu'])
    output_bytes = decipher.update(output_bytes)
    output_bytes += decipher.finalize()
    output_bytes = _safe_decompress(output_bytes, 'gzip').decode('utf-8')

    message_dict = json.loads(output_bytes)
    return message_dict
