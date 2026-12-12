import logging

import multibase

from typing import Optional, Union
from cryptography.hazmat.primitives.asymmetric import ed25519

from millegrilles_messages.messages.Hachage import hacher_to_digest
from millegrilles_messages.messages.EnveloppeCertificat import EnveloppeCertificat
from millegrilles_messages.messages.Ed25519Utils import chiffrer_cle_ed25519
from millegrilles_messages.messages.cle_entree import TAILLE_CLE_SECRETE
from millegrilles_messages.messages.FormatteurMessages import preparer_message_bytes

LOGGER = logging.getLogger(__name__)

# D-026/D-027 — le wrap legacy V1 dual-use (Ed25519 -> X25519 derivee) est
# DESACTIVE cote emetteur, aligne sur Rust chiffrage_cles.rs::chiffrer_cles_v2
# (commit a94b9c6): un destinataire sans extension X-Key (OID 1.2.3.4.7) fait
# desormais echouer le chiffrage au lieu de retomber silencieusement sur le
# blob Ed->X. Le code legacy est conserve (pas supprime) — remettre ce drapeau
# a True pour restaurer le fallback V1 (rollback / tests d'integration).
# NOTE: ceci ne touche que l'EMETTEUR; le recepteur conserve la lecture legacy
# (Mgs4.DecipherMgs4.from_info: clesV2 prioritaire puis cles/cle) pour les
# anciens messages.
V1_DUAL_USE_ACTIVE = False


class ParametresChiffrage:

    def __init__(self):
        pass

    def get_chiffreur(self):
        pass

    def generer(self, format_chiffrage: Optional[str]):
        """
        Genere des nouveaux parametres de chiffrage
        @param format_chiffrage: Format de chiffrage, e.g. mgs4
        :return:
        """
        if format_chiffrage is not None and format_chiffrage not in ['mgs4']:
            raise ValueError('format de chiffrage non supporte')

        pass


def _entree_v2_ou_none(enveloppe: EnveloppeCertificat, cle_secrete: bytes,
                       sender_ed25519_privee: Optional[ed25519.Ed25519PrivateKey],
                       domaines: Optional[list]) -> Optional[dict]:
    """
    Tenter de produire une entree V2 canonique (cle_entree.py) pour un destinataire.

    Aligne sur le dispatch Rust `chiffrer_cles_v2` (D-027) avec selection
    automatique d'apres les extensions du certificat (docs/key_handling.md §3.7):
    - X-Key (OID 1.2.3.4.7): X25519, X448, P-384 ou P-521 → entree V2 classique.
    - X-PQC-Key (OID 1.2.3.4.8) presente → entree hybride (ECDH + ML-KEM).
    - Certificat sans extension (pre-V2), cle secrete de taille inattendue ou
      pas de cle de signature emetteur → None (wrap legacy).
    """
    if sender_ed25519_privee is None or domaines is None:
        return None
    if len(cle_secrete) != TAILLE_CLE_SECRETE:
        return None
    try:
        plan = enveloppe.get_plan_chiffrage()  # ValueError si pas de X-Key (D-029)
    except ValueError:
        return None  # Certificat pre-V2 (pas d'extension X-Key) — wrap legacy (D-026)

    from millegrilles_messages.messages.cle_entree import (
        MlkemIndisponibleError, chiffrer_cle_secrete_v2_depuis_plan,
    )
    try:
        return chiffrer_cle_secrete_v2_depuis_plan(
            cle_secrete, plan, sender_ed25519_privee, domaines)
    except MlkemIndisponibleError as e:
        # Exception approuvee (2026-12-11): PQC indisponible → repli
        # classique-seul avec avertissement. Jamais de repli au dechiffrement.
        LOGGER.warning(
            "_entree_v2_ou_none: PQC indisponible (%s) — repli classique-seul (%s) pour %s",
            e, plan.algo_classique, enveloppe.fingerprint)
        plan = enveloppe.get_plan_chiffrage(hybride=False)
        return chiffrer_cle_secrete_v2_depuis_plan(
            cle_secrete, plan, sender_ed25519_privee, domaines)


def generer_info_chiffrage(cle_secrete: bytes, iv: Optional[bytes], tag: Optional[bytes], header: Optional[bytes],
                           hachage: Optional[Union[bytes, str]],
                           enveloppes: Optional[list[EnveloppeCertificat]] = None,
                           sender_ed25519_privee: Optional[ed25519.Ed25519PrivateKey] = None,
                           domaines: Optional[list] = None):
    """
    Generer les parametres de chiffrage (info dechiffrage) pour une liste de destinataires.

    Les destinataires dont le certificat porte l'extension X-Key (X25519) recoivent une
    entree V2 canonique dans la map `clesV2` (discriminateur de provenance, structfix §3.1);
    les autres (pre-V2, X448) conservent le wrap legacy dans la map `cles`.
    """

    if enveloppes is None or len(enveloppes) == 0:
        raise ValueError("Aucuns certificats fournis")

    if iv is not None:
        iv_str = multibase.encode('base64', iv).decode('utf-8')[1:]
    else:
        iv_str = None
    if tag is not None:
        tag_str = multibase.encode('base64', tag).decode('utf-8')[1:]
    else:
        tag_str = None
    if header is not None:
        header_str = multibase.encode('base64', header).decode('utf-8')[1:]
    else:
        header_str = None

    cle = None

    if hachage is not None:
        if isinstance(hachage, bytes):
            hachage = multibase.encode('base64', hachage).decode('utf-8')[1:]
        elif isinstance(hachage, str):
            pass
        else:
            raise TypeError('hachage type invalide (doit etre bytes ou str)')
    else:
        hachage = None

    cles = dict()
    cles_v2 = dict()
    partition = None

    try:
        for enveloppe in enveloppes:
            fingerprint = enveloppe.fingerprint

            entree_v2 = _entree_v2_ou_none(enveloppe, cle_secrete, sender_ed25519_privee, domaines)
            if entree_v2 is not None:
                # Entree V2 structuree (clesV2 map) — pas de blob legacy.
                cles_v2[fingerprint] = entree_v2
            else:
                if not V1_DUAL_USE_ACTIVE:
                    # V1 dual-use desactive (D-026/D-027) — echec franc au lieu du
                    # wrap Ed->X silent (aligne Rust chiffrer_cles_v2 a94b9c6).
                    raise ValueError(
                        "Missing X-Key from certificate — V1 dual-use desactive: "
                        "destinataire sans extension X-Key (OID 1.2.3.4.7, X25519) ou cle "
                        "de signature emetteur absente; entree V2 impossible. "
                        "Voir ChiffrageUtils.V1_DUAL_USE_ACTIVE pour restaurer le fallback V1.")
                cle_asym, _ = chiffrage_asymmetrique(enveloppe, cle_secrete)
                cles[fingerprint] = cle_asym

                if enveloppe.is_root_ca is True:
                    if cle is None:
                        cle = cle_asym
                    # Note: Do NOT overwrite cles[fingerprint] with cle/public_peer
                    # The encrypted key must remain in cles[fingerprint]

            # Selectionner une partition au hasard (si plus d'une cle de maitre des cles)
            if enveloppe.is_root_ca is not True:
                partition = fingerprint
    except TypeError:
        pass  # Aucunes enveloppes

    info = dict()

    if len(cles_v2) > 0:
        info['clesV2'] = cles_v2

    if len(cles) > 0:
        info['cles'] = cles

    if iv_str is not None:
        info['iv'] = iv_str

    if tag_str is not None:
        info['tag'] = tag_str

    if header_str is not None:
        info['header'] = header_str

    if cle is not None:
        info['cle'] = cle

    if partition is not None:
        info['partition'] = partition

    if hachage is not None:
        info['hachage_bytes'] = hachage

    return info


def chiffrage_asymmetrique(enveloppe: EnveloppeCertificat, cle_secrete):
    cle_asym = chiffrer_cle_ed25519(enveloppe, cle_secrete)
    fingerprint = enveloppe.fingerprint
    return cle_asym, fingerprint


def generer_signature_identite_cle(password: bytes, domaine: str, identificateurs_document: dict, hachage_bytes: str) -> str:
    hachage_cle = hacher_to_digest(password, hashing_code='blake2s-256')
    identite_cle = {
        'domaine': domaine,
        'identificateurs_document': identificateurs_document,
        'hachage_bytes': hachage_bytes
    }
    identite_bytes = preparer_message_bytes(identite_cle)
    hachage_identite = hacher_to_digest(identite_bytes, hashing_code='blake2b-512')

    VERSION_SIGNATURE = 0x2

    private_key = ed25519.Ed25519PrivateKey.from_private_bytes(hachage_cle)
    signature = private_key.sign(hachage_identite)
    signature = list(signature)
    signature.insert(0, VERSION_SIGNATURE)
    signature = bytes(signature)
    signature = multibase.encode('base64', signature).decode('utf-8')[1:]

    return signature

# async function genererSignatureIdentiteCle(password, domaine, identificateurs_document, hachage_bytes) {
#   // Creer l'identitie de cle (permet de determiner qui a le droit de recevoir un dechiffrage)
#   // Signer l'identitie avec la cle secrete - prouve que l'emetteur a la cle secrete
#   const identiteCle = { domaine, identificateurs_document, hachage_bytes }
#   // if(userId) identiteCle.user_id = userId
#
#   const hachageCle = await hacher(password, {encoding: 'bytes', hashingCode: 'blake2s-256'})
#   const cleEd25519 = ed25519.generateKeyPair({seed: hachageCle})
#   const signateur = new SignateurMessageEd25519(cleEd25519.privateKey)
#   await signateur.ready
#   const signatureIdentiteCle = await signateur.signer(identiteCle)
#
#   return signatureIdentiteCle
# }