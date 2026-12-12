import os
import logging
import pathlib
from typing import Optional, Union

from cryptography.x509 import ExtensionNotFound

from millegrilles_messages.messages.CleCertificat import CleCertificat
from millegrilles_messages.messages.Constantes import ENV_REDIS_HOSTNAME, ENV_REDIS_PASSWORD_PATH, ENV_REDIS_PORT, \
    ENV_REDIS_USERNAME, ENV_DEV
from millegrilles_messages.messages.EnveloppeCertificat import EnveloppeCertificat

ENV_CERT_PATH = 'CERT_PATH'
ENV_KEY_PATH = 'KEY_PATH'
ENV_CA_PATH = 'CA_PATH'
ENV_XKEY_PATH = 'XKEY_PATH'
ENV_PQCKEY_PATH = 'PQCKEY_PATH'
ENV_MQ_HOSTNAME = 'MQ_HOSTNAME'
ENV_MQ_PORT = 'MQ_PORT'
ENV_MTLS_PORT = 'MTLS_PORT'

# DEFAULT_CERT="/run/secrets/cert.pem"
DEFAULT_KEY="/run/secrets/key.pem"
DEFAULT_XKEY="/run/secrets/xkey.pem"
DEFAULT_CA="/run/secrets/ca.pem"
DEFAULT_MQ_HOSTNAME="mq"
DEFAULT_MQ_PORT=5673
DEFAULT_REDIS_HOSTNAME="redis"
DEFAULT_REDIS_USERNAME="client_nodejs"
DEFAULT_REDIS_PORT=6379
DEFAULT_REDIS_PASSWORD_PATH='/run/secrets/redis.txt'
DEFAULT_MTLS_PORT=444

# Convention de montage docker pour la cle X25519 separee (cles V2, OID 1.2.3.4.7)
DOCKER_XKEY_PATH = pathlib.Path('/run/secrets/xkey.pem')
# Convention de montage docker pour la cle privee ML-KEM (entrees hybrides, OID 1.2.3.4.8)
DOCKER_PQCKEY_PATH = pathlib.Path('/run/secrets/mlkem.pem')


LOGGER = logging.getLogger(__name__)


def resoudre_chemin_xkey(key_path: Optional[Union[str, pathlib.Path]],
                           xkey_path: Optional[Union[str, pathlib.Path]] = None) -> Optional[pathlib.Path]:
    """
    Resoudre le chemin de la cle privee X25519 separee (architecture V2 cles).

    Ordre de resolution:
    1. `xkey_path` explicite (ex: variable d'environnement XKEY_PATH) s'il existe.
    2. Convention stem: cote du fichier de cle — combined (name.pem) -> name.xkey.pem,
       split (name.key.pem) -> name.xkey.pem.
    3. Montage docker standard /run/secrets/xkey.pem s'il existe.

    Retourne None si aucune cle separee n'est trouvee (certificat legacy — cle
    derivee d'Ed25519, wrap V1 uniquement).
    """
    if xkey_path:
        p = pathlib.Path(xkey_path)
        if p.exists():
            return p

    if key_path:
        key_path = pathlib.Path(key_path)
        key_stem = key_path.stem  # e.g., 'manager' from 'manager.pem' or 'manager.key' from 'manager.key.pem'
        # For split files (name.key.pem), the stem is 'name.key', we want 'name.xkey.pem'
        if key_stem.endswith('.key'):
            base_name = key_stem[:-4]  # Remove '.key'
        else:
            base_name = key_stem
        xkey_candidate = key_path.parent / f"{base_name}.xkey.pem"
        if xkey_candidate.exists():
            return xkey_candidate

    if DOCKER_XKEY_PATH.exists():
        return DOCKER_XKEY_PATH

    return None


def resoudre_chemin_pqckey(key_path: Optional[Union[str, pathlib.Path]],
                          pqckey_path: Optional[Union[str, pathlib.Path]] = None) -> Optional[pathlib.Path]:
    """
    Resoudre le chemin de la cle privee ML-KEM (entrees hybrides V2, OID 1.2.3.4.8).

    Ordre de resolution (miroir de `resoudre_chemin_xkey`):
    1. `pqckey_path` explicite (ex: variable d'environnement PQCKEY_PATH) s'il existe.
    2. Convention stem: cote du fichier de cle — name.pem -> name.mlkem.pem.
    3. Montage docker standard /run/secrets/mlkem.pem s'il existe.

    Retourne None si aucune cle ML-KEM n'est trouvee (le dechiffrement des
    entrees hybrides sera alors impossible — echec franc a la reception).
    """
    if pqckey_path:
        p = pathlib.Path(pqckey_path)
        if p.exists():
            return p

    if key_path:
        key_path = pathlib.Path(key_path)
        key_stem = key_path.stem  # e.g., 'manager' from 'manager.pem' or 'manager.key' from 'manager.key.pem'
        if key_stem.endswith('.key'):
            base_name = key_stem[:-4]
        else:
            base_name = key_stem
        pqckey_candidate = key_path.parent / f"{base_name}.mlkem.pem"
        if pqckey_candidate.exists():
            return pqckey_candidate

    if DOCKER_PQCKEY_PATH.exists():
        return DOCKER_PQCKEY_PATH

    return None


class MilleGrillesBusConfiguration:

    def __init__(self):
        self.__cert_path: Optional[pathlib.Path] = None
        self.key_path: pathlib.Path = pathlib.Path(DEFAULT_KEY)             # Can be combined key/cert
        self.ca_path: pathlib.Path = pathlib.Path(DEFAULT_CA)
        self.xkey_path: Optional[pathlib.Path] = pathlib.Path(DEFAULT_XKEY)                       # Cle X25519 separee (V2)
        self.pqckey_path: Optional[pathlib.Path] = None                                            # Cle privee ML-KEM (hybrides, optionnelle)
        self.mq_hostname = DEFAULT_MQ_HOSTNAME
        self.mq_port = DEFAULT_MQ_PORT
        self.mtls_port = DEFAULT_MTLS_PORT
        self.redis_hostname = DEFAULT_REDIS_HOSTNAME
        self.redis_port = DEFAULT_REDIS_PORT
        self.redis_username = DEFAULT_REDIS_USERNAME
        self.redis_password_path = DEFAULT_REDIS_PASSWORD_PATH
        self.__signing_key: Optional[CleCertificat] = None
        self.__ca: Optional[EnveloppeCertificat] = None
        self.dev = False

    @staticmethod
    def __load_path(val: Optional[Union[str, pathlib.Path]]):
        return pathlib.Path(val) if val else None

    def parse_config(self):
        self.__cert_path = MilleGrillesBusConfiguration.__load_path(os.environ.get(ENV_CERT_PATH) or self.cert_path)
        self.key_path = MilleGrillesBusConfiguration.__load_path(os.environ.get(ENV_KEY_PATH)) or self.key_path
        self.ca_path = MilleGrillesBusConfiguration.__load_path(os.environ.get(ENV_CA_PATH)) or self.ca_path
        self.xkey_path = MilleGrillesBusConfiguration.__load_path(os.environ.get(ENV_XKEY_PATH)) or self.xkey_path
        pqckey_env = MilleGrillesBusConfiguration.__load_path(os.environ.get(ENV_PQCKEY_PATH))
        self.pqckey_path = pqckey_env or self.pqckey_path or resoudre_chemin_pqckey(self.key_path)
        self.mq_hostname = os.environ.get(ENV_MQ_HOSTNAME) or self.mq_hostname
        self.redis_hostname = os.environ.get(ENV_REDIS_HOSTNAME) or self.redis_hostname
        self.redis_username = os.environ.get(ENV_REDIS_USERNAME) or self.redis_username
        self.redis_password_path = os.environ.get(ENV_REDIS_PASSWORD_PATH) or self.redis_password_path
        self.dev = True if os.environ.get(ENV_DEV) else False

        mq_port = os.environ.get(ENV_MQ_PORT)
        if mq_port:
            self.mq_port = int(mq_port)

        redis_port = os.environ.get(ENV_REDIS_PORT)
        if redis_port:
            self.redis_port = int(redis_port)

        mtls_port = os.environ.get(ENV_MTLS_PORT)
        if mtls_port:
            self.mtls_port = int(mtls_port)

    @staticmethod
    def load():
        config = MilleGrillesBusConfiguration()
        config.parse_config()
        config.reload(fail_fast=True)

        return config

    def reload(self, fail_fast=False):
        # Attempt to load certificates
        try:
            self.__load_certificates(self.key_path, self.cert_path, self.ca_path)
        except FileNotFoundError as e:
            if not fail_fast:
                LOGGER.warning("Error loading certificate files (signing key, CA)")
            else:
                raise e

    def __load_certificates(self, key_path: pathlib.Path, cert_path: Optional[pathlib.Path], ca_path: pathlib.Path):
        """

        :param key_path: Key file, may include cert chain
        :param cert_path: Optional - when None certificate must be included in key file
        :param ca_path: CA file
        :return:
        """
        # Cle X25519 separee (V2)
        if not self.xkey_path or not os.path.exists(self.xkey_path) or not os.path.isfile(self.xkey_path):
            raise FileNotFoundError(f"XKey file not found at path {self.xkey_path}")

        clecert = CleCertificat.from_files(key_path, cert_path, path_xkey_key=self.xkey_path,
                                           path_pqckey_key=self.pqckey_path)
        clecert.cle_correspondent()  # Ensures the cert/key match
        ca = EnveloppeCertificat.from_file(ca_path)
        idmg = ca.idmg
        if clecert.enveloppe.idmg != idmg:
            raise ValueError("CA and Cert mismatch on IDMG")

        self.__signing_key = clecert
        self.__ca = ca

    @property
    def signing_key(self) -> Optional[CleCertificat]:
        return self.__signing_key

    @property
    def ca(self) -> Optional[EnveloppeCertificat]:
        return self.__ca

    @property
    def instance_id(self) -> Optional[str]:
        if self.__signing_key:
            return self.__signing_key.enveloppe.subject_common_name
        return None

    @property
    def securite(self) -> Optional[str]:
        if self.__signing_key:
            try:
                return self.__signing_key.enveloppe.get_exchanges[0]
            except (TypeError, ValueError, IndexError, ExtensionNotFound):
                pass
        return None

    @property
    def idmg(self) -> Optional[str]:
        if self.__signing_key:
            return self.__signing_key.enveloppe.idmg
        return None

    @property
    def cert_path(self) -> Optional[pathlib.Path]:
        return self.__cert_path

    @property
    def private_cert_path(self) -> pathlib.Path:
        """
        The certificate chain can be included in the key file. This file must not be exported/copied.
        :return:
        """
        return self.__cert_path if self.__cert_path else self.key_path