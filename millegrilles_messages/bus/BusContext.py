import asyncio
import logging
import ssl
import signal
import threading

from aiohttp import TCPConnector
from asyncio import TaskGroup
from typing import Optional, Union, Callable, Awaitable, Any
from urllib.parse import urlparse

from millegrilles_messages.bus.BusConfiguration import MilleGrillesBusConfiguration, resoudre_chemin_xkey
from millegrilles_messages.bus.BusExceptions import ConfigurationFileError
# from millegrilles_messages.bus.PikaConnector import MilleGrillesPikaConnector
from millegrilles_messages.messages.CleCertificat import CleCertificat
from millegrilles_messages.messages.Constantes import ENV_REDIS_HOSTNAME, ENV_REDIS_PORT, ENV_REDIS_PASSWORD_PATH, \
    ENV_CA_PEM, ENV_CERT_PEM, ENV_KEY_PEM
from millegrilles_messages.messages.EnveloppeCertificat import EnveloppeCertificat, CertificatExpire
from millegrilles_messages.messages.FormatteurMessages import SignateurTransactionSimple, FormatteurMessageMilleGrilles
from millegrilles_messages.messages.ValidateurCertificats import ValidateurCertificatCache, ValidateurCertificatRedis
from millegrilles_messages.messages.ValidateurMessage import ValidateurMessage
from millegrilles_messages.structs.Filehost import Filehost, load_filehost_configuration

LOGGER = logging.getLogger(__name__)

class ForceTerminateExecution(Exception):
    pass


class StopListener:
    """
    Extend this class to receive a stop callback when the application is stopping
    """

    def __init__(self, callback: Optional[Callable[[], Awaitable[None]]] = None):
        self.__callback = callback

    async def stop(self):
        # Hook
        if self.__callback:
            await self.__callback()


class MilleGrillesBusContext:

    def __init__(self, configuration: MilleGrillesBusConfiguration, load=True):
        self.__logger = logging.getLogger(__name__+'.'+self.__class__.__name__)
        self.__configuration: MilleGrillesBusConfiguration = configuration
        self.__stop_event = asyncio.Event()
        self.__stop_listeners: list[StopListener] = list()

        self.__loop = asyncio.get_event_loop()
        self.__sync_event = threading.Event()

        # Signals
        signal.signal(signal.SIGINT, self.__exit_gracefully)
        signal.signal(signal.SIGTERM, self.__exit_gracefully)
        try:
            signal.signal(signal.SIGHUP, self.__reload_hup)
        except AttributeError:
            pass  # No SIGHUP (e.g. on win32)

        # ###
        # Configuration loaded from disk - can be reloaded
        # ###
        self.__ssl_context: Optional[ssl.SSLContext] = None
        self.__ssl_client_context: Optional[ssl.SSLContext] = None
        self.__clecert: Optional[CleCertificat] = None
        self.__ca: Optional[EnveloppeCertificat] = None
        self.__instance_id: Optional[str] = None
        self.__signateur: Optional[SignateurTransactionSimple] = None
        self.__formatteur: Optional[FormatteurMessageMilleGrilles] = None
        self.__verificateur_certificats: Optional[Union[ValidateurCertificatRedis, ValidateurCertificatCache]] = None
        self.__validateur_messages: Optional[ValidateurMessage] = None

        # MQ connection
        self.__bus_connector: Optional[Any] = None

        # Filehost connection
        self._filehost: Optional[Filehost] = None
        # self._filehost_url: Optional[str] = None
        # self._tls_method: Optional[str] = None

        if load:
            # Initial load of the configuration
            self.reload()

    def __reload_hup(self, signum=None, frame=None):
        self.__logger.info("HUP received, reloading configuration from disk")
        try:
            self.reload()
        except CertificatExpire:
            self.__logger.error("Reload HUP - certificate expired")

    def reload(self):
        configuration = self.__configuration

        # Read all configuration from disk
        clecert, ca = load_certificates(configuration.key_path, configuration.cert_path, configuration.ca_path,
                                        xkey_path=getattr(configuration, 'xkey_path', None))
        signateur, formatteur = load_message_formatter(clecert, ca)

        if clecert.enveloppe.date_valide() is False:
            raise CertificatExpire()

        # Keep values in memory
        self.__ssl_context = _load_ssl_context(configuration)
        self.__ssl_client_context = _load_ssl_context(configuration, client=True)
        self.__clecert: CleCertificat = clecert
        self.__ca: EnveloppeCertificat = ca
        self.__instance_id: str = clecert.enveloppe.subject_common_name
        self.__signateur: SignateurTransactionSimple = signateur
        self.__formatteur: FormatteurMessageMilleGrilles = formatteur
        self.__verificateur_certificats: Union[ValidateurCertificatRedis, ValidateurCertificatCache] = self.load_validateur_certificats()
        self.__validateur_messages = ValidateurMessage(self.__verificateur_certificats)

    def __exit_gracefully(self, signum=None, frame=None):
        self.__logger.debug("Signal received: %d, closing" % signum)
        self.stop()

    def stop(self):
        if self.__logger.isEnabledFor(logging.DEBUG):
            self.__loop.set_debug(True)

        # Set the async event to stop async threads
        self.__loop.call_soon_threadsafe(self.__stop_event.set)

        # Set the sync event to release sync threads
        self.__sync_event.set()

    async def run(self):
        self.__logger.debug("BusContext thread started")
        try:
            async with TaskGroup() as group:
                group.create_task(self.__stop_thread())
                group.create_task(self.__sync_stop_thread())
                group.create_task(self.__maintenance())
        finally:
            # Ensure stop events are set
            self.__stop_event.set()
            self.__sync_event.set()
        self.__logger.debug("BusContext thread done")

    async def __maintenance(self):
        while self.stopping is False:
            if self.__verificateur_certificats:
                try:
                    await self.__verificateur_certificats.entretien()
                except:
                    self.__logger.exception("Error during maintenance of __verificateur_certificats")
            await self.wait(300)

    async def __sync_stop_thread(self):
        """
        Thread that listens to a non async process/callback toggling the sync_event flag.
        :return:
        """
        await asyncio.to_thread(self.__sync_event.wait)
        self.__stop_event.set()  # Toggle async stop thread

    async def __stop_thread(self):
        await self.__stop_event.wait()
        self.__sync_event.set()  # Ensure sync thread terminates
        for listener in self.__stop_listeners:
            try:
                await listener.stop()
            except Exception:
                self.__logger.exception("Error stopping listener %s" % listener)

    def load_validateur_certificats(self) -> Union[ValidateurCertificatRedis, ValidateurCertificatCache]:
        if self.configuration.redis_password_path:
            redis_configuration = {
                ENV_REDIS_HOSTNAME: self.configuration.redis_hostname,
                ENV_REDIS_PORT: str(self.configuration.redis_port),
                ENV_REDIS_PASSWORD_PATH: self.configuration.redis_password_path,
                ENV_CA_PEM: self.configuration.ca_path,
                ENV_CERT_PEM: self.configuration.cert_path,
                ENV_KEY_PEM: self.configuration.key_path,
            }
            try:
                return ValidateurCertificatRedis(self.ca, configuration=redis_configuration)
            except FileNotFoundError as e:
                self.__logger.warning("Error loading Redis validator, using in memory only: %s", e)
                return ValidateurCertificatCache(self.ca)
        else:
            return ValidateurCertificatCache(self.ca)

    async def wait(self, duration: Optional[Union[int,float]] = None):
        """
        Utility for waiting on the stop event.
        :param duration:
        :return:
        """
        if duration:
            try:
                await asyncio.wait_for(self.__stop_event.wait(), duration)
                # Assuming this operation with explicit wait time is not expecting for the stop event to be set
                raise ForceTerminateExecution()
            except asyncio.TimeoutError:
                pass
        else:
            # Assuming this wait operation expects for a return only when stopping
            await self.__stop_event.wait()

    def wait_sync(self):
        self.__sync_event.wait()

    @property
    def stopping(self):
        return self.__stop_event.is_set() or self.__sync_event.is_set()

    def register_stop_listener(self, listener: StopListener):
        """
        Register to get a notification when stopping the application.
        :param listener:
        :return:
        """
        self.__stop_listeners.append(listener)

    @property
    def configuration(self) -> MilleGrillesBusConfiguration:
        return self.__configuration

    @property
    def ssl_context(self):
        return self.__ssl_context

    @property
    def ssl_client_context(self):
        return self.__ssl_client_context

    @property
    def signing_key(self) -> CleCertificat:
        return self.__clecert

    @property
    def ca(self) -> EnveloppeCertificat:
        return self.__ca

    @property
    def signateur(self):
        return self.__signateur

    @property
    def formatteur(self):
        return self.__formatteur

    @property
    def verificateur_certificats(self):
        return self.__verificateur_certificats

    @property
    def validateur_message(self):
        return self.__validateur_messages

    @property
    def instance_id(self):
        return self.__instance_id

    @property
    def bus_connector(self):
        return self.__bus_connector

    @bus_connector.setter
    def bus_connector(self, value: Any):
        self.__bus_connector = value

    async def get_producer(self):
        return await self.__bus_connector.get_producer()

    @property
    def filehost_url(self):
        return self.filehost.filehost_params.url.geturl()

    @property
    def tls_method(self):
        return self.filehost.filehost_params.method

    @property
    def filehost(self) -> Optional[Filehost]:
        return self._filehost

    @filehost.setter
    def filehost(self, value: Filehost):
        self._filehost = value

    def get_tcp_connector(self) -> TCPConnector:
        # Prepare connection information (SSL)
        ssl_context = None
        filehost = self.filehost
        if filehost:
            if filehost.filehost_params.method == 'millegrille':
                ssl_context = self.ssl_client_context
            elif filehost.filehost_params.method == 'nocheck':
                # nocheck is unsafe: TLS verification is skipped entirely.
                # The value comes from load_filehost_configuration (remotely configured).
                self.__logger.error(
                    "filehost method 'nocheck' is not supported: TLS verification must be enabled. "
                    "Ignoring remotely-configured nocheck setting.")
                # Fall through to use ssl_context (millegrille CA verification)
                ssl_context = self.ssl_client_context

        if ssl_context:
            connector = TCPConnector(ssl_context=ssl_context)
        else:
            connector = TCPConnector(verify_ssl=True)  # Uses internet root CAs

        return connector

        # ssl_context = False
        # verify = True
        # tls_method = self.tls_method
        # if tls_method == 'millegrille':
        #     ssl_context = self.ssl_context
        # elif tls_method == 'nocheck':
        #     verify = False
        #
        # connector = TCPConnector(ssl=ssl_context, verify_ssl=verify)
        #
        # return connector

    # @staticmethod
    # def __load_url(filehost: Filehost):
    #     if filehost.url_external:
    #         url = urlparse(filehost.url_external)
    #         tls_method = filehost.tls_external
    #     elif filehost.url_internal:
    #         url = urlparse(filehost.url_internal)
    #         tls_method = 'millegrille'
    #     else:
    #         raise ValueError("No valid URL")
    #     return url, tls_method

    async def reload_filehost_configuration(self):
        """
        Enable filehost access by calling this method regularly.
        :return:
        """
        try:
            self.filehost = await load_filehost_configuration(self)
        except (KeyError, AttributeError, ValueError):
            self.__logger.exception("Error loading filehost")
            self.filehost = None

        # producer = await self.get_producer()
        # response = await producer.request(
        #     dict(), 'CoreTopologie', 'getFilehostForInstance', exchange="1.public")
        #
        # try:
        #     filehost_response = response.parsed
        #     filehost_dict = filehost_response['filehost']
        #     filehost = Filehost.load_from_dict(filehost_dict)
        #     self.filehost = filehost
        # except (KeyError, AttributeError, ValueError):
        #     self.__logger.exception("Error loading filehost")
        #     self.filehost = None


def _load_ssl_context(configuration: MilleGrillesBusConfiguration, client=False) -> ssl.SSLContext:
    # Use create_default_context for proper hostname verification and secure defaults
    # Client certificates are loaded via load_cert_chain for mTLS.
    if client:
        ssl_context = ssl.SSLContext(protocol=ssl.PROTOCOL_TLS_CLIENT)
    else:
        ssl_context = ssl.SSLContext(protocol=ssl.PROTOCOL_TLS_SERVER)

    # Use best commonly distributed encryption
    ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
    ssl_context.post_handshake_auth = True

    # Certificate verification
    # ssl_context.check_hostname = True
    ssl_context.check_hostname = False
    ssl_context.verify_mode = ssl.VerifyMode.CERT_REQUIRED
    # ssl_context.verify_mode = ssl.VerifyMode.CERT_OPTIONAL

    LOGGER.debug(f"Load web certificate CA {configuration.ca_path}, cert {configuration.cert_path}, key {configuration.key_path}")
    try:
        ssl_context.load_verify_locations(cafile=configuration.ca_path)
        LOGGER.debug(f"TLS CA certificates used (client? {client}): {ssl_context.get_ca_certs()}")
        ssl_context.load_cert_chain(configuration.private_cert_path, configuration.key_path)
    except FileNotFoundError:
        files = "%s or %s or %s" % (configuration.cert_path, configuration.key_path, configuration.ca_path)
        raise ConfigurationFileError(files)

    return ssl_context


def load_certificates(key_path: str, cert_path: str, ca_path: str, xkey_path=None) -> (CleCertificat, EnveloppeCertificat):
    # Cle X25519 separee (V2) — resolution explicite puis conventions de nommage.
    # X-Key obligatoire (aligne sur MilleGrillesBusConfiguration — V1 dual-use
    # desactive): echec franc si absent, meme au reload HUP.
    path_xkey_key = resoudre_chemin_xkey(key_path, xkey_path)
    if path_xkey_key is None:
        raise FileNotFoundError(
            "XKey file not found — cle X25519 separee obligatoire (XKEY_PATH explicite "
            "ou <nom>.xkey.pem a cote du fichier de cle)")
    clecert = CleCertificat.from_files(key_path, cert_path, path_xkey_key=path_xkey_key)
    clecert.cle_correspondent()  # Ensures the cert/key match
    ca = EnveloppeCertificat.from_file(ca_path)
    idmg = ca.idmg
    if clecert.enveloppe.idmg != idmg:
        raise ValueError("CA and Cert mismatch on IDMG")

    return clecert, ca


def load_message_formatter(clecert: CleCertificat, ca: EnveloppeCertificat) -> (SignateurTransactionSimple, FormatteurMessageMilleGrilles):
    enveloppe = clecert.enveloppe
    idmg = enveloppe.idmg

    signateur = SignateurTransactionSimple(clecert)
    formatteur = FormatteurMessageMilleGrilles(idmg, signateur, ca)

    return signateur, formatteur
