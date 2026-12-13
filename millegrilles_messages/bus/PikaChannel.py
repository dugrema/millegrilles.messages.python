import asyncio
import datetime
import logging
from asyncio import TaskGroup

from typing import Optional

from pika.channel import Channel
from pika.frame import Method
from pika.spec import BasicProperties, Basic

from millegrilles_messages.bus.BusContext import MilleGrillesBusContext
from millegrilles_messages.bus.PikaBusConnection import MilleGrillesPikaBusConnection
from millegrilles_messages.bus.PikaQueue import MilleGrillesPikaQueueConsumer, RoutingKey


class ConnectionProvider:

    def __init__(self):
        pass

    @property
    def connection(self) -> MilleGrillesPikaBusConnection:
        raise NotImplementedError()


class MilleGrillesPikaChannel:

    def __init__(self, context: MilleGrillesBusContext, prefetch_count=1):
        self.__logger = logging.getLogger(__name__+'.'+self.__class__.__name__)
        self.__context = context
        self.__prefetch_count = prefetch_count

        self.__connector: Optional[ConnectionProvider] = None

        self.__channel: Optional[Channel] = None
        self.__queues: list[MilleGrillesPikaQueueConsumer] = list()

        self.__q_change_event = asyncio.Event()
        self.__running = False
        self.__task_group: Optional[TaskGroup] = None

        # Fermé proprement via close() (ex. changement de runlevel) - la boucle run() doit se terminer
        self.__event_closed = asyncio.Event()

        self.ready = asyncio.Event()
        self.__waiting_send: dict[int, dict] = dict()
        self.__publish_count = 1
        self.__last_delivery = 0

        self.__loop = asyncio.get_event_loop()

    def setup(self, connector: ConnectionProvider):
        self.__connector = connector

    def on_delivery_confirmation(self, frame: Method):
        delivery_tag = frame.method.delivery_tag
        last_delivery = self.__last_delivery
        self.__last_delivery = delivery_tag

        is_ok = isinstance(frame.method, Basic.Ack)

        for no in range(last_delivery+1, delivery_tag+1):
            try:
                item = self.__waiting_send[no]
            except KeyError:
                continue

            try:
                item['ok'] = is_ok
                self.__loop.call_soon_threadsafe(item['event'].set)
            except:
                self.__logger.exception("Error processing delivery tag")

    async def run(self):
        self.__logger.info("Channel thread starting")
        self.__running = True
        self.__event_closed.clear()
        try:
            async with TaskGroup() as group:
                self.__task_group = group
                group.create_task(self.__stop_thread())
                # Les tâches des files de messages sont ajoutées dynamiquement au
                # groupe par start_consuming()/add_queue() et se terminent quand
                # close() dépose None dans leur file.
        finally:
            self.__task_group = None
            self.__running = False

        self.__logger.info("Channel thread closed")

    async def __stop_thread(self):
        """
        Attend l'arrêt de l'application ou la fermeture du canal (close()) - premier
        survient. Lorsque l'application s'arrête, les files sont fermées pour
        débloquer leurs tâches de consommation (run()).
        """
        stop_task = asyncio.ensure_future(self.__context.wait())
        closed_task = asyncio.ensure_future(self.__event_closed.wait())
        app_stopping = False
        try:
            await asyncio.wait([stop_task, closed_task], return_when=asyncio.FIRST_COMPLETED)
            app_stopping = stop_task.done() and not stop_task.cancelled() and stop_task.exception() is None
        finally:
            for task in (stop_task, closed_task):
                if not task.done():
                    task.cancel()
        if app_stopping:
            for q in list(self.__queues):
                try:
                    await q.close()
                except Exception:
                    self.__logger.info("Error closing queue during application stop: %s" % q)
        self.__q_change_event.set()

    def add_queue(self, queue: MilleGrillesPikaQueueConsumer):
        queue.setup(self.__prefetch_count)
        self.__queues.append(queue)
        if self.ready.is_set() is True:
            # Start running immediately
            self.__task_group.create_task(queue.run())

    async def add_queue_consume(self, queue: MilleGrillesPikaQueueConsumer):
        """
        Add queue and start consuming immediately
        :param queue:
        :return:
        """
        await self.ready.wait()
        self.add_queue(queue)
        await self.create_q(queue)
        await queue.start_consuming(self.__channel)
        self.__task_group.create_task(queue.run())

    async def remove_queue(self, queue: MilleGrillesPikaQueueConsumer):
        await queue.close()
        self.__queues.remove(queue)
        # self.__q_change_event.set()

    async def start_consuming(self):
        # Connect new channel
        if self.ready.is_set():
            raise PikaChannelAlreadyConsumingException()

        self.__channel = await self.__connector.connection.open_channel()
        self.__publish_count = 1
        self.__channel.add_on_close_callback(self.on_close)
        self.__channel.confirm_delivery(ack_nack_callback=self.on_delivery_confirmation)
        await self.set_qos()
        try:
            for q in self.__queues:
                await self.create_q(q)
                self.__task_group.create_task(q.run())
                await q.start_consuming(self.__channel)
        except AttributeError:
            self.__logger.exception("Error in start_consuming, aborting")
            return
        self.ready.set()

    def on_close(self, channel: Channel, reason: str):
        self.__channel = None
        self.__logger.debug("Channel %s closing" % channel)
        if self.ready.is_set() is True:
            # This is an error, try to force shutdown
            self.__context.stop()
            self.__loop.call_soon_threadsafe(self.__q_change_event.set)

    async def stop_consuming(self):
        self.ready.clear()
        for q in self.__queues:
            try:
                await q.stop_consuming()
            except Exception as e:
                self.__logger.info("Error stop_consuming: %s" % e)
        if self.__channel:
            self.__channel.close()
        self.__channel = None
        self.__q_change_event.set()

    async def close(self):
        await self.stop_consuming()
        for q in self.__queues:
            await q.close()
        # Réveille la boucle run() pour qu'elle se termine (ex. changement de runlevel)
        self.__event_closed.set()

    async def set_qos(self):
        event = asyncio.Event()
        def qos_callback(method: Method):
            self.__loop.call_soon_threadsafe(event.set)
        self.__channel.basic_qos(prefetch_count=self.__prefetch_count, callback=qos_callback)
        await asyncio.wait_for(event.wait(), 3)

    async def create_q(self, q: MilleGrillesPikaQueueConsumer):
        event = asyncio.Event()
        name = q.name or ''
        def queue_declare_callback(frame: Method):
            q.auto_name = frame.method.queue
            self.__loop.call_soon_threadsafe(event.set)
        self.__channel.queue_declare(name, durable=q.durable, exclusive=q.exclusive,
                                     auto_delete=q.auto_delete, arguments=q.arguments,
                                     callback=queue_declare_callback)
        await asyncio.wait_for(event.wait(), 5)

        for rk in q.routing_keys:
            await q.bind_routing_key(rk, self.__channel)

    # async def bind_routing_key(self, q: MilleGrillesPikaQueueConsumer, rk: RoutingKey):
    #     name = q.auto_name
    #
    #     event = asyncio.Event()
    #     def bind_callback(method: Method):
    #         self.__loop.call_soon_threadsafe(event.set)
    #
    #     self.__channel.queue_bind(name, rk.exchange, rk.routing_key, callback=bind_callback)
    #     await asyncio.wait_for(event.wait(), 5)

    async def publish(self, exchanges: Optional[list], routing_key: str, content: bytes, properties: Optional[BasicProperties] = None):
        if exchanges is not None:
            for exchange in exchanges:
                await self.__publish(exchange, routing_key, content, properties)
        else:
            await self.__publish('', routing_key, content, properties)

    async def __publish(self, exchange: str, routing_key: str, content: bytes, properties: Optional[BasicProperties] = None):
        event = asyncio.Event()
        item_no = self.__publish_count
        self.__publish_count += 1
        wait_dict = {'event': event, 'created': datetime.datetime.now(), 'no': item_no}
        try:
            self.__waiting_send[item_no] = wait_dict
            self.__channel.basic_publish(exchange=exchange, routing_key=routing_key, body=content,
                                         properties=properties, mandatory=True)

            # Wait for send confirmation
            if len(content) > 1_000_000:  # Very large message, give ample time to transfer
                wait_time = 30
            elif len(content) > 256_000:  # Large message
                wait_time = 10
            else:
                wait_time = 5
            await asyncio.wait_for(event.wait(), wait_time)
        finally:
            # Cleanup
            del self.__waiting_send[item_no]

        if wait_dict.get('ok') is not True:
            raise Exception("NACK on send")


class PikaChannelAlreadyConsumingException(Exception):
    pass