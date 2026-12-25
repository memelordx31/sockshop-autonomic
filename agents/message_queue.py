"""Thin RabbitMQ wrapper used as the inter-agent message bus.
"""
from __future__ import annotations

import json
import logging
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Optional

import pika
import pika.exceptions

from config.settings import (
    MANAGER_INBOX,
    RABBITMQ_HOST,
    RABBITMQ_PASSWORD,
    RABBITMQ_PORT,
    RABBITMQ_USER,
)

log = logging.getLogger(__name__)


_AMQP_TRANSIENT = (
    pika.exceptions.AMQPConnectionError,
    pika.exceptions.StreamLostError,
    pika.exceptions.ConnectionClosed,
    pika.exceptions.ChannelClosed,
    pika.exceptions.ChannelClosedByBroker,
    ConnectionResetError,
)


class MessageBroker:

    def __init__(self,
                 host: str = RABBITMQ_HOST,
                 port: int = RABBITMQ_PORT,
                 user: str = RABBITMQ_USER,
                 password: str = RABBITMQ_PASSWORD) -> None:
        self.params = pika.ConnectionParameters(
            host=host,
            port=port,
            credentials=pika.PlainCredentials(user, password),
            # NtS: Stop toggling heartbeat it will cause the test suite to get hung
            heartbeat=0,
            blocked_connection_timeout=15,
        )
        self._conn: Optional[pika.BlockingConnection] = None

    # ------------------------------------------------------------------
    @contextmanager
    def channel(self) -> Iterator[pika.adapters.blocking_connection.BlockingChannel]:

        ch = None
        for attempt in range(2):
            if self._conn is None or self._conn.is_closed:
                self._conn = pika.BlockingConnection(self.params)
            try:
                ch = self._conn.channel()
                break
            except _AMQP_TRANSIENT as e:
                log.warning("AMQP channel open failed (attempt %d): %s",
                            attempt + 1, e)
                self._conn = None    # force fresh reconnect on next iteration

        if ch is None:
            raise RuntimeError("Could not open AMQP channel after retry")

        try:
            yield ch
        finally:
            try:
                ch.close()
            except Exception:       
                pass

    def declare(self, queue: str) -> None:
        # Private reply queues delete themselves once idle, so a reply that
        # arrives after the manager gave up does not pile up.
        args = ({"x-expires": 15 * 60 * 1000}
                if queue.startswith(MANAGER_INBOX + ".") else None)
        with self.channel() as ch:
            ch.queue_declare(queue=queue, durable=True, arguments=args)

    def purge(self, queue: str) -> None:
        self.declare(queue)
        with self.channel() as ch:
            ch.queue_purge(queue)

    def publish(self, queue: str, payload: Dict[str, Any]) -> None:

        body = json.dumps(payload).encode("utf-8")
        props = pika.BasicProperties(delivery_mode=2)
        last_exc: Optional[BaseException] = None
        for attempt in range(3):
            try:
                self.declare(queue)
                with self.channel() as ch:
                    ch.basic_publish(
                        exchange="",
                        routing_key=queue,
                        body=body,
                        properties=props,
                    )
                return
            except _AMQP_TRANSIENT as e:
                last_exc = e
                log.warning("AMQP publish failed (attempt %d/3): %s",
                            attempt + 1, e)
                self._conn = None
                time.sleep(0.5 * (attempt + 1))
        raise RuntimeError(
            f"AMQP publish to {queue!r} failed after 3 attempts"
        ) from last_exc

    def consume_one(
        self,
        queue: str,
        timeout: float = 30.0,
        match_correlation_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:

        deadline = time.time() + timeout
        backoff = 0.5

        while time.time() < deadline:
            try:
                self.declare(queue)
                with self.channel() as ch:
                    method, _props, body = ch.basic_get(
                        queue=queue, auto_ack=False,
                    )
                    if method is None:
                        time.sleep(0.5)
                        continue

                    try:
                        payload = json.loads(body)
                    except json.JSONDecodeError:
                        log.warning("Dropping non-JSON message on %s", queue)
                        ch.basic_ack(method.delivery_tag)
                        continue

                    if (match_correlation_id is not None
                            and payload.get("correlation_id") != match_correlation_id):
                        ch.basic_nack(method.delivery_tag, requeue=True)
                        time.sleep(0.5)
                        continue

                    ch.basic_ack(method.delivery_tag)
                    return payload

            except _AMQP_TRANSIENT as e:
                log.warning("AMQP consume failed, reconnecting: %s", e)
                self._conn = None
                time.sleep(min(backoff, 5.0))
                backoff = min(backoff * 2, 5.0)

        return None

    def close(self) -> None:
        if self._conn and self._conn.is_open:
            self._conn.close()
