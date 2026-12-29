import argparse
import asyncio
import json
import logging
import secrets
import socket
from collections.abc import Sequence
from uuid import uuid4

from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import WebSocketException

from classguard.agent.listener import DiscoveredTeacher, TeacherListener
from classguard.core.protocol import make_envelope

logger = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_SECONDS = 5.0
HEARTBEAT_ACK_TIMEOUT_SECONDS = 15.0
CONNECT_TIMEOUT_SECONDS = 5.0
RETRY_DELAYS_SECONDS = (2.0, 4.0, 8.0, 12.0, 16.0)
ONGOING_RETRY_DELAY_SECONDS = 12.0


class AgentClient:
    def __init__(
        self,
        updates: asyncio.Queue[DiscoveredTeacher],
        *,
        device_uuid: str | None = None,
        pc_id: str | None = None,
    ) -> None:
        self.updates = updates
        self.device_uuid = device_uuid or str(uuid4())
        self.pc_id = pc_id or socket.gethostname()
        self._teacher: DiscoveredTeacher | None = None
        self._address_changed = asyncio.Event()

    async def run(self) -> None:
        self._teacher = await self._latest_queued_teacher()
        address_watcher = asyncio.create_task(self._watch_addresses())
        retry_index = 0
        try:
            while True:
                teacher = self._teacher
                if teacher is None:
                    raise RuntimeError("The initial teacher address was not set")

                try:
                    connection = await self._connect_or_address_change(teacher)
                    if connection is None:
                        retry_index = 0
                        continue

                    logger.info(
                        "Підключився до вчителя %s за адресою %s:%d",
                        teacher.teacher_id,
                        teacher.ip,
                        teacher.ws_port,
                    )
                    retry_index = 0
                    try:
                        await self._heartbeat_session(connection, teacher)
                    finally:
                        await connection.close()
                    logger.warning(
                        "З'єднання з учителем %s закрилося",
                        teacher.teacher_id,
                    )
                except (OSError, TimeoutError, ValueError, WebSocketException) as exc:
                    logger.warning(
                        "Зв'язок із учителем %s втрачено: %s",
                        teacher.teacher_id,
                        exc,
                    )

                if self._address_changed.is_set():
                    self._address_changed.clear()
                    retry_index = 0
                    continue

                delay = self._retry_delay(retry_index)
                retry_index += 1
                address_changed = await self._wait_before_retry(delay)
                if address_changed:
                    retry_index = 0
        finally:
            address_watcher.cancel()
            await asyncio.gather(address_watcher, return_exceptions=True)

    async def _latest_queued_teacher(self) -> DiscoveredTeacher:
        teacher = await self.updates.get()
        while not self.updates.empty():
            teacher = self.updates.get_nowait()
        return teacher

    async def _watch_addresses(self) -> None:
        while True:
            teacher = await self.updates.get()
            while not self.updates.empty():
                teacher = self.updates.get_nowait()

            if self._teacher is None or self._address_key(teacher) != self._address_key(
                    self._teacher,
            ):
                self._teacher = teacher
                self._address_changed.set()
                logger.info(
                    "Нова адреса вчителя %s: %s:%d",
                    teacher.teacher_id,
                    teacher.ip,
                    teacher.ws_port,
                )

    async def _connect_or_address_change(
        self,
        teacher: DiscoveredTeacher,
    ) -> ClientConnection | None:
        if self._address_changed.is_set():
            self._address_changed.clear()
            teacher = self._teacher or teacher

        connect_task = asyncio.create_task(self._open_connection(teacher))
        address_task = asyncio.create_task(self._address_changed.wait())
        completed: set[asyncio.Task] = set()
        try:
            completed, _ = await asyncio.wait(
                (connect_task, address_task),
                return_when=asyncio.FIRST_COMPLETED,
            )
            if connect_task in completed:
                return connect_task.result()
            return None
        finally:
            for task in (connect_task, address_task):
                if not task.done():
                    task.cancel()
            results = await asyncio.gather(
                connect_task,
                address_task,
                return_exceptions=True,
            )
            if connect_task not in completed:
                result = results[0]
                if isinstance(result, ClientConnection):
                    await result.close()

    async def _open_connection(self, teacher: DiscoveredTeacher) -> ClientConnection:
        connection = await connect(
            f"ws://{teacher.ip}:{teacher.ws_port}",
            open_timeout=CONNECT_TIMEOUT_SECONDS,
        )
        hello = self._message(
            "HELLO",
            teacher.teacher_id,
            {
                "device_uuid": self.device_uuid,
                "pc_id": self.pc_id,
            },
        )
        sent = False
        try:
            await connection.send(hello)
            sent = True
        finally:
            if not sent:
                await connection.close()
        return connection

    async def _heartbeat_session(
        self,
        connection: ClientConnection,
        teacher: DiscoveredTeacher,
    ) -> None:
        while True:
            await connection.send(
                self._message(
                    "HEARTBEAT",
                    teacher.teacher_id,
                    {
                        "status": "online",
                        "in_session": False,
                    },
                ),
            )
            try:
                raw_ack = await asyncio.wait_for(
                    connection.recv(),
                    timeout=HEARTBEAT_ACK_TIMEOUT_SECONDS,
                )
            except TimeoutError as exc:
                raise TimeoutError(
                    "No HEARTBEAT_ACK received within 15 seconds",
                ) from exc

            ack = self._decode_message(raw_ack)
            if (
                    ack.get("type") != "HEARTBEAT_ACK"
                    or ack.get("from") != teacher.teacher_id
                    or ack.get("to") != self.device_uuid
            ):
                raise ValueError("Received an invalid HEARTBEAT_ACK")

            await asyncio.sleep(HEARTBEAT_INTERVAL_SECONDS)

    async def _wait_before_retry(self, delay: float) -> bool:
        if self._address_changed.is_set():
            self._address_changed.clear()
            return True

        delay_task = asyncio.create_task(asyncio.sleep(delay))
        address_task = asyncio.create_task(self._address_changed.wait())
        try:
            completed, _ = await asyncio.wait(
                (delay_task, address_task),
                return_when=asyncio.FIRST_COMPLETED,
            )
            if address_task in completed:
                self._address_changed.clear()
                return True
            return False
        finally:
            for task in (delay_task, address_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(delay_task, address_task, return_exceptions=True)

    def _message(
        self,
        message_type: str,
        teacher_id: str,
        payload: dict[str, object],
    ) -> str:
        return json.dumps(
            make_envelope(
                message_type=message_type,
                msg_id=str(uuid4()),
                nonce=secrets.token_hex(16),
                sender=self.device_uuid,
                recipient=teacher_id,
                payload=payload,
            ),
            ensure_ascii=False,
            separators=(",", ":"),
        )

    @staticmethod
    def _decode_message(raw: str | bytes) -> dict:
        if not isinstance(raw, str):
            raise ValueError("Expected a JSON text message")
        try:
            message = json.loads(raw)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("Received invalid JSON") from exc
        if not isinstance(message, dict):
            raise ValueError("Expected a JSON object")
        return message

    @staticmethod
    def _address_key(teacher: DiscoveredTeacher) -> tuple[str, str, int]:
        return teacher.teacher_id, teacher.ip, teacher.ws_port

    @staticmethod
    def _retry_delay(retry_index: int) -> float:
        if retry_index < len(RETRY_DELAYS_SECONDS):
            return RETRY_DELAYS_SECONDS[retry_index]
        return ONGOING_RETRY_DELAY_SECONDS


async def _run_agent(
    *,
    bind_host: str,
    device_uuid: str | None,
    pc_id: str | None,
) -> None:
    listener = TeacherListener(bind_host=bind_host)
    client = AgentClient(
        listener.updates,
        device_uuid=device_uuid,
        pc_id=pc_id,
    )
    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(listener.run(), name="teacher-discovery-listener")
        tasks.create_task(client.run(), name="teacher-websocket-client")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the ClassGuard agent")
    parser.add_argument("--bind-host", default="0.0.0.0")
    parser.add_argument("--device-uuid")
    parser.add_argument("--pc-id")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        asyncio.run(
            _run_agent(
                bind_host=args.bind_host,
                device_uuid=args.device_uuid,
                pc_id=args.pc_id,
            ),
        )
    except KeyboardInterrupt:
        logger.info("Зупинив агента")


if __name__ == "__main__":
    main()
