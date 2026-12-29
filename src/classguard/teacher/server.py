import argparse
import asyncio
import json
import logging
import secrets
import time
from collections.abc import Sequence
from dataclasses import dataclass
from uuid import uuid4

from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from classguard.core.protocol import make_envelope
from classguard.teacher.beacon import (
    DEFAULT_BROADCAST_ADDRESS,
    BeaconBroadcaster,
)

logger = logging.getLogger(__name__)

HEARTBEAT_TIMEOUT_SECONDS = 15.0
HELLO_TIMEOUT_SECONDS = 10.0


@dataclass
class ClientSession:
    connection: ServerConnection
    device_uuid: str
    pc_id: str
    last_heartbeat: float
    online: bool = False


class TeacherServer:
    def __init__(
        self,
        teacher_id: str,
        ws_port: int = 8765,
        *,
        host: str = "0.0.0.0",
        heartbeat_timeout: float = HEARTBEAT_TIMEOUT_SECONDS,
    ) -> None:
        self.teacher_id = teacher_id
        self.host = host
        self.port = ws_port
        self.heartbeat_timeout = heartbeat_timeout
        self.sessions: dict[str, ClientSession] = {}
        self.started = asyncio.Event()

    async def run(self) -> None:
        server = await serve(
            self._handle_connection,
            self.host,
            self.port,
        )
        try:
            if server.sockets:
                self.port = server.sockets[0].getsockname()[1]
            self.started.set()
            await asyncio.Future()
        finally:
            server.close()
            await server.wait_closed()

    async def _handle_connection(self, connection: ServerConnection) -> None:
        session: ClientSession | None = None
        try:
            try:
                raw_hello = await asyncio.wait_for(
                    connection.recv(),
                    timeout=HELLO_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                await connection.close(code=4000, reason="HELLO required")
                return

            hello = self._decode_message(raw_hello)
            payload = hello.get("payload")
            if (
                    hello.get("type") != "HELLO"
                    or not isinstance(payload, dict)
                    or not isinstance(payload.get("device_uuid"), str)
                    or not payload["device_uuid"]
                    or not isinstance(payload.get("pc_id"), str)
                    or not payload["pc_id"]
                    or hello.get("from") != payload["device_uuid"]
            ):
                logger.warning("Відхилив WebSocket без коректного HELLO")
                await connection.close(code=4000, reason="Invalid HELLO")
                return

            device_uuid = payload["device_uuid"]
            pc_id = payload["pc_id"]
            session = ClientSession(
                connection=connection,
                device_uuid=device_uuid,
                pc_id=pc_id,
                last_heartbeat=time.monotonic(),
            )
            previous = self.sessions.get(device_uuid)
            self.sessions[device_uuid] = session
            logger.info("ПК %s підключився", pc_id)
            if previous is not None and previous.connection is not connection:
                await previous.connection.close(
                    code=4001,
                    reason="Replaced by a newer connection",
                )

            while True:
                remaining = self.heartbeat_timeout - (
                        time.monotonic() - session.last_heartbeat
                )
                if remaining <= 0:
                    return
                try:
                    raw_heartbeat = await asyncio.wait_for(
                        connection.recv(),
                        timeout=remaining,
                    )
                except TimeoutError:
                    return

                heartbeat = self._decode_message(raw_heartbeat)
                heartbeat_payload = heartbeat.get("payload")
                if (
                        heartbeat.get("type") != "HEARTBEAT"
                        or heartbeat.get("from") != device_uuid
                        or not isinstance(heartbeat_payload, dict)
                ):
                    logger.warning("ПК %s надіслав некоректне повідомлення", pc_id)
                    await connection.close(code=4002, reason="Expected HEARTBEAT")
                    return

                session.last_heartbeat = time.monotonic()
                if not session.online:
                    session.online = True
                    logger.info("ПК %s онлайн", pc_id)
                await connection.send(self._heartbeat_ack(device_uuid))
        except ConnectionClosed:
            pass
        except ValueError as exc:
            logger.warning("Некоректне повідомлення від агента: %s", exc)
            await connection.close(code=4002, reason="Invalid message")
        finally:
            if session is not None and self.sessions.get(
                    session.device_uuid,
            ) is session:
                del self.sessions[session.device_uuid]
                logger.info("ПК %s офлайн", session.pc_id)

    def _heartbeat_ack(self, device_uuid: str) -> str:
        return json.dumps(
            make_envelope(
                message_type="HEARTBEAT_ACK",
                msg_id=str(uuid4()),
                nonce=secrets.token_hex(16),
                sender=self.teacher_id,
                recipient=device_uuid,
                payload={
                    "server_ts": int(time.time()),
                    "policy_ver": "dev",
                },
            ),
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


async def _run_teacher(
    *,
    teacher_id: str,
    ws_port: int,
    broadcast_address: str,
) -> None:
    server = TeacherServer(teacher_id, ws_port)
    broadcaster = BeaconBroadcaster(
        teacher_id,
        ws_port,
        broadcast_address=broadcast_address,
    )
    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(server.run(), name="teacher-websocket-server")
        tasks.create_task(broadcaster.run(), name="teacher-discovery-beacon")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the ClassGuard teacher server")
    parser.add_argument("--teacher-id", required=True)
    parser.add_argument("--ws-port", type=int, default=8765)
    parser.add_argument(
        "--broadcast-address",
        default=DEFAULT_BROADCAST_ADDRESS,
    )
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        asyncio.run(
            _run_teacher(
                teacher_id=args.teacher_id,
                ws_port=args.ws_port,
                broadcast_address=args.broadcast_address,
            ),
        )
    except KeyboardInterrupt:
        logger.info("Зупинив сервер учителя")


if __name__ == "__main__":
    main()
