import asyncio
import hashlib
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

from websockets.asyncio.client import connect

from classguard.agent.client import (
    AgentClient,
    AuthenticatedConnection,
    load_or_create_device_uuid,
)
from classguard.agent.listener import DiscoveredTeacher
from classguard.core.crypto import (
    generate_key_pair,
    public_key_bytes,
    sign_envelope,
    verify_envelope,
)
from classguard.core.protocol import make_envelope
from classguard.teacher.server import TeacherServer

TEACHER_ID = "teacher-1"
DEVICE_UUID = "2c9198dd-3c72-4fb9-93cf-663b385ed7e4"


def _signed_message(
    private_key,
    message_type: str,
    sender: str,
    recipient: str,
    payload: dict,
    *,
    conn_id: str | None = None,
    seq: int | None = None,
) -> str:
    envelope = make_envelope(
        message_type=message_type,
        msg_id=str(uuid4()),
        nonce=secrets.token_hex(16),
        sender=sender,
        recipient=recipient,
        payload=payload,
        conn_id=conn_id,
        seq=seq,
    )
    return json.dumps(sign_envelope(envelope, private_key))


class TeacherServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.teacher_private_key, self.teacher_public_key = generate_key_pair()
        self.agent_private_key, self.agent_public_key = generate_key_pair()
        self.foreign_private_key, _ = generate_key_pair()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.agent_keys_dir = Path(self.temp_dir.name) / "agents"
        self.agent_keys_dir.mkdir()
        self._write_agent_key()
        self.server = self._make_server()
        self.server_task = asyncio.create_task(self.server.run())
        await asyncio.wait_for(self.server.started.wait(), timeout=2)

    async def asyncTearDown(self) -> None:
        if not self.server_task.done():
            self.server_task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await self.server_task
        self.temp_dir.cleanup()

    def _write_agent_key(self) -> None:
        (self.agent_keys_dir / f"{DEVICE_UUID}.pub").write_bytes(
            public_key_bytes(self.agent_public_key),
        )

    def _make_server(self, *, heartbeat_timeout: float = 15.0) -> TeacherServer:
        return TeacherServer(
            TEACHER_ID,
            0,
            host="127.0.0.1",
            heartbeat_timeout=heartbeat_timeout,
            private_key=self.teacher_private_key,
            agent_public_keys_dir=self.agent_keys_dir,
        )

    async def _handshake(self, connection):
        client_nonce = secrets.token_hex(32)
        hello = _signed_message(
            self.agent_private_key,
            "HELLO",
            DEVICE_UUID,
            TEACHER_ID,
            {
                "device_uuid": DEVICE_UUID,
                "pc_id": "PC_1",
                "client_nonce": client_nonce,
                "channel": "main",
            },
        )
        await connection.send(hello)
        ack = json.loads(await asyncio.wait_for(connection.recv(), timeout=1))
        self.assertTrue(verify_envelope(ack, self.teacher_public_key))
        self.assertEqual(ack["type"], "HELLO_ACK")
        self.assertEqual(ack["v"], "1")
        self.assertEqual(ack["from"], TEACHER_ID)
        self.assertEqual(ack["to"], DEVICE_UUID)
        server_nonce = ack["payload"]["server_nonce"]
        self.assertEqual(ack["payload"]["client_nonce"], client_nonce)
        confirm = _signed_message(
            self.agent_private_key,
            "HELLO_CONFIRM",
            DEVICE_UUID,
            TEACHER_ID,
            {
                "client_nonce": client_nonce,
                "server_nonce": server_nonce,
            },
        )
        await connection.send(confirm)
        await self._wait_until(
            lambda: (
                DEVICE_UUID in self.server.sessions
                and self.server.sessions[DEVICE_UUID].connection.remote_address
                == connection.local_address
            ),
        )
        conn_id = hashlib.sha256(
            f"{client_nonce}:{server_nonce}".encode("utf-8"),
        ).hexdigest()
        return hello, confirm, conn_id

    async def _heartbeat(
        self,
        connection,
        conn_id: str,
        *,
        seq: int = 1,
    ) -> dict:
        await connection.send(
            _signed_message(
                self.agent_private_key,
                "HEARTBEAT",
                DEVICE_UUID,
                TEACHER_ID,
                {"status": "online", "in_session": False},
                conn_id=conn_id,
                seq=seq,
            ),
        )
        return json.loads(await asyncio.wait_for(connection.recv(), timeout=1))

    async def test_duplicate_device_replaces_only_after_confirm(self) -> None:
        first = await connect(f"ws://127.0.0.1:{self.server.port}")
        await self._handshake(first)
        first_ack = await self._heartbeat(
            first,
            self.server.sessions[DEVICE_UUID].conn_id,
        )
        self.assertEqual(first_ack["type"], "HEARTBEAT_ACK")

        second = await connect(f"ws://127.0.0.1:{self.server.port}")
        await self._handshake(second)
        second_ack = await self._heartbeat(
            second,
            self.server.sessions[DEVICE_UUID].conn_id,
        )
        self.assertEqual(second_ack["type"], "HEARTBEAT_ACK")

        await asyncio.wait_for(first.wait_closed(), timeout=1)
        self.assertEqual(
            self.server.sessions[DEVICE_UUID].connection.remote_address,
            second.local_address,
        )
        await second.close()
        await self._wait_until(lambda: DEVICE_UUID not in self.server.sessions)

    async def test_replayed_hello_does_not_evict_active_session(self) -> None:
        active = await connect(f"ws://127.0.0.1:{self.server.port}")
        hello, confirm, _ = await self._handshake(active)
        active_session = self.server.sessions[DEVICE_UUID]

        replay = await connect(f"ws://127.0.0.1:{self.server.port}")
        await replay.send(hello)
        replay_ack = json.loads(await asyncio.wait_for(replay.recv(), timeout=1))
        self.assertEqual(replay_ack["type"], "HELLO_ACK")
        self.assertIs(self.server.sessions[DEVICE_UUID], active_session)

        await replay.send(confirm)
        await asyncio.wait_for(replay.wait_closed(), timeout=1)
        self.assertIs(self.server.sessions[DEVICE_UUID], active_session)
        active_ack = await self._heartbeat(
            active,
            active_session.conn_id,
            seq=1,
        )
        self.assertEqual(active_ack["type"], "HEARTBEAT_ACK")
        await replay.close()
        await active.close()

    async def test_foreign_agent_key_is_rejected(self) -> None:
        connection = await connect(f"ws://127.0.0.1:{self.server.port}")
        hello = _signed_message(
            self.foreign_private_key,
            "HELLO",
            DEVICE_UUID,
            TEACHER_ID,
            {
                "device_uuid": DEVICE_UUID,
                "pc_id": "PC_foreign",
                "client_nonce": secrets.token_hex(32),
                "channel": "main",
            },
        )
        await connection.send(hello)
        await asyncio.wait_for(connection.wait_closed(), timeout=1)
        self.assertNotIn(DEVICE_UUID, self.server.sessions)

    async def test_old_conn_id_closes_connection(self) -> None:
        connection = await connect(f"ws://127.0.0.1:{self.server.port}")
        _, _, conn_id = await self._handshake(connection)
        await connection.send(
            _signed_message(
                self.agent_private_key,
                "HEARTBEAT",
                DEVICE_UUID,
                TEACHER_ID,
                {"status": "online", "in_session": False},
                conn_id=f"{conn_id}-old",
                seq=1,
            ),
        )
        await asyncio.wait_for(connection.wait_closed(), timeout=1)
        await self._wait_until(lambda: DEVICE_UUID not in self.server.sessions)

    async def test_repeated_heartbeat_seq_closes_connection(self) -> None:
        connection = await connect(f"ws://127.0.0.1:{self.server.port}")
        _, _, conn_id = await self._handshake(connection)
        ack = await self._heartbeat(connection, conn_id, seq=1)
        self.assertEqual(ack["seq"], 1)

        await connection.send(
            _signed_message(
                self.agent_private_key,
                "HEARTBEAT",
                DEVICE_UUID,
                TEACHER_ID,
                {"status": "online", "in_session": False},
                conn_id=conn_id,
                seq=1,
            ),
        )
        await asyncio.wait_for(connection.wait_closed(), timeout=1)
        await self._wait_until(lambda: DEVICE_UUID not in self.server.sessions)

    async def test_heartbeat_timeout_marks_device_offline(self) -> None:
        self.server_task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await self.server_task
        self.server = self._make_server(heartbeat_timeout=0.1)
        self.server_task = asyncio.create_task(self.server.run())
        await asyncio.wait_for(self.server.started.wait(), timeout=2)

        connection = await connect(f"ws://127.0.0.1:{self.server.port}")
        await self._handshake(connection)
        await asyncio.wait_for(connection.wait_closed(), timeout=1)
        self.assertNotIn(DEVICE_UUID, self.server.sessions)

    async def test_agent_reconnects_to_same_address_after_server_restart(self) -> None:
        port = self.server.port
        updates: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue()
        updates.put_nowait(DiscoveredTeacher(TEACHER_ID, "127.0.0.1", port, 0))
        client = AgentClient(
            updates,
            private_key=self.agent_private_key,
            teacher_public_key=self.teacher_public_key,
            device_uuid=DEVICE_UUID,
            pc_id="PC_restart",
        )

        with (
            patch("classguard.agent.client.HEARTBEAT_INTERVAL_SECONDS", 0.05),
            patch("classguard.agent.client.RETRY_DELAYS_SECONDS", (0.05, 0.1)),
            patch("classguard.agent.client.ONGOING_RETRY_DELAY_SECONDS", 0.1),
        ):
            client_task = asyncio.create_task(client.run())
            try:
                await asyncio.wait_for(
                    self._wait_until(lambda: DEVICE_UUID in self.server.sessions),
                    timeout=2,
                )
                self.server_task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await self.server_task

                restarted = self._make_server()
                restarted.port = port
                restarted_task = asyncio.create_task(restarted.run())
                await asyncio.wait_for(restarted.started.wait(), timeout=2)
                try:
                    await asyncio.wait_for(
                        self._wait_until(
                            lambda: DEVICE_UUID in restarted.sessions,
                        ),
                        timeout=2,
                    )
                finally:
                    restarted_task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await restarted_task
            finally:
                client_task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await client_task

    async def _wait_until(self, predicate) -> None:
        async with asyncio.timeout(1):
            while not predicate():
                await asyncio.sleep(0.01)


class AgentClientTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.agent_private_key, self.agent_public_key = generate_key_pair()
        self.teacher_private_key, self.teacher_public_key = generate_key_pair()
        self.foreign_teacher_private_key, _ = generate_key_pair()

    def _client(self, **kwargs) -> AgentClient:
        return AgentClient(
            asyncio.Queue(),
            private_key=self.agent_private_key,
            teacher_public_key=self.teacher_public_key,
            device_uuid=DEVICE_UUID,
            pc_id="PC_1",
            **kwargs,
        )

    async def test_device_uuid_is_persisted_and_reused(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "device_uuid"

            first = load_or_create_device_uuid(path)
            second = load_or_create_device_uuid(path)

            self.assertEqual(first, second)
            self.assertEqual(str(UUID(first)), first)

    async def test_connect_disables_environment_proxy_discovery(self) -> None:
        client = self._client()
        client._retry_index = 3
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        server_nonce = secrets.token_hex(32)
        teacher_private_key = self.teacher_private_key

        class FakeWebSocket:
            def __init__(self) -> None:
                self.sent: list[str] = []
                self.ack: str | None = None

            async def send(self, raw: str) -> None:
                self.sent.append(raw)
                message = json.loads(raw)
                if message["type"] == "HELLO":
                    self.ack = json.dumps(
                        sign_envelope(
                            make_envelope(
                                message_type="HELLO_ACK",
                                msg_id=str(uuid4()),
                                nonce=secrets.token_hex(16),
                                sender=TEACHER_ID,
                                recipient=DEVICE_UUID,
                                payload={
                                    "client_nonce": message["payload"]["client_nonce"],
                                    "server_nonce": server_nonce,
                                },
                            ),
                            teacher_private_key,
                        ),
                    )

            async def recv(self) -> str:
                assert self.ack is not None
                return self.ack

            async def close(self) -> None:
                return None

        websocket = FakeWebSocket()
        with patch(
            "classguard.agent.client.connect",
            new=AsyncMock(return_value=websocket),
        ) as connect_mock:
            session = await client._open_connection(teacher)

        self.assertIsNone(connect_mock.await_args.kwargs["proxy"])
        self.assertEqual(len(websocket.sent), 2)
        client_nonce = json.loads(websocket.sent[0])["payload"]["client_nonce"]
        self.assertEqual(
            session.conn_id,
            hashlib.sha256(
                f"{client_nonce}:{server_nonce}".encode("utf-8"),
            ).hexdigest(),
        )
        self.assertEqual(client._retry_index, 3)

    async def test_foreign_teacher_key_is_rejected(self) -> None:
        client = self._client()
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        websocket = AsyncMock()
        hello_payload = {
            "device_uuid": DEVICE_UUID,
            "pc_id": "PC_1",
            "client_nonce": secrets.token_hex(32),
        }
        client_nonce = hello_payload["client_nonce"]
        ack = sign_envelope(
            make_envelope(
                message_type="HELLO_ACK",
                msg_id=str(uuid4()),
                nonce=secrets.token_hex(16),
                sender=TEACHER_ID,
                recipient=DEVICE_UUID,
                payload={
                    "client_nonce": client_nonce,
                    "server_nonce": secrets.token_hex(32),
                },
            ),
            self.foreign_teacher_private_key,
        )
        websocket.recv = AsyncMock(return_value=json.dumps(ack))
        with patch(
            "classguard.agent.client.connect",
            new=AsyncMock(return_value=websocket),
        ):
            with self.assertRaisesRegex(ValueError, "signature"):
                await client._open_connection(teacher)

        self.assertEqual(websocket.send.await_count, 1)
        websocket.close.assert_awaited_once()

    async def test_other_teacher_beacons_are_ignored(self) -> None:
        updates: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue()
        expected = DiscoveredTeacher("teacher-1", "192.168.1.1", 8765, 1)
        client = self._client(teacher_id="teacher-1")
        updates = client.updates
        updates.put_nowait(DiscoveredTeacher("neighbor", "192.168.1.2", 8765, 1))
        updates.put_nowait(expected)
        self.assertEqual(await client._latest_queued_teacher(), expected)

        watcher = asyncio.create_task(client._watch_addresses())
        try:
            updates.put_nowait(DiscoveredTeacher("neighbor", "192.168.1.3", 8765, 2))
            updates.put_nowait(DiscoveredTeacher("teacher-1", "192.168.1.4", 8765, 3))
            updates.put_nowait(DiscoveredTeacher("neighbor", "192.168.1.5", 8765, 4))

            await asyncio.wait_for(client._address_changed.wait(), timeout=1)
            self.assertEqual(client._teacher.ip, "192.168.1.4")
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)

    async def test_newest_address_interrupts_reconnect_pause(self) -> None:
        client = self._client(teacher_id=TEACHER_ID)
        client._teacher = DiscoveredTeacher(TEACHER_ID, "192.168.1.1", 8765, 1)
        watcher = asyncio.create_task(client._watch_addresses())
        retry = asyncio.create_task(client._wait_before_retry(30))
        try:
            client.updates.put_nowait(
                DiscoveredTeacher(TEACHER_ID, "192.168.1.2", 8765, 2),
            )
            client.updates.put_nowait(
                DiscoveredTeacher(TEACHER_ID, "192.168.1.3", 8765, 3),
            )
            self.assertTrue(await asyncio.wait_for(retry, timeout=1))
            self.assertEqual(client._teacher.ip, "192.168.1.3")
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)

    async def test_missing_heartbeat_ack_times_out(self) -> None:
        class NoAckConnection:
            async def send(self, message: str) -> None:
                return None

            async def recv(self) -> str:
                await asyncio.Future()

        client = self._client()
        client._retry_index = 3
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        session = AuthenticatedConnection(NoAckConnection(), "test-conn")
        with patch("classguard.agent.client.HEARTBEAT_ACK_TIMEOUT_SECONDS", 0.02):
            with self.assertRaisesRegex(TimeoutError, "No HEARTBEAT_ACK"):
                await client._heartbeat_session(session, teacher)
        self.assertEqual(client._retry_index, 3)

    async def test_first_valid_heartbeat_ack_resets_reconnect_backoff(self) -> None:
        client = self._client()
        client._retry_index = 4
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        conn_id = "test-conn"

        class AckConnection:
            async def send(self, message: str) -> None:
                return None

            async def recv(self) -> str:
                return _signed_message(
                    self_teacher_key,
                    "HEARTBEAT_ACK",
                    TEACHER_ID,
                    DEVICE_UUID,
                    {"server_ts": 1, "policy_ver": "dev"},
                    conn_id=conn_id,
                    seq=1,
                )

        self_teacher_key = self.teacher_private_key
        session = AuthenticatedConnection(AckConnection(), conn_id)
        with patch(
                "classguard.agent.client.asyncio.sleep",
                new=AsyncMock(side_effect=asyncio.CancelledError),
        ):
            with self.assertRaises(asyncio.CancelledError):
                await client._heartbeat_session(session, teacher)

        self.assertEqual(client._retry_index, 0)
        self.assertTrue(session.heartbeat_acknowledged)
