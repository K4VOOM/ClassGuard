import asyncio
import hashlib
import json
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

from websockets.asyncio.client import connect
from websockets.asyncio.server import serve

from classguard.agent.candidates import CandidateRound
from classguard.agent.client import (
    AgentClient,
    AuthenticatedConnection,
    PendingHandshake,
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
from classguard.lesson import LessonState
from classguard.teacher.server import ClientSession, TeacherServer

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

    async def _handshake(
        self,
        connection,
        *,
        device_uuid: str = DEVICE_UUID,
        private_key=None,
        pc_id: str = "PC_1",
    ):
        private_key = private_key or self.agent_private_key
        client_nonce = secrets.token_hex(32)
        hello = _signed_message(
            private_key,
            "HELLO",
            device_uuid,
            TEACHER_ID,
            {
                "device_uuid": device_uuid,
                "pc_id": pc_id,
                "client_nonce": client_nonce,
                "channel": "main",
            },
        )
        await connection.send(hello)
        ack = json.loads(await asyncio.wait_for(connection.recv(), timeout=1))
        self.last_hello_ack = ack
        self.assertTrue(verify_envelope(ack, self.teacher_public_key))
        self.assertEqual(ack["type"], "HELLO_ACK")
        self.assertEqual(ack["v"], "1")
        self.assertEqual(ack["from"], TEACHER_ID)
        self.assertEqual(ack["to"], device_uuid)
        server_nonce = ack["payload"]["server_nonce"]
        self.assertEqual(ack["payload"]["client_nonce"], client_nonce)
        confirm = _signed_message(
            private_key,
            "HELLO_CONFIRM",
            device_uuid,
            TEACHER_ID,
            {
                "client_nonce": client_nonce,
                "server_nonce": server_nonce,
            },
        )
        await connection.send(confirm)
        await self._wait_until(
            lambda: (
                    device_uuid in self.server.sessions
                    and self.server.sessions[device_uuid].connection.remote_address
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
        device_uuid: str = DEVICE_UUID,
        private_key=None,
    ) -> dict:
        private_key = private_key or self.agent_private_key
        await connection.send(
            _signed_message(
                private_key,
                "HEARTBEAT",
                device_uuid,
                TEACHER_ID,
                {"status": "online", "in_session": False},
                conn_id=conn_id,
                seq=seq,
            ),
        )
        return json.loads(await asyncio.wait_for(connection.recv(), timeout=1))

    async def _drain_server_events(self) -> None:
        while not self.server.events.empty():
            self.server.events.get_nowait()

    async def test_snapshot_loads_known_devices_as_offline(self) -> None:
        self.server.request_snapshot()

        event = self.server.events.get_nowait()

        self.assertEqual(event.kind, "snapshot")
        self.assertEqual(
            event.devices,
            (
                self.server.devices[DEVICE_UUID],
            ),
        )
        self.assertEqual(event.devices[0].device_uuid, DEVICE_UUID)
        self.assertIsNone(event.devices[0].pc_id)
        self.assertFalse(event.devices[0].online)
        self.assertIsNone(event.devices[0].status_since)

    async def test_corrupt_public_keys_are_skipped_when_loading_devices(self) -> None:
        (self.agent_keys_dir / "not-a-uuid.pub").write_bytes(b"bad")
        (self.agent_keys_dir / f"{uuid4()}.pub").write_bytes(b"bad")

        with self.assertLogs("classguard.teacher.server", level="WARNING") as logs:
            server = self._make_server()

        self.assertEqual(set(server.devices), {DEVICE_UUID})
        self.assertEqual(len(logs.records), 2)

    async def test_device_status_events_follow_valid_heartbeat_and_disconnect(
        self,
    ) -> None:
        connection = await connect(f"ws://127.0.0.1:{self.server.port}")
        _, _, conn_id = await self._handshake(connection)
        await self._drain_server_events()

        heartbeat_ack = await self._heartbeat(connection, conn_id)
        self.assertEqual(heartbeat_ack["type"], "HEARTBEAT_ACK")
        online_event = self.server.events.get_nowait()
        self.assertEqual(online_event.kind, "device")
        self.assertTrue(online_event.device.online)
        self.assertEqual(online_event.device.device_uuid, DEVICE_UUID)
        self.assertEqual(online_event.device.pc_id, "PC_1")
        self.assertGreater(online_event.device.status_since, 0)
        self.assertTrue(self.server.events.empty())

        await connection.close()
        await self._wait_until(lambda: DEVICE_UUID not in self.server.sessions)
        offline_event = self.server.events.get_nowait()
        self.assertEqual(offline_event.kind, "device")
        self.assertFalse(offline_event.device.online)
        self.assertEqual(offline_event.device.device_uuid, DEVICE_UUID)
        self.assertGreaterEqual(
            offline_event.device.status_since,
            online_event.device.status_since,
        )
        self.assertTrue(self.server.events.empty())

    async def test_replaced_session_does_not_emit_stale_offline_event(self) -> None:
        first = await connect(f"ws://127.0.0.1:{self.server.port}")
        await self._handshake(first)
        first_ack = await self._heartbeat(
            first,
            self.server.sessions[DEVICE_UUID].conn_id,
        )
        self.assertEqual(first_ack["type"], "HEARTBEAT_ACK")
        await self._drain_server_events()

        second = await connect(f"ws://127.0.0.1:{self.server.port}")
        await self._handshake(second)
        await asyncio.wait_for(first.wait_closed(), timeout=1)
        self.assertTrue(self.server.events.empty())

        second_ack = await self._heartbeat(
            second,
            self.server.sessions[DEVICE_UUID].conn_id,
        )
        self.assertEqual(second_ack["type"], "HEARTBEAT_ACK")
        self.assertTrue(self.server.events.empty())
        self.assertTrue(self.server.devices[DEVICE_UUID].online)

        await second.close()
        await self._wait_until(lambda: DEVICE_UUID not in self.server.sessions)
        offline_event = self.server.events.get_nowait()
        self.assertFalse(offline_event.device.online)

    async def test_replacement_disconnect_before_heartbeat_marks_device_offline(
        self,
    ) -> None:
        first = await connect(f"ws://127.0.0.1:{self.server.port}")
        await self._handshake(first)
        first_ack = await self._heartbeat(
            first,
            self.server.sessions[DEVICE_UUID].conn_id,
        )
        self.assertEqual(first_ack["type"], "HEARTBEAT_ACK")
        self.assertTrue(self.server.devices[DEVICE_UUID].online)
        await self._drain_server_events()

        replacement = await connect(f"ws://127.0.0.1:{self.server.port}")
        await self._handshake(replacement)
        await asyncio.wait_for(first.wait_closed(), timeout=1)
        self.assertEqual(
            self.server.sessions[DEVICE_UUID].connection.remote_address,
            replacement.local_address,
        )
        await replacement.close()
        await self._wait_until(lambda: DEVICE_UUID not in self.server.sessions)

        self.assertFalse(self.server.devices[DEVICE_UUID].online)
        offline_event = self.server.events.get_nowait()
        self.assertEqual(offline_event.kind, "device")
        self.assertFalse(offline_event.device.online)

    async def test_newly_added_key_appears_after_first_connection(self) -> None:
        device_uuid = str(uuid4())
        agent_private_key, agent_public_key = generate_key_pair()
        (self.agent_keys_dir / f"{device_uuid}.pub").write_bytes(
            public_key_bytes(agent_public_key),
        )
        connection = await connect(f"ws://127.0.0.1:{self.server.port}")

        await self._handshake(
            connection,
            device_uuid=device_uuid,
            private_key=agent_private_key,
            pc_id="PC_new",
        )

        event = self.server.events.get_nowait()
        self.assertEqual(event.kind, "device")
        self.assertEqual(event.device.device_uuid, device_uuid)
        self.assertEqual(event.device.pc_id, "PC_new")
        self.assertFalse(event.device.online)

        await self._heartbeat(
            connection,
            self.server.sessions[device_uuid].conn_id,
            device_uuid=device_uuid,
            private_key=agent_private_key,
        )
        online_event = self.server.events.get_nowait()
        self.assertEqual(online_event.device.device_uuid, device_uuid)
        self.assertTrue(online_event.device.online)
        await connection.close()
        await self._wait_until(lambda: device_uuid not in self.server.sessions)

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

    async def test_unsupported_session_message_closes_connection(self) -> None:
        connection = await connect(f"ws://127.0.0.1:{self.server.port}")
        _, _, conn_id = await self._handshake(connection)

        await connection.send(
            _signed_message(
                self.agent_private_key,
                "SESSION_START",
                DEVICE_UUID,
                TEACHER_ID,
                {"session_id": str(uuid4()), "max_duration_sec": 60},
                conn_id=conn_id,
                seq=1,
            ),
        )

        await asyncio.wait_for(connection.wait_closed(), timeout=1)
        await self._wait_until(lambda: DEVICE_UUID not in self.server.sessions)

    async def test_lesson_state_is_advertised_and_resumed_after_handshake(self) -> None:
        lesson_id = self.server.start_lesson((DEVICE_UUID,), 60)
        while not self.server.events.empty():
            self.server.events.get_nowait()

        connection = await connect(f"ws://127.0.0.1:{self.server.port}")
        _, _, conn_id = await self._handshake(connection)

        self.assertTrue(self.last_hello_ack["payload"]["in_session"])
        self.assertEqual(self.last_hello_ack["payload"]["session_id"], lesson_id)
        heartbeat_ack = await self._heartbeat(connection, conn_id, seq=1)
        self.assertEqual(heartbeat_ack["type"], "HEARTBEAT_ACK")
        command = json.loads(await asyncio.wait_for(connection.recv(), timeout=1))
        self.assertEqual(command["type"], "SESSION_START")
        self.assertEqual(command["payload"]["session_id"], lesson_id)
        self.assertGreaterEqual(command["payload"]["max_duration_sec"], 1)
        self.assertLessEqual(command["payload"]["max_duration_sec"], 60)

        await connection.send(
            _signed_message(
                self.agent_private_key,
                "CMD_ACK",
                DEVICE_UUID,
                TEACHER_ID,
                {"ref_msg_id": command["msg_id"], "detail": "started"},
                conn_id=conn_id,
                seq=2,
            ),
        )
        await self._wait_until(lambda: not self.server.pending_commands)
        events = []
        while not self.server.events.empty():
            events.append(self.server.events.get_nowait())
        result = next(event for event in events if event.kind == "command_result")
        self.assertEqual(result.kind, "command_result")
        self.assertEqual(result.command_result.status, "acknowledged")
        self.assertEqual(result.command_result.msg_id, command["msg_id"])

    async def test_unanswered_command_is_reported_after_timeout(self) -> None:
        class RecordingConnection:
            def __init__(self) -> None:
                self.sent: list[str] = []

            async def send(self, message: str) -> None:
                self.sent.append(message)

        websocket = RecordingConnection()
        session = ClientSession(
            connection=websocket,
            device_uuid=DEVICE_UUID,
            pc_id="PC_1",
            agent_public_key=self.agent_public_key,
            conn_id="test-conn",
            last_heartbeat=time.monotonic(),
        )
        with patch(
                "classguard.teacher.server.COMMAND_RESPONSE_TIMEOUT_SECONDS",
                0.01,
        ):
            msg_id = await self.server._send_session_command(
                session,
                "SESSION_END",
                {"session_id": "lesson-1", "reason": "teacher_ended"},
            )
            await asyncio.sleep(0.02)

        sent = json.loads(websocket.sent[0])
        self.assertEqual(sent["msg_id"], msg_id)
        result = self.server.events.get_nowait()
        self.assertEqual(result.kind, "command_result")
        self.assertEqual(result.command_result.device_uuid, DEVICE_UUID)
        self.assertEqual(result.command_result.msg_id, msg_id)
        self.assertEqual(result.command_result.status, "no_response")

    async def test_lesson_start_is_not_sent_with_less_than_one_second_left(
        self,
    ) -> None:
        class RecordingConnection:
            def __init__(self) -> None:
                self.sent: list[str] = []

            async def send(self, message: str) -> None:
                self.sent.append(message)

        now = [100.0]
        self.server.lesson = LessonState(lambda: now[0])
        session_id = str(uuid4())
        self.server.lesson.start(session_id, 2)
        self.server.lesson_devices = frozenset((DEVICE_UUID,))
        now[0] += 1.1
        websocket = RecordingConnection()
        session = ClientSession(
            connection=websocket,
            device_uuid=DEVICE_UUID,
            pc_id="PC_1",
            agent_public_key=self.agent_public_key,
            conn_id="test-conn",
            last_heartbeat=time.monotonic(),
        )

        await self.server._send_lesson_start(session, session_id)

        self.assertEqual(websocket.sent, [])
        self.assertFalse(self.server.pending_commands)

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
        updates.put_nowait(
            DiscoveredTeacher(
                TEACHER_ID,
                "127.0.0.1",
                port,
                time.monotonic(),
            ),
        )
        client = AgentClient(
            updates,
            private_key=self.agent_private_key,
            teacher_public_key=self.teacher_public_key,
            device_uuid=DEVICE_UUID,
            pc_id="PC_restart",
        )
        attempted_ports: list[int] = []
        prepare_handshake = client._prepare_handshake

        async def record_attempt(teacher: DiscoveredTeacher):
            attempted_ports.append(teacher.ws_port)
            return await prepare_handshake(teacher)

        client._prepare_handshake = record_attempt

        with (
            patch("classguard.agent.client.HEARTBEAT_INTERVAL_SECONDS", 0.05),
            patch("classguard.agent.client.RETRY_DELAYS_SECONDS", (0.05, 0.1)),
            patch("classguard.agent.client.ONGOING_RETRY_DELAY_SECONDS", 0.1),
        ):
            client_task = asyncio.create_task(client.run())
            try:
                await asyncio.wait_for(
                    self._wait_until(
                        lambda: (
                                DEVICE_UUID in self.server.sessions
                                and self.server.sessions[DEVICE_UUID].online
                                and client.teacher_id == TEACHER_ID
                        ),
                    ),
                    timeout=2,
                )
                self.assertEqual(client.teacher_id, TEACHER_ID)
                updates.put_nowait(
                    DiscoveredTeacher(
                        TEACHER_ID,
                        "127.0.0.1",
                        port + 1,
                        time.monotonic(),
                    ),
                )
                await asyncio.wait_for(
                    self._wait_until(lambda: len(client.candidates) == 2),
                    timeout=1,
                )
                attempted_ports.clear()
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
                    self.assertEqual(attempted_ports[0], port)
                    self.assertNotIn(port + 1, attempted_ports)
                finally:
                    restarted_task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await restarted_task
            finally:
                client_task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await client_task

    async def test_fake_teacher_beacon_first_does_not_block_real_teacher(self) -> None:
        fake_received_hello = asyncio.Event()

        async def fake_teacher(connection) -> None:
            raw_hello = await connection.recv()
            hello = json.loads(raw_hello)
            fake_received_hello.set()
            await connection.send(
                _signed_message(
                    self.foreign_private_key,
                    "HELLO_ACK",
                    TEACHER_ID,
                    DEVICE_UUID,
                    {
                        "client_nonce": hello["payload"]["client_nonce"],
                        "server_nonce": secrets.token_hex(32),
                        "in_session": False,
                        "session_id": None,
                    },
                ),
            )

        fake_server = await serve(fake_teacher, "127.0.0.1", 0)
        fake_port = fake_server.sockets[0].getsockname()[1]
        updates: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue()
        now = time.monotonic()
        updates.put_nowait(
            DiscoveredTeacher(TEACHER_ID, "127.0.0.1", fake_port, now + 1),
        )
        updates.put_nowait(
            DiscoveredTeacher(TEACHER_ID, "127.0.0.1", self.server.port, now),
        )
        client = AgentClient(
            updates,
            private_key=self.agent_private_key,
            teacher_public_key=self.teacher_public_key,
            device_uuid=DEVICE_UUID,
            pc_id="PC_fake-first",
        )
        attempted_ports: list[int] = []
        prepare_handshake = client._prepare_handshake

        async def record_attempt(teacher: DiscoveredTeacher):
            attempted_ports.append(teacher.ws_port)
            return await prepare_handshake(teacher)

        client._prepare_handshake = record_attempt

        with patch("classguard.agent.client.HEARTBEAT_INTERVAL_SECONDS", 0.02):
            client_task = asyncio.create_task(client.run())
            try:
                await asyncio.wait_for(fake_received_hello.wait(), timeout=1)
                await asyncio.wait_for(
                    self._wait_until(
                        lambda: (
                                DEVICE_UUID in self.server.sessions
                                and self.server.sessions[DEVICE_UUID].online
                        ),
                    ),
                    timeout=1,
                )
                self.assertEqual(attempted_ports[0], fake_port)
                self.assertEqual(client.teacher_id, TEACHER_ID)
                session = self.server.sessions[DEVICE_UUID]

                updates.put_nowait(
                    DiscoveredTeacher(
                        "neighbor",
                        "127.0.0.2",
                        8765,
                        time.monotonic(),
                    ),
                )
                await asyncio.sleep(0.05)
                self.assertIs(self.server.sessions[DEVICE_UUID], session)
                self.assertEqual(len(client.candidates), 2)
            finally:
                client_task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await client_task
                fake_server.close()
                await fake_server.wait_closed()

    async def test_silent_fake_teacher_cannot_block_real_teacher_or_leak_tasks(
        self,
    ) -> None:
        fake_received_hello = asyncio.Event()
        fake_connection_closed = asyncio.Event()

        async def silent_teacher(connection) -> None:
            try:
                await connection.recv()
                connection.protocol.send_close = lambda _code, _reason: None
                fake_received_hello.set()
                await connection.wait_closed()
            finally:
                fake_connection_closed.set()

        fake_server = await serve(silent_teacher, "127.0.0.1", 0)
        fake_port = fake_server.sockets[0].getsockname()[1]
        beacons: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue()
        now = time.monotonic()
        beacons.put_nowait(
            DiscoveredTeacher(TEACHER_ID, "127.0.0.1", fake_port, now + 1),
        )
        beacons.put_nowait(
            DiscoveredTeacher(TEACHER_ID, "127.0.0.1", self.server.port, now),
        )
        client = AgentClient(
            beacons,
            private_key=self.agent_private_key,
            teacher_public_key=self.teacher_public_key,
            device_uuid=DEVICE_UUID,
            pc_id="PC_silent-fake",
        )
        preparation_tasks: list[asyncio.Task] = []
        prepare_handshake = client._prepare_handshake

        async def track_preparation(teacher: DiscoveredTeacher):
            preparation_tasks.append(asyncio.current_task())
            return await prepare_handshake(teacher)

        client._prepare_handshake = track_preparation
        client_task = asyncio.create_task(client.run())
        loop = asyncio.get_running_loop()
        started = loop.time()
        try:
            await asyncio.wait_for(fake_received_hello.wait(), timeout=1)
            await asyncio.wait_for(
                self._wait_until(
                    lambda: (
                            DEVICE_UUID in self.server.sessions
                            and self.server.sessions[DEVICE_UUID].online
                    ),
                ),
                timeout=1,
            )
            self.assertLess(loop.time() - started, 1)
        finally:
            client_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await client_task
            await asyncio.wait_for(fake_connection_closed.wait(), timeout=1)
            fake_server.close()
            await fake_server.wait_closed()

        self.assertFalse(client._cleanup_tasks)
        self.assertTrue(preparation_tasks)
        self.assertTrue(all(task.done() for task in preparation_tasks))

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

    def _fake_teacher_websocket(self, signing_key):
        class FakeWebSocket:
            def __init__(self) -> None:
                self.sent: list[str] = []
                self.messages: asyncio.Queue[str] = asyncio.Queue()
                self.closed = False
                self.ack_heartbeats = True

            async def send(self, raw: str) -> None:
                self.sent.append(raw)
                message = json.loads(raw)
                if message["type"] == "HELLO":
                    self.messages.put_nowait(
                        _signed_message(
                            signing_key,
                            "HELLO_ACK",
                            TEACHER_ID,
                            DEVICE_UUID,
                            {
                                "client_nonce": message["payload"]["client_nonce"],
                                "server_nonce": secrets.token_hex(32),
                                "in_session": False,
                                "session_id": None,
                            },
                        ),
                    )
                elif message["type"] == "HEARTBEAT" and self.ack_heartbeats:
                    self.messages.put_nowait(
                        _signed_message(
                            signing_key,
                            "HEARTBEAT_ACK",
                            TEACHER_ID,
                            DEVICE_UUID,
                            {"server_ts": 1, "policy_ver": "dev"},
                            conn_id=message["conn_id"],
                            seq=message["seq"],
                        ),
                    )

            async def recv(self) -> str:
                return await self.messages.get()

            async def close(self, **kwargs) -> None:
                self.closed = True

        return FakeWebSocket()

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
        websocket = self._fake_teacher_websocket(self.teacher_private_key)
        with patch(
            "classguard.agent.client.connect",
            new=AsyncMock(return_value=websocket),
        ) as connect_mock:
            pending = await client._prepare_handshake(teacher)

        self.assertIsNone(connect_mock.await_args.kwargs["proxy"])
        self.assertEqual(len(websocket.sent), 1)
        client_nonce = json.loads(websocket.sent[0])["payload"]["client_nonce"]
        self.assertEqual(pending.client_nonce, client_nonce)
        self.assertEqual(client._retry_index, 3)

    async def test_foreign_teacher_key_is_rejected(self) -> None:
        client = self._client()
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        websocket = self._fake_teacher_websocket(self.foreign_teacher_private_key)
        with patch(
                "classguard.agent.client.connect",
                new=AsyncMock(return_value=websocket),
        ):
            with self.assertRaisesRegex(ValueError, "signature"):
                await client._prepare_handshake(teacher)

        self.assertEqual(len(websocket.sent), 1)
        self.assertTrue(websocket.closed)

    async def test_only_first_valid_hello_ack_winner_gets_confirm(self) -> None:
        both_hellos_sent = asyncio.Event()
        hello_count = 0
        teacher_private_key = self.teacher_private_key

        class AcknowledgingWebSocket:
            def __init__(self) -> None:
                self.hello_ack: str | None = None
                self.heartbeat_ack: str | None = None
                self.hello_ack_received = False
                self.heartbeat_ack_ready = asyncio.Event()
                self.heartbeat_ack_received = False
                self.confirm_count = 0
                self.closed = False

            async def send(self, raw: str) -> None:
                nonlocal hello_count
                message = json.loads(raw)
                if message["type"] == "HELLO":
                    hello_count += 1
                    self.hello_ack = _signed_message(
                        teacher_private_key,
                        "HELLO_ACK",
                        TEACHER_ID,
                        DEVICE_UUID,
                        {
                            "client_nonce": message["payload"]["client_nonce"],
                            "server_nonce": secrets.token_hex(32),
                            "in_session": False,
                            "session_id": None,
                        },
                    )
                    if hello_count == 2:
                        both_hellos_sent.set()
                elif message["type"] == "HELLO_CONFIRM":
                    self.confirm_count += 1
                elif message["type"] == "HEARTBEAT":
                    self.heartbeat_ack = _signed_message(
                        teacher_private_key,
                        "HEARTBEAT_ACK",
                        TEACHER_ID,
                        DEVICE_UUID,
                        {"server_ts": 1, "policy_ver": "dev"},
                        conn_id=message["conn_id"],
                        seq=message["seq"],
                    )
                    self.heartbeat_ack_ready.set()

            async def recv(self) -> str:
                if not self.hello_ack_received:
                    assert self.hello_ack is not None
                    await both_hellos_sent.wait()
                    self.hello_ack_received = True
                    return self.hello_ack
                if self.heartbeat_ack_received:
                    await asyncio.Future()
                await self.heartbeat_ack_ready.wait()
                assert self.heartbeat_ack is not None
                self.heartbeat_ack_received = True
                return self.heartbeat_ack

            async def close(self, **kwargs) -> None:
                self.closed = True

        first = AcknowledgingWebSocket()
        second = AcknowledgingWebSocket()
        client = self._client()
        candidates = (
            DiscoveredTeacher(TEACHER_ID, "192.0.2.1", 8765, time.monotonic()),
            DiscoveredTeacher(TEACHER_ID, "192.0.2.2", 8765, time.monotonic()),
        )
        with patch(
            "classguard.agent.client.connect",
                new=AsyncMock(side_effect=(first, second)),
        ):
            result = await client._attempt_candidates(candidates, timeout=1)

        self.assertIsNotNone(result)
        assert result is not None
        session, _ = result
        self.assertEqual(first.confirm_count + second.confirm_count, 1)
        winner = first if first.confirm_count else second
        loser = second if winner is first else first
        await self._wait_until(lambda: loser.closed)
        self.assertTrue(loser.closed)
        await client._stop_session_tasks(session)
        await session.websocket.close()
        await client._stop_cleanup_tasks()

    async def test_preferred_address_failure_immediately_tries_other_candidates(
        self,
    ) -> None:
        client = self._client()
        preferred = DiscoveredTeacher(
            TEACHER_ID,
            "192.0.2.1",
            8765,
            time.monotonic(),
        )
        other = DiscoveredTeacher(
            TEACHER_ID,
            "192.0.2.2",
            8765,
            time.monotonic(),
        )
        attempted: list[str] = []
        prepare_handshake = client._prepare_handshake

        async def record_attempt(teacher: DiscoveredTeacher):
            attempted.append(teacher.ip)
            if teacher == preferred:
                raise OSError("connection refused")
            return await prepare_handshake(teacher)

        client._prepare_handshake = record_attempt
        websocket = self._fake_teacher_websocket(self.teacher_private_key)
        websocket.ack_heartbeats = False
        with (
            patch(
                "classguard.agent.client.connect",
                new=AsyncMock(return_value=websocket),
            ),
            patch(
                "classguard.agent.client.INITIAL_HEARTBEAT_ACK_TIMEOUT_SECONDS",
                0.01,
            ),
        ):
            started = time.monotonic()
            await client._attempt_round(CandidateRound(preferred, (other,)))

        self.assertEqual(attempted, [preferred.ip, other.ip])
        self.assertLess(time.monotonic() - started, 1)
        self.assertTrue(websocket.closed)

    async def test_cancelled_winner_closes_connections_and_drains_tasks(self) -> None:
        both_hellos_sent = asyncio.Event()
        hello_count = 0
        teacher_private_key = self.teacher_private_key
        preparation_tasks: list[asyncio.Task] = []

        class SilentAfterHelloAckWebSocket:
            def __init__(self) -> None:
                self.hello_ack: str | None = None
                self.hello_ack_received = False
                self.confirm_count = 0
                self.closed = False

            async def send(self, raw: str) -> None:
                nonlocal hello_count
                message = json.loads(raw)
                if message["type"] == "HELLO":
                    hello_count += 1
                    self.hello_ack = _signed_message(
                        teacher_private_key,
                        "HELLO_ACK",
                        TEACHER_ID,
                        DEVICE_UUID,
                        {
                            "client_nonce": message["payload"]["client_nonce"],
                            "server_nonce": secrets.token_hex(32),
                            "in_session": False,
                            "session_id": None,
                        },
                    )
                    if hello_count == 2:
                        both_hellos_sent.set()
                elif message["type"] == "HELLO_CONFIRM":
                    self.confirm_count += 1

            async def recv(self) -> str:
                if not self.hello_ack_received:
                    await both_hellos_sent.wait()
                    self.hello_ack_received = True
                    assert self.hello_ack is not None
                    return self.hello_ack
                await asyncio.Future()

            async def close(self, **kwargs) -> None:
                self.closed = True

        websockets = (SilentAfterHelloAckWebSocket(), SilentAfterHelloAckWebSocket())
        client = self._client()
        teachers = tuple(
            DiscoveredTeacher(
                TEACHER_ID,
                f"192.0.2.{index}",
                8765,
                time.monotonic(),
            )
                for index in (1, 2)
        )
        for teacher in teachers:
            client.candidates.add_beacon(teacher, teacher.last_seen)

        prepare_handshake = client._prepare_handshake

        async def track_preparation(teacher: DiscoveredTeacher):
            preparation_tasks.append(asyncio.current_task())
            return await prepare_handshake(teacher)

        client._prepare_handshake = track_preparation
        with patch(
                "classguard.agent.client.connect",
                new=AsyncMock(side_effect=websockets),
        ):
            result = await client._attempt_candidates(
                teachers,
                timeout=1,
                total_timeout=0.02,
            )

        self.assertIsNone(result)
        self.assertEqual(sum(ws.confirm_count for ws in websockets), 1)
        self.assertTrue(all(ws.closed for ws in websockets))
        self.assertTrue(all(task.done() for task in preparation_tasks))

    async def test_hello_ack_without_heartbeat_ack_is_deferred_one_round(self) -> None:
        client = self._client()
        client._retry_index = 4
        candidate = DiscoveredTeacher(
            TEACHER_ID,
            "192.0.2.1",
            8765,
            time.monotonic(),
        )
        other = DiscoveredTeacher(
            TEACHER_ID,
            "192.0.2.2",
            8765,
            time.monotonic(),
        )
        client.candidates.add_beacon(candidate, candidate.last_seen)
        client.candidates.add_beacon(other, other.last_seen)

        class AckWithoutHeartbeatWebSocket:
            def __init__(self) -> None:
                self.hello_ack: str | None = None
                self.hello_ack_received = False
                self.closed = False

            async def send(self, raw: str) -> None:
                message = json.loads(raw)
                if message["type"] == "HELLO":
                    self.hello_ack = _signed_message(
                        self_teacher_key,
                        "HELLO_ACK",
                        TEACHER_ID,
                        DEVICE_UUID,
                        {
                            "client_nonce": message["payload"]["client_nonce"],
                            "server_nonce": secrets.token_hex(32),
                            "in_session": False,
                            "session_id": None,
                        },
                    )

            async def recv(self) -> str:
                if not self.hello_ack_received:
                    assert self.hello_ack is not None
                    self.hello_ack_received = True
                    return self.hello_ack
                await asyncio.Future()

            async def close(self) -> None:
                self.closed = True

        self_teacher_key = self.teacher_private_key
        websocket = AckWithoutHeartbeatWebSocket()
        with (
            patch(
                "classguard.agent.client.connect",
                new=AsyncMock(return_value=websocket),
            ),
            patch(
                "classguard.agent.client.INITIAL_HEARTBEAT_ACK_TIMEOUT_SECONDS",
                0.02,
            ),
        ):
            result = await client._attempt_candidates((candidate,), timeout=0.02)

        self.assertIsNone(result)
        self.assertTrue(websocket.closed)
        self.assertEqual(client._retry_index, 4)
        candidate_round = client.candidates.begin_round(time.monotonic())
        self.assertEqual(
            tuple(item.ip for item in candidate_round.candidates),
            ("192.0.2.2",),
        )
        next_round = client.candidates.begin_round(time.monotonic())
        self.assertEqual(
            {item.ip for item in next_round.candidates},
            {"192.0.2.1", "192.0.2.2"},
        )

    async def test_other_teacher_beacons_are_ignored(self) -> None:
        client = self._client(teacher_id="teacher-1")
        updates = client.beacons
        watcher = asyncio.create_task(client._watch_addresses())
        try:
            updates.put_nowait(
                DiscoveredTeacher(
                    "neighbor",
                    "192.168.1.2",
                    8765,
                    time.monotonic(),
                ),
            )
            updates.put_nowait(
                DiscoveredTeacher(
                    "teacher-1",
                    "192.168.1.4",
                    8765,
                    time.monotonic(),
                ),
            )

            await self._wait_until(lambda: len(client.candidates) == 1)
            candidate_round = client.candidates.begin_round(time.monotonic())
            self.assertEqual(candidate_round.candidates[0].teacher_id, "teacher-1")
            self.assertEqual(candidate_round.candidates[0].ip, "192.168.1.4")
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)

    async def test_beacon_during_attempt_does_not_reset_backoff_or_cancel_it(
        self,
    ) -> None:
        client = self._client(teacher_id=TEACHER_ID)
        watcher = asyncio.create_task(client._watch_addresses())
        teacher = DiscoveredTeacher(
            TEACHER_ID,
            "192.168.1.1",
            8765,
            time.monotonic(),
        )
        started = asyncio.Event()
        finish = asyncio.Event()

        async def attempt(*args, **kwargs):
            started.set()
            await finish.wait()
            return None

        client._attempt_candidates = attempt
        client._retry_index = 3
        round_task = asyncio.create_task(
            client._attempt_round(CandidateRound(teacher, ())),
        )
        try:
            await asyncio.wait_for(started.wait(), timeout=1)
            client.beacons.put_nowait(
                DiscoveredTeacher(
                    TEACHER_ID,
                    "192.168.1.2",
                    8765,
                    time.monotonic(),
                ),
            )
            await self._wait_until(lambda: len(client.candidates) == 1)
            self.assertFalse(round_task.done())
            self.assertEqual(client._retry_index, 3)
            finish.set()
            self.assertIsNone(await round_task)
        finally:
            finish.set()
            if not round_task.done():
                round_task.cancel()
            await asyncio.gather(round_task, return_exceptions=True)
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)

    async def test_empty_candidate_store_waits_without_advancing_backoff(self) -> None:
        client = self._client()
        client._retry_index = 3
        watcher = asyncio.create_task(client._watch_addresses())
        round_task = asyncio.create_task(client._next_round())
        try:
            await asyncio.sleep(0)
            self.assertFalse(round_task.done())
            self.assertEqual(client._retry_index, 3)

            client.beacons.put_nowait(
                DiscoveredTeacher(
                    TEACHER_ID,
                    "192.168.1.10",
                    8765,
                    time.monotonic(),
                ),
            )
            candidate_round = await asyncio.wait_for(round_task, timeout=1)
            self.assertEqual(len(candidate_round.candidates), 1)
            self.assertEqual(client._retry_index, 3)
        finally:
            if not round_task.done():
                round_task.cancel()
            watcher.cancel()
            await asyncio.gather(round_task, watcher, return_exceptions=True)

    async def _wait_until(self, predicate) -> None:
        async with asyncio.timeout(1):
            while not predicate():
                await asyncio.sleep(0.01)

    async def test_missing_heartbeat_ack_times_out(self) -> None:
        class NoAckConnection:
            sent: list[str] = []

            async def send(self, message: str) -> None:
                self.sent.append(message)

            async def recv(self) -> str:
                await asyncio.Future()

        client = self._client()
        client._retry_index = 3
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        session = AuthenticatedConnection(NoAckConnection(), "test-conn")
        session.heartbeat_acknowledged = True
        session.last_heartbeat_ack_at = time.monotonic()
        with (
            patch("classguard.agent.client.HEARTBEAT_INTERVAL_SECONDS", 0.005),
            patch("classguard.agent.client.HEARTBEAT_ACK_TIMEOUT_SECONDS", 0.02),
        ):
            with self.assertRaisesRegex(TimeoutError, "No HEARTBEAT_ACK"):
                await client._heartbeat_session(session, teacher)
        self.assertEqual(client._retry_index, 3)
        self.assertGreaterEqual(len(session.websocket.sent), 1)

    async def test_missing_heartbeat_ack_reconnects(self) -> None:
        class NoAckConnection:
            async def send(self, message: str) -> None:
                return None

            async def recv(self) -> str:
                await asyncio.Future()

            async def close(self) -> None:
                return None

        client = self._client()
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        first_session = AuthenticatedConnection(NoAckConnection(), "first")
        first_session.heartbeat_acknowledged = True
        first_session.last_heartbeat_ack_at = time.monotonic()
        second_session = AuthenticatedConnection(NoAckConnection(), "second")
        reconnected = asyncio.Event()
        session_calls = 0
        original_heartbeat_session = client._heartbeat_session

        async def heartbeat_session(session, session_teacher):
            nonlocal session_calls
            session_calls += 1
            if session_calls == 1:
                await original_heartbeat_session(session, session_teacher)
            reconnected.set()
            raise asyncio.CancelledError

        client._next_round = AsyncMock(return_value=CandidateRound(None, (teacher,)))
        client._attempt_round = AsyncMock(
            side_effect=((first_session, teacher), (second_session, teacher)),
        )
        client._heartbeat_session = heartbeat_session
        client_task = asyncio.create_task(client.run())
        try:
            with (
                patch("classguard.agent.client.HEARTBEAT_INTERVAL_SECONDS", 0.005),
                patch("classguard.agent.client.HEARTBEAT_ACK_TIMEOUT_SECONDS", 0.02),
                patch("classguard.agent.client.RETRY_DELAYS_SECONDS", (0.001,)),
            ):
                await asyncio.wait_for(reconnected.wait(), timeout=1)
        finally:
            if not client_task.done():
                client_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await client_task
        self.assertEqual(client._attempt_round.await_count, 2)

    async def test_invalid_ack_type_and_sequence_are_rejected(self) -> None:
        class InvalidAckConnection:
            def __init__(self) -> None:
                self.close_args: tuple[int, str] | None = None

            async def close(self, *, code: int, reason: str) -> None:
                self.close_args = (code, reason)

        client = self._client()
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        cases = (
            ("CMD_ACK", 1),
            ("HEARTBEAT_ACK", 2),
        )
        for message_type, seq in cases:
            with self.subTest(message_type=message_type, seq=seq):
                websocket = InvalidAckConnection()
                session = AuthenticatedConnection(websocket, "test-conn")
                message = _signed_message(
                    self.teacher_private_key,
                    message_type,
                    TEACHER_ID,
                    DEVICE_UUID,
                    {"server_ts": 1, "policy_ver": "dev"},
                    conn_id=session.conn_id,
                    seq=seq,
                )
                with self.assertRaises(ValueError):
                    await client._process_session_message(
                        session,
                        teacher,
                        message,
                    )
                self.assertIsNone(websocket.close_args)

    async def test_session_commands_ack_idempotent_transitions(self) -> None:
        class RecordingConnection:
            def __init__(self) -> None:
                self.sent: list[str] = []

            async def send(self, message: str) -> None:
                self.sent.append(message)

        client = self._client()
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        websocket = RecordingConnection()
        session = AuthenticatedConnection(websocket, "test-conn")
        inbound = (
            ("SESSION_START", {"session_id": "lesson-1", "max_duration_sec": 60}),
            ("SESSION_START", {"session_id": "lesson-1", "max_duration_sec": 60}),
            ("SESSION_START", {"session_id": "lesson-2", "max_duration_sec": 60}),
            ("SESSION_END", {"session_id": "lesson-2"}),
            ("SESSION_END", {"session_id": "lesson-1"}),
            ("SESSION_END", {"session_id": "lesson-1"}),
            ("SESSION_START", {"session_id": "lesson-3", "max_duration_sec": 0}),
        )
        responses = []
        for seq, (message_type, payload) in enumerate(inbound, start=1):
            raw_message = _signed_message(
                self.teacher_private_key,
                message_type,
                TEACHER_ID,
                DEVICE_UUID,
                payload,
                conn_id=session.conn_id,
                seq=seq,
            )
            request = json.loads(raw_message)
            await client._process_session_message(
                session,
                teacher,
                raw_message,
            )
            response = json.loads(websocket.sent[-1])
            self.assertEqual(response["payload"]["ref_msg_id"], request["msg_id"])
            responses.append(response)

        self.assertEqual(
            [response["type"] for response in responses],
            [
                "CMD_ACK",
                "CMD_ACK",
                "CMD_ERR",
                "CMD_ERR",
                "CMD_ACK",
                "CMD_ACK",
                "CMD_ERR",
            ],
        )
        self.assertEqual(
            [response["seq"] for response in responses],
            [1, 2, 3, 4, 5, 6, 7],
        )
        self.assertEqual(responses[2]["payload"]["code"], "lesson_already_active")
        self.assertEqual(responses[3]["payload"]["code"], "session_id_mismatch")
        self.assertEqual(responses[6]["payload"]["code"], "invalid_session_start")
        self.assertFalse(client.lesson.is_active)

    async def test_session_messages_share_one_locked_sequence(self) -> None:
        class RecordingConnection:
            def __init__(self) -> None:
                self.sent: list[str] = []

            async def send(self, message: str) -> None:
                self.sent.append(message)

        client = self._client()
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        websocket = RecordingConnection()
        session = AuthenticatedConnection(websocket, "test-conn")
        await client._send_session_message(
            session,
            teacher,
            "HEARTBEAT",
            {"status": "online", "in_session": False},
        )
        await client._send_session_message(
            session,
            teacher,
            "CMD_ACK",
            {"ref_msg_id": str(uuid4())},
        )

        sent = [json.loads(message) for message in websocket.sent]
        self.assertEqual(
            [(message["type"], message["seq"]) for message in sent],
            [("HEARTBEAT", 1), ("CMD_ACK", 2)],
        )

    async def test_heartbeat_clears_session_flag_after_deadline(self) -> None:
        class RecordingConnection:
            def __init__(self) -> None:
                self.sent: list[str] = []

            async def send(self, message: str) -> None:
                self.sent.append(message)

        now = [100.0]
        client = self._client()
        client.lesson = LessonState(lambda: now[0])
        client.lesson.start("lesson-1", 10)
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        websocket = RecordingConnection()
        session = AuthenticatedConnection(websocket, "test-conn")

        await client._send_session_message(
            session,
            teacher,
            "HEARTBEAT",
            client._heartbeat_payload(),
        )
        now[0] += 10
        await client._send_session_message(
            session,
            teacher,
            "HEARTBEAT",
            client._heartbeat_payload(),
        )

        payloads = [json.loads(raw)["payload"] for raw in websocket.sent]
        self.assertEqual(
            [payload["in_session"] for payload in payloads],
            [True, False],
        )

    async def test_initial_heartbeat_ack_uses_short_timeout(self) -> None:
        client = self._client()
        client._retry_index = 4
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        websocket = self._fake_teacher_websocket(self.teacher_private_key)
        pending = PendingHandshake(
            websocket=websocket,
            teacher=teacher,
            client_nonce=secrets.token_hex(32),
            server_nonce=secrets.token_hex(32),
        )

        async def no_ack():
            await asyncio.Future()

        websocket.recv = no_ack

        with patch(
                "classguard.agent.client.INITIAL_HEARTBEAT_ACK_TIMEOUT_SECONDS",
                0.02,
        ):
            with self.assertRaisesRegex(TimeoutError, "0.02 seconds"):
                await client._complete_handshake(pending)

        self.assertEqual(client._retry_index, 4)

    async def test_hello_ack_reconciliation_waits_for_first_heartbeat_ack(self) -> None:
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        client = self._client()
        client.lesson.start("lesson-1", 60)
        websocket = self._fake_teacher_websocket(self.teacher_private_key)

        async def no_ack() -> str:
            await asyncio.Future()

        websocket.recv = no_ack
        pending = PendingHandshake(
            websocket=websocket,
            teacher=teacher,
            client_nonce=secrets.token_hex(32),
            server_nonce=secrets.token_hex(32),
            teacher_in_session=False,
        )
        with patch(
                "classguard.agent.client.INITIAL_HEARTBEAT_ACK_TIMEOUT_SECONDS",
                0.01,
        ):
            with self.assertRaises(TimeoutError):
                await client._complete_handshake(pending)
        self.assertEqual(client.lesson.active_session_id, "lesson-1")

        client = self._client()
        client.lesson.start("lesson-1", 60)
        pending = PendingHandshake(
            websocket=self._fake_teacher_websocket(self.teacher_private_key),
            teacher=teacher,
            client_nonce=secrets.token_hex(32),
            server_nonce=secrets.token_hex(32),
            teacher_in_session=False,
        )
        session = await client._complete_handshake(pending)
        self.assertFalse(client.lesson.is_active)
        await session.websocket.close()

        client = self._client()
        client.lesson.start("lesson-1", 60)
        pending = PendingHandshake(
            websocket=self._fake_teacher_websocket(self.teacher_private_key),
            teacher=teacher,
            client_nonce=secrets.token_hex(32),
            server_nonce=secrets.token_hex(32),
            teacher_in_session=True,
            teacher_session_id="lesson-1",
        )
        session = await client._complete_handshake(pending)
        self.assertEqual(client.lesson.active_session_id, "lesson-1")
        await session.websocket.close()

    async def test_first_valid_heartbeat_ack_resets_reconnect_backoff(self) -> None:
        client = self._client()
        client._retry_index = 4
        teacher = DiscoveredTeacher(TEACHER_ID, "127.0.0.1", 8765, 1)
        conn_id = "test-conn"

        class AckConnection:
            ack_sent = False

            async def send(self, message: str) -> None:
                return None

            async def recv(self) -> str:
                if self.ack_sent:
                    await asyncio.Future()
                self.ack_sent = True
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
