import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

from websockets.asyncio.client import connect

from classguard.agent.client import AgentClient, load_or_create_device_uuid
from classguard.agent.listener import DiscoveredTeacher
from classguard.core.protocol import make_envelope
from classguard.teacher.server import TeacherServer


def _message(message_type: str, device_uuid: str, payload: dict) -> str:
    return json.dumps(
        make_envelope(
            message_type=message_type,
            msg_id=str(uuid4()),
            nonce=str(uuid4()),
            sender=device_uuid,
            recipient="teacher-1",
            payload=payload,
        ),
    )


class TeacherServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server = TeacherServer("teacher-1", 0, host="127.0.0.1")
        self.server_task = asyncio.create_task(self.server.run())
        await asyncio.wait_for(self.server.started.wait(), timeout=2)

    async def asyncTearDown(self) -> None:
        self.server_task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await self.server_task

    async def _hello(self, connection, device_uuid: str, pc_id: str) -> None:
        await connection.send(
            _message(
                "HELLO",
                device_uuid,
                {"device_uuid": device_uuid, "pc_id": pc_id},
            ),
        )

    async def _heartbeat(self, connection, device_uuid: str) -> dict:
        await connection.send(
            _message(
                "HEARTBEAT",
                device_uuid,
                {"status": "online", "in_session": False},
            ),
        )
        return json.loads(await asyncio.wait_for(connection.recv(), timeout=1))

    async def test_duplicate_device_replaces_connection_without_offline_log(
        self,
    ) -> None:
        device_uuid = "device-1"
        with patch("classguard.teacher.server.logger.info") as log_info:
            first = await connect(f"ws://127.0.0.1:{self.server.port}")
            await self._hello(first, device_uuid, "PC_1")
            await self._heartbeat(first, device_uuid)

            second = await connect(f"ws://127.0.0.1:{self.server.port}")
            await self._hello(second, device_uuid, "PC_1")
            ack = await self._heartbeat(second, device_uuid)
            self.assertEqual(ack["type"], "HEARTBEAT_ACK")

            await asyncio.wait_for(first.wait_closed(), timeout=1)
            await asyncio.sleep(0)
            self.assertEqual(
                self.server.sessions[device_uuid].connection.remote_address,
                second.local_address,
            )
            self.assertTrue(
                any("онлайн" in call.args[0] for call in log_info.call_args_list),
            )
            self.assertFalse(
                any("офлайн" in call.args[0] for call in log_info.call_args_list),
            )

            await second.close()
            await self._wait_until(lambda: device_uuid not in self.server.sessions)
            self.assertTrue(
                any("офлайн" in call.args[0] for call in log_info.call_args_list),
            )

    async def test_heartbeat_timeout_marks_device_offline(self) -> None:
        server = TeacherServer(
            "teacher-1",
            0,
            host="127.0.0.1",
            heartbeat_timeout=0.1,
        )
        server_task = asyncio.create_task(server.run())
        await asyncio.wait_for(server.started.wait(), timeout=2)
        try:
            connection = await connect(f"ws://127.0.0.1:{server.port}")
            await self._hello(connection, "device-timeout", "PC_timeout")
            await asyncio.wait_for(connection.wait_closed(), timeout=1)
            self.assertNotIn("device-timeout", server.sessions)
        finally:
            server_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await server_task

    async def test_agent_reconnects_to_same_address_after_server_restart(self) -> None:
        port = self.server.port
        updates: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue()
        updates.put_nowait(
            DiscoveredTeacher(
                teacher_id="teacher-1",
                ip="127.0.0.1",
                ws_port=port,
                last_seen=0,
            ),
        )
        client = AgentClient(updates, device_uuid="device-restart", pc_id="PC_restart")

        with (
            patch("classguard.agent.client.HEARTBEAT_INTERVAL_SECONDS", 0.05),
            patch("classguard.agent.client.RETRY_DELAYS_SECONDS", (0.05, 0.1)),
            patch("classguard.agent.client.ONGOING_RETRY_DELAY_SECONDS", 0.1),
        ):
            client_task = asyncio.create_task(client.run())
            try:
                await asyncio.wait_for(
                    self._wait_until(
                        lambda: "device-restart" in self.server.sessions,
                    ),
                    timeout=2,
                )

                self.server_task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await self.server_task

                restarted = TeacherServer("teacher-1", port, host="127.0.0.1")
                restarted_task = asyncio.create_task(restarted.run())
                await asyncio.wait_for(restarted.started.wait(), timeout=2)
                try:
                    await asyncio.wait_for(
                        self._wait_until(
                            lambda: "device-restart" in restarted.sessions,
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
    async def test_device_uuid_is_persisted_and_reused(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "device_uuid"

            first = load_or_create_device_uuid(path)
            second = load_or_create_device_uuid(path)

            self.assertEqual(first, second)
            self.assertEqual(str(UUID(first)), first)

    async def test_connect_disables_environment_proxy_discovery(self) -> None:
        updates: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue()
        client = AgentClient(updates, device_uuid="device-1", pc_id="PC_1")
        teacher = DiscoveredTeacher("teacher-1", "127.0.0.1", 8765, 1)
        connection = AsyncMock()
        with patch(
                "classguard.agent.client.connect",
                new=AsyncMock(return_value=connection),
        ) as connect_mock:
            await client._open_connection(teacher)

        self.assertIsNone(connect_mock.await_args.kwargs["proxy"])

    async def test_other_teacher_beacons_are_ignored(self) -> None:
        updates: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue()
        expected = DiscoveredTeacher("teacher-1", "192.168.1.1", 8765, 1)
        client = AgentClient(
            updates,
            device_uuid="device-1",
            pc_id="PC_1",
            teacher_id="teacher-1",
        )
        updates.put_nowait(DiscoveredTeacher("neighbor", "192.168.1.2", 8765, 1))
        updates.put_nowait(expected)
        self.assertEqual(await client._latest_queued_teacher(), expected)

        watcher = asyncio.create_task(client._watch_addresses())
        try:
            updates.put_nowait(
                DiscoveredTeacher("neighbor", "192.168.1.3", 8765, 2),
            )
            updates.put_nowait(
                DiscoveredTeacher("teacher-1", "192.168.1.4", 8765, 3),
            )
            updates.put_nowait(
                DiscoveredTeacher("neighbor", "192.168.1.5", 8765, 4),
            )

            await asyncio.wait_for(client._address_changed.wait(), timeout=1)
            self.assertEqual(client._teacher.ip, "192.168.1.4")
        finally:
            watcher.cancel()
            await asyncio.gather(watcher, return_exceptions=True)

    async def test_newest_address_interrupts_reconnect_pause(self) -> None:
        updates: asyncio.Queue[DiscoveredTeacher] = asyncio.Queue()
        client = AgentClient(
            updates,
            device_uuid="device-1",
            pc_id="PC_1",
            teacher_id="teacher-1",
        )
        client._teacher = DiscoveredTeacher("teacher-1", "192.168.1.1", 8765, 1)
        watcher = asyncio.create_task(client._watch_addresses())
        retry = asyncio.create_task(client._wait_before_retry(30))
        try:
            updates.put_nowait(DiscoveredTeacher("teacher-1", "192.168.1.2", 8765, 2))
            updates.put_nowait(DiscoveredTeacher("teacher-1", "192.168.1.3", 8765, 3))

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

        client = AgentClient(asyncio.Queue(), device_uuid="device-1", pc_id="PC_1")
        teacher = DiscoveredTeacher("teacher-1", "127.0.0.1", 8765, 1)
        with patch("classguard.agent.client.HEARTBEAT_ACK_TIMEOUT_SECONDS", 0.02):
            with self.assertRaisesRegex(TimeoutError, "No HEARTBEAT_ACK"):
                await client._heartbeat_session(NoAckConnection(), teacher)
