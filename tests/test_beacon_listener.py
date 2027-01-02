import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from classguard.agent.listener import DiscoveryProtocol, TeacherListener
from classguard.core.discovery import pack_discovery_beacon
from classguard.core.protocol import DISCOVERY_PORT
from classguard.teacher.beacon import BeaconBroadcaster, BeaconProtocol


class BeaconBroadcasterTests(unittest.TestCase):
    def test_constructor_rejects_invalid_teacher_and_port(self) -> None:
        invalid_values = (
            ("", 8765),
            ("teacher-1", 0),
            ("teacher-1", 65536),
            ("teacher-1", True),
            (None, 8765),
        )
        for teacher_id, ws_port in invalid_values:
            with self.subTest(teacher_id=teacher_id, ws_port=ws_port):
                with self.assertRaises(ValueError):
                    BeaconBroadcaster(teacher_id, ws_port)

    def test_constructor_rejects_invalid_interval(self) -> None:
        for interval in (0, -1, float("inf"), float("nan"), True):
            with self.subTest(interval=interval):
                with self.assertRaises(ValueError):
                    BeaconBroadcaster("teacher-1", 8765, interval=interval)

    def test_error_received_logs_at_most_once_per_30_seconds(self) -> None:
        loop = asyncio.new_event_loop()
        protocol = BeaconProtocol(loop.create_future())
        with (
            patch(
                "classguard.teacher.beacon.time.monotonic",
                side_effect=(100.0, 110.0, 130.0),
            ),
            patch("classguard.teacher.beacon.logger.warning") as log_warning,
        ):
            protocol.error_received(OSError("network unavailable"))
            protocol.error_received(OSError("network unavailable"))
            protocol.error_received(OSError("network unavailable"))
        loop.close()

        self.assertEqual(log_warning.call_count, 2)

    def test_started_is_set_after_endpoint_creation_and_sendto(self) -> None:
        async def check_started() -> None:
            loop = asyncio.get_running_loop()
            connection_closed = loop.create_future()
            protocol = BeaconProtocol(connection_closed)
            send_called = asyncio.Event()

            class Transport:
                def sendto(self, _packet, _destination) -> None:
                    send_called.set()

                def close(self) -> None:
                    pass

            transport = Transport()
            broadcaster = BeaconBroadcaster("teacher-1", 8765)
            with patch.object(
                    loop,
                    "create_datagram_endpoint",
                    new=AsyncMock(return_value=(transport, protocol)),
            ) as create_endpoint:
                task = asyncio.create_task(broadcaster.run())
                try:
                    await asyncio.wait_for(broadcaster.started.wait(), timeout=1)
                    self.assertTrue(send_called.is_set())
                    create_endpoint.assert_awaited_once()
                    self.assertTrue(
                        create_endpoint.await_args.kwargs["allow_broadcast"],
                    )
                finally:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)

        asyncio.run(check_started())


class TeacherListenerTests(unittest.TestCase):
    def test_logs_teacher_endpoint_changes_once_per_change(self) -> None:
        listener = TeacherListener()
        first = {
            "teacher_id": "teacher-1",
            "ip": "192.168.1.10",
            "ws_port": 8765,
        }
        same_endpoint = {**first}
        changed_port = {**first, "ws_port": 8766}
        changed_ip = {**changed_port, "ip": "192.168.1.11"}

        with (
            patch("classguard.agent.listener.logger.info") as log_info,
            patch("classguard.agent.listener.logger.debug") as log_debug,
        ):
            new_teacher = listener._remember_teacher(first, 1.0)
            unchanged_teacher = listener._remember_teacher(same_endpoint, 2.0)
            changed_port_teacher = listener._remember_teacher(changed_port, 3.0)
            changed_ip_teacher = listener._remember_teacher(changed_ip, 4.0)

        self.assertEqual(log_info.call_count, 1)
        self.assertEqual(log_debug.call_count, 2)
        self.assertIsNotNone(new_teacher)
        self.assertIsNone(unchanged_teacher)
        self.assertIsNotNone(changed_port_teacher)
        self.assertIsNotNone(changed_ip_teacher)
        self.assertEqual(listener.teachers["teacher-1"].ip, "192.168.1.11")
        self.assertEqual(listener.teachers["teacher-1"].ws_port, 8766)

    def test_constructor_rejects_invalid_timeouts(self) -> None:
        for timeout in (0, -1, float("inf"), float("nan"), True):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    TeacherListener(teacher_timeout=timeout)

    def test_discovered_teacher_cache_is_bounded(self) -> None:
        listener = TeacherListener()

        for index in range(100):
            listener._remember_teacher(
                {
                    "teacher_id": f"teacher-{index}",
                    "ip": f"192.0.2.{index % 254 + 1}",
                    "ws_port": 8000 + index,
                },
                float(index),
            )

        self.assertEqual(len(listener.teachers), 64)
        self.assertNotIn("teacher-0", listener.teachers)
        self.assertIn("teacher-99", listener.teachers)

    def test_datagram_protocol_queues_only_new_or_changed_addresses(self) -> None:
        async def check_updates() -> None:
            listener = TeacherListener()
            protocol = DiscoveryProtocol(
                listener,
                asyncio.get_running_loop().create_future(),
            )

            def receive(ip: str, port: int) -> None:
                packet = pack_discovery_beacon("teacher-1", port, "nonce")
                protocol.datagram_received(packet, (ip, DISCOVERY_PORT))

            receive("192.168.1.10", 8765)
            first_update = listener.updates.get_nowait()
            self.assertEqual(first_update.ip, "192.168.1.10")
            self.assertEqual(first_update.ws_port, 8765)
            first_beacon = listener.beacons.get_nowait()
            self.assertEqual(first_beacon.ip, "192.168.1.10")

            receive("192.168.1.10", 8765)
            self.assertTrue(listener.updates.empty())
            refreshed_beacon = listener.beacons.get_nowait()
            self.assertEqual(refreshed_beacon.ip, "192.168.1.10")
            self.assertGreater(refreshed_beacon.last_seen, first_beacon.last_seen)

            receive("192.168.1.11", 8765)
            changed_update = listener.updates.get_nowait()
            self.assertEqual(changed_update.ip, "192.168.1.11")
            self.assertEqual(changed_update.ws_port, 8765)
            changed_beacon = listener.beacons.get_nowait()
            self.assertEqual(changed_beacon.ip, "192.168.1.11")

        asyncio.run(check_updates())

    def test_protocol_errors_are_logged(self) -> None:
        async def check_error_callback() -> None:
            closed = asyncio.get_running_loop().create_future()
            protocol = DiscoveryProtocol(TeacherListener(), closed)
            with patch("classguard.agent.listener.logger.warning") as log_warning:
                protocol.error_received(OSError("receive failed"))
            log_warning.assert_called_once()

        asyncio.run(check_error_callback())

    def test_unexpected_connection_loss_is_logged_and_ends_run(self) -> None:
        async def check_connection_lost() -> None:
            closed = asyncio.get_running_loop().create_future()
            protocol = DiscoveryProtocol(TeacherListener(), closed)
            with patch("classguard.agent.listener.logger.error") as log_error:
                protocol.connection_lost(None)
                log_error.assert_called_once()
            with self.assertRaisesRegex(
                    RuntimeError,
                    "UDP discovery transport closed unexpectedly",
            ):
                await closed

        asyncio.run(check_connection_lost())


if __name__ == "__main__":
    unittest.main()
