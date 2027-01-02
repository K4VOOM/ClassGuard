import asyncio
import queue
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from classguard.core.crypto import generate_key_pair
from classguard.teacher.runner import TeacherServerThread, _exception_reason


class TeacherServerThreadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.keys_dir = Path(self.temp_dir.name) / "agents"
        self.keys_dir.mkdir()
        self.private_key, _ = generate_key_pair()
        self.runners: list[TeacherServerThread] = []

    def tearDown(self) -> None:
        for runner in self.runners:
            if runner.is_alive:
                runner.stop()
                runner.join(2)
                self.assertFalse(runner.is_alive)
        self.temp_dir.cleanup()

    def _runner(self, *, port: int | None = None, **kwargs) -> TeacherServerThread:
        runner = TeacherServerThread(
            teacher_id="teacher-1",
            ws_port=port if port is not None else self._unused_port(),
            private_key=self.private_key,
            agent_public_keys_dir=self.keys_dir,
            **kwargs,
        )
        self.runners.append(runner)
        return runner

    @staticmethod
    def _unused_port() -> int:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    @staticmethod
    def _next_event(runner: TeacherServerThread):
        return runner.events.get(timeout=3)

    def test_exception_reason_includes_type_when_message_is_empty(self) -> None:
        reason = _exception_reason(
            ExceptionGroup("TaskGroup failed", [TimeoutError()]),
        )

        self.assertEqual(reason, "TimeoutError")

    def test_successful_start_snapshot_and_stop(self) -> None:
        class WaitingBeacon:
            def __init__(self, *_args, **_kwargs) -> None:
                self.started = asyncio.Event()

            async def run(self) -> None:
                self.started.set()
                await asyncio.Future()

        with patch(
                "classguard.teacher.runner.BeaconBroadcaster",
                WaitingBeacon,
        ):
            runner = self._runner()
            self.assertIsInstance(runner.events, queue.Queue)
            runner.start()
            started = self._next_event(runner)
            self.assertEqual(started.kind, "started")
            self.assertIsNone(started.reason)

            self.assertTrue(runner.request_snapshot())
            snapshot = self._next_event(runner)
            self.assertEqual(snapshot.kind, "snapshot")
            self.assertEqual(snapshot.devices, ())

            self.assertTrue(runner.stop())
            runner.join(3)

        self.assertFalse(runner.is_alive)
        stopped = self._next_event(runner)
        self.assertEqual(stopped.kind, "stopped")
        self.assertIsNone(stopped.reason)
        self.assertTrue(runner.events.empty())
        self.assertFalse(runner.request_snapshot())
        self.assertFalse(runner.stop())

    def test_second_lesson_start_returns_error_event(self) -> None:
        class WaitingBeacon:
            def __init__(self, *_args, **_kwargs) -> None:
                self.started = asyncio.Event()

            async def run(self) -> None:
                self.started.set()
                await asyncio.Future()

        with patch(
                "classguard.teacher.runner.BeaconBroadcaster",
                WaitingBeacon,
        ):
            runner = self._runner()
            runner.start()
            self.assertEqual(self._next_event(runner).kind, "started")
            self.assertTrue(runner.start_lesson(("device-1",), 60))
            started = self._next_event(runner)
            self.assertEqual(started.kind, "lesson_started")
            session_id = started.session_id
            offline = self._next_event(runner)
            self.assertEqual(offline.command_result.status, "offline")

            self.assertTrue(runner.start_lesson(("device-1",), 60))
            error = self._next_event(runner)
            self.assertEqual(error.kind, "lesson_error")
            self.assertIn("already active", error.reason)

            self.assertTrue(runner.end_lesson(session_id))
            ended = self._next_event(runner)
            self.assertEqual(ended.kind, "lesson_ended")
            self.assertEqual(ended.session_id, session_id)
            self.assertTrue(runner.stop())
            runner.join(3)

        self.assertEqual(self._next_event(runner).kind, "stopped")
        self.assertFalse(runner.is_alive)

    def test_port_in_use_reports_start_failed_and_terminates_thread(self) -> None:
        with (
            socket.socket() as occupied,
            patch("classguard.teacher.runner.logger.error") as log_error,
        ):
            occupied.bind(("0.0.0.0", 0))
            occupied.listen()
            port = occupied.getsockname()[1]
            runner = self._runner(port=port, startup_timeout=2)
            runner.start()
            failed = self._next_event(runner)
            runner.join(3)

        self.assertEqual(failed.kind, "start_failed")
        self.assertIn("OSError", failed.reason)
        log_error.assert_called_once()
        self.assertFalse(runner.is_alive)
        self.assertTrue(runner.events.empty())

    def test_stop_during_startup_reports_only_stopped(self) -> None:
        beacon_entered = threading.Event()

        class SlowStartingBeacon:
            def __init__(self, *_args, **_kwargs) -> None:
                self.started = asyncio.Event()

            async def run(self) -> None:
                beacon_entered.set()
                await asyncio.Future()

        with patch(
                "classguard.teacher.runner.BeaconBroadcaster",
                SlowStartingBeacon,
        ):
            runner = self._runner()
            runner.start()
            self.assertTrue(beacon_entered.wait(3))
            self.assertTrue(runner.stop())
            runner.join(3)

        self.assertFalse(runner.is_alive)
        stopped = self._next_event(runner)
        self.assertEqual(stopped.kind, "stopped")
        self.assertIsNone(stopped.reason)
        self.assertTrue(runner.events.empty())

    def test_startup_timeout_reports_timeout_error_and_terminates_thread(self) -> None:
        class SlowStartingBeacon:
            def __init__(self, *_args, **_kwargs) -> None:
                self.started = asyncio.Event()

            async def run(self) -> None:
                await asyncio.Future()

        with (
            patch(
                "classguard.teacher.runner.BeaconBroadcaster",
                SlowStartingBeacon,
            ),
            patch("classguard.teacher.runner.logger.error") as log_error,
        ):
            runner = self._runner(startup_timeout=0.02)
            runner.start()
            failed = self._next_event(runner)
            runner.join(3)

        self.assertEqual(failed.kind, "start_failed")
        self.assertEqual(failed.reason, "TimeoutError")
        log_error.assert_called_once()
        self.assertFalse(runner.is_alive)
        self.assertTrue(runner.events.empty())

    def test_beacon_failure_after_start_reports_reason_and_stops_thread(self) -> None:
        class FailingBeacon:
            def __init__(self, *_args, **_kwargs) -> None:
                self.started = asyncio.Event()

            async def run(self) -> None:
                self.started.set()
                await asyncio.sleep(0.05)
                raise OSError("beacon transport failed")

        with (
            patch("classguard.teacher.runner.BeaconBroadcaster", FailingBeacon),
            patch("classguard.teacher.runner.logger.error") as log_error,
        ):
            port = self._unused_port()
            runner = self._runner(port=port)
            runner.start()
            started = self._next_event(runner)
            stopped = self._next_event(runner)
            runner.join(3)

        self.assertEqual(started.kind, "started")
        self.assertEqual(stopped.kind, "stopped")
        self.assertIn("OSError", stopped.reason)
        self.assertIn("beacon transport failed", stopped.reason)
        log_error.assert_called_once()
        self.assertFalse(runner.is_alive)
        self.assertTrue(runner.events.empty())
        with socket.socket() as rebound:
            rebound.bind(("0.0.0.0", port))
            rebound.listen()


if __name__ == "__main__":
    unittest.main()
