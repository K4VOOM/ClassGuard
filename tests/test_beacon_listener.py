import unittest
from unittest.mock import patch

from classguard.agent.listener import TeacherListener
from classguard.teacher.beacon import BeaconBroadcaster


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

        with patch("classguard.agent.listener.logger.info") as log_info:
            listener._remember_teacher(first, 1.0)
            listener._remember_teacher(same_endpoint, 2.0)
            listener._remember_teacher(changed_port, 3.0)
            listener._remember_teacher(changed_ip, 4.0)

        self.assertEqual(log_info.call_count, 3)
        self.assertEqual(listener.teachers["teacher-1"].ip, "192.168.1.11")
        self.assertEqual(listener.teachers["teacher-1"].ws_port, 8766)

    def test_constructor_rejects_invalid_timeouts(self) -> None:
        for timeout in (0, -1, float("inf"), float("nan"), True):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    TeacherListener(teacher_timeout=timeout)
                with self.assertRaises(ValueError):
                    TeacherListener(receive_timeout=timeout)


if __name__ == "__main__":
    unittest.main()
