import unittest
from uuid import uuid4

from classguard.teacher.device_list import DeviceList
from classguard.teacher.server import CommandResult, DeviceState, ServerEvent


def _device(
    device_uuid: str | None = None,
    *,
    pc_id: str | None = None,
    online: bool = False,
    status_since: float | None = None,
) -> DeviceState:
    return DeviceState(
        device_uuid=device_uuid or str(uuid4()),
        pc_id=pc_id,
        online=online,
        status_since=status_since,
    )


class DeviceListTests(unittest.TestCase):
    def test_initial_state(self) -> None:
        devices = DeviceList()

        self.assertEqual(devices.status, "starting")
        self.assertIsNone(devices.reason)
        self.assertEqual(devices.rows, ())
        self.assertFalse(devices.stale)

    def test_started_sets_running_and_clears_reason(self) -> None:
        devices = DeviceList()
        devices.apply(ServerEvent(kind="start_failed", reason="bind failed"))

        devices.apply(ServerEvent(kind="started"))

        self.assertEqual(devices.status, "running")
        self.assertIsNone(devices.reason)

    def test_start_failed_sets_failed_and_reason(self) -> None:
        devices = DeviceList()

        devices.apply(ServerEvent(kind="start_failed", reason="OSError: busy"))

        self.assertEqual(devices.status, "failed")
        self.assertEqual(devices.reason, "OSError: busy")
        self.assertFalse(devices.stale)

    def test_stopped_sets_reason_and_marks_rows_stale(self) -> None:
        devices = DeviceList()
        row = _device(pc_id="PC_2", online=True)
        devices.apply(ServerEvent(kind="snapshot", devices=(row,)))

        devices.apply(ServerEvent(kind="stopped", reason="OSError: beacon failed"))

        self.assertEqual(devices.status, "stopped")
        self.assertEqual(devices.reason, "OSError: beacon failed")
        self.assertTrue(devices.stale)
        self.assertEqual(devices.rows, (row,))

    def test_snapshot_replaces_all_rows(self) -> None:
        devices = DeviceList()
        first = _device(pc_id="PC_1")
        second = _device(pc_id="PC_2")
        devices.apply(ServerEvent(kind="snapshot", devices=(first, second)))

        replacement = _device(pc_id="PC_3")
        devices.apply(ServerEvent(kind="snapshot", devices=(replacement,)))

        self.assertEqual(devices.rows, (replacement,))

    def test_device_event_updates_existing_uuid_without_duplicate(self) -> None:
        devices = DeviceList()
        original = _device("device-1", pc_id="PC_1", online=False)
        updated = _device("device-1", pc_id="PC_1", online=True, status_since=10)
        devices.apply(ServerEvent(kind="snapshot", devices=(original,)))

        devices.apply(ServerEvent(kind="device", device=updated))

        self.assertEqual(devices.rows, (updated,))

    def test_device_event_before_started_adds_row(self) -> None:
        devices = DeviceList()
        row = _device(pc_id="PC_1")

        devices.apply(ServerEvent(kind="device", device=row))

        self.assertEqual(devices.status, "starting")
        self.assertEqual(devices.rows, (row,))

    def test_rows_sort_naturally_by_pc_id_then_uuid(self) -> None:
        devices = DeviceList()
        pc_10 = _device("uuid-10", pc_id="PC_10")
        unnamed_b = _device("uuid-2")
        pc_2 = _device("uuid-2a", pc_id="PC_2")
        unnamed_a = _device("uuid-1")

        devices.apply(
            ServerEvent(
                kind="snapshot",
                devices=(pc_10, unnamed_b, pc_2, unnamed_a),
            ),
        )

        self.assertEqual(
            devices.rows,
            (pc_2, pc_10, unnamed_a, unnamed_b),
        )

    def test_device_event_requires_payload(self) -> None:
        with self.assertRaisesRegex(ValueError, "device state"):
            DeviceList().apply(ServerEvent(kind="device"))

    def test_lesson_errors_and_command_results_are_retained(self) -> None:
        devices = DeviceList()
        result = CommandResult(
            device_uuid="device-1",
            msg_id="message-1",
            command_type="SESSION_START",
            status="no_response",
            detail="No response before timeout",
        )

        devices.apply(ServerEvent(kind="lesson_error", reason="already active"))
        devices.apply(ServerEvent(kind="command_result", command_result=result))

        self.assertEqual(devices.lesson_error, "already active")
        self.assertEqual(
            devices.command_results[("device-1", "message-1")],
            result,
        )

    def test_unknown_event_kind_is_rejected(self) -> None:
        event = ServerEvent(kind="other")  # type: ignore[arg-type]

        with self.assertRaisesRegex(ValueError, "unsupported server event"):
            DeviceList().apply(event)


if __name__ == "__main__":
    unittest.main()
