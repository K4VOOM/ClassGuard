import re
from typing import Literal

from classguard.teacher.server import CommandResult, DeviceState, ServerEvent

DeviceListStatus = Literal["starting", "running", "failed", "stopped"]


class DeviceList:
    def __init__(self) -> None:
        self.status: DeviceListStatus = "starting"
        self.reason: str | None = None
        self.stale = False
        self._devices: dict[str, DeviceState] = {}
        self.lesson_session_id: str | None = None
        self.lesson_error: str | None = None
        self.command_results: dict[tuple[str, str | None], CommandResult] = {}

    @property
    def rows(self) -> tuple[DeviceState, ...]:
        return tuple(sorted(self._devices.values(), key=_device_sort_key))

    def apply(self, event: ServerEvent) -> None:
        if event.kind == "started":
            self.status = "running"
            self.reason = None
            self.stale = False
            self.lesson_error = None
        elif event.kind == "start_failed":
            self.status = "failed"
            self.reason = event.reason
        elif event.kind == "stopped":
            self.status = "stopped"
            self.reason = event.reason
            self.stale = True
        elif event.kind == "snapshot":
            self._devices = {
                device.device_uuid: device
                for device in event.devices
            }
            self.stale = False
        elif event.kind == "device":
            if event.device is None:
                raise ValueError("device event must contain a device state")
            self._devices[event.device.device_uuid] = event.device
        elif event.kind == "lesson_started":
            if event.session_id is None:
                raise ValueError("lesson_started event must contain a session_id")
            self.lesson_session_id = event.session_id
            self.lesson_error = None
        elif event.kind == "lesson_ended":
            if self.lesson_session_id == event.session_id:
                self.lesson_session_id = None
        elif event.kind == "lesson_error":
            self.lesson_error = event.reason or "Could not change lesson state"
        elif event.kind == "command_result":
            if event.command_result is None:
                raise ValueError("command_result event must contain a result")
            result = event.command_result
            self.command_results[(result.device_uuid, result.msg_id)] = result
        else:
            raise ValueError(f"unsupported server event kind: {event.kind}")


def _device_sort_key(device: DeviceState) -> tuple[object, ...]:
    if device.pc_id:
        return (0, _natural_key(device.pc_id), device.device_uuid)
    return (1, _natural_key(device.device_uuid), device.device_uuid)


def _natural_key(value: str) -> tuple[tuple[int, int | str], ...]:
    return tuple(
        (0, int(part)) if part.isdigit() else (1, part.casefold())
            for part in re.split(r"(\d+)", value)
    )
