import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

MAX_LESSON_DURATION_SECONDS = 3600

LessonStartResult = Literal["started", "duplicate", "conflict"]
LessonEndResult = Literal["ended", "no_active_lesson", "conflict"]


@dataclass(frozen=True)
class ActiveLesson:
    session_id: str
    deadline: float


class LessonState:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._active: ActiveLesson | None = None

    @property
    def active_session_id(self) -> str | None:
        self._expire_if_needed()
        return self._active.session_id if self._active is not None else None

    @property
    def is_active(self) -> bool:
        return self.active_session_id is not None

    @property
    def remaining_seconds(self) -> int | None:
        self._expire_if_needed()
        if self._active is None:
            return None
        return max(0, math.floor(self._active.deadline - self._clock()))

    def start(
        self,
        session_id: str,
        max_duration_sec: int,
    ) -> LessonStartResult:
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("session_id must be a non-empty string")
        if (
                not isinstance(max_duration_sec, int)
                or isinstance(max_duration_sec, bool)
                or not 1 <= max_duration_sec <= MAX_LESSON_DURATION_SECONDS
        ):
            raise ValueError(
                "max_duration_sec must be between 1 and "
                f"{MAX_LESSON_DURATION_SECONDS}",
            )

        now = self._clock()
        self._expire_if_needed(now)
        deadline = now + max_duration_sec
        if self._active is None:
            self._active = ActiveLesson(session_id, deadline)
            return "started"
        if self._active.session_id != session_id:
            return "conflict"

        self._active = ActiveLesson(
            session_id,
            min(self._active.deadline, deadline),
        )
        return "duplicate"

    def end(self, session_id: str) -> LessonEndResult:
        self._expire_if_needed()
        if self._active is None:
            return "no_active_lesson"
        if session_id != self._active.session_id:
            return "conflict"
        self._active = None
        return "ended"

    def reconcile(self, in_session: bool, session_id: str | None) -> bool:
        self._expire_if_needed()
        if self._active is None:
            return False
        if in_session and session_id == self._active.session_id:
            return True
        self._active = None
        return False

    def _expire_if_needed(self, now: float | None = None) -> None:
        if self._active is not None:
            current_time = self._clock() if now is None else now
            if current_time >= self._active.deadline:
                self._active = None
