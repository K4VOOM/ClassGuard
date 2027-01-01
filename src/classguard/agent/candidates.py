import math
from dataclasses import dataclass

from classguard.agent.listener import DiscoveredTeacher

CandidateKey = tuple[str, str, int]

DEFAULT_MAX_CANDIDATES = 8
DEFAULT_MAX_CANDIDATES_PER_IP = 2
DEFAULT_CANDIDATE_TIMEOUT_SECONDS = 15.0


@dataclass(frozen=True)
class _Candidate:
    teacher: DiscoveredTeacher
    last_seen: float


@dataclass(frozen=True)
class CandidateRound:
    preferred: DiscoveredTeacher | None
    candidates: tuple[DiscoveredTeacher, ...]


class CandidateStore:
    def __init__(
        self,
        *,
        max_candidates: int = DEFAULT_MAX_CANDIDATES,
        max_per_ip: int = DEFAULT_MAX_CANDIDATES_PER_IP,
        candidate_timeout: float = DEFAULT_CANDIDATE_TIMEOUT_SECONDS,
    ) -> None:
        if (
                isinstance(max_candidates, bool)
                or not isinstance(max_candidates, int)
                or max_candidates < 1
        ):
            raise ValueError("max_candidates must be a positive integer")
        if (
                isinstance(max_per_ip, bool)
                or not isinstance(max_per_ip, int)
                or max_per_ip < 1
        ):
            raise ValueError("max_per_ip must be a positive integer")
        if (
                isinstance(candidate_timeout, bool)
                or not isinstance(candidate_timeout, (int, float))
                or not math.isfinite(candidate_timeout)
                or candidate_timeout <= 0
        ):
            raise ValueError("candidate_timeout must be positive")

        self.max_candidates = max_candidates
        self.max_per_ip = max_per_ip
        self.candidate_timeout = float(candidate_timeout)
        self._candidates: dict[CandidateKey, _Candidate] = {}
        self._last_successful: CandidateKey | None = None
        self._deferred: set[CandidateKey] = set()

    def add_beacon(self, teacher: DiscoveredTeacher, now: float) -> bool:
        self._validate_now(now)
        self.expire(now)
        key = self._key(teacher)
        existing = self._candidates.get(key)
        if existing is not None:
            last_seen = max(existing.last_seen, now)
            self._candidates[key] = _Candidate(
                self._with_last_seen(teacher, last_seen),
                last_seen,
            )
            return True

        same_ip = [
            candidate_key
            for candidate_key, candidate in self._candidates.items()
            if candidate.teacher.ip == teacher.ip
        ]
        if len(same_ip) >= self.max_per_ip:
            removable = [key for key in same_ip if key != self._last_successful]
            if not removable:
                return False
            self._remove(self._oldest_key(removable))

        if len(self._candidates) >= self.max_candidates:
            removable = [
                candidate_key
                for candidate_key in self._candidates
                if candidate_key != self._last_successful
            ]
            if not removable:
                return False
            self._remove(self._oldest_key(removable))

        self._candidates[key] = _Candidate(
            self._with_last_seen(teacher, now),
            now,
        )
        return True

    def expire(self, now: float) -> tuple[DiscoveredTeacher, ...]:
        self._validate_now(now)
        expired = [
            key
            for key, candidate in self._candidates.items()
            if key != self._last_successful
               and now - candidate.last_seen >= self.candidate_timeout
        ]
        removed = []
        for key in expired:
            candidate = self._remove(key)
            if candidate is not None:
                removed.append(candidate.teacher)
        return tuple(removed)

    def mark_successful(self, teacher: DiscoveredTeacher, now: float) -> None:
        self._validate_now(now)
        self.expire(now)
        key = self._key(teacher)
        self._last_successful = key
        self._deferred.discard(key)
        self._insert_successful(teacher, now)

    def discard_other_teachers(self, teacher_id: str) -> None:
        for key in tuple(self._candidates):
            if key[0] != teacher_id:
                self._remove(key)

    def defer_after_hello_ack(self, teacher: DiscoveredTeacher) -> None:
        key = self._key(teacher)
        if key in self._candidates:
            self._deferred.add(key)

    def begin_round(self, now: float) -> CandidateRound:
        self.expire(now)
        deferred = self._deferred.copy()
        self._deferred.difference_update(deferred)
        keys = list(self._candidates)
        eligible = [
            key
            for key in keys
            if key not in deferred
        ]
        if not eligible:
            eligible = list(deferred)

        preferred_key = (
            self._last_successful
            if self._last_successful in eligible
               and self._last_successful not in deferred
            else None
        )
        remainder = [key for key in eligible if key != preferred_key]
        remainder.sort(
            key=lambda key: (
                -self._candidates[key].last_seen,
                key,
            ),
        )
        preferred = (
            self._candidates[preferred_key].teacher
            if preferred_key is not None
            else None
        )
        return CandidateRound(
            preferred=preferred,
            candidates=tuple(self._candidates[key].teacher for key in remainder),
        )

    def __len__(self) -> int:
        return len(self._candidates)

    def _insert_successful(self, teacher: DiscoveredTeacher, now: float) -> None:
        key = self._key(teacher)
        existing = self._candidates.get(key)
        last_seen = max(existing.last_seen, now) if existing else now
        same_ip = [
            candidate_key
            for candidate_key, candidate in self._candidates.items()
            if candidate.teacher.ip == teacher.ip and candidate_key != key
        ]
        while len(same_ip) >= self.max_per_ip:
            victim = self._oldest_key(same_ip)
            self._remove(victim)
            same_ip.remove(victim)

        while (
                key not in self._candidates
                and len(self._candidates) >= self.max_candidates
        ):
            removable = [
                candidate_key
                for candidate_key in self._candidates
                if candidate_key != key
            ]
            if not removable:
                break
            self._remove(self._oldest_key(removable))

        self._candidates[key] = _Candidate(
            self._with_last_seen(teacher, last_seen),
            last_seen,
        )

    def _oldest_key(self, keys: list[CandidateKey]) -> CandidateKey:
        return min(
            keys,
            key=lambda key: (
                self._candidates[key].last_seen,
                key,
            ),
        )

    def _remove(self, key: CandidateKey) -> _Candidate | None:
        self._deferred.discard(key)
        return self._candidates.pop(key, None)

    @staticmethod
    def _key(teacher: DiscoveredTeacher) -> CandidateKey:
        return teacher.teacher_id, teacher.ip, teacher.ws_port

    @staticmethod
    def _with_last_seen(
        teacher: DiscoveredTeacher,
        last_seen: float,
    ) -> DiscoveredTeacher:
        return DiscoveredTeacher(
            teacher_id=teacher.teacher_id,
            ip=teacher.ip,
            ws_port=teacher.ws_port,
            last_seen=last_seen,
        )

    @staticmethod
    def _validate_now(now: float) -> None:
        if (
                isinstance(now, bool)
                or not isinstance(now, (int, float))
                or not math.isfinite(now)
        ):
            raise ValueError("now must be a finite number")
