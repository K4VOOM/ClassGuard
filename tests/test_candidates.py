import unittest

from classguard.agent.candidates import CandidateStore
from classguard.agent.listener import DiscoveredTeacher


def _teacher(index: int, *, ip: str | None = None) -> DiscoveredTeacher:
    return DiscoveredTeacher(
        teacher_id=f"teacher-{index}",
        ip=ip or f"192.0.2.{index}",
        ws_port=8000 + index,
        last_seen=0,
    )


def _key(teacher: DiscoveredTeacher) -> tuple[str, str, int]:
    return teacher.teacher_id, teacher.ip, teacher.ws_port


class CandidateStoreTests(unittest.TestCase):
    def test_candidate_limit_is_two_per_ip(self) -> None:
        store = CandidateStore()
        first = _teacher(1, ip="192.0.2.50")
        second = _teacher(2, ip="192.0.2.50")
        third = _teacher(3, ip="192.0.2.50")

        store.add_beacon(first, now=1)
        store.add_beacon(second, now=2)
        store.add_beacon(third, now=3)

        candidates = store.ordered_candidates(now=3)
        self.assertEqual(len(candidates), 2)
        self.assertEqual(
            {_key(item) for item in candidates},
            {_key(second), _key(third)},
        )

    def test_total_candidate_limit_is_eight(self) -> None:
        store = CandidateStore()
        teachers = [_teacher(index) for index in range(1, 101)]

        for index, teacher in enumerate(teachers, start=1):
            store.add_beacon(teacher, now=index)

        candidates = store.ordered_candidates(now=100)
        self.assertEqual(len(candidates), 8)
        self.assertEqual(
            {_key(candidate) for candidate in candidates},
            {_key(teacher) for teacher in teachers[-8:]},
        )

    def test_last_successful_address_survives_eviction_and_expiration(self) -> None:
        store = CandidateStore()
        teachers = [_teacher(index) for index in range(1, 9)]
        for index, teacher in enumerate(teachers, start=1):
            store.add_beacon(teacher, now=index)

        successful = teachers[0]
        store.mark_successful(successful, now=9)
        newcomer = _teacher(9)
        store.add_beacon(newcomer, now=10)

        self.assertEqual(len(store), 8)
        self.assertIn(
            _key(successful),
            {_key(item) for item in store.ordered_candidates(10)},
        )

        removed = store.expire(now=100)

        self.assertEqual(len(removed), 7)
        self.assertEqual(
            tuple(map(_key, store.ordered_candidates(now=100))),
            (_key(successful),),
        )

    def test_last_successful_address_is_first_in_attempt_order(self) -> None:
        store = CandidateStore()
        older = _teacher(1)
        newer = _teacher(2)
        successful = _teacher(3)
        store.add_beacon(older, now=1)
        store.add_beacon(newer, now=3)
        store.add_beacon(successful, now=2)
        store.mark_successful(successful, now=4)

        self.assertEqual(
            tuple(map(_key, store.ordered_candidates(now=4))),
            tuple(map(_key, (successful, newer, older))),
        )

    def test_ack_without_heartbeat_defers_candidate_to_end(self) -> None:
        store = CandidateStore()
        failed = _teacher(1)
        other = _teacher(2)
        store.add_beacon(failed, now=2)
        store.add_beacon(other, now=1)

        store.defer_after_hello_ack(failed)

        self.assertEqual(
            tuple(map(_key, store.ordered_candidates(now=2))),
            tuple(map(_key, (other, failed))),
        )

    def test_ack_without_heartbeat_temporarily_demotes_last_success(self) -> None:
        store = CandidateStore()
        previous_success = _teacher(1)
        other = _teacher(2)
        store.add_beacon(previous_success, now=1)
        store.mark_successful(previous_success, now=2)
        store.add_beacon(other, now=3)

        store.defer_after_hello_ack(previous_success)

        self.assertEqual(
            tuple(map(_key, store.ordered_candidates(now=3))),
            tuple(map(_key, (other, previous_success))),
        )

    def test_expired_beacons_are_removed(self) -> None:
        store = CandidateStore(candidate_timeout=15)
        teacher = _teacher(1)
        store.add_beacon(teacher, now=2)

        expired = store.expire(now=17)
        self.assertEqual(tuple(map(_key, expired)), (_key(teacher),))
        self.assertEqual(len(store), 0)

    def test_preferred_address_is_not_evicted_by_same_ip_limit(self) -> None:
        store = CandidateStore()
        preferred = _teacher(1, ip="192.0.2.50")
        other = _teacher(2, ip="192.0.2.50")
        newcomer = _teacher(3, ip="192.0.2.50")
        store.add_beacon(preferred, now=1)
        store.mark_successful(preferred, now=2)
        store.add_beacon(other, now=3)

        store.add_beacon(newcomer, now=4)

        candidates = store.ordered_candidates(now=4)
        self.assertEqual(len(candidates), 2)
        self.assertEqual(_key(candidates[0]), _key(preferred))
        self.assertIn(_key(newcomer), {_key(item) for item in candidates})


if __name__ == "__main__":
    unittest.main()
