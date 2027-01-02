import unittest

from classguard.lesson import MAX_LESSON_DURATION_SECONDS, LessonState


class LessonStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 100.0
        self.lesson = LessonState(lambda: self.now)

    def test_start_creates_active_lesson_with_bounded_deadline(self) -> None:
        result = self.lesson.start("lesson-1", 60)

        self.assertEqual(result, "started")
        self.assertTrue(self.lesson.is_active)
        self.assertEqual(self.lesson.active_session_id, "lesson-1")
        self.assertEqual(self.lesson.remaining_seconds, 60)

    def test_repeated_start_is_idempotent_and_cannot_extend_deadline(self) -> None:
        self.lesson.start("lesson-1", 60)
        self.now += 10

        result = self.lesson.start("lesson-1", 60)

        self.assertEqual(result, "duplicate")
        self.assertEqual(self.lesson.remaining_seconds, 50)

    def test_duplicate_start_can_shorten_but_not_extend_lesson(self) -> None:
        self.lesson.start("lesson-1", 60)
        self.now += 10

        self.assertEqual(self.lesson.start("lesson-1", 20), "duplicate")
        self.assertEqual(self.lesson.remaining_seconds, 20)

    def test_different_start_conflicts_with_active_lesson(self) -> None:
        self.lesson.start("lesson-1", 60)

        result = self.lesson.start("lesson-2", 60)

        self.assertEqual(result, "conflict")
        self.assertEqual(self.lesson.active_session_id, "lesson-1")

    def test_foreign_end_does_not_change_active_lesson(self) -> None:
        self.lesson.start("lesson-1", 60)

        result = self.lesson.end("lesson-2")

        self.assertEqual(result, "conflict")
        self.assertEqual(self.lesson.active_session_id, "lesson-1")

    def test_matching_end_and_end_without_lesson_are_idempotent(self) -> None:
        self.lesson.start("lesson-1", 60)

        self.assertEqual(self.lesson.end("lesson-1"), "ended")
        self.assertFalse(self.lesson.is_active)
        self.assertEqual(self.lesson.end("lesson-1"), "no_active_lesson")

    def test_expired_lesson_is_inactive(self) -> None:
        self.lesson.start("lesson-1", 60)
        self.now += 60

        self.assertFalse(self.lesson.is_active)
        self.assertIsNone(self.lesson.active_session_id)
        self.assertIsNone(self.lesson.remaining_seconds)
        self.assertEqual(self.lesson.end("lesson-1"), "no_active_lesson")

    def test_hello_ack_confirms_matching_local_lesson(self) -> None:
        self.lesson.start("lesson-1", 60)

        confirmed = self.lesson.reconcile(True, "lesson-1")

        self.assertTrue(confirmed)
        self.assertEqual(self.lesson.active_session_id, "lesson-1")

    def test_hello_ack_mismatch_clears_local_lesson(self) -> None:
        self.lesson.start("lesson-1", 60)

        confirmed = self.lesson.reconcile(True, "lesson-2")

        self.assertFalse(confirmed)
        self.assertFalse(self.lesson.is_active)

    def test_hello_ack_without_session_clears_local_lesson(self) -> None:
        self.lesson.start("lesson-1", 60)

        confirmed = self.lesson.reconcile(False, None)

        self.assertFalse(confirmed)
        self.assertFalse(self.lesson.is_active)

    def test_hello_ack_does_not_restore_missing_local_state(self) -> None:
        confirmed = self.lesson.reconcile(True, "lesson-1")

        self.assertFalse(confirmed)
        self.assertFalse(self.lesson.is_active)

    def test_invalid_duration_is_rejected(self) -> None:
        for duration in (
                0,
                -1,
                MAX_LESSON_DURATION_SECONDS + 1,
                True,
                1.5,
        ):
            with self.subTest(duration=duration):
                with self.assertRaises(ValueError):
                    self.lesson.start("lesson-1", duration)


if __name__ == "__main__":
    unittest.main()
