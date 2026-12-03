"""Хостовые проверки классификации исхода Python-коллектора (шаг 9 плана 12).

Запуск: python test_exit_code.py
Пакет x64dbg_automate для этих проверок не нужен.
"""

from __future__ import annotations

import unittest

from collect_packets import exit_code_for


class ExitCodeForTest(unittest.TestCase):
    def test_requested_reached_gives_zero(self):
        self.assertEqual(exit_code_for("complete", 50, 50, False), 0)

    def test_timeout_gives_nonzero(self):
        self.assertEqual(exit_code_for("timeout", 0, 50, False), 1)
        self.assertEqual(exit_code_for("timeout", 7, 50, False), 1)

    def test_error_gives_nonzero(self):
        self.assertEqual(exit_code_for("error", 0, 50, False), 1)

    def test_interrupted_gives_130(self):
        self.assertEqual(exit_code_for("interrupted", 7, 50, False), 130)

    def test_complete_with_cleanup_failure_gives_nonzero(self):
        # Полный сбор, но сбой очистки не должен выглядеть успехом.
        self.assertEqual(exit_code_for("complete", 50, 50, True), 1)

    def test_complete_with_shortfall_gives_nonzero(self):
        # `complete` без набранного количества — противоречие, не успех.
        self.assertEqual(exit_code_for("complete", 7, 50, False), 1)


if __name__ == "__main__":
    unittest.main()
