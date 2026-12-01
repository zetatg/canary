"""Tests for the canary CLI. Run from the repo root:  python -m unittest discover test"""

import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import canary  # noqa: E402

PASSWORD_HASH = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"  # SHA-1("password")
RANGE = f"0018A45C4D1DEF81644B54AB7F969B88D65:10\r\n{PASSWORD_HASH[5:]}:9545824\r\n"


class CanaryTests(unittest.TestCase):
    def test_sha1(self):
        self.assertEqual(canary.sha1_hex("password"), PASSWORD_HASH)

    def test_count_in_range(self):
        self.assertEqual(canary.count_in_range(RANGE, PASSWORD_HASH[5:]), 9545824)
        self.assertEqual(canary.count_in_range(RANGE, "0" * 35), 0)

    def test_only_prefix_is_fetched(self):
        asked = []

        def fake(prefix):
            asked.append(prefix)
            return RANGE

        self.assertEqual(canary.breach_count("password", fetch=fake), 9545824)
        self.assertEqual(asked, ["5BAA6"])

    def test_not_found(self):
        self.assertEqual(canary.breach_count("x", fetch=lambda p: RANGE), 0)

    def test_empty_rejected(self):
        with self.assertRaises(ValueError):
            canary.breach_count("", fetch=lambda p: RANGE)

    def test_describe(self):
        self.assertTrue(canary.describe(0).startswith("OK"))
        self.assertIn("1 time:", canary.describe(1))
        self.assertIn("9,545,824 times", canary.describe(9545824))

    def test_file_mode_never_prints_passwords(self):
        original = canary.fetch_range
        canary.fetch_range = lambda prefix, timeout=10: RANGE
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fh:
                fh.write("password\n\nsomething-unique-123\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = canary.main(["-f", fh.name])
        finally:
            canary.fetch_range = original
            os.unlink(fh.name)
        text = out.getvalue()
        self.assertEqual(code, 1)
        self.assertNotIn("password", text.replace("passwords", "").replace("leaked password", ""))
        self.assertIn("line    1  LEAKED", text)
        self.assertIn("line    3  OK", text)


if __name__ == "__main__":
    unittest.main()
