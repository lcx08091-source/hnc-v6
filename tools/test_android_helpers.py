"""Run the offline Android helper contracts with the other build-time tests."""

from pathlib import Path
import subprocess
import sys
import unittest


class TestAndroidHelpers(unittest.TestCase):
    def test_framework_doubles(self):
        fixtures = Path(__file__).resolve().parents[1] / "test" / "fixtures"
        for name in ("usb_helper630", "radio_survey630", "radio_policy630", "radio_cards630"):
            with self.subTest(helper=name):
                subprocess.run([sys.executable, "-B", fixtures / (name + ".py")], check=True)
