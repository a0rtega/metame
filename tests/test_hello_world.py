"""Build both binaries with the commands in hello_world.c.

Run the test from the project directory with this command.
    .venv/bin/python -m unittest discover -s tests -v
"""

import re
import subprocess
import sysconfig
import tempfile
import unittest
from pathlib import Path


class HelloWorldTest(unittest.TestCase):
    def test_x86(self):
        self.check_binary("hello_world_x86")

    def test_x64(self):
        self.check_binary("hello_world_x64")

    def check_binary(self, name):
        original = Path(__file__).resolve().with_name(name)
        self.assertTrue(original.is_file(), f"Build {name} with the command in hello_world.c.")
        metame = Path(sysconfig.get_path("scripts")) / "metame"
        self.assertTrue(metame.is_file(), "Install metame in the test environment.")

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / name
            mutation = subprocess.run(
                [metame, "-i", original, "-o", output, "-d"],
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(mutation.returncode, 0, mutation.stderr[-4000:])
            self.assertTrue("[DEBUG] Replacing instruction" in mutation.stdout, "No debug output.")
            changes = re.search(r"number of instructions changed: ([1-9][0-9]*)", mutation.stdout)
            self.assertIsNotNone(changes, "metame reported no instruction changes.")
            self.assertTrue(output.is_file(), "metame did not create an output file.")
            self.assertTrue(output.read_bytes() != original.read_bytes(), "The binary did not change.")
            print(f"metame reports {changes.group(1)} instruction changes in {name}.", flush=True)

            result = subprocess.run([output], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "Hello, world!\n")
