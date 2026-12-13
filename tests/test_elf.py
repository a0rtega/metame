"""Install GCC and the static C libraries for x86 and x64.

Run this command from the project directory on Linux.
    .venv/bin/python -m unittest discover -s tests -p test_elf.py -v
"""

import re
import struct
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from pathlib import Path

import r2pipe

from tests.calculator_cases import check_calculator_cases


@unittest.skipUnless(sys.platform == "linux", "These tests use GCC on Linux.")
class ELFTest(unittest.TestCase):
    formats = {32: (1, 3), 64: (2, 62)}

    def setUp(self):
        self.metame = Path(sysconfig.get_path("scripts")) / "metame"
        self.assertTrue(self.metame.is_file(), "Install metame in the test environment.")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def test_calculator_elf32(self):
        self.check_calculator(32)

    def test_calculator_elf64(self):
        self.check_calculator(64)

    def test_hello_world_elf32(self):
        self.check_hello_world("hello_world_x86", 32)

    def test_hello_world_elf64(self):
        self.check_hello_world("hello_world_x64", 64)

    def check_calculator(self, bits):
        original = self.directory / "calculator"
        self.build_binary("calculator.c", original, bits, "-O2", "-fno-inline")
        check_calculator_cases(self, original)

        original_bytes = original.read_bytes()
        functions = self.calculator_ranges(original, len(original_bytes))
        for options, seeds in (((), (1, 2, 3)), (("--force", "--risky"), (4,))):
            with self.subTest(options=options):
                changed_functions = set()
                for seed in seeds:
                    with self.subTest(seed=seed):
                        output = self.directory / f"calculator_{seed}"
                        self.mutate_binary(original, output, "--seed", str(seed), *options)
                        output_bytes = output.read_bytes()
                        self.check_elf_header(output_bytes, bits)
                        self.assertEqual(len(output_bytes), len(original_bytes))
                        self.assertNotEqual(output_bytes, original_bytes, "The binary did not change.")
                        changed_functions.update(
                            name for name, code in functions.items() if output_bytes[code] != original_bytes[code]
                        )
                        check_calculator_cases(self, output)
                self.assertTrue(changed_functions, "No variant changed a calculator function.")

    def check_hello_world(self, name, bits):
        original = self.directory / name
        self.build_binary("hello_world.c", original, bits)
        original_bytes = original.read_bytes()
        for suffix, options in (("mutated", ()), ("force_risky", ("--force", "--risky", "--seed", "4"))):
            with self.subTest(options=options):
                output = self.directory / f"{name}_{suffix}"
                log = self.mutate_binary(original, output, "-d", *options)
                self.assertIn("[DEBUG] Replacing instruction", log, "No debug output.")
                changes = re.search(r"number of instructions changed: ([1-9][0-9]*)", log)
                self.assertIsNotNone(changes, "metame reported no instruction changes.")
                output_bytes = output.read_bytes()
                self.check_elf_header(output_bytes, bits)
                self.assertEqual(len(output_bytes), len(original_bytes))
                self.assertNotEqual(output_bytes, original_bytes, "The binary did not change.")
                print(f"metame reports {changes.group(1)} instruction changes in {output.name}.", flush=True)

                result = subprocess.run([output], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "Hello, world!\n")

    def build_binary(self, source_name, output, bits, *flags):
        source = Path(__file__).with_name(source_name)
        build = subprocess.run(
            ["gcc", f"-m{bits}", "-static", *flags, "-o", output, source],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(build.returncode, 0, build.stderr)
        self.check_elf_header(output.read_bytes(), bits)

    def mutate_binary(self, original, output, *options):
        mutation = subprocess.run(
            [self.metame, "-i", original, "-o", output, *options],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(mutation.returncode, 0, mutation.stdout[-2000:] + mutation.stderr[-4000:])
        self.assertTrue(output.is_file(), "metame did not create an output file.")
        return mutation.stdout

    def check_elf_header(self, data, bits):
        elf_class, machine = self.formats[bits]
        self.assertEqual(data[:4], b"\x7fELF")
        self.assertEqual(data[4], elf_class)
        self.assertEqual(data[5], 1)
        self.assertEqual(struct.unpack_from("<H", data, 18)[0], machine)

    def calculator_ranges(self, binary, binary_size):
        radare = r2pipe.open(str(binary), ["-2"])
        try:
            symbols = radare.cmdj("isj")
        finally:
            radare.quit()

        functions = {}
        for symbol in symbols:
            name = symbol["name"]
            if symbol["type"] == "FUNC" and (name == "main" or name.startswith("calculator_")):
                start = symbol["paddr"]
                end = start + symbol["size"]
                self.assertTrue(0 <= start < end <= binary_size, f"Invalid file range for {name}.")
                functions[name] = slice(start, end)
        self.assertIn("main", functions)
        return functions
