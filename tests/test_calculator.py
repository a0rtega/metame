"""Install GCC and the static C libraries for x86 and x64.

Run this command from the project directory.
    .venv/bin/python -m unittest discover -s tests -p test_calculator.py -v
"""

import subprocess
import sysconfig
import tempfile
import unittest
from pathlib import Path

import r2pipe


class CalculatorTest(unittest.TestCase):
    cases = (
        ("8 3 - 2 *\n", (0, "10\n", "")),
        ("5 5 -\n", (0, "0\n", "")),
        ("3 8 -\n", (0, "-5\n", "")),
        ("-3\t8\n+ 2 *\n", (0, "10\n", "")),
        ("4 +\n", (1, "", "missing operand\n")),
        ("2 x\n", (1, "", "invalid token\n")),
        ("2 3\n", (1, "", "expected one result\n")),
        ("2147483647 1 +\n", (1, "", "integer overflow\n")),
        ("-2147483648 -1 *\n", (1, "", "integer overflow\n")),
        ("0" * 32 + "\n", (1, "", "token is too long\n")),
        ("1 " * 33 + "\n", (1, "", "stack is full\n")),
    )

    def test_x86(self):
        self.check_binary(32)

    def test_x64(self):
        self.check_binary(64)

    def check_binary(self, bits):
        source = Path(__file__).with_name("calculator.c")
        metame = Path(sysconfig.get_path("scripts")) / "metame"
        self.assertTrue(metame.is_file(), "Install metame in the test environment.")

        with tempfile.TemporaryDirectory() as directory:
            original = Path(directory) / "calculator"
            build = subprocess.run(
                ["gcc", f"-m{bits}", "-static", "-O2", "-fno-inline", "-o", original, source],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            self.check_cases(original)

            original_bytes = original.read_bytes()
            functions = self.calculator_ranges(original, len(original_bytes))
            changed_functions = set()
            for seed in (1, 2, 3):
                with self.subTest(seed=seed):
                    output = Path(directory) / f"calculator_{seed}"
                    mutation = subprocess.run(
                        [metame, "-i", original, "-o", output, "--seed", str(seed)],
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )
                    self.assertEqual(
                        mutation.returncode, 0, mutation.stdout[-2000:] + mutation.stderr[-4000:]
                    )
                    self.assertTrue(output.is_file(), "metame did not create an output file.")
                    output_bytes = output.read_bytes()
                    self.assertEqual(len(output_bytes), len(original_bytes))
                    self.assertNotEqual(output_bytes, original_bytes, "The binary did not change.")
                    changed_functions.update(
                        name for name, code in functions.items()
                        if output_bytes[code] != original_bytes[code]
                    )
                    self.check_cases(output)

            self.assertTrue(changed_functions, "No variant changed a calculator function.")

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

    def check_cases(self, binary):
        for expression, expected in self.cases:
            with self.subTest(binary=binary.name, expression=expression):
                result = subprocess.run(
                    [binary], input=expression, capture_output=True, text=True, timeout=10
                )
                self.assertEqual((result.returncode, result.stdout, result.stderr), expected)
