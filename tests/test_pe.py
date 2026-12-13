"""Install the MinGW C compilers for x86 and x64. Install Wine.

Run this command from the project directory.
    .venv/bin/python -m unittest discover -s tests -p test_pe.py -v
"""

import os
import shutil
import struct
import subprocess
import sys
import sysconfig
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import r2pipe

from tests.calculator_cases import check_calculator_cases


@unittest.skipUnless(sys.platform == "linux", "These tests use Wine on Linux.")
class PETest(unittest.TestCase):
    formats = {"i686": (0x014C, 0x010B), "x86_64": (0x8664, 0x020B)}

    @classmethod
    def setUpClass(cls):
        for command in ("wine", "wineserver"):
            if shutil.which(command) is None:
                raise unittest.SkipTest(f"Install {command}.")
        if not any(shutil.which(f"{target}-w64-mingw32-gcc") for target in cls.formats):
            raise unittest.SkipTest("Install the MinGW C compilers.")

        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.directory = Path(directory.name)
        prefix = cls.directory / "wine"
        prefix.mkdir()
        cls.wine_env = dict(
            os.environ,
            WINEPREFIX=str(prefix),
            WINEARCH="win64",
            WINEDEBUG="-all",
            WINEDLLOVERRIDES="mscoree,mshtml,winemenubuilder.exe=",
        )
        cls.addClassCleanup(cls.stop_wine)
        subprocess.run(["wineserver", "-p"], env=cls.wine_env, check=True, timeout=30)
        subprocess.run(
            ["wine", "wineboot", "--init"], env=cls.wine_env, check=True, timeout=60
        )

    @classmethod
    def stop_wine(cls):
        for option in ("-k", "-w"):
            subprocess.run(
                ["wineserver", option], env=cls.wine_env, capture_output=True, timeout=30
            )

    def test_pe32(self):
        self.check_hello_world("i686")

    def test_pe32_plus(self):
        self.check_hello_world("x86_64")

    def test_calculator_pe32(self):
        self.check_calculator("i686")

    def test_calculator_pe32_plus(self):
        self.check_calculator("x86_64")

    def check_hello_world(self, target):
        original = self.build_binary("hello_world", target)
        self.check_output(original)
        for seed, options in ((1, ()), (4, ("--force", "--risky"))):
            with self.subTest(seed=seed, options=options):
                self.check_output(self.mutate_binary(original, target, seed, *options))

    def check_calculator(self, target):
        original = self.build_binary("calculator", target, "-O2", "-fno-inline")
        wine = {"runner": ("wine",), "env": self.wine_env, "timeout": 60}
        check_calculator_cases(self, original, **wine)

        original_bytes = original.read_bytes()
        ranges = self.calculator_ranges(original, len(original_bytes))
        for options, seeds in (((), (1, 2, 3)), (("--force", "--risky"), (4,))):
            with self.subTest(options=options):
                changed_functions = set()
                for seed in seeds:
                    with self.subTest(seed=seed):
                        output = self.mutate_binary(original, target, seed, *options)
                        output_bytes = output.read_bytes()
                        changed_functions.update(
                            name for name, code in ranges.items() if output_bytes[code] != original_bytes[code]
                        )
                        check_calculator_cases(self, output, **wine)
                self.assertTrue(changed_functions, "No variant changed a calculator function.")

    def build_binary(self, name, target, *flags):
        compiler = f"{target}-w64-mingw32-gcc"
        if shutil.which(compiler) is None:
            self.skipTest(f"Install {compiler}.")

        source = Path(__file__).with_name(f"{name}.c")
        original = self.directory / f"{name}_{target}.exe"
        build = subprocess.run(
            [compiler, "-static", *flags, "-o", original, source],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(build.returncode, 0, build.stderr)
        self.check_pe_header(original.read_bytes(), *self.formats[target])
        return original

    def mutate_binary(self, original, target, seed, *options):
        metame = Path(sysconfig.get_path("scripts")) / "metame"
        self.assertTrue(metame.is_file(), "Install metame in the test environment.")
        output = original.with_name(f"{original.stem}_mutated_{seed}.exe")
        mutation = subprocess.run(
            [metame, "-i", original, "-o", output, "--seed", str(seed), *options],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(mutation.returncode, 0, mutation.stdout + mutation.stderr[-4000:])
        self.assertTrue(output.is_file(), "metame did not create an output file.")
        original_bytes = original.read_bytes()
        output_bytes = output.read_bytes()
        self.assertEqual(len(output_bytes), len(original_bytes))
        self.assertTrue(output_bytes != original_bytes, "The executable did not change.")
        self.check_pe_header(output_bytes, *self.formats[target])
        return output

    def calculator_ranges(self, binary, binary_size):
        radare = r2pipe.open(str(binary), ["-2"])
        try:
            symbols = radare.cmdj("isj")
            # PE function symbols can have a size of zero. Use the function bounds from radare2.
            radare.cmd("aaa")
            functions = {function["offset"]: function for function in radare.cmdj("aflj")}
        finally:
            radare.quit()

        ranges = {}
        for symbol in symbols:
            name = symbol["name"].removeprefix("_")
            if symbol["type"] != "FUNC" or not (name == "main" or name.startswith("calculator_")):
                continue
            address = symbol["vaddr"]
            self.assertIn(address, functions, f"No function at the address of {name}.")
            function = functions[address]
            start = symbol["paddr"] + function["minbound"] - address
            end = symbol["paddr"] + function["maxbound"] - address
            self.assertTrue(0 <= start < end <= binary_size, f"Invalid file range for {name}.")
            ranges[name] = slice(start, end)
        self.assertIn("main", ranges)
        return ranges

    def check_pe_header(self, data, machine, magic):
        self.assertEqual(data[:2], b"MZ")
        pe_offset, = struct.unpack_from("<I", data, 0x3C)
        self.assertEqual(data[pe_offset:pe_offset + 4], b"PE\0\0")
        self.assertEqual(struct.unpack_from("<H", data, pe_offset + 4)[0], machine)
        self.assertEqual(struct.unpack_from("<H", data, pe_offset + 24)[0], magic)

    def check_output(self, binary):
        result = subprocess.run(
            ["wine", binary], env=self.wine_env, capture_output=True, text=True, timeout=60
        )
        self.assertEqual(result.returncode, 0, f"{binary.name}\n{result.stderr}")
        self.assertEqual(result.stdout, "Hello, world!\n", binary.name)
