import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch

from metame import PatchWriteError, UnsupportedBinaryError, main, mutate
from metame.constants import ARCHITECTURE_HANDLERS
from metame.r2parser import R2Parser


class R2ParserTest(unittest.TestCase):
    def setUp(self):
        self.r2 = Mock()
        self.r2.cmd.return_value = json.dumps({"bin": {"arch": "x86", "bits": 64}})
        with patch("metame.r2parser.r2pipe.open", return_value=self.r2), redirect_stdout(StringIO()):
            self.parser = R2Parser("input", analyze=False, force_replace=True)
        self.r2.reset_mock()

    def test_patch_collection_omits_overlaps_between_functions(self):
        functions = {
            "later": [0x1001, 0x1002],
            "earlier": [0x1000, 0x1001, 0x1002],
            "adjacent@12": [0x1003, 0x1004],
        }
        responses = {"aflj": json.dumps([
            {"name": name, "type": "fcn", "offset": addresses[0]} for name, addresses in functions.items()
        ])}
        for addresses in functions.values():
            ops = [{"addr": address, "type": "nop", "opcode": "nop", "bytes": "90"} for address in addresses]
            responses[f"pdfj @ {addresses[0]:#x}"] = json.dumps({"ops": ops})
        self.r2.cmd.side_effect = responses.__getitem__

        with redirect_stdout(StringIO()):
            patches = self.parser.iterate_fcn()

        self.assertEqual(
            [(patch["offset"], len(patch["newbytes"]) // 2) for patch in patches],
            [(0x1000, 3), (0x1003, 2)],
        )

    def test_patch_collection_skips_failed_disassembly(self):
        functions = [
            {"name": "unreadable", "type": "fcn", "offset": 0x1000},
            {"name": "first@12", "type": "fcn", "offset": 0x2000},
            {"name": "invalid", "type": "fcn", "offset": 0x3000},
            {"name": "last", "type": "fcn", "offset": 0x4000},
        ]
        first = {"addr": 0x2000, "ops": []}
        last = {"addr": 0x4000, "ops": []}
        self.r2.cmd.side_effect = [json.dumps(functions), "", json.dumps(first), "{}", json.dumps(last)]
        stderr = StringIO()
        with redirect_stdout(StringIO()), redirect_stderr(stderr), patch.object(
            self.parser, "_handler_type"
        ) as handler:
            replace = handler.return_value.replace_fcn_opcodes
            replace.return_value = []
            self.assertEqual(self.parser.iterate_fcn(), [])

        self.assertEqual(self.r2.cmd.call_args_list, [
            call("aflj"), call("pdfj @ 0x1000"), call("pdfj @ 0x2000"), call("pdfj @ 0x3000"), call("pdfj @ 0x4000"),
        ])
        self.assertEqual(replace.call_args_list, [call(first), call(last)])
        self.assertIn("Error disassembling function unreadable", stderr.getvalue())
        self.assertIn("Error disassembling function invalid", stderr.getvalue())

    def test_patch_application_writes_each_range_at_most_once(self):
        patches = [
            {"offset": 0x1001, "newbytes": "906690"},
            {"offset": 0x1000, "newbytes": "2e90"},
            {"offset": 0x1002, "newbytes": "3690"},
            {"offset": 0x1002, "newbytes": "3e90"},
        ]
        self.r2.cmd.side_effect = ["", "2e90\n", "", "3690\n"]
        output = StringIO()
        with redirect_stdout(output):
            self.parser.patch_binary(patches)

        self.assertEqual(
            self.r2.cmd.call_args_list,
            [call("wx 2e90 @4096"), call("p8 2 @4096"), call("wx 3690 @4098"), call("p8 2 @4098")],
        )
        self.assertIn("number of instructions changed: 2", output.getvalue())

    def test_patch_application_stops_at_a_rejected_write(self):
        patches = [
            {"offset": 0x1000, "newbytes": "2e90"},
            {"offset": 0x1002, "newbytes": "3690"},
            {"offset": 0x1004, "newbytes": "3e90"},
        ]
        responses = {
            "wx 2e90 @4096": "",
            "p8 2 @4096": "2e90\n",
            "wx 3690 @4098": "",
            "p8 2 @4098": "9090\n",
            "wx 3e90 @4100": "",
        }
        self.r2.cmd.side_effect = responses.__getitem__

        output = StringIO()
        with redirect_stdout(output), self.assertRaisesRegex(PatchWriteError, r"at 0x1002.*1 of 3 patches"):
            self.parser.patch_binary(patches)

        self.assertNotIn(call("wx 3e90 @4100"), self.r2.cmd.call_args_list)
        self.assertNotIn("[INFO] Done", output.getvalue())

    def test_cli_enables_risky_replacements_on_request(self):
        info = json.dumps({"bin": {"arch": "x86", "bits": 64}})
        op = {"addr": 0x1000, "type": "xor", "opcode": "xor edx, edx", "bytes": "31d2"}
        risky_writes = [call("wx 29d2 @4096"), call("p8 2 @4096")]
        for options, writes in (([], []), (["--risky"], risky_writes), (["-r"], risky_writes)):
            with self.subTest(options=options), TemporaryDirectory() as directory:
                source = Path(directory) / "input"
                output = Path(directory) / "output"
                source.write_bytes(bytes.fromhex(op["bytes"]))
                argv = ["metame", "-i", str(source), "-o", str(output), "--force", *options]

                analyzer = Mock()
                analyzer.cmd.side_effect = {
                    "ij": info, "aaa": "",
                    "aflj": json.dumps([{"name": "main", "type": "fcn", "offset": 0x1000}]),
                    "pdfj @ 0x1000": json.dumps({"ops": [op]}),
                }.__getitem__
                writer = Mock()
                writer.cmd.side_effect = {"ij": info, "wx 29d2 @4096": "", "p8 2 @4096": "29d2"}.__getitem__

                with patch("sys.argv", argv), redirect_stdout(StringIO()), patch(
                    "metame.r2parser.r2pipe.open", side_effect=[analyzer, writer]
                ):
                    main()

                self.assertEqual(writer.cmd.call_args_list, [call("ij"), *writes])

    def test_cli_seed_repeats_replacement_choices(self):
        info = json.dumps({"bin": {"arch": "x86", "bits": 32}})
        ops = [{"addr": addr, "type": "nop", "opcode": "nop", "bytes": "90"} for addr in range(18)]

        def patches_for(seed, option="--seed"):
            analyzer = Mock()
            analyzer.cmd.side_effect = {
                "ij": info, "aaa": "",
                "aflj": json.dumps([{"name": "main", "type": "fcn", "offset": 0}]),
                "pdfj @ 0x0": json.dumps({"ops": ops}),
            }.__getitem__
            writer = Mock()
            writer.cmd.return_value = info
            argv = ["metame", "-i", str(source), "-o", str(output), "--force", option, str(seed)]
            with patch("sys.argv", argv), redirect_stdout(StringIO()), patch(
                "metame.r2parser.r2pipe.open", side_effect=[analyzer, writer]
            ), patch("metame.r2parser.R2Parser.patch_binary") as write:
                main()
            return write.call_args.args[0]

        with TemporaryDirectory() as directory:
            source = Path(directory) / "input"
            output = Path(directory) / "output"
            source.write_bytes(b"\x90" * len(ops))
            first = patches_for(0)
            self.assertTrue(first)
            self.assertEqual(first, patches_for(0))
            self.assertEqual(first, patches_for(0, "-s"))
            self.assertNotEqual(first, patches_for(-1))

    def test_cli_quiet_suppresses_messages_and_still_writes_patches(self):
        info = json.dumps({"bin": {"arch": "x86", "bits": 64}})
        op = {"addr": 0x1000, "type": "cmp", "opcode": "cmp edx, edx", "bytes": "39d2"}
        analyzer = Mock()
        analyzer.cmd.side_effect = {
            "ij": info, "aaa": "",
            "aflj": json.dumps([{"name": "main", "type": "fcn", "offset": 0x1000}]),
            "pdfj @ 0x1000": json.dumps({"ops": [op]}),
        }.__getitem__
        writer = Mock()
        writer.cmd.side_effect = {"ij": info, "wx 39c9 @4096": "", "p8 2 @4096": "39c9"}.__getitem__

        with TemporaryDirectory() as directory:
            source = Path(directory) / "input"
            output = Path(directory) / "output"
            source.write_bytes(bytes.fromhex(op["bytes"]))
            argv = ["metame", "-i", str(source), "-o", str(output), "--force", "--debug", "-q"]
            stdout = StringIO()
            with patch("sys.argv", argv), redirect_stdout(stdout), patch(
                "metame.r2parser.r2pipe.open", side_effect=[analyzer, writer]
            ) as open_pipe:
                main()

            self.assertEqual(stdout.getvalue(), "")
            staged_path = open_pipe.call_args_list[0].args[0]
            self.assertEqual(open_pipe.call_args_list, [call(staged_path, ["-2"]), call(staged_path, ["-2", "-w"])])
            self.assertEqual(writer.cmd.call_args_list, [call("ij"), call("wx 39c9 @4096"), call("p8 2 @4096")])
            self.assertTrue(output.is_file())

    def test_cli_discards_a_partially_patched_file(self):
        for existing_output in (False, True):
            with self.subTest(existing_output=existing_output), TemporaryDirectory() as directory:
                source = Path(directory) / "input"
                output = Path(directory) / "output"
                source.write_bytes(b"input")
                if existing_output:
                    output.write_bytes(b"previous output")

                analyzer = Mock()
                writer = Mock()
                argv = ["metame", "-i", str(source), "-o", str(output), "--quiet"]
                stderr = StringIO()
                with patch("sys.argv", argv), redirect_stderr(stderr), patch(
                    "metame.r2parser.R2Parser", side_effect=[analyzer, writer]
                ) as open_parser:
                    def reject_patch(patches):
                        staged_output = Path(open_parser.call_args.args[0])
                        staged_output.write_bytes(b"partially patched")
                        raise PatchWriteError("Cannot verify the patch at 0x1002.")

                    writer.patch_binary.side_effect = reject_patch
                    with self.assertRaises(SystemExit) as exit_error:
                        main()

                self.assertEqual(exit_error.exception.code, 1)
                self.assertIn("Cannot verify the patch at 0x1002.", stderr.getvalue())
                writer.close.assert_called_once_with()
                self.assertEqual(source.read_bytes(), b"input")
                if existing_output:
                    self.assertEqual(output.read_bytes(), b"previous output")
                self.assertEqual(set(Path(directory).iterdir()), {source, output} if existing_output else {source})

    def test_mutate_selects_the_handler_for_the_detected_mode(self):
        info = json.dumps({"bin": {"arch": "test_arch", "bits": 16}})
        function = {"ops": []}
        reader = Mock()
        reader.cmd.side_effect = {
            "ij": info, "aaa": "",
            "aflj": json.dumps([{"name": "main", "type": "fcn", "offset": 0x1000}]),
            "pdfj @ 0x1000": json.dumps(function),
        }.__getitem__
        writer = Mock()
        writer.cmd.side_effect = {"ij": info, "wx 6690 @4096": "", "p8 2 @4096": "6690"}.__getitem__
        handler = Mock()
        handler.return_value.replace_fcn_opcodes.return_value = [{"offset": 0x1000, "newbytes": "6690"}]

        with TemporaryDirectory() as directory:
            source = Path(directory) / "input"
            output = Path(directory) / "output"
            source.write_bytes(b"input")
            with patch.dict(ARCHITECTURE_HANDLERS, {("test_arch", 16): handler}), patch(
                "metame.r2parser.r2pipe.open", side_effect=[reader, writer]
            ):
                self.assertEqual(mutate(source, str(output), seed=42, force=True), 1)

            self.assertTrue(output.is_file())
            self.assertEqual(source.read_bytes(), b"input")
        handler.assert_called_once_with(16, False, True, risky=False, seed=42)
        handler.return_value.replace_fcn_opcodes.assert_called_once_with(function)
        reader.quit.assert_called_once_with()
        writer.quit.assert_called_once_with()

    def test_mutate_rejects_an_unsupported_mode(self):
        with TemporaryDirectory() as directory:
            source = Path(directory) / "input"
            output = Path(directory) / "output"
            source.write_bytes(b"input")
            output.write_bytes(b"previous output")
            self.r2.cmd.return_value = json.dumps({"bin": {"arch": "test_arch", "bits": 64}})
            with patch("metame.r2parser.r2pipe.open", return_value=self.r2):
                with self.assertRaisesRegex(UnsupportedBinaryError, "test_arch"):
                    mutate(source, output)

            self.assertEqual(output.read_bytes(), b"previous output")
            self.assertEqual(set(Path(directory).iterdir()), {source, output})
        self.r2.quit.assert_called_once_with()
