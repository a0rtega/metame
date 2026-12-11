import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import Mock, call, patch

from metame.r2parser import R2Parser


class R2ParserTest(unittest.TestCase):
    def setUp(self):
        self.r2 = Mock()
        self.r2.cmd.return_value = json.dumps({"bin": {"arch": "x86", "bits": 64}})
        with patch("metame.r2parser.r2pipe.open", return_value=self.r2), redirect_stdout(StringIO()):
            self.parser = R2Parser("input", anal=False, force_replace=True)
        self.r2.reset_mock()

    def test_patch_collection_omits_overlaps_between_functions(self):
        functions = {
            "later": [0x1001, 0x1002],
            "earlier": [0x1000, 0x1001, 0x1002],
            "adjacent": [0x1003, 0x1004],
        }
        responses = {"aflj": json.dumps([{"name": name, "type": "fcn"} for name in functions])}
        for name, addresses in functions.items():
            ops = [{"addr": address, "type": "nop", "opcode": "nop", "bytes": "90"} for address in addresses]
            responses[f"pdfj @{name}"] = json.dumps({"ops": ops})
        self.r2.cmd.side_effect = responses.__getitem__

        with redirect_stdout(StringIO()):
            patches = self.parser.iterate_fcn()

        self.assertEqual(
            [(patch["offset"], len(patch["newbytes"]) // 2) for patch in patches],
            [(0x1000, 3), (0x1003, 2)],
        )

    def test_patch_application_writes_each_range_at_most_once(self):
        patches = [
            {"offset": 0x1001, "newbytes": "906690"},
            {"offset": 0x1000, "newbytes": "2e90"},
            {"offset": 0x1002, "newbytes": "3690"},
            {"offset": 0x1002, "newbytes": "3e90"},
        ]
        output = StringIO()
        with redirect_stdout(output):
            self.parser.patch_binary(patches)

        self.assertEqual(self.r2.cmd.call_args_list, [call("wx 2e90 @4096"), call("wx 3690 @4098")])
        self.assertIn("number of instructions changed: 2", output.getvalue())
