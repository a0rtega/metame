import random
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from metame.x86handler import X86Handler


class X86HandlerTest(unittest.TestCase):
    def operation(self, handler, address, opcode):
        mnemonic = opcode.split()[0]
        return {
            "addr": address,
            "type": {"test": "acmp", "xchg": "mov"}.get(mnemonic, mnemonic),
            "opcode": opcode,
            "bytes": handler.assemble_code(opcode),
        }

    def test_register_moves_and_base_only_lea_are_mutable(self):
        for bits, dst, src, base in (
            (32, "edx", "esi", "esi"),
            (64, "rdx", "rsi", "rsi"),
            (64, "r12", "r15", "r15"),
            (64, "edx", "esi", "rsi"),
            (64, "r8d", "esi", "rsi"),
            (64, "edx", "r9d", "r9"),
            (64, "r12d", "r15d", "r15"),
        ):
            handler = X86Handler(bits, force_replace=True)
            mov = f"mov {dst}, {src}"
            lea = f"lea {dst}, [{base}]"
            for opcode, replacement in ((mov, lea), (lea, mov)):
                with self.subTest(bits=bits, opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    expected = handler.assemble_code(replacement)
                    self.assertEqual(len(expected), len(op["bytes"]))
                    self.assertEqual(
                        handler.replace_fcn_opcodes({"ops": [op]}),
                        [{"offset": 0x1000, "newbytes": expected}],
                    )

    def test_lea_bases_with_sib_or_displacement_become_padded_moves(self):
        for bits, dst, base, source in (
            (32, "edx", "esp", "esp"),
            (32, "edx", "ebp", "ebp"),
            (32, "esp", "esp", "esp"),
            (64, "rdx", "rsp", "rsp"),
            (64, "rdx", "rbp", "rbp"),
            (64, "rdx", "r12", "r12"),
            (64, "rdx", "r13", "r13"),
            (64, "edx", "rsp", "esp"),
            (64, "edx", "rbp", "ebp"),
            (64, "edx", "r12", "r12d"),
            (64, "edx", "r13", "r13d"),
            (64, "r8", "rsp", "rsp"),
            (64, "r8d", "r12", "r12d"),
            (64, "rsp", "rsp", "rsp"),
        ):
            with self.subTest(bits=bits, dst=dst, base=base):
                handler = X86Handler(bits, force_replace=True)
                op = self.operation(handler, 0x1000, f"lea {dst}, [{base}]")
                expected = handler.assemble_code(f"mov {dst}, {source}") + "90"
                self.assertEqual(len(expected), len(op["bytes"]))
                self.assertEqual(
                    handler.replace_fcn_opcodes({"ops": [op]}),
                    [{"offset": 0x1000, "newbytes": expected}],
                )

    def test_padded_mov_lea_rejects_longer_encodings(self):
        handler = X86Handler(64, force_replace=True)
        op = self.operation(handler, 0x1000, "lea rdx, [rbp]")
        op["bytes"] = "488d9500000000"
        self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_swap_of_distinct_lea_base_and_index_registers(self):
        handler = X86Handler(32, force_replace=True)
        for opcode, encoding, replacement in (
            ("lea edx, [esi + edi]", "8d143e", "8d1437"),
            ("lea edx, [edi + esi]", "8d1437", "8d143e"),
        ):
            with self.subTest(opcode=opcode):
                op = self.operation(handler, 0x1000, opcode)
                self.assertEqual(op["bytes"], encoding)
                self.assertEqual(
                    handler.replace_fcn_opcodes({"ops": [op]}),
                    [{"offset": 0x1000, "newbytes": replacement}],
                )

    def test_swap_of_lea_address_registers_in_64_bit_mode(self):
        handler = X86Handler(64, force_replace=True)
        for destination, base, index in (
            ("rdx", "rsi", "rdi"),
            ("edx", "rsi", "rdi"),
            ("rdx", "r8", "rsi"),
            ("r9", "r8", "rsi"),
            ("r8d", "r15", "rax"),
            ("rax", "r8", "r9"),
        ):
            first = f"lea {destination}, [{base} + {index}]"
            second = f"lea {destination}, [{index} + {base}]"
            for opcode, replacement in ((first, second), (second, first)):
                with self.subTest(opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    expected = handler.assemble_code(replacement)
                    self.assertNotEqual(expected, op["bytes"])
                    self.assertEqual(len(expected), len(op["bytes"]))
                    self.assertEqual(
                        handler.replace_fcn_opcodes({"ops": [op]}),
                        [{"offset": 0x1000, "newbytes": expected}],
                    )

    def test_lea_address_swap_excludes_other_64_bit_forms(self):
        handler = X86Handler(64, force_replace=True)
        for opcode in (
            "lea rdx, [rsi + rsi]",
            "lea rdx, [rsp + rsi]",
            "lea rdx, [rbp + rsi]",
            "lea rdx, [r12 + rsi]",
            "lea rdx, [r13 + rsi]",
            "lea rdx, [rsi + r12]",
            "lea rdx, [rsi + rdi*2]",
            "lea rdx, [rsi + rdi + 4]",
            "lea dx, [rsi + rdi]",
        ):
            with self.subTest(opcode=opcode):
                op = self.operation(handler, 0x1000, opcode)
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_mov_and_lea_exclude_other_operand_forms(self):
        for bits, opcodes in (
            (32, ("mov edx, esp", "mov edx, ebp", "lea edx, [esi + 4]", "mov edx, [esi]",
                  "lea edx, [esp + 4]", "lea edx, [ebp + 4]", "lea edx, [esi + esi]",
                  "lea edx, [esi + edi*2]", "lea edx, [esi + edi + 4]",
                  "lea edx, [ebp + esi]", "lea edx, [esp + esi]")),
            (64, ("mov rdx, rsp", "mov rdx, rbp", "mov rdx, r12", "mov rdx, r13",
                  "mov edx, esp", "mov edx, r13d",
                  "lea rdx, [rsp + 4]", "lea rdx, [r12 + 4]", "lea edx, [r13 + 4]",
                  "lea edx, [esi]", "lea edx, [rsi + 4]", "lea edx, [rdx]",
                  "lea r8d, [r8]", "lea edx, [esi + edi]")),
        ):
            handler = X86Handler(bits, force_replace=True)
            for opcode in opcodes:
                with self.subTest(bits=bits, opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_positive_mov64_immediate_becomes_32_bit_mov_with_padding(self):
        for register, register32, immediate, original, mov_encoding in (
            ("rax", "eax", "0", "48c7c000000000", "b800000000"),
            ("rdx", "edx", "0x7f", "48c7c27f000000", "ba7f000000"),
            ("rsi", "esi", "0x7fffffff", "48c7c6ffffff7f", "beffffff7f"),
            ("r8", "r8d", "0", "49c7c000000000", "41b800000000"),
            ("r15", "r15d", "0x7f", "49c7c77f000000", "41bf7f000000"),
        ):
            with self.subTest(register=register, immediate=immediate):
                handler = X86Handler(64, force_replace=True, seed=42)
                op = self.operation(handler, 0x1000, f"mov {register}, {immediate}")
                self.assertEqual(op["bytes"], original)
                self.assertEqual(handler.assemble_code(f"mov {register32}, {immediate}"), mov_encoding)
                [replacement] = handler.replace_fcn_opcodes({"ops": [op]})
                self.assertEqual(replacement["offset"], op["addr"])
                self.assertEqual(len(replacement["newbytes"]), len(op["bytes"]))
                self.assertTrue(replacement["newbytes"].startswith(mov_encoding))
                padding = replacement["newbytes"][len(mov_encoding):]
                if register32.startswith("r"):
                    self.assertEqual(padding, "90")
                else:
                    prefixes = ("66", "26", "2e", "36", "3e", "64", "65", "67", "40", "48")
                    self.assertIn(padding, {prefix + "90" for prefix in prefixes})

    def test_mov64_immediate_rejects_other_values_and_encodings(self):
        handler = X86Handler(64, force_replace=True)
        for opcode in ("mov rax, -1", "mov rax, 0x80000000", "mov rax, 0xffffffff",
                       "mov eax, 0x7f", "mov edx, 0x7f"):
            with self.subTest(opcode=opcode):
                op = self.operation(handler, 0x1000, opcode)
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

        for opcode, encoding in (
            ("mov rax, 0x80000000", "48c7c000000080"),
            ("mov r8, -1", "49c7c0ffffffff"),
            ("mov rax, 0", "48b80000000000000000"),
            ("mov rax, 0", "6648c7c000000000"),
        ):
            with self.subTest(opcode=opcode, encoding=encoding):
                op = self.operation(handler, 0x1000, opcode)
                op["bytes"] = encoding
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_nop_patch_preserves_each_entry_byte(self):
        for bits in (32, 64):
            handler = X86Handler(bits, force_replace=True)
            pairs = {"6690", "2690", "2e90", "3690", "3e90", "6490", "6590", "6790"}
            if bits == 64:
                pairs.update(("4090", "4890"))
            expected = {
                1: {"90"},
                2: pairs,
                3: {pair + "90" for pair in pairs} | {"90" + pair for pair in pairs},
                4: {first + second for first in pairs for second in pairs},
            }

            with patch("metame.x86handler.random.choice", side_effect=random.Random(42).choice):
                for size, encodings in expected.items():
                    with self.subTest(bits=bits, size=size):
                        actual = {handler.assemble_code(handler.get_nops(size)) for _ in range(512)}
                        self.assertEqual(actual, encodings)

            nops = [self.operation(handler, 0x1000 + index, "nop") for index in range(4)]
            for size in (2, 3, 4):
                with self.subTest(bits=bits, patch_size=size):
                    [replacement] = handler.replace_fcn_opcodes({"ops": nops[:size]})
                    self.assertEqual(replacement["offset"], 0x1000)
                    self.assertIn(replacement["newbytes"], expected[size])

    def test_nop_sequences_require_one_byte_encodings(self):
        ops = [
            {"addr": 0x1000 + offset, "type": "nop", "opcode": "nop", "bytes": encoding}
            for offset, encoding in ((0, "6690"), (2, "6690"), (4, "90"), (5, "2e90"), (7, "90"), (8, "90"))
        ]
        for bits in (32, 64):
            with self.subTest(bits=bits):
                handler = X86Handler(bits, debug=True, force_replace=True, seed=42)
                output = StringIO()
                with redirect_stdout(output):
                    [replacement] = handler.replace_fcn_opcodes({"ops": ops})
                self.assertEqual(replacement["offset"], 0x1007)
                self.assertEqual(len(replacement["newbytes"]), 4)
                self.assertIn("Replacing instruction at 0x1007", output.getvalue())
                self.assertNotIn("different in size", output.getvalue())

    def test_32_bit_register_semantics_in_64_bit_mode(self):
        handler = X86Handler(64, force_replace=True)
        for register in ("eax", "r8d", "r9d"):
            for mnemonic in ("mov", "test"):
                with self.subTest(register=register, mnemonic=mnemonic):
                    op = self.operation(handler, 0x1000, f"{mnemonic} {register}, {register}")
                    self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_64_bit_test_logical_operations_are_mutable(self):
        for register in ("rax", "r10"):
            with self.subTest(register=register):
                handler = X86Handler(64, force_replace=True, seed=42)
                op = self.operation(handler, 0x1000, f"test {register}, {register}")
                expected = {
                    handler.assemble_code(f"{mnemonic} {register}, {register}")
                    for mnemonic in ("or", "and")
                }
                actual = set()
                for _ in range(16):
                    [replacement] = handler.replace_fcn_opcodes({"ops": [op]})
                    self.assertEqual(replacement["offset"], op["addr"])
                    actual.add(replacement["newbytes"])
                self.assertEqual(actual, expected)

    def test_logical_self_operations_use_mode_specific_replacements(self):
        for bits, register, size, mnemonics in (
            (32, "edx", 2, ("test", "or", "and")),
            (64, "edx", 2, ("or", "and")),
            (64, "r8d", 3, ("or", "and")),
            (64, "rdx", 3, ("test", "or", "and")),
            (64, "r10", 3, ("test", "or", "and")),
        ):
            handler = X86Handler(bits, force_replace=True, seed=42)
            operations = [
                self.operation(handler, 0x1000, f"{mnemonic} {register}, {register}")
                for mnemonic in mnemonics
            ]
            for op in operations:
                with self.subTest(bits=bits, opcode=op["opcode"]):
                    expected = {other["bytes"] for other in operations if other != op}
                    actual = set()
                    for _ in range(16):
                        [replacement] = handler.replace_fcn_opcodes({"ops": [op]})
                        self.assertEqual(replacement["offset"], op["addr"])
                        self.assertEqual(len(replacement["newbytes"]), size * 2)
                        actual.add(replacement["newbytes"])
                    self.assertEqual(actual, expected)

    def test_or_and_require_the_same_register(self):
        handler = X86Handler(64, force_replace=True)
        for opcode in ("or edx, esi", "and edx, esi", "or rdx, rsi", "and rdx, rsi",
                       "and edx, 1", "and edx, [rsi]"):
            with self.subTest(opcode=opcode):
                op = self.operation(handler, 0x1000, opcode)
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_zero_immediate_arithmetic_uses_mode_specific_replacements(self):
        for bits, register, encodings in (
            (32, "edx", {"add": "83c200", "sub": "83ea00", "cmp": "83fa00"}),
            (64, "edx", {"add": "83c200", "sub": "83ea00"}),
            (64, "r8d", {"add": "4183c000", "sub": "4183e800"}),
            (64, "rdx", {"add": "4883c200", "sub": "4883ea00", "cmp": "4883fa00"}),
            (64, "r8", {"add": "4983c000", "sub": "4983e800", "cmp": "4983f800"}),
        ):
            handler = X86Handler(bits, force_replace=True, seed=42)
            for mnemonic, encoding in encodings.items():
                for immediate in ("0", "0x0"):
                    opcode = f"{mnemonic} {register}, {immediate}"
                    with self.subTest(bits=bits, opcode=opcode):
                        op = self.operation(handler, 0x1000, opcode)
                        self.assertEqual(op["bytes"], encoding)
                        actual = set()
                        for _ in range(16):
                            [replacement] = handler.replace_fcn_opcodes({"ops": [op]})
                            self.assertEqual(replacement["offset"], op["addr"])
                            actual.add(replacement["newbytes"])
                        self.assertEqual(actual, set(encodings.values()) - {encoding})

    def test_zero_immediate_arithmetic_excludes_other_operand_forms(self):
        handler = X86Handler(64, force_replace=True)
        for opcode in ("add edx, 1", "sub edx, -1", "add dword ptr [rsi], 0", "add rdx, 1",
                       "cmp edx, 0", "cmp rdx, 1", "cmp qword ptr [rsi], 0"):
            with self.subTest(opcode=opcode):
                op = self.operation(handler, 0x1000, opcode)
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

        for opcode, encoding in (("add edx, 0", "81c200000000"), ("sub eax, 0", "2d00000000"),
                                 ("add rdx, 0", "4881c200000000"), ("cmp rdx, 0", "4881fa00000000")):
            with self.subTest(opcode=opcode, encoding=encoding):
                op = self.operation(handler, 0x1000, opcode)
                op["bytes"] = encoding
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_cmp_zero_risky_test_replacements(self):
        for bits, register, mnemonics in (
            (32, "edx", ("add", "sub", "test")),
            (64, "edx", ("test",)),
            (64, "r8d", ("test",)),
            (64, "rdx", ("add", "sub", "test")),
            (64, "r8", ("add", "sub", "test")),
        ):
            handler = X86Handler(bits, force_replace=True, risky=True, seed=42)
            op = self.operation(handler, 0x1000, f"cmp {register}, 0")
            expected = set()
            for mnemonic in mnemonics:
                if mnemonic == "test":
                    expected.add(handler.assemble_code(f"test {register}, {register}") + "90")
                else:
                    expected.add(handler.assemble_code(f"{mnemonic} {register}, 0"))
            actual = set()
            for _ in range(32):
                [replacement] = handler.replace_fcn_opcodes({"ops": [op]})
                self.assertEqual(replacement["offset"], op["addr"])
                self.assertEqual(len(replacement["newbytes"]), len(op["bytes"]))
                actual.add(replacement["newbytes"])
            self.assertEqual(actual, expected)

        for bits, register, encoding in (
            (32, "edx", "81fa00000000"),
            (64, "edx", "81fa00000000"),
            (64, "rdx", "4881fa00000000"),
        ):
            with self.subTest(bits=bits, register=register, encoding=encoding):
                handler = X86Handler(bits, force_replace=True, risky=True)
                op = self.operation(handler, 0x1000, f"cmp {register}, 0")
                op["bytes"] = encoding
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_and_zero_becomes_padded_xor(self):
        for bits, register, original, replacement in (
            (32, "edx", "83e200", "31d290"),
            (32, "esp", "83e400", "31e490"),
            (64, "edx", "83e200", "31d290"),
            (64, "r8d", "4183e000", "4531c090"),
            (64, "rdx", "4883e200", "4831d290"),
            (64, "r8", "4983e000", "4d31c090"),
        ):
            handler = X86Handler(bits, force_replace=True)
            for immediate in ("0", "0x0"):
                opcode = f"and {register}, {immediate}"
                with self.subTest(bits=bits, opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    self.assertEqual(op["bytes"], original)
                    self.assertEqual(
                        handler.replace_fcn_opcodes({"ops": [op]}),
                        [{"offset": 0x1000, "newbytes": replacement}],
                    )

    def test_and_zero_rejects_other_operand_forms(self):
        handler = X86Handler(64, force_replace=True)
        for opcode in (
            "and edx, 1", "and rdx, 1", "and edx, -1", "and dx, 0", "and rdx, rsi",
            "and dword ptr [rsi], 0", "and qword ptr [rsi], 0",
        ):
            with self.subTest(opcode=opcode):
                op = self.operation(handler, 0x1000, opcode)
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

        for opcode, encoding in (
            ("and edx, 0", "81e200000000"),
            ("and eax, 0", "2500000000"),
            ("and rdx, 0", "4881e200000000"),
            ("and r8, 0", "4981e000000000"),
        ):
            with self.subTest(opcode=opcode, encoding=encoding):
                op = self.operation(handler, 0x1000, opcode)
                op["bytes"] = encoding
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_shift_count_swaps_preserve_the_masked_count(self):
        for bits, mnemonic, register, prefix, mask in (
            (32, "shl", "edx", "c1e2", 0x1f),
            (32, "shr", "edx", "c1ea", 0x1f),
            (32, "sar", "edx", "c1fa", 0x1f),
            (64, "shl", "r8d", "41c1e0", 0x1f),
            (64, "shr", "r8d", "41c1e8", 0x1f),
            (64, "sar", "r8d", "41c1f8", 0x1f),
            (64, "shl", "rdx", "48c1e2", 0x3f),
            (64, "shr", "rdx", "48c1ea", 0x3f),
            (64, "sar", "rdx", "48c1fa", 0x3f),
            (64, "shl", "r8", "49c1e0", 0x3f),
            (64, "shr", "r8", "49c1e8", 0x3f),
            (64, "sar", "r8", "49c1f8", 0x3f),
        ):
            handler = X86Handler(bits, force_replace=True, seed=42)
            for count in range(256):
                with self.subTest(bits=bits, mnemonic=mnemonic, register=register, count=count):
                    op = {
                        "addr": 0x1000, "type": mnemonic, "opcode": f"{mnemonic} {register}, {count}",
                        "bytes": f"{prefix}{count:02x}",
                    }
                    [replacement] = handler.replace_fcn_opcodes({"ops": [op]})
                    encoded = replacement["newbytes"]
                    new_count = int(encoded[-2:], 16)
                    self.assertEqual(replacement["offset"], op["addr"])
                    self.assertEqual(encoded[:-2], prefix)
                    self.assertNotEqual(new_count, count)
                    self.assertEqual(new_count & mask, count & mask)

    def test_shift_count_one_retains_the_immediate_byte(self):
        for opcode, original, replacement in (
            ("shl r8d, 0x21", "41c1e021", "41c1e001"),
            ("shr rdx, 0x41", "48c1ea41", "48c1ea01"),
            ("sar r8, 0x41", "49c1f841", "49c1f801"),
        ):
            with self.subTest(opcode=opcode):
                handler = X86Handler(64, force_replace=True)
                op = self.operation(handler, 0x1000, opcode)
                self.assertEqual(op["bytes"], original)
                with patch.object(handler.random, "randrange", return_value=1):
                    patches = handler.replace_fcn_opcodes({"ops": [op]})
                self.assertEqual(patches, [{"offset": 0x1000, "newbytes": replacement}])

    def test_shift_count_swap_excludes_other_operand_forms(self):
        handler = X86Handler(64, force_replace=True)
        for mnemonic in ("shl", "shr", "sar"):
            for opcode in (
                f"{mnemonic} dx, 2",
                f"{mnemonic} dword ptr [rsi], 2",
                f"{mnemonic} edx, cl",
                f"{mnemonic} edx, 1",
                f"{mnemonic} rdx, 1",
            ):
                with self.subTest(opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_shift_count_requires_matching_modrm_operation(self):
        handler = X86Handler(64, force_replace=True)
        for mnemonic, encoding in (("shl", "c1ea02"), ("shr", "c1fa02"), ("sar", "c1e202")):
            with self.subTest(mnemonic=mnemonic):
                op = {
                    "addr": 0x1000, "type": mnemonic, "opcode": f"{mnemonic} edx, 2", "bytes": encoding,
                }
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_swap_of_distinct_test_registers(self):
        for bits, first, second, size in (
            (32, "edx", "esi", 2),
            (64, "edx", "esi", 2),
            (64, "r8d", "esi", 3),
            (64, "rdx", "rsi", 3),
            (64, "r8", "rsi", 3),
            (64, "r8", "r15", 3),
        ):
            handler = X86Handler(bits, force_replace=True)
            for left, right in ((first, second), (second, first)):
                with self.subTest(bits=bits, left=left, right=right):
                    op = self.operation(handler, 0x1000, f"test {left}, {right}")
                    expected = handler.assemble_code(f"test {right}, {left}")
                    self.assertNotEqual(expected, op["bytes"])
                    self.assertEqual(len(op["bytes"]), size * 2)
                    self.assertEqual(len(expected), size * 2)
                    self.assertEqual(
                        handler.replace_fcn_opcodes({"ops": [op]}),
                        [{"offset": 0x1000, "newbytes": expected}],
                    )

    def test_swap_of_test_operands_excludes_other_forms(self):
        for bits in (32, 64):
            handler = X86Handler(bits, force_replace=True)
            opcodes = ("test dx, si", "test edx, 1", "test dword ptr [esi], edx")
            if bits == 64:
                opcodes += ("test rdx, 1", "test qword ptr [rsi], rdx")
            for opcode in opcodes:
                with self.subTest(bits=bits, opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_swap_of_distinct_32_bit_xchg_registers(self):
        for bits in (32, 64):
            handler = X86Handler(bits, force_replace=True)
            for opcode, encoding, replacement in (
                ("xchg edx, esi", "87f2", "87d6"),
                ("xchg esi, edx", "87d6", "87f2"),
            ):
                with self.subTest(bits=bits, opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    self.assertEqual(op["bytes"], encoding)
                    self.assertEqual(
                        handler.replace_fcn_opcodes({"ops": [op]}),
                        [{"offset": 0x1000, "newbytes": replacement}],
                    )

    def test_swap_of_xchg_operands_excludes_other_forms(self):
        for bits in (32, 64):
            handler = X86Handler(bits, force_replace=True)
            opcodes = ("xchg eax, edx", "xchg edx, eax", "xchg edx, edx", "xchg dword ptr [esi], edx")
            if bits == 64:
                opcodes += ("xchg esi, r8d", "xchg rax, rdx", "xchg rdx, rax", "xchg rdx, rdx",
                            "xchg qword ptr [rsi], rdx")
            for opcode in opcodes:
                with self.subTest(bits=bits, opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_swap_of_distinct_64_bit_xchg_registers(self):
        handler = X86Handler(64, force_replace=True)
        for opcode, encoding, replacement in (
            ("xchg rdx, rsi", "4887f2", "4887d6"),
            ("xchg rsi, rdx", "4887d6", "4887f2"),
            ("xchg r8, rsi", "4987f0", "4c87c6"),
            ("xchg rsi, r8", "4c87c6", "4987f0"),
        ):
            with self.subTest(opcode=opcode):
                op = self.operation(handler, 0x1000, opcode)
                self.assertEqual(op["bytes"], encoding)
                self.assertEqual(
                    handler.replace_fcn_opcodes({"ops": [op]}),
                    [{"offset": 0x1000, "newbytes": replacement}],
                )

    def test_cmp_edx_edx_and_cmp_ecx_ecx_are_mutable(self):
        for bits in (32, 64):
            handler = X86Handler(bits, force_replace=True)
            for opcode, encoding, replacement in (
                ("cmp edx, edx", "39d2", "39c9"),
                ("cmp ecx, ecx", "39c9", "39d2"),
            ):
                with self.subTest(bits=bits, opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    self.assertEqual(op["bytes"], encoding)
                    self.assertEqual(
                        handler.replace_fcn_opcodes({"ops": [op]}),
                        [{"offset": 0x1000, "newbytes": replacement}],
                    )

    def test_cmp_excludes_other_operand_forms(self):
        for bits in (32, 64):
            handler = X86Handler(bits, force_replace=True)
            for opcode in ("cmp edx, ecx", "cmp ecx, edx", "cmp edx, 1", "cmp edx, [esi]"):
                with self.subTest(bits=bits, opcode=opcode):
                    op = self.operation(handler, 0x1000, opcode)
                    self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_nop_match_starts_after_a_gap(self):
        with patch("metame.x86handler.random.choice", side_effect=lambda options: options[0]):
            handler = X86Handler(64, force_replace=True)
        first = self.operation(handler, 0x1000, "nop")
        second = self.operation(handler, 0x1010, "nop")
        second["offset"] = second.pop("addr")
        third = self.operation(handler, 0x1011, "nop")
        self.assertEqual(handler.replace_fcn_opcodes({"ops": [first, second]}), [])
        self.assertEqual(
            handler.replace_fcn_opcodes({"ops": [first, second, third]}),
            [{"offset": 0x1010, "newbytes": "6690"}],
        )

    def test_immediate_moves_to_esp_have_no_stack_based_replacement(self):
        handler = X86Handler(32, force_replace=True, risky=True)
        for value in ("0", "1", "0x0", "0x1", "0x2a"):
            with self.subTest(value=value):
                op = self.operation(handler, 0x1000, f"mov esp, {value}")
                self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])

    def test_immediate_moves_to_other_registers_require_risky_mode(self):
        default = X86Handler(32, force_replace=True)
        handler = X86Handler(32, force_replace=True, risky=True)
        for value in ("0", "1", "0x2a"):
            with self.subTest(value=value):
                op = self.operation(handler, 0x1000, f"mov eax, {value}")
                self.assertEqual(default.replace_fcn_opcodes({"ops": [op]}), [])
                [replacement] = handler.replace_fcn_opcodes({"ops": [op]})
                self.assertEqual(replacement["offset"], 0x1000)
                self.assertEqual(len(replacement["newbytes"]), len(op["bytes"]))
                self.assertNotEqual(replacement["newbytes"], op["bytes"])

    def test_add_self_and_shl_one_require_risky_mode(self):
        for bits, register, add_encoding, shl_encoding in (
            (32, "edx", "01d2", "d1e2"),
            (32, "esp", "01e4", "d1e4"),
            (64, "edx", "01d2", "d1e2"),
            (64, "r8d", "4501c0", "41d1e0"),
            (64, "rdx", "4801d2", "48d1e2"),
            (64, "r8", "4d01c0", "49d1e0"),
        ):
            default = X86Handler(bits, force_replace=True)
            handler = X86Handler(bits, force_replace=True, risky=True)
            add = self.operation(handler, 0x1000, f"add {register}, {register}")
            shl = self.operation(handler, 0x1000, f"shl {register}, 1")
            self.assertEqual(add["bytes"], add_encoding)
            self.assertEqual(shl["bytes"], shl_encoding)
            for op, replacement in ((add, shl_encoding), (shl, add_encoding)):
                with self.subTest(bits=bits, opcode=op["opcode"]):
                    self.assertEqual(default.replace_fcn_opcodes({"ops": [op]}), [])
                    self.assertEqual(
                        handler.replace_fcn_opcodes({"ops": [op]}),
                        [{"offset": 0x1000, "newbytes": replacement}],
                    )

    def test_xor_and_sub_replacements_require_risky_mode(self):
        for bits, register in (
            (32, "edx"),
            (64, "edx"),
            (64, "r8d"),
            (64, "r9d"),
            (64, "rdx"),
            (64, "r10"),
            (64, "r15"),
        ):
            default = X86Handler(bits, force_replace=True)
            handler = X86Handler(bits, force_replace=True, risky=True)
            for mnemonic, replacement in (("xor", "sub"), ("sub", "xor")):
                with self.subTest(bits=bits, register=register, mnemonic=mnemonic):
                    op = self.operation(handler, 0x1000, f"{mnemonic} {register}, {register}")
                    expected = handler.assemble_code(f"{replacement} {register}, {register}")
                    self.assertEqual(default.replace_fcn_opcodes({"ops": [op]}), [])
                    self.assertEqual(
                        handler.replace_fcn_opcodes({"ops": [op]}),
                        [{"offset": 0x1000, "newbytes": expected}],
                    )

    def test_xor_and_sub_retain_documented_register_exclusions(self):
        handler = X86Handler(64, force_replace=True, risky=True)
        for register in ("r8", "r9", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"):
            for mnemonic in ("xor", "sub"):
                with self.subTest(register=register, mnemonic=mnemonic):
                    op = self.operation(handler, 0x1000, f"{mnemonic} {register}, {register}")
                    self.assertEqual(handler.replace_fcn_opcodes({"ops": [op]}), [])
