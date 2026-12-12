
import metame.constants as constants

import re
import random
from keystone import *

class X86Handler:
    def get_nops(self, size, prev_ins_size=0):
        if size == 1:
            return "nop"
        if size == 2:
            # Execution can start at the prefix or at the NOP opcode.
            # Segment overrides have no effect because this NOP has no memory operand.
            prefixes = (
                0x66,  # This is the operand-size override prefix.
                0x26,  # This is the ES segment override prefix.
                0x2e,  # This is the CS segment override prefix.
                0x36,  # This is the SS segment override prefix.
                0x3e,  # This is the DS segment override prefix.
            )
            if self.bits == 64:
                prefixes += (0x48,)  # This is the REX.W prefix.
            return f".byte {self.random.choice(prefixes):#04x}, 0x90"
        if size == 3:
            two_byte_nop = self.get_nops(2)
            return self.random.choice((f"nop; {two_byte_nop}", f"{two_byte_nop}; nop"))
        if size == 4 and self.bits == 64:
            return f"{self.get_nops(2)}; {self.get_nops(2)}"

    def __init__(self, bits, debug=False, force_replace=False, *, risky=False, seed=None):
        self.bits = bits
        self.debug = debug
        self.force = force_replace
        self.risky = risky
        self.random = random if seed is None else random.Random(seed)
        ks_mode = KS_MODE_32 if self.bits == 32 else KS_MODE_64
        self.ks = Ks(KS_ARCH_X86, ks_mode)
        self.init_mutations()

    def init_mutations(self):
        self.mutables = frozenset(("nop", "acmp", "cmp", "or", "mov", "lea"))
        register32 = r"e(?:[a-d]x|[sd]i|[bs]p)"
        if self.bits == 32:
            register = register32
            lea_base = r"e(?:[a-d]x|[sd]i)"
            self.X86_SUBS = [
                (
                    ((re.compile(r"^mov (?P<a>e..), (?P<b>(?P=a))$"),), "mov {a}, {b}", True),
                    ((), "%s" % self.get_nops(2), False),
                ),
                (
                    ((re.compile(r"^nop$"),re.compile(r"^nop$"),re.compile(r"^nop$")), "nop; nop; nop", True),
                    ((), "%s" % self.get_nops(3), False),
                ),
                (
                    ((re.compile(r"^nop$"),re.compile(r"^nop$")), "nop; nop", True),
                    ((), "%s" % self.get_nops(2), False),
                ),
                (
                    ((re.compile(r"^test (?P<a>e..), (?P<b>(?P=a))$"),), "test {a}, {b}", True),
                    ((re.compile(r"^or (?P<a>e..), (?P<b>(?P=a))$"),), "or {a}, {b}", True),
                ),
            ]
        else:
            register32 = rf"(?:{register32}|r(?:[89]|1[0-5])d)"
            register = r"r(?:[a-d]x|[sd]i|[bs]p|[89]|1[0-5])"
            lea_base = r"r(?:[a-d]x|[sd]i|[89]|1[0145])"
            self.X86_SUBS = [
                (
                    ((re.compile(r"^nop$"),re.compile(r"^nop$"),re.compile(r"^nop$")), "nop; nop; nop", True),
                    ((), "%s" % self.get_nops(3), False),
                ),
                (
                    ((re.compile(r"^nop$"),re.compile(r"^nop$")), "nop; nop", True),
                    ((), "%s" % self.get_nops(2), False),
                ),
                # OR writes to the destination register.
                # In 64-bit mode, a 32-bit write clears the upper 32 bits.
                (
                    ((re.compile(rf"^test (?P<a>{register}), (?P<b>(?P=a))$"),), "test {a}, {b}", True),
                    ((re.compile(rf"^or (?P<a>{register}), (?P<b>(?P=a))$"),), "or {a}, {b}", True),
                ),
            ]

        # Use base registers that require no SIB byte or displacement.
        source = rf"(?P<b>(?!(?P=a)\b){lea_base})"
        self.X86_SUBS.append((
            ((re.compile(rf"^mov (?P<a>{register}), {source}$"),), "mov {a}, {b}", True),
            ((re.compile(rf"^lea (?P<a>{register}), \[{source}\]$"),), "lea {a}, [{b}]", True),
        ))

        test_pair = re.compile(rf"^test (?P<a>{register32}), (?P<b>(?!(?P=a)\b){register32})$")
        self.X86_SUBS.append((
            ((test_pair,), "test {a}, {b}", True),
            ((), "test {b}, {a}", False),
        ))

        # Use the two-byte XCHG encoding for legacy registers other than EAX.
        xchg_register = r"e(?:[b-d]x|[sd]i|[bs]p)"
        xchg_pair = re.compile(rf"^xchg (?P<a>{xchg_register}), (?P<b>(?!(?P=a)\b){xchg_register})$")
        self.X86_SUBS.append((
            ((xchg_pair,), "xchg {a}, {b}", True),
            ((), "xchg {b}, {a}", False),
        ))

        self.X86_SUBS.append((
            ((re.compile(r"^cmp edx, edx$"),), "cmp edx, edx", True),
            ((re.compile(r"^cmp ecx, ecx$"),), "cmp ecx, ecx", True),
        ))

        if self.risky:
            self.mutables |= {"xor", "sub"}
            xor_sub_reg = r"e.." if self.bits == 32 else r"[er].."
            self.X86_SUBS.append((
                ((re.compile(rf"^xor (?P<a>{xor_sub_reg}), (?P<b>(?P=a))$"),), "xor {a}, {b}", True),
                ((re.compile(rf"^sub (?P<a>{xor_sub_reg}), (?P<b>(?P=a))$"),), "sub {a}, {b}", True),
            ))

            if self.bits == 32:
                # Immediate MOV replacements use the stack. ESP must keep its value during the replacement.
                mov_imm_reg = r"e(?:[a-d]x|[sd]i|bp)"
                self.X86_SUBS.extend([
                    (
                        ((re.compile(rf"^mov (?P<a>{mov_imm_reg}), (?P<b>0?x?0)$"),), "mov {a}, {b}", True),
                        ((), "pushfd; xor {a}, {a}; popfd; %s" % self.get_nops(1), False),
                        ((), "pushfd; sub {a}, {a}; popfd; %s" % self.get_nops(1), False),
                        ((), "pushfd; and {a}, 0; popfd", False),
                    ),
                    (
                        ((re.compile(rf"^mov (?P<a>{mov_imm_reg}), (?P<b>0?x?1)$"),), "mov {a}, {b}", True),
                        ((), "pushfd; xor {a}, {a}; inc {a}; popfd", False),
                    ),
                    (
                        ((re.compile(rf"^mov (?P<a>{mov_imm_reg}), (?P<b>0?x?([0-7][0-9A-Fa-f]|[0-9A-Fa-f]))$"),), "mov {a}, {b}", True),
                        ((), "push {b}; pop {a}; %s" % self.get_nops(2), False),
                        ((), "%s; push {b}; pop {a}" % self.get_nops(2), False),
                        ((), "%s; push {b}; %s; pop {a}" % (self.get_nops(1), self.get_nops(1)), False),
                    ),
                ])

    def assemble_code(self, codestr):
        encoding, count = self.ks.asm(codestr)
        return "".join(["%02x" % i for i in encoding])

    def replace_fcn_opcodes(self, fcn_ctx):
        replacements = []
        ops = fcn_ctx["ops"]
        count = -1
        while count < len(ops) - 1:
            count += 1
            op = ops[count]
            if op.get("type") not in self.mutables:
                continue
            # Iternate possible substitutions
            for x86_sub in self.X86_SUBS:
                # Iterate equivalences in substitution
                for x86_find in x86_sub:
                    # Use this equivalence as match, or only as replacement?
                    if not x86_find[2]:
                        continue
                    patterns = x86_find[0]
                    match_end = count + len(patterns)
                    if match_end > len(ops):
                        continue
                    matches = []
                    address = next_address = None
                    for pattern, matched_op in zip(patterns, ops[count:match_end]):
                        match = pattern.match(matched_op.get("opcode") or "")
                        opcode_bytes = matched_op.get("bytes")
                        if not match or not opcode_bytes or len(opcode_bytes) % 2:
                            break
                        op_address = matched_op.get("addr")
                        if op_address is None:
                            op_address = matched_op.get("offset")
                        if op_address is None:
                            break
                        if next_address is not None and op_address != next_address:
                            break
                        if address is None:
                            address = op_address
                        next_address = op_address + len(opcode_bytes) // 2
                        matches.append(match)
                    else:
                        # Previous iteration was completed, so all needed matches matched
                        # Choose a random substitution
                        sub = self.random.choice(x86_sub)
                        # If forced, force finding a different substitution
                        while self.force and sub == x86_find:
                            sub = self.random.choice(x86_sub)
                        # Random substitution is the same, do nothing
                        if sub == x86_find:
                            continue
                        res_ass = sub[1]
                        # Create assembly replacing match groups
                        for match in matches:
                            for name, value in match.groupdict().items():
                                res_ass = res_ass.replace("{%s}" % name, value)
                        if self.debug:
                            print("[DEBUG] Replacing instruction at %s (%s) with: %s ... " % (
                                    hex(address),
                                    op["opcode"],
                                    res_ass))
                        # Assemble new code
                        new_assembly = self.assemble_code(res_ass)
                        # Check if new assembly is equal in size
                        if len(new_assembly) == (next_address - address) * 2:
                            replacements.append({"offset": address, "newbytes": new_assembly})
                            # Avoid patching over again
                            count = match_end - 1
                            # Restart mutations to reseed random nops
                            self.init_mutations()
                            break
                        else:
                            if self.debug:
                                print("[DEBUG] Instruction opcodes are different in size")
                else:
                    # Previous iteration failed, continue finding substitutions
                    # for this instruction
                    continue
                # Previous iteration was completed correctly, stop
                # finding substitutions for this instruction
                break
        return replacements

