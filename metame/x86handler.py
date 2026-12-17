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
                0x64,  # This is the FS segment override prefix.
                0x65,  # This is the GS segment override prefix.
                0x67,  # This is the address-size override prefix.
            )
            if self.bits == 64:
                prefixes += (0x40, 0x48)  # These REX prefixes have no effect on NOP.
            return f".byte {self.random.choice(prefixes):#04x}, 0x90"
        if size == 3:
            two_byte_nop = self.get_nops(2)
            return self.random.choice((f"nop; {two_byte_nop}", f"{two_byte_nop}; nop"))
        if size == 4:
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
        """Build the substitution groups for the selected x86 mode.

        Each group in X86_SUBS contains alternative instruction sequences.
        Each entry has opcode patterns, a replacement, and the first mnemonic.
        The replacement is an assembly template or a function that returns assembly for the first operation.
        The function returns None to reject the operation.
        Each pattern matches one disassembled instruction.
        A mnemonic lets the engine use the entry as a match or a replacement.
        A mnemonic of None identifies an entry that can only replace another entry.
        The risky option adds substitutions that can change AF or write to the stack.
        """
        self._nop_templates = []
        self.mutables = frozenset((
            "nop", "acmp", "cmp", "or", "and", "mov", "lea", "add", "sub", "shl", "shr", "sar",
        ))
        register32 = r"e(?:[a-d]x|[sd]i|[bs]p)"
        legacy_lea_base = r"[a-d]x|[sd]i"
        if self.bits == 32:
            register = register32
            lea_base = rf"e(?:{legacy_lea_base})"
            self.X86_SUBS = [
                # Replace a 32-bit MOV to the same register with a two-byte NOP.
                (
                    ((re.compile(r"^mov (?P<a>e..), (?P<b>(?P=a))$"),), "mov {a}, {b}", "mov"),
                    ((), self._nop_replacement(2), None),
                ),
                # Replace four consecutive NOPs with two two-byte NOPs.
                (
                    ((re.compile(r"^nop$"),) * 4, "nop; nop; nop; nop", "nop"),
                    ((), self._nop_replacement(4), None),
                ),
                # Replace three consecutive NOPs with a two-byte NOP and a one-byte NOP.
                (
                    ((re.compile(r"^nop$"),) * 3, "nop; nop; nop", "nop"),
                    ((), self._nop_replacement(3), None),
                ),
                # Replace two consecutive NOPs with one two-byte NOP.
                (
                    ((re.compile(r"^nop$"),) * 2, "nop; nop", "nop"),
                    ((), self._nop_replacement(2), None),
                ),
            ]
        else:
            register32 = rf"(?:{register32}|r(?:[89]|1[0-5])d)"
            register = r"r(?:[a-d]x|[sd]i|[bs]p|[89]|1[0-5])"
            extended_lea_base = r"[89]|1[0145]"
            lea_base = rf"r(?:{legacy_lea_base}|{extended_lea_base})"
            self.X86_SUBS = [
                # Replace four consecutive NOPs with two two-byte NOPs.
                (
                    ((re.compile(r"^nop$"),) * 4, "nop; nop; nop; nop", "nop"),
                    ((), self._nop_replacement(4), None),
                ),
                # Replace three consecutive NOPs with a two-byte NOP and a one-byte NOP.
                (
                    ((re.compile(r"^nop$"),) * 3, "nop; nop; nop", "nop"),
                    ((), self._nop_replacement(3), None),
                ),
                # Replace two consecutive NOPs with one two-byte NOP.
                (
                    ((re.compile(r"^nop$"),) * 2, "nop; nop", "nop"),
                    ((), self._nop_replacement(2), None),
                ),
                # Exchange logical operations on the same 64-bit register.
                # A 32-bit OR or AND would clear the upper 32 bits.
                (
                    ((re.compile(rf"^test (?P<a>{register}), (?P<b>(?P=a))$"),), "test {a}, {b}", "test"),
                    ((re.compile(rf"^or (?P<a>{register}), (?P<b>(?P=a))$"),), "or {a}, {b}", "or"),
                    ((re.compile(rf"^and (?P<a>{register}), (?P<b>(?P=a))$"),), "and {a}, {b}", "and"),
                ),
            ]

            # Use a 64-bit LEA base and a 32-bit destination to copy the low 32 bits.
            destination = rf"(?P<a>{register32})"
            for base, prefix, suffix in (
                (legacy_lea_base, "e", ""),
                (extended_lea_base, "r", "d"),
            ):
                source_stem = rf"(?P<b>{base})"
                mov_source = rf"(?!(?P=a)\b){prefix}{source_stem}{suffix}"
                lea_self_copy = rf"{prefix}({base}){suffix}, \[r\1\]$"
                mov = re.compile(rf"^mov {destination}, {mov_source}$")
                lea = re.compile(rf"^lea (?!{lea_self_copy}){destination}, \[r{source_stem}\]$")
                self.X86_SUBS.append((
                    ((mov,), f"mov {{a}}, {prefix}{{b}}{suffix}", "mov"),
                    ((lea,), "lea {a}, [r{b}]", "lea"),
                ))

        # Exchange OR and AND when both operands are the same 32-bit register.
        # Include TEST in 32-bit mode because the register write preserves the full value.
        logical_mnemonics = ("test", "or", "and") if self.bits == 32 else ("or", "and")
        self.X86_SUBS.append(tuple(
            ((re.compile(rf"^{mnemonic} (?P<a>{register32}), (?P=a)$"),), f"{mnemonic} {{a}}, {{a}}", mnemonic)
            for mnemonic in logical_mnemonics
        ))

        # Exchange arithmetic instructions with an 8-bit immediate of zero.
        # Use the full register for CMP so the replacement preserves all its bits.
        if self.bits == 32:
            zero_groups = ((register32, ("add", "sub", "cmp")),)
        else:
            zero_groups = ((register32, ("add", "sub")), (register, ("add", "sub", "cmp")))
            if self.risky:
                zero_groups += ((register32, ("cmp",)),)
        # Use separate match groups so risky TEST applies only to CMP.
        for zero_register, mnemonics in zero_groups:
            for match_mnemonic in mnemonics:
                group = tuple(
                    (
                        (re.compile(rf"^{mnemonic} (?P<a>{zero_register}), (?:0x)?0$"),),
                        f"{mnemonic} {{a}}, 0",
                        mnemonic if mnemonic == match_mnemonic else None,
                    )
                    for mnemonic in mnemonics
                )
                if self.risky and match_mnemonic == "cmp":
                    # CMP clears AF, but TEST leaves it undefined.
                    group += (((), self._nop_replacement(1, "test {a}, {a}; {nop}"), None),)
                self.X86_SUBS.append(group)

        # Replace zeroing AND with XOR and a one-byte NOP.
        # Both instructions leave AF undefined.
        and_zero_registers = (register32,) if self.bits == 32 else (register32, register)
        for and_zero_register in and_zero_registers:
            and_zero = re.compile(rf"^and (?P<a>{and_zero_register}), (?:0x)?0$")
            self.X86_SUBS.append((
                ((and_zero,), "and {a}, 0", "and"),
                ((), self._nop_replacement(1, "xor {a}, {a}; {nop}"), None),
            ))

        # Preserve the processor-masked immediate count for each shift.
        shift_registers = (register32,) if self.bits == 32 else (register32, register)
        for mnemonic in ("shl", "shr", "sar"):
            for shift_register in shift_registers:
                shift = re.compile(
                    rf"^{mnemonic} (?P<a>{shift_register}), (?P<count>-?(?:0x[0-9a-f]+|[0-9]+))$"
                )
                self.X86_SUBS.append((
                    ((shift,), f"{mnemonic} {{a}}, {{count}}", mnemonic),
                    ((), self._shift_count_assembly, None),
                ))

        if self.bits == 64:
            # Replace a positive 64-bit immediate MOV with a 32-bit MOV and NOPs.
            mov64_immediate = re.compile(
                rf"^mov (?P<a>{register}), (?P<b>-?(?:0x[0-9a-f]+|[0-9]+))$"
            )
            self.X86_SUBS.append((
                ((mov64_immediate,), "mov {a}, {b}", "mov"),
                ((), self._positive_mov64_immediate_assembly, None),
            ))

        # Use base registers that require no SIB byte or displacement.
        source = rf"(?P<b>(?!(?P=a)\b){lea_base})"
        # Exchange MOV and LEA for a copy between different registers.
        # The LEA address uses only the source register as its base.
        self.X86_SUBS.append((
            ((re.compile(rf"^mov (?P<a>{register}), {source}$"),), "mov {a}, {b}", "mov"),
            ((re.compile(rf"^lea (?P<a>{register}), \[{source}\]$"),), "lea {a}, [{b}]", "lea"),
        ))

        # These base-only LEA forms need a SIB byte or a zero displacement.
        # The equivalent MOV is one byte shorter, so append a one-byte NOP.
        if self.bits == 32:
            special_lea_bases = (("esp", "esp"), ("ebp", "ebp"))
        else:
            special_lea_bases = (("rsp", "esp"), ("rbp", "ebp"), ("r12", "r12d"), ("r13", "r13d"))
        for base, source32 in special_lea_bases:
            destination_sources = ((register32, source32),)
            if self.bits == 64:
                destination_sources += ((register, base),)
            for destination, mov_source in destination_sources:
                lea = re.compile(rf"^lea (?P<a>{destination}), \[{base}\]$")
                self.X86_SUBS.append((
                    ((lea,), f"lea {{a}}, [{base}]", "lea"),
                    ((), self._nop_replacement(1, f"mov {{a}}, {mov_source}; {{nop}}"), None),
                ))

        # Exchange the base and index in LEA when the scale is one and there is no displacement.
        lea_destinations = (register32,) if self.bits == 32 else (register32, register)
        for destination in lea_destinations:
            lea_pair = re.compile(
                rf"^lea (?P<a>{destination}), \[(?P<b>{lea_base}) \+ (?P<c>(?!(?P=b)\b){lea_base})\]$"
            )
            self.X86_SUBS.append((
                ((lea_pair,), "lea {a}, [{b} + {c}]", "lea"),
                ((), "lea {a}, [{c} + {b}]", None),
            ))

        # Reverse the order of two different registers of the same size in TEST.
        test_registers = (register32,) if self.bits == 32 else (register32, register)
        for test_register in test_registers:
            test_pair = re.compile(rf"^test (?P<a>{test_register}), (?P<b>(?!(?P=a)\b){test_register})$")
            self.X86_SUBS.append((
                ((test_pair,), "test {a}, {b}", "test"),
                ((), "test {b}, {a}", None),
            ))

        # Exclude EAX and RAX to use the ModR/M encoding in both operand orders.
        xchg_registers = (r"e(?:[b-d]x|[sd]i|[bs]p)",)
        if self.bits == 64:
            xchg_registers += (r"r(?:[b-d]x|[sd]i|[bs]p|[89]|1[0-5])",)
        # Reverse the order of two different registers of the same size in XCHG.
        for xchg_register in xchg_registers:
            xchg_pair = re.compile(rf"^xchg (?P<a>{xchg_register}), (?P<b>(?!(?P=a)\b){xchg_register})$")
            self.X86_SUBS.append((
                ((xchg_pair,), "xchg {a}, {b}", "xchg"),
                ((), "xchg {b}, {a}", None),
            ))

        # Exchange `cmp edx, edx` and `cmp ecx, ecx`.
        # Both instructions set the flags to the same values.
        self.X86_SUBS.append((
            ((re.compile(r"^cmp edx, edx$"),), "cmp edx, edx", "cmp"),
            ((re.compile(r"^cmp ecx, ecx$"),), "cmp ecx, ecx", "cmp"),
        ))

        if self.risky:
            self.mutables |= {"xor"}
            add_shl_registers = (register32,) if self.bits == 32 else (register32, register)
            for add_shl_register in add_shl_registers:
                add_self = re.compile(rf"^add (?P<a>{add_shl_register}), (?P=a)$")
                shl_one = re.compile(rf"^shl (?P<a>{add_shl_register}), (?:0x)?1$")
                # ADD defines AF, but SHL leaves it undefined.
                self.X86_SUBS.append((
                    ((add_self,), "add {a}, {a}", "add"),
                    ((shl_one,), "shl {a}, 1", "shl"),
                ))

            xor_sub_reg = r"e.." if self.bits == 32 else r"[er].."
            # Exchange XOR and SUB to set a register to zero.
            # XOR leaves the auxiliary carry flag (AF) undefined.
            # SUB clears AF when both operands are the same.
            self.X86_SUBS.append((
                ((re.compile(rf"^xor (?P<a>{xor_sub_reg}), (?P<b>(?P=a))$"),), "xor {a}, {b}", "xor"),
                ((re.compile(rf"^sub (?P<a>{xor_sub_reg}), (?P<b>(?P=a))$"),), "sub {a}, {b}", "sub"),
            ))

            if self.bits == 32:
                # PUSH and PUSHFD can overwrite data below ESP or cause a memory fault.
                # POP and POPFD restore ESP. The pushed bytes remain in memory.
                # Exclude ESP as a destination.
                mov_imm_reg = r"e(?:[a-d]x|[sd]i|bp)"
                self.X86_SUBS.extend([
                    # Set the register to zero with XOR, SUB, or AND. Save and restore the flags.
                    (
                        ((re.compile(rf"^mov (?P<a>{mov_imm_reg}), (?P<b>0?x?0)$"),), "mov {a}, {b}", "mov"),
                        ((), "pushfd; xor {a}, {a}; popfd; nop", None),
                        ((), "pushfd; sub {a}, {a}; popfd; nop", None),
                        ((), "pushfd; and {a}, 0; popfd", None),
                    ),
                    # Set the register to one with XOR and INC. Save and restore the flags.
                    (
                        ((re.compile(rf"^mov (?P<a>{mov_imm_reg}), (?P<b>0?x?1)$"),), "mov {a}, {b}", "mov"),
                        ((), "pushfd; xor {a}, {a}; inc {a}; popfd", None),
                    ),
                    # Load a small immediate with PUSH and POP. Fill the remaining bytes with NOPs.
                    (
                        ((re.compile(rf"^mov (?P<a>{mov_imm_reg}), (?P<b>0?x?([0-7][0-9A-Fa-f]|[0-9A-Fa-f]))$"),), "mov {a}, {b}", "mov"),
                        ((), self._nop_replacement(2, "push {b}; pop {a}; {nop}"), None),
                        ((), self._nop_replacement(2, "{nop}; push {b}; pop {a}"), None),
                        ((), "nop; push {b}; nop; pop {a}", None),
                    ),
                ])

        self._matches_by_mnemonic = {}
        for group in self.X86_SUBS:
            for entry in group:
                mnemonic = entry[2]
                if mnemonic is not None:
                    self._matches_by_mnemonic.setdefault(mnemonic, []).append((group, entry))
        self._refresh_nop_replacements()

    def _nop_replacement(self, size, template="{nop}"):
        index = len(self._nop_templates)
        self._nop_templates.append((size, template))
        return lambda _: self._nop_assemblies[index]

    def _refresh_nop_replacements(self):
        # Generate the NOP encodings in the order of the substitution entries.
        self._nop_assemblies = [
            template.replace("{nop}", self.get_nops(size)) for size, template in self._nop_templates
        ]

    def _shift_count_assembly(self, op):
        encoding = op["bytes"]
        mnemonic = (op.get("opcode") or "").partition(" ")[0]
        modrm_patterns = {"shl": r"e[0-7]", "shr": r"e[8-f]", "sar": r"f[8-f]"}
        modrm_pattern = modrm_patterns.get(mnemonic)
        if modrm_pattern is None:
            return None
        # Match the C1 register encoding for this shift operation.
        if not re.fullmatch(rf"(?:[0-9a-f]{{2}})*c1{modrm_pattern}[0-9a-f]{{2}}", encoding):
            return None
        count_bits = 5
        if self.bits == 64 and len(encoding) >= 8:
            rex = int(encoding[-8:-6], 16)
            if 0x48 <= rex <= 0x4f:
                count_bits = 6
        # Change only the immediate bits that the processor ignores.
        count = int(encoding[-2:], 16)
        count ^= self.random.randrange(1, 1 << (8 - count_bits)) << count_bits
        # Keep the immediate encoding when the new count is one.
        octets = (*bytes.fromhex(encoding[:-2]), count)
        return ".byte " + ", ".join(f"{byte:#04x}" for byte in octets)

    def _positive_mov64_immediate_assembly(self, op):
        encoding = op["bytes"]
        # Match REX.W, C7 /0, a direct register, and a 32-bit immediate.
        match = re.fullmatch(r"(?P<rex>4[89a-f])c7(?P<modrm>c[0-7])(?P<imm>[0-9a-f]{8})", encoding)
        if match is None:
            return None
        value = int.from_bytes(bytes.fromhex(match.group("imm")), "little")
        if value > 0x7fffffff:
            return None
        rex = int(match.group("rex"), 16)
        modrm = int(match.group("modrm"), 16)
        register = (modrm & 7) + (8 if rex & 1 else 0)
        register32 = (
            "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
            "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
        )
        padding = 1 if register >= 8 else 2
        return f"mov {register32[register]}, {value:#x}; {self.get_nops(padding)}"

    def assemble_code(self, codestr):
        encoding, count = self.ks.asm(codestr)
        return "".join(["%02x" % i for i in encoding])

    def replace_fcn_opcodes(self, fcn_ctx):
        """Return patches for the instructions in fcn_ctx["ops"].

        The operation type from radare2 must be in self.mutables to start a match.
        The engine searches rules for the disassembled mnemonic in their table order.
        A match requires consecutive instructions at adjacent addresses.
        Each patch contains a start address and replacement bytes in hexadecimal.
        """
        replacements = []
        ops = fcn_ctx["ops"]
        count = -1
        while count < len(ops) - 1:
            count += 1
            op = ops[count]
            if op.get("type") not in self.mutables:
                continue
            mnemonic = (op.get("opcode") or "").partition(" ")[0]
            for x86_sub, x86_find in self._matches_by_mnemonic.get(mnemonic, ()):
                patterns = x86_find[0]
                match_end = count + len(patterns)
                if match_end > len(ops):
                    continue
                matches = []
                address = next_address = None
                for pattern, matched_op in zip(patterns, ops[count:match_end]):
                    opcode = matched_op.get("opcode") or ""
                    match = pattern.match(opcode)
                    opcode_bytes = matched_op.get("bytes")
                    if not match or not opcode_bytes or len(opcode_bytes) % 2:
                        break
                    # The NOP sequence rules match only one-byte NOPs.
                    if opcode == "nop" and opcode_bytes != "90":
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
                    # After a complete match, select an entry at random from the same group.
                    sub = self.random.choice(x86_sub)
                    # In force mode, select again until the entry differs from the match.
                    while self.force and sub == x86_find:
                        sub = self.random.choice(x86_sub)
                    # Continue the search if the selection is the matching entry.
                    if sub == x86_find:
                        continue
                    res_ass = sub[1]
                    if callable(res_ass):
                        res_ass = res_ass(op)
                        if res_ass is None:
                            continue
                    # Fill each {name} in the template with the text from its named match group.
                    for match in matches:
                        for name, value in match.groupdict().items():
                            res_ass = res_ass.replace("{%s}" % name, value)
                    new_assembly = self.assemble_code(res_ass)
                    # Accept only a replacement with the same byte length as the matched instructions.
                    if len(new_assembly) == (next_address - address) * 2:
                        if self.debug:
                            print(f"[DEBUG] Replacing instruction at {address:#x} ({op['opcode']}) "
                                  f"with: {res_ass} ... ")
                        replacements.append({"offset": address, "newbytes": new_assembly})
                        # Resume the scan after the last instruction in this patch.
                        count = match_end - 1
                        self._refresh_nop_replacements()
                        break
                    elif self.debug:
                        print(f"[DEBUG] Instruction opcodes are different in size at {address:#x} ({op['opcode']})")
        return replacements

