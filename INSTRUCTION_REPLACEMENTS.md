# Supported instruction replacements

metame supports instruction replacements in 32-bit and 64-bit x86 modes.
It uses the instructions that radare2 disassembles in each function.
A replacement must have the same total byte length as the original instruction or sequence.
Each instruction in a sequence must immediately follow the previous instruction in memory.
By default, the engine can keep a matching instruction or sequence when it selects a replacement at random.

In the tables, `↔` means the replacement works in both directions.
When `↔` connects more than two alternatives, each can replace any of the others.
The `→` symbol shows a replacement that works in one direction.

## 32-bit x86

### Default replacements

| Original and replacement | Conditions |
| --- | --- |
| `mov reg, reg` → one two-byte `nop` | Both operands are the same 32-bit general-purpose register. |
| Two one-byte `nop` instructions → one two-byte `nop` | Each original `nop` has the encoding `90`. |
| Three one-byte `nop` instructions → one two-byte `nop` and one one-byte `nop`, in either order | Each original `nop` has the encoding `90`. |
| Four one-byte `nop` instructions → two two-byte `nop` instructions | Each original `nop` has the encoding `90`. |
| `test reg, reg` ↔ `or reg, reg` ↔ `and reg, reg` | Both operands are the same 32-bit general-purpose register. |
| `and reg, 0` → `xor reg, reg; nop` | The register is a 32-bit general-purpose register. The original encoding uses opcode `83` and an immediate byte of zero. |
| `add reg, 0` ↔ `sub reg, 0` ↔ `cmp reg, 0` | The register is a 32-bit general-purpose register. The encoding uses an 8-bit immediate. |
| `shl reg, count`, `shr reg, count`, or `sar reg, count` → the same instruction with `new_count` | The register is a 32-bit general-purpose register. The encoding uses opcode `c1` and an immediate count byte. |
| `mov dst, src` ↔ `lea dst, [src]` | The operands use different 32-bit general-purpose registers. The source is `eax`, `ebx`, `ecx`, `edx`, `esi`, or `edi`. |
| `lea dst, [base]` → `mov dst, base; nop` | The base is `esp` or `ebp`. The destination is a 32-bit general-purpose register. |
| `lea dst, [base + index]` ↔ `lea dst, [index + base]` | The destination is a 32-bit general-purpose register. The base and index are different registers from `eax`, `ebx`, `ecx`, `edx`, `esi`, and `edi`. The scale is one and there is no displacement. |
| `test first, second` ↔ `test second, first` | The operands are different 32-bit general-purpose registers. |
| `xchg first, second` ↔ `xchg second, first` | The operands are different 32-bit general-purpose registers. The rule excludes `eax`. |
| `cmp edx, edx` ↔ `cmp ecx, ecx` | Both instructions set the same flags to the same values. |

### Replacements with `--risky`

| Original and replacement | Conditions |
| --- | --- |
| `add reg, reg` ↔ `shl reg, 1` | Both operands are the same 32-bit general-purpose register. The `shl` encoding uses opcode `d1`. |
| `cmp reg, 0` → `test reg, reg; nop` | The register is a 32-bit general-purpose register. The original encoding uses opcode `83` and an immediate byte of zero. |
| `xor reg, reg` ↔ `sub reg, reg` | Both operands are the same 32-bit general-purpose register. |
| `mov reg, 0` → `pushfd; xor reg, reg; popfd; nop`, `pushfd; sub reg, reg; popfd; nop`, or `pushfd; and reg, 0; popfd` | The destination is a 32-bit general-purpose register other than `esp`. |
| `mov reg, 1` → `pushfd; xor reg, reg; inc reg; popfd` | The destination is a 32-bit general-purpose register other than `esp`. |
| `mov reg, imm` → `push imm; pop reg` with `nop` padding | The immediate is in the range from `0` to `0x7f`, including zero and one. The destination is a 32-bit general-purpose register other than `esp`. |

For `mov reg, imm`, the padding can be a two-byte `nop` before or after the `push` and `pop` pair.
Another option uses a one-byte `nop` before `push` and a one-byte `nop` before `pop`.
The `push` or `pushfd` writes below `esp` and can cause a memory fault.
The `pop` or `popfd` restores `esp` but leaves the written bytes in stack memory.

## 64-bit x86

### Default replacements

| Original and replacement | Conditions |
| --- | --- |
| Two one-byte `nop` instructions → one two-byte `nop` | Each original `nop` has the encoding `90`. |
| Three one-byte `nop` instructions → one two-byte `nop` and one one-byte `nop`, in either order | Each original `nop` has the encoding `90`. |
| Four one-byte `nop` instructions → two two-byte `nop` instructions | Each original `nop` has the encoding `90`. |
| `test reg, reg` ↔ `or reg, reg` ↔ `and reg, reg` | Both operands are the same 64-bit general-purpose register. |
| `or reg, reg` ↔ `and reg, reg` | Both operands are the same 32-bit general-purpose register. |
| `and reg, 0` → `xor reg, reg; nop` | The register is a 32-bit or 64-bit general-purpose register. The original encoding uses opcode `83` and an immediate byte of zero. |
| `add reg, 0` ↔ `sub reg, 0` | The register is a 32-bit general-purpose register. The encoding uses an 8-bit immediate. |
| `add reg, 0` ↔ `sub reg, 0` ↔ `cmp reg, 0` | The register is a 64-bit general-purpose register. The encoding uses an 8-bit immediate. |
| `shl reg, count`, `shr reg, count`, or `sar reg, count` → the same instruction with `new_count` | The register is a 32-bit or 64-bit general-purpose register. The encoding uses opcode `c1` and an immediate count byte. |
| `mov dst64, imm` → `mov dst32, imm` with `nop` padding | The original uses the `c7 /0` encoding. The immediate is in the range from `0` to `0x7fffffff`. Padding is two bytes for legacy destinations and one byte for extended destinations. |
| `mov dst, src` ↔ `lea dst, [src]` | The operands use different 64-bit general-purpose registers. The source is `rax`, `rbx`, `rcx`, `rdx`, `rsi`, `rdi`, `r8`, `r9`, `r10`, `r11`, `r14`, or `r15`. |
| `mov dst, src` ↔ `lea dst, [base]` | The operands use different 32-bit general-purpose registers. The base is the 64-bit register that contains the source, such as `rsi` for `esi`. The rule uses the same base register list as the 64-bit copy rule. |
| `lea dst, [base]` → `mov dst, src; nop` | The base is `rsp`, `rbp`, `r12`, or `r13`. The source is the base register with the destination width. The destination is a 32-bit or 64-bit general-purpose register. |
| `lea dst, [base + index]` ↔ `lea dst, [index + base]` | The destination is a 32-bit or 64-bit general-purpose register. The base and index are different registers from the 64-bit copy-rule base list. The scale is one and there is no displacement. |
| `test first, second` ↔ `test second, first` | The operands are different general-purpose registers. Both are 32-bit or both are 64-bit. |
| `xchg first, second` ↔ `xchg second, first` | The operands are different registers from `ebx`, `ecx`, `edx`, `esi`, `edi`, `ebp`, and `esp`. |
| `xchg first, second` ↔ `xchg second, first` | The operands are different 64-bit general-purpose registers. The rule excludes `rax`. |
| `cmp edx, edx` ↔ `cmp ecx, ecx` | Both instructions set the same flags to the same values. |

The 32-bit general-purpose registers include `r8d` through `r15d` in this mode.
The 64-bit general-purpose registers include `r8` through `r15`.

### Replacements with `--risky`

| Original and replacement | Conditions |
| --- | --- |
| `add reg, reg` ↔ `shl reg, 1` | Both operands are the same 32-bit or 64-bit general-purpose register. The `shl` encoding uses opcode `d1`. |
| `cmp reg, 0` → `test reg, reg; nop` | The register is a 32-bit or 64-bit general-purpose register. The original encoding uses opcode `83` and an immediate byte of zero. |
| `xor reg, reg` ↔ `sub reg, reg` | Both operands are the same register. The 32-bit choices are `eax`, `ebx`, `ecx`, `edx`, `esi`, `edi`, `ebp`, `esp`, `r8d`, and `r9d`. The 64-bit choices are `rax`, `rbx`, `rcx`, `rdx`, `rsi`, `rdi`, `rbp`, `rsp`, and `r10` through `r15`. |

## Encoding and flag details

- A two-byte `nop` has one prefix byte followed by `90`.
  The prefix can be `66`, `26`, `2e`, `36`, `3e`, `64`, `65`, or `67` in both modes.
  In 64-bit mode, the prefix can also be `40` or `48`.
- The `shl`, `shr`, and `sar` replacements apply to the register form with opcode byte `c1` and an immediate count byte.
- A 32-bit shift replacement changes the upper three count bits and keeps the lower five bits.
- A 64-bit shift replacement changes the upper two count bits and keeps the lower six bits.
  The processor uses the kept bits for the shift count.
- When both operands are the same register, `sub` clears the auxiliary carry flag (AF).
  For `xor`, AF is undefined.
- For `add reg, reg`, AF is defined. For `shl reg, 1`, AF is undefined.
- For `cmp reg, 0`, AF is clear. For `test reg, reg`, AF is undefined.
