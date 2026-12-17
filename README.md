# metame

metame is a simple metamorphic code engine for arbitrary executables.

From [Wikipedia](https://en.wikipedia.org/wiki/Metamorphic_code):

> Metamorphic code is code that when run outputs a logically equivalent
> version of its own code under some interpretation.

The metame implementation works this way.

1. Open a given binary and analyze the code
2. Randomly replace instructions with equivalent instructions of the same size
3. Copy and patch the original binary to generate a mutated variant

It currently supports the following architectures:

- 32-bit x86
- 64-bit x86

Also, it supports a variety of file formats, as [radare2][1] is used for
file parsing and code analysis.

## Mutation examples

See the [instruction replacement reference](INSTRUCTION_REPLACEMENTS.md) for all supported replacements.

These radare2 snippets show changes in two test binaries built from [tests/hello_world.c](tests/hello_world.c).
Use `--risky` for the stack-based `MOV` and the `XOR` to `SUB` replacements shown here.

### Register assignment in `hello_world_x86`

In `main`, metame replaces `mov eax, 0` with three instructions that set `eax` to zero and preserve the flags.

**Original**

```asm
0x08078993      83c410         add esp, 0x10
0x08078996      b800000000     mov eax, 0
0x0807899b      8b4dfc         mov ecx, dword [ebp - 4]
```

**Mutated**

```asm
0x08078993      83c410         add esp, 0x10
0x08078996      9c             pushfd
0x08078997      83e000         and eax, 0
0x0807899a      9d             popfd
0x0807899b      8b4dfc         mov ecx, dword [ebp - 4]
```

### Zero check in `hello_world_x64`

metame replaces both instructions before `je`. Both versions set `edx` to zero and jump to `0x480dd3` if `r9` is zero.

**Original**

```asm
0x00480da0      31d2           xor edx, edx
0x00480da2      4d85c9         test r9, r9
0x00480da5      742c           je 0x480dd3
```

**Mutated**

```asm
0x00480da0      29d2           sub edx, edx
0x00480da2      4d09c9         or r9, r9
0x00480da5      742c           je 0x480dd3
```

## Installation

```sh
python3 -m pip install metame
```

This also installs the Python dependencies. The system `radare2` executable
must be on your `PATH`. See the [radare2 website][1] for installation instructions.

`simplejson` is optional and can speed up JSON parsing.

```sh
python3 -m pip install simplejson
```

To work from a checkout, create a virtual environment using your system Python.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

### Install with radare2

metame is available for Linux and macOS through the [radare2 package manager][2].
Install radare2, Python 3, and CMake before you run these commands.

```sh
r2pm -U
r2pm -i metame
```

Run `r2pm -r metame -h` to check the installation.

## Usage

```sh
metame -i original.exe -o mutation.exe
```

Output of `metame -h`:

```text
usage: metame [-h] [-i INPUT] [-o OUTPUT] [-d] [-q] [-f] [-r] [-s INTEGER]

Metamorphic engine that modifies assembly code keeping the same functionality

options:
  -h, --help           show this help message and exit
  -i, --input INPUT    input file
  -o, --output OUTPUT  output file
  -d, --debug          print debug information
  -q, --quiet          suppress progress, debug, and radare2 messages
  -f, --force          force instruction replacement when possible (decreases
                       metamorphism entropy)
  -r, --risky          enable risky replacements (stack writes for MOV and
                       auxiliary carry flag differences)
  -s, --seed INTEGER   set the random seed for repeatable replacements
```

### Use metame as a Python library

```python
from metame import mutate

patch_count = mutate("original.exe", "mutation.exe", seed=0xa0)
```

`mutate()` accepts strings and `pathlib.Path` objects.
It selects a handler for the executable's architecture and returns the number of patches it applied.
Use a different path for the output file.
metame replaces an existing output file after it verifies all patches.

`mutate()` accepts these optional keyword arguments:

- `seed`: Set an integer seed to repeat replacement choices with the same input and options.
- `force=True`: Replace instructions when possible.
- `risky=True`: Enable replacements that write to the stack or can change the auxiliary carry flag.
- `debug=True`: Show debug messages unless `quiet=True`.
- `quiet=True`: Suppress progress, debug, and radare2 messages. This is the default when `debug=False`.

## References

See the [References wiki page](https://github.com/a0rtega/metame/wiki/References)
for research papers and other resources that refer to metame.

## License

This project is released under the terms of the MIT license.

[1]: https://rada.re/
[2]: https://github.com/radareorg/radare2-pm

