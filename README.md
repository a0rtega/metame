# metame

metame is a simple metamorphic code engine for arbitrary executables.

From Wikipedia:

> Metamorphic code is code that when run outputs a logically equivalent
> version of its own code under some interpretation.
> This is used by computer viruses to avoid the pattern recognition of
> anti-virus software.

The metame implementation works this way.

1. Open a given binary and analyze the code
2. Randomly replace instructions with equivalent instructions of the same size
3. Copy and patch the original binary to generate a mutated variant

It currently supports the following architectures:

- 32-bit x86
- 64-bit x86

Also, it supports a variety of file formats, as [radare2][1] is used for
file parsing and code analysis.

Example of code before and after mutation:

![alt text](https://raw.githubusercontent.com/a0rtega/metame/master/screens/screen1.png "Spot the differences")

Hint: Two instructions have been replaced in this snippet.

Here is another example of how it can mutate a NOP sled into equivalent code.

![alt text](https://raw.githubusercontent.com/a0rtega/metame/master/screens/screen2.png "Spot the differences")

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

```
metame -i original.exe -o mutation.exe -d
```

Use `metame -h` for help.

## License

This project is released under the terms of the MIT license.

[1]: https://rada.re/
[2]: https://github.com/radareorg/radare2-pm

