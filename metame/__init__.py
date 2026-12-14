import os
import shutil
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional, Union

from . import r2parser
from .r2parser import PatchWriteError, UnsupportedBinaryError

__all__ = ["PatchWriteError", "UnsupportedBinaryError", "main", "mutate"]


def mutate(
    input_path: Union[str, os.PathLike],
    output_path: Union[str, os.PathLike],
    *,
    seed: Optional[int] = None,
    force: bool = False,
    risky: bool = False,
    debug: bool = False,
    quiet: Optional[bool] = None,
) -> int:
    """Write a mutated copy of an executable and return the patch count.

    metame selects a handler from the architecture and bit width of the executable.
    Use a different path for the output file.
    metame replaces an existing output file after it verifies all patches.
    The default suppresses progress messages unless debug is enabled.
    """
    source = Path(input_path).resolve(strict=True)
    output = Path(output_path).resolve()
    if source == output or (output.exists() and output.samefile(source)):
        raise ValueError("The input and output refer to the same file.")

    if quiet is None:
        quiet = not debug

    with TemporaryDirectory(dir=output.parent) as directory:
        staged_output = Path(directory) / source.name
        shutil.copy(source, staged_output)
        with closing(r2parser.R2Parser(
            str(staged_output), analyze=True, debug=debug, force_replace=force,
            risky=risky, seed=seed, quiet=quiet,
        )) as reader:
            patches = reader.iterate_fcn()

        with closing(r2parser.R2Parser(
            str(staged_output), analyze=False, debug=debug, write=True, quiet=quiet,
        )) as writer:
            writer.patch_binary(patches)
        os.replace(staged_output, output)

    return len(patches)


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Metamorphic engine that modifies assembly code keeping the same functionality")
    parser.add_argument("-i", "--input", help="input file")
    parser.add_argument("-o", "--output", help="output file")
    parser.add_argument("-d", "--debug", action="store_true", help="print debug information")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress progress, debug, and radare2 messages.")
    parser.add_argument("-f", "--force", action="store_true", help="force instruction replacement when possible (decreases metamorphism entropy!)")
    parser.add_argument(
        "-r", "--risky",
        action="store_true",
        help="Enable risky replacements (stack writes for MOV and auxiliary carry flag differences for XOR/SUB).",
    )
    parser.add_argument("-s", "--seed", type=int, metavar="INTEGER", help="Set the random seed for repeatable replacements.")
    args = parser.parse_args()

    if not args.input or not args.output:
        if args.quiet:
            parser.exit(1, "[ERROR] Input and output files are required.\n")
        parser.print_help()
        parser.exit(1)

    try:
        mutate(
            args.input, args.output, seed=args.seed, force=args.force,
            risky=args.risky, debug=args.debug, quiet=args.quiet,
        )
    except (OSError, PatchWriteError, ValueError) as error:
        parser.exit(1, f"[ERROR] {error}\n")

