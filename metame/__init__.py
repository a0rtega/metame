
def main():
    import os
    import sys
    import shutil
    import metame.r2parser as r2parser
    import argparse
    from pathlib import Path
    from tempfile import TemporaryDirectory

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
        sys.exit(1)

    r = r2parser.R2Parser(
        args.input, True, debug=args.debug, force_replace=args.force, risky=args.risky, seed=args.seed,
        quiet=args.quiet,
    )
    patches = r.iterate_fcn()
    r.close()

    output = Path(args.output).resolve()
    if output.exists() and output.samefile(args.input):
        parser.exit(1, "[ERROR] The input and output refer to the same file.\n")

    try:
        with TemporaryDirectory(dir=output.parent) as directory:
            staged_output = Path(directory) / output.name
            shutil.copy(args.input, staged_output)
            r = r2parser.R2Parser(str(staged_output), False, debug=args.debug, write=True, quiet=args.quiet)
            try:
                r.patch_binary(patches)
            finally:
                r.close()
            os.replace(staged_output, output)
    except r2parser.PatchWriteError as error:
        parser.exit(1, f"[ERROR] {error}\n")

