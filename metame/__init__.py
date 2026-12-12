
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
    parser.add_argument("-f", "--force", action="store_true", help="force instruction replacement when possible (decreases metamorphism entropy!)")
    args = parser.parse_args()

    if not args.input or not args.output:
        parser.print_help()
        sys.exit(1)

    r = r2parser.R2Parser(args.input, True, debug=args.debug, force_replace=args.force)
    patches = r.iterate_fcn()
    r.close()

    output = Path(args.output).resolve()
    if output.exists() and output.samefile(args.input):
        parser.exit(1, "[ERROR] The input and output refer to the same file.\n")

    try:
        with TemporaryDirectory(dir=output.parent) as directory:
            staged_output = Path(directory) / output.name
            shutil.copy(args.input, staged_output)
            r = r2parser.R2Parser(str(staged_output), False, debug=args.debug, write=True)
            try:
                r.patch_binary(patches)
            finally:
                r.close()
            os.replace(staged_output, output)
    except r2parser.PatchWriteError as error:
        parser.exit(1, f"[ERROR] {error}\n")

