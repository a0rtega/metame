
import sys

import metame.x86handler as x86handler
import metame.constants as constants

import r2pipe
try:
    import simplejson as json
except:
    import json


def _non_overlapping_patches(patches):
    selected = []
    next_offset = None
    for candidate in sorted(patches, key=lambda patch: patch["offset"]):
        offset = candidate["offset"]
        if next_offset is not None and offset < next_offset:
            continue
        selected.append(candidate)
        next_offset = offset + len(candidate["newbytes"]) // 2
    return selected


class PatchWriteError(RuntimeError):
    pass


class R2Parser:
    def __init__(
        self, filename, anal, debug=False, force_replace=False, write=False, *, risky=False, seed=None, quiet=False,
    ):
        self.debug = debug and not quiet
        self.force = force_replace
        self.risky = risky
        self.seed = seed
        self.quiet = quiet
        flags = ["-2"] if quiet else []
        if write:
            flags.append("-w")
        self._info("Opening file with r2")
        self.r2 = r2pipe.open(filename, flags)
        info = json.loads(self.r2.cmd("ij").replace("\\", "\\\\"))
        if "bin" not in info.keys():
            raise Exception("[ERROR] File type not supported")
        if not info["bin"]["bits"] in constants.supported_bits or \
           not info["bin"]["arch"] in constants.supported_archs:
            raise Exception("[ERROR] Architecture not supported")
        self.arch = info["bin"]["arch"]
        self.bits = info["bin"]["bits"]
        if anal:
            self._info("Analyzing functions with r2")
            self.r2.cmd("aaa")

    def _info(self, message):
        if not self.quiet:
            print(f"[INFO] {message}")

    def iterate_fcn(self):
        if self.arch == "x86":
            arch = x86handler.X86Handler(self.bits, self.debug, self.force, risky=self.risky, seed=self.seed)
        replacements = []
        self._info("Loading functions information")
        fcns = json.loads(self.r2.cmd("aflj"))
        self._info("Replacing instructions")
        for f in fcns:
            if f["type"] != "fcn":
                continue
            try:
                fcn_ctx = json.loads(self.r2.cmd(f"pdfj @ {f['offset']:#x}"))
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                fcn_ctx = None
            if not isinstance(fcn_ctx, dict) or not isinstance(fcn_ctx.get("ops"), list):
                print(f"[ERROR] Error disassembling function {f['name']}", file=sys.stderr)
                continue
            replacements += arch.replace_fcn_opcodes(fcn_ctx)
        return _non_overlapping_patches(replacements)

    def patch_binary(self, patches):
        patches = _non_overlapping_patches(patches)
        self._info("Patching binary")
        for confirmed, patch in enumerate(patches):
            offset = patch["offset"]
            new_bytes = patch["newbytes"]
            self.r2.cmd(f"wx {new_bytes} @{offset}")
            written = self.r2.cmd(f"p8 {len(new_bytes) // 2} @{offset}")
            if not written or written.strip().lower() != new_bytes.lower():
                raise PatchWriteError(
                    f"Cannot verify the patch at {offset:#x}. "
                    f"The writer confirmed {confirmed} of {len(patches)} patches."
                )
        self._info(f"Done, number of instructions changed: {len(patches)}")

    def close(self):
        self.r2.quit()

