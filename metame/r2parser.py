
import sys

from .constants import ARCHITECTURE_HANDLERS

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
    """metame could not verify a patch in the output file."""


class UnsupportedBinaryError(ValueError):
    """metame could not identify or use the executable format or architecture."""


class R2Parser:
    def __init__(
        self, filename, analyze, debug=False, force_replace=False, write=False, *, risky=False, seed=None, quiet=False,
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
        try:
            info = json.loads(self.r2.cmd("ij").replace("\\", "\\\\"))
            binary = info.get("bin") if isinstance(info, dict) else None
            if not isinstance(binary, dict) or "arch" not in binary or "bits" not in binary:
                raise UnsupportedBinaryError("Cannot identify the executable format or architecture.")
            self.arch = binary["arch"]
            self.bits = binary["bits"]
            self._handler_type = ARCHITECTURE_HANDLERS.get((self.arch, self.bits))
            if self._handler_type is None:
                raise UnsupportedBinaryError(f"metame does not support {self.arch} ({self.bits}-bit).")
            if analyze:
                self._info("Analyzing functions with r2")
                self.r2.cmd("aaa")
        except BaseException:
            self.close()
            raise

    def _info(self, message):
        if not self.quiet:
            print(f"[INFO] {message}")

    def iterate_fcn(self):
        handler = self._handler_type(self.bits, self.debug, self.force, risky=self.risky, seed=self.seed)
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
            replacements += handler.replace_fcn_opcodes(fcn_ctx)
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

