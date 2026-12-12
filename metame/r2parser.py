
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
    def __init__(self, filename, anal, debug=False, force_replace=False, write=False, *, risky=False, seed=None):
        self.debug = debug
        self.force = force_replace
        self.risky = risky
        self.seed = seed
        flags = []
        if write:
            flags.append("-w")
        print("[INFO] Opening file with r2")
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
            print("[INFO] Analyzing functions with r2")
            self.r2.cmd("aaa")

    def iterate_fcn(self):
        if self.arch == "x86":
            arch = x86handler.X86Handler(self.bits, self.debug, self.force, risky=self.risky, seed=self.seed)
        replacements = []
        print("[INFO] Loading functions information")
        fcns = json.loads(self.r2.cmd("aflj"))
        print("[INFO] Replacing instructions")
        for f in fcns:
            if f["type"] == "fcn":
                try:
                    fcn_ctx = json.loads(self.r2.cmd("pdfj @%s" % f["name"]))
                except:
                    print("[ERROR] Error disassembling function %s" % f["name"])
                replacements += arch.replace_fcn_opcodes(fcn_ctx)
        return _non_overlapping_patches(replacements)

    def patch_binary(self, patches):
        patches = _non_overlapping_patches(patches)
        print("[INFO] Patching binary")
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
        print(f"[INFO] Done, number of instructions changed: {len(patches)}")

    def close(self):
        self.r2.quit()

