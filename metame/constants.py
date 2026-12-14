from .x86handler import X86Handler

ARCHITECTURE_HANDLERS = {
    ("x86", 32): X86Handler,
    ("x86", 64): X86Handler,
}

supported_archs = sorted({arch for arch, _ in ARCHITECTURE_HANDLERS})
supported_bits = sorted({bits for _, bits in ARCHITECTURE_HANDLERS})
