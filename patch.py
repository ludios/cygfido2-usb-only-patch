#!/usr/bin/env python3
"""Patch Cygwin's cygfido2-1.dll so that a signature request with one allowed credential tells
Windows' WebAuthn which transports that credential uses.

Usage: patch.py [--transports usb[,nfc]] INPUT_DLL OUTPUT_DLL

Needs `as` and `objcopy` (GNU binutils for x86-64) on PATH. Accepts only the DLL build named
by INPUT_SHA256.
"""
import argparse
import hashlib
import pathlib
import struct
import subprocess
import tempfile

# cygfido2-1.dll of Cygwin's package libfido2 1.17.0-1 (x86_64).
INPUT_SHA256 = "79ac3253c59274009fba30d1cfa2def40c811ecf6a362c27dd2a3a4909ec2608"
# `lea rcx, [rbx+0xe0]` in fido_winhello_get_assert, before the call of WebAuthNAuthenticatorGetAssertion.
HOOK_RVA     = 0x1fd56
HOOK_BYTES   = bytes.fromhex("488d8be0000000")
# In the zero padding between the last byte of .text and the end of its last file block.
CAVE_RVA     = 0x25020
# WEBAUTHN_CTAP_TRANSPORT_* bits of webauthn.h.
TRANSPORT_BITS = {"usb": 1, "nfc": 2}
CAVE_SOURCE    = pathlib.Path(__file__).with_name("cave.s")


class PatchError(Exception):
    """The input isn't the expected DLL, or a tool failed."""


def require(condition: bool, message: str) -> None:
    """Raise PatchError(message) unless condition holds."""
    if not condition:
        raise PatchError(message)


def transport_mask(names: str) -> int:
    """names: comma-separated transport names, e.g. "usb,nfc". Returns their dwTransports bit mask."""
    mask = 0
    for name in names.split(","):
        require(name in TRANSPORT_BITS, f"unknown transport {name!r}; known: {', '.join(TRANSPORT_BITS)}")
        mask |= TRANSPORT_BITS[name]
    return mask


def assemble_cave(mask: int) -> bytes:
    """mask: the dwTransports value to pass to Windows. Returns the machine code of cave.s,
    which ends just before the jump back that patch() appends."""
    with tempfile.TemporaryDirectory(prefix="cygfido2-patch-") as tmp:
        obj, raw = f"{tmp}/cave.o", f"{tmp}/cave.bin"
        for command in (
            ["as", "--64", "--defsym", f"TRANSPORTS={mask}", "-o", obj, str(CAVE_SOURCE)],
            ["objcopy", "-O", "binary", "-j", ".text", obj, raw],
        ):
            done = subprocess.run(command, capture_output=True, text=True)
            require(done.returncode == 0, f"{command[0]} failed: {done.stderr.strip()}")
        return pathlib.Path(raw).read_bytes()


def pe_checksum(data: bytes | bytearray, field_offset: int) -> int:
    """data: a whole PE file; field_offset: the file offset of its CheckSum field, a multiple of 4.
    Returns the checksum that the PE format defines for the file."""
    total  = 0
    padded = bytes(data) + b"\0" * (-len(data) % 4)
    for i in range(0, len(padded), 4):
        if i != field_offset:
            total += struct.unpack_from("<I", padded, i)[0]
            total  = (total & 0xffffffff) + (total >> 32)
    total = (total & 0xffff) + (total >> 16)
    total = (total & 0xffff) + (total >> 16)
    return total + len(data)


def text_section(data: bytes | bytearray) -> dict[str, int]:
    """data: a whole PE32+ file. Returns facts about its .text section: `header` (file offset of
    the section header), `virtual_size`, `rva`, `raw_size`, `raw_offset`; and `checksum_offset`
    (file offset of the optional header's CheckSum field)."""
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    require(data[pe:pe + 4] == b"PE\0\0", "not a PE file")
    count, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    require(struct.unpack_from("<H", data, pe + 24)[0] == 0x20b, "not a PE32+ file")
    table = pe + 24 + optional_size
    for header in range(table, table + 40 * count, 40):
        name, virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<8sIIII", data, header)
        if name.rstrip(b"\0") == b".text":
            return dict(header=header, virtual_size=virtual_size, rva=rva, raw_size=raw_size, raw_offset=raw_offset, checksum_offset=pe + 24 + 64)
    raise PatchError("the .text section is missing")


def jump(from_rva: int, to_rva: int) -> bytes:
    """Returns the 5 bytes of a near jump that sits at from_rva and goes to to_rva."""
    return b"\xe9" + struct.pack("<i", to_rva - (from_rva + 5))


def patch(original: bytes, cave: bytes) -> bytes:
    """original: the bytes of the expected cygfido2-1.dll; cave: the machine code from assemble_cave().
    Returns the bytes of the patched DLL: the hooked instruction jumps to the cave, the cave jumps
    back, .text's virtual size covers the cave, and the checksum is right again."""
    require(hashlib.sha256(original).hexdigest() == INPUT_SHA256, "the input isn't the cygfido2-1.dll that this patch was written for")
    data = bytearray(original)
    text = text_section(data)
    require(pe_checksum(data, text["checksum_offset"]) == struct.unpack_from("<I", data, text["checksum_offset"])[0], "the checksum routine disagrees with the original file")

    def offset(rva: int) -> int:
        """rva: an RVA inside .text's file data, or just past it. Returns its file offset."""
        require(text["rva"] <= rva <= text["rva"] + text["raw_size"], f"RVA {rva:#x} is outside .text")
        return text["raw_offset"] + rva - text["rva"]

    cave      = cave + jump(CAVE_RVA + len(cave), HOOK_RVA + len(HOOK_BYTES))
    text_end  = text["rva"] + text["virtual_size"]
    block_end = text["rva"] + text["raw_size"]
    require(text_end <= CAVE_RVA and CAVE_RVA + len(cave) <= block_end, "the cave doesn't fit in the padding after .text")
    require(data[offset(text_end):offset(block_end)] == bytes(block_end - text_end), "the padding after .text isn't empty")
    require(data[offset(HOOK_RVA):offset(HOOK_RVA) + len(HOOK_BYTES)] == HOOK_BYTES, "unexpected bytes at the hook")

    data[offset(CAVE_RVA):offset(CAVE_RVA) + len(cave)]       = cave
    data[offset(HOOK_RVA):offset(HOOK_RVA) + len(HOOK_BYTES)] = jump(HOOK_RVA, CAVE_RVA).ljust(len(HOOK_BYTES), b"\x90")
    struct.pack_into("<I", data, text["header"] + 8, CAVE_RVA + len(cave) - text["rva"])
    struct.pack_into("<I", data, text["checksum_offset"], pe_checksum(data, text["checksum_offset"]))
    return bytes(data)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--transports", default="usb", help="transports to name to Windows, comma-separated: usb, nfc (default: usb)")
    parser.add_argument("input_dll",  type=pathlib.Path)
    parser.add_argument("output_dll", type=pathlib.Path)
    args = parser.parse_args()
    try:
        patched = patch(args.input_dll.read_bytes(), assemble_cave(transport_mask(args.transports)))
    except PatchError as error:
        raise SystemExit(f"patch.py: {error}")
    args.output_dll.write_bytes(patched)
    args.output_dll.chmod(0o755)  # Cygwin doesn't load a DLL that lacks the execute bit
    print(f"wrote {args.output_dll}  sha256 {hashlib.sha256(patched).hexdigest()}")


if __name__ == "__main__":
    main()
