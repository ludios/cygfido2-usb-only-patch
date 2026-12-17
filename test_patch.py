"""Tests for patch.py. Run with `uvx pytest`.

The tests of the whole DLL need the original cygfido2-1.dll at orig/cygfido2-1.dll, or at the
path in the environment variable CYGFIDO2_DLL; they are skipped without it.
"""
import hashlib
import os
import pathlib
import struct
import subprocess

import pytest

import patch

HERE     = pathlib.Path(__file__).parent
ORIGINAL = pathlib.Path(os.environ.get("CYGFIDO2_DLL", HERE / "orig" / "cygfido2-1.dll"))
# The USB-only output that removed the pause on Windows 10 22H2 with Bluetooth on (2026-12-17).
TESTED_SHA256 = "95f6ebaa43b60721269400f6a4813ad1fb92026e67d3c2988c332b1cf7a09d2c"


@pytest.fixture(scope="module")
def original() -> bytes:
    """The bytes of the DLL that the patch was written for."""
    if not ORIGINAL.exists():
        pytest.skip(f"{ORIGINAL} is missing")
    return ORIGINAL.read_bytes()


def changed_offsets(a: bytes, b: bytes) -> set[int]:
    """Returns the offsets at which two byte strings of equal length differ."""
    assert len(a) == len(b)
    return {i for i in range(len(a)) if a[i] != b[i]}


@pytest.mark.parametrize("names, mask", [("usb", 1), ("nfc", 2), ("usb,nfc", 3)])
def test_cave_code_runs_natively(names: str, mask: int, tmp_path: pathlib.Path) -> None:
    assert patch.transport_mask(names) == mask
    cave = tmp_path / "cave.bin"
    cave.write_bytes(patch.assemble_cave(mask))
    harness = tmp_path / "test_cave"
    subprocess.run(["gcc", "-O1", "-Wall", "-Wextra", "-Werror", "-mno-red-zone", "-o", harness, HERE / "test_cave.c"], check=True)
    subprocess.run([harness, cave, str(mask)], check=True)


def test_unknown_transport_is_refused() -> None:
    with pytest.raises(patch.PatchError):
        patch.transport_mask("usb,ble")


def test_patch_changes_only_the_intended_bytes(original: bytes) -> None:
    cave    = patch.assemble_cave(1)
    patched = patch.patch(original, cave)
    text    = patch.text_section(original)

    def offset(rva: int) -> int:
        return text["raw_offset"] + rva - text["rva"]

    cave_len = len(cave) + 5
    allowed  = (
        set(range(offset(patch.HOOK_RVA), offset(patch.HOOK_RVA) + len(patch.HOOK_BYTES)))
        | set(range(offset(patch.CAVE_RVA), offset(patch.CAVE_RVA) + cave_len))
        | set(range(text["header"] + 8, text["header"] + 12))
        | set(range(text["checksum_offset"], text["checksum_offset"] + 4))
    )
    assert changed_offsets(original, patched) <= allowed

    hook = patched[offset(patch.HOOK_RVA):offset(patch.HOOK_RVA) + len(patch.HOOK_BYTES)]
    assert hook[0] == 0xe9 and hook[5:] == b"\x90\x90"
    assert patch.HOOK_RVA + 5 + struct.unpack("<i", hook[1:5])[0] == patch.CAVE_RVA

    back = patched[offset(patch.CAVE_RVA) + len(cave):offset(patch.CAVE_RVA) + cave_len]
    assert back[0] == 0xe9
    assert patch.CAVE_RVA + cave_len + struct.unpack("<i", back[1:])[0] == patch.HOOK_RVA + len(patch.HOOK_BYTES)
    assert patched[offset(patch.CAVE_RVA):offset(patch.CAVE_RVA) + len(cave)] == cave

    new_text = patch.text_section(patched)
    assert new_text["rva"] + new_text["virtual_size"] == patch.CAVE_RVA + cave_len
    assert new_text["virtual_size"] <= new_text["raw_size"]
    assert struct.unpack_from("<I", patched, text["checksum_offset"])[0] == patch.pe_checksum(patched, text["checksum_offset"])


def test_usb_patch_is_the_build_that_was_tested_on_windows(original: bytes) -> None:
    assert hashlib.sha256(patch.patch(original, patch.assemble_cave(1))).hexdigest() == TESTED_SHA256


def test_other_inputs_are_refused(original: bytes) -> None:
    cave = patch.assemble_cave(1)
    with pytest.raises(patch.PatchError):
        patch.patch(original[:-1] + bytes([original[-1] ^ 1]), cave)
    with pytest.raises(patch.PatchError):
        patch.patch(patch.patch(original, cave), cave)
