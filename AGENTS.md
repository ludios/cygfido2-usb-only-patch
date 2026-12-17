<!-- clank-right
languages   = ["python", "c"]
tools_extra = ["objdump"]
-->

# Project map

- `cave.s`: the x86-64 code that the patch adds to `cygfido2-1.dll`; its header comment states the registers and `ctx` offsets that it relies on.
- `patch.py`: assembles `cave.s` with `as` and `objcopy`, and writes the patched DLL; it accepts only the DLL build named by `INPUT_SHA256`.
- `test_cave.c`: runs the assembled code natively on mock requests; `test_patch.py` builds and runs it, and checks the patched DLL byte by byte.
- `orig/cygfido2-1.dll` (not in git): the original DLL, from Cygwin's package `libfido2` 1.17.0-1; the tests of the whole DLL are skipped without it. `*.dll` outputs aren't in git either.
- `ai-notes/Reverse-engineering map of cygfido2-1.dll.md`: addresses, structure offsets, and how to find them in another build. Read it before changing `cave.s` or the constants in `patch.py`.

The patched DLL runs only on Windows under Cygwin, so a change to `cave.s` or to the hook isn't verified until the user has tried the output there; say so when reporting, and update `TESTED_SHA256` in `test_patch.py` only after that trial.

# Before committing

Run the tests:

	uvx pytest
