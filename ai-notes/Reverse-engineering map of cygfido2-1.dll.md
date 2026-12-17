Where the patch hooks Cygwin's `cygfido2-1.dll` (libfido2 1.17.0-1, x86_64), why its code is safe there, and how to find the same places in another build.

## The function

- libfido2's `src/winhello.c`: `fido_winhello_get_assert` callocs a `struct winhello_assert` (`ctx`), fills it in `translate_fido_assert`, and calls `WebAuthNAuthenticatorGetAssertion(hwnd, ctx->rp_id, &ctx->cd, &ctx->opt, &ctx->assert)` in `winhello_get_assert`. In this build both helpers are inlined into `fido_winhello_get_assert`, which starts at RVA 0x1fba0 (image base 0x538c00000).
- `rbx` holds `ctx` for the whole function, `rsi` the `fido_assert_t`, `rbp` the window handle.
- `ctx` is 0xf8 bytes: `cd` at 0x00 (24 bytes), `opt` at 0x18 (0xc8 bytes, the header's options version 9), `assert` at 0xe0, `rp_id` at 0xe8, `appid` at 0xf0.
- Offsets inside `ctx` that matter: 0x18 `opt.dwVersion`; 0x20 and 0x28 `opt.CredentialList` (count, pointer); 0x58 `pbU2fAppId`; 0x68 `opt.pAllowCredentialList` (options version 4); 0x80 `pHmacSecretSaltValues` (version 6).
- `winhello_assert_free` frees the pointers at 0x28, 0x80 (and what it points to), 0xe8, 0xf0, and passes 0xe0 to `WebAuthNFreeAssertion`. It doesn't touch 0x90 to 0xc7, so the patch stores its structures there; Windows doesn't read those fields at options version 4.

## The hook

- The call sequence at RVA 0x1fd4a: `lea rcx,[rip+…]; call __emutls_get_address` (the function pointer is thread-local, and `rax` then points to it), `lea rcx,[rbx+0xe0]` at 0x1fd56 (7 bytes), `lea r9,[rbx+0x18]`, `mov r8,rbx`, `mov rdx,[rbx+0xe8]`, `mov [rsp+0x20],rcx`, `mov rcx,rbp`, `call [rax]`.
- The patch replaces the 7-byte `lea` at 0x1fd56 with `jmp cave; nop; nop`. Nothing jumps into those 7 bytes or to 0x1fd5d. The cave must keep `rax`; `rcx`, `rdx`, `r8`, `r9` are set after it returns.
- The cave is at RVA 0x25020: `.text` has virtual size 0x24010 and 0x24200 bytes in the file, so 0x1f0 zero bytes follow its last byte. `patch.py` raises the virtual size to cover the cave, so that the loader maps those bytes for certain.
- `.reloc` has entries only for `.data` and `.rdata`, and the cave addresses everything through `rbx`, so Cygwin's rebasing of the DLL doesn't affect the patch.
- The cave doesn't call anything and doesn't move `rsp`, so it doesn't need unwind data.

## Finding the places in another build

1. Disassemble with `objdump -d -M intel` (binutils reads `pei-x86-64`).
2. Find the string `fido_winhello_get_assert` in `.rdata` and the `lea rdx,[rip+…]` instructions that load its address; they are in the function's error paths.
3. Look for `calloc(1, 0xf8)` near the function's start, and for the indirect `call [rax]` that follows a `lea r9,[rbx+0x18]`: that is the call into Windows.
4. Check the offsets against `src/webauthn.h` and `struct winhello_assert`, and check which fields `winhello_assert_free` frees, before choosing storage.
5. Update `INPUT_SHA256`, `HOOK_RVA`, `HOOK_BYTES` and `CAVE_RVA` in `patch.py`, the offsets in `cave.s` and `test_cave.c`, and `TESTED_SHA256` in `test_patch.py` once the new build has been tested on Windows.

## Background and open ends

- How the pause was traced to Bluetooth: `~/code/system/nixpkgs/ai-notes/Timing ssh logins and security keys.md`.
- The user tested the USB-only DLL on 2026-12-17 (Windows 10 22H2, Bluetooth on) and reported that it fixed the pause. Nobody has checked whether the `Ctap Ble` events disappear from the WebAuthN event log with it.
- The lasting fix would be the same change in libfido2's source (`pack_credlist` filling `pAllowCredentialList` too); libfido2 doesn't know a credential's transports, so upstream would need a way for the caller to say them.
- Chromium passes both lists, because the legacy list is what older Windows versions and U2F keys need; the patch keeps both as well.
- Untested alternative that wouldn't need a patch: the Windows policy `Bluetooth/ServicesAllowedList`, with the FIDO service left out.
