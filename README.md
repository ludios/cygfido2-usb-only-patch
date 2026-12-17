# cygfido2-usb-only-patch

A binary patch for Cygwin's `cygfido2-1.dll` (libfido2) that removes a pause of about two seconds from every security-key login with Cygwin's `ssh` on a Windows machine that has Bluetooth switched on.

## The problem

On Cygwin, OpenSSH signs with a security key through libfido2's Windows Hello backend, which asks Windows' WebAuthn (`webauthn.dll`) for the signature. While Bluetooth is on, Windows also runs its Bluetooth LE security-key transport for each request (its WebAuthN event log shows `Ctap Ble` events), although the key is on USB. On the machine that this patch was written for, each login then took about two seconds longer. Switching Bluetooth off removed the pause; disabling the device "Microsoft Bluetooth LE Enumerator" didn't.

A WebAuthn request can tell Windows which transports a credential uses. libfido2 1.17.0 doesn't: it passes the allowed credential in the old `CredentialList`, which has no transport field.

## What the patch does

For a signature request with exactly one allowed credential (what `ssh` sends), the patched DLL also passes that credential in `pAllowCredentialList`, with `dwTransports` set to USB, and raises the request's options version from 1 or 2 to 4. The old `CredentialList` stays in the request. Requests of any other shape go to Windows unchanged.

Tested on one machine: Windows 10 22H2 (build 19045), Bluetooth on with a USB Bluetooth dongle, a YubiKey with firmware 5.7, an `ed25519-sk` key, Cygwin OpenSSH 10.6p2. With the patched DLL the login was fast again.

## Limits

- The patch fits one build only: `cygfido2-1.dll` from Cygwin's package `libfido2` 1.17.0-1 for x86_64 (SHA-256 `79ac3253c59274009fba30d1cfa2def40c811ecf6a362c27dd2a3a4909ec2608`). `patch.py` refuses any other file. An update of the Cygwin package replaces the patched DLL with an unpatched one.
- Every Cygwin program that signs through this DLL with one allowed credential then names USB to Windows. A key that you use over NFC needs `--transports usb,nfc`.
- Creating a key (`ssh-keygen -t ed25519-sk`) and listing resident keys don't pass an allowed credential, so they keep the pause.

## Building the patched DLL

You need Python 3, GNU `as` and `objcopy` for x86-64, and the original DLL: `/usr/bin/cygfido2-1.dll` of a Cygwin installation, or `usr/bin/cygfido2-1.dll` inside `x86_64/release/libfido2/libfido2-1.17.0-1-x86_64.tar.xz` on a Cygwin mirror.

	python3 patch.py orig/cygfido2-1.dll cygfido2-1.usb-only.dll

The USB-only output has SHA-256 `95f6ebaa43b60721269400f6a4813ad1fb92026e67d3c2988c332b1cf7a09d2c`.

## Installing it in Cygwin

	sha256sum /usr/bin/cygfido2-1.dll        # must be 79ac3253…
	cp /usr/bin/cygfido2-1.dll /usr/bin/cygfido2-1.dll.orig
	cp cygfido2-1.usb-only.dll /usr/bin/cygfido2-1.dll
	chmod 755 /usr/bin/cygfido2-1.dll

To undo, copy `cygfido2-1.dll.orig` back. To see what Windows does for a request, open Event Viewer → Applications and Services Logs → Microsoft → Windows → WebAuthN → Operational.

## Tests

	uvx pytest

The tests run the added machine code natively on mock requests (this needs `gcc` on x86-64), and, if `orig/cygfido2-1.dll` exists, check which bytes of the DLL the patch changes.

## How it works

`cave.s` is the added code. `patch.py` assembles it, writes it into the unused space at the end of the DLL's code section, and replaces one instruction of `fido_winhello_get_assert` with a jump to it. [The reverse-engineering map](ai-notes/Reverse-engineering%20map%20of%20cygfido2-1.dll.md) has the addresses and how to find them again in another build.
