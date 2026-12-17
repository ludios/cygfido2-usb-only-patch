# Code that patch.py adds to cygfido2-1.dll. fido_winhello_get_assert jumps here just before it
# calls WebAuthNAuthenticatorGetAssertion, in place of its instruction `lea rcx, [rbx+0xe0]`.
#
# On entry: rbx = struct winhello_assert *ctx, which calloc returned (0xf8 bytes); rax holds a
# pointer that the caller still needs. rcx and rdx are free: the caller sets them after the
# jump back.
#
#   ctx+0x18  opt.dwVersion                     ctx+0x20  opt.CredentialList.cCredentials
#   ctx+0x28  opt.CredentialList.pCredentials   ctx+0x68  opt.pAllowCredentialList
#
# ctx+0x90 to ctx+0xc7 are fields of options versions 7 to 9. Windows doesn't read them at
# version 4, and libfido2 neither reads nor frees them, so this code stores there:
#
#   ctx+0x90  WEBAUTHN_CREDENTIAL_EX (32 bytes)
#   ctx+0xb0  pointer to it (the list's one-element array)
#   ctx+0xb8  WEBAUTHN_CREDENTIAL_LIST (16 bytes)
#
# Effect: if the request has options version 1 or 2 and exactly one allowed credential, also
# pass that credential in pAllowCredentialList with dwTransports = TRANSPORTS (a symbol that
# patch.py defines), and raise the options version to 4. CredentialList stays as it is.
# A request of any other shape is left unchanged.
        .intel_syntax noprefix
        .text
        cmp     dword ptr [rbx+0x18], 2
        ja      done
        cmp     dword ptr [rbx+0x20], 1
        jne     done
        mov     rcx, [rbx+0x28]
        test    rcx, rcx
        jz      done
        mov     rdx, [rcx]                      # dwVersion (1 in both structs) and cbId
        mov     [rbx+0x90], rdx
        mov     rdx, [rcx+0x08]                 # pbId
        mov     [rbx+0x98], rdx
        mov     rdx, [rcx+0x10]                 # pwszCredentialType
        mov     [rbx+0xa0], rdx
        mov     dword ptr [rbx+0xa8], TRANSPORTS
        lea     rcx, [rbx+0x90]
        mov     [rbx+0xb0], rcx
        mov     dword ptr [rbx+0xb8], 1         # list.cCredentials
        lea     rcx, [rbx+0xb0]
        mov     [rbx+0xc0], rcx                 # list.ppCredentials
        lea     rcx, [rbx+0xb8]
        mov     [rbx+0x68], rcx                 # opt.pAllowCredentialList
        mov     dword ptr [rbx+0x18], 4         # opt.dwVersion
done:
        lea     rcx, [rbx+0xe0]                 # the instruction that the jump replaced
                                                # patch.py appends the jump back
