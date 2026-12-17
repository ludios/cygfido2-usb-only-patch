/* Runs the machine code of cave.s on mock requests and checks every byte that it may write.
 *
 * Usage: test_cave CAVE_BIN TRANSPORTS
 *
 * CAVE_BIN: the assembled cave without the jump back; a `ret` takes the jump's place here.
 * TRANSPORTS: the dwTransports value that the code was assembled with.
 * Exits with status 0 if every check holds; an assert aborts otherwise. Runs on any x86-64 Unix. */
#undef NDEBUG
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

enum { CTX_SIZE = 0xf8 }; /* sizeof(struct winhello_assert) in the patched DLL */

struct cred    { uint32_t version, id_len; uint8_t *id; const uint16_t *type; };                      /* WEBAUTHN_CREDENTIAL */
struct cred_ex { uint32_t version, id_len; uint8_t *id; const uint16_t *type; uint32_t transports; }; /* WEBAUTHN_CREDENTIAL_EX */
struct list    { uint32_t count; struct cred_ex **creds; };                                           /* WEBAUTHN_CREDENTIAL_LIST */

/* Calls `code` the way the DLL reaches it: rbx = ctx, rax = a value the caller still needs.
 * Returns rax as the code left it, and stores rcx as the code left it in *rcx_out. */
static uint64_t
call_cave(void *code, uint8_t *ctx, uint64_t *rcx_out)
{
	uint64_t rax = 0x1122334455667788ull, rcx;
	register void *target __asm__("r11") = code;

	__asm__ volatile("call *%%r11" : "+a"(rax), "=c"(rcx) : "b"(ctx), "r"(target) : "rdx", "memory", "cc");
	*rcx_out = rcx;
	return rax;
}

/* Runs the code on a request with the given options version and allowed-credential count;
 * creds_null leaves pCredentials NULL. Checks the result against `transports`.
 * Returns 1 if the code added the transport hint, 0 if it left the request unchanged. */
static int
run(void *code, uint32_t transports, uint32_t version, uint32_t count, int creds_null)
{
	static const uint16_t type[] = { 'p', 'u', 'b', 0 };
	uint8_t id[64], before[CTX_SIZE], *ctx = calloc(1, CTX_SIZE);
	struct cred *creds = calloc(2, sizeof(*creds));
	struct list *list;
	struct cred_ex *ex;
	uint64_t rax, rcx;

	assert(ctx != NULL && creds != NULL);
	memset(id, 0xab, sizeof(id));
	creds[0] = (struct cred){ 1, sizeof(id), id, type };
	memcpy(ctx + 0x18, &version, 4);
	memcpy(ctx + 0x20, &count, 4);
	if (!creds_null) {
		memcpy(ctx + 0x28, &creds, 8);
	}
	memcpy(before, ctx, CTX_SIZE);

	rax = call_cave(code, ctx, &rcx);
	assert(rax == 0x1122334455667788ull);    /* the caller's rax survives */
	assert(rcx == (uint64_t)(ctx + 0xe0));   /* the replaced instruction ran */
	if (memcmp(before, ctx, CTX_SIZE) == 0) {
		free(ctx);
		free(creds);
		return 0;
	}

	assert(*(uint32_t *)(ctx + 0x18) == 4);
	memcpy(&list, ctx + 0x68, 8);
	assert((uint8_t *)list == ctx + 0xb8 && list->count == 1 && (uint8_t *)list->creds == ctx + 0xb0);
	ex = list->creds[0];
	assert((uint8_t *)ex == ctx + 0x90);
	assert(ex->version == 1 && ex->id_len == sizeof(id) && ex->id == id && ex->type == type);
	assert(ex->transports == transports);
	/* Everything outside the fields above is as it was, the legacy credential list included. */
	memcpy(ctx + 0x18, before + 0x18, 4);
	memset(ctx + 0x68, 0, 8);
	memset(ctx + 0x90, 0, 0x38);
	assert(memcmp(before, ctx, CTX_SIZE) == 0);
	free(ctx);
	free(creds);
	return 1;
}

int
main(int argc, char **argv)
{
	uint8_t *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint32_t transports;
	size_t len;
	FILE *f;

	assert(argc == 3 && code != MAP_FAILED);
	assert(sizeof(struct cred) == 24 && sizeof(struct cred_ex) == 32 && sizeof(struct list) == 16);
	transports = (uint32_t)strtoul(argv[2], NULL, 0);
	assert((f = fopen(argv[1], "rb")) != NULL);
	len = fread(code, 1, 4000, f);
	assert(len > 0 && len < 4000);
	code[len] = 0xc3; /* ret */

	assert(run(code, transports, 1, 1, 0) == 1);
	assert(run(code, transports, 2, 1, 0) == 1);
	assert(run(code, transports, 3, 1, 0) == 0); /* a version that this patch doesn't expect */
	assert(run(code, transports, 6, 1, 0) == 0); /* hmac-secret: its fields are beyond version 4 */
	assert(run(code, transports, 1, 0, 0) == 0); /* resident-key discovery: no allowed credential */
	assert(run(code, transports, 1, 2, 0) == 0);
	assert(run(code, transports, 1, 1, 1) == 0);
	puts("cave code: all checks passed");
	return 0;
}
