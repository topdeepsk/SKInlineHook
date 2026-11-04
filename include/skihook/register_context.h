/* Register context. The layout is frozen: offsets and total size are pinned by the
 * static_asserts at the end of this file, so changing a field requires a major
 * version bump plus updating the SKIHOOK_CTX_* macros and those offset assertions.
 * Callers must always go through SKIHOOK_CTX_*; do not rely on raw indices. */
#ifndef SKIHOOK_REGISTER_CONTEXT_H
#define SKIHOOK_REGISTER_CONTEXT_H

#include <stddef.h>
#include <stdint.h>

#include "export.h"

SKIHOOK_EXTERN_C_BEGIN

typedef struct {
    uint64_t gp[32]; /* offset 0: general-purpose registers, indices map per architecture
                        (see the SKIHOOK_CTX_* macros below) */
    uint64_t sp;     /* offset 256: stack pointer at the hit; writes by the handler are ignored */
    uint64_t pc;     /* offset 264: address of the hit; a handler write means "jump here instead" */
    uint64_t flags;  /* offset 272: condition codes (RFLAGS / NZCV); 0 on architectures that
                        have no such concept */
    uint64_t pad;    /* offset 280: reserved (pads fp to 16-byte alignment, required by arm64
                        stp q) */
    uint64_t fp[64]; /* offset 288: vector register area, 512 bytes, 16-byte aligned */
} skihook_register_context;

/* Architecture-independent accessors. */
#define SKIHOOK_CTX_GP(ctx, i) ((ctx)->gp[(i)])
#define SKIHOOK_CTX_SP(ctx) ((ctx)->sp)
#define SKIHOOK_CTX_PC(ctx) ((ctx)->pc)
#define SKIHOOK_CTX_FLAGS(ctx) ((ctx)->flags)
#define SKIHOOK_CTX_FP(ctx, i) ((ctx)->fp[(i)])
/* Address of the n-th vector register (16 bytes); on 32-bit architectures only the
 * low 8 bytes are meaningful. */
#define SKIHOOK_CTX_VEC(ctx, n) (&(ctx)->fp[(n) * 2])

/* Architecture-specific named accessors: the gp[] index is the ABI register number,
 * not "the n-th general-purpose register". */
#if defined(__x86_64__) || defined(_M_X64)
#define SKIHOOK_CTX_RAX(ctx) SKIHOOK_CTX_GP(ctx, 0)
#define SKIHOOK_CTX_RCX(ctx) SKIHOOK_CTX_GP(ctx, 1)
#define SKIHOOK_CTX_RDX(ctx) SKIHOOK_CTX_GP(ctx, 2)
#define SKIHOOK_CTX_RBX(ctx) SKIHOOK_CTX_GP(ctx, 3)
#define SKIHOOK_CTX_RBP(ctx) SKIHOOK_CTX_GP(ctx, 5)
#define SKIHOOK_CTX_RSI(ctx) SKIHOOK_CTX_GP(ctx, 6)
#define SKIHOOK_CTX_RDI(ctx) SKIHOOK_CTX_GP(ctx, 7)
#define SKIHOOK_CTX_R8(ctx) SKIHOOK_CTX_GP(ctx, 8)
#define SKIHOOK_CTX_R9(ctx) SKIHOOK_CTX_GP(ctx, 9)
#define SKIHOOK_CTX_R10(ctx) SKIHOOK_CTX_GP(ctx, 10)
#define SKIHOOK_CTX_R11(ctx) SKIHOOK_CTX_GP(ctx, 11)
#define SKIHOOK_CTX_R12(ctx) SKIHOOK_CTX_GP(ctx, 12)
#define SKIHOOK_CTX_R13(ctx) SKIHOOK_CTX_GP(ctx, 13)
#define SKIHOOK_CTX_R14(ctx) SKIHOOK_CTX_GP(ctx, 14)
#define SKIHOOK_CTX_R15(ctx) SKIHOOK_CTX_GP(ctx, 15)
#elif defined(__i386__) || defined(_M_IX86)
#define SKIHOOK_CTX_EAX(ctx) SKIHOOK_CTX_GP(ctx, 0)
#define SKIHOOK_CTX_ECX(ctx) SKIHOOK_CTX_GP(ctx, 1)
#define SKIHOOK_CTX_EDX(ctx) SKIHOOK_CTX_GP(ctx, 2)
#define SKIHOOK_CTX_EBX(ctx) SKIHOOK_CTX_GP(ctx, 3)
#define SKIHOOK_CTX_EBP(ctx) SKIHOOK_CTX_GP(ctx, 5)
#define SKIHOOK_CTX_ESI(ctx) SKIHOOK_CTX_GP(ctx, 6)
#define SKIHOOK_CTX_EDI(ctx) SKIHOOK_CTX_GP(ctx, 7)
#elif defined(__aarch64__) || defined(_M_ARM64)
#define SKIHOOK_CTX_X0(ctx) SKIHOOK_CTX_GP(ctx, 0)
#define SKIHOOK_CTX_X1(ctx) SKIHOOK_CTX_GP(ctx, 1)
#define SKIHOOK_CTX_X2(ctx) SKIHOOK_CTX_GP(ctx, 2)
#define SKIHOOK_CTX_X3(ctx) SKIHOOK_CTX_GP(ctx, 3)
#define SKIHOOK_CTX_X4(ctx) SKIHOOK_CTX_GP(ctx, 4)
#define SKIHOOK_CTX_X5(ctx) SKIHOOK_CTX_GP(ctx, 5)
#define SKIHOOK_CTX_X6(ctx) SKIHOOK_CTX_GP(ctx, 6)
#define SKIHOOK_CTX_X7(ctx) SKIHOOK_CTX_GP(ctx, 7)
#define SKIHOOK_CTX_X8(ctx) SKIHOOK_CTX_GP(ctx, 8)
#define SKIHOOK_CTX_LR(ctx) SKIHOOK_CTX_GP(ctx, 30)
#elif defined(__arm__) || defined(_M_ARM)
#define SKIHOOK_CTX_R0(ctx) SKIHOOK_CTX_GP(ctx, 0)
#define SKIHOOK_CTX_R1(ctx) SKIHOOK_CTX_GP(ctx, 1)
#define SKIHOOK_CTX_R2(ctx) SKIHOOK_CTX_GP(ctx, 2)
#define SKIHOOK_CTX_R3(ctx) SKIHOOK_CTX_GP(ctx, 3)
#define SKIHOOK_CTX_R4(ctx) SKIHOOK_CTX_GP(ctx, 4)
#define SKIHOOK_CTX_R5(ctx) SKIHOOK_CTX_GP(ctx, 5)
#define SKIHOOK_CTX_R6(ctx) SKIHOOK_CTX_GP(ctx, 6)
#define SKIHOOK_CTX_R7(ctx) SKIHOOK_CTX_GP(ctx, 7)
#define SKIHOOK_CTX_R8(ctx) SKIHOOK_CTX_GP(ctx, 8)
#define SKIHOOK_CTX_R9(ctx) SKIHOOK_CTX_GP(ctx, 9)
#define SKIHOOK_CTX_R10(ctx) SKIHOOK_CTX_GP(ctx, 10)
#define SKIHOOK_CTX_R11(ctx) SKIHOOK_CTX_GP(ctx, 11)
#define SKIHOOK_CTX_R12(ctx) SKIHOOK_CTX_GP(ctx, 12)
#define SKIHOOK_CTX_LR(ctx) SKIHOOK_CTX_GP(ctx, 14)
#endif

/* Layout pinning: any field drift fails at compile time.
 * C99 has no _Static_assert and the public header must stay C99-compilable, so the
 * check only runs under C11 / C++. */
#if defined(__cplusplus)
static_assert(sizeof(skihook_register_context) == 800, "register context size changed");
static_assert(offsetof(skihook_register_context, gp) == 0, "gp offset changed");
static_assert(offsetof(skihook_register_context, sp) == 256, "sp offset changed");
static_assert(offsetof(skihook_register_context, pc) == 264, "pc offset changed");
static_assert(offsetof(skihook_register_context, flags) == 272, "flags offset changed");
static_assert(offsetof(skihook_register_context, pad) == 280, "pad offset changed");
static_assert(offsetof(skihook_register_context, fp) == 288, "fp offset changed");
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(skihook_register_context) == 800, "register context size changed");
_Static_assert(offsetof(skihook_register_context, gp) == 0, "gp offset changed");
_Static_assert(offsetof(skihook_register_context, sp) == 256, "sp offset changed");
_Static_assert(offsetof(skihook_register_context, pc) == 264, "pc offset changed");
_Static_assert(offsetof(skihook_register_context, flags) == 272, "flags offset changed");
_Static_assert(offsetof(skihook_register_context, pad) == 280, "pad offset changed");
_Static_assert(offsetof(skihook_register_context, fp) == 288, "fp offset changed");
#endif

SKIHOOK_EXTERN_C_END

#endif /* SKIHOOK_REGISTER_CONTEXT_H */
