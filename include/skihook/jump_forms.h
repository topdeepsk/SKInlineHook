/* Jump form enumeration: numbered independently per architecture; an artifact only
 * contains the set for the current architecture.
 * The byte count, range and alignment requirements of each form are decided by the
 * corresponding implementation under arch/. */
#ifndef SKIHOOK_JUMP_FORMS_H
#define SKIHOOK_JUMP_FORMS_H

#include "export.h"
/* Generated header. This is the only place the target macros come from, and it must
 * stay ahead of the #if branches below: they select the enum set for the
 * architecture. The dependency is one-way -- rules_defaults.h includes nothing, so
 * there is no cycle to break. */
#include <skihook/rules_defaults.h>

SKIHOOK_EXTERN_C_BEGIN

#if defined(SKIHOOK_TARGET_ARCH_ARM64)
typedef enum {
    SKIHOOK_JUMP_BRANCH_IMM = 1u << 0,  /* B / BL imm26, 4 bytes */
    SKIHOOK_JUMP_ADRP_BR = 1u << 1,     /* 8 bytes, page-aligned targets only */
    SKIHOOK_JUMP_ADRP_ADD_BR = 1u << 2, /* 12 bytes */
    SKIHOOK_JUMP_LDR_LITERAL = 1u << 3, /* 16 / 20 bytes */
    SKIHOOK_JUMP_MOV_WIDE = 1u << 4,    /* MOVZ/MOVK, <= 20 bytes */
} skihook_jump_form;

#define SKIHOOK_JUMP_FORMS_ALL                                                                              \
    (SKIHOOK_JUMP_BRANCH_IMM | SKIHOOK_JUMP_ADRP_BR | SKIHOOK_JUMP_ADRP_ADD_BR | SKIHOOK_JUMP_LDR_LITERAL | \
     SKIHOOK_JUMP_MOV_WIDE)

#elif defined(SKIHOOK_TARGET_ARCH_ARM)
typedef enum {
    SKIHOOK_JUMP_BRANCH_IMM = 1u << 0,  /* B imm24 / B.W */
    SKIHOOK_JUMP_LDR_LITERAL = 1u << 1, /* LDR PC (A32) / LDR.W PC (T32) */
    SKIHOOK_JUMP_BX_STATE = 1u << 2,    /* LDR r12 + BX, crossing the ARM/Thumb state */
} skihook_jump_form;

#define SKIHOOK_JUMP_FORMS_ALL (SKIHOOK_JUMP_BRANCH_IMM | SKIHOOK_JUMP_LDR_LITERAL | SKIHOOK_JUMP_BX_STATE)

#elif defined(SKIHOOK_TARGET_ARCH_X64) || defined(SKIHOOK_TARGET_ARCH_X86)
typedef enum {
    SKIHOOK_JUMP_BRANCH_IMM = 1u << 0, /* JMP rel8 */
    SKIHOOK_JUMP_REL32 = 1u << 1,      /* JMP rel32 */
    SKIHOOK_JUMP_ABS_PTR = 1u << 2,    /* x64: JMP [RIP+0]; x86: PUSH imm32; RET */
} skihook_jump_form;

#define SKIHOOK_JUMP_FORMS_ALL (SKIHOOK_JUMP_BRANCH_IMM | SKIHOOK_JUMP_REL32 | SKIHOOK_JUMP_ABS_PTR)

#else
#error "SKInlineHook: no target architecture selected (missing SKIHOOK_TARGET_ARCH_* macro)"
#endif

SKIHOOK_EXTERN_C_END

#endif /* SKIHOOK_JUMP_FORMS_H */
