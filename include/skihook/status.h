/* Unified return codes: 0 on success, negative on any failure. */
#ifndef SKIHOOK_STATUS_H
#define SKIHOOK_STATUS_H

#include "export.h"

SKIHOOK_EXTERN_C_BEGIN

typedef enum {
    SKIHOOK_OK = 0,

    /* Argument and state errors */
    SKIHOOK_E_INVALID_ARGUMENT = -1,
    SKIHOOK_E_BUSY = -2,
    SKIHOOK_E_ALREADY_HOOKED = -3,
    SKIHOOK_E_NOT_HOOKED = -4,

    /* Memory and protection errors */
    SKIHOOK_E_UNMAPPED = -5,
    SKIHOOK_E_DENIED = -6,
    SKIHOOK_E_NO_NEAR_MEMORY = -7,
    SKIHOOK_E_PROBE_EXHAUSTED = -8,
    SKIHOOK_E_IO = -9,
    SKIHOOK_E_NO_EXEC_MEMORY = -10,

    /* Form and relocation errors */
    SKIHOOK_E_NO_VALID_FORM = -11,
    SKIHOOK_E_TARGET_TOO_SHORT = -12,
    SKIHOOK_E_UNSUPPORTED_INSN = -13,
    SKIHOOK_E_INVALID_RULES = -14,

    /* Capability not implemented in this build (used by placeholder implementations;
       it does not mean the capability is permanently unsupported) */
    SKIHOOK_E_UNSUPPORTED = -15,
} skihook_status;

SKIHOOK_EXTERN_C_END

#endif /* SKIHOOK_STATUS_H */
