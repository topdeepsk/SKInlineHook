/* Rewrite code bytes directly (no jump, no trampoline). */
#ifndef SKIHOOK_CODE_PATCH_H
#define SKIHOOK_CODE_PATCH_H

#include <stddef.h>

#include "export.h"

SKIHOOK_EXTERN_C_BEGIN

SKIHOOK_API int skihook_patch(void* address, const void* bytes, size_t size);

SKIHOOK_EXTERN_C_END

#endif /* SKIHOOK_CODE_PATCH_H */
