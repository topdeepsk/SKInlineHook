/* Instruction instrumentation: on a hit at the target, save the context and call
 * back into a C handler.
 *
 * target may be any instruction boundary (a function entry, the middle of a function,
 * a code block that belongs to no function).
 * After the callback returns, the general-purpose registers / vector registers / flags
 * rewritten by the handler are applied to the real registers, then the overwritten
 * original instructions execute and control jumps back to target+N; changing ctx->pc
 * to a different address jumps there directly instead.
 *
 * This API deliberately offers no "call the original function" entry point: use
 * skihook_hook when replacement semantics are needed.
 * If the overwritten range has an external entry (a loop back edge, a jump table),
 * control flow will land in the middle of the patch, so the caller must ensure the
 * range has no external entry.
 *
 * Build-time switch SKIHOOK_ENABLE_INSTRUMENT (see config.h):
 *   1 = this API exists;
 *   0 = **this header does not declare it and the library does not export the
 *       symbol** - this is not a stub that always returns SKIHOOK_E_UNSUPPORTED.
 *       The caller gets a clear error at compile or link time instead of shipping a
 *       fake API that compiles and always fails. */
#ifndef SKIHOOK_INSTRUMENT_H
#define SKIHOOK_INSTRUMENT_H

#include <skihook/config.h> /* generated header: build-time capability switches */
#include "export.h"
#include "register_context.h"

SKIHOOK_EXTERN_C_BEGIN

/* The callback type itself is not a symbol and is always visible: both the library
 * internals and the caller's handler declarations use it. When the switch is off,
 * only the skihook_instrument function disappears (declaration + exported symbol). */
typedef void (*skihook_instrument_handler)(skihook_register_context* ctx, void* user);

#if SKIHOOK_ENABLE_INSTRUMENT

SKIHOOK_API int skihook_instrument(void* target, skihook_instrument_handler handler, void* user);

#endif /* SKIHOOK_ENABLE_INSTRUMENT */

SKIHOOK_EXTERN_C_END

#if SKIHOOK_ENABLE_INSTRUMENT && defined(__cplusplus)

template <class T>
inline int skihook_instrument(T target, skihook_instrument_handler handler, void* user = nullptr) {
    return skihook_instrument(reinterpret_cast<void*>(target), handler, user);
}

#endif /* SKIHOOK_ENABLE_INSTRUMENT && __cplusplus */

#endif /* SKIHOOK_INSTRUMENT_H */
