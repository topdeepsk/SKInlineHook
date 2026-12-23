/* Install and uninstall. The C ABI is the primary interface; the C++ side only adds
   same-named templates that save the caller a cast. */
#ifndef SKIHOOK_HOOK_H
#define SKIHOOK_HOOK_H

#include "export.h"
#include "rules.h"

SKIHOOK_EXTERN_C_BEGIN

/* Bulk-uninstall policy: whether the trampoline and veneer pages are returned. */
typedef enum {
    SKIHOOK_UNHOOK_KEEP_MEMORY = 0,    /* restore bytes only; blocks retire, pages stay.
                                          Always safe */
    SKIHOOK_UNHOOK_RELEASE_MEMORY = 1, /* additionally release every page; requires that
                                          nobody is inside a trampoline at this moment */
} skihook_unhook_policy;

/* trampoline may be NULL: the caller does not need to call the original function.
   When non-NULL, *trampoline is published with release semantics before the target entry
   is patched (and restored to its previous value if patching fails). */
SKIHOOK_API int skihook_hook(void* target, void* replace, void** trampoline);

/* override NULL means the current global rules are used. */
SKIHOOK_API int skihook_hook_ex(void* target, void* replace, void** trampoline, const skihook_rules* override);

SKIHOOK_API int skihook_unhook(void* target);

SKIHOOK_API int skihook_unhook_all(int policy);

SKIHOOK_EXTERN_C_END

#ifdef __cplusplus

template <class T, class R>
inline int skihook_hook(T target, R replace, void* trampoline = nullptr) {
    return skihook_hook(reinterpret_cast<void*>(target), reinterpret_cast<void*>(replace),
                        reinterpret_cast<void**>(trampoline));
}

template <class T, class R>
inline int skihook_hook_ex(T target, R replace, void* trampoline = nullptr, const skihook_rules* override = nullptr) {
    return skihook_hook_ex(reinterpret_cast<void*>(target), reinterpret_cast<void*>(replace),
                           reinterpret_cast<void**>(trampoline), override);
}

template <class T>
inline int skihook_unhook(T target) {
    return skihook_unhook(reinterpret_cast<void*>(target));
}

#endif /* __cplusplus */

#endif /* SKIHOOK_HOOK_H */
