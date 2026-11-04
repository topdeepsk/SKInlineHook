/* Log callback. Only builds with SKIHOOK_ENABLE_LOG=ON declare these symbols.
 * SKIHOOK_LOG_ENABLED is propagated to callers through the library's INTERFACE
 * compile definition. */
#ifndef SKIHOOK_LOG_H
#define SKIHOOK_LOG_H

#include <stddef.h>

#include "export.h"

#if defined(SKIHOOK_LOG_ENABLED)

SKIHOOK_EXTERN_C_BEGIN

/* The numeric order must match severity: min_level filtering relies on it. */
typedef enum {
    SKIHOOK_LOG_TRACE,
    SKIHOOK_LOG_DEBUG,
    SKIHOOK_LOG_INFO,
    SKIHOOK_LOG_WARN,
    SKIHOOK_LOG_ERROR,
} skihook_log_level;

/* The callback runs synchronously on the calling thread; the body text is English and
 * carries no documentation references. */
typedef void (*skihook_log_fn)(int level, const char* message, size_t length, void* user);

/* A NULL fn is equivalent to disabling logging; messages below min_level are not
 * delivered. */
SKIHOOK_API int skihook_set_logger(int min_level, skihook_log_fn fn, void* user);

SKIHOOK_EXTERN_C_END

#endif /* SKIHOOK_LOG_ENABLED */

#endif /* SKIHOOK_LOG_H */
