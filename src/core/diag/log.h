// Internal logging macros: when disabled they expand to nothing at compile time, so call sites
// never need their own #if.
#ifndef SKIHOOK_CORE_DIAG_LOG_H
#define SKIHOOK_CORE_DIAG_LOG_H

#if defined(SKIHOOK_LOG_ENABLED)

#include <skihook/log.h>

namespace skihook::diag {

// Returns immediately, without formatting, when no logger is set or the level is below the
// threshold.
void Log(int level, const char* fmt, ...);

}  // namespace skihook::diag

#define SKIHOOK_LOGE(fmt, ...) ::skihook::diag::Log(SKIHOOK_LOG_ERROR, fmt, ##__VA_ARGS__)
#define SKIHOOK_LOGW(fmt, ...) ::skihook::diag::Log(SKIHOOK_LOG_WARN, fmt, ##__VA_ARGS__)
#define SKIHOOK_LOGI(fmt, ...) ::skihook::diag::Log(SKIHOOK_LOG_INFO, fmt, ##__VA_ARGS__)
#define SKIHOOK_LOGD(fmt, ...) ::skihook::diag::Log(SKIHOOK_LOG_DEBUG, fmt, ##__VA_ARGS__)

#else

#define SKIHOOK_LOGE(fmt, ...) ((void)0)
#define SKIHOOK_LOGW(fmt, ...) ((void)0)
#define SKIHOOK_LOGI(fmt, ...) ((void)0)
#define SKIHOOK_LOGD(fmt, ...) ((void)0)

#endif

#endif  // SKIHOOK_CORE_DIAG_LOG_H
