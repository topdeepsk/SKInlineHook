#include "core/diag/log.h"

#include <atomic>
#include <cstdarg>
#include <cstddef>
#include <cstdio>

#include <skihook/status.h>

namespace skihook::diag {
namespace {

std::atomic<skihook_log_fn> g_logger{nullptr};
std::atomic<void*> g_user{nullptr};
std::atomic<int> g_min_level{0};

}  // namespace

void Log(int level, const char* fmt, ...) {
    const skihook_log_fn logger = g_logger.load(std::memory_order_acquire);
    if (logger == nullptr || level < g_min_level.load(std::memory_order_relaxed)) {
        return;
    }

    // Fixed stack buffer: logging must not introduce a new failure point on the install path.
    char buffer[512];
    va_list args;
    va_start(args, fmt);
    const int written = std::vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    if (written < 0) {
        return;
    }

    std::size_t length = static_cast<std::size_t>(written);
    if (length >= sizeof(buffer)) {
        length = sizeof(buffer) - 1;
        buffer[length - 3] = '.';
        buffer[length - 2] = '.';
        buffer[length - 1] = '.';
    }

    logger(level, buffer, length, g_user.load(std::memory_order_relaxed));
}

}  // namespace skihook::diag

extern "C" int skihook_set_logger(int min_level, skihook_log_fn fn, void* user) {
    if (min_level < SKIHOOK_LOG_TRACE || min_level > SKIHOOK_LOG_ERROR) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }
    skihook::diag::g_user.store(user, std::memory_order_relaxed);
    skihook::diag::g_min_level.store(min_level, std::memory_order_relaxed);
    skihook::diag::g_logger.store(fn, std::memory_order_release);
    return SKIHOOK_OK;
}
