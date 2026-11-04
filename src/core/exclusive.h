// Global exclusive flag: a single atomic flag with fast failure, replacing a mutex.
#ifndef SKIHOOK_CORE_EXCLUSIVE_H
#define SKIHOOK_CORE_EXCLUSIVE_H

#include <atomic>

namespace skihook {

inline std::atomic_flag g_busy = ATOMIC_FLAG_INIT;

// Only acquired at the api layer; the core layer must never take it again (the flag is not
// recursive, so it would deadlock against itself).
class ExclusiveGuard {
public:
    ExclusiveGuard() : ok_(!g_busy.test_and_set(std::memory_order_acquire)) {}

    ~ExclusiveGuard() {
        if (ok_) {
            g_busy.clear(std::memory_order_release);
        }
    }

    ExclusiveGuard(const ExclusiveGuard&) = delete;
    ExclusiveGuard& operator=(const ExclusiveGuard&) = delete;
    ExclusiveGuard(ExclusiveGuard&&) = delete;
    ExclusiveGuard& operator=(ExclusiveGuard&&) = delete;

    bool ok() const { return ok_; }

private:
    bool ok_;
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_EXCLUSIVE_H
