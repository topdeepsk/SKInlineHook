// Persistence of derivation results: recorded once per page, for diagnostics and for cross
// checking on unhook.
#ifndef SKIHOOK_CORE_MEMORY_PROTECTION_REGISTRY_H
#define SKIHOOK_CORE_MEMORY_PROTECTION_REGISTRY_H

#include <cstdint>
#include <unordered_map>

#include "platform/platform.h"

namespace skihook {

class ProtectionRegistry {
public:
    // Records the derivation result the first time this page is touched; returns false if an
    // earlier record already exists (the earliest one is kept).
    bool Remember(std::uintptr_t page, platform::Prot derived);
    bool Lookup(std::uintptr_t page, platform::Prot* out) const;
    void Forget(std::uintptr_t page);

    // Only called from unhook_all(RELEASE_MEMORY): the pages have been given back, so their records
    // must be dropped as well.
    void Clear();

private:
    std::unordered_map<std::uintptr_t, platform::Prot> pages_;
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_PROTECTION_REGISTRY_H
