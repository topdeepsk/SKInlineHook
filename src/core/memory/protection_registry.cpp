#include "core/memory/protection_registry.h"

namespace skihook {

bool ProtectionRegistry::Remember(std::uintptr_t page, platform::Prot derived) {
    return pages_.emplace(page, derived).second;
}

bool ProtectionRegistry::Lookup(std::uintptr_t page, platform::Prot* out) const {
    const auto it = pages_.find(page);
    if (it == pages_.end()) {
        return false;
    }
    if (out != nullptr) {
        *out = it->second;
    }
    return true;
}

void ProtectionRegistry::Forget(std::uintptr_t page) {
    pages_.erase(page);
}

void ProtectionRegistry::Clear() {
    pages_.clear();
}

}  // namespace skihook
