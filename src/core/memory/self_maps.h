// Snapshot of our own mapping table: the platform layer only reads the raw text, parsing happens
// in core.
// It is only called once, at **first pool creation**, and never on the hot path.
#ifndef SKIHOOK_CORE_MEMORY_SELF_MAPS_H
#define SKIHOOK_CORE_MEMORY_SELF_MAPS_H

#include <cstdint>
#include <string>
#include <vector>

#include <skihook/rules.h>

#include "core/memory/maps_parser.h"
#include "platform/platform.h"

namespace skihook {

// An empty table means "no maps this time"; the caller then behaves as if there were none. All
// three cases end up here:
//   1. `FEAT_PROC_MAPS` is off -- then **no file is opened at all**;
//   2. the platform does not provide the capability (Windows has no /proc/self/maps);
//   3. reading failed / the content is empty / no range could be parsed out.
// Note that `FEAT_PROC_MAPS` being set != maps is necessarily available: the default feature_mask
// carries that bit, yet on Windows the table can never be obtained -- so the decision is based on
// the **non-empty mapping table actually returned**.
inline std::vector<MapsRange> ReadSelfMapsSnapshot(const platform::MemoryBackend& backend, std::uint32_t feature_mask) {
    std::vector<MapsRange> maps;
    if ((feature_mask & static_cast<std::uint32_t>(SKIHOOK_FEAT_PROC_MAPS)) == 0) {
        return maps;
    }
    if (backend.read_self_maps == nullptr) {
        return maps;
    }
    std::string text;
    if (backend.read_self_maps(&text) != Status::kOk || text.empty()) {
        return maps;
    }
    return ParseMaps(text);
}

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_SELF_MAPS_H
