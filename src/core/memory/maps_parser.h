// /proc/self/maps text parsing: pure string_view, no system calls at all.
#ifndef SKIHOOK_CORE_MEMORY_MAPS_PARSER_H
#define SKIHOOK_CORE_MEMORY_MAPS_PARSER_H

#include <cstdint>
#include <string_view>
#include <vector>

#include "platform/platform.h"

namespace skihook {

struct MapsRange {
    std::uintptr_t begin = 0;
    std::uintptr_t end = 0;
    platform::Prot prot = platform::Prot::kNone;
};

// Parses "begin-end perms offset dev inode path" line by line; unrecognised lines are skipped.
// The returned ranges keep the original order found in the file.
std::vector<MapsRange> ParseMaps(std::string_view text);

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_MAPS_PARSER_H
