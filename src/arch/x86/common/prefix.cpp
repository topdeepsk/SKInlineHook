#include "arch/x86/common/prefix.h"

#include "arch/x86/common/x86_length.h"

namespace skihook {
namespace x86core {
namespace {

bool IsDeferrablePrefix(std::uint8_t byte) {
    return byte == 0x66 || byte == 0x26 || byte == 0x2E || byte == 0x36 || byte == 0x64 || byte == 0x65;
}

}  // namespace

std::size_t CollectKeptPrefixes(const std::uint8_t* raw, std::uint8_t legacy_len, std::uint32_t in_length,
                                std::uint32_t base_size, std::uint8_t* out) {
    if (raw == nullptr) {
        return 0;
    }
    bool keep[kMaxInsnLen] = {};
    std::size_t kept = 0;
    std::size_t droppable = 0;

    for (std::size_t i = 0; i < legacy_len && i < kMaxInsnLen; ++i) {
        const std::uint8_t byte = raw[i];
        if (byte == 0x67 || byte == 0x3E) {
            keep[i] = true;
            ++kept;  // address size / notrack: semantically relevant, always kept
        } else if (IsDeferrablePrefix(byte)) {
            ++droppable;
        }
        // F0 / F2 / F3 and REX are always dropped
    }

    const std::uint32_t kept_total = base_size + static_cast<std::uint32_t>(kept);
    std::uint32_t deficit = kept_total < in_length ? in_length - kept_total : 0u;
    if (deficit > droppable) {
        deficit = static_cast<std::uint32_t>(droppable);
    }
    for (std::size_t i = 0; i < legacy_len && deficit > 0; ++i) {
        if (keep[i] || !IsDeferrablePrefix(raw[i])) {
            continue;
        }
        keep[i] = true;
        --deficit;
    }

    std::size_t count = 0;
    for (std::size_t i = 0; i < legacy_len && i < kMaxInsnLen; ++i) {
        if (!keep[i]) {
            continue;
        }
        if (out != nullptr) {
            out[count] = raw[i];
        }
        ++count;
    }
    return count;
}

}  // namespace x86core
}  // namespace skihook
