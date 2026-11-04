// Which prefixes to keep when a near branch is "re-emitted"; the rules are the same
// for x86 and x86-64:
//   67 / 3E are always kept (address size / notrack are semantically relevant);
//   F0 / F2 / F3 and REX are always dropped (they cannot modify a near branch);
//   66 and the remaining segment prefixes are added back only when dropping them
//   would make out_size < in.length.
#ifndef SKIHOOK_ARCH_X86_COMMON_PREFIX_H
#define SKIHOOK_ARCH_X86_COMMON_PREFIX_H

#include <cstddef>
#include <cstdint>

namespace skihook {
namespace x86core {

// raw is the original instruction bytes, legacy_len the number of legacy prefixes
// among them, in_length the total instruction length, and base_size the byte count of
// this form with the prefixes removed. Returns the number of prefixes written to
// out (which may be nullptr).
std::size_t CollectKeptPrefixes(const std::uint8_t* raw, std::uint8_t legacy_len, std::uint32_t in_length,
                                std::uint32_t base_size, std::uint8_t* out);

}  // namespace x86core
}  // namespace skihook

#endif  // SKIHOOK_ARCH_X86_COMMON_PREFIX_H
