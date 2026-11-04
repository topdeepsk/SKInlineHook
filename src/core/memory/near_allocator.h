// Near-address allocation: steps reserve_at around the anchor by grain until a page is obtained.
// With maps it enumerates holes first and then claims one; without maps it probes blindly. The two
// differ in what probe_attempts means, see the class comment.
// Returns kNoSpace when the budget is exhausted (kUnknown / kUnsupported fail immediately); the
// caller decides whether to map that to E_PROBE_EXHAUSTED.
#ifndef SKIHOOK_CORE_MEMORY_NEAR_ALLOCATOR_H
#define SKIHOOK_CORE_MEMORY_NEAR_ALLOCATOR_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "core/memory/maps_parser.h"
#include "core/memory/mem_block.h"
#include "internal/status.h"
#include "platform/platform.h"

namespace skihook {

class NearAllocator {
public:
    // span is the width of the search window: the window is fixed to
    // [anchor - span/2, anchor + span - span/2), whose width is always span.
    // An empty maps means no VMA enumeration, so it probes blindly; otherwise holes are only looked
    // for inside the window covered by that list.
    //
    // probe_attempts has **two meanings**, decided by maps:
    //   maps == nullptr: at most that many reserve_at calls (blind-probe budget, on the order of the
    //                    window width);
    //   maps != nullptr: at most that many holes are tried (hole budget, each hole tries only its
    //                    first aligned candidate).
    // The two cannot be merged into one number: blind probing counts by grain, whereas with maps the
    // window width is on the order of the branch range.
    NearAllocator(const platform::MemoryBackend& backend, std::size_t span, std::size_t probe_attempts,
                  const std::vector<MapsRange>* maps = nullptr);

    // size is rounded up to the page size before claiming; on success out describes a whole page.
    Status Reserve(std::uintptr_t anchor, std::size_t size, MemBlock* out);

    std::size_t AttemptCount() const { return attempts_; }
    platform::Prot Prot() const { return prot_; }
    void SetProt(platform::Prot prot) { prot_ = prot; }

private:
    Status TryReserve(std::uintptr_t addr, std::size_t size, MemBlock* out);
    Status ProbeFromTop(std::uintptr_t lo, std::uintptr_t hi, std::size_t size, MemBlock* out);
    Status ProbeHoles(std::uintptr_t lo, std::uintptr_t hi, std::size_t size, MemBlock* out);
    Status ProbeHole(std::uintptr_t begin, std::uintptr_t end, std::size_t size, MemBlock* out);

    const platform::MemoryBackend& backend_;
    std::size_t span_;
    std::size_t probe_attempts_;
    const std::vector<MapsRange>* maps_;
    std::size_t page_size_;
    std::size_t grain_;
    platform::Prot prot_ = platform::Prot::kReadWriteExecute;
    std::size_t attempts_ = 0;
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_MEMORY_NEAR_ALLOCATOR_H
