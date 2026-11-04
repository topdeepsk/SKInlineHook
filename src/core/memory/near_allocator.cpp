#include "core/memory/near_allocator.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace skihook {

namespace {

constexpr std::uintptr_t kMaxAddress = std::numeric_limits<std::uintptr_t>::max();

std::uintptr_t AlignUp(std::uintptr_t value, std::size_t alignment) {
    if (alignment == 0) {
        return value;
    }
    const std::uintptr_t mask = static_cast<std::uintptr_t>(alignment) - 1;
    const std::uintptr_t rounded = (value + mask) & ~mask;
    return rounded < value ? kMaxAddress : rounded;  // Overflow: clamp to the top, so the later
                                                     // range checks fail
}

std::uintptr_t AlignDown(std::uintptr_t value, std::size_t alignment) {
    if (alignment == 0) {
        return value;
    }
    return value & ~(static_cast<std::uintptr_t>(alignment) - 1);
}

}  // namespace

NearAllocator::NearAllocator(const platform::MemoryBackend& backend, std::size_t span, std::size_t probe_attempts,
                             const std::vector<MapsRange>* maps)
    : backend_(backend),
      span_(span),
      probe_attempts_(probe_attempts),
      maps_(maps),
      page_size_(backend.page_size != nullptr ? backend.page_size() : 0),
      grain_(backend.grain != nullptr ? backend.grain() : 0) {
    if (grain_ == 0) {
        grain_ = page_size_;
    }
}

Status NearAllocator::TryReserve(std::uintptr_t addr, std::size_t size, MemBlock* out) {
    ++attempts_;
    void* reserved = nullptr;
    const Status status = backend_.reserve_at(addr, size, prot_, &reserved);
    if (status != Status::kOk) {
        return status;
    }
    // If the returned address differs from the requested one, the backend treated it as a hint
    // (MAP_FIXED semantics) and the block must be rejected.
    if (reserved == nullptr || reinterpret_cast<std::uintptr_t>(reserved) != addr) {
        if (reserved != nullptr) {
            backend_.release(reserved, size);
        }
        return Status::kNoSpace;
    }

    MemBlock block;
    block.addr = addr;
    block.size = size;
    block.prot = prot_;
    block.exec = platform::HasProt(prot_, platform::Prot::kExecute);
    block.is_near = true;
    block.owned = true;
    *out = block;
    return Status::kOk;
}

Status NearAllocator::Reserve(std::uintptr_t anchor, std::size_t size, MemBlock* out) {
    if (out == nullptr || page_size_ == 0 || grain_ == 0 || span_ == 0) {
        return Status::kInvalid;
    }
    *out = MemBlock{};

    const std::uintptr_t rounded = AlignUp(size, page_size_);
    if (rounded == 0 || rounded > span_) {
        return Status::kNoSpace;  // Does not fit in the window
    }

    const std::uintptr_t half = static_cast<std::uintptr_t>(span_ / 2);
    const std::uintptr_t lo = anchor > half ? anchor - half : 0;
    const std::uintptr_t hi = span_ - half > kMaxAddress - anchor ? kMaxAddress : anchor + (span_ - half);
    if (hi <= lo) {
        return Status::kNoSpace;
    }

    const std::uintptr_t begin = AlignUp(lo, grain_);
    const std::uintptr_t end = AlignDown(hi, grain_);
    if (end <= begin || end - begin < rounded) {
        return Status::kNoSpace;
    }

    return maps_ != nullptr ? ProbeHoles(begin, end, rounded, out) : ProbeFromTop(begin, end, rounded, out);
}

// Blind probing: step downwards from the end of the window by grain.
// The candidate address must first be aligned to the allocation granularity: Windows'
// VirtualAlloc only accepts 64KB-aligned base addresses, so using hi - size directly would always
// land off a granularity boundary and make the whole probing round return kNoSpace.
Status NearAllocator::ProbeFromTop(std::uintptr_t lo, std::uintptr_t hi, std::size_t size, MemBlock* out) {
    if (hi < size) {
        return Status::kNoSpace;
    }
    std::uintptr_t addr = AlignDown(hi - size, grain_);
    while (attempts_ < probe_attempts_) {
        if (addr < lo || addr > hi || hi - addr < size) {
            break;
        }
        const Status status = TryReserve(addr, size, out);
        if (status == Status::kOk) {
            return Status::kOk;
        }
        if (status != Status::kNoSpace) {
            return status;
        }
        if (addr <= lo || addr - lo < grain_) {
            break;
        }
        addr -= grain_;
    }
    return Status::kNoSpace;
}

// With maps: enumerate the holes inside the window and only reserve_at those.
// Here probe_attempts is a **hole budget** (how many holes may be examined at most), which is a
// different thing from the blind-probe call budget: a hole is the kernel telling us "this range is
// really unmapped", and each hole only tries its first aligned candidate (ProbeHole), so the cost
// is independent of the window width and the window can be widened to the whole branch range.
Status NearAllocator::ProbeHoles(std::uintptr_t lo, std::uintptr_t hi, std::size_t size, MemBlock* out) {
    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> mapped;
    mapped.reserve(maps_->size());
    for (const MapsRange& range : *maps_) {
        const std::uintptr_t begin = std::max(range.begin, lo);
        const std::uintptr_t end = std::min(range.end, hi);
        if (begin < end) {
            mapped.push_back(std::make_pair(begin, end));
        }
    }
    std::sort(mapped.begin(), mapped.end());

    Status result = Status::kNoSpace;
    std::size_t holes = 0;
    // Returning false means "no need to look at the remaining holes" (success / fatal error /
    // budget exhausted).
    const auto probe_gap = [&](std::uintptr_t begin, std::uintptr_t end) {
        const std::uintptr_t start = AlignUp(begin, grain_);
        if (start > end || end - start < size) {
            return true;  // A gap that is too small does not count as a hole attempt and does not
                          // consume budget
        }
        if (holes >= probe_attempts_) {
            return false;
        }
        ++holes;
        result = ProbeHole(begin, end, size, out);
        return result == Status::kNoSpace;
    };

    std::uintptr_t cursor = lo;
    for (const auto& entry : mapped) {
        if (entry.first > cursor) {
            if (!probe_gap(cursor, entry.first)) {
                return result;
            }
        }
        cursor = std::max(cursor, entry.second);
    }
    if (cursor < hi) {
        if (!probe_gap(cursor, hi)) {
            return result;
        }
    }
    return Status::kNoSpace;
}

// maps already guarantees the whole range is free: only the first aligned candidate is tried.
// If the candidate is taken anyway (stale snapshot / concurrent claim), the caller moves on to the
// next hole instead of brute-force scanning by grain here: brute force would waste the premise
// that "maps is trustworthy" and would tie the cost back to the window width.
Status NearAllocator::ProbeHole(std::uintptr_t begin, std::uintptr_t end, std::size_t size, MemBlock* out) {
    const std::uintptr_t addr = AlignUp(begin, grain_);
    if (addr > end || end - addr < size) {
        return Status::kNoSpace;
    }
    return TryReserve(addr, size, out);
}

}  // namespace skihook
