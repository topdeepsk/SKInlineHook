// Veneer cache: when a site cannot reach replace, place an absolute jump in a page near the target.
//
// The dedup key is "the address bucket the veneer actually lives in, replace": a bucket is at least
// half the short-jump range wide (arm64 128MB, x86/x64 2GB), so several sites in the same bucket
// pointing at the same replace share one veneer instead of consuming a block on every install; the key
// is "which bucket the block actually falls in" rather than "which bucket the target is in", otherwise
// the same replace would occupy a page in each neighbouring bucket.
//
// The search range is the **whole reachable window**, not one bucket: every bucket within range R
// (ArchOps::branch_range) of the site t is a candidate, tried in order of "bucket centre closest to t".
// On real devices the library mapping area of an app often fills a whole 128MB bucket, and looking only
// at the single bucket containing t would misreport "the neighbouring bucket clearly has free pages" as
// E_NO_NEAR_MEMORY.
//
// The lifetime matches the trampoline blocks: once allocated a block never returns to the free list and
// uninstall does not reclaim it either -- another thread may just have its PC inside it; only
// unhook_all(RELEASE_MEMORY) goes through ReleaseAll and returns the whole pages to the OS.
// Reuse only happens on space that was never allocated, which does not conflict with the retirement
// semantics.
#ifndef SKIHOOK_CORE_ROUTING_VENEER_CACHE_H
#define SKIHOOK_CORE_ROUTING_VENEER_CACHE_H

#include <cstddef>
#include <cstdint>
#include <map>
#include <utility>
#include <vector>

#include "core/memory/maps_parser.h"
#include "core/memory/mem_block.h"
#include "core/memory/veneer_arena.h"
#include "internal/status.h"
#include "platform/platform.h"

namespace skihook {
namespace routing {

class VeneerCache {
public:
    // Result of trying one candidate bucket.
    enum class BucketOutcome : std::uint8_t {
        kUsed,         // A block was obtained in this bucket (new or reused)
        kNoSpace,      // No usable page in the bucket
        kTooSmall,     // The bucket already has a block for the same replace, but it does not fit this
                       // request
        kUnreachable,  // The block is in the bucket, but the site's short form cannot reach it
        kInvalid,      // Parameter or backend unavailable (not "no near address")
    };

    static const char* BucketOutcomeName(BucketOutcome outcome) {
        switch (outcome) {
            case BucketOutcome::kUsed:
                return "placed";
            case BucketOutcome::kNoSpace:
                return "no free block in bucket";
            case BucketOutcome::kTooSmall:
                return "no block large enough for this replace";
            case BucketOutcome::kUnreachable:
                return "block out of reach";
            case BucketOutcome::kInvalid:
                return "invalid backend configuration";
        }
        return "unknown";
    }

    struct Result {
        struct Attempt {
            std::uintptr_t bucket = 0;
            BucketOutcome outcome = BucketOutcome::kNoSpace;
        };

        MemBlock block{};
        bool reused = false;            // true: the dedup table hit; no new page and no new block carved
        std::vector<Attempt> attempts;  // In attempt order; on success the last entry is kUsed
    };

    // Reachability check: the routing layer uses emit_patch to decide "can the site jump to this
    // veneer with the short form".
    // The cache layer knows nothing about instruction encoding and only takes a function pointer plus an
    // opaque context, so there is zero architecture branching here.
    using ReachFn = bool (*)(const void* context, std::uintptr_t target, std::uintptr_t veneer);

    // bucket_span is the bucket width (also the width of VeneerArena's per-bucket search window);
    // search_span is the site range R, where 0 means the same as the bucket width. An empty maps means
    // that search probes blindly.
    VeneerCache(const platform::MemoryBackend& backend, std::size_t bucket_span, std::size_t search_span = 0,
                const std::vector<MapsRange>* maps = nullptr);

    // Walks all buckets intersecting [target - R, target + R] in order of "bucket centre closest to
    // target":
    // on a hit of "(bucket the veneer lives in, replace)" that is also reachable, the existing block is
    // returned directly; otherwise a new block is carved in that bucket and its reachability is measured
    // once with reachable, and if it is out of reach the block is retired and the next candidate bucket
    // is tried.
    // kNoSpace is returned only after every candidate bucket failed (the upper layer maps that to
    // E_NO_NEAR_MEMORY); no block is registered in that case.
    Status Acquire(std::uintptr_t target, std::uintptr_t replace, std::size_t size, bool fresh,
                   std::size_t probe_attempts, ReachFn reachable, const void* reach_context, Result* out);

    Status ReleaseAll();  // The only active reclaim path: unhook_all(RELEASE_MEMORY)

    std::size_t VeneerCount() const { return entries_.size(); }
    std::size_t PageCount() const { return arena_.PageCount(); }
    std::size_t SearchCount() const { return arena_.SearchCount(); }
    std::size_t BucketSpan() const { return bucket_span_; }
    std::size_t SearchSpan() const { return search_span_; }

    // Upper bound on the number of candidate buckets: keeps the enumeration bounded when the bucket
    // width is far smaller than the range. When the range and the bucket width are of the same order
    // there are only 3.
    static constexpr std::size_t kMaxCandidateBuckets = 64;

private:
    std::uintptr_t BucketOf(std::uintptr_t address) const;
    std::uintptr_t BucketCenter(std::uintptr_t bucket) const;
    std::vector<std::uintptr_t> CandidateBuckets(std::uintptr_t target) const;

    VeneerArena arena_;
    std::size_t bucket_span_ = 0;
    std::size_t search_span_ = 0;  // Site range R; 0 has been folded into bucket_span_
    std::map<std::pair<std::uintptr_t, std::uintptr_t>, MemBlock> entries_;
};

}  // namespace routing
}  // namespace skihook

#endif  // SKIHOOK_CORE_ROUTING_VENEER_CACHE_H
