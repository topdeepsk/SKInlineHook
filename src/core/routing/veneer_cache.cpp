#include "core/routing/veneer_cache.h"

#include <algorithm>
#include <limits>

namespace skihook {
namespace routing {
namespace {

constexpr std::uintptr_t kMaxAddress = std::numeric_limits<std::uintptr_t>::max();

// Distance from the bucket centre to target: candidate buckets are tried in ascending order of it.
std::uint64_t CenterDistance(std::uintptr_t bucket, std::size_t span, std::uintptr_t target) {
    const std::uint64_t center = static_cast<std::uint64_t>(bucket) + static_cast<std::uint64_t>(span / 2);
    const std::uint64_t point = static_cast<std::uint64_t>(target);
    return center > point ? center - point : point - center;
}

}  // namespace

VeneerCache::VeneerCache(const platform::MemoryBackend& backend, std::size_t bucket_span, std::size_t search_span,
                         const std::vector<MapsRange>* maps)
    : arena_(backend, bucket_span, maps),
      bucket_span_(bucket_span),
      search_span_(search_span != 0 ? search_span : bucket_span) {}

std::uintptr_t VeneerCache::BucketOf(std::uintptr_t address) const {
    if (bucket_span_ == 0) {
        return 0;
    }
    return address - address % bucket_span_;
}

std::uintptr_t VeneerCache::BucketCenter(std::uintptr_t bucket) const {
    const std::uintptr_t half = static_cast<std::uintptr_t>(bucket_span_ / 2);
    return bucket > kMaxAddress - half ? kMaxAddress - half : bucket + half;
}

// All buckets intersecting [target - R, target + R], in ascending order of the distance from the bucket
// centre to target.
// When R and the bucket width are of the same order (arm64 128MB / 128MB, x64 2GB / 2GB) there are 2~3.
// The enumeration starts from "the bucket containing the target" and expands to both sides: when the
// target sits near the bottom of the address space only half of the window exists, and counting upwards
// from lo would waste every candidate on invalid buckets.
std::vector<std::uintptr_t> VeneerCache::CandidateBuckets(std::uintptr_t target) const {
    const std::uintptr_t span = static_cast<std::uintptr_t>(bucket_span_);
    const std::uintptr_t radius = static_cast<std::uintptr_t>(search_span_);
    const std::uintptr_t lo = target > radius ? target - radius : 0;
    const std::uintptr_t hi = radius > kMaxAddress - target ? kMaxAddress : target + radius;
    const std::uintptr_t origin = BucketOf(target);

    const auto intersects = [span, lo, hi](std::uintptr_t bucket) {
        const std::uintptr_t end = bucket > kMaxAddress - span ? kMaxAddress : bucket + span;
        return bucket < hi && end > lo;
    };

    std::vector<std::uintptr_t> buckets;
    const std::uintptr_t steps = radius / span + 1;  // Including itself, at most how many hops
    for (std::uintptr_t step = 0; step <= steps && buckets.size() < kMaxCandidateBuckets; ++step) {
        if (step != 0 && step > kMaxAddress / span) {
            break;  // Step overflow: no candidate is possible in this direction any more
        }
        const std::uintptr_t delta = step * span;
        if (delta <= origin && intersects(origin - delta)) {
            buckets.push_back(origin - delta);
        }
        if (step != 0 && delta <= kMaxAddress - origin && intersects(origin + delta)) {
            buckets.push_back(origin + delta);
        }
        if (buckets.size() >= kMaxCandidateBuckets) {
            break;
        }
    }

    std::stable_sort(buckets.begin(), buckets.end(), [this, target](std::uintptr_t lhs, std::uintptr_t rhs) {
        return CenterDistance(lhs, bucket_span_, target) < CenterDistance(rhs, bucket_span_, target);
    });
    return buckets;
}

Status VeneerCache::Acquire(std::uintptr_t target, std::uintptr_t replace, std::size_t size, bool fresh,
                            std::size_t probe_attempts, ReachFn reachable, const void* reach_context, Result* out) {
    if (out == nullptr || size == 0 || bucket_span_ == 0) {
        return Status::kInvalid;
    }
    *out = Result{};

    for (const std::uintptr_t bucket : CandidateBuckets(target)) {
        Result::Attempt attempt;
        attempt.bucket = bucket;

        // 1. Dedup: the key is "bucket the veneer actually lives in, replace". The same key implies the
        //    same absolute jump, so the bytes are necessarily identical.
        const auto found = entries_.find(std::make_pair(bucket, replace));
        if (found != entries_.end()) {
            if (found->second.size < size) {
                attempt.outcome = BucketOutcome::kTooSmall;
                out->attempts.push_back(attempt);
                continue;
            }
            // A reused block must be measured as well: in the same bucket, a distant site may still not
            // reach it.
            if (reachable != nullptr && !reachable(reach_context, target, found->second.addr)) {
                attempt.outcome = BucketOutcome::kUnreachable;
                out->attempts.push_back(attempt);
                continue;
            }
            attempt.outcome = BucketOutcome::kUsed;
            out->attempts.push_back(attempt);
            out->block = found->second;
            out->reused = true;
            return Status::kOk;
        }

        // 2. New block: anchor on that bucket's centre so VeneerArena's search window lands exactly in
        //    this bucket (the in-bucket logic is unchanged).
        //    Blocks are 8-byte aligned (both the A64 .quad and the x64 .quad require 8-byte alignment).
        MemBlock block;
        const Status status = arena_.Acquire(BucketCenter(bucket), size, fresh, probe_attempts, &block);
        if (status == Status::kInvalid) {
            attempt.outcome = BucketOutcome::kInvalid;
            out->attempts.push_back(attempt);
            return status;  // Parameter / backend configuration error, not "no near address"
        }
        if (status != Status::kOk) {
            attempt.outcome = BucketOutcome::kNoSpace;
            out->attempts.push_back(attempt);
            continue;
        }

        // 3. Measure reachability after placement: if it is out of reach, retire this block (it never
        //    returns to the free list) and move on to the next candidate bucket, with the target page
        //    still modified by zero bytes.
        if (reachable != nullptr && !reachable(reach_context, target, block.addr)) {
            arena_.Retire(block);
            attempt.outcome = BucketOutcome::kUnreachable;
            out->attempts.push_back(attempt);
            continue;
        }

        entries_[std::make_pair(BucketOf(block.addr), replace)] = block;
        attempt.outcome = BucketOutcome::kUsed;
        out->attempts.push_back(attempt);
        out->block = block;
        return Status::kOk;
    }
    return Status::kNoSpace;
}

Status VeneerCache::ReleaseAll() {
    entries_.clear();
    return arena_.ReleaseAll();
}

}  // namespace routing
}  // namespace skihook
