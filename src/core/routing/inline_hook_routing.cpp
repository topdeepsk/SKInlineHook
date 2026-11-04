#include "core/routing/inline_hook_routing.h"

#include <cstring>
#include <vector>

#include <skihook/rules_defaults.h>
#include <skihook/status.h>

#include "arch/arch.h"
#include "core/diag/log.h"
#include "core/memory/code_buffer.h"
#include "core/memory/code_patcher.h"
#include "core/memory/code_pool.h"
#include "core/routing/site_ops.h"
#include "core/routing/veneer_cache.h"
#include "internal/status.h"

namespace skihook {
namespace routing {
namespace {

// Safe footprint: below it no function boundary proof is needed.
constexpr std::uint32_t kSafeFootprint = SKIHOOK_DEFAULT_SAFE_FOOTPRINT;

std::uintptr_t Addr(const void* pointer) {
    return reinterpret_cast<std::uintptr_t>(pointer);
}

std::size_t AlignUp(std::size_t value, std::size_t alignment) {
    return (value + alignment - 1) / alignment * alignment;
}

// Head byte reading: the window grows on demand. Never read a whole possibly unmapped page just for a
// few bytes, and let the "function happens to sit at the page end" case read only the bytes it
// really needs.
class HeadReader {
public:
    HeadReader(std::uint64_t base, std::size_t window_max) : base_(base), window_max_(window_max) {}

    // Read only "exactly enough": when the function head sits at the page end, reading one page too
    // many makes the whole probe fail.
    Status Ensure(std::size_t need) {
        if (need <= have_) {
            return Status::kOk;
        }
        if (need > window_max_) {
            return Status::kUnknown;
        }
        if (bytes_.size() < window_max_) {
            bytes_.resize(window_max_);
        }
        const Status status =
            CodePatcher::Shared().Read(reinterpret_cast<void*>(base_ + have_), bytes_.data() + have_, need - have_);
        if (status != Status::kOk) {
            return status;
        }
        have_ = need;
        return Status::kOk;
    }

    std::size_t have() const { return have_; }
    const std::uint8_t* data() const { return bytes_.data(); }

private:
    std::uint64_t base_;
    std::size_t window_max_;
    std::size_t have_ = 0;
    std::vector<std::uint8_t> bytes_;
};

// Decodes one instruction in the current window; when the window is too small, widen once and retry.
// Returns SKIHOOK_OK / SKIHOOK_E_UNSUPPORTED_INSN / the error code corresponding to a read failure.
int DecodeAt(HeadReader& reader, const SiteOps& site, std::uint32_t max_insn_len, std::uint64_t base, std::uint64_t pc,
             DecodedInsn* out) {
    const auto offset = static_cast<std::size_t>(pc - base);
    const Status first = reader.Ensure(offset + 1);
    if (first != Status::kOk) {
        return ToErrorCode(first);
    }
    const DecodeOutcome outcome = site.decode(pc, reader.data() + offset, reader.have() - offset, out);
    if (outcome == DecodeOutcome::kOk) {
        return SKIHOOK_OK;
    }
    if (outcome != DecodeOutcome::kTruncated) {
        return SKIHOOK_E_UNSUPPORTED_INSN;
    }
    const Status grown = reader.Ensure(offset + max_insn_len);
    if (grown != Status::kOk) {
        return ToErrorCode(grown);
    }
    return site.decode(pc, reader.data() + offset, reader.have() - offset, out) == DecodeOutcome::kOk
               ? SKIHOOK_OK
               : SKIHOOK_E_UNSUPPORTED_INSN;
}

// Byte-level boundary proof:
//   (1) linear decoding reaches a terminator whose end address >= T+N -- the covered region lies
//       entirely inside this valid instruction run;
//   (2) when the terminator ends earlier than N, everything from it to T+N must be padding (0xCC /
//       0x90 on x86, nop on arm64) -- that is alignment padding at the function tail and cannot touch
//       another function.
// Anything else (decode failure, no terminator yet when the scan limit is reached) is judged
// "not proven" and never guessed (fail-closed).
// P4 will add real function boundaries from unwind data / symbol tables; this round only has
// byte-level evidence.
bool BoundaryProven(std::uint64_t target, std::uint32_t footprint, const SiteOps& site, std::uint32_t max_insn_len) {
    HeadReader reader(target, site.read_window_max);
    const std::uint64_t region_end = target + footprint;
    const std::uint64_t limit = region_end + site.boundary_scan;

    std::uint64_t pc = target;
    while (pc < limit) {
        DecodedInsn info;
        if (DecodeAt(reader, site, max_insn_len, target, pc, &info) != SKIHOOK_OK) {
            return false;
        }
        const std::uint64_t end = pc + info.length;
        if (!site.is_terminator(info)) {
            pc = end;
            continue;
        }
        if (end >= region_end) {
            return true;
        }
        if (reader.Ensure(static_cast<std::size_t>(region_end - target)) != Status::kOk) {
            return false;
        }
        return site.is_padding(reader.data() + static_cast<std::size_t>(end - target),
                               static_cast<std::size_t>(region_end - end));
    }
    return false;
}

// Footprint N: the smallest instruction boundary starting at T that covers at least min_size bytes.
int ComputeFootprint(std::uint64_t target, std::uint32_t min_size, const SiteOps& site, std::uint32_t max_insn_len,
                     std::vector<DecodedInsn>* infos, std::uint32_t* footprint) {
    HeadReader reader(target, site.read_window_max);
    std::uint64_t pc = target;
    std::uint32_t accumulated = 0;
    // End address of an already opened but not yet finished indivisible execution block (T32 IT):
    // the footprint must cover through the block end, otherwise only half an IT block is left in the
    // trampoline and the instructions inside it lose their condition.
    std::uint64_t group_end = target;
    infos->clear();

    while (accumulated < min_size || pc < group_end) {
        if (infos->size() >= site.max_insn_count) {
            return SKIHOOK_E_TARGET_TOO_SHORT;  // Not even one legal jump fits
        }
        DecodedInsn info;
        const int decoded = DecodeAt(reader, site, max_insn_len, target, pc, &info);
        if (decoded != SKIHOOK_OK) {
            return decoded;
        }
        if (info.kind == InsnKind::kUnsupported) {
            return SKIHOOK_E_UNSUPPORTED_INSN;
        }
        infos->push_back(info);
        if (site.group_span != nullptr && site.max_group_bytes != 0) {
            // Read the whole block in first and only then look at its length, otherwise a block that
            // spans the window would be misjudged as "no block".
            const std::size_t offset = static_cast<std::size_t>(info.pc - target);
            const std::size_t want = offset + site.max_group_bytes;
            const std::size_t need = want < site.read_window_max ? want : site.read_window_max;
            if (reader.Ensure(need) == Status::kOk) {
                const std::uint32_t span =
                    site.group_span(info.pc, reader.data() + offset, reader.have() - offset, info);
                if (span > info.length) {
                    group_end = info.pc + span;
                }
            }
        }
        pc += info.length;
        accumulated += info.length;
    }

    *footprint = accumulated;
    return SKIHOOK_OK;
}

// An N beyond the safe footprint must have a function boundary proof; the atomic-write mode and the
// whole-range write share this rule, so the boundary_policy threshold is kept in one place and the two
// paths cannot reach different conclusions on the same rules.
bool FootprintProven(std::uint64_t target, std::uint32_t footprint, const skihook_rules& rules, const SiteOps& site,
                     std::uint32_t max_insn_len) {
    if (footprint <= kSafeFootprint) {
        return true;
    }
    if (rules.patch.boundary_policy == 0) {
        return true;  // 0: assume a function boundary is allowed
    }
    if (rules.patch.boundary_policy == 2) {
        return false;  // 2: footprints beyond the safe length are forbidden
    }
    return BoundaryProven(target, footprint, site, max_insn_len);
}

// Failure diagnostics: the distance, how many candidate buckets were tried, and why each bucket
// failed. On real devices it was once impossible to tell "the branch range is too small" from "the
// whole address area is occupied"; this log entry is the only evidence that separates the two.
void LogNoVeneer(std::uint64_t target, std::uint64_t replace, const VeneerCache::Result* diag) {
    const std::uint64_t distance = target > replace ? target - replace : replace - target;
    const std::size_t tried = diag != nullptr ? diag->attempts.size() : 0;
    // With logging disabled SKIHOOK_LOGW expands to nothing and the arguments are unreferenced on
    // this path; they are consumed explicitly once here, otherwise MSVC /W4 reports C4100 / C4189
    // (the clang side is covered by -Wno-unused-parameter, so the strictness is the same on both).
    static_cast<void>(distance);
    static_cast<void>(tried);
    SKIHOOK_LOGW(
        "skihook: replace 0x%llx is %llu bytes away from target 0x%llx, beyond the short form range "
        "and no near veneer page is available (tried %llu candidate buckets)",
        static_cast<unsigned long long>(replace), static_cast<unsigned long long>(distance),
        static_cast<unsigned long long>(target), static_cast<unsigned long long>(tried));
    if (diag == nullptr) {
        return;
    }
    for (std::size_t i = 0; i < diag->attempts.size(); ++i) {
        const VeneerCache::Result::Attempt& attempt = diag->attempts[i];
        static_cast<void>(attempt);
        SKIHOOK_LOGW("skihook:   candidate bucket %llu/%llu 0x%llx: %s", static_cast<unsigned long long>(i + 1),
                     static_cast<unsigned long long>(tried), static_cast<unsigned long long>(attempt.bucket),
                     VeneerCache::BucketOutcomeName(attempt.outcome));
    }
}

// Reachability check context: routing only decides "can the site's short form reach this address";
// the instruction encoding is still decided by ArchOps.
struct VeneerReach {
    const ArchOps* ops = nullptr;
    std::uint32_t short_size = 0;
    // Generated block address -> jump target address (ARM32 Thumb needs bit0, see
    // SiteOps::code_address).
    std::uint64_t (*code_address)(std::uint64_t) = nullptr;
};

bool VeneerReachable(const void* context, std::uintptr_t target, std::uintptr_t veneer) {
    const auto* reach = static_cast<const VeneerReach*>(context);
    if (reach == nullptr || reach->ops == nullptr || reach->ops->emit_patch == nullptr) {
        return false;
    }
    const std::uint64_t code = reach->code_address != nullptr ? reach->code_address(veneer) : veneer;
    CodeBuffer probe(32);
    // Probe only the short-form length: a short jump uses no scratch, so the rules are passed as
    // nullptr (unrestricted).
    return reach->ops->emit_patch(static_cast<std::uint64_t>(target), code, nullptr, &probe) &&
           probe.size() == reach->short_size;
}

// Upper bound on the distance for "the site jumps directly to replace": the smaller of the short-jump
// range and rules.veneer_max_distance.
// veneer_max_distance = 0 means no extra tightening.
std::uint64_t DirectDistanceLimit(const ArchOps& ops, const skihook_rules& rules) {
    std::uint64_t limit = ops.branch_range != 0 ? ops.branch_range : ~static_cast<std::uint64_t>(0);
    if (rules.veneer_max_distance != 0 && rules.veneer_max_distance < limit) {
        limit = rules.veneer_max_distance;
    }
    return limit;
}

bool FartherThan(std::uint64_t from, std::uint64_t to, std::uint64_t limit) {
    const std::uint64_t delta = from > to ? from - to : to - from;
    return delta > limit;
}

// Places a "jump to replace" absolute jump near target and returns the veneer block address.
// On failure (no reachable near page anywhere in the whole branch range) it returns E_NO_NEAR_MEMORY,
// and not a single byte of the target page has been modified.
// diag receives the cache layer's per-bucket attempt log for LogNoVeneer to print.
int PlaceVeneer(std::uint64_t target, std::uint64_t replace, const skihook_rules& rules, const SiteOps& site,
                const ArchOps& ops, VeneerCache& veneers, MemBlock* out, VeneerCache::Result* diag) {
    // First ask for the length with "an arbitrary 8-byte aligned address": veneer blocks are 8-byte
    // aligned, so the arm64 16/20 decision matches the real address (20 bytes only appears when the
    // literal cannot land 8-byte aligned, which an 8-aligned block never does).
    CodeBuffer probe(32);
    if (!site.emit_absolute_jump(0, replace, rules.veneer, &probe)) {
        return SKIHOOK_E_NO_VALID_FORM;
    }
    const std::size_t size = probe.size();

    const bool fresh = (rules.feature_mask & SKIHOOK_FEAT_VENEER_FRESH) != 0;
    VeneerReach reach;
    reach.ops = &ops;
    reach.short_size = site.form_short;
    reach.code_address = site.code_address;
    VeneerCache::Result allocated;
    const Status acquired = veneers.Acquire(static_cast<std::uintptr_t>(target), static_cast<std::uintptr_t>(replace),
                                            size, fresh, rules.probe_attempts, &VeneerReachable, &reach, &allocated);
    if (diag != nullptr) {
        *diag = allocated;
    }
    if (acquired != Status::kOk) {
        return ToErrorCode(acquired);  // kNoSpace -> E_NO_NEAR_MEMORY
    }

    CodeBuffer body(32);
    if (!site.emit_absolute_jump(allocated.block.addr, replace, rules.veneer, &body) || body.size() != size) {
        return SKIHOOK_E_NO_VALID_FORM;
    }
    // Rewrite the bytes even on a cache hit: the contents are necessarily identical (same key, same
    // replace), the cost is just two protection syscalls, and it buys the simple invariant "the page
    // contents always match the registry".
    const Status written =
        CodePatcher::Shared().Write(reinterpret_cast<void*>(allocated.block.addr), body.data(), body.size(), nullptr);
    if (written != Status::kOk) {
        return ToErrorCode(written);
    }
    *out = allocated.block;
    return SKIHOOK_OK;
}

}  // namespace

int Plan(void* target, void* replace, const skihook_rules& rules, CodePool& pool, VeneerCache* veneers, SitePlan* out,
         PlanMode mode) {
    if (target == nullptr || replace == nullptr || out == nullptr) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }
    *out = SitePlan{};

    const ArchOps* ops = GetArchOps();
    const SiteOps* site = GetSiteOps();
    if (ops == nullptr || site == nullptr) {
        return SKIHOOK_E_UNSUPPORTED;
    }
    const std::uint64_t t = Addr(target);
    const std::uint64_t f = Addr(replace);

    // ---- (1) Patch form: use the short form within range, fall back to the long form only when out
    // of range ----
    CodeBuffer form(32);
    if (!ops->emit_patch(t, f, &rules.patch, &form)) {
        return SKIHOOK_E_NO_VALID_FORM;
    }
    std::uint32_t form_size = static_cast<std::uint32_t>(form.size());
    if (form_size != site->form_short && form_size != site->form_long) {
        return SKIHOOK_E_NO_VALID_FORM;  // The form length is not in the form table, so the assembly
                                         // must be wrong
    }

    // ---- (1b) Three-tier order: a far target is first relayed through a near-page veneer, and the
    // site still uses the short form ----
    // This way N and the boundary proof both follow the short form (4 / 5 bytes) and are not affected
    // by the wide footprint of the long form.
    bool used_veneer = false;
    // State of tier 3 (long-form direct jump): set when only the long form is left for the site and no
    // veneer could be obtained either.
    // On failure "the veneer is unavailable too" must be printed as well, so the diagnostic result is
    // kept outside (see (2) and (3)).
    bool landing_long = false;
    bool veneer_diag_valid = false;
    VeneerCache::Result veneer_diag;
    if (form_size != site->form_short || FartherThan(t, f, DirectDistanceLimit(*ops, rules))) {
        // When the veneer capability is off keep the P3 error code ("form unavailable"); only when it
        // is on but no near page can be obtained is it "no near address".
        const bool veneer_enabled = veneers != nullptr && (rules.feature_mask & SKIHOOK_FEAT_VENEER) != 0;
        int veneer_status = veneer_enabled ? SKIHOOK_E_NO_NEAR_MEMORY : SKIHOOK_E_NO_VALID_FORM;
        MemBlock veneer;
        if (veneer_enabled) {
            veneer_status = PlaceVeneer(t, f, rules, *site, *ops, *veneers, &veneer, &veneer_diag);
        }
        if (veneer_status == SKIHOOK_OK) {
            // The site jumps into a block generated by this library: its execution state is the same as
            // the site's, so on ARM32 Thumb the bit0-carrying form must be used.
            const std::uint64_t veneer_code =
                site->code_address != nullptr ? site->code_address(veneer.addr) : veneer.addr;
            CodeBuffer via(32);
            if (!ops->emit_patch(t, veneer_code, &rules.patch, &via) || via.size() != site->form_short) {
                // Safety net: the cache layer already filtered by the same criterion, so reaching this
                // point means the two paths disagree; fail honestly.
                return SKIHOOK_E_NO_NEAR_MEMORY;
            }
            form.Reset();
            if (!form.Append(via.data(), via.size())) {
                return SKIHOOK_E_NO_VALID_FORM;
            }
            form_size = static_cast<std::uint32_t>(via.size());
            used_veneer = true;
        } else if (form_size != site->form_short) {
            // The site could only reach the target via the long form to begin with. After tier 2 (veneer)
            // failed, tier 3 is attempted in the three-tier order: keep the long form already generated
            // in (1) and let (2)(3)(4) take over with the same footprint / padding / atomic-write /
            // transaction path.
            //  - Only effective for kHook: the semantics of instrument is "any instruction boundary,
            //    minimal N", so the footprint must not be widened;
            //  - when the rule turns it off, the behaviour is exactly as before the three-tier order
            //    (fail honestly, zero writes).
            if (mode != PlanMode::kHook || rules.patch.allow_long_landing == 0) {
                LogNoVeneer(t, f, veneer_enabled ? &veneer_diag : nullptr);
                return veneer_status;
            }
            landing_long = true;
            veneer_diag_valid = veneer_enabled;
        }
        // Otherwise: the short form could reach it anyway, the rules just tightened the "direct jump
        // allowed" distance -- so the failure degrades to a direct short jump.
    }

    // ---- (2) Footprint N: compute N first, then emit the trampoline ----
    //
    // Atomic-write mode: squeezing the whole patch into one aligned store removes the tear window of a
    // "5-byte whole-range write". The x64 short form is a 5-byte E9 rel32, so 3 NOPs are appended to
    // make it 8 bytes when the site is aligned to atomic_width. Three preconditions: T is aligned to
    // atomic_width, the short form within range is used, and an instruction boundary accumulating from
    // T to **exactly** atomic_width exists with a boundary proof for that window.
    // If any one of them does not hold, fall back to the current behaviour: N = sizeof(form),
    // atomic = false, byte-for-byte identical to before.
    std::vector<DecodedInsn> infos;
    std::uint32_t footprint = 0;
    bool atomic = false;
    // The footprint cap given by the caller applies to the atomic-write widening **first**: widening is a
    // concurrency hardening that is done "when there is a chance", not a semantic requirement; forcing
    // it to 8 bytes would make an install that "allows 5 bytes" fail outright, which puts the cart
    // before the horse.
    // So the widening itself must fit under the cap too; if it does not, fall back to the unwidened N.
    const std::uint32_t byte_cap = rules.patch.max_bytes;
    const bool cap_allows_atomic = byte_cap == 0 || (site->atomic_width != 0 && site->atomic_width <= byte_cap);
    // instrument does not take part in the atomic-write widening: it must squeeze N to the "minimal
    // footprint", and widening always covers extra instructions.
    if (mode == PlanMode::kHook && site->atomic_width != 0 && form_size == site->form_short &&
        rules.patch.allow_padding != 0 && t % site->atomic_width == 0 && cap_allows_atomic) {
        std::vector<DecodedInsn> atomic_infos;
        std::uint32_t atomic_footprint = 0;
        const int computed_atomic =
            ComputeFootprint(t, site->atomic_width, *site, ops->max_insn_len, &atomic_infos, &atomic_footprint);
        // The boundary must fall exactly on T + atomic_width: anywhere further means an instruction
        // would be cut in half by the 8-byte window.
        if (computed_atomic == SKIHOOK_OK && atomic_footprint == site->atomic_width &&
            FootprintProven(t, site->atomic_width, rules, *site, ops->max_insn_len)) {
            infos = std::move(atomic_infos);
            footprint = atomic_footprint;
            atomic = true;
        }
    }

    if (!atomic) {
        const int computed = ComputeFootprint(t, form_size, *site, ops->max_insn_len, &infos, &footprint);
        if (computed != SKIHOOK_OK) {
            if (landing_long) {
                // Even tier 3 cannot compute a footprint (the function is shorter than the long form):
                // the error code is already the more specific E_TARGET_TOO_SHORT, so only the "veneer
                // unavailable too" state is added here.
                LogNoVeneer(t, f, veneer_diag_valid ? &veneer_diag : nullptr);
            }
            return computed;
        }
    }

    // ---- (3) Safe footprint and boundary proof ----
    // By the time we get here the site form is usually the short form; it is the long form only when
    // "tier 2 veneer failed and tier 3 is allowed", in which case the footprint is computed from the
    // long form's byte count (N is wider and must pass the boundary proof itself).
    //
    // instrument is the exception: the target may be any instruction boundary (the middle of a
    // function, a code block belonging to no function), where the function boundary proof necessarily
    // fails, and "the covered range has no external entry point" can only be guaranteed by the caller.
    // So the proof is skipped here, but the same footprint computation still runs and N is still the
    // **minimal** instruction boundary length.
    if (mode == PlanMode::kHook && !FootprintProven(t, footprint, rules, *site, ops->max_insn_len)) {
        if (landing_long) {
            LogNoVeneer(t, f, veneer_diag_valid ? &veneer_diag : nullptr);
        }
        return SKIHOOK_E_TARGET_TOO_SHORT;
    }

    // ---- (3b) Footprint cap ----
    // The cap applies to the **final** N: when the form itself is short enough but the instruction
    // boundary pushes N past the cap, it is rejected as well.
    // It shares E_TARGET_TOO_SHORT with boundary_policy -- both mean "this place cannot hold the patch
    // you asked for".
    if (byte_cap != 0 && footprint > byte_cap) {
        if (landing_long) {
            LogNoVeneer(t, f, veneer_diag_valid ? &veneer_diag : nullptr);
        }
        return SKIHOOK_E_TARGET_TOO_SHORT;
    }

    // ---- (4) Patch bytes = form + original bytes padded up to N ----
    //
    // The padding uses the **site's original bytes**, not NOP. The reason is not aesthetics but
    // concurrency correctness: the patch window may be wider than the form (the x64 atomic write
    // stretches the 5-byte E9 to 8 bytes), so the tail of the window often lands after the terminator.
    // Another thread may be sitting exactly on an **original instruction boundary** inside the window
    // (most often the start of the terminator), and it must be able to finish executing that original
    // instruction: "a call that already entered the function keeps running the old code".
    // Padding with NOP would let it run past the terminator and slide into the INT3 padding at the
    // function tail -- measured on x64 that is STATUS_BREAKPOINT, crashing at T+N. The original bytes
    // at the window tail are **dead bytes** (the new stream has already jumped away at T), so copying
    // them has zero effect on the patch semantics, yet it makes what a thread parked there sees
    // byte-identical to before patching.
    if (footprint > kMaxPatchBytes) {
        return SKIHOOK_E_NO_VALID_FORM;
    }
    std::uint8_t patch[kMaxPatchBytes] = {};
    std::memcpy(patch, form.data(), form_size);
    if (footprint > form_size) {
        if (rules.patch.allow_padding == 0) {
            return SKIHOOK_E_NO_VALID_FORM;  // With padding disabled, N must equal the footprint exactly
        }
        const Status tail =
            CodePatcher::Shared().Read(reinterpret_cast<void*>(static_cast<std::uintptr_t>(t + form_size)),
                                       patch + form_size, footprint - form_size);
        if (tail != Status::kOk) {
            return ToErrorCode(tail);  // If the original bytes cannot be read, do not write: never
                                       // patch someone else's code with guessed padding
        }
    }

    // ---- (5) Trampoline block: upper bound = landing pad + max bytes per instruction + longest tail
    // jump form ----
    const std::size_t reserve = AlignUp(
        static_cast<std::size_t>(site->landing_pad_bytes) + infos.size() * site->max_out_per_insn + site->tail_jump_max,
        CodePool::kBlockAlign);
    MemBlock block;
    const Status acquired = pool.Acquire(reserve, &block);
    if (acquired != Status::kOk) {
        return ToErrorCode(acquired);
    }

    // ---- (6) Trampoline bytes: the landing pad comes first and is not counted into any
    // instruction's out_size ----
    CodeBuffer trampoline(reserve);
    const int emitted =
        site->emit_trampoline(infos.data(), infos.size(), t + footprint, block.addr, rules, &trampoline);
    if (emitted != SKIHOOK_OK) {
        pool.Retire(block);
        return emitted;
    }
    const std::size_t trampoline_size = trampoline.size();
    if (trampoline_size > block.size) {
        pool.Retire(block);
        return SKIHOOK_E_NO_VALID_FORM;  // The upper bound was computed wrong, which means the
                                         // constraint was violated
    }

    const Status written =
        CodePatcher::Shared().Write(reinterpret_cast<void*>(block.addr), trampoline.data(), trampoline.size(), nullptr);
    if (written != Status::kOk) {
        pool.Retire(block);
        return ToErrorCode(written);
    }

    out->patch_size = footprint;
    out->atomic = atomic;
    out->used_veneer = used_veneer;
    std::memcpy(out->patch, patch, footprint);
    out->trampoline = block;
    out->trampoline_size = static_cast<std::uint32_t>(trampoline_size);
    // The instructions inside the trampoline are encoded in the same state as the site: an ARM32 Thumb
    // entry must carry bit0, otherwise the caller's BLX lands in ARM state.
    out->trampoline_entry = site->code_address != nullptr ? site->code_address(block.addr) : block.addr;
    return SKIHOOK_OK;
}

}  // namespace routing
}  // namespace skihook
