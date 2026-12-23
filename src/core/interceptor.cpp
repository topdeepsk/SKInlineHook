#include "core/interceptor.h"

#include <cstring>
#include <utility>
#include <vector>
#if defined(_MSC_VER)
#include <intrin.h>
#endif

#include <skihook/hook.h>
#include <skihook/rules_defaults.h>
#include <skihook/status.h>

#include "arch/arch.h"
#include "core/diag/log.h"
#include "core/instrument/instrument.h"
#include "core/memory/code_buffer.h"
#include "core/memory/code_patcher.h"
#include "core/memory/code_pool.h"
#include "core/memory/pool_window.h"
#include "core/memory/self_maps.h"
#include "core/routing/inline_hook_routing.h"
#include "core/routing/site_ops.h"
#include "core/routing/veneer_cache.h"
#include "core/rules_store.h"
#include "internal/status.h"

namespace skihook {
namespace {

inline void StoreTrampolineRelease(void** slot, void* value) {
    if (slot == nullptr) {
        return;
    }
#if defined(_MSC_VER)
    _InterlockedExchangePointer(slot, value);
#else
    __atomic_store_n(slot, value, __ATOMIC_RELEASE);
#endif
}

#if defined(SKIHOOK_INSTRUMENT_ENABLED)
// Bytes reserved for the bridge block. The longest variant of the four architectures (x64: 16 sets
// of xmm save/restore + 32 general-purpose register slots) is about 700 bytes, so 1KB is enough; if
// emit exceeds the reservation, the install fails honestly instead of corrupting the neighbouring
// block.
constexpr std::size_t kBridgeReserve = 1024;
#endif

// Transaction step 1: write the patch into the target's head. Hooks and instrumentation share one
// write semantics (the atomic mode and the fallback rule are exactly the same), and on failure not a
// single byte is left behind in the target (guaranteed by CodePatcher).
Status WriteSite(void* site, const routing::SitePlan& plan, std::vector<std::uint8_t>* backup, bool* atomic) {
    if (*atomic) {
        if (plan.patch_size != kAtomicWriteBytes) {
            return Status::kUnknown;  // Plan and write mode disagree (should not happen)
        }
        std::uint64_t value = 0;
        std::memcpy(&value, plan.patch, kAtomicWriteBytes);
        const Status written = CodePatcher::Shared().WriteAtomic8(site, value, backup->data());
        if (written != Status::kInvalid) {
            return written;
        }
        // The site is not aligned (crosses pages / unaligned): already excluded during planning, so
        // this is just one honest fallback that does not turn "could not write atomically" into an
        // install failure.
        SKIHOOK_LOGW(
            "skihook: site 0x%llx cannot be patched atomically (unaligned or spans pages), "
            "falling back to a whole-range write",
            static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(site)));
        *atomic = false;
    }
    return CodePatcher::Shared().Write(site, plan.patch, plan.patch_size, backup->data());
}

}  // namespace

Interceptor& Interceptor::Shared() {
    static Interceptor instance;
    return instance;
}

Interceptor::~Interceptor() = default;

Interceptor::MemoryStats Interceptor::Stats() const {
    MemoryStats stats;
    if (pool_ != nullptr) {
        stats.pages = pool_->PageCount();
        stats.retired = pool_->RetiredCount();
    }
    return stats;
}

CodePool* Interceptor::EnsurePool(std::uintptr_t anchor, const skihook_rules& rules, const ArchOps* ops) {
    if (pool_ != nullptr) {
        return pool_.get();
    }
    const platform::MemoryBackend& backend = platform::DefaultBackend();
    const std::size_t page_size = backend.page_size != nullptr ? backend.page_size() : 0;
    if (page_size == 0) {
        return nullptr;
    }
    // Pool pages are reserved by **allocation granularity** rather than by page size: the near
    // allocator probes "top of window - reserved size", and Windows' reserve_at requires an address
    // that is a multiple of the allocation granularity, so using the page size would never hit.
    // Blocks are still carved by the requested size (CodePool block alignment is unrelated to the
    // page size).
    const std::size_t grain = backend.grain != nullptr ? backend.grain() : 0;
    const std::size_t unit = grain > page_size ? grain : page_size;

    // Trampolines are allocated close to the target: the tail jump back can then keep using the
    // short form, and only when there is really no page nearby does the three-tier order fall back
    // to a long-form direct jump.
    // Both the window width and the meaning of probe_attempts are decided by "are there maps this
    // time":
    //   with maps: window **width** = 2 x branch range (arm64 128MB -> 256MB, x64 2GB -> 4GB, the
    //              effective radius equals the branch range), probe_attempts = how many holes may be
    //              tried at most;
    //   without maps: window = min(16MB, probe_attempts x granularity), probe_attempts = how many
    //                 blind probes at most.
    // The blind-probe window must not grow with the branch range -- POSIX granularity is 4KB, so
    // 128MB would mean 32768 system calls.
    const std::vector<MapsRange> maps = ReadSelfMapsSnapshot(backend, rules.feature_mask);
    const bool maps_available = !maps.empty();
    const std::size_t branch_range = ops != nullptr ? ops->branch_range : 0;
    const PoolWindow window = DerivePoolWindow(unit, rules.probe_attempts, branch_range, maps_available);
    pool_ = std::make_unique<CodePool>(backend, unit, anchor, window.span, window.probe_attempts,
                                       maps_available ? &maps : nullptr);
    return pool_.get();
}

routing::VeneerCache* Interceptor::EnsureVeneerCache() {
    if (veneers_ != nullptr) {
        return veneers_.get();
    }
    const ArchOps* ops = GetArchOps();
    const std::size_t span = ops != nullptr && ops->branch_range != 0 ? ops->branch_range : 0;
    if (span == 0) {
        return nullptr;  // This architecture has no notion of "near": no veneer is offered
    }
    // Bucket width = branch range, and the candidate window radius is also the branch range: when a
    // bucket is completely covered by the mappings of a large library, the neighbouring bucket
    // (still within reach) can still take a veneer instead of failing with E_NO_NEAR_MEMORY right
    // away.
    veneers_ = std::make_unique<routing::VeneerCache>(platform::DefaultBackend(), span, span);
    return veneers_.get();
}

int Interceptor::Install(void* target, void* replace, void** trampoline, const skihook_rules* override_rules) {
    if (target == nullptr || replace == nullptr) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }
    // Normalise the target address per architecture first: on ARM32 bit0 of a function pointer is
    // the Thumb state bit, while the write needs the real address.
    // The other architectures are the identity mapping.
    const ArchOps* ops = GetArchOps();
    const std::uint64_t raw_address = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(target));
    const std::uint64_t normalized =
        (ops != nullptr && ops->normalize_target != nullptr) ? ops->normalize_target(raw_address) : raw_address;
    const auto address = static_cast<std::uintptr_t>(normalized);
    void* const site = reinterpret_cast<void*>(address);
    if (entries_.find(address) != entries_.end()) {
        return SKIHOOK_E_ALREADY_HOOKED;
    }

    const Rules rules = override_rules != nullptr ? *override_rules : RulesStore::Shared().Snapshot();

    CodePool* pool = EnsurePool(address, rules, ops);
    if (pool == nullptr) {
        return SKIHOOK_E_NO_EXEC_MEMORY;
    }

    routing::VeneerCache* veneers = EnsureVeneerCache();
    routing::SitePlan plan;
    const int planned = routing::Plan(site, replace, rules, *pool, veneers, &plan);
    if (planned != SKIHOOK_OK) {
        return planned;
    }

    // Transaction step 1: publish the trampoline with release semantics before patching the
    // target's head, so concurrent threads entering the detour never observe a null trampoline.
    // On patch failure the previous slot value is restored before retiring the block.
    void* const trampoline_entry = reinterpret_cast<void*>(static_cast<std::uintptr_t>(plan.trampoline_entry));
    void* previous_trampoline = nullptr;
    if (trampoline != nullptr) {
        previous_trampoline = *trampoline;
        StoreTrampolineRelease(trampoline, trampoline_entry);
    }

    // Transaction step 2: write the target's head (CodePatcher internally does the read probe /
    // protection derivation / rollback on failure).
    // In atomic mode one aligned store lays down the whole N bytes; in fallback mode it is still a
    // whole-range write.
    std::vector<std::uint8_t> backup(plan.patch_size);
    bool atomic = plan.atomic;
    const Status written = WriteSite(site, plan, &backup, &atomic);
    if (written != Status::kOk) {
        if (trampoline != nullptr) {
            StoreTrampolineRelease(trampoline, previous_trampoline);
        }
        // Not a single byte was left in the target (guaranteed by CodePatcher), so the already
        // allocated trampoline block is retired; no half-installed state remains.
        pool->Retire(plan.trampoline);
        return ToErrorCode(written);
    }

    Entry entry;
    entry.target = site;
    entry.replace = replace;
    entry.trampoline = trampoline_entry;
    entry.block = plan.trampoline;
    entry.backup = std::move(backup);
    entry.patch_size = plan.patch_size;
    entry.atomic = atomic;
    entries_.emplace(address, std::move(entry));

    SKIHOOK_LOGI("skihook: hook 0x%llx -> 0x%llx (N=%u, trampoline=0x%llx%s)", static_cast<unsigned long long>(address),
                 static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(replace)), plan.patch_size,
                 static_cast<unsigned long long>(plan.trampoline_entry), plan.used_veneer ? " via veneer" : "");
    return SKIHOOK_OK;
}

int Interceptor::InstallInstrument(void* target, skihook_instrument_handler handler, void* user) {
    if (target == nullptr || handler == nullptr) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }
#if !defined(SKIHOOK_INSTRUMENT_ENABLED)
    // When disabled the api-level skihook_instrument does not exist at all (not declared in the
    // header, not exported by the library), so the public path never gets here; this branch only
    // catches internal side-channel calls: it must fail explicitly instead of succeeding silently or
    // returning a half-broken state.
    (void)user;  // MSVC /W4: it really is unused in this branch
    return SKIHOOK_E_UNSUPPORTED;
#else
    const ArchOps* ops = GetArchOps();
    const routing::SiteOps* site = routing::GetSiteOps();
    if (ops == nullptr || site == nullptr || ops->emit_closure_bridge == nullptr) {
        return SKIHOOK_E_UNSUPPORTED;
    }
    const std::uint64_t raw_address = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(target));
    const std::uint64_t normalized =
        ops->normalize_target != nullptr ? ops->normalize_target(raw_address) : raw_address;
    const auto address = static_cast<std::uintptr_t>(normalized);
    void* const site_address = reinterpret_cast<void*>(address);
    if (entries_.find(address) != entries_.end()) {
        return SKIHOOK_E_ALREADY_HOOKED;  // The same address cannot be both a hook and an instrument
    }

    const Rules rules = RulesStore::Shared().Snapshot();
    CodePool* pool = EnsurePool(address, rules, ops);
    if (pool == nullptr) {
        return SKIHOOK_E_NO_EXEC_MEMORY;
    }
    routing::VeneerCache* veneers = EnsureVeneerCache();

    // (1) Allocate the bridge block first: the site patch has to jump to its address, so the
    // address must exist before the site is planned.
    MemBlock bridge;
    const Status acquired = pool->Acquire(kBridgeReserve, &bridge);
    if (acquired != Status::kOk) {
        return ToErrorCode(acquired);
    }

    // (2) Site planning is exactly the same path as for hooks: the bridge entry is the replace
    // target, and the trampoline holds the relocated original instructions plus a jump back to
    // target+N.
    const std::uint64_t bridge_entry = site->code_address != nullptr ? site->code_address(bridge.addr) : bridge.addr;
    routing::SitePlan plan;
    const int planned = routing::Plan(site_address, reinterpret_cast<void*>(bridge_entry), rules, *pool, veneers, &plan,
                                      routing::PlanMode::kInstrument);
    if (planned != SKIHOOK_OK) {
        pool->Retire(bridge);
        return planned;
    }

    // (3) Bridge bytes: the record is materialised first, since the bridge has its address baked
    // in.
    //
    // The record is **not freed on uninstall**: this library does not freeze threads, so at the
    // moment of uninstall another thread may be sitting in the bridge or the dispatcher and still
    // reading record->resume. Same trade-off as "retired blocks are not reused and their pages are
    // not returned": these few dozen bytes stay resident for the life of the process, and in
    // exchange uninstall can never turn a running bridge into a dangling pointer.
    auto* record = new InstrumentRecord();
    record->handler = handler;
    record->user = user;
    record->hit_pc = address;
    record->resume = plan.trampoline_entry;

    BridgeConfig config{};
    config.block_addr = bridge.addr;
    config.hit_pc = address;
    config.resume_entry = plan.trampoline_entry;
    config.dispatcher = reinterpret_cast<const void*>(&skihook_instrument_dispatch);
    config.record = record;

    CodeBuffer bridge_code(kBridgeReserve);
    if (!ops->emit_closure_bridge(&config, &bridge_code) || bridge_code.size() > bridge.size) {
        delete record;  // The bridge was never written out, so nothing references the record yet
        pool->Retire(plan.trampoline);
        pool->Retire(bridge);
        return SKIHOOK_E_NO_VALID_FORM;
    }
    const Status bridged = CodePatcher::Shared().Write(reinterpret_cast<void*>(bridge.addr), bridge_code.data(),
                                                       bridge_code.size(), nullptr);
    if (bridged != Status::kOk) {
        delete record;
        pool->Retire(plan.trampoline);
        pool->Retire(bridge);
        return ToErrorCode(bridged);
    }

    // (4) Transaction: write the target's head. On failure the bridge block and the trampoline
    // block are retired together, so no half-installed state is left behind.
    std::vector<std::uint8_t> backup(plan.patch_size);
    bool atomic = plan.atomic;
    const Status written = WriteSite(site_address, plan, &backup, &atomic);
    if (written != Status::kOk) {
        delete record;
        pool->Retire(plan.trampoline);
        pool->Retire(bridge);
        return ToErrorCode(written);
    }

    Entry entry;
    entry.target = site_address;
    entry.replace = reinterpret_cast<void*>(bridge_entry);
    entry.trampoline = reinterpret_cast<void*>(static_cast<std::uintptr_t>(plan.trampoline_entry));
    entry.block = plan.trampoline;
    entry.bridge = bridge;
    entry.record = record;
    entry.backup = std::move(backup);
    entry.patch_size = plan.patch_size;
    entry.atomic = atomic;
    entries_.emplace(address, std::move(entry));

    SKIHOOK_LOGI("skihook: instrument 0x%llx (N=%u, bridge=0x%llx, trampoline=0x%llx%s)",
                 static_cast<unsigned long long>(address), plan.patch_size,
                 static_cast<unsigned long long>(bridge.addr), static_cast<unsigned long long>(plan.trampoline_entry),
                 plan.used_veneer ? " via veneer" : "");
    return SKIHOOK_OK;
#endif
}

int Interceptor::Restore(Entry* entry) {
    if (entry == nullptr || entry->backup.size() != entry->patch_size) {
        return SKIHOOK_E_IO;  // Table corrupted (should not happen): fail rather than write unknown
                              // bytes
    }
    // Uninstall writes back exactly the way install wrote: whatever was installed atomically must
    // be restored atomically, otherwise we are back to a torn write.
    Status written = Status::kUnknown;
    if (entry->atomic) {
        if (entry->patch_size != kAtomicWriteBytes) {
            return SKIHOOK_E_IO;
        }
        std::uint64_t value = 0;
        std::memcpy(&value, entry->backup.data(), kAtomicWriteBytes);
        written = CodePatcher::Shared().WriteAtomic8(entry->target, value, nullptr);
    } else {
        written = CodePatcher::Shared().Write(entry->target, entry->backup.data(), entry->patch_size, nullptr);
    }
    return ToErrorCode(written);
}

void Interceptor::Retire(const Entry& entry) {
    if (pool_ != nullptr) {
        pool_->Retire(entry.block);  // quarantine: not reused, page not returned
        if (entry.bridge.valid()) {
            pool_->Retire(entry.bridge);  // The closure bridge shares the trampoline's fate:
                                          // retired, not reused
        }
    }
}

int Interceptor::Uninstall(void* target) {
    if (target == nullptr) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }
    const ArchOps* ops = GetArchOps();
    const std::uint64_t raw_address = static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(target));
    const std::uint64_t normalized =
        (ops != nullptr && ops->normalize_target != nullptr) ? ops->normalize_target(raw_address) : raw_address;
    const auto address = static_cast<std::uintptr_t>(normalized);
    const auto it = entries_.find(address);
    if (it == entries_.end() || it->second.unhooking) {
        return SKIHOOK_E_NOT_HOOKED;
    }

    it->second.unhooking = true;
    const int restored = Restore(&it->second);
    if (restored != SKIHOOK_OK) {
        it->second.unhooking = false;  // Restore failed: the entry is still in the table and can be
                                       // retried
        return restored;
    }

    Retire(it->second);
    entries_.erase(it);
    SKIHOOK_LOGI("skihook: unhook 0x%llx", static_cast<unsigned long long>(address));
    return SKIHOOK_OK;
}

int Interceptor::UninstallAll(int policy) {
    int first_error = SKIHOOK_OK;

    for (auto it = entries_.begin(); it != entries_.end();) {
        it->second.unhooking = true;
        const int restored = Restore(&it->second);
        if (restored != SKIHOOK_OK) {
            it->second.unhooking = false;
            if (first_error == SKIHOOK_OK) {
                first_error = restored;  // A single failure does not abort; record the first error
            }
            ++it;
            continue;
        }
        Retire(it->second);
        it = entries_.erase(it);
    }

    if (policy == SKIHOOK_UNHOOK_RELEASE_MEMORY) {
        if (!entries_.empty()) {
            // Some targets were not restored successfully: returning the pages now would leave
            // the surviving trampolines pointing into freed memory, so they are deliberately kept.
            SKIHOOK_LOGW("skihook: %llu hook(s) were not restored, skipping memory release",
                         static_cast<unsigned long long>(entries_.size()));
            if (first_error == SKIHOOK_OK) {
                first_error = SKIHOOK_E_IO;
            }
            return first_error;
        }
        if (pool_ != nullptr) {
            const Status released = pool_->ReleaseAll();
            if (released != Status::kOk && first_error == SKIHOOK_OK) {
                first_error = ToErrorCode(released);
            }
        }
        if (veneers_ != nullptr) {
            const Status released = veneers_->ReleaseAll();
            if (released != Status::kOk && first_error == SKIHOOK_OK) {
                first_error = ToErrorCode(released);
            }
        }
        // The pages have been given back: the protection derivation records must be cleared with
        // them, otherwise the next install would read stale records from the previous round.
        CodePatcher::Shared().ClearRegistry();
    }
    return first_error;
}

}  // namespace skihook
