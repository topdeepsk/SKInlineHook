// Entry table plus install/uninstall transactions. P2 implementation: install -> call the original
// function -> uninstall restores the site.
// Precondition: every entry point is called inside the api layer's exclusive section; the core
// layer never takes the flag again.
#ifndef SKIHOOK_CORE_INTERCEPTOR_H
#define SKIHOOK_CORE_INTERCEPTOR_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <unordered_map>
#include <vector>

#include <skihook/instrument.h>
#include <skihook/rules.h>

#include "core/instrument/instrument.h"
#include "core/memory/mem_block.h"

namespace skihook {

class CodePool;
struct ArchOps;

namespace routing {
class VeneerCache;
}  // namespace routing

class Interceptor {
public:
    static Interceptor& Shared();

    // Precondition: the caller already holds the exclusive section.
    int Install(void* target, void* replace, void** trampoline, const skihook_rules* override_rules);
    // Instruction instrumentation: site -> closure bridge -> handler. It shares one table with
    // hooks, so the same address cannot be occupied by a hook and an instrument at the same time,
    // and removal also goes through the same Uninstall.
    int InstallInstrument(void* target, skihook_instrument_handler handler, void* user);
    int Uninstall(void* target);
    int UninstallAll(int policy);

    // Read-only diagnostic snapshot: used to tell "blocks retired and not reused" (retired grows)
    // apart from "whole pages leaking" (pages only ever increase).
    // It changes no state and takes no part in install/uninstall transactions.
    struct MemoryStats {
        std::size_t pages = 0;    // Number of pages CodePool currently holds
        std::size_t retired = 0;  // Number of retired blocks in quarantine
    };
    MemoryStats Stats() const;

private:
    struct Entry {
        void* target = nullptr;  // Patch site (the address whose original bytes are written back
                                 // on uninstall)
        void* replace = nullptr;
        void* trampoline = nullptr;
        MemBlock block;                    // Trampoline block: retired into quarantine after
                                           // uninstall (not reused, page not returned)
        std::vector<std::uint8_t> backup;  // Original bytes at the head of the target, always
                                           // patch_size long
        std::uint32_t patch_size = 0;      // N (computed at install time, reused as-is on uninstall,
                                           // never recomputed)
        bool atomic = false;               // Installed with an atomic write: uninstall must write
                                           // back the same 8-byte backup atomically
        bool unhooking = false;            // Restore has started: concurrent installs are refused
        // Additional state held by instrument entries: the bridge block (retired on uninstall) and
        // the immutable installation record (the bridge has its address baked in).
        // record is a **non-owning** pointer: the record lives as long as the bridge and is not
        // freed on uninstall (see the note at install).
        MemBlock bridge;
        InstrumentRecord* record = nullptr;
    };

    Interceptor() = default;
    ~Interceptor();

    Interceptor(const Interceptor&) = delete;
    Interceptor& operator=(const Interceptor&) = delete;

    // Source of the trampoline blocks. The first install anchors the search window on the target
    // address (see the notes in the cpp).
    // ops is only used to obtain branch_range (with maps the window width is 2 x the branch range,
    // so the effective radius is exactly the branch range); nullptr must not be passed.
    CodePool* EnsurePool(std::uintptr_t anchor, const skihook_rules& rules, const ArchOps* ops);
    // Source of near-page veneers. The bucket width is the short-branch range of the current
    // architecture; it is created only once per process and its pages are resident.
    routing::VeneerCache* EnsureVeneerCache();
    int Restore(Entry* entry);  // Writes back backup; leaves the table untouched on failure
    void Retire(const Entry& entry);

    std::unique_ptr<CodePool> pool_;
    std::unique_ptr<routing::VeneerCache> veneers_;  // Relay blocks for far targets; only
                                                     // RELEASE_MEMORY gives them back
    std::unordered_map<std::uintptr_t, Entry> entries_;
};

}  // namespace skihook

#endif  // SKIHOOK_CORE_INTERCEPTOR_H
