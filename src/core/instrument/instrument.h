// Installation records for instrumentation and the dispatch entry point. Nothing architecture
// specific is stored here: the bridge bakes the record address into the emitted bytes as a
// constant, and the dispatcher uses it to fetch the handler / user data / jump target.
#ifndef SKIHOOK_CORE_INSTRUMENT_INSTRUMENT_H
#define SKIHOOK_CORE_INSTRUMENT_INSTRUMENT_H

#include <cstdint>

#include <skihook/instrument.h>
#include <skihook/register_context.h>

namespace skihook {

// The address must stay stable: the bridge stores a raw pointer, so Interceptor holds these in a
// unique_ptr (they never move when a table grows).
struct InstrumentRecord {
    skihook_instrument_handler handler = nullptr;
    void* user = nullptr;
    std::uint64_t hit_pc = 0;  // Hit point, written as the initial value of ctx->pc
    std::uint64_t resume = 0;  // Trampoline entry: jump target when pc is unmodified (run the
                               // relocated original instructions, then return to target+N)
};

// The bridge's only C call; returns the "final jump target":
//  - ctx->pc untouched  -> record->resume (run the relocated original instruction first)
//  - ctx->pc modified   -> ctx->pc (skip the original instruction and never return to target+N)
// On re-entry (this thread is already inside the bridge) it returns resume directly, skipping the
// callback, so it can never recurse without bound.
extern "C" std::uintptr_t skihook_instrument_dispatch(skihook_register_context* ctx, const InstrumentRecord* record);

}  // namespace skihook

#endif  // SKIHOOK_CORE_INSTRUMENT_INSTRUMENT_H
