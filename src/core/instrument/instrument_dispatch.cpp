// The only bridge -> C entry point: re-entry detection, "exposure" control for the vector
// registers, and pc/sp semantics.
//
// Every line here is on the hot hit path: apart from the re-entry counter and one callback, it
// does no work other than a few branches.
#include "core/instrument/instrument.h"

#include <cstddef>
#include <cstring>

#include "core/diag/log.h"

namespace skihook {
namespace {

// Thread-local bridge depth. A value > 0 means "this thread is already inside the bridge", in
// which case entering it again must skip the callback.
// Using thread_local instead of a global counter keeps a thread that calls the target function
// from inside a callback from affecting other threads.
thread_local unsigned g_depth = 0;

#if defined(SKIHOOK_FULL_FP_CONTEXT)
constexpr bool kExposeVectorRegisters = true;
#else
constexpr bool kExposeVectorRegisters = false;
#endif

}  // namespace
}  // namespace skihook

extern "C" std::uintptr_t skihook_instrument_dispatch(skihook_register_context* ctx,
                                                      const skihook::InstrumentRecord* record) {
    if (ctx == nullptr || record == nullptr) {
        return 0;
    }
    // Re-entry: the inner frame runs the original instructions and jumps back without firing the
    // callback again (otherwise a self-call in the handler would recurse forever).
    if (skihook::g_depth != 0) {
        return static_cast<std::uintptr_t>(record->resume);
    }
    ++skihook::g_depth;

    const std::uint64_t hit_sp = ctx->sp;
    // The bridge always saves and restores the hardware vector registers; this switch only decides
    // whether they are exposed to the handler.
    // When they are not exposed, a shadow copy stands in: the hardware values are bit-for-bit
    // unchanged across the callback.
    std::uint64_t fp_shadow[sizeof(ctx->fp) / sizeof(ctx->fp[0])] = {};
    if (!skihook::kExposeVectorRegisters) {
        std::memcpy(fp_shadow, ctx->fp, sizeof(ctx->fp));
        std::memset(ctx->fp, 0, sizeof(ctx->fp));
    }
    // The handler sees the "hit point", matching the initial value the bridge wrote into ctx; it is
    // set again here so the contract does not depend on how the bridge is implemented.
    ctx->pc = record->hit_pc;

    if (record->handler != nullptr) {
        record->handler(ctx, record->user);
    }

    if (!skihook::kExposeVectorRegisters) {
        std::memcpy(ctx->fp, fp_shadow, sizeof(ctx->fp));
    }
    --skihook::g_depth;

    // Writes to sp are ignored (the bridge restores sp from the frame pointer it saved). This is
    // diagnostics only; no value is corrected.
    if (ctx->sp != hit_sp) {
        SKIHOOK_LOGW("skihook: instrument handler tried to rewrite sp (0x%llx -> 0x%llx), ignored",
                     static_cast<unsigned long long>(hit_sp), static_cast<unsigned long long>(ctx->sp));
    }

    // If pc was modified, jump straight there: the overwritten original instructions are skipped
    // and target+N is never reached.
    if (ctx->pc != record->hit_pc) {
        return static_cast<std::uintptr_t>(ctx->pc);
    }
    return static_cast<std::uintptr_t>(record->resume);
}
