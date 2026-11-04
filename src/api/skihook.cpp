// api layer: only does argument validation, entering the exclusive section, dispatch,
// and error code translation.
#include <cstddef>

#include <skihook/code_patch.h>
#include <skihook/hook.h>
#include <skihook/instrument.h>
#include <skihook/rules.h>
#include <skihook/status.h>
#include <skihook/skihook.h>

#include "core/exclusive.h"
#include "core/interceptor.h"
#include "core/memory/code_patcher.h"
#include "core/rules_store.h"
#include "internal/status.h"

extern "C" int skihook_hook(void* target, void* replace, void** trampoline) {
    return skihook_hook_ex(target, replace, trampoline, nullptr);
}

extern "C" int skihook_hook_ex(void* target, void* replace, void** trampoline, const skihook_rules* override_rules) {
    if (target == nullptr || replace == nullptr) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }
    if (override_rules != nullptr && ::skihook::ValidateRules(*override_rules) != SKIHOOK_OK) {
        return SKIHOOK_E_INVALID_RULES;
    }

    ::skihook::ExclusiveGuard guard;
    if (!guard.ok()) {
        return SKIHOOK_E_BUSY;
    }
    return ::skihook::Interceptor::Shared().Install(target, replace, trampoline, override_rules);
}

extern "C" int skihook_unhook(void* target) {
    if (target == nullptr) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }

    ::skihook::ExclusiveGuard guard;
    if (!guard.ok()) {
        return SKIHOOK_E_BUSY;
    }
    return ::skihook::Interceptor::Shared().Uninstall(target);
}

extern "C" int skihook_unhook_all(int policy) {
    if (policy != SKIHOOK_UNHOOK_KEEP_MEMORY && policy != SKIHOOK_UNHOOK_RELEASE_MEMORY) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }

    ::skihook::ExclusiveGuard guard;
    if (!guard.ok()) {
        return SKIHOOK_E_BUSY;
    }
    return ::skihook::Interceptor::Shared().UninstallAll(policy);
}

extern "C" int skihook_patch(void* address, const void* bytes, std::size_t size) {
    if (address == nullptr || bytes == nullptr || size == 0) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }

    ::skihook::ExclusiveGuard guard;
    if (!guard.ok()) {
        return SKIHOOK_E_BUSY;
    }
    return ::skihook::ToErrorCode(::skihook::CodePatcher::Shared().Write(address, bytes, size, nullptr));
}

extern "C" int skihook_rules_get(skihook_rules* out) {
    if (out == nullptr) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }

    ::skihook::ExclusiveGuard guard;
    if (!guard.ok()) {
        return SKIHOOK_E_BUSY;
    }
    *out = ::skihook::RulesStore::Shared().Snapshot();
    return SKIHOOK_OK;
}

extern "C" int skihook_rules_set(const skihook_rules* in) {
    if (in == nullptr) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }

    ::skihook::ExclusiveGuard guard;
    if (!guard.ok()) {
        return SKIHOOK_E_BUSY;
    }
    return ::skihook::RulesStore::Shared().Set(*in);
}

extern "C" void skihook_rules_reset(void) {
    ::skihook::ExclusiveGuard guard;
    if (!guard.ok()) {
        return;
    }
    ::skihook::RulesStore::Shared().Reset();
}

/* When the build-time switch is off, this symbol **does not exist** (not declared in the
 * headers, not present in the library) rather than being a stub returning E_UNSUPPORTED:
 * let the mismatch surface at compile/link time, instead of leaving an API that "compiles
 * but always fails".*/
#if defined(SKIHOOK_INSTRUMENT_ENABLED) && !SKIHOOK_ENABLE_INSTRUMENT
#error "internal macro SKIHOOK_INSTRUMENT_ENABLED disagrees with the public macro SKIHOOK_ENABLE_INSTRUMENT"
#endif

#if SKIHOOK_ENABLE_INSTRUMENT

extern "C" int skihook_instrument(void* target, skihook_instrument_handler handler, void* user) {
    if (target == nullptr || handler == nullptr) {
        return SKIHOOK_E_INVALID_ARGUMENT;
    }
    ::skihook::ExclusiveGuard guard;
    if (!guard.ok()) {
        return SKIHOOK_E_BUSY;
    }
    return ::skihook::Interceptor::Shared().InstallInstrument(target, handler, user);
}

#endif /* SKIHOOK_ENABLE_INSTRUMENT */
