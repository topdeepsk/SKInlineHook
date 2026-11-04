#include "arch/arch.h"

#include <skihook/rules_defaults.h>

#if defined(SKIHOOK_TARGET_ARCH_X64)
#include "arch/x64/x64_arch.h"
#elif defined(SKIHOOK_TARGET_ARCH_ARM64)
#include "arch/arm64/arm64_arch.h"
#elif defined(SKIHOOK_TARGET_ARCH_X86)
#include "arch/x86/x86_arch.h"
#elif defined(SKIHOOK_TARGET_ARCH_ARM)
#include "arch/arm/arm_arch.h"
#endif

namespace skihook {

const ArchOps* GetArchOps() {
    // Concrete ArchOps come from src/arch/<isa>/ (P2 x64, P3 arm64, P5 x86, P5b arm).
#if defined(SKIHOOK_TARGET_ARCH_X64)
    return GetX64ArchOps();
#elif defined(SKIHOOK_TARGET_ARCH_ARM64)
    return GetArm64ArchOps();
#elif defined(SKIHOOK_TARGET_ARCH_X86)
    return GetX86ArchOps();
#elif defined(SKIHOOK_TARGET_ARCH_ARM)
    return GetArmArchOps();
#else
    return nullptr;
#endif
}

}  // namespace skihook
