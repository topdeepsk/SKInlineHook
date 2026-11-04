#include "core/routing/site_ops.h"

#include <skihook/rules_defaults.h>

#if defined(SKIHOOK_TARGET_ARCH_X64)
#include "arch/x64/x64_site.h"
#elif defined(SKIHOOK_TARGET_ARCH_ARM64)
#include "arch/arm64/arm64_site.h"
#elif defined(SKIHOOK_TARGET_ARCH_X86)
#include "arch/x86/x86_site.h"
#elif defined(SKIHOOK_TARGET_ARCH_ARM)
#include "arch/arm/arm_site.h"
#endif

namespace skihook {
namespace routing {

const SiteOps* GetSiteOps() {
    // The arch-specific SiteOps is supplied by src/arch/<isa>/; this flow exists only once (see the
    // notes in site_ops.h).
#if defined(SKIHOOK_TARGET_ARCH_X64)
    return GetX64SiteOps();
#elif defined(SKIHOOK_TARGET_ARCH_ARM64)
    return GetArm64SiteOps();
#elif defined(SKIHOOK_TARGET_ARCH_X86)
    return GetX86SiteOps();
#elif defined(SKIHOOK_TARGET_ARCH_ARM)
    return GetArmSiteOps();
#else
    return nullptr;
#endif
}

}  // namespace routing
}  // namespace skihook
