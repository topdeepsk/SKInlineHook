/* Visibility and extern "C" wrapping. Public headers must stay C99-compatible. */
#ifndef SKIHOOK_EXPORT_H
#define SKIHOOK_EXPORT_H

#if defined(_WIN32) || defined(__CYGWIN__)
#if defined(SKIHOOK_BUILD_SHARED)
#define SKIHOOK_API __declspec(dllexport)
#elif defined(SKIHOOK_USE_SHARED)
#define SKIHOOK_API __declspec(dllimport)
#else
#define SKIHOOK_API
#endif
#else
#if defined(SKIHOOK_BUILD_SHARED)
#define SKIHOOK_API __attribute__((visibility("default")))
#else
#define SKIHOOK_API
#endif
#endif

#ifdef __cplusplus
#define SKIHOOK_EXTERN_C_BEGIN extern "C" {
#define SKIHOOK_EXTERN_C_END }
#else
#define SKIHOOK_EXTERN_C_BEGIN
#define SKIHOOK_EXTERN_C_END
#endif

#endif /* SKIHOOK_EXPORT_H */
