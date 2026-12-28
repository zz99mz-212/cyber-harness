/*
 * Tier-1 LD_PRELOAD zero-alloc / zero-lock RT audit trap (Plan 31 F.2).
 *
 * Interposes malloc/calloc/realloc/free and pthread_mutex_lock.  A hot path
 * brackets its work with cyber_rt_guard_enter()/cyber_rt_guard_leave(); any
 * heap allocation or mutex acquisition while the guard is held increments the
 * matching counter.  Counters are lock-free atomics, so the trap itself never
 * allocates or takes a lock on the measured path.
 *
 * Build (shared trap):
 *   gcc -shared -fPIC -O2 -Wall -Wextra -Werror tests/rt_audit_preload.c \
 *       -o build/librt_audit_preload.so -ldl -lpthread
 * Use:
 *   LD_PRELOAD=./build/librt_audit_preload.so ./build/test_cyberui_rt
 *
 * Self-test (C++ only, proves a forced std::string allocation is counted and a
 * guarded arithmetic loop is not):
 *   g++ -std=c++23 -O2 -Wall -Wextra -Werror -DCYBER_RT_AUDIT_SELFTEST \
 *       tests/rt_audit_preload.c -o /tmp/opencode/p31l86_rt_audit_selftest -ldl -lpthread
 *   /tmp/opencode/p31l86_rt_audit_selftest
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* g++ already defines it when the self-test is built as C++ */
#endif
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/* initial-exec TLS: under `LD_PRELOAD=librt_audit_preload.so` before
 * libasan, a general-dynamic TLS access lowers to __tls_get_addr, which
 * libasan intercepts and calls before its interceptor is initialized (SIGSEGV
 * during AsanInitInternal).  initial-exec emits %fs-relative accesses with no
 * __tls_get_addr call; the preload is loaded at process start, so it is valid. */
#if defined(__cplusplus)
#define RT_THREAD_LOCAL thread_local __attribute__((tls_model("initial-exec")))
#define RT_EXTERN_C extern "C"
#else
#define RT_THREAD_LOCAL __thread __attribute__((tls_model("initial-exec")))
#define RT_EXTERN_C
#endif

/* glibc's internal allocator is the recursion-free fallback while dlsym()
 * itself is still resolving our real symbols. */
#if defined(__GLIBC__)
#if defined(__cplusplus)
extern "C" {
#endif
extern void* __libc_malloc(size_t);
extern void* __libc_calloc(size_t, size_t);
extern void* __libc_realloc(void*, size_t);
extern void  __libc_free(void*);
#if defined(__cplusplus)
}
#endif
#endif

static RT_THREAD_LOCAL int g_rt_guard_depth = 0;
static RT_THREAD_LOCAL int g_rt_resolving = 0;
static atomic_uint_fast64_t g_rt_alloc_violations = 0;
static atomic_uint_fast64_t g_rt_lock_violations = 0;

static void* (*g_real_malloc)(size_t) = NULL;
static void* (*g_real_calloc)(size_t, size_t) = NULL;
static void* (*g_real_realloc)(void*, size_t) = NULL;
static void  (*g_real_free)(void*) = NULL;
static int   (*g_real_pthread_mutex_lock)(pthread_mutex_t*) = NULL;

/* Bootstrap arena used only if neither dlsym() nor __libc_* is available. */
#if !defined(__GLIBC__)
static unsigned char g_rt_bootstrap[1u << 16];
static size_t g_rt_bootstrap_used = 0;

static void* rt_bootstrap_alloc(size_t size) {
    const size_t align = sizeof(void*) * 2u;
    const size_t aligned = (size + align - 1u) & ~(align - 1u);
    if (g_rt_bootstrap_used + aligned > sizeof(g_rt_bootstrap)) return NULL;
    void* ptr = g_rt_bootstrap + g_rt_bootstrap_used;
    g_rt_bootstrap_used += aligned;
    return ptr;
}

static int rt_in_bootstrap(const void* ptr) {
    const unsigned char* p = (const unsigned char*)ptr;
    return p >= g_rt_bootstrap && p < g_rt_bootstrap + sizeof(g_rt_bootstrap);
}
#endif

static void* rt_fallback_malloc(size_t size) {
#if defined(__GLIBC__)
    return __libc_malloc(size);
#else
    return rt_bootstrap_alloc(size);
#endif
}

static void* rt_fallback_calloc(size_t count, size_t size) {
#if defined(__GLIBC__)
    return __libc_calloc(count, size);
#else
    void* ptr = rt_bootstrap_alloc(count * size);
    if (ptr != NULL) {
        unsigned char* bytes = (unsigned char*)ptr;
        for (size_t i = 0; i < count * size; ++i) bytes[i] = 0;
    }
    return ptr;
#endif
}

static void* rt_fallback_realloc(void* ptr, size_t size) {
#if defined(__GLIBC__)
    return __libc_realloc(ptr, size);
#else
    (void)ptr;
    return rt_bootstrap_alloc(size); /* old contents are not preserved */
#endif
}

static void rt_fallback_free(void* ptr) {
#if defined(__GLIBC__)
    __libc_free(ptr);
#else
    (void)ptr; /* bootstrap memory is process-lifetime */
#endif
}

static void* rt_resolve(const char* name) {
    if (g_rt_resolving) return NULL;
    g_rt_resolving = 1;
    void* symbol = dlsym(RTLD_NEXT, name);
    g_rt_resolving = 0;
    return symbol;
}

__attribute__((constructor)) static void rt_audit_init(void) {
    g_real_malloc = (void* (*)(size_t))rt_resolve("malloc");
    g_real_calloc = (void* (*)(size_t, size_t))rt_resolve("calloc");
    g_real_realloc = (void* (*)(void*, size_t))rt_resolve("realloc");
    g_real_free = (void (*)(void*))rt_resolve("free");
    g_real_pthread_mutex_lock = (int (*)(pthread_mutex_t*))rt_resolve("pthread_mutex_lock");
}

RT_EXTERN_C void cyber_rt_guard_enter(void) { ++g_rt_guard_depth; }

RT_EXTERN_C void cyber_rt_guard_leave(void) {
    if (g_rt_guard_depth > 0) --g_rt_guard_depth;
}

RT_EXTERN_C int cyber_rt_guard_depth(void) { return g_rt_guard_depth; }

RT_EXTERN_C uint64_t cyber_rt_alloc_violations(void) {
    return (uint64_t)atomic_load_explicit(&g_rt_alloc_violations, memory_order_relaxed);
}

RT_EXTERN_C uint64_t cyber_rt_lock_violations(void) {
    return (uint64_t)atomic_load_explicit(&g_rt_lock_violations, memory_order_relaxed);
}

RT_EXTERN_C void cyber_rt_reset_violations(void) {
    atomic_store_explicit(&g_rt_alloc_violations, 0, memory_order_relaxed);
    atomic_store_explicit(&g_rt_lock_violations, 0, memory_order_relaxed);
}

/* Under LD_PRELOAD before libasan, dlsym(RTLD_NEXT, "malloc") can resolve to
 * libasan's interceptor before AsanInitInternal has initialized it (null jump),
 * and libasan's own loader-time allocations call back into free().  On glibc,
 * delegate directly to the recursion-free __libc_* allocator: the RT guard
 * accounting is unchanged and the process allocator is consistent. */
void* malloc(size_t size) {
    if (g_rt_guard_depth > 0) {
        atomic_fetch_add_explicit(&g_rt_alloc_violations, 1, memory_order_relaxed);
    }
#if defined(__GLIBC__)
    return rt_fallback_malloc(size);
#else
    void* (*fn)(size_t) = g_real_malloc;
    if (fn == NULL) {
        fn = (void* (*)(size_t))rt_resolve("malloc");
        g_real_malloc = fn;
        if (fn == NULL) fn = rt_fallback_malloc;
    }
    return fn(size);
#endif
}

void* calloc(size_t count, size_t size) {
    if (g_rt_guard_depth > 0) {
        atomic_fetch_add_explicit(&g_rt_alloc_violations, 1, memory_order_relaxed);
    }
#if defined(__GLIBC__)
    return rt_fallback_calloc(count, size);
#else
    void* (*fn)(size_t, size_t) = g_real_calloc;
    if (fn == NULL) {
        fn = (void* (*)(size_t, size_t))rt_resolve("calloc");
        g_real_calloc = fn;
        if (fn == NULL) fn = rt_fallback_calloc;
    }
    return fn(count, size);
#endif
}

void* realloc(void* ptr, size_t size) {
    if (g_rt_guard_depth > 0) {
        atomic_fetch_add_explicit(&g_rt_alloc_violations, 1, memory_order_relaxed);
    }
#if defined(__GLIBC__)
    return rt_fallback_realloc(ptr, size);
#else
    void* (*fn)(void*, size_t) = g_real_realloc;
    if (fn == NULL) {
        fn = (void* (*)(void*, size_t))rt_resolve("realloc");
        g_real_realloc = fn;
        if (fn == NULL) fn = rt_fallback_realloc;
    }
    return fn(ptr, size);
#endif
}

void free(void* ptr) {
    if (ptr == NULL) return;
#if defined(__GLIBC__)
    rt_fallback_free(ptr);
    return;
#else
    if (rt_in_bootstrap(ptr)) return;
    void (*fn)(void*) = g_real_free;
    if (fn == NULL) {
        fn = (void (*)(void*))rt_resolve("free");
        g_real_free = fn;
        if (fn == NULL) fn = rt_fallback_free;
    }
    fn(ptr);
#endif
}

int pthread_mutex_lock(pthread_mutex_t* mutex) {
    int (*fn)(pthread_mutex_t*) = g_real_pthread_mutex_lock;
    if (fn == NULL) {
        fn = (int (*)(pthread_mutex_t*))rt_resolve("pthread_mutex_lock");
        g_real_pthread_mutex_lock = fn;
        /* During resolution we must not recurse into dlsym(); reporting
         * success keeps the resolver's internal lock sequence progressing. */
        if (fn == NULL) return g_rt_resolving ? 0 : ENOSYS;
    }
    if (g_rt_guard_depth > 0) {
        atomic_fetch_add_explicit(&g_rt_lock_violations, 1, memory_order_relaxed);
    }
    return fn(mutex);
}

#if defined(CYBER_RT_AUDIT_SELFTEST) && defined(__cplusplus)
#include <cstdio>
#include <string>

int main() {
    cyber_rt_reset_violations();
    cyber_rt_guard_enter();
    {
        std::string forced(256, 'x');
        volatile std::size_t length = forced.size();
        (void)length;
    }
    cyber_rt_guard_leave();
    const uint64_t forced_allocs = cyber_rt_alloc_violations();

    cyber_rt_reset_violations();
    cyber_rt_guard_enter();
    uint64_t sum = 0;
    for (int i = 0; i < 100000; ++i) sum += (uint64_t)i;
    cyber_rt_guard_leave();
    const uint64_t loop_allocs = cyber_rt_alloc_violations();
    (void)sum;

    std::printf("forced_std_string_allocs=%llu guarded_loop_allocs=%llu\n",
                (unsigned long long)forced_allocs, (unsigned long long)loop_allocs);
    if (forced_allocs < 1) {
        std::printf("RED:forced-allocation-not-counted\n");
        return 1;
    }
    if (loop_allocs != 0) {
        std::printf("RED:guarded-loop-allocated\n");
        return 1;
    }
    std::printf("PASS:rt-audit-preload\n");
    return 0;
}
#endif
