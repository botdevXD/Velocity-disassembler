#include "core/Stack.h"
#ifndef _WIN32
#include <pthread.h>
#include <sys/resource.h>
#endif

namespace velocity_dism {

void useLargeStacks() {
#ifndef _WIN32
    constexpr size_t kSize = 32u << 20;
    rlimit now{};
    if (!getrlimit(RLIMIT_STACK, &now) && now.rlim_cur != RLIM_INFINITY && now.rlim_cur < kSize) {
        now.rlim_cur = now.rlim_max == RLIM_INFINITY || now.rlim_max > kSize ? (rlim_t)kSize : now.rlim_max;
        setrlimit(RLIMIT_STACK, &now);
    }
    pthread_attr_t each;
    if (pthread_attr_init(&each)) return;
    if (!pthread_attr_setstacksize(&each, kSize)) pthread_setattr_default_np(&each);
    pthread_attr_destroy(&each);
#endif
}

}
