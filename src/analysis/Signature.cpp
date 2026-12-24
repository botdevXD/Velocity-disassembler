#include "analysis/Signature.h"
#include "core/Demangle.h"
#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <unordered_set>

namespace velocity_dism::analysis {

struct CSignature { const char* kinds; bool variadic; };
static const CSignature* cSignature(const std::string& name) {
    static const std::unordered_map<std::string, CSignature> t = [] {
        std::unordered_map<std::string, CSignature> m;
        auto add = [&](const char* kinds, bool variadic, std::initializer_list<const char*> names) { for (const char* n : names) m[n] = {kinds, variadic}; };
        add("", false, {"__stack_chk_fail", "abort", "getpid", "getppid", "getuid", "geteuid", "rand", "random", "arc4random", "clock", "fork", "pthread_self",
                        "__error", "__cxa_end_catch", "__cxa_rethrow", "__cxa_get_globals", "__cxa_bad_cast", "mach_absolute_time", "mach_task_self", "sched_yield",
                        "CFRunLoopGetCurrent", "CFRunLoopGetMain", "CFRunLoopRun", "CFAbsoluteTimeGetCurrent", "objc_autoreleasePoolPush", "getchar"});
        add("i", false, {"malloc", "free", "strlen", "wcslen", "strdup", "exit", "_exit", "close", "fclose", "fflush", "atoi", "atol", "atof", "getenv", "unsetenv", "time",
                         "sleep", "usleep", "puts", "perror", "system", "dlclose", "pipe", "umask", "rmdir", "unlink", "chdir", "toupper", "tolower", "isalpha", "isdigit",
                         "abs", "labs", "srand", "ftell", "feof", "ferror", "rewind", "fileno", "opendir", "readdir", "closedir", "strerror", "malloc_size", "valloc",
                         "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_mutex_trylock", "pthread_mutex_destroy", "pthread_cond_signal", "pthread_cond_broadcast",
                         "pthread_cond_destroy", "pthread_getspecific", "pthread_key_delete", "pthread_attr_init", "pthread_attr_destroy", "pthread_detach", "pthread_exit",
                         "pthread_rwlock_rdlock", "pthread_rwlock_wrlock", "pthread_rwlock_unlock", "pthread_mutexattr_init", "pthread_mutexattr_destroy", "pthread_setname_np",
                         "__cxa_allocate_exception", "__cxa_free_exception", "__cxa_begin_catch", "__cxa_get_exception_ptr", "__cxa_guard_acquire", "__cxa_guard_release",
                         "__cxa_guard_abort", "_Unwind_Resume", "objc_retain", "objc_release", "objc_autorelease", "objc_retainAutorelease", "objc_retainAutoreleasedReturnValue",
                         "objc_retainAutoreleaseReturnValue", "objc_autoreleaseReturnValue", "objc_autoreleasePoolPop", "objc_opt_class", "objc_opt_new", "objc_opt_self",
                         "objc_alloc", "objc_alloc_init", "objc_destroyWeak", "objc_loadWeakRetained", "objc_getClass", "objc_begin_catch", "sel_registerName", "object_getClass",
                         "class_getName", "CFRelease", "CFRetain", "CFGetTypeID", "CFStringGetLength", "CFArrayGetCount", "CFDictionaryGetCount", "dispatch_release",
                         "dispatch_retain", "dispatch_resume", "dispatch_suspend", "dispatch_semaphore_create", "dispatch_semaphore_signal", "dispatch_group_leave",
                         "dispatch_group_enter", "mach_timebase_info", "sem_post", "sem_wait", "sem_close", "sem_unlink", "sysconf", "getpagesize", "regfree"});
        add("ii", false, {"realloc", "calloc", "strcmp", "strcpy", "strcat", "strchr", "strrchr", "strstr", "strpbrk", "strspn", "strcspn", "strcasecmp", "strcoll", "strsep",
                          "strtok", "bzero", "fopen", "fputs", "fputc", "putc", "ungetc", "atexit", "dlopen", "dlsym", "dladdr", "kill", "stat", "stat$INODE64", "lstat", "lstat$INODE64",
                          "fstat", "fstat$INODE64", "statfs", "access", "mkdir", "chmod", "rename", "link", "symlink", "munmap", "shutdown", "listen", "gettimeofday", "nanosleep",
                          "clock_gettime", "localtime_r", "gmtime_r", "signal", "getrlimit", "setrlimit", "getrusage", "uname", "backtrace", "aligned_alloc", "strnlen",
                          "pthread_mutex_init", "pthread_cond_init", "pthread_cond_wait", "pthread_setspecific", "pthread_key_create", "pthread_join", "pthread_once", "pthread_kill",
                          "pthread_attr_setstacksize", "pthread_attr_setdetachstate", "pthread_mutexattr_settype", "pthread_rwlock_init", "pthread_equal",
                          "objc_storeStrong", "objc_storeWeak", "objc_initWeak", "objc_copyWeak", "objc_moveWeak", "objc_opt_isKindOfClass", "objc_opt_respondsToSelector",
                          "class_getInstanceMethod", "dispatch_async", "dispatch_sync", "dispatch_once", "dispatch_queue_create", "dispatch_get_global_queue",
                          "dispatch_source_set_event_handler", "dispatch_group_wait", "dispatch_semaphore_wait", "CFEqual", "CFArrayGetValueAtIndex", "CFDictionaryGetValue",
                          "CFSetContainsValue", "CFBundleCopyBundleURL", "_Block_object_dispose"});
        add("iii", false, {"memcpy", "memmove", "memset", "memcmp", "memchr", "strncmp", "strncpy", "strncat", "strncasecmp", "strlcpy", "strlcat", "strtol", "strtoul", "strtoll",
                           "strtoull", "read", "write", "lseek", "fseek", "fseeko", "fgets", "readlink", "connect", "accept", "bind", "socket", "getsockname", "getpeername", "poll",
                           "sigaction", "waitpid", "execv", "chown", "mprotect", "posix_memalign", "madvise", "pthread_cond_timedwait", "__cxa_throw", "__cxa_atexit", "backtrace_symbols_fd",
                           "memset_pattern16", "setenv", "strtok_r", "vprintf_l", "vfprintf", "vsprintf", "dispatch_group_async", "dispatch_group_notify", "dispatch_async_f", "dispatch_sync_f",
                           "dispatch_once_f", "CFStringCreateWithCString", "CFDictionarySetValue", "CFURLCreateStringByAddingPercentEscapes", "_Block_object_assign", "objc_enumerationMutation"});
        add("iiii", false, {"fread", "fwrite", "vsnprintf", "send", "recv", "pread", "pwrite", "qsort", "getline", "sigprocmask", "pthread_create", "socketpair", "__dynamic_cast", "wait4", "setitimer",
                            "getaddrinfo", "strftime", "CFStringGetCString", "CFDictionaryCreateMutable", "CFArrayCreate", "__memcpy_chk", "__memmove_chk", "__memset_chk", "__strncpy_chk",
                            "vsyslog", "objc_setProperty_nonatomic_copy", "object_setInstanceVariable", "class_addMethod", "dispatch_source_create", "dispatch_source_set_timer"});
        add("iii", false, {"__strcpy_chk", "__strcat_chk", "opendir_attr", "CFStringCreateMutableCopy"});
        add("iiiii", false, {"setsockopt", "getsockopt", "bsearch", "select", "select$1050", "select$DARWIN_EXTSN", "mincore", "CFNumberCreateWithFormat"});
        add("iiiiii", false, {"mmap", "sysctl", "sendto", "recvfrom", "posix_spawn", "posix_spawnp", "CFDictionaryCreate", "kevent", "mach_msg_overwrite"});
        add("f", false, {"sin", "cos", "tan", "asin", "acos", "atan", "sinh", "cosh", "tanh", "exp", "exp2", "log", "log2", "log10", "sqrt", "cbrt", "floor", "ceil", "round", "trunc", "rint",
                         "nearbyint", "fabs", "lround", "lroundf", "llround", "llroundf", "lrint", "lrintf", "sinf", "cosf", "tanf", "asinf", "acosf", "atanf", "sinhf", "coshf", "tanhf", "expf",
                         "exp2f", "logf", "log2f", "log10f", "sqrtf", "cbrtf", "floorf", "ceilf", "roundf", "truncf", "rintf", "nearbyintf", "fabsf", "erf", "erff", "tgamma", "lgamma",
                         "__sincos_stret", "__sincosf_stret", "__exp10", "__exp10f", "log1p", "log1pf", "expm1", "expm1f", "asinh", "acosh", "atanh"});
        add("ff", false, {"pow", "powf", "atan2", "atan2f", "fmod", "fmodf", "hypot", "hypotf", "copysign", "copysignf", "fmax", "fmaxf", "fmin", "fminf", "fdim", "fdimf", "nextafter",
                          "nextafterf", "remainder", "remainderf"});
        add("fff", false, {"fma", "fmaf"});
        add("fi", false, {"ldexp", "ldexpf", "frexp", "frexpf", "modf", "modff", "scalbn", "scalbnf", "scalbln"});
        add("fii", false, {"sincos", "sincosf"});
        add("i", true, {"printf", "scanf", "NSLog", "wprintf"});
        add("ii", true, {"fprintf", "sprintf", "sscanf", "fscanf", "asprintf", "syslog", "dprintf", "open", "fcntl", "ioctl", "syslog$DARWIN_EXTSN", "sscanf_l", "errx", "warnx", "CFStringCreateWithFormat"});
        add("iii", true, {"snprintf", "swprintf"});
        add("iiii", true, {"__sprintf_chk"});
        add("", false, {"__errno_location", "__ctype_b_loc", "__ctype_tolower_loc", "__ctype_toupper_loc", "getpgrp", "getegid", "getgid", "gettid", "sync", "tzset", "fgetc_unlocked", "__h_errno_location",
                        "__stack_chk_fail_local", "getdtablesize", "get_nprocs", "get_nprocs_conf"});
        add("i", false, {"__cxa_finalize", "getc", "fgetc", "putchar", "secure_getenv", "isspace", "isupper", "islower", "isalnum", "isxdigit", "isprint", "ispunct", "inotify_init1", "epoll_create", "epoll_create1",
                         "alarm", "fsync", "fdatasync", "dup", "fclose_unlocked", "clearerr", "malloc_usable_size", "wcsdup", "strsignal", "gai_strerror", "freeaddrinfo",
                         "tcgetpgrp", "isatty", "ttyname", "pthread_rwlock_destroy", "pthread_rwlock_tryrdlock", "pthread_rwlock_trywrlock", "pthread_spin_lock", "pthread_spin_unlock", "sem_destroy", "sem_trywait",
                         "endmntent", "pclose", "mkstemp", "mkdtemp", "mktime", "localtime", "gmtime", "ctime", "asctime", "htonl", "htons", "ntohl", "ntohs", "inet_addr", "inet_ntoa", "getpwuid", "getpwnam",
                         "gethostbyname", "pthread_barrier_wait", "pthread_barrier_destroy", "pthread_condattr_init", "pthread_condattr_destroy", "dirfd", "wait", "nice", "setuid", "setgid"});
        add("ii", false, {"fputc_unlocked", "fputs_unlocked", "dup2", "eventfd", "timerfd_create", "fopen64", "stat64", "lstat64", "fstat64", "statvfs", "fstatvfs", "strverscmp", "stpcpy", "strcasestr", "rawmemchr",
                          "pthread_condattr_setclock", "pthread_setname_np", "pthread_barrierattr_init", "popen", "fdopen", "gethostname", "sethostname", "getcwd", "inet_aton", "truncate", "ftruncate", "utime", "wcscmp",
                          "wcscpy", "wcscat", "wcschr", "wcsrchr", "wcsstr", "timerfd_gettime", "fgetpos", "fsetpos", "setlocale", "clock_getres", "sigaddset", "sigdelset", "sigismember", "sigpending", "setmntent",
                          "pthread_getcpuclockid", "pthread_attr_getdetachstate", "pthread_attr_getstacksize", "getitimer", "flock", "fstatfs", "strtod", "strtof", "mkfifo", "getgroups"});
        add("iii", false, {"__xstat", "__lxstat", "__fxstat", "__xstat64", "__lxstat64", "__fxstat64", "__isoc23_strtol", "__isoc23_strtoul", "__isoc23_strtoll", "__isoc23_strtoull", "lseek64", "fseeko64",
                           "mempcpy", "memrchr", "wmemcpy", "wmemset", "wmemmove", "wmemcmp", "wcsncmp", "wcsncpy", "wcstol", "wcstoul", "getrandom", "execve", "execvp", "mbstowcs", "wcstombs", "mbrlen",
                           "inotify_add_watch", "readv", "writev", "sendmsg", "recvmsg", "getsockname", "strerror_r", "pthread_getname_np", "vfscanf", "vsscanf", "vasprintf", "__vprintf_chk", "bcopy", "stpncpy",
                           "pthread_getaffinity_np", "pthread_setaffinity_np", "pthread_setschedparam", "sched_setaffinity", "sched_getaffinity"});
        add("iiii", false, {"epoll_ctl", "epoll_wait", "accept4", "setvbuf", "pread64", "pwrite64", "sendfile", "sendfile64", "timerfd_settime", "mbrtowc", "clock_nanosleep", "__vfprintf_chk", "memmem", "getdelim", "faccessat",
                            "fwrite_unlocked", "fread_unlocked", "__read_chk", "ppoll"});
        add("iiiii", false, {"__vsprintf_chk", "epoll_pwait", "prctl", "getpwuid_r", "getpwnam_r", "getgrgid_r", "mount"});
        add("iiiiii", false, {"__vsnprintf_chk", "mmap64", "pselect"});
        add("iiiiiii", false, {"__libc_start_main"});
        add("ii", true, {"__printf_chk", "__isoc99_sscanf", "__isoc99_fscanf", "__isoc23_sscanf", "__isoc23_fscanf", "open64", "fcntl64"});
        add("i", true, {"__isoc99_scanf", "__isoc23_scanf", "syscall"});
        add("iii", true, {"__fprintf_chk", "__asprintf_chk", "__dprintf_chk", "__syslog_chk", "openat", "openat64", "error", "err"});
        add("iiiii", true, {"__snprintf_chk"});
        return m;
    }();
    auto it = t.find(name);
    return it == t.end() ? nullptr : &it->second;
}

std::optional<Signature> signatureOf(const char* symbol, Format format) {
    Signature s;
    Demangled d;
    if (isMangled(symbol) && symbol[0] != '?' && demangle(symbol, d) && d.function) {
        for (const std::string& p : d.params) {
            if (p == "...") { s.variadic = true; continue; }
            if (p != "void") s.kinds += p == "float" || p == "double" ? 'f' : p == "long double" ? 'x' : 'i';
        }
        int depth = 0;
        size_t own = std::string::npos, before = 0;
        for (size_t i = 0; i + 1 < d.name.size(); ++i) {
            const char c = d.name[i];
            if (c == '<' || c == '(') ++depth;
            else if ((c == '>' || c == ')') && depth) --depth;
            else if (!depth && c == ':' && d.name[i + 1] == ':') { before = own == std::string::npos ? 0 : own; own = i + 2; ++i; }
        }
        if (own != std::string::npos) {
            const std::string last = d.name.substr(own), scope = d.name.substr(before, own - 2 - before);
            s.member = true;
            s.method = last[0] == '~' || last == scope.substr(0, scope.find('<')) || d.full.find(") const") != std::string::npos;
        }
        return s;
    }
    const char* name = format == Format::MachO && symbol[0] == '_' ? symbol + 1 : symbol;
    if (const char* bang = std::strrchr(name, '!')) name = bang + 1;
    if (const CSignature* k = cSignature(name)) return Signature{k->kinds, k->variadic};
    return std::nullopt;
}

char returnOf(const char* symbol, Format format) {
    static const std::unordered_set<std::string> kNothing = {
        "free", "exit", "_exit", "abort", "qsort", "perror", "srand", "rewind", "clearerr", "setbuf", "_free_base", "_aligned_free", "_lock_file", "_unlock_file", "_invalid_parameter_noinfo",
        "__std_exception_copy", "__std_exception_destroy", "EnterCriticalSection", "LeaveCriticalSection", "InitializeCriticalSection", "DeleteCriticalSection",
        "AcquireSRWLockExclusive", "AcquireSRWLockShared", "ReleaseSRWLockExclusive", "ReleaseSRWLockShared", "InitializeSRWLock", "InitializeConditionVariable",
        "WakeConditionVariable", "WakeAllConditionVariable", "SetLastError", "WSASetLastError", "Sleep", "GetSystemTimeAsFileTime", "GetSystemTimePreciseAsFileTime", "GetSystemInfo",
        "GetNativeSystemInfo", "GetSystemTime", "GetLocalTime", "GetStartupInfoA", "GetStartupInfoW", "GlobalMemoryStatus", "OutputDebugStringA", "OutputDebugStringW", "DebugBreak",
        "ExitProcess", "ExitThread", "RaiseException", "RaiseFailFastException", "PostQuitMessage", "InitializeSListHead", "RtlCaptureContext", "RtlUnwind", "RtlUnwindEx",
        "RtlInitUnicodeString", "CoTaskMemFree", "CoUninitialize", "OleUninitialize", "SysFreeString", "VariantInit", "ReleaseStgMedium", "SwitchToFiber", "DeleteFiber",
        "FreeLibraryAndExitThread", "InitializeProcThreadAttributeListEx", "DeleteProcThreadAttributeList", "AcquireSRWLock", "freeaddrinfo", "FreeAddrInfoW", "CertFreeCertificateChain",
        "SubmitThreadpoolWork", "CloseThreadpoolWork", "CloseThreadpoolTimer", "SetThreadpoolTimer", "CloseThreadpoolWait", "SetThreadpoolWait", "WaitForThreadpoolTimerCallbacks",
        "WaitForThreadpoolWorkCallbacks", "FreeEnvironmentStrings", "keybd_event", "mouse_event", "glClear", "glClearColor", "glEnable", "glDisable", "glViewport"};
    static const std::unordered_set<std::string> kNothingOnUnix = {
        "__cxa_end_catch", "__cxa_free_exception", "__cxa_guard_release", "__cxa_guard_abort", "__cxa_throw", "__cxa_rethrow", "_Unwind_Resume", "__stack_chk_fail",
        "objc_release", "objc_storeStrong", "objc_destroyWeak", "objc_copyWeak", "objc_moveWeak", "objc_autoreleasePoolPop", "objc_enumerationMutation", "objc_setProperty_nonatomic_copy",
        "CFRelease", "CFRunLoopRun", "CFRunLoopStop", "CFDictionarySetValue", "CFDictionaryRemoveValue", "CFArrayAppendValue", "CFShow", "dispatch_async", "dispatch_sync", "dispatch_once",
        "dispatch_async_f", "dispatch_sync_f", "dispatch_once_f", "dispatch_after", "dispatch_release", "dispatch_retain", "dispatch_resume", "dispatch_suspend", "dispatch_group_enter",
        "dispatch_group_leave", "dispatch_group_async", "dispatch_group_notify", "dispatch_source_set_event_handler", "dispatch_source_set_timer", "bzero", "__bzero", "memset_pattern4",
        "memset_pattern8", "memset_pattern16", "_Block_object_dispose", "_Block_object_assign", "_Block_release", "NSLog", "syslog", "openlog", "closelog", "pthread_exit", "sincos", "sincosf",
        "regfree", "freeifaddrs", "endpwent", "backtrace_symbols_fd", "OSMemoryBarrier", "os_unfair_lock_lock", "os_unfair_lock_unlock", "OSSpinLockLock", "OSSpinLockUnlock",
        "__cxa_finalize", "__assert_fail", "error", "vsyslog", "__syslog_chk", "globfree", "wordfree", "obstack_free", "endgrent", "setpwent", "setgrent", "bcopy", "swab", "psignal", "seekdir",
        "rewinddir", "flockfile", "funlockfile", "__libc_start_main", "__chk_fail", "__stack_chk_fail_local", "sync", "tzset", "cfree", "pthread_testcancel", "__pthread_register_cancel", "__pthread_unregister_cancel",
        "__pthread_unwind_next", "FD_SET", "warn", "warnx", "err", "errx"};
    static const std::unordered_set<std::string> kWhole = {"lround", "lroundf", "llround", "llroundf", "lrint", "lrintf", "llrint", "llrintf", "__sincos_stret", "__sincosf_stret", "sincos", "sincosf"};
    if (std::strncmp(symbol, "__imp_", 6) == 0) symbol += 6;
    if (symbol[0] == '?') return returnOfMicrosoft(symbol);
    if (isMangled(symbol)) {
        const char* z = symbol + std::strspn(symbol, "_");
        if (!std::strncmp(z, "ZdlPv", 5) || !std::strncmp(z, "ZdaPv", 5)) return 'v';
        const auto s = signatureOf(symbol, format);
        if (!s || !s->method) return 0;
        Demangled d;
        demangle(symbol, d);
        const size_t at = d.name.rfind("::");
        if (at != std::string::npos && d.name[at + 2] == '~') return 'v';
        return d.full.find(") const") == std::string::npos ? 'v' : 0;
    }
    std::string name = format == Format::MachO && symbol[0] == '_' ? symbol + 1 : symbol;
    if (const size_t bang = name.rfind('!'); bang != std::string::npos) name = name.substr(bang + 1);
    if (kNothing.count(name) || (format != Format::PE && kNothingOnUnix.count(name))) return 'v';
    if (kWhole.count(name)) return 0;
    if (format != Format::PE) {
        if (name == "atof" || name == "strtod" || name == "__isoc23_strtod" || name == "drand48" || name == "erand48" || name == "difftime") return 'd';
        if (name == "strtof" || name == "__isoc23_strtof") return 'f';
    }
    const CSignature* k = cSignature(name);
    if (!k || k->kinds[0] != 'f') return 0;
    return name.back() == 'f' && name != "erf" ? 'f' : 'd';
}

}
