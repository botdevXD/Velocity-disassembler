void __stack_chk_fail(void);
__attribute__((visibility("hidden"), noreturn)) void __stack_chk_fail_local(void) { __stack_chk_fail(); __builtin_unreachable(); }
