#include <mach/kmod.h>

#define T2_STR_INNER(x) #x
#define T2_STR(x) T2_STR_INNER(x)

extern kern_return_t _start(kmod_info_t *ki, void *data);
extern kern_return_t _stop(kmod_info_t *ki, void *data);

__private_extern__ kmod_start_func_t *_realmain = 0;
__private_extern__ kmod_stop_func_t *_antimain = 0;
__private_extern__ int _kext_apple_cc = __APPLE_CC__;

KMOD_EXPLICIT_DECL(org.t2tahoefixup.T2WLANHashstore, T2_STR(MODULE_VERSION), _start, _stop)
