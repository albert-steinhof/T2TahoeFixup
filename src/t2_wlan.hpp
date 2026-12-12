#ifndef T2_WLAN_HPP
#define T2_WLAN_HPP

#include <Headers/kern_patcher.hpp>
#include <stddef.h>

namespace t2fixup {

void hookWlanBtCoexSymbols(KernelPatcher &patcher, size_t index, mach_vm_address_t address = 0, size_t size = 0);

} // namespace t2fixup

#endif // T2_WLAN_HPP
