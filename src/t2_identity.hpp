#ifndef T2_IDENTITY_HPP
#define T2_IDENTITY_HPP

#include <Headers/kern_patcher.hpp>

namespace t2fixup {

void injectDeviceTreeProperties();
void injectIOServiceProperties();
bool installSysctlHooks(KernelPatcher &patcher);
void installNvramHooks(KernelPatcher &patcher);
void hookEfiNvramSymbols(KernelPatcher &patcher, size_t index, mach_vm_address_t address = 0, size_t size = 0);
void hookImage4Symbols(KernelPatcher &patcher, size_t index, mach_vm_address_t address = 0, size_t size = 0);

} // namespace t2fixup

#endif // T2_IDENTITY_HPP
