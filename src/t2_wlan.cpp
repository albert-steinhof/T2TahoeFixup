#include "t2_wlan.hpp"
#include "t2_config.hpp"

#include <IOKit/IOReturn.h>
#include <stdint.h>
#include <string.h>

namespace t2fixup {

namespace {

using t_setBtCoexProfile = IOReturn (*)(void *self, const void *profile);
using t_getBtCoexProfile = IOReturn (*)(void *self, void *profile);
using t_setBtCoexProfileActive = IOReturn (*)(void *self, void *activeData);
using t_getBtCoexProfileActive = IOReturn (*)(void *self, void *activeData);

t_setBtCoexProfile orgSetBtCoexProfile = nullptr;
t_getBtCoexProfile orgGetBtCoexProfile = nullptr;
t_setBtCoexProfileActive orgSetBtCoexProfileActive = nullptr;
t_getBtCoexProfileActive orgGetBtCoexProfileActive = nullptr;

bool loggedSetProfileOnce = false;

bool shouldGuardBtCoex() {
	return !state.isNativeSupported && !state.isDormant &&
	       state.isDroppedWifiModel && !state.noBtCoexFix;
}

// Older donor BCM4355/BCM4377b firmware rejects Tahoe's UCM btc_profile iovar
// with BCME_BADLEN, which AppleBCMWLANCommander treats as fatal (trapDevice
// 0xdead0002 -> watchdog FLR reset). Returning kIOReturnUnsupported matches
// AppleBCMWLANInfraProtocol::setBTCOEX_EXT_PROFILE while leaving static
// PlatformConfig bcom.btc.params intact.
IOReturn hookSetBtCoexProfile(void *self, const void *profile) {
	if (!shouldGuardBtCoex())
		return orgSetBtCoexProfile ? orgSetBtCoexProfile(self, profile) : kIOReturnUnsupported;

	uint16_t version = 0;
	uint8_t profileCount = 0;
	uint8_t profileIndex = 0;
	if (profile) {
		const auto *bytes = static_cast<const uint8_t *>(profile);
		memcpy(&version, bytes, sizeof(version));
		profileCount = bytes[3];
		profileIndex = bytes[4];
	}

	if (!__atomic_exchange_n(&loggedSetProfileOnce, true, __ATOMIC_ACQ_REL)) {
		SYSLOG("t2fixup",
		       "AppleBCMWLANCore::setBTCOEX_PROFILE guarded (ver=%u count=%u idx=%u) -> kIOReturnUnsupported",
		       version, profileCount, profileIndex);
	} else {
		SYSLOG_COND(state.isDebug, "t2fixup",
		            "AppleBCMWLANCore::setBTCOEX_PROFILE guarded (ver=%u count=%u idx=%u) -> kIOReturnUnsupported",
		            version, profileCount, profileIndex);
	}
	return kIOReturnUnsupported;
}

IOReturn hookGetBtCoexProfile(void *self, void *profile) {
	if (!shouldGuardBtCoex())
		return orgGetBtCoexProfile ? orgGetBtCoexProfile(self, profile) : kIOReturnUnsupported;

	SYSLOG_COND(state.isDebug, "t2fixup",
	            "AppleBCMWLANCore::getBTCOEX_PROFILE guarded -> kIOReturnUnsupported");
	return kIOReturnUnsupported;
}

IOReturn hookSetBtCoexProfileActive(void *self, void *activeData) {
	if (!shouldGuardBtCoex())
		return orgSetBtCoexProfileActive ? orgSetBtCoexProfileActive(self, activeData) : kIOReturnUnsupported;

	SYSLOG_COND(state.isDebug, "t2fixup",
	            "AppleBCMWLANCore::setBTCOEX_PROFILE_ACTIVE guarded -> kIOReturnUnsupported");
	return kIOReturnUnsupported;
}

IOReturn hookGetBtCoexProfileActive(void *self, void *activeData) {
	if (!shouldGuardBtCoex())
		return orgGetBtCoexProfileActive ? orgGetBtCoexProfileActive(self, activeData) : kIOReturnUnsupported;

	SYSLOG_COND(state.isDebug, "t2fixup",
	            "AppleBCMWLANCore::getBTCOEX_PROFILE_ACTIVE guarded -> kIOReturnUnsupported");
	return kIOReturnUnsupported;
}

template <typename Fn>
bool routeWlanSymbol(KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size,
                     const char *symbol, Fn hookFn, Fn &origFn) {
	if (origFn)
		return true;

	KernelPatcher::RouteRequest req(symbol, hookFn, origFn);
	if (patcher.routeMultiple(index, &req, 1, address, size))
		return true;

	auto err = patcher.getError();
	if (index != KernelPatcher::KernelID) {
		SYSLOG("t2fixup", "Failed to hook %s in AppleBCMWLANCoreMac (%d)", symbol, err);
	}
	patcher.clearError();
	origFn = nullptr;
	return false;
}

} // namespace

void hookWlanBtCoexSymbols(KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
	if (!shouldGuardBtCoex())
		return;

	size_t hooked = 0;
	if (routeWlanSymbol(patcher, index, address, size,
	                    "__ZN16AppleBCMWLANCore17setBTCOEX_PROFILEEPK25apple80211_btcoex_profile",
	                    hookSetBtCoexProfile, orgSetBtCoexProfile)) {
		++hooked;
	}
	if (routeWlanSymbol(patcher, index, address, size,
	                    "__ZN16AppleBCMWLANCore17getBTCOEX_PROFILEEP25apple80211_btcoex_profile",
	                    hookGetBtCoexProfile, orgGetBtCoexProfile)) {
		++hooked;
	}
	if (routeWlanSymbol(patcher, index, address, size,
	                    "__ZN16AppleBCMWLANCore24setBTCOEX_PROFILE_ACTIVEEP37apple80211_btcoex_profile_active_data",
	                    hookSetBtCoexProfileActive, orgSetBtCoexProfileActive)) {
		++hooked;
	}
	if (routeWlanSymbol(patcher, index, address, size,
	                    "__ZN16AppleBCMWLANCore24getBTCOEX_PROFILE_ACTIVEEP37apple80211_btcoex_profile_active_data",
	                    hookGetBtCoexProfileActive, orgGetBtCoexProfileActive)) {
		++hooked;
	}

	if (hooked > 0) {
		SYSLOG("t2fixup", "Hooked AppleBCMWLANCore BT-coex profile guards (%zu/4, id=%zu)", hooked, index);
	}
}

} // namespace t2fixup
