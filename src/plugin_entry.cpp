#include <Headers/kern_api.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>

#include "t2_acm.hpp"
#include "t2_config.hpp"
#include "t2_identity.hpp"
#include "t2_vfs.hpp"
#include "t2_wlan.hpp"

namespace {

const char *kextPathACM =
	"/System/Library/Extensions/AppleCredentialManager.kext/Contents/MacOS/AppleCredentialManager";
const char *kextPathEfiNvram =
	"/System/Library/Extensions/AppleEFIRuntime.kext/Contents/PlugIns/AppleEFINVRAM.kext/Contents/MacOS/AppleEFINVRAM";
const char *kextPathWlanCore =
	"/System/Library/Extensions/AppleBCMWLANCoreMac.kext/Contents/MacOS/AppleBCMWLANCoreMac";
const char *kextPathImage4 =
	"/System/Library/Extensions/AppleImage4.kext/Contents/MacOS/AppleImage4";

KernelPatcher::KextInfo kextList[] = {
	{
		"com.apple.driver.AppleCredentialManager",
		&kextPathACM,
		1,
		{true, false, false, false, false, false},
		{},
		KernelPatcher::KextInfo::Unloaded
	},
	{
		"com.apple.driver.AppleEFINVRAM",
		&kextPathEfiNvram,
		1,
		{true, false, false, false, false, false},
		{},
		KernelPatcher::KextInfo::Unloaded
	},
	{
		"com.apple.driver.AppleBCMWLANCoreMac",
		&kextPathWlanCore,
		1,
		{true, false, false, false, false, false},
		{},
		KernelPatcher::KextInfo::Unloaded
	},
	{
		"com.apple.security.AppleImage4",
		&kextPathImage4,
		1,
		{true, false, false, false, false, false},
		{},
		KernelPatcher::KextInfo::Unloaded
	},
};

void processKernel(KernelPatcher &patcher) {
	if (getKernelVersion() < KernelVersion::Tahoe) {
		t2fixup::state.isDormant = true;
		kextList[1].switchOff();
		kextList[2].switchOff();
		kextList[3].switchOff();
		return;
	}

	t2fixup::checkNativeSupport();
	if (t2fixup::state.isNativeSupported) {
		kextList[1].switchOff();
		kextList[2].switchOff();
		kextList[3].switchOff();
		SYSLOG("t2fixup", "Native model officially Tahoe-supported; skipping all hooks");
		return;
	}

	t2fixup::hookAcmSymbols(patcher, KernelPatcher::KernelID);

	if (t2fixup::state.isDormant) {
		kextList[1].switchOff();
		kextList[2].switchOff();
		kextList[3].switchOff();
		SYSLOG("t2fixup", "Staying dormant; sysctl and VFS hooks disabled");
		return;
	}

	if (t2fixup::state.noApBoardFix) {
		kextList[1].switchOff();
		kextList[3].switchOff();
	}

	if (!t2fixup::state.isDroppedWifiModel || t2fixup::state.noBtCoexFix) {
		kextList[2].switchOff();
		if (t2fixup::state.noBtCoexFix && t2fixup::state.isDroppedWifiModel) {
			SYSLOG("t2fixup", "AppleBCMWLANCoreMac BT-coex guard disabled via -t2nobtcoexfix");
		}
	}

	if (!t2fixup::installSysctlHooks(patcher)) {
		kextList[1].switchOff();
		kextList[2].switchOff();
		kextList[3].switchOff();
		return;
	}

	t2fixup::installNvramHooks(patcher);
	t2fixup::hookImage4Symbols(patcher, KernelPatcher::KernelID);
	t2fixup::injectDeviceTreeProperties();
	t2fixup::injectIOServiceProperties();
	t2fixup::installVfsHooks(patcher);
	if (t2fixup::state.isDroppedWifiModel && !t2fixup::state.noBtCoexFix)
		t2fixup::hookWlanBtCoexSymbols(patcher, KernelPatcher::KernelID);

	SYSLOG("t2fixup", "Kernel initialization complete");
}

void onPatcherLoad(void *, KernelPatcher &patcher) {
	processKernel(patcher);
}

void onKextLoad(void *, KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
	if (getKernelVersion() < KernelVersion::Tahoe || t2fixup::state.isNativeSupported ||
	    index == KernelPatcher::KextInfo::Unloaded) {
		return;
	}

	if (index == kextList[0].loadIndex && !t2fixup::state.noAcmFix)
		t2fixup::hookAcmSymbols(patcher, index, address, size);
	else if (index == kextList[1].loadIndex && !t2fixup::state.isDormant && !t2fixup::state.noApBoardFix)
		t2fixup::hookEfiNvramSymbols(patcher, index, address, size);
	else if (index == kextList[2].loadIndex && !t2fixup::state.isDormant &&
	         t2fixup::state.isDroppedWifiModel && !t2fixup::state.noBtCoexFix)
		t2fixup::hookWlanBtCoexSymbols(patcher, index, address, size);
	else if (index == kextList[3].loadIndex && !t2fixup::state.isDormant && !t2fixup::state.noApBoardFix)
		t2fixup::hookImage4Symbols(patcher, index, address, size);
}

#ifndef T2_BUILD_TAG
#define T2_BUILD_TAG "local"
#endif

void pluginStart() {
	SYSLOG("t2fixup", "T2TahoeFixup %s (%s) starting", xStringify(MODULE_VERSION), T2_BUILD_TAG);

	if (getKernelVersion() < KernelVersion::Tahoe)
		return;

	t2fixup::readBootArguments();

	auto err = lilu.onPatcherLoad(onPatcherLoad, nullptr);
	if (err != LiluAPI::Error::NoError) {
		SYSLOG("t2fixup", "Failed to register onPatcherLoad callback (%d)", err);
	}

	err = lilu.onKextLoad(kextList, arrsize(kextList), onKextLoad, nullptr);
	if (err != LiluAPI::Error::NoError) {
		SYSLOG("t2fixup", "Failed to register onKextLoad callback (%d)", err);
	}
}

const char *bootargOff[] = { "-t2tahoefixupoff", "-t2off" };
const char *bootargDebug[] = { "-t2tahoefixupdbg", "-t2dbg" };
const char *bootargBeta[] = { "-t2tahoefixupbeta", "-t2beta" };

} // namespace

PluginConfiguration ADDPR(config) {
	xStringify(PRODUCT_NAME),
	parseModuleVersion(xStringify(MODULE_VERSION)),
	LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery | LiluAPI::AllowSafeMode,
	bootargOff,
	arrsize(bootargOff),
	bootargDebug,
	arrsize(bootargDebug),
	bootargBeta,
	arrsize(bootargBeta),
	KernelVersion::Tahoe,
	KernelVersion::Tahoe,
	pluginStart
};
