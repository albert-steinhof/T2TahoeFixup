#include "t2_config.hpp"
#include "t2_manifest.hpp"

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IORegistryEntry.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSString.h>
#include <pexpert/pexpert.h>
#include <string.h>

extern "C" EXPORT const char *const kDroppedBoardIds[] = {
	"Mac-937A206F2EE63C01", // MacBookPro15,1
	"Mac-1E7E29AD0135F9BC", // MacBookPro15,3
	"Mac-827FB448E656EC26", // MacBookPro15,2
	"Mac-53FDB3D8DB8CA971", // MacBookPro15,4
	"Mac-E7203C0F68AA0004", // MacBookPro16,3
	"Mac-7BA5B2D9E42DDD94", // iMacPro1,1
	"Mac-827FAC58A8FDFA22", // MacBookAir8,1
	"Mac-226CB3C6A851A671", // MacBookAir8,2
	"Mac-0CFF9C7C2B63DF8D", // MacBookAir9,1
	"Mac-7BA5B2DFE22DDD8C", // Macmini8,1
	nullptr
};

extern "C" EXPORT const char *const kDroppedBoardModels[] = {
	"j680ap",
	"j137ap",
	"j140kap",
	"j140aap",
	"j132ap",
	"j174ap",
	"j780ap",
	"j213ap",
	"j223ap",
	"j230kap",
	nullptr
};

namespace t2fixup {

T2State state {
	"j214kap",              // activeBridgeModel
	"Mac-5F9802EFE386AA28", // activeBoardId
	false,                  // isDebug
	false,                  // isForced
	false,                  // isDormant
	false,                  // isNativeSupported
	false,                  // isDroppedWifiModel
	true,                   // noAcmFix
	false,                  // noApBoardFix
	false,                  // noVfsFix
	false,                  // spoofBoardId
	false                   // noBtCoexFix
};

namespace {

struct NativeTahoeModel {
	const char *model;
	const char *boardId;
};

constexpr NativeTahoeModel kNativeTahoeModels[] = {
	{ "MacBookPro16,1", "Mac-E1008331FDC96864" },
	{ "MacBookPro16,2", "Mac-5F9802EFE386AA28" },
	{ "MacBookPro16,4", "Mac-A61BADE1FDAD7B05" },
	{ "iMac20,1",       "Mac-CFF7D910A743CAAF" },
	{ "iMac20,2",       "Mac-AF89B6D9451A490B" },
	{ "MacPro7,1",      "Mac-27AD2F918AE68F61" },
};

constexpr const char *kInstallerTargets[] = {
	"osinstallersetupd",
	"MobileSoftwareUpdate",
	"OSInstaller",
	"OSISetup",
	"startosinstall",
	"installer",
	"UpdateBrain",
	"softwareupdated",
	"InstallAssistant",
	"bridgeOSUpdate",
	"bridgeosupdated",
	"FirmwareUpdateLauncher",
	"efiupdater",
	"system_installd",
	"installd",
	"com.apple.Mobile",
	"com.apple.MobileSoftwareUpdate.UpdateBrainService",
	"UpdateBrainService",
	"Cryptegraft",
	"cryptegraft",
	"remoted",
	"eoshostd",
	"Installer Progress",
	"OSUpdateAssistant",
	"osupdateassistd",
	"osupdateassist",
	"macOS Update Assistant",
	"macOS-Updateassistent",
	"macOS-Updateass",
	"mobileassetd",
	"Install macOS",
};

bool hasBootFlag(const char *arg) {
	char dummy[8] {};
	return PE_parse_boot_argn(arg, dummy, sizeof(dummy));
}

bool iequalsN(const char *a, const char *b, size_t n) {
	for (size_t i = 0; i < n; ++i) {
		if (asciiLower(a[i]) != asciiLower(b[i]))
			return false;
	}
	return true;
}

void inspectT2FirmwareIdentity(bool &outDroppedT2, bool &outDroppedWifi) {
	outDroppedT2 = false;
	outDroppedWifi = false;

	IORegistryEntry *options = IORegistryEntry::fromPath("/options", gIODTPlane);
	if (!options)
		return;

	if (OSObject *apBoardObj = options->copyProperty("94B73556-2197-4702-82A8-3E1337DAFBFB:ApBoardID")) {
		if (auto *apBoardData = OSDynamicCast(OSData, apBoardObj)) {
			unsigned int len = apBoardData->getLength();
			if (len > 0 && len <= sizeof(uint32_t)) {
				uint32_t boardId = 0;
				memcpy(&boardId, apBoardData->getBytesNoCopy(), len);
				if (isDroppedApBoardId(boardId)) {
					outDroppedT2 = true;
					outDroppedWifi = isDroppedWifiApBoardId(boardId);
					SYSLOG("t2fixup", "Dropped T2 firmware ApBoardID 0x%02x detected%s; staying active",
					       boardId, outDroppedWifi ? " (dropped Wi-Fi model)" : "");
				}
			}
		}
		apBoardObj->release();
	}

	if (!outDroppedT2) {
		if (OSObject *hwModelObj = options->copyProperty("94B73556-2197-4702-82A8-3E1337DAFBFB:HardwareModel")) {
			const char *bytes = nullptr;
			size_t len = 0;
			if (auto *hwData = OSDynamicCast(OSData, hwModelObj)) {
				bytes = static_cast<const char *>(hwData->getBytesNoCopy());
				len = hwData->getLength();
			} else if (auto *hwStr = OSDynamicCast(OSString, hwModelObj)) {
				bytes = hwStr->getCStringNoCopy();
				len = hwStr->getLength();
			}
			if (bytes && len > 0 && isDroppedBridgeModel(bytes, len)) {
				outDroppedT2 = true;
				outDroppedWifi = isDroppedWifiBridgeModel(bytes, len);
				size_t printLen = len;
				while (printLen > 0 && bytes[printLen - 1] == '\0')
					--printLen;
				SYSLOG("t2fixup", "Dropped T2 firmware HardwareModel %.*s detected%s; staying active",
				       static_cast<int>(printLen), bytes, outDroppedWifi ? " (dropped Wi-Fi model)" : "");
			}
			hwModelObj->release();
		}
	}

	options->release();
}

} // namespace

void readBootArguments() {
	// Lilu's plugin_start.cpp invokes pluginStart() before parsing -liludbgall into
	// ADDPR(debugEnabled), so parse -liludbgall here directly as well.
	state.isDebug = ADDPR(debugEnabled) || hasBootFlag("-t2tahoefixupdbg") ||
	                hasBootFlag("-t2dbg") || hasBootFlag("-liludbgall");
	state.isForced = hasBootFlag("-t2tahoeforce");
	state.isDormant = hasBootFlag("-t2tahoedormant");
	// Keep real hardware SEP/ACM active by default; opt in to software fallback via -t2acmfallback.
	state.noAcmFix = !hasBootFlag("-t2acmfallback") || hasBootFlag("-t2noacmfix");
	state.noApBoardFix = hasBootFlag("-t2noapboardfix");
	state.noVfsFix = hasBootFlag("-t2novfs");
	state.spoofBoardId = hasBootFlag("-t2spoofboard");
	state.noBtCoexFix = hasBootFlag("-t2nobtcoexfix");

	char bridgeBuf[sizeof(state.activeBridgeModel)] {};
	if (PE_parse_boot_argn("t2tahoe-bridge", bridgeBuf, sizeof(bridgeBuf)) && bridgeBuf[0] != '\0') {
		strlcpy(state.activeBridgeModel, bridgeBuf, sizeof(state.activeBridgeModel));
	} else {
		strlcpy(state.activeBridgeModel, kDefaultBridgeModel, sizeof(state.activeBridgeModel));
	}
	for (size_t i = 0; state.activeBridgeModel[i] != '\0'; ++i)
		state.activeBridgeModel[i] = asciiLower(state.activeBridgeModel[i]);

	char boardBuf[sizeof(state.activeBoardId)] {};
	if (PE_parse_boot_argn("t2tahoe-board", boardBuf, sizeof(boardBuf)) && boardBuf[0] != '\0') {
		strlcpy(state.activeBoardId, boardBuf, sizeof(state.activeBoardId));
	} else {
		strlcpy(state.activeBoardId, kDefaultBoardId, sizeof(state.activeBoardId));
	}

	if (state.isDormant)
		SYSLOG("t2fixup", "Dormancy forced via -t2tahoedormant boot-arg");
	else if (state.isForced)
		SYSLOG("t2fixup", "Active mode forced via -t2tahoeforce boot-arg");

	SYSLOG_COND(state.isDebug, "t2fixup", "Configuration: Bridge=%s Board=%s Forced=%d AcmFallback=%d SpoofBoardId=%d NoBtCoexFix=%d",
	            state.activeBridgeModel, state.activeBoardId, state.isForced ? 1 : 0,
	            state.noAcmFix ? 0 : 1, state.spoofBoardId ? 1 : 0, state.noBtCoexFix ? 1 : 0);
}

void checkNativeSupport() {
	state.isNativeSupported = false;
	state.isDroppedWifiModel = false;
	if (!gIODTPlane)
		return;

	// T2 firmware protects Apple Secure Boot NVRAM variables from OpenCore SetVariable
	// overrides, so check them first before trusting spoofable SMBIOS model/board-id.
	// Detect dropped-Wi-Fi models before any -t2tahoeforce return and before
	// injectDeviceTreeProperties() rewrites IODeviceTree:/board-id.
	bool droppedT2 = false;
	bool droppedWifi = false;
	inspectT2FirmwareIdentity(droppedT2, droppedWifi);
	if (droppedWifi)
		state.isDroppedWifiModel = true;
	if (droppedT2)
		return;

	IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
	if (!root)
		return;

	auto *modelData = OSDynamicCast(OSData, root->getProperty("model"));
	auto *boardData = OSDynamicCast(OSData, root->getProperty("board-id"));

	const char *boardStr = "";
	size_t boardLen = 0;
	if (boardData && boardData->getLength() > 0) {
		boardStr = static_cast<const char *>(boardData->getBytesNoCopy());
		boardLen = strnlen(boardStr, boardData->getLength());
		if (isDroppedWifiBoardId(boardStr, boardLen)) {
			state.isDroppedWifiModel = true;
			SYSLOG("t2fixup", "Dropped Wi-Fi board-id %.*s detected",
			       static_cast<int>(boardLen), boardStr);
		}
	}

	if (state.isForced) {
		root->release();
		return;
	}

	if (modelData && modelData->getLength() > 0) {
		const char *modelStr = static_cast<const char *>(modelData->getBytesNoCopy());
		size_t modelLen = strnlen(modelStr, modelData->getLength());

		for (const auto &native : kNativeTahoeModels) {
			size_t nModelLen = strlen(native.model);
			size_t nBoardLen = strlen(native.boardId);
			if (modelLen == nModelLen && strncmp(modelStr, native.model, nModelLen) == 0 &&
			    boardLen == nBoardLen && strncmp(boardStr, native.boardId, nBoardLen) == 0) {
				state.isNativeSupported = true;
				state.isDormant = true;
				SYSLOG("t2fixup", "Genuine native Tahoe model %s (%s); staying dormant", native.model, native.boardId);
				root->release();
				return;
			}
		}

		for (const auto &native : kNativeTahoeModels) {
			size_t nModelLen = strlen(native.model);
			if (modelLen == nModelLen && strncmp(modelStr, native.model, nModelLen) == 0) {
				if (boardLen > 0) {
					SYSLOG("t2fixup", "Spoofed model %s detected on dropped board %.*s; T2TahoeFixup active",
					       native.model, static_cast<int>(boardLen), boardStr);
				} else {
					SYSLOG("t2fixup", "Spoofed model %s detected on dropped board unknown; T2TahoeFixup active",
					       native.model);
				}
				break;
			}
		}
	}

	root->release();
}

bool isNativeTahoeBoardId(const char *boardId, size_t len) {
	if (!boardId)
		return false;
	for (const auto &native : kNativeTahoeModels) {
		if (strlen(native.boardId) == len && iequalsN(boardId, native.boardId, len))
			return true;
	}
	return false;
}

bool isInstallerProcess(const char *name) {
	if (!name || name[0] == '\0')
		return false;

	size_t nameLen = strlen(name);
	for (const char *target : kInstallerTargets) {
		if (strcmp(name, target) == 0)
			return true;

		size_t targetLen = strlen(target);
		// BSD p_comm truncates process names at 16 characters.
		if (nameLen == 16 && targetLen >= 17 && strncmp(name, target, 16) == 0)
			return true;

		if (strncmp(name, target, targetLen) == 0)
			return true;
	}
	return false;
}

} // namespace t2fixup
