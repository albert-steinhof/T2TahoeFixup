#ifndef T2_CONFIG_HPP
#define T2_CONFIG_HPP

#include <Headers/kern_util.hpp>
#include <stddef.h>
#include <stdint.h>

extern "C" EXPORT const char *const kDroppedBoardIds[];
extern "C" EXPORT const char *const kDroppedBoardModels[];

namespace t2fixup {

constexpr size_t kDroppedBoardCount = 10;
constexpr const char *kDefaultBridgeModel = "j214kap";
constexpr const char *kDefaultBoardId = "Mac-5F9802EFE386AA28";
constexpr const char *kDefaultSpoofModel = "MacBookPro16,2";

struct T2State {
	char activeBridgeModel[32];
	char activeBoardId[32];
	bool isDebug;
	bool isForced;
	bool isDormant;
	bool isNativeSupported;
	bool noAcmFix;
	bool noApBoardFix;
	bool noVfsFix;
};

extern T2State state;

void readBootArguments();
void checkNativeSupport();

bool isNativeTahoeBoardId(const char *boardId, size_t len);
bool isInstallerProcess(const char *name);
bool isStage1UnarchiveProcess(const char *name);
bool isStage2UpdateProcess(const char *name);

inline char asciiLower(char c) {
	return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

} // namespace t2fixup

#endif // T2_CONFIG_HPP
