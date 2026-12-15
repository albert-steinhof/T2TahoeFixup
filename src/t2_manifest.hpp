#ifndef T2_MANIFEST_HPP
#define T2_MANIFEST_HPP

#include <stddef.h>
#include <stdint.h>

namespace t2fixup {

constexpr size_t kDroppedIdentityCount = 10;
constexpr size_t kMaxManifestSize = 16 * 1024 * 1024;
constexpr size_t kMaxPatchedManifestSize = 32 * 1024 * 1024;
constexpr size_t kMaxTemplateDicts = 8;

struct DroppedT2Identity {
	const char *bridgeModel;   // Info -> DeviceClass, e.g. "j174ap"
	const char *apBoardId;     // ApBoardID (ChipID 0x8012), e.g. "0x0E"
	const char *apTarget;      // Ap,Target, e.g. "J174MacAP"
	const char *apTargetType;  // Ap,TargetType, e.g. "j174mac"
};

extern const DroppedT2Identity kDroppedT2Identities[kDroppedIdentityCount];

using ManifestAllocFn = void *(*)(size_t size);
using ManifestFreeFn = void (*)(void *ptr, size_t size);

enum class CloneManifestResult : uint8_t {
	Patched,
	AlreadyCovered,
	Failed,
};

CloneManifestResult cloneBuildManifest(const char *src, size_t srcLen,
                                       const char *preferredBridgeModel,
                                       const char *fallbackBridgeModel,
                                       ManifestAllocFn allocFn,
                                       ManifestFreeFn freeFn,
                                       char **outBuf,
                                       size_t *outLen,
                                       size_t *outAllocSize,
                                       size_t *outClonedCount);

bool normalizeVfsPath(const char *inPath, char *outPath, size_t outSize);
bool normalizedPathEquals(const char *a, const char *b);
bool joinRelativeVfsPath(const char *baseDir, const char *relPath, char *outPath, size_t outSize);

constexpr size_t kShadowDirCount = 3;
extern const char *const kShadowManifestDirs[kShadowDirCount];

bool isShadowManifestPath(const char *path);
bool isHashVerifiedManifestPath(const char *path);
bool formatShadowManifestPath(const char *dir, size_t slotIdx, char *outPath, size_t outSize);

constexpr uint32_t kDefaultTargetApBoardId = 0x3E; // j214kap (MacBookPro16,2)

enum class SecureBootNvramVar : uint8_t {
	None,
	ApBoardID,
	HardwareModel,
	BridgeOSHardwareModel,
};

SecureBootNvramVar classifySecureBootNvramKey(const char *key);
uint32_t resolveTargetApBoardId(const char *bridgeModel);
bool isDroppedApBoardId(uint32_t boardId);
bool isDroppedBridgeModel(const char *model, size_t len);
bool isDroppedWifiApBoardId(uint32_t boardId);
bool isDroppedWifiBridgeModel(const char *model, size_t len);
bool isDroppedWifiBoardId(const char *boardId, size_t len);
bool isApBoardIdSpoofProcess(const char *procName);
bool isBuildManifestPatchProcess(const char *procName);
bool isStage1UnarchiveProcess(const char *procName);
bool isStage2UpdateProcess(const char *procName);
bool isVfsManifestAliasProcess(const char *procName);

// XNU bsd/sys/vnode.h componentname operation mask and enum path_operation
// values verified against macOS 26.7.3 (XNU 25.6.0 KDK).
constexpr uint32_t kNameiOpLookup = 0U;
constexpr uint32_t kNameiOpMask = 0x3U;
constexpr uint32_t kPathOpLookup = 0U;
constexpr uint32_t kPathOpOpen = 4U;
constexpr uint32_t kPathOpAccess = 13U;
constexpr uint32_t kPathOpReadlink = 15U;
constexpr uint32_t kPathOpGetattr = 16U;
constexpr uint32_t kPathOpCopyfile = 19U;
constexpr uint32_t kPathOpGetxattr = 26U;
constexpr uint32_t kPathOpListxattr = 29U;

bool isReadOnlyManifestNameiOp(uint32_t cnNameiop, uint32_t niOp);
bool isWifiFirmwareLoaderProcess(const char *procName);
bool isWifiFirmwareRedirectCandidate(const char *path);
bool shouldRedirectWifiFirmwarePath(const char *path, char *outPath, size_t outSize);

} // namespace t2fixup

#endif // T2_MANIFEST_HPP
