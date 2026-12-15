#include "t2_vfs.hpp"
#include "t2_config.hpp"
#include "t2_manifest.hpp"

#include <IOKit/IOLib.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/mount.h>
#include <sys/proc.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace t2fixup {

static_assert(kDroppedIdentityCount == kDroppedBoardCount, "Dropped T2 table size mismatch");

namespace {

constexpr size_t kShadowSlotCount = 8;
constexpr size_t kShadowPathMax = 128;
constexpr size_t kPatchedCacheCount = 8;
constexpr size_t kVfsPathMax = 1024;
constexpr uint32_t kNameiUsedvp = 0x00400000U;
constexpr uint32_t kNameiContLookup = 0x00000002U;
constexpr uint32_t kNameiResolveBeneath = 0x00004000U;

// Verified against macOS 26.7.3 (XNU 25.6.0 KDK) struct nameidata:
//   +0x000: ni_dirp, +0x008: ni_segflg, +0x00c: ni_op (enum path_operation),
//   +0x020: ni_usedvp (start directory when USEDVP is set),
//   +0x028: ni_vp, +0x030: ni_dvp,
//   +0x150: ni_cnd.cn_nameiop (LOOKUP = 0, OPMASK = 0x3),
//   +0x154: ni_cnd.cn_flags (USEDVP = 0x00400000),
//   +0x190: ni_flag (NAMEI_CONTLOOKUP = 0x2, NAMEI_RESOLVE_BENEATH = 0x4000).
struct T2NameiData {
	user_addr_t ni_dirp;
	enum uio_seg ni_segflg;
	uint32_t ni_op;
	uint8_t pad0_[0x20 - (sizeof(user_addr_t) + sizeof(enum uio_seg) + sizeof(uint32_t))];
	vnode_t ni_usedvp;
	vnode_t ni_vp;
	vnode_t ni_dvp;
	uint8_t pad1_[0x150 - (0x30 + sizeof(vnode_t))];
	uint32_t cn_nameiop;
	uint32_t cn_flags;
	uint8_t pad2_[0x190 - 0x158];
	uint32_t ni_flag;
};
static_assert(offsetof(T2NameiData, ni_dirp) == 0x00, "T2NameiData::ni_dirp offset mismatch");
static_assert(offsetof(T2NameiData, ni_segflg) == 0x08, "T2NameiData::ni_segflg offset mismatch");
static_assert(offsetof(T2NameiData, ni_op) == 0x0c, "T2NameiData::ni_op offset mismatch");
static_assert(offsetof(T2NameiData, ni_usedvp) == 0x20, "T2NameiData::ni_usedvp offset mismatch");
static_assert(offsetof(T2NameiData, ni_vp) == 0x28, "T2NameiData::ni_vp offset mismatch");
static_assert(offsetof(T2NameiData, ni_dvp) == 0x30, "T2NameiData::ni_dvp offset mismatch");
static_assert(offsetof(T2NameiData, cn_nameiop) == 0x150, "T2NameiData::cn_nameiop offset mismatch");
static_assert(offsetof(T2NameiData, cn_flags) == 0x154, "T2NameiData::cn_flags offset mismatch");
static_assert(offsetof(T2NameiData, ni_flag) == 0x190, "T2NameiData::ni_flag offset mismatch");

// macOS 26 expanded struct vnode_attr to 456 bytes (0x1c8), larger than older
// MacKernelSDK headers (432 bytes / 0x1b0). Pad to 512 bytes for ABI safety.
struct PaddedVnodeAttr {
	union {
		struct vnode_attr va;
		uint8_t storage[512];
	};
};
static_assert(sizeof(PaddedVnodeAttr) >= 512 && sizeof(PaddedVnodeAttr) >= sizeof(struct vnode_attr),
              "PaddedVnodeAttr size insufficient for macOS 26 vnode_attr");

struct ShadowSlot {
	char sourcePath[kVfsPathMax];
	char shadowPath[kShadowPathMax];
	bool ready;
};

struct PatchedCacheEntry {
	char normalizedPath[kVfsPathMax];
	uint64_t fileSize;
	int64_t mtimeSec;
	bool valid;
};

using t_vfsContextKernel = vfs_context_t (*)(void);
using t_namei = int (*)(void *ndp);

t_vfsContextKernel fnVfsContextKernel = nullptr;
t_namei orgNamei = nullptr;

ShadowSlot sShadowSlots[kShadowSlotCount] {};
PatchedCacheEntry sPatchedCache[kPatchedCacheCount] {};
size_t sPatchedCacheNext = 0;
IOLock *sManifestLock = nullptr;
thread_t sManifestBuilderThread = nullptr;

// Scratch buffers serialized under sManifestLock to avoid nesting multiple 1 KB
// path arrays on the 16 KB x86_64 kernel stack before calling vnode_open().
char sCanonicalPathBuf[kVfsPathMax] {};
char sResolveDirBuf[kVfsPathMax] {};
char sResolvedPathBuf[kVfsPathMax] {};

vfs_context_t getKernelVfsContext(vfs_context_t fallback) {
	if (fnVfsContextKernel) {
		if (vfs_context_t kctx = fnVfsContextKernel())
			return kctx;
	}
	return fallback ? fallback : vfs_context_current();
}

void *kernelManifestAlloc(size_t size) {
	return IOMalloc(size);
}

void kernelManifestFree(void *ptr, size_t size) {
	if (ptr)
		IOFree(ptr, size);
}

const char *findShadowPathForSource(const char *sourcePath) {
	if (!sourcePath)
		return nullptr;
	for (size_t i = 0; i < kShadowSlotCount; ++i) {
		if (__atomic_load_n(&sShadowSlots[i].ready, __ATOMIC_ACQUIRE) &&
		    normalizedPathEquals(sShadowSlots[i].sourcePath, sourcePath)) {
			return sShadowSlots[i].shadowPath;
		}
	}
	return nullptr;
}

bool isCachedPatched(const char *normPath, uint64_t fileSize, int64_t mtimeSec) {
	for (size_t i = 0; i < kPatchedCacheCount; ++i) {
		if (sPatchedCache[i].valid &&
		    sPatchedCache[i].fileSize == fileSize &&
		    sPatchedCache[i].mtimeSec == mtimeSec &&
		    strcmp(sPatchedCache[i].normalizedPath, normPath) == 0) {
			return true;
		}
	}
	return false;
}

void recordCachedPatched(const char *normPath, uint64_t fileSize, int64_t mtimeSec) {
	for (size_t i = 0; i < kPatchedCacheCount; ++i) {
		if (sPatchedCache[i].valid && strcmp(sPatchedCache[i].normalizedPath, normPath) == 0) {
			sPatchedCache[i].fileSize = fileSize;
			sPatchedCache[i].mtimeSec = mtimeSec;
			return;
		}
	}
	PatchedCacheEntry &slot = sPatchedCache[sPatchedCacheNext % kPatchedCacheCount];
	++sPatchedCacheNext;
	strlcpy(slot.normalizedPath, normPath, sizeof(slot.normalizedPath));
	slot.fileSize = fileSize;
	slot.mtimeSec = mtimeSec;
	slot.valid = true;
}

bool isCurrentThreadManifestBuilder() {
	thread_t self = current_thread();
	return self && __atomic_load_n(&sManifestBuilderThread, __ATOMIC_ACQUIRE) == self;
}

class ManifestLockGuard {
public:
	ManifestLockGuard() : locked_(false) {
		if (sManifestLock) {
			IOLockLock(sManifestLock);
			__atomic_store_n(&sManifestBuilderThread, current_thread(), __ATOMIC_RELEASE);
			locked_ = true;
		}
	}

	~ManifestLockGuard() {
		if (locked_) {
			__atomic_store_n(&sManifestBuilderThread, nullptr, __ATOMIC_RELEASE);
			IOLockUnlock(sManifestLock);
		}
	}

	ManifestLockGuard(const ManifestLockGuard &) = delete;
	ManifestLockGuard &operator=(const ManifestLockGuard &) = delete;

	bool locked() const {
		return locked_;
	}

private:
	bool locked_;
};

bool isTokenBoundary(char c) {
	return c == '\0' || c == '/' || c == '.' || c == '-' || c == '_';
}

bool isHexChar(char c) {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

const char *findTokenCaseInsensitive(const char *path, size_t pathLen, const char *token, size_t tokenLen) {
	if (tokenLen == 0 || pathLen < tokenLen)
		return nullptr;

	size_t limit = pathLen - tokenLen;
	for (size_t i = 0; i <= limit; ++i) {
		size_t j = 0;
		while (j < tokenLen && asciiLower(path[i + j]) == asciiLower(token[j]))
			++j;
		if (j == tokenLen) {
			bool leftOk = (i == 0) || isTokenBoundary(path[i - 1]);
			bool rightOk = (i + tokenLen == pathLen) || isTokenBoundary(path[i + tokenLen]);
			if (leftOk && rightOk)
				return path + i;
		}
	}
	return nullptr;
}

bool replaceSpan(const char *path, size_t pathLen, size_t matchOff, size_t matchLen,
                 const char *replacement, char *outPath, size_t outSize) {
	size_t replLen = strlen(replacement);
	size_t tailLen = pathLen - (matchOff + matchLen);
	size_t totalLen = matchOff + replLen + tailLen;
	if (totalLen + 1 > outSize)
		return false;

	memcpy(outPath, path, matchOff);
	memcpy(outPath + matchOff, replacement, replLen);
	memcpy(outPath + matchOff + replLen, path + matchOff + matchLen, tailLen + 1);
	return true;
}

bool isManifestCandidatePath(const char *path) {
	static constexpr const char *kExcluded[] = {
		"USBCUpdater", "UpdateBundle", "AssetData", ".bom", "Config.plist", "Locked Files"
	};
	for (const char *ex : kExcluded) {
		if (strstr(path, ex) != nullptr)
			return false;
	}

	// Exclude raw trustcache payloads, but allow per-model trustcache .im4m manifests
	// (e.g. BaseSystem.dmg.x86.trustcache.<model>.im4m).
	if (strstr(path, "trustcache") != nullptr && strstr(path, ".im4m") == nullptr)
		return false;

	static constexpr const char *kIncluded[] = {
		"root_hash", "RootHash", ".im4m", "mtree", "manifest", "Manifest"
	};
	for (const char *inc : kIncluded) {
		if (strstr(path, inc) != nullptr)
			return true;
	}
	return false;
}

bool shouldAliasManifest(const char *path, char *outPath, size_t outSize) {
	if (!path || !outPath || outSize == 0)
		return false;

	if (!isManifestCandidatePath(path))
		return false;

	size_t pathLen = strlen(path);

	for (size_t i = 0; kDroppedBoardIds[i] != nullptr; ++i) {
		size_t tokLen = strlen(kDroppedBoardIds[i]);
		if (const char *m = findTokenCaseInsensitive(path, pathLen, kDroppedBoardIds[i], tokLen))
			return replaceSpan(path, pathLen, static_cast<size_t>(m - path), tokLen,
			                   state.activeBoardId, outPath, outSize);
	}

	constexpr size_t kBoardIdLen = 20; // "Mac-" + 16 hex digits
	if (pathLen >= kBoardIdLen) {
		size_t limit = pathLen - kBoardIdLen;
		for (size_t i = 0; i <= limit; ++i) {
			if (asciiLower(path[i]) != 'm' || asciiLower(path[i + 1]) != 'a' ||
			    asciiLower(path[i + 2]) != 'c' || path[i + 3] != '-') {
				continue;
			}
			bool hexOk = true;
			for (size_t k = 4; k < kBoardIdLen; ++k) {
				if (!isHexChar(path[i + k])) {
					hexOk = false;
					break;
				}
			}
			if (!hexOk)
				continue;
			bool leftOk = (i == 0) || isTokenBoundary(path[i - 1]);
			bool rightOk = (i + kBoardIdLen == pathLen) || isTokenBoundary(path[i + kBoardIdLen]);
			if (!leftOk || !rightOk)
				continue;
			if (!isNativeTahoeBoardId(path + i, kBoardIdLen))
				return replaceSpan(path, pathLen, i, kBoardIdLen, state.activeBoardId, outPath, outSize);
		}
	}

	for (size_t i = 0; kDroppedBoardModels[i] != nullptr; ++i) {
		size_t tokLen = strlen(kDroppedBoardModels[i]);
		if (const char *m = findTokenCaseInsensitive(path, pathLen, kDroppedBoardModels[i], tokLen))
			return replaceSpan(path, pathLen, static_cast<size_t>(m - path), tokLen,
			                   state.activeBridgeModel, outPath, outSize);
	}

	return false;
}

__attribute__((noinline)) bool autoPatchBuildManifest(vnode_t vp, vfs_context_t ctx,
                                                      const char *sourcePath, bool allowInPlace,
                                                      const char **outShadowPath) {
	if (outShadowPath)
		*outShadowPath = nullptr;
	if (!vp || !ctx || !sourcePath || sourcePath[0] == '\0' || vnode_vtype(vp) != VREG)
		return false;

	sCanonicalPathBuf[0] = '\0';
	const char *canonicalPath = normalizeVfsPath(sourcePath, sCanonicalPathBuf, sizeof(sCanonicalPathBuf))
	                                ? sCanonicalPathBuf
	                                : sourcePath;

	if (const char *existingShadow = findShadowPathForSource(canonicalPath)) {
		if (outShadowPath)
			*outShadowPath = existingShadow;
		return true;
	}

	PaddedVnodeAttr pva {};
	struct vnode_attr &va = pva.va;
	VATTR_INIT(&va);
	VATTR_WANTED(&va, va_data_size);
	VATTR_WANTED(&va, va_modify_time);
	int attrErr = vnode_getattr(vp, &va, ctx);
	if (attrErr != 0 || !VATTR_IS_SUPPORTED(&va, va_data_size)) {
		SYSLOG("t2fixup", "autoPatchBuildManifest: vnode_getattr failed for %s (err=%d)",
		       canonicalPath, attrErr);
		return false;
	}

	uint64_t fileSize64 = va.va_data_size;
	int64_t mtimeSec = VATTR_IS_SUPPORTED(&va, va_modify_time) ? static_cast<int64_t>(va.va_modify_time.tv_sec) : 0;
	if (VATTR_IS_SUPPORTED(&va, va_modify_time) && isCachedPatched(canonicalPath, fileSize64, mtimeSec))
		return true;

	if (fileSize64 == 0) {
		SYSLOG_COND(state.isDebug, "t2fixup", "autoPatchBuildManifest: skipping empty %s", canonicalPath);
		return false;
	}
	if (fileSize64 > kMaxManifestSize) {
		SYSLOG("t2fixup", "autoPatchBuildManifest: skipping oversized %s (size=%llu, limit=%zu)",
		       canonicalPath, static_cast<unsigned long long>(fileSize64), kMaxManifestSize);
		return false;
	}

	size_t fileSize = static_cast<size_t>(fileSize64);
	size_t srcAlloc = fileSize + 1;
	char *srcBuf = static_cast<char *>(IOMalloc(srcAlloc));
	if (!srcBuf) {
		SYSLOG("t2fixup", "autoPatchBuildManifest: IOMalloc(%zu) failed for %s", srcAlloc, canonicalPath);
		return false;
	}

	int aresid = 0;
	int err = vn_rdwr(UIO_READ, vp, srcBuf, static_cast<int>(fileSize), 0, UIO_SYSSPACE,
	                  0, vfs_context_ucred(ctx), &aresid, vfs_context_proc(ctx));
	if (err != 0 || aresid != 0) {
		SYSLOG("t2fixup", "autoPatchBuildManifest: vn_rdwr(READ) failed for %s (err=%d, resid=%d)",
		       canonicalPath, err, aresid);
		IOFree(srcBuf, srcAlloc);
		return false;
	}
	srcBuf[fileSize] = '\0';

	char *patchedBuf = nullptr;
	size_t patchedLen = 0;
	size_t patchedAlloc = 0;
	size_t clonedCount = 0;
	CloneManifestResult cloneRes = cloneBuildManifest(srcBuf, fileSize,
	                                                  state.activeBridgeModel, kDefaultBridgeModel,
	                                                  kernelManifestAlloc, kernelManifestFree,
	                                                  &patchedBuf, &patchedLen, &patchedAlloc, &clonedCount);
	IOFree(srcBuf, srcAlloc);

	if (cloneRes == CloneManifestResult::AlreadyCovered) {
		if (VATTR_IS_SUPPORTED(&va, va_modify_time))
			recordCachedPatched(canonicalPath, fileSize64, mtimeSec);
		SYSLOG_COND(state.isDebug, "t2fixup", "autoPatchBuildManifest: %s already covers all dropped T2 models",
		            canonicalPath);
		return true;
	}
	if (cloneRes != CloneManifestResult::Patched || !patchedBuf) {
		SYSLOG("t2fixup", "autoPatchBuildManifest: cloneBuildManifest failed for %s (size=%zu, bridge=%s)",
		       canonicalPath, fileSize, state.activeBridgeModel);
		return false;
	}

	int writeErr = EROFS;
	if (allowInPlace && patchedLen <= INT32_MAX) {
		int wresid = 0;
		writeErr = vn_rdwr(UIO_WRITE, vp, patchedBuf, static_cast<int>(patchedLen), 0, UIO_SYSSPACE,
		                   0, vfs_context_ucred(ctx), &wresid, vfs_context_proc(ctx));
		if (writeErr == 0 && wresid == 0) {
			VATTR_INIT(&va);
			VATTR_SET(&va, va_data_size, patchedLen);
			vnode_setattr(vp, &va, ctx);

			VATTR_INIT(&va);
			VATTR_WANTED(&va, va_modify_time);
			if (vnode_getattr(vp, &va, ctx) == 0 && VATTR_IS_SUPPORTED(&va, va_modify_time)) {
				recordCachedPatched(canonicalPath, patchedLen, static_cast<int64_t>(va.va_modify_time.tv_sec));
			}

			SYSLOG("t2fixup", "autoPatchBuildManifest: in-place injected %zu identities into %s (%zu -> %zu bytes)",
			       clonedCount, canonicalPath, fileSize, patchedLen);
			IOFree(patchedBuf, patchedAlloc);
			return true;
		}
		SYSLOG("t2fixup", "autoPatchBuildManifest: in-place write failed for %s (err=%d, resid=%d)",
		       canonicalPath, writeErr, wresid);
	}

	size_t slotIdx = kShadowSlotCount;
	for (size_t i = 0; i < kShadowSlotCount; ++i) {
		if (!sShadowSlots[i].ready) {
			slotIdx = i;
			break;
		}
	}
	if (slotIdx >= kShadowSlotCount) {
		SYSLOG("t2fixup", "autoPatchBuildManifest: all %zu shadow slots occupied; skipping %s",
		       kShadowSlotCount, canonicalPath);
		IOFree(patchedBuf, patchedAlloc);
		return false;
	}

	ShadowSlot &slot = sShadowSlots[slotIdx];
	SYSLOG("t2fixup", "autoPatchBuildManifest: in-place write skipped/failed (%d) for %s; deploying shadow slot %zu",
	       writeErr, canonicalPath, slotIdx);

	char candidatePath[kShadowPathMax] {};
	bool deployed = false;
	for (size_t d = 0; d < kShadowDirCount; ++d) {
		if (!formatShadowManifestPath(kShadowManifestDirs[d], slotIdx, candidatePath, sizeof(candidatePath)))
			continue;

		vnode_t shadowVp = nullptr;
		int openErr = vnode_open(candidatePath, O_CREAT | O_TRUNC | FWRITE, 0644, 0, &shadowVp, ctx);
		if (openErr != 0 || !shadowVp) {
			SYSLOG("t2fixup", "autoPatchBuildManifest: shadow vnode_open(%s) failed (%d)",
			       candidatePath, openErr);
			continue;
		}

		int shadowResid = 0;
		int shadowWriteErr = (patchedLen <= INT32_MAX)
		                         ? vn_rdwr(UIO_WRITE, shadowVp, patchedBuf, static_cast<int>(patchedLen), 0,
		                                   UIO_SYSSPACE, 0, vfs_context_ucred(ctx), &shadowResid, vfs_context_proc(ctx))
		                         : EOVERFLOW;
		vnode_close(shadowVp, FWRITE, ctx);

		if (shadowWriteErr == 0 && shadowResid == 0) {
			deployed = true;
			break;
		}
		SYSLOG("t2fixup", "autoPatchBuildManifest: shadow write(%s) failed (err=%d, resid=%d)",
		       candidatePath, shadowWriteErr, shadowResid);
	}

	IOFree(patchedBuf, patchedAlloc);
	if (!deployed)
		return false;

	strlcpy(slot.shadowPath, candidatePath, sizeof(slot.shadowPath));
	strlcpy(slot.sourcePath, canonicalPath, sizeof(slot.sourcePath));
	__atomic_store_n(&slot.ready, true, __ATOMIC_RELEASE);
	if (outShadowPath)
		*outShadowPath = slot.shadowPath;
	SYSLOG("t2fixup", "autoPatchBuildManifest: shadow manifest deployed to %s (%zu identities, %zu bytes)",
	       slot.shadowPath, clonedCount, patchedLen);
	return true;
}

// Relative openat()/CWD BuildManifest path resolution.
// Caller must hold ManifestLockGuard so scratch buffers and CWD-relative vnode_open cannot race or recurse.
__attribute__((noinline)) bool resolveRelativeManifestPath(const char *relPath, vnode_t startDvp,
                                                           vfs_context_t callerCtx,
                                                           char *outPath, size_t outSize) {
	if (!relPath || relPath[0] == '\0' || relPath[0] == '/' || !outPath || outSize < 2)
		return false;

	if (startDvp) {
		sResolveDirBuf[0] = '\0';
		int dirLen = static_cast<int>(sizeof(sResolveDirBuf));
		int gpErr = vn_getpath(startDvp, sResolveDirBuf, &dirLen);
		if (gpErr == 0 && sResolveDirBuf[0] == '/' &&
		    joinRelativeVfsPath(sResolveDirBuf, relPath, outPath, outSize)) {
			SYSLOG_COND(state.isDebug, "t2fixup", "resolveRelativeManifestPath: %s -> %s (startDvp)",
			            relPath, outPath);
			return true;
		}
		SYSLOG_COND(state.isDebug, "t2fixup", "resolveRelativeManifestPath: vn_getpath(startDvp) failed (%d) for %s",
		            gpErr, relPath);
	}

	vfs_context_t cctx = callerCtx ? callerCtx : vfs_context_current();
	vnode_t tmpVp = nullptr;
	int openErr = vnode_open(relPath, FREAD, 0, 0, &tmpVp, cctx);
	if (openErr != 0 || !tmpVp) {
		if (openErr != ENOENT && openErr != ENOTDIR) {
			SYSLOG_COND(state.isDebug, "t2fixup", "resolveRelativeManifestPath: CWD vnode_open(%s) failed (%d)",
			            relPath, openErr);
		}
		return false;
	}

	int pathLen = static_cast<int>(outSize);
	int gpErr = vn_getpath(tmpVp, outPath, &pathLen);
	vnode_close(tmpVp, FREAD, cctx);
	if (gpErr != 0 || outPath[0] != '/') {
		SYSLOG_COND(state.isDebug, "t2fixup", "resolveRelativeManifestPath: vn_getpath(tmpVp) failed (%d) for %s",
		            gpErr, relPath);
		return false;
	}

	SYSLOG_COND(state.isDebug, "t2fixup", "resolveRelativeManifestPath: %s -> %s (CWD)", relPath, outPath);
	return true;
}

__attribute__((noinline)) bool ensureManifestPatched(const char *rawPath, vnode_t startDvp,
                                                     vfs_context_t callerCtx,
                                                     const char **outShadowPath) {
	if (outShadowPath)
		*outShadowPath = nullptr;
	if (!rawPath || rawPath[0] == '\0')
		return false;

	if (rawPath[0] == '/') {
		if (isHashVerifiedManifestPath(rawPath)) {
			SYSLOG_COND(state.isDebug, "t2fixup",
			            "ensureManifestPatched: skipping hash-verified manifest %s", rawPath);
			return false;
		}
		if (const char *shadowPath = findShadowPathForSource(rawPath)) {
			if (outShadowPath)
				*outShadowPath = shadowPath;
			return true;
		}
	}

	ManifestLockGuard guard;
	if (!guard.locked()) {
		if (rawPath[0] == '/' && outShadowPath)
			*outShadowPath = findShadowPathForSource(rawPath);
		return outShadowPath && *outShadowPath != nullptr;
	}

	sResolvedPathBuf[0] = '\0';
	const char *targetPath = rawPath;
	if (rawPath[0] != '/') {
		if (!resolveRelativeManifestPath(rawPath, startDvp, callerCtx, sResolvedPathBuf, sizeof(sResolvedPathBuf)))
			return false;
		targetPath = sResolvedPathBuf;
	}

	if (isShadowManifestPath(targetPath))
		return false;
	if (isHashVerifiedManifestPath(targetPath)) {
		SYSLOG_COND(state.isDebug, "t2fixup",
		            "ensureManifestPatched: skipping hash-verified manifest %s", targetPath);
		return false;
	}

	if (const char *shadowPath = findShadowPathForSource(targetPath)) {
		if (outShadowPath)
			*outShadowPath = shadowPath;
		return true;
	}

	vfs_context_t kctx = getKernelVfsContext(callerCtx);
	vnode_t vp = nullptr;
	int openMode = FREAD | FWRITE;
	int rwErr = vnode_open(targetPath, openMode, 0, 0, &vp, kctx);
	int openErr = rwErr;
	if (openErr != 0 || !vp) {
		vp = nullptr;
		if (openErr == ENOENT || openErr == ENOTDIR)
			return false;
		SYSLOG_COND(state.isDebug, "t2fixup", "ensureManifestPatched: RW open(%s) failed (%d), retrying RO",
		            targetPath, openErr);
		openMode = FREAD;
		openErr = vnode_open(targetPath, openMode, 0, 0, &vp, kctx);
		if (openErr != 0 || !vp) {
			SYSLOG("t2fixup", "ensureManifestPatched: RO open(%s) failed (%d, rwErr=%d)",
			       targetPath, openErr, rwErr);
			return false;
		}
	}

	bool result = false;
	if (vnode_vtype(vp) == VREG) {
		sResolveDirBuf[0] = '\0';
		int realPathLen = static_cast<int>(sizeof(sResolveDirBuf));
		bool skipResolved = (vn_getpath(vp, sResolveDirBuf, &realPathLen) == 0 &&
		                     sResolveDirBuf[0] == '/' &&
		                     (isShadowManifestPath(sResolveDirBuf) ||
		                      isHashVerifiedManifestPath(sResolveDirBuf)));
		if (skipResolved) {
			SYSLOG_COND(state.isDebug, "t2fixup",
			            "ensureManifestPatched: skipping resolved hash-verified manifest %s -> %s",
			            targetPath, sResolveDirBuf);
		} else {
			mount_t mp = vnode_mount(vp);
			bool allowInPlace = ((openMode & FWRITE) != 0) && (!mp || ((vfs_flags(mp) & MNT_RDONLY) == 0));
			result = autoPatchBuildManifest(vp, kctx, targetPath, allowInPlace, outShadowPath);
		}
	}
	vnode_close(vp, openMode, kctx);
	return result;
}

int callNameiWithPath(void *rawNdp, const char *redirectPath) {
	if (!orgNamei)
		return EINVAL;

	auto *ndp = static_cast<T2NameiData *>(rawNdp);
	user_addr_t savedDirp = ndp->ni_dirp;
	enum uio_seg savedSeg = ndp->ni_segflg;
	bool clearedResolveBeneath = false;
	ndp->ni_dirp = reinterpret_cast<user_addr_t>(redirectPath);
	ndp->ni_segflg = UIO_SYSSPACE;
	// Absolute shadow redirection fails with ENOTCAPABLE if NAMEI_RESOLVE_BENEATH remains set.
	if (redirectPath && redirectPath[0] == '/' && (ndp->ni_flag & kNameiResolveBeneath) != 0) {
		ndp->ni_flag &= ~kNameiResolveBeneath;
		clearedResolveBeneath = true;
	}
	int rc = orgNamei(rawNdp);
	ndp->ni_dirp = savedDirp;
	ndp->ni_segflg = savedSeg;
	if (clearedResolveBeneath)
		ndp->ni_flag |= kNameiResolveBeneath;
	return rc;
}

__attribute__((noinline)) int nameiAliasedPath(void *rawNdp, const char *pathBuf, bool *didHandle) {
	char aliasBuf[kVfsPathMax] {};
	if (shouldAliasManifest(pathBuf, aliasBuf, sizeof(aliasBuf))) {
		SYSLOG_COND(state.isDebug, "t2fixup", "namei: aliased manifest %s -> %s", pathBuf, aliasBuf);
		*didHandle = true;
		return callNameiWithPath(rawNdp, aliasBuf);
	}
	return 0;
}

__attribute__((noinline)) int nameiRedirectWifiFirmware(void *rawNdp, const char *pathBuf, bool *didHandle) {
	char redirectBuf[kVfsPathMax] {};
	if (shouldRedirectWifiFirmwarePath(pathBuf, redirectBuf, sizeof(redirectBuf))) {
		SYSLOG_COND(state.isDebug, "t2fixup", "namei: redirected wifi firmware %s -> %s", pathBuf, redirectBuf);
		*didHandle = true;
		return callNameiWithPath(rawNdp, redirectBuf);
	}
	return 0;
}

// Isolated stack frame so normal pass-through namei() calls pop pathBuf before orgNamei runs.
__attribute__((noinline)) int handleNameiIntercept(void *rawNdp, bool *didHandle) {
	auto *ndp = static_cast<T2NameiData *>(rawNdp);
	char pathBuf[kVfsPathMax] {};
	size_t copied = 0;
	int copyErr = 0;
	if (ndp->ni_segflg == UIO_USERSPACE || ndp->ni_segflg == UIO_USERSPACE32 || ndp->ni_segflg == UIO_USERSPACE64) {
		copyErr = copyinstr(ndp->ni_dirp, pathBuf, sizeof(pathBuf), &copied);
	} else {
		copyErr = copystr(reinterpret_cast<const void *>(ndp->ni_dirp), pathBuf, sizeof(pathBuf), &copied);
	}
	if (copyErr != 0 || pathBuf[0] == '\0')
		return 0;

	bool isWifiFwPath = state.isDroppedWifiModel && isWifiFirmwareRedirectCandidate(pathBuf);
	if (isWifiFwPath) {
		if (!isReadOnlyManifestNameiOp(ndp->cn_nameiop, ndp->ni_op))
			return 0;

		char procName[64] {};
		proc_selfname(procName, sizeof(procName));
		procName[sizeof(procName) - 1] = '\0';
		if (!isWifiFirmwareLoaderProcess(procName))
			return 0;

		return nameiRedirectWifiFirmware(rawNdp, pathBuf, didHandle);
	}

	bool isManifestPath = strstr(pathBuf, "BuildManifest.plist") != nullptr;
	if (!isManifestPath && !isManifestCandidatePath(pathBuf))
		return 0;

	if (isShadowManifestPath(pathBuf))
		return 0;

	char procName[64] {};
	proc_selfname(procName, sizeof(procName));
	procName[sizeof(procName) - 1] = '\0';

	if (isManifestPath) {
		if (!isBuildManifestPatchProcess(procName))
			return 0;

		vnode_t startDvp = ((ndp->cn_flags & kNameiUsedvp) != 0) ? ndp->ni_usedvp : nullptr;
		const char *shadowPath = nullptr;
		ensureManifestPatched(pathBuf, startDvp, vfs_context_current(), &shadowPath);
		if (shadowPath) {
			SYSLOG_COND(state.isDebug, "t2fixup", "namei: redirecting %s -> shadow %s (%s)",
			            pathBuf, shadowPath, procName);
			*didHandle = true;
			return callNameiWithPath(rawNdp, shadowPath);
		}
		return 0;
	}

	if (!isVfsManifestAliasProcess(procName))
		return 0;

	return nameiAliasedPath(rawNdp, pathBuf, didHandle);
}

int hookNamei(void *rawNdp) {
	if (!orgNamei)
		return EINVAL;

	auto *ndp = static_cast<T2NameiData *>(rawNdp);
	// Never intercept CREATE/DELETE/RENAME or mutating LOOKUP ops (SETATTR/TRUNCATE/SETXATTR):
	// aliasing a dropped-model .im4m write (e.g. Safari Cryptex pkg extraction) overwrites the
	// active target model's apticket.<target>.im4m with the dropped model's BORD bytes.
	if (!ndp || !ndp->ni_dirp || (ndp->ni_flag & kNameiContLookup) != 0 ||
	    !isReadOnlyManifestNameiOp(ndp->cn_nameiop, ndp->ni_op) ||
	    state.isDormant || isCurrentThreadManifestBuilder()) {
		return orgNamei(rawNdp);
	}

	bool didHandle = false;
	int rc = handleNameiIntercept(rawNdp, &didHandle);
	if (didHandle)
		return rc;

	return orgNamei(rawNdp);
}

} // namespace

void installVfsHooks(KernelPatcher &patcher) {
	if (state.noVfsFix) {
		SYSLOG("t2fixup", "VFS hooks disabled via -t2novfs");
		return;
	}

	if (!sManifestLock) {
		sManifestLock = IOLockAlloc();
		if (!sManifestLock)
			SYSLOG("t2fixup", "Failed to allocate manifest mutex; BuildManifest patching disabled");
	}

	fnVfsContextKernel = reinterpret_cast<t_vfsContextKernel>(
		patcher.solveSymbol(KernelPatcher::KernelID, "_vfs_context_kernel"));
	if (fnVfsContextKernel) {
		SYSLOG("t2fixup", "Resolved _vfs_context_kernel for BuildManifest patching");
	} else {
		SYSLOG("t2fixup", "Failed to resolve _vfs_context_kernel (%d); falling back to vfs_context_current",
		       patcher.getError());
		patcher.clearError();
	}

	// Hook _namei as the single VFS interception point: vnode_lookup() and vnode_lookupat()
	// unconditionally forward into _namei() with ni_dvp/USEDVP already populated.
	KernelPatcher::RouteRequest nameiReq("_namei", hookNamei, orgNamei);
	if (patcher.routeMultiple(KernelPatcher::KernelID, &nameiReq, 1)) {
		SYSLOG("t2fixup", "Hooked _namei successfully");
	} else {
		SYSLOG("t2fixup", "Failed to hook _namei (%d)", patcher.getError());
		patcher.clearError();
		orgNamei = nullptr;
	}
}

} // namespace t2fixup
