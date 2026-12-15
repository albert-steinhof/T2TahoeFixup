#include "t2_manifest.hpp"

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr size_t kFuzzMaxAlloc = 2 * 1024 * 1024;

void *fuzzAlloc(size_t size) {
	if (size == 0 || size > kFuzzMaxAlloc)
		return nullptr;
	return malloc(size);
}

void fuzzFree(void *ptr, size_t) {
	free(ptr);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!data || size == 0)
		return 0;

	// Build a NUL-terminated copy for C-string APIs while also passing raw spans.
	char *cstr = static_cast<char *>(malloc(size + 1));
	if (!cstr)
		return 0;
	memcpy(cstr, data, size);
	cstr[size] = '\0';

	// 1. BuildManifest XML cloning (with preferred + fallback bridge models).
	char *outBuf = nullptr;
	size_t outLen = 0;
	size_t outAlloc = 0;
	size_t clonedCount = 0;
	auto res = t2fixup::cloneBuildManifest(cstr, size, "j214kap", "j160ap",
	                                       fuzzAlloc, fuzzFree,
	                                       &outBuf, &outLen, &outAlloc, &clonedCount);
	if (res == t2fixup::CloneManifestResult::Patched) {
		assert(outBuf != nullptr);
		assert(outLen < outAlloc);
		assert(outBuf[outLen] == '\0');
		assert(clonedCount > 0);

		// Second pass must remain memory-safe on the patched output.
		char *outBuf2 = nullptr;
		size_t outLen2 = 0;
		size_t outAlloc2 = 0;
		size_t clonedCount2 = 0;
		auto res2 = t2fixup::cloneBuildManifest(outBuf, outLen, "j214kap", "j160ap",
		                                        fuzzAlloc, fuzzFree,
		                                        &outBuf2, &outLen2, &outAlloc2, &clonedCount2);
		if (res2 == t2fixup::CloneManifestResult::Patched) {
			assert(outBuf2 != nullptr);
			fuzzFree(outBuf2, outAlloc2);
		} else {
			assert(outBuf2 == nullptr);
		}
		fuzzFree(outBuf, outAlloc);
	} else {
		assert(outBuf == nullptr);
	}

	// 2. VFS path normalization and equality invariants.
	char normBuf[256] {};
	size_t cap = (data[0] % sizeof(normBuf));
	if (t2fixup::normalizeVfsPath(cstr, normBuf, cap)) {
		assert(t2fixup::normalizedPathEquals(cstr, normBuf));
		char normBuf2[256] {};
		assert(t2fixup::normalizeVfsPath(normBuf, normBuf2, sizeof(normBuf2)));
		assert(strcmp(normBuf, normBuf2) == 0);
	}

	// 3. Relative path joining across varying split points and buffer sizes.
	size_t split = size / 2;
	char *lhs = static_cast<char *>(malloc(split + 1));
	if (lhs) {
		memcpy(lhs, data, split);
		lhs[split] = '\0';
		const char *rhs = cstr + split;
		char joinBuf[256] {};
		size_t joinCap = (size > 1) ? (data[1] % sizeof(joinBuf)) : sizeof(joinBuf);
		(void)t2fixup::joinRelativeVfsPath(lhs, rhs, joinBuf, joinCap);
		(void)t2fixup::normalizedPathEquals(lhs, rhs);
		free(lhs);
	}

	// 4. Shadow and hash-verified manifest path detection and formatting.
	(void)t2fixup::isShadowManifestPath(cstr);
	(void)t2fixup::isHashVerifiedManifestPath(cstr);
	char shadowBuf[128] {};
	size_t slot = data[0];
	size_t dirIdx = slot % t2fixup::kShadowDirCount;
	if (t2fixup::formatShadowManifestPath(t2fixup::kShadowManifestDirs[dirIdx], slot, shadowBuf, sizeof(shadowBuf)))
		assert(t2fixup::isShadowManifestPath(shadowBuf));
	(void)t2fixup::formatShadowManifestPath(cstr, slot, shadowBuf, cap);

	// 5. Secure Boot NVRAM key, model, Wi-Fi firmware redirect, and process classifiers.
	(void)t2fixup::classifySecureBootNvramKey(cstr);
	(void)t2fixup::resolveTargetApBoardId(cstr);
	(void)t2fixup::isDroppedBridgeModel(cstr, size);
	(void)t2fixup::isDroppedWifiBridgeModel(cstr, size);
	(void)t2fixup::isDroppedWifiBoardId(cstr, size);
	(void)t2fixup::isApBoardIdSpoofProcess(cstr);
	(void)t2fixup::isBuildManifestPatchProcess(cstr);
	(void)t2fixup::isWifiFirmwareLoaderProcess(cstr);
	(void)t2fixup::isWifiFirmwareRedirectCandidate(cstr);
	char wifiBuf[256] {};
	(void)t2fixup::shouldRedirectWifiFirmwarePath(cstr, wifiBuf, cap);

	free(cstr);
	return 0;
}

#ifdef T2_FUZZ_STANDALONE
#include <stdio.h>

int main(int argc, char **argv) {
	const char *seeds[] = {
		"/",
		"///a//b///",
		"/private/var/MobileSoftwareUpdate/BuildManifest_T2.plist",
		"/System/Volumes/Update/softwareupdate.4007.wtDvSK/source/boot/BuildManifest.plist",
		"/System/Library/AssetsV2/com_apple_MobileAsset_MacSoftwareUpdate/abc.asset/AssetData/boot/BuildManifest.plist",
		"94B73556-2197-4702-82A8-3E1337DAFBFB:ApBoardID",
		"4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:BridgeOSHardwareModel",
		"/usr/share/firmware/wifi/C-4355__s-C1/hawaii.trx",
		"<plist><dict><key>BuildIdentities</key><array><dict></dict></array></dict></plist>",
	};
	for (const char *s : seeds) {
		LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t *>(s), strlen(s));
	}
	for (int i = 1; i < argc; ++i) {
		FILE *f = fopen(argv[i], "rb");
		assert(f != nullptr);
		assert(fseek(f, 0, SEEK_END) == 0);
		long sz = ftell(f);
		assert(sz >= 0);
		assert(fseek(f, 0, SEEK_SET) == 0);
		uint8_t *buf = static_cast<uint8_t *>(malloc(static_cast<size_t>(sz) + 1));
		assert(buf != nullptr);
		if (sz > 0)
			assert(fread(buf, 1, static_cast<size_t>(sz), f) == static_cast<size_t>(sz));
		fclose(f);
		LLVMFuzzerTestOneInput(buf, static_cast<size_t>(sz));
		free(buf);
	}
	printf("Standalone fuzz smoke passed (%d fixture files).\n", argc - 1);
	return 0;
}
#endif
