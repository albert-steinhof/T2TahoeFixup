#include "t2_manifest.hpp"

#include <string.h>

namespace t2fixup {

const DroppedT2Identity kDroppedT2Identities[kDroppedIdentityCount] = {
	{ "j680ap",  "0x0B", "J680MacAP",  "j680mac"  }, // MacBookPro15,1
	{ "j137ap",  "0x0A", "J137MacAP",  "j137mac"  }, // iMacPro1,1
	{ "j140kap", "0x17", "J140kMacAP", "j140kmac" }, // MacBookAir8,1
	{ "j140aap", "0x37", "J140aMacAP", "j140amac" }, // MacBookAir8,2
	{ "j132ap",  "0x0C", "J132MacAP",  "j132mac"  }, // MacBookPro15,2
	{ "j174ap",  "0x0E", "J174MacAP",  "j174mac"  }, // Macmini8,1
	{ "j780ap",  "0x07", "J780MacAP",  "j780mac"  }, // MacBookPro15,3
	{ "j213ap",  "0x18", "J213MacAP",  "j213mac"  }, // MacBookPro15,4
	{ "j223ap",  "0x3B", "J223MacAP",  "j223mac"  }, // MacBookPro16,3
	{ "j230kap", "0x3F", "J230kMacAP", "j230kmac" }, // MacBookAir9,1
};

namespace {

constexpr uint64_t kT2ChipId = 0x8012;

constexpr char kBuildIdsKey[] = "<key>BuildIdentities</key>";
constexpr char kArrayOpen[] = "<array>";
constexpr char kArrayClose[] = "</array>";
constexpr char kDictOpen[] = "<dict>";
constexpr char kDictClose[] = "</dict>";
constexpr char kStringOpen[] = "<string>";
constexpr char kStringClose[] = "</string>";

constexpr char kKeyApBoardId[] = "<key>ApBoardID</key>";
constexpr char kKeyApChipId[] = "<key>ApChipID</key>";
constexpr char kKeyDeviceClass[] = "<key>DeviceClass</key>";
constexpr char kKeyApTarget[] = "<key>Ap,Target</key>";
constexpr char kKeyApTargetType[] = "<key>Ap,TargetType</key>";
constexpr char kKeyVariant[] = "<key>Variant</key>";

inline char toLowerAscii(char c) {
	return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

inline bool isAsciiSpace(char c) {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool iequalsSpan(const char *a, size_t aLen, const char *b, size_t bLen) {
	if (aLen != bLen)
		return false;
	for (size_t i = 0; i < aLen; ++i) {
		if (toLowerAscii(a[i]) != toLowerAscii(b[i]))
			return false;
	}
	return true;
}

const char *findExact(const char *haystack, size_t haystackLen, const char *needle, size_t needleLen) {
	if (!haystack || !needle || needleLen == 0 || haystackLen < needleLen)
		return nullptr;
	size_t limit = haystackLen - needleLen;
	for (size_t i = 0; i <= limit; ++i) {
		if (memcmp(haystack + i, needle, needleLen) == 0)
			return haystack + i;
	}
	return nullptr;
}

const char *findCaseInsensitive(const char *haystack, size_t haystackLen, const char *needle, size_t needleLen) {
	if (!haystack || !needle || needleLen == 0 || haystackLen < needleLen)
		return nullptr;
	size_t limit = haystackLen - needleLen;
	for (size_t i = 0; i <= limit; ++i) {
		size_t j = 0;
		while (j < needleLen && toLowerAscii(haystack[i + j]) == toLowerAscii(needle[j]))
			++j;
		if (j == needleLen)
			return haystack + i;
	}
	return nullptr;
}

bool parseHexU64(const char *s, size_t len, uint64_t *out) {
	if (!s || len == 0 || !out)
		return false;
	size_t i = 0;
	if (len >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
		i = 2;
	if (i >= len)
		return false;

	uint64_t value = 0;
	for (; i < len; ++i) {
		char c = s[i];
		uint64_t digit = 0;
		if (c >= '0' && c <= '9')
			digit = static_cast<uint64_t>(c - '0');
		else if (c >= 'a' && c <= 'f')
			digit = static_cast<uint64_t>(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			digit = static_cast<uint64_t>(c - 'A' + 10);
		else
			return false;

		if (value > (UINT64_MAX >> 4))
			return false;
		value = (value << 4) | digit;
	}
	*out = value;
	return true;
}

constexpr uint32_t kSpanNone = UINT32_MAX;

struct ValueSpan {
	uint32_t start;
	uint32_t end;

	bool found() const {
		return start != kSpanNone;
	}
};

ValueSpan findKeyStringSpan(const char *dictStart, size_t dictLen, const char *keyTag, size_t keyTagLen) {
	const char *hit = findExact(dictStart, dictLen, keyTag, keyTagLen);
	if (!hit)
		return { kSpanNone, 0 };

	size_t pos = static_cast<size_t>(hit - dictStart) + keyTagLen;
	while (pos < dictLen && isAsciiSpace(dictStart[pos]))
		++pos;

	constexpr size_t kStrOpenLen = sizeof(kStringOpen) - 1;
	constexpr size_t kStrCloseLen = sizeof(kStringClose) - 1;
	if (pos + kStrOpenLen > dictLen || memcmp(dictStart + pos, kStringOpen, kStrOpenLen) != 0)
		return { kSpanNone, 0 };

	size_t valStart = pos + kStrOpenLen;
	const char *closeHit = findExact(dictStart + valStart, dictLen - valStart, kStringClose, kStrCloseLen);
	if (!closeHit)
		return { kSpanNone, 0 };

	size_t valEnd = static_cast<size_t>(closeHit - dictStart);
	if (valEnd >= kSpanNone)
		return { kSpanNone, 0 };
	return { static_cast<uint32_t>(valStart), static_cast<uint32_t>(valEnd) };
}

struct TemplateDict {
	const char *start;
	uint32_t len;
	ValueSpan variant;
	ValueSpan apBoardId;
	ValueSpan deviceClass;
	ValueSpan apTarget;
	ValueSpan apTargetType;
};

struct PatchSpan {
	uint32_t start;
	uint32_t end;
	const char *replacement;
	uint32_t replLen;
};

size_t buildPatchSpans(const TemplateDict &tmpl, const DroppedT2Identity &drop, PatchSpan (&spans)[4]) {
	size_t count = 0;
	auto addSpan = [&](const ValueSpan &vs, const char *repl) {
		if (!vs.found() || !repl)
			return;
		spans[count++] = { vs.start, vs.end, repl, static_cast<uint32_t>(strlen(repl)) };
	};

	addSpan(tmpl.apBoardId, drop.apBoardId);
	addSpan(tmpl.deviceClass, drop.bridgeModel);
	addSpan(tmpl.apTarget, drop.apTarget);
	addSpan(tmpl.apTargetType, drop.apTargetType);

	for (size_t i = 1; i < count; ++i) {
		PatchSpan key = spans[i];
		size_t j = i;
		while (j > 0 && spans[j - 1].start > key.start) {
			spans[j] = spans[j - 1];
			--j;
		}
		spans[j] = key;
	}

	// Guard against overlapping spans if a malformed plist repeats tags unexpectedly.
	size_t valid = 0;
	for (size_t i = 0; i < count; ++i) {
		if (valid > 0 && spans[i].start < spans[valid - 1].end)
			continue;
		spans[valid++] = spans[i];
	}
	return valid;
}

bool findBuildIdentitiesArray(const char *src, size_t srcLen, const char **arrayBodyOut, const char **arrayCloseOut) {
	constexpr size_t kKeyLen = sizeof(kBuildIdsKey) - 1;
	constexpr size_t kOpenLen = sizeof(kArrayOpen) - 1;
	constexpr size_t kCloseLen = sizeof(kArrayClose) - 1;

	const char *keyPos = findExact(src, srcLen, kBuildIdsKey, kKeyLen);
	if (!keyPos)
		return false;

	const char *srcEnd = src + srcLen;
	const char *arrayOpen = findExact(keyPos + kKeyLen, static_cast<size_t>(srcEnd - (keyPos + kKeyLen)),
	                                  kArrayOpen, kOpenLen);
	if (!arrayOpen)
		return false;

	const char *arrayBody = arrayOpen + kOpenLen;
	int depth = 1;
	for (const char *p = arrayBody; p < srcEnd;) {
		size_t rem = static_cast<size_t>(srcEnd - p);
		if (rem >= kOpenLen && memcmp(p, kArrayOpen, kOpenLen) == 0) {
			++depth;
			p += kOpenLen;
		} else if (rem >= kCloseLen && memcmp(p, kArrayClose, kCloseLen) == 0) {
			--depth;
			if (depth == 0) {
				if (p <= arrayBody)
					return false;
				*arrayBodyOut = arrayBody;
				*arrayCloseOut = p;
				return true;
			}
			p += kCloseLen;
		} else {
			++p;
		}
	}
	return false;
}

template <typename Callback>
void forEachTopLevelDict(const char *arrayBody, const char *arrayClose, Callback &&fn) {
	constexpr size_t kOpenLen = sizeof(kDictOpen) - 1;
	constexpr size_t kCloseLen = sizeof(kDictClose) - 1;

	int depth = 0;
	const char *curStart = nullptr;
	const char *p = arrayBody;

	while (p < arrayClose) {
		size_t rem = static_cast<size_t>(arrayClose - p);
		if (rem >= kOpenLen && memcmp(p, kDictOpen, kOpenLen) == 0) {
			if (depth == 0)
				curStart = p;
			++depth;
			p += kOpenLen;
			continue;
		}
		if (rem >= kCloseLen && memcmp(p, kDictClose, kCloseLen) == 0) {
			if (depth > 0)
				--depth;
			if (depth == 0 && curStart != nullptr) {
				const char *curEnd = p + kCloseLen;
				fn(curStart, static_cast<size_t>(curEnd - curStart));
				curStart = nullptr;
			}
			p += kCloseLen;
			continue;
		}
		++p;
	}
}

size_t collectTemplateDicts(const char *arrayBody, const char *arrayClose,
                            const char *bridgeModel, TemplateDict (&out)[kMaxTemplateDicts]) {
	if (!bridgeModel || bridgeModel[0] == '\0')
		return 0;

	size_t modelLen = strlen(bridgeModel);
	size_t count = 0;

	forEachTopLevelDict(arrayBody, arrayClose, [&](const char *dStart, size_t dLen) {
		if (count >= kMaxTemplateDicts)
			return;

		ValueSpan chipSpan = findKeyStringSpan(dStart, dLen, kKeyApChipId, sizeof(kKeyApChipId) - 1);
		if (chipSpan.found()) {
			uint64_t chipVal = 0;
			if (!parseHexU64(dStart + chipSpan.start, chipSpan.end - chipSpan.start, &chipVal) ||
			    chipVal != kT2ChipId) {
				return;
			}
		}

		ValueSpan dcSpan = findKeyStringSpan(dStart, dLen, kKeyDeviceClass, sizeof(kKeyDeviceClass) - 1);
		if (dcSpan.found()) {
			if (!iequalsSpan(dStart + dcSpan.start, dcSpan.end - dcSpan.start, bridgeModel, modelLen))
				return;
		} else {
			// Fallback for synthetic manifests that omit <key>DeviceClass</key>.
			constexpr size_t kStrOpenLen = sizeof(kStringOpen) - 1;
			constexpr size_t kStrCloseLen = sizeof(kStringClose) - 1;
			const char *hit = findCaseInsensitive(dStart, dLen, bridgeModel, modelLen);
			if (!hit)
				return;
			size_t valStart = static_cast<size_t>(hit - dStart);
			size_t valEnd = valStart + modelLen;
			if (valStart < kStrOpenLen || valEnd + kStrCloseLen > dLen || valEnd >= kSpanNone ||
			    memcmp(dStart + valStart - kStrOpenLen, kStringOpen, kStrOpenLen) != 0 ||
			    memcmp(dStart + valEnd, kStringClose, kStrCloseLen) != 0) {
				return;
			}
			dcSpan = { static_cast<uint32_t>(valStart), static_cast<uint32_t>(valEnd) };
		}

		if (dLen >= kSpanNone)
			return;

		TemplateDict &td = out[count++];
		td.start = dStart;
		td.len = static_cast<uint32_t>(dLen);
		td.variant = findKeyStringSpan(dStart, dLen, kKeyVariant, sizeof(kKeyVariant) - 1);
		td.apBoardId = findKeyStringSpan(dStart, dLen, kKeyApBoardId, sizeof(kKeyApBoardId) - 1);
		td.deviceClass = dcSpan;
		td.apTarget = findKeyStringSpan(dStart, dLen, kKeyApTarget, sizeof(kKeyApTarget) - 1);
		td.apTargetType = findKeyStringSpan(dStart, dLen, kKeyApTargetType, sizeof(kKeyApTargetType) - 1);
	});

	return count;
}

bool variantsMatch(const TemplateDict &tmpl, const char *dStart, const ValueSpan &otherVar) {
	if (!tmpl.variant.found() && !otherVar.found())
		return true;
	if (!tmpl.variant.found() || !otherVar.found())
		return false;
	return iequalsSpan(tmpl.start + tmpl.variant.start, tmpl.variant.end - tmpl.variant.start,
	                   dStart + otherVar.start, otherVar.end - otherVar.start);
}

} // namespace

CloneManifestResult cloneBuildManifest(const char *src, size_t srcLen,
                                       const char *preferredBridgeModel,
                                       const char *fallbackBridgeModel,
                                       ManifestAllocFn allocFn,
                                       ManifestFreeFn freeFn,
                                       char **outBuf,
                                       size_t *outLen,
                                       size_t *outAllocSize,
                                       size_t *outClonedCount) {
	if (outBuf) *outBuf = nullptr;
	if (outLen) *outLen = 0;
	if (outAllocSize) *outAllocSize = 0;
	if (outClonedCount) *outClonedCount = 0;

	if (!src || srcLen == 0 || srcLen > kMaxManifestSize || !allocFn || !freeFn ||
	    !outBuf || !outLen || !outAllocSize) {
		return CloneManifestResult::Failed;
	}

	const char *arrayBody = nullptr;
	const char *arrayClose = nullptr;
	if (!findBuildIdentitiesArray(src, srcLen, &arrayBody, &arrayClose))
		return CloneManifestResult::Failed;

	TemplateDict tmplDicts[kMaxTemplateDicts] {};
	size_t tmplCount = collectTemplateDicts(arrayBody, arrayClose, preferredBridgeModel, tmplDicts);
	if (tmplCount == 0 && fallbackBridgeModel && fallbackBridgeModel[0] != '\0' &&
	    (!preferredBridgeModel ||
	     !iequalsSpan(preferredBridgeModel, strlen(preferredBridgeModel),
	                  fallbackBridgeModel, strlen(fallbackBridgeModel)))) {
		tmplCount = collectTemplateDicts(arrayBody, arrayClose, fallbackBridgeModel, tmplDicts);
	}
	if (tmplCount == 0)
		return CloneManifestResult::Failed;

	uint64_t droppedBoardVals[kDroppedIdentityCount] {};
	for (size_t d = 0; d < kDroppedIdentityCount; ++d) {
		if (!parseHexU64(kDroppedT2Identities[d].apBoardId,
		                 strlen(kDroppedT2Identities[d].apBoardId),
		                 &droppedBoardVals[d])) {
			return CloneManifestResult::Failed;
		}
	}

	// Mark any (template variant, dropped T2 model) pair that already exists in BuildIdentities.
	// When ApBoardID is present on the template, require a matching real ApBoardID so manifests
	// previously mangled by 1.0.26 (which cloned DeviceClass while keeping 0x3E) are still fixed.
	bool covered[kMaxTemplateDicts][kDroppedIdentityCount] {};
	forEachTopLevelDict(arrayBody, arrayClose, [&](const char *dStart, size_t dLen) {
		ValueSpan chipSpan = findKeyStringSpan(dStart, dLen, kKeyApChipId, sizeof(kKeyApChipId) - 1);
		if (chipSpan.found()) {
			uint64_t chipVal = 0;
			if (!parseHexU64(dStart + chipSpan.start, chipSpan.end - chipSpan.start, &chipVal) ||
			    chipVal != kT2ChipId) {
				return;
			}
		}

		ValueSpan bidSpan = findKeyStringSpan(dStart, dLen, kKeyApBoardId, sizeof(kKeyApBoardId) - 1);
		ValueSpan dcSpan = findKeyStringSpan(dStart, dLen, kKeyDeviceClass, sizeof(kKeyDeviceClass) - 1);
		ValueSpan varSpan = findKeyStringSpan(dStart, dLen, kKeyVariant, sizeof(kKeyVariant) - 1);

		uint64_t bidVal = 0;
		bool hasBid = bidSpan.found() &&
		              parseHexU64(dStart + bidSpan.start, bidSpan.end - bidSpan.start, &bidVal);

		for (size_t d = 0; d < kDroppedIdentityCount; ++d) {
			const DroppedT2Identity &drop = kDroppedT2Identities[d];
			bool dcMatches = dcSpan.found() &&
			                 iequalsSpan(dStart + dcSpan.start, dcSpan.end - dcSpan.start,
			                             drop.bridgeModel, strlen(drop.bridgeModel));

			for (size_t t = 0; t < tmplCount; ++t) {
				if (covered[t][d])
					continue;
				if (!variantsMatch(tmplDicts[t], dStart, varSpan))
					continue;

				if (tmplDicts[t].apBoardId.found()) {
					if (hasBid && bidVal == droppedBoardVals[d])
						covered[t][d] = true;
				} else if (dcMatches) {
					covered[t][d] = true;
				}
			}
		}
	});

	size_t missingCount = 0;
	size_t addedBytes = 0;
	for (size_t t = 0; t < tmplCount; ++t) {
		for (size_t d = 0; d < kDroppedIdentityCount; ++d) {
			if (covered[t][d])
				continue;

			PatchSpan spans[4] {};
			size_t spanCount = buildPatchSpans(tmplDicts[t], kDroppedT2Identities[d], spans);
			size_t clonedLen = tmplDicts[t].len;
			for (size_t s = 0; s < spanCount; ++s) {
				size_t oldLen = spans[s].end - spans[s].start;
				if (spans[s].replLen >= oldLen) {
					size_t delta = spans[s].replLen - oldLen;
					if (clonedLen > kMaxPatchedManifestSize - delta)
						return CloneManifestResult::Failed;
					clonedLen += delta;
				} else {
					clonedLen -= (oldLen - spans[s].replLen);
				}
			}

			if (clonedLen + 1 > kMaxPatchedManifestSize - addedBytes)
				return CloneManifestResult::Failed;
			addedBytes += 1 + clonedLen; // leading '\n' + cloned dict
			++missingCount;
		}
	}

	if (missingCount == 0)
		return CloneManifestResult::AlreadyCovered;

	if (srcLen > kMaxPatchedManifestSize - addedBytes)
		return CloneManifestResult::Failed;

	size_t totalOutLen = srcLen + addedBytes;
	size_t allocSize = totalOutLen + 1;
	char *buf = static_cast<char *>(allocFn(allocSize));
	if (!buf)
		return CloneManifestResult::Failed;

	size_t outPos = 0;
	auto appendBytes = [&](const void *bytes, size_t n) -> bool {
		if (n == 0)
			return true;
		if (outPos + n > totalOutLen)
			return false;
		memcpy(buf + outPos, bytes, n);
		outPos += n;
		return true;
	};

	const char *srcEnd = src + srcLen;
	size_t prefixLen = static_cast<size_t>(arrayClose - src);
	if (!appendBytes(src, prefixLen)) {
		freeFn(buf, allocSize);
		return CloneManifestResult::Failed;
	}

	for (size_t t = 0; t < tmplCount; ++t) {
		const TemplateDict &tmpl = tmplDicts[t];
		for (size_t d = 0; d < kDroppedIdentityCount; ++d) {
			if (covered[t][d])
				continue;

			PatchSpan spans[4] {};
			size_t spanCount = buildPatchSpans(tmpl, kDroppedT2Identities[d], spans);
			if (!appendBytes("\n", 1)) {
				freeFn(buf, allocSize);
				return CloneManifestResult::Failed;
			}

			size_t cursor = 0;
			for (size_t s = 0; s < spanCount; ++s) {
				if (!appendBytes(tmpl.start + cursor, spans[s].start - cursor) ||
				    !appendBytes(spans[s].replacement, spans[s].replLen)) {
					freeFn(buf, allocSize);
					return CloneManifestResult::Failed;
				}
				cursor = spans[s].end;
			}
			if (!appendBytes(tmpl.start + cursor, tmpl.len - cursor)) {
				freeFn(buf, allocSize);
				return CloneManifestResult::Failed;
			}
		}
	}

	size_t suffixLen = static_cast<size_t>(srcEnd - arrayClose);
	if (!appendBytes(arrayClose, suffixLen) || outPos != totalOutLen) {
		freeFn(buf, allocSize);
		return CloneManifestResult::Failed;
	}

	buf[outPos] = '\0';
	*outBuf = buf;
	*outLen = outPos;
	*outAllocSize = allocSize;
	if (outClonedCount)
		*outClonedCount = missingCount;
	return CloneManifestResult::Patched;
}

bool normalizeVfsPath(const char *inPath, char *outPath, size_t outSize) {
	if (!inPath || !outPath || outSize < 2 || inPath[0] == '\0')
		return false;

	size_t w = 0;
	bool prevSlash = false;
	for (size_t r = 0; inPath[r] != '\0'; ++r) {
		char c = inPath[r];
		if (c == '/') {
			if (prevSlash)
				continue;
			prevSlash = true;
		} else {
			prevSlash = false;
		}
		if (w + 1 >= outSize)
			return false;
		outPath[w++] = c;
	}
	// Trim trailing '/' unless path is "/".
	while (w > 1 && outPath[w - 1] == '/')
		--w;
	outPath[w] = '\0';
	return true;
}

bool normalizedPathEquals(const char *a, const char *b) {
	if (!a || !b || a[0] == '\0' || b[0] == '\0')
		return false;

	auto nextNormChar = [](const char *s, size_t &idx) -> char {
		char c = s[idx];
		if (c == '\0')
			return '\0';
		if (c == '/') {
			size_t start = idx;
			while (s[idx] == '/')
				++idx;
			// Ignore trailing '/' unless it is the leading root '/'.
			if (s[idx] == '\0' && start > 0)
				return '\0';
			return '/';
		}
		++idx;
		return c;
	};

	size_t ia = 0;
	size_t ib = 0;
	for (;;) {
		char ca = nextNormChar(a, ia);
		char cb = nextNormChar(b, ib);
		if (ca != cb)
			return false;
		if (ca == '\0')
			return true;
	}
}

bool joinRelativeVfsPath(const char *baseDir, const char *relPath, char *outPath, size_t outSize) {
	if (!baseDir || !relPath || !outPath || outSize < 2 ||
	    baseDir[0] != '/' || relPath[0] == '\0' || relPath[0] == '/') {
		return false;
	}

	if (!normalizeVfsPath(baseDir, outPath, outSize))
		return false;

	size_t w = strlen(outPath);
	if (w > 1) {
		if (w + 1 >= outSize)
			return false;
		outPath[w++] = '/';
	}

	bool prevSlash = true;
	for (size_t r = 0; relPath[r] != '\0'; ++r) {
		char c = relPath[r];
		if (c == '/') {
			if (prevSlash)
				continue;
			prevSlash = true;
		} else {
			prevSlash = false;
		}
		if (w + 1 >= outSize)
			return false;
		outPath[w++] = c;
	}
	while (w > 1 && outPath[w - 1] == '/')
		--w;
	outPath[w] = '\0';
	return true;
}

// Shadow directories ordered by compatibility with MobileSoftwareUpdate's sandbox
// (framework.sb explicitly allows /private/var/MobileSoftwareUpdate/), Stage 2
// RecoveryOS (/Volumes/Update), and general tmpfs fallback (/private/tmp).
const char *const kShadowManifestDirs[kShadowDirCount] = {
	"/private/var/MobileSoftwareUpdate",
	"/Volumes/Update",
	"/private/tmp",
};

bool isShadowManifestPath(const char *path) {
	if (!path || path[0] == '\0')
		return false;

	// Fast path: skip stack normalization and prefix scans for normal VFS paths.
	constexpr char kShadowMarker[] = "BuildManifest_T2";
	constexpr size_t kShadowMarkerLen = sizeof(kShadowMarker) - 1;
	if (!findExact(path, strlen(path), kShadowMarker, kShadowMarkerLen))
		return false;

	static constexpr const char *kShadowPrefixes[] = {
		"/private/var/MobileSoftwareUpdate/BuildManifest_T2",
		"/var/MobileSoftwareUpdate/BuildManifest_T2",
		"/Volumes/Update/BuildManifest_T2",
		"/private/tmp/BuildManifest_T2",
		"/tmp/BuildManifest_T2",
	};

	char norm[128] {};
	const char *check = path;
	if (normalizeVfsPath(path, norm, sizeof(norm)))
		check = norm;

	for (const char *prefix : kShadowPrefixes) {
		size_t plen = strlen(prefix);
		if (strncmp(check, prefix, plen) == 0)
			return true;
	}
	return false;
}

bool isHashVerifiedManifestPath(const char *path) {
	if (!path || path[0] == '\0')
		return false;

	auto isSoftwareUpdateDir = [](const char *comp, size_t len) -> bool {
		constexpr char kPrefix[] = "softwareupdate.";
		constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
		return len > kPrefixLen && iequalsSpan(comp, kPrefixLen, kPrefix, kPrefixLen);
	};

	// Resolve "." and ".." components into a compact component stack so paths under
	// MobileSoftwareUpdate's OTA package tree (softwareupdate.*/source/...) and its
	// backing MobileAsset store (AssetsV2/.../AssetData/...) are never mutated or
	// shadow-redirected during SHA-256 package verification.
	struct PathComp {
		uint32_t start;
		uint32_t len;
	};
	constexpr size_t kMaxPathComps = 48;
	PathComp comps[kMaxPathComps];
	size_t count = 0;
	bool overflowed = false;

	const char *p = path;
	while (*p != '\0') {
		while (*p == '/')
			++p;
		if (*p == '\0')
			break;

		const char *start = p;
		while (*p != '\0' && *p != '/')
			++p;
		size_t len = static_cast<size_t>(p - start);

		if (len == 1 && start[0] == '.')
			continue;
		if (len == 2 && start[0] == '.' && start[1] == '.') {
			if (count > 0)
				--count;
			continue;
		}

		size_t startOff = static_cast<size_t>(start - path);
		if (count < kMaxPathComps && startOff <= UINT32_MAX && len <= UINT32_MAX) {
			comps[count++] = { static_cast<uint32_t>(startOff), static_cast<uint32_t>(len) };
		} else {
			overflowed = true;
			break;
		}
	}

	if (!overflowed) {
		bool sawAssetsV2 = false;
		for (size_t i = 0; i < count; ++i) {
			const char *comp = path + comps[i].start;
			size_t len = comps[i].len;
			bool hasChild = (i + 1 < count);

			if (hasChild && i > 0 &&
			    iequalsSpan(comp, len, "source", 6) &&
			    isSoftwareUpdateDir(path + comps[i - 1].start, comps[i - 1].len)) {
				return true;
			}

			if (hasChild && sawAssetsV2 && iequalsSpan(comp, len, "AssetData", 9))
				return true;

			if (iequalsSpan(comp, len, "AssetsV2", 8))
				sawAssetsV2 = true;
		}
		return false;
	}

	auto hasNonDotChild = [](const char *rest) -> bool {
		const char *q = rest;
		while (*q != '\0') {
			while (*q == '/')
				++q;
			if (*q == '\0')
				return false;
			const char *s = q;
			while (*q != '\0' && *q != '/')
				++q;
			size_t n = static_cast<size_t>(q - s);
			if (!(n == 1 && s[0] == '.'))
				return true;
		}
		return false;
	};

	bool sawAssetsV2 = false;
	bool prevWasSoftwareUpdate = false;
	p = path;
	while (*p != '\0') {
		while (*p == '/')
			++p;
		if (*p == '\0')
			break;

		const char *start = p;
		while (*p != '\0' && *p != '/')
			++p;
		size_t len = static_cast<size_t>(p - start);
		if (len == 1 && start[0] == '.')
			continue;

		bool hasChild = hasNonDotChild(p);
		if (hasChild && prevWasSoftwareUpdate && iequalsSpan(start, len, "source", 6))
			return true;
		if (hasChild && sawAssetsV2 && iequalsSpan(start, len, "AssetData", 9))
			return true;

		prevWasSoftwareUpdate = isSoftwareUpdateDir(start, len);
		if (iequalsSpan(start, len, "AssetsV2", 8))
			sawAssetsV2 = true;
	}
	return false;
}

bool formatShadowManifestPath(const char *dir, size_t slotIdx, char *outPath, size_t outSize) {
	if (!dir || !outPath || outSize < 2 || dir[0] != '/')
		return false;

	if (!normalizeVfsPath(dir, outPath, outSize))
		return false;

	size_t w = strlen(outPath);
	auto appendStr = [&](const char *s) -> bool {
		size_t n = strlen(s);
		if (w + n + 1 > outSize)
			return false;
		memcpy(outPath + w, s, n);
		w += n;
		outPath[w] = '\0';
		return true;
	};

	if (w > 1 && !appendStr("/"))
		return false;
	if (!appendStr("BuildManifest_T2"))
		return false;

	if (slotIdx > 0) {
		if (!appendStr("_"))
			return false;
		char digits[24] {};
		size_t dlen = 0;
		size_t v = slotIdx;
		while (v > 0 && dlen < sizeof(digits)) {
			digits[dlen++] = static_cast<char>('0' + (v % 10));
			v /= 10;
		}
		if (w + dlen + 1 > outSize)
			return false;
		for (size_t i = 0; i < dlen; ++i)
			outPath[w++] = digits[dlen - 1 - i];
		outPath[w] = '\0';
	}

	return appendStr(".plist");
}

namespace {

struct TargetApBoardEntry {
	const char *bridgeModel;
	uint32_t apBoardId;
};

struct DroppedWifiT2Identity {
	const char *bridgeModel;
	uint32_t apBoardId;
	const char *boardId;
};

// Dropped T2 models whose Broadcom Wi-Fi chips (BCM4355 / BCM4377b) were removed in Tahoe.
constexpr DroppedWifiT2Identity kDroppedWifiT2Identities[] = {
	{ "j140kap", 0x17, "Mac-827FAC58A8FDFA22" }, // MacBookAir8,1 (BCM4355)
	{ "j140aap", 0x37, "Mac-226CB3C6A851A671" }, // MacBookAir8,2 (BCM4355)
	{ "j213ap",  0x18, "Mac-53FDB3D8DB8CA971" }, // MacBookPro15,4 (BCM4377b)
	{ "j223ap",  0x3B, "Mac-E7203C0F68AA0004" }, // MacBookPro16,3 (BCM4377b)
	{ "j230kap", 0x3F, "Mac-0CFF9C7C2B63DF8D" }, // MacBookAir9,1 (BCM4377b)
};

constexpr TargetApBoardEntry kTargetApBoardIds[] = {
	{ "j152fap",     0x3A }, // MacBookPro16,1
	{ "j160ap",      0x0F }, // MacPro7,1
	{ "j185ap",      0x22 }, // iMac20,1
	{ "j185fap",     0x23 }, // iMac20,2
	{ "j214ap",      0x1E }, // MacBookPro16,2
	{ "j214kap",     0x3E }, // MacBookPro16,2
	{ "j215ap",      0x38 }, // MacBookPro16,4
	{ "x86legacyap", 0xF0 }, // Generic x86_64
};

// Processes that evaluate Cryptex1/Splat global tickets or MSU BuildManifest
// identities via libimage4 (IODeviceTree:/options ApBoardID).
// Explicitly excludes bridgeOS/EFI firmware updaters (bridgeosupdated,
// bridgeOSUpdate, FirmwareUpdateLauncher, efiupdater, remoted, eoshostd),
// launchd (handled strictly inside AppleImage4::_img4_firmware_execute),
// kernel_task, unrelated com.apple.Mobile* daemons, and installer diagnostics.
constexpr const char *kApBoardSpoofTargets[] = {
	"com.apple.MobileSoftwareUpdate.",
	"com.apple.MobileSoftwareUpdate.CleanupPreparePathService",
	"com.apple.MobileSoftwareUpdate.CryptegraftService",
	"com.apple.MobileSoftwareUpdate.UpdateBrainService",
	"com.apple.NRD.",
	"com.apple.mobile.softwareupdated",
	"UpdateBrainService",
	"CryptegraftService",
	"cryptegraft",
	"MobileSoftwareUpdate",
	"OSInstaller",
	"osinstallersetupd",
	"OSISetup",
	"startosinstall",
	"installer",
	"softwareupdated",
	"InstallAssistant",
	"system_installd",
	"installd",
	"OSUpdateAssistant",
	"osupdateassistd",
	"macOS Update Assistant",
	"macOS-Updateassistent",
	"Install macOS",
	"bootinstalld",
	"CleanupPreparePathService",
	"ramrod",
	"cryptexd",
	"cryptexctl",
};

// Stage 2 / MSU / Cryptex / personalization processes that look up dropped T2
// ApBoardID / DeviceClass entries in BuildManifest.plist.
// Explicitly excludes kernel_task, early Recovery/UI daemons (launchd, WindowServer,
// Installer Progress, Language Chooser, diskarbitrationd, apfs, fseventsd),
// Stage 1 unarchivers, and bridgeOS/EFI firmware updaters.
constexpr const char *kBuildManifestPatchTargets[] = {
	"com.apple.MobileSoftwareUpdate.",
	"com.apple.MobileSoftwareUpdate.CleanupPreparePathService",
	"com.apple.MobileSoftwareUpdate.CryptegraftService",
	"com.apple.MobileSoftwareUpdate.UpdateBrainService",
	"com.apple.NRD.",
	"UpdateBrainService",
	"CryptegraftService",
	"cryptegraft",
	"MobileSoftwareUpdate",
	"OSInstaller",
	"OSISetup",
	"OSUpdateAssistant",
	"osupdateassistd",
	"macOS Update Assistant",
	"macOS-Updateassistent",
	"bootinstalld",
	"CleanupPreparePathService",
	"ramrod",
	"cryptexd",
	"cryptexctl",
	"system_installd",
	"installd",
	"Install macOS",
};

// Package / archive extractors excluded from VFS manifest path aliasing so
// unpacking multi-model bundles (such as Safari downlevel Cryptex packages)
// never aliases dropped-model paths onto the active spoofed target model.
constexpr const char *kStage1UnarchiveTargets[] = {
	"osinstallersetup",
	"InstallAssistant",
	"startosinstall",
	"installer",
	"installd",
	"system_installd",
	"shove",
	"pkgutil",
	"bsdtar",
	"tar",
	"ditto",
	"softwareupdated",
	"mobileassetd",
	"package_script_",
	"bom",
	"ArchiveService",
	"com.apple.Archiv",
};

constexpr const char *kStage2UpdateTargets[] = {
	"UpdateBrain",
	"com.apple.MobileSoftwareUpdate.",
	"Cryptegraft",
	"cryptegraft",
	"OSInstaller",
	"OSISetup",
	"bridgeosupdated",
	"bridgeOSUpdate",
	"mount_apfs",
	"apfs_mount",
	"bootinstalld",
	"CleanupPrepare",
	"ramrod",
	"kernel_task",
};

bool containsAnySubstring(const char *haystack, const char *const *needles, size_t count) {
	if (!haystack || haystack[0] == '\0')
		return false;
	size_t haystackLen = strlen(haystack);
	for (size_t i = 0; i < count; ++i) {
		if (findExact(haystack, haystackLen, needles[i], strlen(needles[i])) != nullptr)
			return true;
	}
	return false;
}

bool matchesProcessTargetList(const char *procName, const char *const *targets, size_t count) {
	if (!procName || procName[0] == '\0')
		return false;

	size_t nameLen = strlen(procName);
	for (size_t i = 0; i < count; ++i) {
		const char *target = targets[i];
		if (strcmp(procName, target) == 0)
			return true;

		size_t targetLen = strlen(target);
		// Explicit reverse-DNS namespace prefix (e.g. "com.apple.MobileSoftwareUpdate.",
		// "com.apple.NRD."): match full or 32-char p_name, never 16-char "com.apple.Mobile".
		if (targetLen > 0 && target[targetLen - 1] == '.') {
			if (nameLen >= targetLen && strncmp(procName, target, targetLen) == 0)
				return true;
			continue;
		}

		// Explicit app-bundle title prefix ("Install macOS <ReleaseName>"): require space boundary.
		if (strcmp(target, "Install macOS") == 0) {
			if (nameLen > targetLen && procName[targetLen] == ' ' &&
			    strncmp(procName, target, targetLen) == 0) {
				return true;
			}
			continue;
		}

		// XNU proc_selfname() copies p->p_name (32 chars + NUL).
		if (nameLen == 32 && targetLen > 32 && strncmp(procName, target, 32) == 0)
			return true;

		// BSD p_comm truncates at 16 chars; skip reverse-DNS "com.apple.*" targets so
		// unrelated com.apple.Mobile* daemons cannot collide on "com.apple.Mobile".
		if (nameLen == 16 && targetLen > 16 &&
		    strncmp(target, "com.apple.", 10) != 0 &&
		    strncmp(procName, target, 16) == 0) {
			return true;
		}
	}
	return false;
}

} // namespace

SecureBootNvramVar classifySecureBootNvramKey(const char *key) {
	if (!key || key[0] == '\0')
		return SecureBootNvramVar::None;

	if (key[0] == '9' && key[1] == '4') {
		static constexpr char kSbGuidPrefix[] = "94B73556-2197-4702-82A8-3E1337DAFBFB";
		static constexpr size_t kSbGuidLen = sizeof(kSbGuidPrefix) - 1;
		for (size_t i = 0; i < kSbGuidLen; ++i) {
			if (key[i] == '\0' || toLowerAscii(key[i]) != toLowerAscii(kSbGuidPrefix[i]))
				return SecureBootNvramVar::None;
		}
		if (key[kSbGuidLen] != ':')
			return SecureBootNvramVar::None;

		const char *varName = key + kSbGuidLen + 1;
		if (strcmp(varName, "ApBoardID") == 0)
			return SecureBootNvramVar::ApBoardID;
		if (strcmp(varName, "HardwareModel") == 0)
			return SecureBootNvramVar::HardwareModel;
		return SecureBootNvramVar::None;
	}

	if (key[0] == '4' && (key[1] == 'D' || key[1] == 'd')) {
		static constexpr char kVendorGuidPrefix[] = "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14";
		static constexpr size_t kVendorGuidLen = sizeof(kVendorGuidPrefix) - 1;
		for (size_t i = 0; i < kVendorGuidLen; ++i) {
			if (key[i] == '\0' || toLowerAscii(key[i]) != toLowerAscii(kVendorGuidPrefix[i]))
				return SecureBootNvramVar::None;
		}
		if (key[kVendorGuidLen] != ':')
			return SecureBootNvramVar::None;

		const char *varName = key + kVendorGuidLen + 1;
		if (strcmp(varName, "BridgeOSHardwareModel") == 0)
			return SecureBootNvramVar::BridgeOSHardwareModel;
	}

	return SecureBootNvramVar::None;
}

uint32_t resolveTargetApBoardId(const char *bridgeModel) {
	if (!bridgeModel || bridgeModel[0] == '\0')
		return kDefaultTargetApBoardId;

	size_t modelLen = strlen(bridgeModel);
	for (const auto &entry : kTargetApBoardIds) {
		if (iequalsSpan(bridgeModel, modelLen, entry.bridgeModel, strlen(entry.bridgeModel)))
			return entry.apBoardId;
	}
	return kDefaultTargetApBoardId;
}

bool isDroppedApBoardId(uint32_t boardId) {
	for (const auto &drop : kDroppedT2Identities) {
		uint64_t val = 0;
		if (parseHexU64(drop.apBoardId, strlen(drop.apBoardId), &val) && val == boardId)
			return true;
	}
	return false;
}

bool isDroppedBridgeModel(const char *model, size_t len) {
	if (!model || len == 0)
		return false;
	while (len > 0 && model[len - 1] == '\0')
		--len;
	if (len == 0)
		return false;
	for (const auto &drop : kDroppedT2Identities) {
		if (iequalsSpan(model, len, drop.bridgeModel, strlen(drop.bridgeModel)))
			return true;
	}
	return false;
}

bool isDroppedWifiApBoardId(uint32_t boardId) {
	for (const auto &drop : kDroppedWifiT2Identities) {
		if (drop.apBoardId == boardId)
			return true;
	}
	return false;
}

bool isDroppedWifiBridgeModel(const char *model, size_t len) {
	if (!model || len == 0)
		return false;
	while (len > 0 && model[len - 1] == '\0')
		--len;
	if (len == 0)
		return false;
	for (const auto &drop : kDroppedWifiT2Identities) {
		if (iequalsSpan(model, len, drop.bridgeModel, strlen(drop.bridgeModel)))
			return true;
	}
	return false;
}

bool isDroppedWifiBoardId(const char *boardId, size_t len) {
	if (!boardId || len == 0)
		return false;
	while (len > 0 && boardId[len - 1] == '\0')
		--len;
	if (len == 0)
		return false;
	for (const auto &drop : kDroppedWifiT2Identities) {
		if (iequalsSpan(boardId, len, drop.boardId, strlen(drop.boardId)))
			return true;
	}
	return false;
}

bool isApBoardIdSpoofProcess(const char *procName) {
	return matchesProcessTargetList(procName, kApBoardSpoofTargets,
	                                sizeof(kApBoardSpoofTargets) / sizeof(kApBoardSpoofTargets[0]));
}

bool isBuildManifestPatchProcess(const char *procName) {
	return matchesProcessTargetList(procName, kBuildManifestPatchTargets,
	                                sizeof(kBuildManifestPatchTargets) / sizeof(kBuildManifestPatchTargets[0]));
}

bool isStage1UnarchiveProcess(const char *procName) {
	return containsAnySubstring(procName, kStage1UnarchiveTargets,
	                            sizeof(kStage1UnarchiveTargets) / sizeof(kStage1UnarchiveTargets[0]));
}

bool isStage2UpdateProcess(const char *procName) {
	return containsAnySubstring(procName, kStage2UpdateTargets,
	                            sizeof(kStage2UpdateTargets) / sizeof(kStage2UpdateTargets[0]));
}

bool isVfsManifestAliasProcess(const char *procName) {
	return !(isStage1UnarchiveProcess(procName) && !isStage2UpdateProcess(procName));
}

bool isReadOnlyManifestNameiOp(uint32_t cnNameiop, uint32_t niOp) {
	if ((cnNameiop & kNameiOpMask) != kNameiOpLookup)
		return false;

	switch (niOp) {
	case kPathOpLookup:
	case kPathOpOpen:
	case kPathOpAccess:
	case kPathOpReadlink:
	case kPathOpGetattr:
	case kPathOpCopyfile:
	case kPathOpGetxattr:
	case kPathOpListxattr:
		return true;
	default:
		return false;
	}
}

bool isWifiFirmwareLoaderProcess(const char *procName) {
	if (!procName || procName[0] == '\0')
		return false;
	// Full p_name is "wifiFirmwareLoader" (18 chars); also accept 16-char p_comm truncation.
	return strcmp(procName, "wifiFirmwareLoader") == 0 ||
	       strcmp(procName, "wifiFirmwareLoad") == 0;
}

bool isWifiFirmwareRedirectCandidate(const char *path) {
	if (!path || path[0] != '/')
		return false;
	if (strncmp(path, "/usr/local/", 11) == 0)
		return false;
	size_t pathLen = strlen(path);
	return findExact(path, pathLen, "C-4355__", 8) != nullptr ||
	       findExact(path, pathLen, "C-4377__", 8) != nullptr;
}

bool shouldRedirectWifiFirmwarePath(const char *path, char *outPath, size_t outSize) {
	if (!path || !outPath || outSize < 2 || path[0] != '/')
		return false;

	char norm[1024] {};
	if (!normalizeVfsPath(path, norm, sizeof(norm)))
		return false;

	// Reject any "." or ".." component to prevent path traversal out of
	// /usr/local/share/firmware/wifi/C-43{55,77}__*.
	const char *p = norm;
	while (*p != '\0') {
		while (*p == '/')
			++p;
		const char *start = p;
		while (*p != '\0' && *p != '/')
			++p;
		size_t compLen = static_cast<size_t>(p - start);
		if ((compLen == 1 && start[0] == '.') ||
		    (compLen == 2 && start[0] == '.' && start[1] == '.')) {
			return false;
		}
	}

	constexpr char kSystemWifiPrefix[] = "/usr/share/firmware/wifi/";
	constexpr size_t kSystemWifiPrefixLen = sizeof(kSystemWifiPrefix) - 1;
	constexpr char kLocalWifiPrefix[] = "/usr/local/share/firmware/wifi/";
	constexpr size_t kLocalWifiPrefixLen = sizeof(kLocalWifiPrefix) - 1;

	if (strncmp(norm, kSystemWifiPrefix, kSystemWifiPrefixLen) != 0)
		return false;

	const char *suffix = norm + kSystemWifiPrefixLen;
	if (strncmp(suffix, "C-4355__", 8) != 0 && strncmp(suffix, "C-4377__", 8) != 0)
		return false;

	size_t suffixLen = strlen(suffix);
	if (kLocalWifiPrefixLen + suffixLen + 1 > outSize)
		return false;

	memcpy(outPath, kLocalWifiPrefix, kLocalWifiPrefixLen);
	memcpy(outPath + kLocalWifiPrefixLen, suffix, suffixLen);
	outPath[kLocalWifiPrefixLen + suffixLen] = '\0';
	return true;
}
} // namespace t2fixup
