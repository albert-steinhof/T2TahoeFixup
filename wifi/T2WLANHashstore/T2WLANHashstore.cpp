#include "IOImageLoaderDatastore.hpp"

#include <libkern/c++/OSNumber.h>
#include <string.h>

namespace {

constexpr uint64_t kT2WLANHashstoreMaxSets = 4ULL;

[[maybe_unused]] static const uint8_t kEmptyImageByte = 0x00;

[[maybe_unused]] static const IOImageLoaderDatastoreImage_s kEmptyHashstoreImage = {
	&kEmptyImageByte,
	&kEmptyImageByte,
};

#include <hashstore_table.inc>

static_assert(kT2WLANHashstoreSetCount <= kT2WLANHashstoreMaxSets,
              "hashstore_table.inc exceeds T2WLANHashstore Info.plist personality slots");

} // namespace

class T2WLANHashstore : public IOImageLoaderHashstore {
	OSDeclareDefaultStructors(T2WLANHashstore)

public:
	bool init(OSDictionary *dict) override;
	bool start(IOService *provider) override;
	IOReturn requestImageLoad(OSDictionary *imageDict, uint32_t options) override;
	IOReturn requestImageVerify(OSDictionary *imageDict, uint32_t options) override;
};

static_assert(sizeof(T2WLANHashstore) == 0x190, "T2WLANHashstore size mismatch");

OSDefineMetaClassAndStructors(T2WLANHashstore, IOImageLoaderHashstore)

bool T2WLANHashstore::init(OSDictionary *dict) {
	uint64_t setIndex = 0;
	if (dict != nullptr) {
		if (const OSObject *setObj = dict->getObject("T2HashstoreSet")) {
			const auto *setNumber = OSDynamicCast(OSNumber, setObj);
			if (setNumber == nullptr) {
				IOImageLoader::log("T2WLANHashstore::init: invalid T2HashstoreSet property\n");
				return false;
			}
			setIndex = setNumber->unsigned64BitValue();
		}
	}

	if constexpr (kT2WLANHashstoreSetCount == 0) {
		if (setIndex == 0)
			IOImageLoader::log("T2WLANHashstore::init: hashstore table is empty; generate hashstore_table.inc first\n");
		return false;
	} else {
		if (kT2WLANHashstoreIndices == nullptr) {
			if (setIndex == 0)
				IOImageLoader::log("T2WLANHashstore::init: hashstore table is empty; generate hashstore_table.inc first\n");
			return false;
		}

		if (setIndex >= kT2WLANHashstoreSetCount)
			return false;

		const IOImageLoaderDatastoreIndex_s *index = &kT2WLANHashstoreIndices[setIndex];
		if (index->count == 0 || index->records == nullptr) {
			if (setIndex == 0)
				IOImageLoader::log("T2WLANHashstore::init: hashstore table is empty; generate hashstore_table.inc first\n");
			return false;
		}

		if (!IOImageLoaderDatastoreHelper::checkVersion(index)) {
			IOImageLoader::log("T2WLANHashstore::init: invalid hashstore version\n");
			return false;
		}

		if (IOImageLoaderDatastoreHelper::getIndexType(index) != kIOImageLoaderDatastoreTypeHash) {
			IOImageLoader::log("T2WLANHashstore::init: invalid hashstore type\n");
			return false;
		}

		(void)IOImageLoader::isNetbooting();
		(void)IOImageLoader::isBootBase();

		strlcpy(fConsumerId, kAppleBCMWLANCoreConsumerId, sizeof(fConsumerId));
		fDatastoreIndex = index;

		if (!IOImageLoaderHashstore::init(dict))
			return false;

		IOImageLoaderDatastoreHelper::displayIndex(fDatastoreIndex);
		IOImageLoaderDatastoreHelper::publishIndex(this, fDatastoreIndex, false);
		setProperty("consumer-id", fConsumerId);
		return true;
	}
}

bool T2WLANHashstore::start(IOService *provider) {
	return IOImageLoaderHashstore::start(provider);
}

IOReturn T2WLANHashstore::requestImageLoad(OSDictionary *imageDict, uint32_t options) {
	(void)imageDict;
	(void)options;
	return kIOReturnUnsupported;
}

IOReturn T2WLANHashstore::requestImageVerify(OSDictionary *imageDict, uint32_t options) {
	return IOImageLoaderHashstore::requestImageVerify(imageDict, options);
}
