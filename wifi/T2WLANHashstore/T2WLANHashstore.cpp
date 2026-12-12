#include "IOImageLoaderDatastore.hpp"

#include <string.h>

namespace {

[[maybe_unused]] static const uint8_t kEmptyImageByte = 0x00;

[[maybe_unused]] static const IOImageLoaderDatastoreImage_s kEmptyHashstoreImage = {
	&kEmptyImageByte,
	&kEmptyImageByte,
};

#include <hashstore_table.inc>

static const IOImageLoaderDatastoreIndex_s kT2WLANHashstoreIndex = {
	kIOImageLoaderDatastoreVersion,
	kIOImageLoaderDatastoreFlags,
	kIOImageLoaderDatastoreTypeHash,
	kAppleBCMWLANCoreConsumerId,
	kT2WLANHashstoreRecordCount,
	kT2WLANHashstoreRecords,
};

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
	if (kT2WLANHashstoreIndex.count == 0 || kT2WLANHashstoreIndex.records == nullptr) {
		IOImageLoader::log("T2WLANHashstore::init: hashstore table is empty; generate hashstore_table.inc first\n");
		return false;
	}

	if (!IOImageLoaderDatastoreHelper::checkVersion(&kT2WLANHashstoreIndex)) {
		IOImageLoader::log("T2WLANHashstore::init: invalid hashstore version\n");
		return false;
	}

	if (IOImageLoaderDatastoreHelper::getIndexType(&kT2WLANHashstoreIndex) != kIOImageLoaderDatastoreTypeHash) {
		IOImageLoader::log("T2WLANHashstore::init: invalid hashstore type\n");
		return false;
	}

	(void)IOImageLoader::isNetbooting();
	(void)IOImageLoader::isBootBase();

	strlcpy(fConsumerId, kAppleBCMWLANCoreConsumerId, sizeof(fConsumerId));
	fDatastoreIndex = &kT2WLANHashstoreIndex;

	if (!IOImageLoaderHashstore::init(dict))
		return false;

	IOImageLoaderDatastoreHelper::displayIndex(fDatastoreIndex);
	IOImageLoaderDatastoreHelper::publishIndex(this, fDatastoreIndex, false);
	setProperty("consumer-id", fConsumerId);
	return true;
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
