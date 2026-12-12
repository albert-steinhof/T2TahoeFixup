#ifndef IOIMAGELOADER_DATASTORE_HPP
#define IOIMAGELOADER_DATASTORE_HPP

#include <IOKit/IOService.h>
#include <stddef.h>
#include <stdint.h>

// Binary-verified ABI for macOS 26 (Tahoe) com.apple.driver.IOImageLoader (1.0.0).
// Struct layouts, class sizes, and vtable slots are verified against live
// IOImageLoader.kext and BCMWLANFirmware4364_Hashstore.kext.

constexpr const char *kIOImageLoaderDatastoreVersion = "IOImageLoaderDatastore version: 244588994365";
constexpr uint64_t kIOImageLoaderDatastoreFlags = 0x70000ULL;
constexpr uint64_t kIOImageLoaderDatastoreTypeHash = 0x68617368ULL; // 'hash' LE
constexpr const char *kAppleBCMWLANCoreConsumerId = "com.apple.driver.AppleBCMWLANCore";

struct IOImageLoaderDatastoreSHA_s {
	uint32_t size;
	uint8_t bytes[32];
};

struct IOImageLoaderDatastoreDIGEST_s {
	uint32_t size;
	uint8_t bytes[32];
};

struct IOImageLoaderDatastoreImage_s {
	const uint8_t *data;
	const uint8_t *meta;
};

struct IOImageLoaderDatastoreImageRecord_s {
	const IOImageLoaderDatastoreSHA_s *sha;
	uint32_t length;
	uint32_t actualSize;
	const IOImageLoaderDatastoreImage_s *image;
};

struct IOImageLoaderDatastoreIndexRecord_s {
	const IOImageLoaderDatastoreDIGEST_s *digest;
	const IOImageLoaderDatastoreImageRecord_s *imageRecord;
};

struct IOImageLoaderDatastoreIndex_s {
	const char *version;
	uint64_t flags;
	uint64_t type;
	const char *consumer;
	uint64_t count;
	const IOImageLoaderDatastoreIndexRecord_s *const *records;
};

static_assert(sizeof(IOImageLoaderDatastoreSHA_s) == 0x24, "SHA_s size mismatch");
static_assert(offsetof(IOImageLoaderDatastoreSHA_s, bytes) == 0x04, "SHA_s::bytes offset mismatch");
static_assert(sizeof(IOImageLoaderDatastoreDIGEST_s) == 0x24, "DIGEST_s size mismatch");
static_assert(offsetof(IOImageLoaderDatastoreDIGEST_s, bytes) == 0x04, "DIGEST_s::bytes offset mismatch");
static_assert(offsetof(IOImageLoaderDatastoreImageRecord_s, sha) == 0x00, "ImageRecord_s::sha offset mismatch");
static_assert(offsetof(IOImageLoaderDatastoreImageRecord_s, length) == 0x08, "ImageRecord_s::length offset mismatch");
static_assert(offsetof(IOImageLoaderDatastoreImageRecord_s, actualSize) == 0x0c, "ImageRecord_s::actualSize offset mismatch");
static_assert(offsetof(IOImageLoaderDatastoreImageRecord_s, image) == 0x10, "ImageRecord_s::image offset mismatch");
static_assert(sizeof(IOImageLoaderDatastoreIndexRecord_s) == 0x10, "IndexRecord_s size mismatch");
static_assert(offsetof(IOImageLoaderDatastoreIndex_s, version) == 0x00, "Index_s::version offset mismatch");
static_assert(offsetof(IOImageLoaderDatastoreIndex_s, flags) == 0x08, "Index_s::flags offset mismatch");
static_assert(offsetof(IOImageLoaderDatastoreIndex_s, type) == 0x10, "Index_s::type offset mismatch");
static_assert(offsetof(IOImageLoaderDatastoreIndex_s, consumer) == 0x18, "Index_s::consumer offset mismatch");
static_assert(offsetof(IOImageLoaderDatastoreIndex_s, count) == 0x20, "Index_s::count offset mismatch");
static_assert(offsetof(IOImageLoaderDatastoreIndex_s, records) == 0x28, "Index_s::records offset mismatch");

class IOImageLoader : public IOService {
public:
	static void log(const char *fmt, ...);
	static bool isNetbooting();
	static bool isBootBase();
};

class IOImageLoaderDatastoreHelper {
public:
	static bool checkVersion(const IOImageLoaderDatastoreIndex_s *index);
	static uint64_t getIndexType(const IOImageLoaderDatastoreIndex_s *index);
	static void displayIndex(const IOImageLoaderDatastoreIndex_s *index);
	static void publishIndex(const IOService *service,
	                         const IOImageLoaderDatastoreIndex_s *index,
	                         bool publishAll);
};

class IOImageLoaderDatastore : public IOService {
	OSDeclareDefaultStructors(IOImageLoaderDatastore)

public:
	bool init(OSDictionary *dict) override;
	bool start(IOService *provider) override;
	void free() override;

	virtual IOReturn requestImageLoad(OSDictionary *imageDict, uint32_t options);
	virtual IOReturn requestImageVerify(OSDictionary *imageDict, uint32_t options);

protected:
	char fConsumerId[0x100];
	const IOImageLoaderDatastoreIndex_s *fDatastoreIndex;
};

class IOImageLoaderHashstore : public IOImageLoaderDatastore {
	OSDeclareDefaultStructors(IOImageLoaderHashstore)
};

static_assert(sizeof(IOService) == 0x88, "IOService size mismatch");
static_assert(sizeof(IOImageLoaderDatastore) == 0x190, "IOImageLoaderDatastore size mismatch");
static_assert(sizeof(IOImageLoaderHashstore) == 0x190, "IOImageLoaderHashstore size mismatch");

#endif // IOIMAGELOADER_DATASTORE_HPP
