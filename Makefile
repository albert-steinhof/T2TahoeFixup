VERSION := 1.1.9
PRODUCT := T2TahoeFixup
LILU_VERSION := 1.7.2
LILU_SHA256 := e95df95d82e8b151047abf359ecd9c853755c59293e19dfcc3907da8fbd8cf89
MACKERNELSDK_COMMIT := 3f750085caa17ec3a7880f11c11bf4f48cd6a164
HASHSTORE_TABLE_DIR ?= $(CURDIR)/wifi/T2WLANHashstore
BUILD_VERSION ?= $(VERSION)
BUILD_TAG ?= local
ARCHIVE_TAG ?=
ARCHIVE_STEM := $(PRODUCT)-$(BUILD_VERSION)$(if $(ARCHIVE_TAG),-$(ARCHIVE_TAG),)

UNAME_S := $(shell uname -s)
MACKERNELSDK := $(CURDIR)/MacKernelSDK
LILU_RES := $(CURDIR)/Lilu.kext/Contents/Resources

ifeq ($(UNAME_S),Darwin)
SDKROOT ?= $(shell xcrun --show-sdk-path)
ifeq ($(origin CC),default)
CC := $(shell xcrun --find clang)
endif
ifeq ($(origin CXX),default)
CXX := $(shell xcrun --find clang++)
endif
STRIP ?= $(shell xcrun --find strip)
CLANG_RT_KEXT ?= $(shell "$(CXX)" -print-resource-dir)/lib/darwin/libclang_rt.cc_kext.a
HOST_CXX ?= $(CXX)
HOST_SYSROOT_FLAGS := -isysroot "$(SDKROOT)"
else
ifeq ($(origin CC),default)
CC := clang
endif
ifeq ($(origin CXX),default)
CXX := clang++
endif
STRIP ?= strip
HOST_CXX ?= $(CXX)
HOST_SYSROOT_FLAGS :=
endif

COMMON_FLAGS := \
	-arch x86_64 \
	-mkernel \
	-mmacosx-version-min=11.0 \
	-nostdinc \
	-isystem $(MACKERNELSDK)/Headers \
	-isystem $(MACKERNELSDK)/Headers/libkern \
	-isystem $(LILU_RES) \
	-I$(CURDIR)/src \
	-DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT \
	-DPRODUCT_NAME=$(PRODUCT) \
	-DMODULE_VERSION=$(BUILD_VERSION) \
	-DT2_BUILD_TAG='"$(BUILD_TAG)"' \
	-DLILU_KEXTPATCH_SUPPORT=1 \
	-fno-builtin \
	-fno-common \
	-fstack-protector-strong \
	-Wall -Wextra -Werror=return-type

KEXT_FRAME_FLAGS := -Wframe-larger-than=1536 -Werror=frame-larger-than

CFLAGS := $(COMMON_FLAGS) -std=c11
CXXFLAGS := $(COMMON_FLAGS) -std=c++17 -fapple-kext -fno-exceptions -fno-rtti -fno-threadsafe-statics

LDFLAGS := \
	-arch x86_64 \
	-mkernel \
	-mmacosx-version-min=11.0 \
	-nostdlib \
	-Xlinker -kext \
	-Wl,-no_fixup_chains \
	-L$(MACKERNELSDK)/Library/x86_64 \
	-L$(SDKROOT)/usr/lib

LDLIBS := -lkmodc++ -lkmod $(CLANG_RT_KEXT)

CXX_SRCS := \
	src/t2_config.cpp \
	src/t2_acm.cpp \
	src/t2_identity.cpp \
	src/t2_manifest.cpp \
	src/t2_vfs.cpp \
	src/t2_wlan.cpp \
	src/plugin_entry.cpp

C_SRCS := src/kmod_info.c
LILU_START_SRC := $(LILU_RES)/Library/plugin_start.cpp

BUILD_DIR := build
VERSION_STAMP := $(BUILD_DIR)/build_version.stamp

.PHONY: FORCE
$(VERSION_STAMP): FORCE
	@mkdir -p $(dir $@)
	@stamp='$(BUILD_VERSION)|$(BUILD_TAG)'; \
	if [ ! -f $@ ] || [ "$$(cat $@)" != "$$stamp" ]; then \
		printf '%s' "$$stamp" > $@; \
	fi

define BUILD_CONFIG
$(1)_FLAGS := $(2)
$(1)_OBJ_DIR := $(BUILD_DIR)/obj/$(1)
$(1)_KEXT := $(BUILD_DIR)/$(1)/$(PRODUCT).kext
$(1)_BIN := $$($(1)_KEXT)/Contents/MacOS/$(PRODUCT)
$(1)_PLIST := $$($(1)_KEXT)/Contents/Info.plist
$(1)_ZIP := $(BUILD_DIR)/$(ARCHIVE_STEM)-$(1).zip

$(1)_OBJS := \
	$$(patsubst src/%.cpp,$$($(1)_OBJ_DIR)/%.o,$(CXX_SRCS)) \
	$$(patsubst src/%.c,$$($(1)_OBJ_DIR)/%.o,$(C_SRCS)) \
	$$($(1)_OBJ_DIR)/plugin_start.o

$$($(1)_OBJ_DIR)/plugin_entry.o: $(VERSION_STAMP)
$$($(1)_OBJ_DIR)/kmod_info.o: $(VERSION_STAMP)

$$($(1)_OBJ_DIR)/%.o: src/%.cpp
	@mkdir -p $$(dir $$@)
	"$(CXX)" $(CXXFLAGS) $(KEXT_FRAME_FLAGS) $$($(1)_FLAGS) -c $$< -o $$@

$$($(1)_OBJ_DIR)/%.o: src/%.c
	@mkdir -p $$(dir $$@)
	"$(CC)" $(CFLAGS) $(KEXT_FRAME_FLAGS) $$($(1)_FLAGS) -c $$< -o $$@

$$($(1)_OBJ_DIR)/plugin_start.o: $(LILU_START_SRC)
	@mkdir -p $$(dir $$@)
	"$(CXX)" $(CXXFLAGS) $$($(1)_FLAGS) -c $$< -o $$@

$$($(1)_BIN): $$($(1)_OBJS)
	@mkdir -p $$(dir $$@)
	"$(CXX)" $(LDFLAGS) $$^ $(LDLIBS) -o $$@
	$(if $(filter Release,$(1)),"$(STRIP)" -x $$@,)

$$($(1)_PLIST): Info.plist $(VERSION_STAMP)
	@mkdir -p $$(dir $$@)
	python3 -c 'import plistlib, sys; p = plistlib.loads(open(sys.argv[1], "rb").read()); p["CFBundleVersion"] = sys.argv[3]; p["CFBundleShortVersionString"] = sys.argv[3]; p["T2TahoeFixupBuild"] = sys.argv[4]; open(sys.argv[2], "wb").write(plistlib.dumps(p))' "$$<" "$$@" "$(BUILD_VERSION)" "$(BUILD_TAG)"

$$($(1)_ZIP): $$($(1)_BIN) $$($(1)_PLIST)
	@rm -f $$@
	cd $(BUILD_DIR)/$(1) && zip -rq ../$$(notdir $$@) $(PRODUCT).kext

.PHONY: $(1)
$(1): $$($(1)_ZIP)
endef

$(eval $(call BUILD_CONFIG,Release,-Os -DNDEBUG))
$(eval $(call BUILD_CONFIG,Debug,-O0 -g -DDEBUG=1))

.PHONY: all wifi test test-wifi analyze verify deps clean
all: Release Debug wifi

WIFI_BUILD_DIR := $(BUILD_DIR)/wifi
WIFI_OBJ_DIR := $(BUILD_DIR)/obj/wifi
WIFI_INJECTOR_KEXT := $(WIFI_BUILD_DIR)/T2WLANInjector.kext
WIFI_INJECTOR_ZIP := $(BUILD_DIR)/T2WLANInjector-$(BUILD_VERSION)$(if $(ARCHIVE_TAG),-$(ARCHIVE_TAG),).zip
WIFI_HASHSTORE_KEXT := $(WIFI_BUILD_DIR)/T2WLANHashstore.kext
WIFI_HASHSTORE_BIN := $(WIFI_HASHSTORE_KEXT)/Contents/MacOS/T2WLANHashstore
WIFI_HASHSTORE_PLIST := $(WIFI_HASHSTORE_KEXT)/Contents/Info.plist
WIFI_HASHSTORE_ZIP := $(BUILD_DIR)/T2WLANHashstore-$(BUILD_VERSION)$(if $(ARCHIVE_TAG),-$(ARCHIVE_TAG),)-Release.zip

WIFI_COMMON_FLAGS := \
	-arch x86_64 \
	-mkernel \
	-mmacosx-version-min=11.0 \
	-nostdinc \
	-isystem $(MACKERNELSDK)/Headers \
	-isystem $(MACKERNELSDK)/Headers/libkern \
	-I$(HASHSTORE_TABLE_DIR) \
	-I$(CURDIR)/wifi/T2WLANHashstore \
	-DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT \
	-DMODULE_VERSION=$(BUILD_VERSION) \
	-fno-builtin \
	-fno-common \
	-fstack-protector-all \
	-Wall -Wextra -Werror=return-type

$(WIFI_OBJ_DIR)/T2WLANHashstore.o: wifi/T2WLANHashstore/T2WLANHashstore.cpp wifi/T2WLANHashstore/IOImageLoaderDatastore.hpp $(HASHSTORE_TABLE_DIR)/hashstore_table.inc
	@mkdir -p $(dir $@)
	"$(CXX)" $(WIFI_COMMON_FLAGS) $(KEXT_FRAME_FLAGS) -std=c++17 -fapple-kext -fno-exceptions -fno-rtti -fno-threadsafe-statics -Os -DNDEBUG -c $< -o $@

$(WIFI_OBJ_DIR)/kmod_info.o: wifi/T2WLANHashstore/kmod_info.c $(VERSION_STAMP)
	@mkdir -p $(dir $@)
	"$(CC)" $(WIFI_COMMON_FLAGS) $(KEXT_FRAME_FLAGS) -std=c11 -Os -DNDEBUG -c $< -o $@

$(WIFI_HASHSTORE_BIN): $(WIFI_OBJ_DIR)/T2WLANHashstore.o $(WIFI_OBJ_DIR)/kmod_info.o
	@mkdir -p $(dir $@)
	"$(CXX)" $(LDFLAGS) $^ $(LDLIBS) -o $@

$(WIFI_HASHSTORE_PLIST): wifi/T2WLANHashstore/Info.plist $(VERSION_STAMP)
	@mkdir -p $(dir $@)
	python3 -c 'import plistlib, sys; p = plistlib.loads(open(sys.argv[1], "rb").read()); p["CFBundleVersion"] = sys.argv[3]; p["CFBundleShortVersionString"] = sys.argv[3]; p["T2TahoeFixupBuild"] = sys.argv[4]; open(sys.argv[2], "wb").write(plistlib.dumps(p))' "$<" "$@" "$(BUILD_VERSION)" "$(BUILD_TAG)"

$(WIFI_HASHSTORE_ZIP): $(WIFI_HASHSTORE_BIN) $(WIFI_HASHSTORE_PLIST)
	@rm -f $@
	cd $(WIFI_BUILD_DIR) && zip -rq ../$(notdir $@) T2WLANHashstore.kext

$(WIFI_INJECTOR_KEXT)/Contents/Info.plist: wifi/T2WLANInjector.kext/Contents/Info.plist $(VERSION_STAMP)
	@mkdir -p $(dir $@)
	python3 -c 'import plistlib, sys; p = plistlib.loads(open(sys.argv[1], "rb").read()); p["CFBundleVersion"] = sys.argv[3]; p["CFBundleShortVersionString"] = sys.argv[3]; p["T2TahoeFixupBuild"] = sys.argv[4]; open(sys.argv[2], "wb").write(plistlib.dumps(p))' "$<" "$@" "$(BUILD_VERSION)" "$(BUILD_TAG)"

$(WIFI_INJECTOR_ZIP): $(WIFI_INJECTOR_KEXT)/Contents/Info.plist
	@rm -f $@
	cd $(WIFI_BUILD_DIR) && zip -rq ../$(notdir $@) T2WLANInjector.kext

wifi: $(WIFI_INJECTOR_ZIP) $(WIFI_HASHSTORE_ZIP)

test:
	@mkdir -p $(BUILD_DIR)/test
	"$(HOST_CXX)" $(HOST_SYSROOT_FLAGS) -std=c++17 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror -I$(CURDIR)/src src/t2_manifest.cpp tests/test_manifest.cpp -o $(BUILD_DIR)/test/test_manifest
	$(BUILD_DIR)/test/test_manifest
	python3 -m unittest tests/test_build_version.py tests/test_hashstore_generator.py

test-wifi: wifi
	python3 wifi/scripts/verify_hashstore_abi.py \
		--hashstore-kext $(WIFI_HASHSTORE_KEXT) \
		--injector-kext $(WIFI_INJECTOR_KEXT) \
		$$(ls /Library/Developer/KDKs/*/System/Library/Extensions/IOImageLoader.kext/Contents/MacOS/IOImageLoader 2>/dev/null | tail -n 1 | sed 's/^/--ioimageloader-bin /')

analyze:
	@for f in $(CXX_SRCS); do \
		echo "Analyzing $$f"; \
		"$(CXX)" --analyze -Xanalyzer -analyzer-output=text -Xanalyzer -analyzer-werror $(CXXFLAGS) -Os -DNDEBUG "$$f" || exit 1; \
	done
	@for f in $(C_SRCS); do \
		echo "Analyzing $$f"; \
		"$(CC)" --analyze -Xanalyzer -analyzer-output=text -Xanalyzer -analyzer-werror $(CFLAGS) -Os -DNDEBUG "$$f" || exit 1; \
	done
	@echo "Analyzing wifi/T2WLANHashstore/T2WLANHashstore.cpp"
	"$(CXX)" --analyze -Xanalyzer -analyzer-output=text -Xanalyzer -analyzer-werror $(WIFI_COMMON_FLAGS) -std=c++17 -fapple-kext -fno-exceptions -fno-rtti -fno-threadsafe-statics -Os -DNDEBUG wifi/T2WLANHashstore/T2WLANHashstore.cpp
	@echo "Analyzing wifi/T2WLANHashstore/kmod_info.c"
	"$(CC)" --analyze -Xanalyzer -analyzer-output=text -Xanalyzer -analyzer-werror $(WIFI_COMMON_FLAGS) -std=c11 -Os -DNDEBUG wifi/T2WLANHashstore/kmod_info.c
	@echo "Analyzing tests/test_manifest.cpp"
	"$(HOST_CXX)" $(HOST_SYSROOT_FLAGS) --analyze -Xanalyzer -analyzer-output=text -Xanalyzer -analyzer-werror -std=c++17 -Wall -Wextra -I$(CURDIR)/src tests/test_manifest.cpp
	@echo "Analyzing tests/fuzz_manifest.cpp"
	"$(HOST_CXX)" $(HOST_SYSROOT_FLAGS) --analyze -Xanalyzer -analyzer-output=text -Xanalyzer -analyzer-werror -std=c++17 -Wall -Wextra -DT2_FUZZ_STANDALONE -I$(CURDIR)/src tests/fuzz_manifest.cpp

verify:
	python3 scripts/verify_kext.py \
		--extra-asset $(WIFI_INJECTOR_ZIP) \
		--extra-asset $(WIFI_HASHSTORE_ZIP)

.PHONY: verify-kdk
verify-kdk:
	python3 scripts/verify_kdk_symbols.py \
		--src $(CURDIR)/src \
		--hashstore-kext $(WIFI_HASHSTORE_KEXT) \
		--injector-kext $(WIFI_INJECTOR_KEXT)

deps:
	@if [ ! -d "$(MACKERNELSDK)" ]; then \
		if [ -n "$(MACKERNELSDK_COMMIT)" ]; then \
			mkdir -p "$(MACKERNELSDK)"; \
			git -C "$(MACKERNELSDK)" init -q; \
			git -C "$(MACKERNELSDK)" remote add origin https://github.com/acidanthera/MacKernelSDK.git; \
			git -C "$(MACKERNELSDK)" fetch --depth 1 origin "$(MACKERNELSDK_COMMIT)"; \
			git -C "$(MACKERNELSDK)" checkout -q FETCH_HEAD; \
		else \
			git clone --depth 1 https://github.com/acidanthera/MacKernelSDK.git "$(MACKERNELSDK)"; \
		fi; \
	fi
	@if [ ! -d "$(CURDIR)/Lilu.kext" ]; then \
		tmpdir=$$(mktemp -d); \
		trap 'rm -rf "$$tmpdir"' EXIT; \
		curl -fsSL -o "$$tmpdir/Lilu.zip" "https://github.com/acidanthera/Lilu/releases/download/$(LILU_VERSION)/Lilu-$(LILU_VERSION)-DEBUG.zip"; \
		if [ -n "$(LILU_SHA256)" ]; then \
			echo "$(LILU_SHA256)  $$tmpdir/Lilu.zip" | shasum -a 256 -c -; \
		fi; \
		unzip -q "$$tmpdir/Lilu.zip" 'Lilu.kext/*' -d "$$tmpdir"; \
		mv "$$tmpdir/Lilu.kext" "$(CURDIR)/Lilu.kext"; \
	fi

clean:
	rm -rf $(BUILD_DIR)
