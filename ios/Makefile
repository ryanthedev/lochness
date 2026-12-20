# ios/Makefile: the lochness iOS app and Packet Tunnel extension.
#   CONFIGURATION=Debug (default) or CONFIGURATION=Release (preserves dSYMs)
#   make project    generate Lochness.xcodeproj (XcodeGen; not tracked)
#   make test       swift test in LochnessShared (macOS)
#   make build      unsigned build for the device SDK, then checks
#   make build-sim  unsigned build for the simulator SDK (no simulator
#                   is needed for a build, so no devicepool lease), then checks
#   make device     signed build for your iPhone (needs
#                   Config/Developer.xcconfig and Xcode signed in to your
#                   Apple account); DEVICE_ID=<udid> also registers the phone
#                   with the team and builds for it (docs/ios.md)
#   make install    installs the signed build on the phone through
#                   `devicepool lease phone` when devicepool is there, else
#                   on DEVICE_ID=<udid> (scripts/ios/install.sh)
# Without Config/Developer.xcconfig the unsigned builds use Base.xcconfig's
# placeholder IDs; `make device` refuses to run without it.

ROOT          ?= $(abspath ..)
CONFIGURATION ?= Debug
DERIVED       := $(CURDIR)/build/DerivedData
# Signed builds get their own derived data, so `make install` never finds
# an unsigned build of `make build` at the same path.
DEVICE_DERIVED := $(CURDIR)/build/DeviceData
DEVICE_APP     := $(DEVICE_DERIVED)/Build/Products/$(CONFIGURATION)-iphoneos/Lochness.app
PROJECT        := Lochness.xcodeproj
XCFW           := $(ROOT)/bin/ios/LochnessKit.xcframework
XCODEBUILD     = xcodebuild -project $(PROJECT) -scheme Lochness -configuration $(CONFIGURATION) \
	-derivedDataPath $(DERIVED) CODE_SIGNING_ALLOWED=NO -quiet
DEVICE_ID ?=
# install.sh reads DEVICE_ID from its environment when there is no devicepool.
export DEVICE_ID
# -allowProvisioningUpdates lets automatic signing create the App IDs, the
# App Group and the profiles from the command line;
# -allowProvisioningDeviceRegistration adds the phone to the team.
DEVICE_DEST = $(if $(DEVICE_ID),-destination id=$(DEVICE_ID) -allowProvisioningDeviceRegistration,-destination 'generic/platform=iOS')

.PHONY: project test build build-sim framework device install

project:
	xcodegen generate --spec project.yml --quiet

test:
	cd LochnessShared && swift test

# project runs before every build: XcodeGen lists source files at generation
# time, so a stale project would miss a new file.

# The Go node; `make build-ios` at the root is incremental.
framework:
	$(MAKE) -C $(ROOT) build-ios

build: framework project
	$(XCODEBUILD) -sdk iphoneos -destination 'generic/platform=iOS' build
	scripts/check-build.sh $(DERIVED)/Build/Products/$(CONFIGURATION)-iphoneos/Lochness.app

build-sim: framework project
	$(XCODEBUILD) -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' build
	scripts/check-build.sh $(DERIVED)/Build/Products/$(CONFIGURATION)-iphonesimulator/Lochness.app

# The config check runs first, as a recipe line (not a prerequisite), so it
# fails before anything is built and `make -n device` still lists every step.
device:
	scripts/developer-config.sh Config/Developer.xcconfig
	$(MAKE) framework project
	xcodebuild -project $(PROJECT) -scheme Lochness -configuration $(CONFIGURATION) -derivedDataPath $(DEVICE_DERIVED) \
		-sdk iphoneos $(DEVICE_DEST) -allowProvisioningUpdates -quiet build
	scripts/check-build.sh $(DEVICE_APP)
	scripts/check-signed.sh $(DEVICE_APP)

install:
	$(ROOT)/scripts/ios/install.sh $(DEVICE_APP)
