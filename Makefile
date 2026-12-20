# lochness build targets. The go.mod `go` line selects the toolchain
# (GOTOOLCHAIN=auto downloads it on first use).

GO     ?= go
ARCH   ?= arm64
DARWIN_ARCH ?= arm64
BINS   := lochness-server lochnessd lochness
LAB_BINS := labnat labstun labdns
PROFILE  := bin/cover.out
# The cgo shim's profile: cmd/lochness-ios's cabi tests need cgo and the
# lochnesscabi tag (its fake C callbacks), which the ./... run has not.
CABI_PROFILE := bin/cover-cabi.out
CABI_TEST = CGO_ENABLED=1 $(GO) test -tags lochnesscabi -timeout $(TEST_TIMEOUT)
# One coverage mode for the macOS profile and the lab's Linux test binaries
# (lab/run.sh reads it with `make print-covermode`), so profiles merge.
COVERMODE := set
SCENARIO  ?= all
# Per test binary. The slowest packages take minutes: internal/e2e about
# 3 min under coverage and -race (plan 7), internal/server/adapters/sqlite
# about 2 min under -race. 10 m is about three times the worst seen, and
# still lets a hung test fail with its goroutine dump. Long opt-in runs
# (LOCHNESS_SCALE_N) pass their own -timeout.
TEST_TIMEOUT ?= 10m

.PHONY: test gate fuzz-noise cover build-linux build-darwin build-lab lab lab-cover lab-selftest print-covermode \
	build-ios test-ios-sim cover-ios ios-selftest test-ios-heap

# Unit tests plus the import-boundary, third-party allowlist and license
# checks (internal/buildcheck), the iOS shim's C ABI tests (cgo, -race),
# then the Noise interop tests against github.com/flynn/noise, a separate
# test-only module that ./... skips.
test:
	$(GO) test -timeout $(TEST_TIMEOUT) ./...
	$(CABI_TEST) -race ./cmd/lochness-ios
	cd internal/platform/noise/interop && $(GO) test -timeout $(TEST_TIMEOUT) ./...

# The full tier, uncached, in one pass: every test runs once (under coverage
# instrumentation, so it also proves 100%), then the interop tests. This is
# what `go test -count=1 ./... && make cover` checked, with the suite run
# once instead of twice. Add -race runs for the packages a change touches.
gate:
	cd internal/platform/noise/interop && $(GO) test -count=1 -timeout $(TEST_TIMEOUT) ./...
	GOFLAGS="$(GOFLAGS) -count=1" $(MAKE) cover

# The Noise fuzz targets, FUZZTIME each (one target per go test -fuzz run).
FUZZTIME ?= 30s
fuzz-noise:
	$(GO) test -run '^$$' -fuzz '^FuzzRespond$$' -fuzztime $(FUZZTIME) ./internal/platform/noise
	$(GO) test -run '^$$' -fuzz '^FuzzRead$$' -fuzztime $(FUZZTIME) ./internal/platform/noise

# Every package at 100% statement coverage. Profiles cover the whole module
# (-coverpkg) and are merged with the cgo shim's profile, the Linux profile
# from the lab (lab/run.sh cover, bin/cover-linux.out) when it exists and
# was made from the current sources (lab/lib/linux-profile.sh), and the iOS
# simulator profile (make cover-ios, bin/cover-ios.out) when it is fresh;
# a missing or stale iOS profile fails once //go:build ios files exist
# (scripts/ios/ios-profile.sh).
cover:
	@mkdir -p bin
	$(GO) test -timeout $(TEST_TIMEOUT) -covermode=$(COVERMODE) -coverpkg=./... -coverprofile=$(PROFILE) ./...
	$(CABI_TEST) -covermode=$(COVERMODE) -coverpkg=./cmd/lochness-ios,./internal/node/nebridge/... -coverprofile=$(CABI_PROFILE) ./cmd/lochness-ios
	ios=$$(scripts/ios/ios-profile.sh) || exit 1; \
		$(GO) run ./internal/buildcheck/covercheck -root . $(PROFILE) $(CABI_PROFILE) $$(lab/lib/linux-profile.sh) $$ios

print-covermode:
	@echo $(COVERMODE)

# cross <goos> <goarch> <cmds>: builds each ./cmd/<cmd> for that platform
# into bin/<goos>-<goarch>/<cmd>, stopping at the first failure. (The iOS
# framework is a cgo c-archive per SDK instead: build-ios.)
define cross
	@for b in $(3); do \
		echo "build bin/$(1)-$(2)/$$b"; \
		CGO_ENABLED=0 GOOS=$(1) GOARCH=$(2) $(GO) build -o bin/$(1)-$(2)/$$b ./cmd/$$b || exit 1; \
	done
endef

build-linux:
	$(call cross,linux,$(ARCH),$(BINS))

build-darwin:
	$(call cross,darwin,$(DARWIN_ARCH),$(BINS))

# Lab-only tools (never shipped), for the netns lab.
build-lab:
	$(call cross,linux,$(ARCH),$(LAB_BINS))

# The Linux netns lab in the running podman machine (lab/README.md).
# `make lab SCENARIO=smoke` runs one scenario; the default runs them all.
lab:
	lab/run.sh $(SCENARIO)

lab-cover:
	lab/run.sh cover

# Host-only checks of lab/run.sh's usage and podman handling, and of
# lab/lib/cover.sh on stub binaries (no podman used).
lab-selftest:
	lab/selftest.sh

# The iOS framework: cmd/lochness-ios as a c-archive for the iPhoneOS and
# iPhoneSimulator SDKs (arm64) in bin/ios/LochnessKit.xcframework with
# lochness.h, lochness_types.h and module.modulemap; the script checks both
# slices, their architecture and the headers, and prints the sizes for
# internal/node/nebridge/SIZE.md.
build-ios:
	scripts/ios/build.sh

# The iOS-relevant packages' tests on a pool simulator (devicepool lease,
# released on every path), writing bin/cover-ios.out. Exit 75: the pool or
# machine is busy, retry later.
test-ios-sim:
	scripts/ios/simtest.sh

cover-ios: test-ios-sim

# Host-only checks of simtest.sh (stub devicepool and simctl) and of
# ios-profile.sh (fixture module); needs Xcode, leases nothing.
ios-selftest:
	scripts/ios/selftest.sh

# The iOS memory tier (plan 4 Phase 5): the Mac fixture plus the nebridge
# heap test on a pool simulator; a pass appends the measured values to
# internal/node/nebridge/MEMORY.md. Exit 75: the pool or the machine is
# busy, retry later (scripts/ios/heap.sh).
test-ios-heap:
	scripts/ios/heap.sh
