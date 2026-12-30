# Teraplane: build, test, and the robustness tier.
#
#   make build        build the daemon + CLI + memif peer
#   make test         all unit tests
#   make race         all tests under the race detector
#   make robustness   the full robustness suite (fast tier; see docs/DESIGN-ROBUSTNESS.md)
#   make fuzz         active packet fuzzing (FUZZTIME=1m by default)
#   make soak         long mixed-traffic soak (ROBUSTNESS_SOAK=5m by default)

GO      ?= go
FUZZTIME ?= 1m
SOAK     ?= 5m

# NDPI=static|shared embeds the nDPI classifier (DESIGN-DPI.md §6). Unset (the
# default) keeps today's pure-Go, cgo-free build byte-for-byte. `static` folds
# libndpi.a into the binary (single file; LGPL relink obligation met here by
# source availability); `shared` links libndpi.so (the posture for distributed
# artifacts). Both need third_party/fetch-ndpi.sh to have built the library.
NDPI ?=
# MLX5=1 builds in packetio's ConnectX Direct Verbs backend, so `driver mlx5`
# can be used. It is cgo against libibverbs/libmlx5 (rdma-core), which is why
# it is opt-in: unset, the build stays pure Go and byte-for-byte what it was.
# A binary without it refuses the driver at startup with the command above.
MLX5 ?=
# DPDK=1 builds in packetio's DPDK backend, so `driver dpdk` can be used:
# any NIC with a poll-mode driver (Intel, ENA, virtio, Mellanox by
# bifurcation) and the virtual devices the labs run on. It is cgo against
# libdpdk 23.11 (`apt install dpdk libdpdk-dev`) and amd64-only, which is
# why it is opt-in. The two backends combine: `make build DPDK=1 MLX5=1`.
DPDK ?=
# Tags ACCUMULATE. They used to be spelled by rewriting GOBUILD in each
# branch, and MLX5=1 rebuilt the string from scratch: NDPI=shared MLX5=1 came
# out as "ndpi mlx5", silently dropping ndpi_shared and turning the
# shared-libndpi posture -- the one for distributed artifacts, and the one the
# LGPL relink obligation is met by -- into a static link, with a successful
# build and no warning.
TAGS :=
CGO  := 0
ifeq ($(NDPI),static)
TAGS += ndpi
CGO := 1
NDPIDEP := ndpi-lib
else ifeq ($(NDPI),shared)
TAGS += ndpi ndpi_shared
CGO := 1
NDPIDEP := ndpi-lib
else ifneq ($(NDPI),)
$(error NDPI must be empty, "static" or "shared", not "$(NDPI)")
endif
ifeq ($(MLX5),1)
TAGS += mlx5
CGO := 1
else ifneq ($(MLX5),)
$(error MLX5 must be empty or 1, not "$(MLX5)")
endif
ifeq ($(DPDK),1)
TAGS += dpdk
CGO := 1
else ifneq ($(DPDK),)
$(error DPDK must be empty or 1, not "$(DPDK)")
endif
ifeq ($(strip $(TAGS)),)
GOBUILD := $(GO) build -trimpath
else
GOBUILD := CGO_ENABLED=$(CGO) $(GO) build -trimpath -tags "$(strip $(TAGS))"
endif

.PHONY: all build build-drivers build-full test test-dpdk vet-tags race robustness fuzz soak vet clean tailscale-e2e update-modules check-modules check-modules-rebuild ndpi-lib

# A bare `make` builds everything (build-full, below): the binary a reader
# following the documentation expects, where no driver and no feature is
# refused for want of a build option. `make build` stays the small one.
all: build-full

ndpi-lib:
	third_party/fetch-ndpi.sh

build: $(NDPIDEP)
	$(GOBUILD) -o bin/teraplane  ./cmd/teraplane
	$(GOBUILD) -o bin/teractl    ./cmd/teractl
	$(GOBUILD) -o bin/memif-peer ./cmd/memif-peer

# The dpdk driver is amd64-only, so the two targets below leave it out on any
# other architecture.
ALLDRIVERS := MLX5=1 $(if $(filter x86_64,$(shell uname -m)),DPDK=1)

# Both targets first check that the packages they need are installed and name
# the missing ones (scripts/check-build-deps.sh). CHECKDEPS=0 skips the check,
# for a system that keeps them somewhere the check does not look.
CHECKDEPS ?= 1

# build-drivers: every NIC driver (mlx5 and dpdk on top of the standard ones),
# without the nDPI classifier. It needs a C compiler, the rdma-core headers and
# libdpdk, all of them packages; nothing is fetched or compiled from source.
build-drivers:
	@[ "$(CHECKDEPS)" = 0 ] || GO="$(GO)" bash scripts/check-build-deps.sh drivers
	$(MAKE) build $(ALLDRIVERS)

# build-full: build-drivers plus the nDPI classifier, which is fetched and
# compiled here and so also needs autotools. This is what a bare `make` runs.
build-full:
	@[ "$(CHECKDEPS)" = 0 ] || GO="$(GO)" bash scripts/check-build-deps.sh full
	$(MAKE) build NDPI=static $(ALLDRIVERS)

test: vet-tags
	$(GO) test -timeout 30m ./...
	TERAPLANE_POOL_GAP=64 $(GO) test -timeout 30m $(GAPPED)

# GAPPED: the packages whose tests make a pool of packet buffers. make test runs them once more with the buffers
# further apart than they are long, and with guards in between (internal/dataplane/buffer.go).
GAPPED := $(addprefix ./internal/,dataplane pktio memif memio vhostuser afpacket tundev afxdp runner engine server)

# vet-tags: the tagged driver files (mlx5_linux.go, dpdk_linux.go) compile
# in no untagged build and the e2e harness builds untagged, so nothing else
# would notice them rotting. Vet needs the C headers installed; a box
# without them skips that tag with a note rather than failing `make test`.
vet-tags:
	@if pkg-config --exists libdpdk 2>/dev/null || test -d /usr/include/dpdk; then \
		echo "== vet -tags dpdk =="; CGO_ENABLED=1 $(GO) vet -tags dpdk ./... ; \
	else echo "vet-tags: libdpdk-dev not installed, skipping -tags dpdk"; fi
	@if test -f /usr/include/infiniband/mlx5dv.h; then \
		echo "== vet -tags mlx5 =="; CGO_ENABLED=1 $(GO) vet -tags mlx5 ./... ; \
	else echo "vet-tags: rdma-core headers not installed, skipping -tags mlx5"; fi

# test-dpdk: the runner and adapter packages with the dpdk backend compiled
# in. Opening a device needs root (hugepages, vfio, raw sockets for a
# net_af_packet vdev), so this is run as root and not part of `make test`. The
# second run is that of GAPPED.
test-dpdk:
	sudo CGO_ENABLED=1 $(GO) test -tags dpdk -timeout 30m ./internal/pktio/... ./internal/runner/...
	sudo CGO_ENABLED=1 TERAPLANE_POOL_GAP=64 $(GO) test -tags dpdk -timeout 30m ./internal/pktio/... ./internal/runner/...

# The dataplane suite alone takes about ten minutes under the race detector,
# more on a busy machine: past go test's default limit.
race:
	$(GO) test -race -timeout 30m ./...

# tailscale-e2e: the local tailscale integration suite (in-process control
# server, no internet, no auth key). Needs root for network namespaces.
tailscale-e2e:
	test/tailscale/run-e2e.sh

vet:
	$(GO) vet ./...

# robustness: the adversarial-testing suite. Rootless and Linux-oriented (fd
# counting uses /proc/self/fd). Runs in a couple of minutes — the long fuzz/soak
# runs are the separate `fuzz` and `soak` targets.
robustness:
	@echo "== tier 1: core packages under -race (dataplane parsers, memif, runner mailbox) =="
	$(GO) test -race -timeout 30m ./internal/dataplane/ ./internal/memif/ ./internal/runner/ ./internal/robustness/
	@echo "== tier 2: malformed-packet + IPv6 ext-header fuzz seed corpus (deterministic) =="
	$(GO) test -run 'FuzzDataplaneVector|FuzzDataplaneScalar|FuzzIPv6L4|TestMalformedCorpus|Fragment|ExtHeader|IPv6L4' ./internal/dataplane/
	@echo "== tier 3: hostile memif peer + reconnect/handshake leaks =="
	$(GO) test -race -run 'Hostile|Reconnect|Aborted' ./internal/memif/
	@echo "== tier 4: panic containment + buffer reclaim + Exec/Stop deadlock =="
	$(GO) test -race -run 'Worker|ExecEachStop' ./internal/runner/
	@echo "== tier 5: live churn + soak + same-commit ordering (rootless daemon) =="
	$(GO) test -race -run 'ConfigChurnUnderTraffic|SoakMixedTrafficAndChurn|CommitInterfaceAndRouteTogether' ./cmd/teraplane/
	@echo "== tier 6: vhost-user core — hostile frontend, untrusted guest memory, reconnect =="
	$(GO) test -race ./internal/vhostuser/
	@echo "== robustness suite passed =="

# Active packet fuzzing (mutator on). One target at a time — Go allows a single
# -fuzz per run. Override the target with FUZZ=FuzzDataplaneScalar.
FUZZ ?= FuzzDataplaneVector
FUZZPKG ?= ./internal/dataplane/
fuzz:
	$(GO) test -run x -fuzz '$(FUZZ)' -fuzztime $(FUZZTIME) $(FUZZPKG)

# Long soak: sustained mixed valid/malformed traffic + config churn through a
# real daemon, bounding resource growth.
soak:
	ROBUSTNESS_SOAK=$(SOAK) $(GO) test -run 'SoakMixedTrafficAndChurn' -timeout 30m ./cmd/teraplane/

# Dependency currency. Three kinds of dependency, updated differently, so this
# is a script rather than a one-liner (scripts/update-modules.sh explains why):
# published modules we track, our two patched forks consumed via replace (whose
# patch record in third_party/ MUST be re-exported with the pin, or it
# reconstructs an older fork), and the gobgp fork, whose pin is moved by hand.
#
# Go always records one exact version in go.mod; there is no "track latest"
# mode, so this is the deliberate pull. A bump can change performance
# (go-afxdp v0.6.0's NAPI tuning cut receive syscalls ~14x on the 100G rig), so
# re-run the rig benchmark afterwards before trusting any published number.
update-modules:
	bash scripts/update-modules.sh

# Read-only, two questions answered separately: does each fork's recorded
# patch series name its local fork HEAD (exit status), and does every replace
# name a published module (reported; a local path blocks a release and is
# never hidden). Fails loudly if a fork clone is absent rather than
# calling a record it never saw consistent. The routine form checks the newest
# patch's header; check-modules-rebuild below is the strong form.
check-modules:
	bash scripts/update-modules.sh check

# check-modules-rebuild: the strong form -- applies each patch series to its
# upstream base in a scratch clone and compares tree hashes with the fork HEAD.
# Slower (clones the forks); run before publishing a fork or cutting a release.
check-modules-rebuild:
	bash scripts/update-modules.sh rebuild

clean:
	rm -rf bin
