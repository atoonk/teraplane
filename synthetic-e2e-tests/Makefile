# Synthetic end-to-end QA tests for Teraplane.
# Run as root (network namespaces + afpacket):  sudo make
#
#   make            run every scenario, print a pass/fail matrix
#   make list       list the scenarios
#   make 01-...     run one scenario (tab-complete the folder name)
#   make clean      tear down stray namespaces/links + remove built binaries

# Match both two- and three-digit scenario numbers (01-.. .. 100-..).
TESTS := $(sort $(dir $(wildcard [0-9][0-9]-*/run.sh) $(wildcard [0-9][0-9][0-9]-*/run.sh)))
TESTS := $(TESTS:/=)

.PHONY: all list clean provenance repeat $(TESTS)

# Every scenario is run through a hard timeout at the point it is invoked, so one hung
# test (e.g. a leaked daemon holding the shared flock, or a stuck ping) cannot wedge the
# run — it is SIGTERM'd (then SIGKILL'd after a 5s grace), recorded as a failure, and the
# suite moves on. 120s is comfortably above the slowest real scenario (route-scale boots
# ~2048 routes; the soak runs 5s of traffic). Override with `make TEST_TIMEOUT=180`.
# A scenario that needs more than any sane default says so in its own lab.env
# (LAB_TIMEOUT, see lib/runlab.sh) instead of failing in every sweep.
TEST_TIMEOUT ?= 120
# RUN wraps a scenario in the timeout — used by BOTH `make` and `make <one-scenario>` so a
# single test run is bounded too, not just the full sweep. It also cleans up after the
# scenario, and only after it: lib/runlab.sh kills the scenario's own process group, so a
# leaked daemon or capture cannot hold the shared lock into the next one, and no process
# this run did not start is touched. (This used to be `pkill -9 teraplane; pkill -9 tcpdump`
# on every failure, which killed every such process on the box.)
RUN = bash lib/runlab.sh $(TEST_TIMEOUT)

# A scenario exits 77 when it SKIPS (see preflight in lib/common.sh). Skips are
# counted and reported separately, never as passes: a run where every scenario
# skipped for a missing tool once reported "356 PASS, 0 FAIL" having asserted
# nothing, which is worse than a red run because nobody looks twice at green.
all: provenance
	@fail=0; npass=0; nskip=0; nfail=0; \
	for t in $(TESTS); do \
	  printf '\n\033[1;35m########## %s ##########\033[0m\n' "$$t"; \
	  $(RUN) "$$t"; rc=$$?; \
	  if [ $$rc -eq 0 ]; then res="$$res\n  \033[1;32mPASS\033[0m $$t"; npass=$$((npass+1)); \
	  elif [ $$rc -eq 77 ]; then res="$$res\n  \033[1;33mSKIP\033[0m $$t"; nskip=$$((nskip+1)); \
	  else res="$$res\n  \033[1;31mFAIL\033[0m $$t"; nfail=$$((nfail+1)); fail=1; fi; \
	done; \
	printf '\n\033[1;36m========== summary ==========\033[0m'; printf "$$res\n"; \
	printf '\n  %s passed, %s skipped, %s failed\n' "$$npass" "$$nskip" "$$nfail"; \
	if [ $$nskip -gt 0 ] && [ $$npass -eq 0 ] && [ $$nfail -eq 0 ]; then \
	  printf '\033[1;31m  NOTHING RAN: every scenario skipped. This is a failure, not a pass.\033[0m\n'; fail=1; fi; \
	exit $$fail

list:
	@for t in $(TESTS); do echo "  $$t"; done

# What binaries and which scenario tree this run exercises. Printed at the top of
# every full sweep so a stale checkout or an unexpected dependency version is
# visible immediately rather than inferred afterwards.
provenance:
	@bash lib/provenance.sh

# make repeat N=5 [ONLY="203-x 346-y"] - run each scenario N times and classify it.
#
# One red run is not evidence of a defect and one green run is not evidence of
# health: a scenario that churns routes or policy under traffic is timing
# sensitive, and the interesting question is whether it is STABLE, not whether it
# passed once. This turns "203 is flaky" from folklore into a list, and the list
# is what says which fixed sleeps to convert to wait_for first.
#
# Defaults to every scenario, which is expensive (N x the full sweep) -- pass
# ONLY to bound it. Skips (rc 77) are not counted as failures.
REPEAT_N ?= 3
repeat: provenance
	@n="$(REPEAT_N)"; [ -n "$(N)" ] && n="$(N)"; \
	tests="$(ONLY)"; [ -n "$$tests" ] || tests="$(TESTS)"; \
	printf '\033[1;36m========== repeat x%s ==========\033[0m\n' "$$n"; \
	fail=0; \
	for t in $$tests; do \
	  ok=0; skip=0; \
	  for i in $$(seq 1 $$n); do \
	    $(RUN) "$$t" >/dev/null 2>&1; rc=$$?; \
	    if [ $$rc -eq 0 ]; then ok=$$((ok+1)); elif [ $$rc -eq 77 ]; then skip=$$((skip+1)); fi; \
	  done; \
	  if [ $$skip -eq $$n ]; then printf '  \033[1;33mSKIP\033[0m    %-38s %s/%s\n' "$$t" "$$skip" "$$n"; \
	  elif [ $$ok -eq $$n ]; then printf '  \033[1;32mSTABLE\033[0m  %-38s %s/%s\n' "$$t" "$$ok" "$$n"; \
	  elif [ $$ok -eq 0 ]; then printf '  \033[1;31mBROKEN\033[0m  %-38s %s/%s\n' "$$t" "$$ok" "$$n"; fail=1; \
	  else printf '  \033[1;33mFLAKY\033[0m   %-38s %s/%s\n' "$$t" "$$ok" "$$n"; fail=1; fi; \
	done; \
	[ $$fail -eq 0 ] && printf '\n  every scenario stable across %s runs\n' "$$n" || \
	  printf '\n\033[1;31m  not every scenario is stable; FLAKY needs wait_for, BROKEN needs a fix\033[0m\n'; \
	exit $$fail

# one scenario: `make 03-nat-flavours` — also bounded by the timeout, and cleaned up
# (lib/runlab.sh) so it can't leave a daemon behind, holding the lock, for the next run.
$(TESTS):
	@$(RUN) "$@"

clean:
	@echo "cleaning stray test namespaces / links"
	@for ns in $$(ip netns list 2>/dev/null | awk '{print $$1}' | grep -E '^e[0-9]' || true); do ip netns del "$$ns" 2>/dev/null || true; done
	@for l  in $$(ip -o link show 2>/dev/null | awk -F': ' '{print $$2}' | sed 's/@.*//' | grep -E '^e[0-9]' || true); do ip link del "$$l" 2>/dev/null || true; done
