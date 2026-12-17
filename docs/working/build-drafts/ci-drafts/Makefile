# DRAFT (quality-release part, added in review 2026-11-20). One set of commands for laptop and CI.
# Requires: uv, GNU make, util-linux unshare, iproute2 `ip`; Docker only for floor/pixel targets.
# The repository must live on ext4 (not /mnt/c under WSL2).
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
PY ?= 3.14
NETNS ?= 1
MARKERS ?= not real_aws and not scale and not browser
PROFILE ?= ci
UVRUN := uv run --locked --python $(PY)

# Network fence: a fresh user+network namespace with loopback brought up (lo is DOWN in a new netns,
# so even 127.0.0.1 fails with ENETUNREACH). Ubuntu 24.04 needs
# `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` first (CI does this).
ifeq ($(NETNS),1)
FENCE := unshare --user --map-root-user --net -- sh -c 'ip link set lo up && exec "$$@"' fence
FENCE_BROWSER := unshare --user --map-current-user --net -- sh -c 'ip link set lo up && exec "$$@"' fence
else
FENCE :=
FENCE_BROWSER :=
endif

.PHONY: lint test test-fast test-floor test-browser golden property scale moto-org dist-check audit \
        docs-check compat determinism-artifact determinism-compare dod ci netns-check threat-trace \
        floor-image floor-wheelhouse fuzz-open faults-full mutation-gate terraform-oracle tofu-fetch \
        drift-install drift-canary release-artifacts bench-ab readonly-gate canaries

netns-check:
	@if [ "$(NETNS)" = 1 ] && ! unshare --user --map-root-user --net true 2>/dev/null; then \
	  if [ "$${CLOUDMAP_REQUIRE_NETNS:-0}" = 1 ]; then echo "FAIL: no network namespace (AppArmor userns restriction?)"; exit 5; fi; \
	  echo "NOTICE: network namespace unavailable; running with audit hook + pytest-socket + dispatcher guard only"; fi

lint:
	$(UVRUN) ruff check . && $(UVRUN) ruff format --check .
	$(UVRUN) mypy --strict src/
	$(UVRUN) python -m tools.lint.sqlite_floor src/ docs/
	$(UVRUN) python -m tools.lint.addrclass src/cloudmap/map src/cloudmap/recon
	$(UVRUN) python tools/vendor.py --verify
	uv lock --check
	$(UVRUN) zizmor .github/
	$(UVRUN) python -m tools.ci.threat_trace --static security/threats.yaml

test: netns-check
	$(FENCE) $(UVRUN) pytest -n auto -m "$(MARKERS) and not moto" --hypothesis-profile=$(PROFILE)
	$(FENCE) $(UVRUN) pytest -n 0 -m "moto and not slow" --hypothesis-profile=$(PROFILE)   # moto: one worker

test-fast: netns-check
	$(FENCE) $(UVRUN) pytest -n auto -m "unit or contract or (golden and not moto)" --hypothesis-profile=dev -q

floor-image:
	docker build -f ci/floor.Dockerfile -t cloudmap-floor:local .

floor-wheelhouse:
	uv export --locked --all-groups --format requirements-txt --no-emit-project -o build/floor-req.txt
	uv run --python 3.12 python -m pip download --require-hashes --only-binary :all: \
	  --platform manylinux2014_x86_64 --python-version 3.12 -r build/floor-req.txt -d build/wheelhouse

# Laptop alternative without Docker: a system Python that links libsqlite3 dynamically plus a 3.37.2
# amalgamation built with -DSQLITE_ENABLE_JSON1 (JSON1 is only built in from 3.38.0): make test-floor FLOOR=ld
test-floor:
ifeq ($(FLOOR),ld)
	LD_LIBRARY_PATH=$(CURDIR)/build/lib337 $(FENCE) python3 -I ci/floor_check.py --allow-any-python
	LD_LIBRARY_PATH=$(CURDIR)/build/lib337 $(FENCE) python3 -m pytest -m "contract or golden or docs"
else
	docker run --rm --network none -v "$(CURDIR)":/w:ro -v "$(CURDIR)/build/wheelhouse":/wh:ro \
	  --tmpfs /tmp:rw,mode=1777 cloudmap-floor:local sh -c \
	  '/opt/py312/bin/python3.12 -I /opt/floor_check.py && /opt/py312/bin/python3.12 -m venv /tmp/v && \
	   /tmp/v/bin/pip install --no-index --find-links /wh --require-hashes -r /w/build/floor-req.txt -q && \
	   cd /w && /tmp/v/bin/python -m pytest -p no:cacheprovider -m "not moto and not browser and not scale" -o cache_dir=/tmp/pc'
endif

test-browser:
	$(UVRUN) playwright --version
	$(FENCE_BROWSER) $(UVRUN) pytest -m browser -n 0

golden: netns-check
	$(FENCE) $(UVRUN) pytest -m golden

property: netns-check
	$(FENCE) $(UVRUN) pytest -m property --hypothesis-profile=$(PROFILE)

canaries: netns-check
	$(FENCE) $(UVRUN) pytest tests/security/test_canaries.py tests/security/test_injection.py

compat: netns-check
	$(FENCE) $(UVRUN) pytest tests/compat

determinism-artifact: netns-check
	$(FENCE) $(UVRUN) python -m tools.ci.determinism write build/determinism.json

determinism-compare:
	$(UVRUN) python -m tools.ci.determinism compare $(DIR)

scale: netns-check
	$(FENCE) $(UVRUN) python -m tools.synth.orggen --spec tools/synth/specs/org$(ACCOUNTS).toml --seed 20261120 --out build/synth/$(ACCOUNTS)
	$(FENCE) $(UVRUN) pytest -m scale --accounts $(ACCOUNTS)

bench-ab: netns-check
	$(FENCE) $(UVRUN) python -m tools.bench.run --ab $(BASE) --accounts $(ACCOUNTS) --repeats 3 --interleave

moto-org: netns-check
	$(FENCE) $(UVRUN) pytest tests/scale/test_moto_org.py --accounts $(ACCOUNTS) --regions $(REGIONS) -n 0

faults-full: netns-check
	$(FENCE) $(UVRUN) pytest tests/scan/test_faults.py --faults=full -n 0

fuzz-open: netns-check
	$(FENCE) $(UVRUN) python -m tests.security.test_hardened_open_fuzz --minutes $(MINUTES)

mutation-gate: netns-check
	$(FENCE) $(UVRUN) --group mutation mutmut run && $(UVRUN) python -m tools.ci.mutation_gate --min 0.80

tofu-fetch:
	$(UVRUN) python -m tools.ci.tofu_fetch --lock tools/ci/tofu.lock --out build/tofu

terraform-oracle: netns-check
	$(FENCE) $(UVRUN) pytest -m loopback tests/terraform/test_oracle.py -n 0

readonly-gate: netns-check
	$(FENCE) $(UVRUN) pytest tests/scan/test_permission_manifest.py tests/scan/test_guard_exhaustive.py

dist-check:
	$(UVRUN) python -m tools.release.build --twice --compare --out build/dist
	$(UVRUN) python -m tools.release.verify_install --pythons 3.12,3.15 --dist build/dist

release-artifacts:
	$(UVRUN) python -m tools.release.build --twice --compare --out dist --requirements --sbom

audit:
	$(UVRUN) --group release pip-audit --strict --require-hashes -r <(uv export --locked --format requirements-txt)
	$(UVRUN) python -m tools.release.licenses --policy tools/release/license_policy.toml
	$(UVRUN) python -m tools.scrub.leakscan tests/ build/dist/

docs-check: netns-check
	$(FENCE) $(UVRUN) python -m tools.docs.generate --check
	$(FENCE) $(UVRUN) pytest -m docs

threat-trace:
	$(UVRUN) python -m tools.ci.threat_trace security/threats.yaml --collected

drift-install:
	uv venv build/drift-venv && uv pip install --python build/drift-venv -U moto boto3 botocore -e .

drift-canary:
	$(FENCE) build/drift-venv/bin/python -m pytest -m "moto or contract" -n 0 --junitxml build/drift.xml || \
	  (build/drift-venv/bin/python -m tools.ci.drift_report build/drift.xml > build/drift.md; exit 1)

dod:
	$(UVRUN) python -m tools.release.run_dod release/dod-1.0.yaml --out release/dod-1.0.json

ci: lint test test-floor determinism-artifact dist-check docs-check threat-trace
	@echo "make ci: same targets as .github/workflows/ci.yml (browser and floor use Docker when present)"
