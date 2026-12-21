# Offline test targets. Full logs go to $(LOG_DIR); only summary lines are printed (token rule 6).
CMAP_TOOLCHAIN ?= $(HOME)/.venvs/cloudmap-toolchain
PY      ?= $(CMAP_TOOLCHAIN)/motoenv/bin/python
LOG_DIR ?= $(HOME)/.cache/cloudmap/test-logs
SAFE = AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_SESSION_TOKEN=testing \
       AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true \
       CMAP_OFFLINE=1 CMAP_TOOLCHAIN=$(CMAP_TOOLCHAIN)
SUMMARY = grep -E "^(Ran |OK|FAILED|FAIL: |ERROR: )"

.PHONY: test e2e all toolchain

test:  ## core, collector, fixture and Tier B suites, then the map (cloudmap.visualize)
	@mkdir -p $(LOG_DIR)
	@cd tests/scan && env $(SAFE) $(PY) -W ignore -m unittest discover -p 'test_[bcflt]*.py' > $(LOG_DIR)/test.log 2>&1; \
	  s=$$?; cd ../visualize && env $(SAFE) $(PY) -W ignore -m unittest discover -p 'test_*.py' >> $(LOG_DIR)/test.log 2>&1 || s=1; \
	  $(SUMMARY) $(LOG_DIR)/test.log; echo "log: $(LOG_DIR)/test.log"; exit $$s

e2e:   ## end-to-end scan of the moto estate (several minutes)
	@mkdir -p $(LOG_DIR)
	@cd tests/scan && env $(SAFE) $(PY) -W ignore -m unittest test_e2e_scan -v > $(LOG_DIR)/e2e.log 2>&1; \
	  s=$$?; grep -E "\) \.\.\. (ok|FAIL|ERROR|skipped)" $(LOG_DIR)/e2e.log; $(SUMMARY) $(LOG_DIR)/e2e.log; \
	  echo "log: $(LOG_DIR)/e2e.log"; exit $$s

all: test e2e

toolchain:  ## test venv outside the repo (the repo stays on /mnt/c, D6)
	python3 -m venv $(CMAP_TOOLCHAIN)/motoenv
	$(CMAP_TOOLCHAIN)/motoenv/bin/pip install -q -e '.[test]'
	mkdir -p $(CMAP_TOOLCHAIN)/bin
	ln -sf "$$(command -v terraform)" $(CMAP_TOOLCHAIN)/bin/terraform
