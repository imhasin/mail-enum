# mail-enum dev targets. `make benchmark` reproduces the README numbers (needs sudo).
PYTHON ?= python3
COV_MIN ?= 80
BENCH_DIR ?= /tmp/mail-enum-bench

.PHONY: install test test-adversarial coverage golden services-deps services-up services-down test-integration benchmark

install:
	$(PYTHON) -m pip install -e '.[test]'

test:
	$(PYTHON) -m pytest -q -m "not integration"

test-adversarial:
	$(PYTHON) -m pytest -q -m adversarial

coverage:
	$(PYTHON) -m pytest -q -m "not integration" --cov --cov-report=term --cov-fail-under=$(COV_MIN)

golden:
	UPDATE_GOLDEN=1 $(PYTHON) -m pytest -q tests/test_golden_transcripts.py

# Debian/Ubuntu. Installing postfix this way does not start the system instance.
services-deps:
	sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
	sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq dovecot-imapd dovecot-pop3d dovecot-managesieved postfix
	id mailbench >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin mailbench

services-up:
	sudo -E env "PATH=$(PATH)" $(PYTHON) benchmark/services.py up --workdir $(BENCH_DIR)

services-down:
	sudo $(PYTHON) benchmark/services.py down --workdir $(BENCH_DIR)

test-integration:
	MAIL_ENUM_PROFILES=$(BENCH_DIR)/profiles.json $(PYTHON) -m pytest -q -m integration

benchmark: services-up
	$(PYTHON) benchmark/run_benchmark.py --profiles $(BENCH_DIR)/profiles.json
