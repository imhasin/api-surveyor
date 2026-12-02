# api-surveyor dev targets. `make benchmark` reproduces the README numbers.
PYTHON ?= python3
COV_MIN ?= 85
GOBIN_DIR := $(shell go env GOPATH 2>/dev/null)/bin

.PHONY: install test test-unit test-integration test-adversarial coverage corpus corpus-check baselines benchmark

install:
	$(PYTHON) -m pip install -e '.[test]'

test:
	$(PYTHON) -m pytest -q

test-unit:
	$(PYTHON) -m pytest -q -m "not integration and not adversarial"

test-integration:
	$(PYTHON) -m pytest -q -m integration

test-adversarial:
	$(PYTHON) -m pytest -q -m adversarial

coverage:
	$(PYTHON) -m pytest -q --cov --cov-report=term --cov-fail-under=$(COV_MIN)

corpus:
	$(PYTHON) benchmark/generate_corpus.py

corpus-check:
	$(PYTHON) benchmark/generate_corpus.py --check

# Optional baselines (need Go). Pinned versions so numbers stay comparable.
baselines:
	go install github.com/ffuf/ffuf/v2@v2.1.0
	go install github.com/assetnote/kiterunner/cmd/kiterunner@v1.0.2

benchmark: corpus-check
	PATH="$(PATH):$(GOBIN_DIR)" $(PYTHON) benchmark/run_benchmark.py --repeat 3
