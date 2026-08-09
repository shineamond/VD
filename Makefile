SHELL := /usr/bin/env bash

DATA_ROOT ?= ../data
PRIMEVUL_ORIGINAL_RAW ?= $(DATA_ROOT)/raw/releases/primevul/original/PrimeVul_Data
PRIMEVUL_ORIGINAL_RELEASE_DESCRIPTOR := manifests/releases/sources/primevul_original.json
PRIMEVUL_ORIGINAL_RELEASE_MANIFEST := manifests/releases/primevul_original.json
PRIMEVUL_V01_RAW ?= $(DATA_ROOT)/raw/releases/primevul/v0.1/PrimeVul_v0.1
PRIMEVUL_V01_RELEASE_DESCRIPTOR := manifests/releases/sources/primevul_v0.1.json
PRIMEVUL_V01_RELEASE_MANIFEST := manifests/releases/primevul_v0.1.json
PRIMEVUL_CANONICALIZED ?= $(DATA_ROOT)/processed/primevul/canonical

.PHONY: check unit smoke golden determinism probe statement-golden statement-determinism update-statement-golden \
	primevul-release check-primevul-release primevul-v01-release check-primevul-v01-release \
	primevul-adapt check-primevul-adapt primevul-ingest all clean

check:
	tests/joern/scripts/check_environment.sh

unit:
	python3 -m unittest tests/joern/scripts/test_python_tools.py
	python3 -m unittest discover -s tests/adapter -p 'test_*.py'

smoke:
	tests/joern/scripts/run_headless_smoke.sh

golden:
	tests/joern/scripts/run_golden.sh

determinism:
	tests/joern/scripts/run_determinism.sh

probe:
	tests/statement_extractor/scripts/run_probe.sh

statement-golden: probe

statement-determinism:
	tests/statement_extractor/scripts/run_statement_determinism.sh

update-statement-golden:
	STATEMENT_UPDATE_GOLDEN=1 tests/statement_extractor/scripts/run_probe.sh

primevul-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_ORIGINAL_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_ORIGINAL_RAW)" --output "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)"

check-primevul-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_ORIGINAL_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_ORIGINAL_RAW)" --output "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)" --check

primevul-v01-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_V01_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_V01_RAW)" --output "$(PRIMEVUL_V01_RELEASE_MANIFEST)"

check-primevul-v01-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_V01_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_V01_RAW)" --output "$(PRIMEVUL_V01_RELEASE_MANIFEST)" --check

primevul-adapt: primevul-release primevul-v01-release
	python3 pipeline/adapter/primevul.py --original-dir "$(PRIMEVUL_ORIGINAL_RAW)" --v01-dir "$(PRIMEVUL_V01_RAW)" --original-release-manifest "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)" --v01-release-manifest "$(PRIMEVUL_V01_RELEASE_MANIFEST)" --output-dir "$(PRIMEVUL_CANONICALIZED)"

check-primevul-adapt: check-primevul-release check-primevul-v01-release
	python3 pipeline/adapter/primevul.py --original-dir "$(PRIMEVUL_ORIGINAL_RAW)" --v01-dir "$(PRIMEVUL_V01_RAW)" --original-release-manifest "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)" --v01-release-manifest "$(PRIMEVUL_V01_RELEASE_MANIFEST)" --output-dir "$(PRIMEVUL_CANONICALIZED).check"
	cmp "$(PRIMEVUL_CANONICALIZED)/adapter_manifest.json" "$(PRIMEVUL_CANONICALIZED).check/adapter_manifest.json"
	@echo "PrimeVul adapter determinism: PASS"
	rm -rf "$(PRIMEVUL_CANONICALIZED).check"

primevul-ingest: primevul-adapt

all:
	tests/joern/scripts/run_all.sh

clean:
	rm -rf artifacts/*
	touch artifacts/.gitkeep
