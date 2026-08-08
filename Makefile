SHELL := /usr/bin/env bash

DATA_ROOT ?= ../data
PRIMEVUL_RAW ?= $(DATA_ROOT)/raw/releases/primevul/original/PrimeVul_Data
PRIMEVUL_PROCESSED ?= $(DATA_ROOT)/processed/primevul/original_adapter
PRIMEVUL_RELEASE_DESCRIPTOR := manifests/releases/sources/primevul_original.json
PRIMEVUL_RELEASE_MANIFEST := manifests/releases/primevul_original.json

.PHONY: check unit smoke golden determinism probe statement-golden statement-determinism update-statement-golden \
	primevul-release check-primevul-release primevul-adapt check-primevul-adapt primevul-ingest all clean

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
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_RAW)" --output "$(PRIMEVUL_RELEASE_MANIFEST)"

check-primevul-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_RAW)" --output "$(PRIMEVUL_RELEASE_MANIFEST)" --check

primevul-adapt: primevul-release
	python3 pipeline/adapter/primevul.py --input-dir "$(PRIMEVUL_RAW)" --release-manifest "$(PRIMEVUL_RELEASE_MANIFEST)" --output-dir "$(PRIMEVUL_PROCESSED)"

check-primevul-adapt: check-primevul-release
	python3 pipeline/adapter/primevul.py --input-dir "$(PRIMEVUL_RAW)" --release-manifest "$(PRIMEVUL_RELEASE_MANIFEST)" --output-dir "$(PRIMEVUL_PROCESSED).check"
	cmp "$(PRIMEVUL_PROCESSED)/adapter_manifest.json" "$(PRIMEVUL_PROCESSED).check/adapter_manifest.json"
	@echo "PrimeVul adapter determinism: PASS"
	rm -rf "$(PRIMEVUL_PROCESSED).check"

primevul-ingest: primevul-adapt

all:
	tests/joern/scripts/run_all.sh

clean:
	rm -rf artifacts/*
	touch artifacts/.gitkeep
