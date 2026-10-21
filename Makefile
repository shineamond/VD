SHELL := /usr/bin/env bash

PYTHON ?= python3
export PYTHONPATH := $(CURDIR)$(if $(PYTHONPATH),:$(PYTHONPATH))

DATA_ROOT ?= ../data
PRIMEVUL_ORIGINAL_RAW ?= $(DATA_ROOT)/raw/releases/primevul/original/PrimeVul_Data
PRIMEVUL_ORIGINAL_RELEASE_DESCRIPTOR := manifests/releases/sources/primevul_original.json
PRIMEVUL_ORIGINAL_RELEASE_MANIFEST := manifests/releases/primevul_original.json
PRIMEVUL_V01_RAW ?= $(DATA_ROOT)/raw/releases/primevul/v0.1/PrimeVul_v0.1
PRIMEVUL_V01_RELEASE_DESCRIPTOR := manifests/releases/sources/primevul_v0.1.json
PRIMEVUL_V01_RELEASE_MANIFEST := manifests/releases/primevul_v0.1.json
PRIMEVUL_CANONICALIZED ?= $(DATA_ROOT)/processed/primevul/canonical
PRIMEVUL_FILE_CONTENTS_ROOT ?= $(PRIMEVUL_V01_RAW)/file_contents
PRIMEVUL_FILE_CONTENTS_INDEX ?= $(PRIMEVUL_V01_RAW)/file_contents_drive_index.json
PRIMEVUL_FILE_CONTENTS_DESCRIPTOR := manifests/releases/sources/primevul_v0.1_file_contents.json
PRIMEVUL_FILE_CONTENTS_MANIFEST := manifests/releases/primevul_v0.1_file_contents.json
PRIMEVUL_SOURCE_CONTEXT ?= $(DATA_ROOT)/processed/primevul/source_context

.PHONY: check-primevul-adapt check-primevul-file-contents-manifest check-primevul-ingest check-primevul-release check-primevul-source-context check-primevul-v01-release clean primevul-adapt primevul-file-contents-manifest primevul-file-contents-sync primevul-ingest primevul-release primevul-source-context primevul-v01-release unit joern-environment joern-unit joern-smoke joern-check joern-determinism update-joern-golden joern-golden joern-qualification statement-unit statement-base-check statement-base-determinism update-statement-base-golden statement-base-golden statement-regression-check statement-regression-determinism update-statement-regression-golden statement-regression-golden statement-qualification qualification

# Joern qualification
joern-environment:
	python3 tests/joern/scripts/check_environment.py

joern-unit:
	python3 -m unittest discover -s tests/joern/scripts -p 'test_*.py'

joern-smoke:
	python3 tests/joern/scripts/run_headless_smoke.py

joern-check:
	python3 tests/joern/scripts/joern_fixture_suite.py

joern-determinism:
	python3 tests/joern/scripts/run_determinism.py

update-joern-golden:
	@test -n "$(CANDIDATE)" || { echo "CANDIDATE is required; run make joern-check first" >&2; exit 2; }
	python3 tests/joern/scripts/run_golden.py --update --candidate "$(CANDIDATE)"

joern-golden:
	python3 tests/joern/scripts/run_golden.py

joern-qualification:
	$(MAKE) joern-environment
	$(MAKE) joern-unit
	$(MAKE) joern-smoke
	$(MAKE) joern-golden
	$(MAKE) joern-determinism

# Statement-extractor qualification
statement-unit:
	python3 -m unittest discover -s tests/statement_extractor/scripts -p 'test_*.py'

statement-base-check:
	python3 tests/statement_extractor/scripts/statement_base_fixture_suite.py

statement-base-determinism:
	python3 tests/statement_extractor/scripts/statement_base_determinism.py

update-statement-base-golden:
	@test -n "$(CANDIDATE)" || { echo "CANDIDATE is required; run make statement-base-check first" >&2; exit 2; }
	python3 tests/statement_extractor/scripts/statement_base_golden.py --update --candidate "$(CANDIDATE)"

statement-base-golden:
	python3 tests/statement_extractor/scripts/statement_base_golden.py

statement-regression-check:
	python3 tests/statement_extractor/scripts/statement_regression_fixture_suite.py

statement-regression-determinism:
	python3 tests/statement_extractor/scripts/statement_regression_determinism.py

update-statement-regression-golden:
	@test -n "$(CANDIDATE)" || { echo "CANDIDATE is required; run make statement-regression-check first" >&2; exit 2; }
	python3 tests/statement_extractor/scripts/statement_regression_golden.py --update --candidate "$(CANDIDATE)"

statement-regression-golden:
	python3 tests/statement_extractor/scripts/statement_regression_golden.py

statement-qualification:
	$(MAKE) statement-unit
	$(MAKE) statement-base-golden
	$(MAKE) statement-base-determinism
	$(MAKE) statement-regression-golden
	$(MAKE) statement-regression-determinism

qualification:
	$(MAKE) joern-qualification
	$(MAKE) statement-qualification

unit:
	python3 -m unittest discover -s tests/joern/scripts -p 'test_*.py'
	python3 -m unittest discover -s tests/adapter -p 'test_*.py'
	python3 -m unittest discover -s tests/source -p 'test_*.py'
	python3 -m unittest discover -s tests/handoff -p 'test_*.py'
	python3 -m unittest discover -s tests/statement_extractor/scripts -p 'test_*.py'


primevul-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_ORIGINAL_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_ORIGINAL_RAW)" --output "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)"

check-primevul-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_ORIGINAL_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_ORIGINAL_RAW)" --output "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)" --check

primevul-v01-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_V01_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_V01_RAW)" --output "$(PRIMEVUL_V01_RELEASE_MANIFEST)"

check-primevul-v01-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_V01_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_V01_RAW)" --output "$(PRIMEVUL_V01_RELEASE_MANIFEST)" --check

primevul-adapt:
	python3 pipeline/adapter/primevul.py --original-dir "$(PRIMEVUL_ORIGINAL_RAW)" --v01-dir "$(PRIMEVUL_V01_RAW)" --original-release-manifest "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)" --v01-release-manifest "$(PRIMEVUL_V01_RELEASE_MANIFEST)" --output-dir "$(PRIMEVUL_CANONICALIZED)"

check-primevul-adapt:
	python3 pipeline/adapter/primevul.py --original-dir "$(PRIMEVUL_ORIGINAL_RAW)" --v01-dir "$(PRIMEVUL_V01_RAW)" --original-release-manifest "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)" --v01-release-manifest "$(PRIMEVUL_V01_RELEASE_MANIFEST)" --output-dir "$(PRIMEVUL_CANONICALIZED).check"
	cmp "$(PRIMEVUL_CANONICALIZED)/adapter_manifest.json" "$(PRIMEVUL_CANONICALIZED).check/adapter_manifest.json"
	@echo "PrimeVul adapter determinism: PASS"
	rm -rf "$(PRIMEVUL_CANONICALIZED).check"

primevul-file-contents-sync:
	python3 scripts/sync_primevul_file_contents.py --folder-id 1L-k6UxsJ98lY8PB8QAskl-cVK5P5QTTi --output-dir "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --index-output "$(PRIMEVUL_FILE_CONTENTS_INDEX)"

primevul-file-contents-manifest:
	python3 scripts/build_primevul_file_contents_manifest.py --descriptor "$(PRIMEVUL_FILE_CONTENTS_DESCRIPTOR)" --drive-index "$(PRIMEVUL_FILE_CONTENTS_INDEX)" --root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --output "$(PRIMEVUL_FILE_CONTENTS_MANIFEST)"

check-primevul-file-contents-manifest:
	python3 scripts/build_primevul_file_contents_manifest.py --descriptor "$(PRIMEVUL_FILE_CONTENTS_DESCRIPTOR)" --drive-index "$(PRIMEVUL_FILE_CONTENTS_INDEX)" --root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --output "$(PRIMEVUL_FILE_CONTENTS_MANIFEST)" --check

primevul-source-context:
	python3 pipeline/source/primevul_source_context.py --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --v01-dir "$(PRIMEVUL_V01_RAW)" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --tree-manifest "$(PRIMEVUL_FILE_CONTENTS_MANIFEST)" --output-dir "$(PRIMEVUL_SOURCE_CONTEXT)"

check-primevul-source-context:
	python3 pipeline/source/primevul_source_context.py --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --v01-dir "$(PRIMEVUL_V01_RAW)" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --tree-manifest "$(PRIMEVUL_FILE_CONTENTS_MANIFEST)" --output-dir "$(PRIMEVUL_SOURCE_CONTEXT).check"
	cmp "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" "$(PRIMEVUL_SOURCE_CONTEXT).check/source_context_manifest.json"
	@echo "PrimeVul source context determinism: PASS"
	rm -rf "$(PRIMEVUL_SOURCE_CONTEXT).check"


# Workflow targets intentionally call standalone stages in order.
# Individual stage targets above never rebuild their upstream inputs.
primevul-ingest:
	$(MAKE) primevul-release
	$(MAKE) primevul-v01-release
	$(MAKE) primevul-adapt
	$(MAKE) primevul-file-contents-manifest
	$(MAKE) primevul-source-context

check-primevul-ingest:
	$(MAKE) check-primevul-release
	$(MAKE) check-primevul-v01-release
	$(MAKE) check-primevul-adapt
	$(MAKE) check-primevul-file-contents-manifest
	$(MAKE) check-primevul-source-context

clean:
	rm -rf artifacts/*
	touch artifacts/.gitkeep
