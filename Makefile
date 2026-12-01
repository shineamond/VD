SHELL := /usr/bin/env bash

PYTHON ?= python3
export PYTHONPATH := $(CURDIR)$(if $(PYTHONPATH),:$(PYTHONPATH))

DATA_ROOT ?= ../data

.PHONY: clean unit joern-environment joern-unit joern-smoke joern-check joern-determinism update-joern-golden joern-golden joern-qualification statement-unit statement-base-check statement-base-determinism update-statement-base-golden statement-base-golden statement-regression-check statement-regression-determinism update-statement-regression-golden statement-regression-golden statement-qualification qualification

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

# Semantic repairs are checked separately; no implicit golden updates.
.PHONY: statement-repair-check statement-repair-golden update-statement-repair-golden

statement-repair-check:
	python3 tests/statement_extractor/scripts/statement_repair_fixture_suite.py

update-statement-repair-golden:
	@test -n "$(CANDIDATE)" || { echo "CANDIDATE is required; run make statement-repair-check first" >&2; exit 2; }
	python3 tests/statement_extractor/scripts/statement_repair_golden.py --update --candidate "$(CANDIDATE)"

statement-repair-golden:
	python3 tests/statement_extractor/scripts/statement_repair_golden.py

statement-qualification:
	$(MAKE) statement-unit
	$(MAKE) statement-base-golden
	$(MAKE) statement-base-determinism
	$(MAKE) statement-regression-golden
	$(MAKE) statement-regression-determinism
	$(MAKE) statement-repair-golden

qualification:
	$(MAKE) joern-qualification
	$(MAKE) statement-qualification

unit:
	python3 -m unittest discover -s tests/joern/scripts -p 'test_*.py'
	python3 -m unittest discover -s tests/statement_extractor/scripts -p 'test_*.py'

clean:
	rm -rf artifacts/*
	touch artifacts/.gitkeep


include make/primevul.mk
include make/primevul_git.mk
include make/primevul_joern_git.mk
include make/primevul_dedup.mk

include make/diversevul.mk
include make/diversevul_git.mk
include make/diversevul_joern_git.mk
include make/diversevul_dedup.mk

include make/pdbert.mk
