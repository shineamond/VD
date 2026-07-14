SHELL := /usr/bin/env bash

.PHONY: check unit smoke golden determinism probe statement-golden statement-determinism update-statement-golden all clean

check:
	tests/joern/scripts/check_environment.sh

unit:
	python3 -m unittest tests/joern/scripts/test_python_tools.py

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

all:
	tests/joern/scripts/run_all.sh

clean:
	rm -rf artifacts/*
	touch artifacts/.gitkeep
