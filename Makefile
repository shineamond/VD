SHELL := /usr/bin/env bash

.PHONY: check unit smoke golden determinism all clean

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

all:
	tests/joern/scripts/run_all.sh

clean:
	rm -rf artifacts/*
	touch artifacts/.gitkeep
