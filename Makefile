SHELL := /usr/bin/env bash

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

PRIMEVUL_MACRO_EXTRACT ?= $(DATA_ROOT)/processed/primevul/macro_extract
PRIMEVUL_MACRO_AUDIT ?= $(DATA_ROOT)/processed/primevul/macro_audit
PRIMEVUL_MACRO_TARGET_AUDIT ?= $(DATA_ROOT)/processed/primevul/macro_target_audit
PRIMEVUL_MACRO_LOCAL_SUFFICIENCY ?= $(DATA_ROOT)/processed/primevul/macro_local_sufficiency
PRIMEVUL_MACRO_ENVIRONMENT ?= $(DATA_ROOT)/processed/primevul/macro_environment_audit

PRIMEVUL_MACRO_TARGET_PRESENCE ?= $(DATA_ROOT)/processed/primevul/macro_target_presence_conditions
PRIMEVUL_MACRO_VIEW_SAT ?= $(DATA_ROOT)/processed/primevul/macro_view_selector_sat
PRIMEVUL_MACRO_MATERIALIZED_SAT ?= $(DATA_ROOT)/processed/primevul/macro_view_materialized_sat_v2
PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF ?= $(DATA_ROOT)/processed/primevul/macro_view_materialized_sat_default_off_v1
PRIMEVUL_RESIDUAL_HELPER_AUDIT ?= $(DATA_ROOT)/processed/primevul/residual_helper_audit_v1
PRIMEVUL_MACRO_MATERIALIZED_H4_A1 ?= $(DATA_ROOT)/processed/primevul/macro_view_materialized_sat_default_off_source_helpers_v2
PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4 ?= $(DATA_ROOT)/processed/primevul/residual_helper_audit_post_h4_v2
PRIMEVUL_FRONTEND_BUILTIN_PROFILE := manifests/macro/frontend_builtin_profile_v1.json

PRIMEVUL_PARSER_INPUTS_BASE ?= $(DATA_ROOT)/processed/primevul/parser_inputs_base
PRIMEVUL_METHOD_EVIDENCE ?= $(DATA_ROOT)/processed/primevul/method_recovery_evidence
PARSER_COMPATIBILITY_DISCOVERY_POLICY := manifests/joern/parser_compatibility_discovery.json

PRIMEVUL_PARSE_METHOD_REP_SELECTION ?= $(DATA_ROOT)/processed/primevul/parse_method_representative_selection
PRIMEVUL_PARSE_METHOD_REP_VIEWS := $(PRIMEVUL_PARSE_METHOD_REP_SELECTION)/view_ids.txt
PRIMEVUL_PARSE_METHOD_REP_BASELINE ?= $(DATA_ROOT)/processed/primevul/parse_method_representative_baseline
PRIMEVUL_PARSER_COMPATIBILITY_REP ?= $(DATA_ROOT)/processed/primevul/parser_compatibility_representative
PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY ?= $(DATA_ROOT)/processed/primevul/parser_input_updates_representative_compatibility
PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY ?= $(DATA_ROOT)/processed/primevul/parse_method_representative_delta_plan_compatibility
PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY ?= $(DATA_ROOT)/processed/primevul/parse_method_representative_delta_compatibility
PRIMEVUL_METHOD_RESULTS_REP ?= $(DATA_ROOT)/processed/primevul/method_results_representative

PRIMEVUL_JOERN_HANDOFF_ROOT ?= $(DATA_ROOT)/..
PRIMEVUL_JOERN_HANDOFF_MANIFEST ?= $(DATA_ROOT)/processed/primevul/joern_input_handoff_manifest.json
PRIMEVUL_JOERN_HANDOFF_PACKAGE ?= $(DATA_ROOT)/processed/primevul/joern_input_handoff.tar.zst

PRIMEVUL_PARSE_METHOD_FULL_BASELINE ?= $(DATA_ROOT)/processed/primevul/parse_method_full_baseline
PRIMEVUL_PARSER_COMPATIBILITY_FULL ?= $(DATA_ROOT)/processed/primevul/parser_compatibility_full
PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY ?= $(DATA_ROOT)/processed/primevul/parser_input_updates_full_compatibility
PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY ?= $(DATA_ROOT)/processed/primevul/parse_method_full_delta_plan_compatibility
PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY ?= $(DATA_ROOT)/processed/primevul/parse_method_full_delta_compatibility
PRIMEVUL_METHOD_RESULTS_FULL ?= $(DATA_ROOT)/processed/primevul/method_results_full
JOERN_PARSE_REPRESENTATIVE_CHUNK_SIZE ?= 64
JOERN_PARSE_FULL_CHUNK_SIZE ?= 10000
JOERN_PARSE_WORKERS ?= 1
JOERN_SCRATCH_ROOT ?= artifacts

PRIMEVUL_STATEMENT_EXTRACTION_PLAN ?= $(DATA_ROOT)/processed/primevul/statement_extraction_plan
PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE ?= $(DATA_ROOT)/processed/primevul/statement_graphs_representative
PRIMEVUL_STATEMENT_GRAPHS_FULL ?= $(DATA_ROOT)/processed/primevul/statement_graphs_full
STATEMENT_REPRESENTATIVE_PER_PRODUCER ?= 2


.PHONY: joern-environment joern-unit joern-smoke joern-check joern-golden update-joern-golden joern-determinism joern-qualification \
	statement-unit statement-base-check statement-base-golden statement-base-determinism update-statement-base-golden \
	statement-regression-check statement-regression-golden statement-regression-determinism update-statement-regression-golden statement-qualification qualification unit \
	primevul-release check-primevul-release primevul-v01-release check-primevul-v01-release \
	primevul-adapt check-primevul-adapt primevul-file-contents-sync primevul-file-contents-manifest \
	check-primevul-file-contents-manifest primevul-source-context check-primevul-source-context \
	primevul-macro-extract check-primevul-macro-extract primevul-macro-audit \
	check-primevul-macro-audit primevul-macro-target-audit check-primevul-macro-target-audit \
	primevul-macro-local-sufficiency check-primevul-macro-local-sufficiency \
	primevul-macro-environment-audit check-primevul-macro-environment-audit \
	primevul-macro-target-presence check-primevul-macro-target-presence primevul-macro-view-sat-select check-primevul-macro-view-sat-select \
	primevul-macro-view-sat-materialize check-primevul-macro-view-sat-materialize \
	primevul-macro-view-default-off-materialize check-primevul-macro-view-default-off-materialize \
	primevul-residual-helper-audit check-primevul-residual-helper-audit \
	primevul-residual-helper-audit-post-h4 check-primevul-residual-helper-audit-post-h4 \
	primevul-macro-view-h4-default-off-materialize check-primevul-macro-view-h4-default-off-materialize \
	primevul-prepare-parser-inputs-base check-primevul-prepare-parser-inputs-base \
	primevul-audit-method-evidence check-primevul-audit-method-evidence \
	primevul-select-parse-method-representative check-primevul-select-parse-method-representative \
	primevul-parse-method-representative-baseline check-primevul-parse-method-representative-baseline \
	primevul-discover-parser-compatibility-representative check-primevul-discover-parser-compatibility-representative \
	primevul-prepare-parse-method-representative-delta-compatibility check-primevul-prepare-parse-method-representative-delta-compatibility \
	primevul-parse-method-representative-delta-compatibility check-primevul-parse-method-representative-delta-compatibility \
	primevul-finalize-method-results-representative check-primevul-finalize-method-results-representative \
	primevul-build-joern-handoff check-primevul-build-joern-handoff check-primevul-joern-handoff-destination \
	primevul-parse-method-full-baseline check-primevul-parse-method-full-baseline \
	primevul-discover-parser-compatibility-full check-primevul-discover-parser-compatibility-full \
	primevul-prepare-parse-method-full-delta-compatibility check-primevul-prepare-parse-method-full-delta-compatibility \
	primevul-parse-method-full-delta-compatibility check-primevul-parse-method-full-delta-compatibility \
	primevul-finalize-method-results-full check-primevul-finalize-method-results-full \
	primevul-build-statement-extraction-plan check-primevul-build-statement-extraction-plan \
	primevul-extract-statement-representative check-primevul-extract-statement-representative \
	primevul-extract-statement-full check-primevul-extract-statement-full \
	primevul-ingest check-primevul-ingest primevul-macro \
	check-primevul-macro all clean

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
	python3 -m unittest discover -s tests/macro -p 'test_*.py'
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


primevul-macro-extract:
	python3 pipeline/macro/extract_macro.py --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --output-dir "$(PRIMEVUL_MACRO_EXTRACT)"

check-primevul-macro-extract:
	python3 pipeline/macro/extract_macro.py --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --output-dir "$(PRIMEVUL_MACRO_EXTRACT).check"
	cmp "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" "$(PRIMEVUL_MACRO_EXTRACT).check/macro_index.jsonl"
	cmp "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" "$(PRIMEVUL_MACRO_EXTRACT).check/macro_extract_manifest.json"
	@echo "PrimeVul macro extraction determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_EXTRACT).check"

primevul-macro-audit:
	python3 pipeline/macro/analyze_macro_corpus.py --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --output-dir "$(PRIMEVUL_MACRO_AUDIT)"

check-primevul-macro-audit:
	python3 pipeline/macro/analyze_macro_corpus.py --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --output-dir "$(PRIMEVUL_MACRO_AUDIT).check"
	cmp "$(PRIMEVUL_MACRO_AUDIT)/summary.json" "$(PRIMEVUL_MACRO_AUDIT).check/summary.json"
	cmp "$(PRIMEVUL_MACRO_AUDIT)/symbols.jsonl" "$(PRIMEVUL_MACRO_AUDIT).check/symbols.jsonl"
	cmp "$(PRIMEVUL_MACRO_AUDIT)/symbol_repository_contexts.jsonl" "$(PRIMEVUL_MACRO_AUDIT).check/symbol_repository_contexts.jsonl"
	cmp "$(PRIMEVUL_MACRO_AUDIT)/conditions.jsonl" "$(PRIMEVUL_MACRO_AUDIT).check/conditions.jsonl"
	cmp "$(PRIMEVUL_MACRO_AUDIT)/heterogeneous_symbols.jsonl" "$(PRIMEVUL_MACRO_AUDIT).check/heterogeneous_symbols.jsonl"
	cmp "$(PRIMEVUL_MACRO_AUDIT)/unresolved.jsonl" "$(PRIMEVUL_MACRO_AUDIT).check/unresolved.jsonl"
	@echo "PrimeVul macro corpus audit determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_AUDIT).check"

primevul-macro-target-audit:
	python3 pipeline/macro/analyze_target_macro_context.py --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --output-dir "$(PRIMEVUL_MACRO_TARGET_AUDIT)"

check-primevul-macro-target-audit:
	python3 pipeline/macro/analyze_target_macro_context.py --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --output-dir "$(PRIMEVUL_MACRO_TARGET_AUDIT).check"
	cmp "$(PRIMEVUL_MACRO_TARGET_AUDIT)/summary.json" "$(PRIMEVUL_MACRO_TARGET_AUDIT).check/summary.json"
	cmp "$(PRIMEVUL_MACRO_TARGET_AUDIT)/sample_gates.jsonl" "$(PRIMEVUL_MACRO_TARGET_AUDIT).check/sample_gates.jsonl"
	cmp "$(PRIMEVUL_MACRO_TARGET_AUDIT)/target_symbols.jsonl" "$(PRIMEVUL_MACRO_TARGET_AUDIT).check/target_symbols.jsonl"
	cmp "$(PRIMEVUL_MACRO_TARGET_AUDIT)/attention_repository_scopes.jsonl" "$(PRIMEVUL_MACRO_TARGET_AUDIT).check/attention_repository_scopes.jsonl"
	@echo "PrimeVul target macro context audit determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_TARGET_AUDIT).check"

primevul-macro-local-sufficiency:
	python3 pipeline/macro/analyze_local_macro_sufficiency.py --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --symbol-repository-contexts "$(PRIMEVUL_MACRO_AUDIT)/symbol_repository_contexts.jsonl" --macro-audit-summary "$(PRIMEVUL_MACRO_AUDIT)/summary.json" --sample-gates "$(PRIMEVUL_MACRO_TARGET_AUDIT)/sample_gates.jsonl" --target-audit-summary "$(PRIMEVUL_MACRO_TARGET_AUDIT)/summary.json" --output-dir "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)"

check-primevul-macro-local-sufficiency:
	python3 pipeline/macro/analyze_local_macro_sufficiency.py --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --symbol-repository-contexts "$(PRIMEVUL_MACRO_AUDIT)/symbol_repository_contexts.jsonl" --macro-audit-summary "$(PRIMEVUL_MACRO_AUDIT)/summary.json" --sample-gates "$(PRIMEVUL_MACRO_TARGET_AUDIT)/sample_gates.jsonl" --target-audit-summary "$(PRIMEVUL_MACRO_TARGET_AUDIT)/summary.json" --output-dir "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY).check"
	cmp "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/summary.json" "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY).check/summary.json"
	cmp "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/gate_sufficiency.jsonl" "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY).check/gate_sufficiency.jsonl"
	cmp "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/sample_sufficiency.jsonl" "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY).check/sample_sufficiency.jsonl"
	cmp "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/repository_symbol_evidence.jsonl" "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY).check/repository_symbol_evidence.jsonl"
	cmp "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/incompatible_source_unit_repository_scope_partitions.jsonl" "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY).check/incompatible_source_unit_repository_scope_partitions.jsonl"
	@echo "PrimeVul local macro sufficiency audit determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY).check"

primevul-macro-environment-audit:
	python3 pipeline/macro/analyze_macro_environment.py --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --local-summary "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/summary.json" --gate-sufficiency "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/gate_sufficiency.jsonl" --sample-sufficiency "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/sample_sufficiency.jsonl" --repository-symbol-evidence "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/repository_symbol_evidence.jsonl" --incompatible-partitions "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/incompatible_source_unit_repository_scope_partitions.jsonl" --target-audit-summary "$(PRIMEVUL_MACRO_TARGET_AUDIT)/summary.json" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --output-dir "$(PRIMEVUL_MACRO_ENVIRONMENT)"

check-primevul-macro-environment-audit:
	python3 pipeline/macro/analyze_macro_environment.py --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --local-summary "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/summary.json" --gate-sufficiency "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/gate_sufficiency.jsonl" --sample-sufficiency "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/sample_sufficiency.jsonl" --repository-symbol-evidence "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/repository_symbol_evidence.jsonl" --incompatible-partitions "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/incompatible_source_unit_repository_scope_partitions.jsonl" --target-audit-summary "$(PRIMEVUL_MACRO_TARGET_AUDIT)/summary.json" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --output-dir "$(PRIMEVUL_MACRO_ENVIRONMENT).check"
	cmp "$(PRIMEVUL_MACRO_ENVIRONMENT)/summary.json" "$(PRIMEVUL_MACRO_ENVIRONMENT).check/summary.json"
	cmp "$(PRIMEVUL_MACRO_ENVIRONMENT)/symbol_environment_evidence.jsonl" "$(PRIMEVUL_MACRO_ENVIRONMENT).check/symbol_environment_evidence.jsonl"
	cmp "$(PRIMEVUL_MACRO_ENVIRONMENT)/translation_unit_symbol_evidence.jsonl" "$(PRIMEVUL_MACRO_ENVIRONMENT).check/translation_unit_symbol_evidence.jsonl"
	cmp "$(PRIMEVUL_MACRO_ENVIRONMENT)/source_unit_repository_scope_environment_requirements.jsonl" "$(PRIMEVUL_MACRO_ENVIRONMENT).check/source_unit_repository_scope_environment_requirements.jsonl"
	cmp "$(PRIMEVUL_MACRO_ENVIRONMENT)/unresolved_environment_requirements.jsonl" "$(PRIMEVUL_MACRO_ENVIRONMENT).check/unresolved_environment_requirements.jsonl"
	cmp "$(PRIMEVUL_MACRO_ENVIRONMENT)/conflicting_environment_evidence.jsonl" "$(PRIMEVUL_MACRO_ENVIRONMENT).check/conflicting_environment_evidence.jsonl"
	@echo "PrimeVul macro environment inference audit determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_ENVIRONMENT).check"


primevul-macro-target-presence:
	python3 pipeline/macro/derive_target_presence_conditions.py --sample-gates "$(PRIMEVUL_MACRO_TARGET_AUDIT)/sample_gates.jsonl" --target-audit-summary "$(PRIMEVUL_MACRO_TARGET_AUDIT)/summary.json" --gate-sufficiency "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/gate_sufficiency.jsonl" --local-summary "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/summary.json" --output-dir "$(PRIMEVUL_MACRO_TARGET_PRESENCE)"

check-primevul-macro-target-presence:
	python3 pipeline/macro/derive_target_presence_conditions.py --sample-gates "$(PRIMEVUL_MACRO_TARGET_AUDIT)/sample_gates.jsonl" --target-audit-summary "$(PRIMEVUL_MACRO_TARGET_AUDIT)/summary.json" --gate-sufficiency "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/gate_sufficiency.jsonl" --local-summary "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/summary.json" --output-dir "$(PRIMEVUL_MACRO_TARGET_PRESENCE).check"
	cmp "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/summary.json" "$(PRIMEVUL_MACRO_TARGET_PRESENCE).check/summary.json"
	cmp "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/sample_presence_conditions.jsonl" "$(PRIMEVUL_MACRO_TARGET_PRESENCE).check/sample_presence_conditions.jsonl"
	@echo "PrimeVul target presence condition determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_TARGET_PRESENCE).check"

primevul-macro-view-sat-select:
	python3 pipeline/macro/run_macro_view_sat_chunked.py --selector pipeline/macro/select_macro_view_sat.py --presence-conditions "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/sample_presence_conditions.jsonl" --presence-summary "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/summary.json" --sample-sufficiency "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/sample_sufficiency.jsonl" --local-summary "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/summary.json" --output-dir "$(PRIMEVUL_MACRO_VIEW_SAT)" --chunk-size 2000

check-primevul-macro-view-sat-select:
	python3 pipeline/macro/run_macro_view_sat_chunked.py --selector pipeline/macro/select_macro_view_sat.py --presence-conditions "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/sample_presence_conditions.jsonl" --presence-summary "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/summary.json" --sample-sufficiency "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/sample_sufficiency.jsonl" --local-summary "$(PRIMEVUL_MACRO_LOCAL_SUFFICIENCY)/summary.json" --output-dir "$(PRIMEVUL_MACRO_VIEW_SAT).check" --chunk-size 2000
	cmp "$(PRIMEVUL_MACRO_VIEW_SAT)/summary.json" "$(PRIMEVUL_MACRO_VIEW_SAT).check/summary.json"
	cmp "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_macro_views.jsonl" "$(PRIMEVUL_MACRO_VIEW_SAT).check/sat_macro_views.jsonl"
	cmp "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_sample_view_assignments.jsonl" "$(PRIMEVUL_MACRO_VIEW_SAT).check/sat_sample_view_assignments.jsonl"
	@echo "PrimeVul SAT macro view selector determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_VIEW_SAT).check"

primevul-macro-view-sat-materialize:
	python3 pipeline/macro/materialize_macro_view_sat.py --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --sat-views "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_macro_views.jsonl" --sat-assignments "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_sample_view_assignments.jsonl" --sat-summary "$(PRIMEVUL_MACRO_VIEW_SAT)/summary.json" --presence-conditions "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/sample_presence_conditions.jsonl" --presence-summary "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/summary.json" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --output-dir "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)"

check-primevul-macro-view-sat-materialize:
	python3 pipeline/macro/materialize_macro_view_sat.py --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --sat-views "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_macro_views.jsonl" --sat-assignments "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_sample_view_assignments.jsonl" --sat-summary "$(PRIMEVUL_MACRO_VIEW_SAT)/summary.json" --presence-conditions "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/sample_presence_conditions.jsonl" --presence-summary "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/summary.json" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --output-dir "$(PRIMEVUL_MACRO_MATERIALIZED_SAT).check"
	cmp "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/summary.json" "$(PRIMEVUL_MACRO_MATERIALIZED_SAT).check/summary.json"
	cmp "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/materialized_views.jsonl" "$(PRIMEVUL_MACRO_MATERIALIZED_SAT).check/materialized_views.jsonl"
	cmp "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/_COMPLETE.json" "$(PRIMEVUL_MACRO_MATERIALIZED_SAT).check/_COMPLETE.json"
	@echo "PrimeVul SAT macro view materialization determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_MATERIALIZED_SAT).check"

primevul-macro-view-default-off-materialize:
	python3 pipeline/macro/materialize_macro_view_sat.py --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --sat-views "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_macro_views.jsonl" --sat-assignments "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_sample_view_assignments.jsonl" --sat-summary "$(PRIMEVUL_MACRO_VIEW_SAT)/summary.json" --presence-conditions "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/sample_presence_conditions.jsonl" --presence-summary "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/summary.json" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --external-default-undefined --output-dir "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF)"

check-primevul-macro-view-default-off-materialize:
	python3 pipeline/macro/materialize_macro_view_sat.py --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --sat-views "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_macro_views.jsonl" --sat-assignments "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_sample_view_assignments.jsonl" --sat-summary "$(PRIMEVUL_MACRO_VIEW_SAT)/summary.json" --presence-conditions "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/sample_presence_conditions.jsonl" --presence-summary "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/summary.json" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --external-default-undefined --output-dir "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF).check"
	cmp "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF)/summary.json" "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF).check/summary.json"
	cmp "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF)/materialized_views.jsonl" "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF).check/materialized_views.jsonl"
	cmp "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF)/_COMPLETE.json" "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF).check/_COMPLETE.json"
	@echo "PrimeVul canonical external-default-off materialization determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF).check"

primevul-residual-helper-audit:
	python3 pipeline/macro/audit_residual_helpers.py --a1-views "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF)/materialized_views.jsonl" --a1-summary "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF)/summary.json" --hard-views "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/materialized_views.jsonl" --hard-summary "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/summary.json" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --output-dir "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT)"

check-primevul-residual-helper-audit:
	rm -rf "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check"
	python3 pipeline/macro/audit_residual_helpers.py --a1-views "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF)/materialized_views.jsonl" --a1-summary "$(PRIMEVUL_MACRO_MATERIALIZED_DEFAULT_OFF)/summary.json" --hard-views "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/materialized_views.jsonl" --hard-summary "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/summary.json" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --output-dir "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT)/summary.json" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check/summary.json"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT)/root_gate_audit.jsonl" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check/root_gate_audit.jsonl"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT)/helper_occurrences.jsonl" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check/helper_occurrences.jsonl"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT)/definition_evidence.jsonl" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check/definition_evidence.jsonl"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT)/helper_families.jsonl" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check/helper_families.jsonl"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT)/deferred_view_ids.txt" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check/deferred_view_ids.txt"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT)/_COMPLETE.json" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT).check"

primevul-macro-view-h4-default-off-materialize:
	python3 pipeline/macro/materialize_macro_view_sat.py --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --sat-views "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_macro_views.jsonl" --sat-assignments "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_sample_view_assignments.jsonl" --sat-summary "$(PRIMEVUL_MACRO_VIEW_SAT)/summary.json" --presence-conditions "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/sample_presence_conditions.jsonl" --presence-summary "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/summary.json" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --source-helper-semantics --external-default-undefined --output-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)"

check-primevul-macro-view-h4-default-off-materialize:
	rm -rf "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1).check" "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1).check.tmp"
	python3 pipeline/macro/materialize_macro_view_sat.py --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --source-context-manifest "$(PRIMEVUL_SOURCE_CONTEXT)/source_context_manifest.json" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --macro-extract-manifest "$(PRIMEVUL_MACRO_EXTRACT)/macro_extract_manifest.json" --sat-views "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_macro_views.jsonl" --sat-assignments "$(PRIMEVUL_MACRO_VIEW_SAT)/sat_sample_view_assignments.jsonl" --sat-summary "$(PRIMEVUL_MACRO_VIEW_SAT)/summary.json" --presence-conditions "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/sample_presence_conditions.jsonl" --presence-summary "$(PRIMEVUL_MACRO_TARGET_PRESENCE)/summary.json" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --source-helper-semantics --external-default-undefined --output-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1).check"
	cmp "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)/summary.json" "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1).check/summary.json"
	cmp "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)/materialized_views.jsonl" "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1).check/materialized_views.jsonl"
	cmp "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)/_COMPLETE.json" "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1).check/_COMPLETE.json"
	@echo "PrimeVul full-corpus H4 + canonical external-default-off materialization determinism: PASS"
	rm -rf "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1).check"

primevul-residual-helper-audit-post-h4:
	rm -rf "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4)"
	python3 pipeline/macro/audit_residual_helpers.py --a1-views "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)/materialized_views.jsonl" --a1-summary "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)/summary.json" --hard-views "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/materialized_views.jsonl" --hard-summary "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/summary.json" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --output-dir "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4)"

check-primevul-residual-helper-audit-post-h4:
	rm -rf "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check"
	python3 pipeline/macro/audit_residual_helpers.py --a1-views "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)/materialized_views.jsonl" --a1-summary "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)/summary.json" --hard-views "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/materialized_views.jsonl" --hard-summary "$(PRIMEVUL_MACRO_MATERIALIZED_SAT)/summary.json" --macro-index "$(PRIMEVUL_MACRO_EXTRACT)/macro_index.jsonl" --source-units "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --frontend-builtin-profile "$(PRIMEVUL_FRONTEND_BUILTIN_PROFILE)" --output-dir "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4)/summary.json" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check/summary.json"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4)/root_gate_audit.jsonl" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check/root_gate_audit.jsonl"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4)/helper_occurrences.jsonl" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check/helper_occurrences.jsonl"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4)/definition_evidence.jsonl" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check/definition_evidence.jsonl"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4)/helper_families.jsonl" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check/helper_families.jsonl"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4)/deferred_view_ids.txt" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check/deferred_view_ids.txt"
	cmp "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4)/_COMPLETE.json" "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check/_COMPLETE.json"
	@echo "PrimeVul post-H4 residual helper audit determinism: PASS"
	rm -rf "$(PRIMEVUL_RESIDUAL_HELPER_AUDIT_POST_H4).check"


primevul-prepare-parser-inputs-base:
	python3 pipeline/joern/prepare_parser_inputs.py --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --output-dir "$(PRIMEVUL_PARSER_INPUTS_BASE)"

check-primevul-prepare-parser-inputs-base:
	python3 pipeline/joern/prepare_parser_inputs.py --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --output-dir "$(PRIMEVUL_PARSER_INPUTS_BASE)" --check
	@echo "PrimeVul base parser-input manifest determinism: PASS"

primevul-audit-method-evidence:
	python3 pipeline/joern/audit_method_evidence.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --output-dir "$(PRIMEVUL_METHOD_EVIDENCE)"

check-primevul-audit-method-evidence:
	rm -rf "$(PRIMEVUL_METHOD_EVIDENCE).check"
	python3 pipeline/joern/audit_method_evidence.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --output-dir "$(PRIMEVUL_METHOD_EVIDENCE).check"
	cmp "$(PRIMEVUL_METHOD_EVIDENCE)/sample_method_evidence.jsonl" "$(PRIMEVUL_METHOD_EVIDENCE).check/sample_method_evidence.jsonl"
	cmp "$(PRIMEVUL_METHOD_EVIDENCE)/summary.json" "$(PRIMEVUL_METHOD_EVIDENCE).check/summary.json"
	cmp "$(PRIMEVUL_METHOD_EVIDENCE)/_COMPLETE.json" "$(PRIMEVUL_METHOD_EVIDENCE).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_METHOD_EVIDENCE).check"
	@echo "PrimeVul METHOD evidence audit determinism: PASS"


primevul-select-parse-method-representative:
	python3 pipeline/joern/select_parse_method_representative.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --output-dir "$(PRIMEVUL_PARSE_METHOD_REP_SELECTION)"

check-primevul-select-parse-method-representative:
	python3 pipeline/joern/select_parse_method_representative.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --output-dir "$(PRIMEVUL_PARSE_METHOD_REP_SELECTION)" --check
	@echo "PrimeVul representative parse/METHOD selection determinism: PASS"

primevul-parse-method-representative-baseline:
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parse_method_representative_baseline_work --chunk-size "$(JOERN_PARSE_REPRESENTATIVE_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_REP_VIEWS)" --representative-selection --exhaustive-non-hard-frontends --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'

check-primevul-parse-method-representative-baseline:
	rm -rf "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE).check"
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE).check" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parse_method_representative_baseline_check_work --chunk-size "$(JOERN_PARSE_REPRESENTATIVE_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_REP_VIEWS)" --representative-selection --exhaustive-non-hard-frontends --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)/sample_parse_method_results.jsonl" "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE).check/sample_parse_method_results.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)/cpg_index.jsonl" "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE).check/cpg_index.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)/summary.json" "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE).check/summary.json"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)/_COMPLETE.json" "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE).check"
	@echo "PrimeVul representative baseline parse/METHOD determinism: PASS"

primevul-discover-parser-compatibility-representative:
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/discover_parser_compatibility.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --baseline-results-dir "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --policy "$(PARSER_COMPATIBILITY_DISCOVERY_POLICY)" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSER_COMPATIBILITY_REP)" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parser_compatibility_representative_work --view-id-file "$(PRIMEVUL_PARSE_METHOD_REP_VIEWS)" --probe-chunk-size "$(JOERN_PARSE_REPRESENTATIVE_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'

check-primevul-discover-parser-compatibility-representative:
	rm -rf "$(PRIMEVUL_PARSER_COMPATIBILITY_REP).check"
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/discover_parser_compatibility.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --baseline-results-dir "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --policy "$(PARSER_COMPATIBILITY_DISCOVERY_POLICY)" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSER_COMPATIBILITY_REP).check" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parser_compatibility_representative_check_work --view-id-file "$(PRIMEVUL_PARSE_METHOD_REP_VIEWS)" --probe-chunk-size "$(JOERN_PARSE_REPRESENTATIVE_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'
	cmp "$(PRIMEVUL_PARSER_COMPATIBILITY_REP)/view_constraints.jsonl" "$(PRIMEVUL_PARSER_COMPATIBILITY_REP).check/view_constraints.jsonl"
	cmp "$(PRIMEVUL_PARSER_COMPATIBILITY_REP)/definitions.json" "$(PRIMEVUL_PARSER_COMPATIBILITY_REP).check/definitions.json"
	cmp "$(PRIMEVUL_PARSER_COMPATIBILITY_REP)/summary.json" "$(PRIMEVUL_PARSER_COMPATIBILITY_REP).check/summary.json"
	cmp "$(PRIMEVUL_PARSER_COMPATIBILITY_REP)/_COMPLETE.json" "$(PRIMEVUL_PARSER_COMPATIBILITY_REP).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_PARSER_COMPATIBILITY_REP).check"
	@echo "PrimeVul representative parser compatibility discovery determinism: PASS"

primevul-prepare-parse-method-representative-delta-compatibility:
	python3 pipeline/joern/derive_parser_input_updates.py --base-parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --parser-compatibility "$(PRIMEVUL_PARSER_COMPATIBILITY_REP)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_REP_VIEWS)" --output-dir "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY)"
	python3 pipeline/joern/plan_parse_method_delta.py --baseline-results "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)" --baseline-parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --parser-input-updates "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY)" --output-dir "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)"

check-primevul-prepare-parse-method-representative-delta-compatibility:
	rm -rf "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY).check" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY).check"
	python3 pipeline/joern/derive_parser_input_updates.py --base-parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --parser-compatibility "$(PRIMEVUL_PARSER_COMPATIBILITY_REP)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_REP_VIEWS)" --output-dir "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY).check"
	cmp "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY)/parser_input_updates.jsonl" "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY).check/parser_input_updates.jsonl"
	cmp "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY)/summary.json" "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY).check/summary.json"
	cmp "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY)/_COMPLETE.json" "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY).check/_COMPLETE.json"
	python3 pipeline/joern/plan_parse_method_delta.py --baseline-results "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)" --baseline-parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --parser-input-updates "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY)" --output-dir "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY).check"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)/view_ids.txt" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY).check/view_ids.txt"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)/delta_plan.jsonl" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY).check/delta_plan.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)/parser_input_views.jsonl" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY).check/parser_input_views.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)/summary.json" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY).check/summary.json"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)/_COMPLETE.json" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_PARSER_INPUT_UPDATES_REP_COMPATIBILITY).check" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY).check"
	@echo "PrimeVul representative compatibility update + delta-plan determinism: PASS"

primevul-parse-method-representative-delta-compatibility:
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY)" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parse_method_representative_delta_compatibility_work --chunk-size "$(JOERN_PARSE_REPRESENTATIVE_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)/view_ids.txt" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'

check-primevul-parse-method-representative-delta-compatibility:
	rm -rf "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY).check"
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY).check" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parse_method_representative_delta_compatibility_check_work --chunk-size "$(JOERN_PARSE_REPRESENTATIVE_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_PLAN_COMPATIBILITY)/view_ids.txt" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY)/sample_parse_method_results.jsonl" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY).check/sample_parse_method_results.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY)/cpg_index.jsonl" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY).check/cpg_index.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY)/summary.json" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY).check/summary.json"
	cmp "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY)/_COMPLETE.json" "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY).check"
	@echo "PrimeVul representative compatibility METHOD delta determinism: PASS"

primevul-finalize-method-results-representative:
	python3 pipeline/joern/finalize_method_results.py --baseline-results "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)" --delta-results "compatibility_delta=$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY)" --output-dir "$(PRIMEVUL_METHOD_RESULTS_REP)"

check-primevul-finalize-method-results-representative:
	rm -rf "$(PRIMEVUL_METHOD_RESULTS_REP).check"
	python3 pipeline/joern/finalize_method_results.py --baseline-results "$(PRIMEVUL_PARSE_METHOD_REP_BASELINE)" --delta-results "compatibility_delta=$(PRIMEVUL_PARSE_METHOD_REP_DELTA_COMPATIBILITY)" --output-dir "$(PRIMEVUL_METHOD_RESULTS_REP).check"
	cmp "$(PRIMEVUL_METHOD_RESULTS_REP)/sample_parse_method_results.jsonl" "$(PRIMEVUL_METHOD_RESULTS_REP).check/sample_parse_method_results.jsonl"
	cmp "$(PRIMEVUL_METHOD_RESULTS_REP)/summary.json" "$(PRIMEVUL_METHOD_RESULTS_REP).check/summary.json"
	cmp "$(PRIMEVUL_METHOD_RESULTS_REP)/_COMPLETE.json" "$(PRIMEVUL_METHOD_RESULTS_REP).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_METHOD_RESULTS_REP).check"
	@echo "PrimeVul finalized representative METHOD results determinism: PASS"


primevul-build-joern-handoff:
	rm -f "$(PRIMEVUL_JOERN_HANDOFF_MANIFEST)" "$(PRIMEVUL_JOERN_HANDOFF_PACKAGE)"
	python3 scripts/build_handoff.py \
	  --root "$(PRIMEVUL_JOERN_HANDOFF_ROOT)" \
	  --path "$(PRIMEVUL_PARSER_INPUTS_BASE)" \
	  --path "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" \
	  --path "$(PRIMEVUL_SOURCE_CONTEXT)" \
	  --manifest "$(PRIMEVUL_JOERN_HANDOFF_MANIFEST)" \
	  --package "$(PRIMEVUL_JOERN_HANDOFF_PACKAGE)" \
	  create

check-primevul-build-joern-handoff:
	python3 scripts/build_handoff.py \
	  --manifest "$(PRIMEVUL_JOERN_HANDOFF_MANIFEST)" \
	  --package "$(PRIMEVUL_JOERN_HANDOFF_PACKAGE)" \
	  --package-only \
	  verify

check-primevul-joern-handoff-destination:
	python3 scripts/build_handoff.py \
	  --root "$(PRIMEVUL_JOERN_HANDOFF_ROOT)" \
	  --manifest "$(PRIMEVUL_JOERN_HANDOFF_MANIFEST)" \
	  --package "$(PRIMEVUL_JOERN_HANDOFF_PACKAGE)" \
	  verify


primevul-parse-method-full-baseline:
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parse_method_full_baseline_work --chunk-size "$(JOERN_PARSE_FULL_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --all-parser-ready-views --exhaustive-non-hard-frontends --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'

check-primevul-parse-method-full-baseline:
	rm -rf "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE).check"
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE).check" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parse_method_full_baseline_check_work --chunk-size "$(JOERN_PARSE_FULL_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --all-parser-ready-views --exhaustive-non-hard-frontends --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)/sample_parse_method_results.jsonl" "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE).check/sample_parse_method_results.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)/cpg_index.jsonl" "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE).check/cpg_index.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)/summary.json" "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE).check/summary.json"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)/_COMPLETE.json" "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE).check"
	@echo "PrimeVul full exhaustive baseline parse/METHOD determinism: PASS"

primevul-discover-parser-compatibility-full:
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/discover_parser_compatibility.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --baseline-results-dir "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --policy "$(PARSER_COMPATIBILITY_DISCOVERY_POLICY)" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL)" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parser_compatibility_full_work --probe-chunk-size "$(JOERN_PARSE_FULL_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'

check-primevul-discover-parser-compatibility-full:
	rm -rf "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL).check"
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/discover_parser_compatibility.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --baseline-results-dir "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --policy "$(PARSER_COMPATIBILITY_DISCOVERY_POLICY)" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL).check" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parser_compatibility_full_check_work --probe-chunk-size "$(JOERN_PARSE_FULL_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'
	cmp "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL)/view_constraints.jsonl" "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL).check/view_constraints.jsonl"
	cmp "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL)/definitions.json" "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL).check/definitions.json"
	cmp "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL)/summary.json" "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL).check/summary.json"
	cmp "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL)/_COMPLETE.json" "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL).check"
	@echo "PrimeVul full parser compatibility discovery determinism: PASS"

primevul-prepare-parse-method-full-delta-compatibility:
	python3 pipeline/joern/derive_parser_input_updates.py --base-parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --parser-compatibility "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL)" --output-dir "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY)"
	python3 pipeline/joern/plan_parse_method_delta.py --baseline-results "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --baseline-parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --parser-input-updates "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY)" --output-dir "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)"

check-primevul-prepare-parse-method-full-delta-compatibility:
	rm -rf "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY).check" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY).check"
	python3 pipeline/joern/derive_parser_input_updates.py --base-parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --parser-compatibility "$(PRIMEVUL_PARSER_COMPATIBILITY_FULL)" --output-dir "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY).check"
	cmp "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY)/parser_input_updates.jsonl" "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY).check/parser_input_updates.jsonl"
	cmp "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY)/summary.json" "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY).check/summary.json"
	cmp "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY)/_COMPLETE.json" "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY).check/_COMPLETE.json"
	python3 pipeline/joern/plan_parse_method_delta.py --baseline-results "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --baseline-parser-inputs "$(PRIMEVUL_PARSER_INPUTS_BASE)" --parser-input-updates "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY)" --output-dir "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY).check"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)/view_ids.txt" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY).check/view_ids.txt"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)/delta_plan.jsonl" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY).check/delta_plan.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)/parser_input_views.jsonl" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY).check/parser_input_views.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)/summary.json" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY).check/summary.json"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)/_COMPLETE.json" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY).check" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY).check"
	@echo "PrimeVul full compatibility update + delta-plan determinism: PASS"

primevul-parse-method-full-delta-compatibility:
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parse_method_full_delta_compatibility_work --chunk-size "$(JOERN_PARSE_FULL_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)/view_ids.txt" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'

check-primevul-parse-method-full-delta-compatibility:
	rm -rf "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY).check"
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY).check" --scratch-root $(JOERN_SCRATCH_ROOT)/primevul_parse_method_full_delta_compatibility_check_work --chunk-size "$(JOERN_PARSE_FULL_CHUNK_SIZE)" --workers "$(JOERN_PARSE_WORKERS)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_PLAN_COMPATIBILITY)/view_ids.txt" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)/sample_parse_method_results.jsonl" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY).check/sample_parse_method_results.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)/cpg_index.jsonl" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY).check/cpg_index.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)/summary.json" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY).check/summary.json"
	cmp "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)/_COMPLETE.json" "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY).check"
	@echo "PrimeVul full compatibility METHOD delta determinism: PASS"

primevul-finalize-method-results-full:
	python3 pipeline/joern/finalize_method_results.py --baseline-results "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --delta-results "compatibility_delta=$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)" --output-dir "$(PRIMEVUL_METHOD_RESULTS_FULL)"

check-primevul-finalize-method-results-full:
	rm -rf "$(PRIMEVUL_METHOD_RESULTS_FULL).check"
	python3 pipeline/joern/finalize_method_results.py --baseline-results "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --delta-results "compatibility_delta=$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)" --output-dir "$(PRIMEVUL_METHOD_RESULTS_FULL).check"
	cmp "$(PRIMEVUL_METHOD_RESULTS_FULL)/sample_parse_method_results.jsonl" "$(PRIMEVUL_METHOD_RESULTS_FULL).check/sample_parse_method_results.jsonl"
	cmp "$(PRIMEVUL_METHOD_RESULTS_FULL)/summary.json" "$(PRIMEVUL_METHOD_RESULTS_FULL).check/summary.json"
	cmp "$(PRIMEVUL_METHOD_RESULTS_FULL)/_COMPLETE.json" "$(PRIMEVUL_METHOD_RESULTS_FULL).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_METHOD_RESULTS_FULL).check"
	@echo "PrimeVul finalized full METHOD results determinism: PASS"


primevul-build-statement-extraction-plan:
	python3 pipeline/statement_extract/build_extraction_plan.py --source-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --method-results "$(PRIMEVUL_METHOD_RESULTS_FULL)/sample_parse_method_results.jsonl" --parser-inputs-base "$(PRIMEVUL_PARSER_INPUTS_BASE)/parser_input_views.jsonl" --parser-input-updates "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY)/parser_input_updates.jsonl" --output-dir "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN)"

check-primevul-build-statement-extraction-plan:
	rm -rf "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN).check"
	python3 pipeline/statement_extract/build_extraction_plan.py --source-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --method-results "$(PRIMEVUL_METHOD_RESULTS_FULL)/sample_parse_method_results.jsonl" --parser-inputs-base "$(PRIMEVUL_PARSER_INPUTS_BASE)/parser_input_views.jsonl" --parser-input-updates "$(PRIMEVUL_PARSER_INPUT_UPDATES_FULL_COMPATIBILITY)/parser_input_updates.jsonl" --output-dir "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN).check"
	cmp "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN)/eligible_samples.jsonl" "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN).check/eligible_samples.jsonl"
	cmp "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN)/exclusions.jsonl" "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN).check/exclusions.jsonl"
	cmp "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN)/summary.json" "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN).check/summary.json"
	cmp "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN)/_COMPLETE.json" "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN).check"
	@echo "PrimeVul statement extraction plan determinism: PASS"

primevul-extract-statement-representative:
	bash -c 'set -euo pipefail; if [[ -f config/toolchain.env ]]; then source config/toolchain.env; fi; : "$${JOERN_HOME:?JOERN_HOME is required}"; : "$${JOERN_SCRIPT_JVM_ARGS:?JOERN_SCRIPT_JVM_ARGS is required}"; python3 pipeline/statement_extract/run_statement_extraction.py --eligible-samples "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN)/eligible_samples.jsonl" --baseline-artifact "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --compatibility-delta-artifact "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --joern-home "$$JOERN_HOME" --probe-script pipeline/statement_extract/probe_statement_repr.sc --output-dir "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE)" --scratch-root "$(JOERN_SCRATCH_ROOT)/primevul_statement_representative_work" --representative-per-producer "$(STATEMENT_REPRESENTATIVE_PER_PRODUCER)" --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'

check-primevul-extract-statement-representative:
	rm -rf "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE).check"
	bash -c 'set -euo pipefail; if [[ -f config/toolchain.env ]]; then source config/toolchain.env; fi; : "$${JOERN_HOME:?JOERN_HOME is required}"; : "$${JOERN_SCRIPT_JVM_ARGS:?JOERN_SCRIPT_JVM_ARGS is required}"; python3 pipeline/statement_extract/run_statement_extraction.py --eligible-samples "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN)/eligible_samples.jsonl" --baseline-artifact "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --compatibility-delta-artifact "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --joern-home "$$JOERN_HOME" --probe-script pipeline/statement_extract/probe_statement_repr.sc --output-dir "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE).check" --scratch-root "$(JOERN_SCRATCH_ROOT)/primevul_statement_representative_check_work" --representative-per-producer "$(STATEMENT_REPRESENTATIVE_PER_PRODUCER)" --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'
	cmp "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE)/results.jsonl" "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE).check/results.jsonl"
	cmp "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE)/summary.json" "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE).check/summary.json"
	cmp "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE)/_COMPLETE.json" "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE).check/_COMPLETE.json"
	diff -qr "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE)/graphs" "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE).check/graphs"
	rm -rf "$(PRIMEVUL_STATEMENT_GRAPHS_REPRESENTATIVE).check"
	@echo "PrimeVul representative statement extraction determinism: PASS"

primevul-extract-statement-full:
	bash -c 'set -euo pipefail; if [[ -f config/toolchain.env ]]; then source config/toolchain.env; fi; : "$${JOERN_HOME:?JOERN_HOME is required}"; : "$${JOERN_SCRIPT_JVM_ARGS:?JOERN_SCRIPT_JVM_ARGS is required}"; python3 pipeline/statement_extract/run_statement_extraction.py --eligible-samples "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN)/eligible_samples.jsonl" --baseline-artifact "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --compatibility-delta-artifact "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --joern-home "$$JOERN_HOME" --probe-script pipeline/statement_extract/probe_statement_repr.sc --output-dir "$(PRIMEVUL_STATEMENT_GRAPHS_FULL)" --scratch-root "$(JOERN_SCRATCH_ROOT)/primevul_statement_full_work" --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'

check-primevul-extract-statement-full:
	rm -rf "$(PRIMEVUL_STATEMENT_GRAPHS_FULL).check"
	bash -c 'set -euo pipefail; if [[ -f config/toolchain.env ]]; then source config/toolchain.env; fi; : "$${JOERN_HOME:?JOERN_HOME is required}"; : "$${JOERN_SCRIPT_JVM_ARGS:?JOERN_SCRIPT_JVM_ARGS is required}"; python3 pipeline/statement_extract/run_statement_extraction.py --eligible-samples "$(PRIMEVUL_STATEMENT_EXTRACTION_PLAN)/eligible_samples.jsonl" --baseline-artifact "$(PRIMEVUL_PARSE_METHOD_FULL_BASELINE)" --compatibility-delta-artifact "$(PRIMEVUL_PARSE_METHOD_FULL_DELTA_COMPATIBILITY)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --joern-home "$$JOERN_HOME" --probe-script pipeline/statement_extract/probe_statement_repr.sc --output-dir "$(PRIMEVUL_STATEMENT_GRAPHS_FULL).check" --scratch-root "$(JOERN_SCRATCH_ROOT)/primevul_statement_full_check_work" --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'
	cmp "$(PRIMEVUL_STATEMENT_GRAPHS_FULL)/results.jsonl" "$(PRIMEVUL_STATEMENT_GRAPHS_FULL).check/results.jsonl"
	cmp "$(PRIMEVUL_STATEMENT_GRAPHS_FULL)/summary.json" "$(PRIMEVUL_STATEMENT_GRAPHS_FULL).check/summary.json"
	cmp "$(PRIMEVUL_STATEMENT_GRAPHS_FULL)/_COMPLETE.json" "$(PRIMEVUL_STATEMENT_GRAPHS_FULL).check/_COMPLETE.json"
	diff -qr "$(PRIMEVUL_STATEMENT_GRAPHS_FULL)/graphs" "$(PRIMEVUL_STATEMENT_GRAPHS_FULL).check/graphs"
	rm -rf "$(PRIMEVUL_STATEMENT_GRAPHS_FULL).check"
	@echo "PrimeVul full statement extraction determinism: PASS"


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

primevul-macro:
	$(MAKE) primevul-ingest
	$(MAKE) primevul-macro-extract
	$(MAKE) primevul-macro-audit
	$(MAKE) primevul-macro-target-audit
	$(MAKE) primevul-macro-local-sufficiency
	$(MAKE) primevul-macro-target-presence
	$(MAKE) primevul-macro-environment-audit
	$(MAKE) primevul-macro-view-sat-select

check-primevul-macro:
	$(MAKE) check-primevul-ingest
	$(MAKE) check-primevul-macro-extract
	$(MAKE) check-primevul-macro-audit
	$(MAKE) check-primevul-macro-target-audit
	$(MAKE) check-primevul-macro-local-sufficiency
	$(MAKE) check-primevul-macro-target-presence
	$(MAKE) check-primevul-macro-environment-audit
	$(MAKE) check-primevul-macro-view-sat-select

clean:
	rm -rf artifacts/*
	touch artifacts/.gitkeep
