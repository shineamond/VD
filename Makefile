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
PRIMEVUL_PARSER_INPUTS ?= $(DATA_ROOT)/processed/primevul/parser_inputs
PRIMEVUL_METHOD_EVIDENCE ?= $(DATA_ROOT)/processed/primevul/method_recovery_evidence
PRIMEVUL_PARSE_METHOD_SHARD_SELECTION ?= $(DATA_ROOT)/processed/primevul/parse_method_shard_selection
PRIMEVUL_PARSE_METHOD_SHARD_VIEWS := $(PRIMEVUL_PARSE_METHOD_SHARD_SELECTION)/view_ids.txt
PARSER_COMPATIBILITY_DEFINES := manifests/joern/parser_compatibility_defines.json
JOERN_PARSE_CHUNK_SIZE ?= 64
PRIMEVUL_PARSE_METHOD_SHARD ?= $(DATA_ROOT)/processed/primevul/parse_method_shard

.PHONY: check unit smoke golden determinism probe statement-golden statement-determinism update-statement-golden \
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
	primevul-parser-inputs check-primevul-parser-inputs \
	primevul-method-evidence-audit check-primevul-method-evidence-audit \
	primevul-parse-method-shard-views check-primevul-parse-method-shard-views \
	primevul-parse-method-shard check-primevul-parse-method-shard \
	primevul-ingest check-primevul-ingest primevul-macro \
	check-primevul-macro all clean

check:
	tests/joern/scripts/check_environment.sh

unit:
	python3 -m unittest discover -s tests/joern/scripts -p 'test_*.py'
	python3 -m unittest discover -s tests/adapter -p 'test_*.py'
	python3 -m unittest discover -s tests/source -p 'test_*.py'
	python3 -m unittest discover -s tests/macro -p 'test_*.py'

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


primevul-parser-inputs:
	python3 pipeline/joern/prepare_parser_inputs.py --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --output-dir "$(PRIMEVUL_PARSER_INPUTS)" --parser-define-profile "$(PARSER_COMPATIBILITY_DEFINES)"

check-primevul-parser-inputs:
	python3 pipeline/joern/prepare_parser_inputs.py --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --output-dir "$(PRIMEVUL_PARSER_INPUTS)" --parser-define-profile "$(PARSER_COMPATIBILITY_DEFINES)" --check
	@echo "PrimeVul parser-input manifest determinism: PASS"

primevul-method-evidence-audit:
	python3 pipeline/joern/audit_method_evidence.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --output-dir "$(PRIMEVUL_METHOD_EVIDENCE)"

check-primevul-method-evidence-audit:
	rm -rf "$(PRIMEVUL_METHOD_EVIDENCE).check"
	python3 pipeline/joern/audit_method_evidence.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --output-dir "$(PRIMEVUL_METHOD_EVIDENCE).check"
	cmp "$(PRIMEVUL_METHOD_EVIDENCE)/sample_method_evidence.jsonl" "$(PRIMEVUL_METHOD_EVIDENCE).check/sample_method_evidence.jsonl"
	cmp "$(PRIMEVUL_METHOD_EVIDENCE)/summary.json" "$(PRIMEVUL_METHOD_EVIDENCE).check/summary.json"
	cmp "$(PRIMEVUL_METHOD_EVIDENCE)/_COMPLETE.json" "$(PRIMEVUL_METHOD_EVIDENCE).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_METHOD_EVIDENCE).check"
	@echo "PrimeVul METHOD evidence audit determinism: PASS"

primevul-parse-method-shard-views:
	python3 pipeline/joern/select_parse_method_shard.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS)" --output-dir "$(PRIMEVUL_PARSE_METHOD_SHARD_SELECTION)"

check-primevul-parse-method-shard-views:
	python3 pipeline/joern/select_parse_method_shard.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS)" --output-dir "$(PRIMEVUL_PARSE_METHOD_SHARD_SELECTION)" --check
	@echo "PrimeVul parse/METHOD shard selection determinism: PASS"

primevul-parse-method-shard:
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_SHARD)" --scratch-root artifacts/primevul_parse_method_shard_work --chunk-size "$(JOERN_PARSE_CHUNK_SIZE)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_SHARD_VIEWS)" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'

check-primevul-parse-method-shard:
	rm -rf "$(PRIMEVUL_PARSE_METHOD_SHARD).check"
	bash -c 'set -euo pipefail; source config/toolchain.env; python3 pipeline/joern/run_parse_method.py --parser-inputs "$(PRIMEVUL_PARSER_INPUTS)" --materialized-dir "$(PRIMEVUL_MACRO_MATERIALIZED_H4_A1)" --sample-context "$(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl" --joern-home "$$JOERN_HOME" --inventory-script pipeline/joern/inventory_methods.sc --output-dir "$(PRIMEVUL_PARSE_METHOD_SHARD).check" --scratch-root artifacts/primevul_parse_method_shard_check_work --chunk-size "$(JOERN_PARSE_CHUNK_SIZE)" --view-id-file "$(PRIMEVUL_PARSE_METHOD_SHARD_VIEWS)" --parse-jvm-arg=$$JOERN_PARSE_JVM_ARGS --script-jvm-arg=$$JOERN_SCRIPT_JVM_ARGS'
	cmp "$(PRIMEVUL_PARSE_METHOD_SHARD)/sample_parse_method_results.jsonl" "$(PRIMEVUL_PARSE_METHOD_SHARD).check/sample_parse_method_results.jsonl"
	cmp "$(PRIMEVUL_PARSE_METHOD_SHARD)/summary.json" "$(PRIMEVUL_PARSE_METHOD_SHARD).check/summary.json"
	cmp "$(PRIMEVUL_PARSE_METHOD_SHARD)/_COMPLETE.json" "$(PRIMEVUL_PARSE_METHOD_SHARD).check/_COMPLETE.json"
	rm -rf "$(PRIMEVUL_PARSE_METHOD_SHARD).check"
	@echo "PrimeVul parse/METHOD representative shard determinism: PASS"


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

all:
	tests/joern/scripts/run_all.sh

clean:
	rm -rf artifacts/*
	touch artifacts/.gitkeep
