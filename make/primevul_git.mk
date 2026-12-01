PRIMEVUL_ARTIFACT_ROOT ?= $(DATA_ROOT)/artifacts/primevul
PRIMEVUL_AUDIT_ROOT ?= $(DATA_ROOT)/audit

PRIMEVUL_GIT_SOURCE_CONTEXT_ROWS ?= $(PRIMEVUL_SOURCE_CONTEXT)/primevul_sample_source_context.jsonl
PRIMEVUL_GIT_SOURCE_UNITS_ROWS ?= $(PRIMEVUL_SOURCE_CONTEXT)/primevul_source_units.jsonl
PRIMEVUL_GIT_REVISION_METADATA_ROWS ?= $(PRIMEVUL_REVISION_METADATA)/primevul_revision_metadata.jsonl

PRIMEVUL_GIT_PLAN ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_acquisition_plan_current
PRIMEVUL_GIT_OBJECT_STORE_ROOT ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_object_store
PRIMEVUL_GIT_OBJECT_STORE_COVERAGE ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_object_store_coverage
PRIMEVUL_GIT_SOURCE_REVISION_DIRECT ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_source_revision_direct
PRIMEVUL_GIT_HISTORY_PLAN ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_repository_history_plan
PRIMEVUL_GIT_HISTORY_OBJECT_STORE_ROOT ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_history_object_store
PRIMEVUL_GIT_HISTORY_COVERAGE ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_repository_history_coverage
PRIMEVUL_GIT_SOURCE_REVISION_HISTORY ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_source_revision_history
PRIMEVUL_GIT_AUTHORITATIVE_SAMPLE_CORPUS ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_authoritative_sample_corpus

PRIMEVUL_GIT_REF_NAMESPACE ?= primevul
PRIMEVUL_GIT_ACQUISITION_SHARD_COUNT ?= 8
PRIMEVUL_GIT_ACQUISITION_WORKERS ?= 4
PRIMEVUL_GIT_ACQUISITION_TIMEOUT_SECONDS ?= 120
PRIMEVUL_GIT_ACQUISITION_BATCH_SIZE ?= 16
PRIMEVUL_GIT_COVERAGE_TIMEOUT_SECONDS ?= 10
PRIMEVUL_GIT_DIRECT_SHARD_COUNT ?= 8
PRIMEVUL_GIT_DIRECT_TIMEOUT_SECONDS ?= 30
PRIMEVUL_GIT_HISTORY_TIMEOUT_SECONDS ?= 300
PRIMEVUL_GIT_HISTORY_WORKERS ?= 4
PRIMEVUL_GIT_HISTORY_TARGETED_FALLBACKS ?= manifests/project_context/git_history_targeted_fallbacks.json
PRIMEVUL_GIT_HISTORY_MIN_FREE_GB ?= 30
PRIMEVUL_GIT_HISTORY_ALLOW_ADVERTISED_FALLBACK ?= 0
PRIMEVUL_GIT_HISTORY_COVERAGE_TIMEOUT_SECONDS ?= 600
PRIMEVUL_GIT_HISTORY_COVERAGE_WORKERS ?= 4
PRIMEVUL_GIT_HISTORY_RESOLUTION_TIMEOUT_SECONDS ?= 30
PRIMEVUL_GIT_HISTORY_RESOLUTION_WORKERS ?= 4
PRIMEVUL_GIT_HISTORY_MAX_COMMITS_PER_PATH ?= 0

.PHONY: \
	primevul-git-plan \
	primevul-git-acquire \
	primevul-git-object-store-coverage \
	primevul-git-source-revision-direct \
	primevul-git-history-plan \
	primevul-git-history-acquire \
	primevul-git-history-coverage \
	primevul-git-history-resolve \
	primevul-git-authoritative-sample-corpus \
	primevul-git-exact primevul-git-history primevul-git

# Stage 1: deterministic event-commit acquisition plan.
primevul-git-plan:
	@set -euo pipefail; \
	if [[ -e "$(PRIMEVUL_GIT_PLAN)" && ! -f "$(PRIMEVUL_GIT_PLAN)/_COMPLETE.json" ]]; then \
		echo "partial immutable artifact exists: $(PRIMEVUL_GIT_PLAN)" >&2; exit 2; \
	fi; \
	if [[ ! -f "$(PRIMEVUL_GIT_PLAN)/_COMPLETE.json" ]]; then \
		mkdir -p "$(PRIMEVUL_ARTIFACT_ROOT)"; \
		python3 pipeline/project_context/build_git_acquisition_plan.py \
			--source-context "$(PRIMEVUL_GIT_SOURCE_CONTEXT_ROWS)" \
			--revision-metadata "$(PRIMEVUL_GIT_REVISION_METADATA_ROWS)" \
			--output-dir "$(PRIMEVUL_GIT_PLAN)"; \
	fi

# Stage 2: operational exact-event commit acquisition. Network is allowed.
primevul-git-acquire:
	@set -euo pipefail; \
	mkdir -p "$(PRIMEVUL_ARTIFACT_ROOT)" "$(PRIMEVUL_GIT_OBJECT_STORE_ROOT)" "$(PRIMEVUL_AUDIT_ROOT)"; \
	work="$$(mktemp -d "$(PRIMEVUL_AUDIT_ROOT)/.git-acquire.XXXXXX")"; \
	trap 'rm -rf "$$work"' EXIT; \
	python3 pipeline/project_context/run_git_acquisition_shards.py \
		--plan "$(PRIMEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
		--cache-root "$(PRIMEVUL_GIT_OBJECT_STORE_ROOT)" \
		--scratch-root "$$work" \
		--shard-count "$(PRIMEVUL_GIT_ACQUISITION_SHARD_COUNT)" \
		--workers "$(PRIMEVUL_GIT_ACQUISITION_WORKERS)" \
		--timeout-seconds "$(PRIMEVUL_GIT_ACQUISITION_TIMEOUT_SECONDS)" \
		--batch-size "$(PRIMEVUL_GIT_ACQUISITION_BATCH_SIZE)" \
		--label "PrimeVul" \
		--ref-namespace "$(PRIMEVUL_GIT_REF_NAMESPACE)"

# Stage 3: normalized read-only event-object boundary.
primevul-git-object-store-coverage:
	@set -euo pipefail; \
	if [[ -e "$(PRIMEVUL_GIT_OBJECT_STORE_COVERAGE)" && ! -f "$(PRIMEVUL_GIT_OBJECT_STORE_COVERAGE)/_COMPLETE.json" ]]; then \
		echo "partial immutable artifact exists: $(PRIMEVUL_GIT_OBJECT_STORE_COVERAGE)" >&2; exit 2; \
	fi; \
	if [[ -f "$(PRIMEVUL_GIT_OBJECT_STORE_COVERAGE)/_COMPLETE.json" ]]; then \
		PYTHONDONTWRITEBYTECODE=1 python3 -B pipeline/project_context/audit_git_object_store_coverage.py \
			--check-existing \
			--require-all-available \
			--output-dir "$(PRIMEVUL_GIT_OBJECT_STORE_COVERAGE)" \
			--plan "$(PRIMEVUL_GIT_PLAN)/git_acquisition_plan.jsonl"; \
		exit 0; \
	fi; \
	if [[ ! -f "$(PRIMEVUL_GIT_OBJECT_STORE_COVERAGE)/_COMPLETE.json" ]]; then \
		python3 pipeline/project_context/audit_git_object_store_coverage.py \
			--plan "$(PRIMEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
			--cache-root "$(PRIMEVUL_GIT_OBJECT_STORE_ROOT)" \
			--output-dir "$(PRIMEVUL_GIT_OBJECT_STORE_COVERAGE)" \
			--timeout-seconds "$(PRIMEVUL_GIT_COVERAGE_TIMEOUT_SECONDS)" \
			--ref-namespace "$(PRIMEVUL_GIT_REF_NAMESPACE)" \
			--require-all-available; \
	fi

# Stage 4: exact source-revision resolution at the event commit only.
primevul-git-source-revision-direct:
	@set -euo pipefail; \
	if [[ -e "$(PRIMEVUL_GIT_SOURCE_REVISION_DIRECT)" && ! -f "$(PRIMEVUL_GIT_SOURCE_REVISION_DIRECT)/_COMPLETE.json" ]]; then \
		echo "partial immutable artifact exists: $(PRIMEVUL_GIT_SOURCE_REVISION_DIRECT)" >&2; exit 2; \
	fi; \
	if [[ ! -f "$(PRIMEVUL_GIT_SOURCE_REVISION_DIRECT)/_COMPLETE.json" ]]; then \
		mkdir -p "$(PRIMEVUL_AUDIT_ROOT)"; \
		work="$$(mktemp -d "$(PRIMEVUL_AUDIT_ROOT)/.git-direct-resolution.XXXXXX")"; \
		trap 'rm -rf "$$work"' EXIT; \
		set --; i=0; \
		while [[ $$i -lt "$(PRIMEVUL_GIT_DIRECT_SHARD_COUNT)" ]]; do \
			python3 pipeline/project_context/resolve_git_source_revision.py \
				--coverage "$(PRIMEVUL_GIT_OBJECT_STORE_COVERAGE)/git_object_store_coverage.jsonl" \
				--plan "$(PRIMEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
				--source-context "$(PRIMEVUL_GIT_SOURCE_CONTEXT_ROWS)" \
				--source-units "$(PRIMEVUL_GIT_SOURCE_UNITS_ROWS)" \
				--cache-root "$(PRIMEVUL_GIT_OBJECT_STORE_ROOT)" \
				--output-dir "$$work/shard-$$i" \
				--timeout-seconds "$(PRIMEVUL_GIT_DIRECT_TIMEOUT_SECONDS)" \
				--shard-index "$$i" \
				--shard-count "$(PRIMEVUL_GIT_DIRECT_SHARD_COUNT)"; \
			set -- "$$@" --shard-dir "$$work/shard-$$i"; \
			i=$$((i + 1)); \
		done; \
		python3 pipeline/project_context/merge_git_source_revision_shards.py \
			"$$@" --output-dir "$(PRIMEVUL_GIT_SOURCE_REVISION_DIRECT)"; \
	fi

# Stage 5: history demand from direct history_required rows only.
primevul-git-history-plan:
	@set -euo pipefail; \
	if [[ -e "$(PRIMEVUL_GIT_HISTORY_PLAN)" && ! -f "$(PRIMEVUL_GIT_HISTORY_PLAN)/_COMPLETE.json" ]]; then \
		echo "partial immutable artifact exists: $(PRIMEVUL_GIT_HISTORY_PLAN)" >&2; exit 2; \
	fi; \
	if [[ ! -f "$(PRIMEVUL_GIT_HISTORY_PLAN)/_COMPLETE.json" ]]; then \
		python3 pipeline/project_context/build_git_repository_history_plan.py \
			--acquisition-plan "$(PRIMEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
			--direct-resolution "$(PRIMEVUL_GIT_SOURCE_REVISION_DIRECT)/sample_git_source_revision_resolution.jsonl" \
			--output-dir "$(PRIMEVUL_GIT_HISTORY_PLAN)"; \
	fi

# Stage 6: operational demanded repository-history acquisition. Network allowed.
primevul-git-history-acquire:
	@set -euo pipefail; \
	mkdir -p "$(PRIMEVUL_GIT_HISTORY_OBJECT_STORE_ROOT)" "$(PRIMEVUL_AUDIT_ROOT)"; \
	work="$$(mktemp -d "$(PRIMEVUL_AUDIT_ROOT)/.git-history-acquire.XXXXXX")"; \
	trap 'rm -rf "$$work"' EXIT; \
	fallback_arg=(); \
	if [[ "$(PRIMEVUL_GIT_HISTORY_ALLOW_ADVERTISED_FALLBACK)" == "1" ]]; then \
		fallback_arg+=(--allow-advertised-fallback); \
	fi; \
	python3 pipeline/project_context/acquire_git_repository_history.py \
		--plan "$(PRIMEVUL_GIT_HISTORY_PLAN)/git_repository_history_plan.jsonl" \
		--cache-root "$(PRIMEVUL_GIT_HISTORY_OBJECT_STORE_ROOT)" \
		--output-dir "$$work/acquisition" \
		--timeout-seconds "$(PRIMEVUL_GIT_HISTORY_TIMEOUT_SECONDS)" \
		--workers "$(PRIMEVUL_GIT_HISTORY_WORKERS)" \
		--targeted-fallback-manifest "$(PRIMEVUL_GIT_HISTORY_TARGETED_FALLBACKS)" \
		--min-free-gb "$(PRIMEVUL_GIT_HISTORY_MIN_FREE_GB)" \
		"$${fallback_arg[@]}"

# Stage 7: normalized read-only repository-history boundary.
primevul-git-history-coverage:
	@set -euo pipefail; \
	if [[ -e "$(PRIMEVUL_GIT_HISTORY_COVERAGE)" && ! -f "$(PRIMEVUL_GIT_HISTORY_COVERAGE)/_COMPLETE.json" ]]; then \
		echo "partial immutable artifact exists: $(PRIMEVUL_GIT_HISTORY_COVERAGE)" >&2; exit 2; \
	fi; \
	if [[ ! -f "$(PRIMEVUL_GIT_HISTORY_COVERAGE)/_COMPLETE.json" ]]; then \
		python3 pipeline/project_context/audit_git_repository_history_coverage.py \
			--plan "$(PRIMEVUL_GIT_HISTORY_PLAN)/git_repository_history_plan.jsonl" \
			--cache-root "$(PRIMEVUL_GIT_HISTORY_OBJECT_STORE_ROOT)" \
			--output-dir "$(PRIMEVUL_GIT_HISTORY_COVERAGE)" \
			--timeout-seconds "$(PRIMEVUL_GIT_HISTORY_COVERAGE_TIMEOUT_SECONDS)" \
			--workers "$(PRIMEVUL_GIT_HISTORY_COVERAGE_WORKERS)" \
			--require-all-available; \
	fi

# Stage 8: exact source-blob resolution from the history coverage snapshot.
primevul-git-history-resolve:
	@set -euo pipefail; \
	if [[ -e "$(PRIMEVUL_GIT_SOURCE_REVISION_HISTORY)" && ! -f "$(PRIMEVUL_GIT_SOURCE_REVISION_HISTORY)/_COMPLETE.json" ]]; then \
		echo "partial immutable artifact exists: $(PRIMEVUL_GIT_SOURCE_REVISION_HISTORY)" >&2; exit 2; \
	fi; \
	if [[ ! -f "$(PRIMEVUL_GIT_SOURCE_REVISION_HISTORY)/_COMPLETE.json" ]]; then \
		python3 pipeline/project_context/resolve_source_units_from_git_history.py \
			--history-coverage "$(PRIMEVUL_GIT_HISTORY_COVERAGE)/git_repository_history_coverage.jsonl" \
			--cache-root "$(PRIMEVUL_GIT_HISTORY_OBJECT_STORE_ROOT)" \
			--source-units "$(PRIMEVUL_GIT_SOURCE_UNITS_ROWS)" \
			--source-context "$(PRIMEVUL_GIT_SOURCE_CONTEXT_ROWS)" \
			--output-dir "$(PRIMEVUL_GIT_SOURCE_REVISION_HISTORY)" \
			--timeout-seconds "$(PRIMEVUL_GIT_HISTORY_RESOLUTION_TIMEOUT_SECONDS)" \
			--workers "$(PRIMEVUL_GIT_HISTORY_RESOLUTION_WORKERS)" \
			--max-commits-per-path "$(PRIMEVUL_GIT_HISTORY_MAX_COMMITS_PER_PATH)"; \
	fi

# Stage 9: immutable sample-level union of direct and history revision authority.
primevul-git-authoritative-sample-corpus:
	@set -euo pipefail; \
	if [[ -e "$(PRIMEVUL_GIT_AUTHORITATIVE_SAMPLE_CORPUS)" && ! -f "$(PRIMEVUL_GIT_AUTHORITATIVE_SAMPLE_CORPUS)/_COMPLETE.json" ]]; then \
		echo "partial immutable artifact exists: $(PRIMEVUL_GIT_AUTHORITATIVE_SAMPLE_CORPUS)" >&2; exit 2; \
	fi; \
	if [[ ! -f "$(PRIMEVUL_GIT_AUTHORITATIVE_SAMPLE_CORPUS)/_COMPLETE.json" ]]; then \
		python3 pipeline/project_context/build_git_authoritative_sample_corpus.py \
			--direct-resolution "$(PRIMEVUL_GIT_SOURCE_REVISION_DIRECT)/sample_git_source_revision_resolution.jsonl" \
			--history-resolution "$(PRIMEVUL_GIT_SOURCE_REVISION_HISTORY)/source_unit_git_history_resolution.jsonl" \
			--source-context "$(PRIMEVUL_GIT_SOURCE_CONTEXT_ROWS)" \
			--output-dir "$(PRIMEVUL_GIT_AUTHORITATIVE_SAMPLE_CORPUS)"; \
	fi

# Explicit orchestration. Stage targets themselves have no upstream Make deps.
primevul-git-exact:
	$(MAKE) primevul-git-plan
	$(MAKE) primevul-git-acquire
	$(MAKE) primevul-git-object-store-coverage
	$(MAKE) primevul-git-source-revision-direct
	$(MAKE) primevul-git-history-plan

primevul-git-history:
	$(MAKE) primevul-git-history-acquire
	$(MAKE) primevul-git-history-coverage
	$(MAKE) primevul-git-history-resolve

primevul-git:
	$(MAKE) primevul-git-exact
	$(MAKE) primevul-git-history
	$(MAKE) primevul-git-authoritative-sample-corpus
