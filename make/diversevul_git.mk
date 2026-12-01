DIVERSEVUL_GIT_ARTIFACT_ROOT ?= $(DATA_ROOT)/artifacts/diversevul
DIVERSEVUL_GIT_AUDIT_ROOT ?= $(DATA_ROOT)/audit/diversevul
DIVERSEVUL_GIT_PLAN ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_acquisition_plan_current

DIVERSEVUL_GIT_OBJECT_STORE_ROOT ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_object_store
DIVERSEVUL_GIT_SEED ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_object_store_seed_v3
DIVERSEVUL_GIT_SEED_SOURCE_COVERAGE ?= $(DATA_ROOT)/artifacts/primevul/git_object_store_coverage_current
DIVERSEVUL_GIT_SEED_SOURCE_CACHE_ROOT ?= $(DATA_ROOT)/artifacts/primevul/git_object_store
DIVERSEVUL_GIT_SEED_SOURCE_ARGS ?= --source primevul "$(DIVERSEVUL_GIT_SEED_SOURCE_COVERAGE)" "$(DIVERSEVUL_GIT_SEED_SOURCE_CACHE_ROOT)"

DIVERSEVUL_GIT_ACQUISITION ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_commit_acquisition_current
DIVERSEVUL_GIT_REF_NAMESPACE ?= primevul
DIVERSEVUL_GIT_ACQUISITION_SHARD_COUNT ?= 8
DIVERSEVUL_GIT_ACQUISITION_WORKERS ?= 4
DIVERSEVUL_GIT_ACQUISITION_TIMEOUT_SECONDS ?= 120
DIVERSEVUL_GIT_ACQUISITION_BATCH_SIZE ?= 16
DIVERSEVUL_GIT_MIN_FREE_GB ?= 30

DIVERSEVUL_GIT_FAILURE_CLASSIFICATION ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_acquisition_failure_classification_current
DIVERSEVUL_GIT_REMEDIATION ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_acquisition_remediation_current
DIVERSEVUL_GIT_REMEDIATION_CANDIDATES ?= manifests/project_context/diversevul_git_remediation_candidates.json
DIVERSEVUL_GIT_REMEDIATION_TIMEOUT_SECONDS ?= 120
DIVERSEVUL_GIT_REMEDIATION_BATCH_SIZE ?= 16
DIVERSEVUL_GIT_REMEDIATION_ARCHIVE_WAIT_SECONDS ?= 900
DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_object_store_coverage_current
DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE_TIMEOUT_SECONDS ?= 10
DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_source_identity_direct_current
DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT_TIMEOUT_SECONDS ?= 60
DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT_WORKERS ?= 8
DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT_BLOB_CACHE_BYTES ?= 134217728
DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT_PLAN_CHUNK_SIZE ?= 16
DIVERSEVUL_GIT_PARENT_PLAN ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_parent_revision_plan_current
DIVERSEVUL_GIT_PARENT_PLAN_TIMEOUT_SECONDS ?= 10
DIVERSEVUL_GIT_PARENT_MATERIALIZATION ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_parent_materialization_current
DIVERSEVUL_GIT_PARENT_MATERIALIZATION_CANDIDATES ?= manifests/project_context/diversevul_parent_isolated_remediation_candidates.json
DIVERSEVUL_GIT_PARENT_MATERIALIZATION_TIMEOUT_SECONDS ?= 120
DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_parent_object_store_coverage_current
DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE_TIMEOUT_SECONDS ?= 10
DIVERSEVUL_GIT_PARENT_BLOB_COVERAGE ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_parent_blob_coverage_v2
DIVERSEVUL_GIT_PARENT_BLOB_COVERAGE_TIMEOUT_SECONDS ?= 30
DIVERSEVUL_GIT_PARENT_BLOB_COVERAGE_WORKERS ?= 8
DIVERSEVUL_GIT_PARENT_BLOB_COVERAGE_MAX_CACHED_OIDS ?= 300000
DIVERSEVUL_GIT_SOURCE_IDENTITY_PARENT ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_source_identity_parent_current
DIVERSEVUL_GIT_SOURCE_IDENTITY_PARENT_TIMEOUT_SECONDS ?= 60
DIVERSEVUL_GIT_SOURCE_IDENTITY_PARENT_WORKERS ?= 8
DIVERSEVUL_GIT_SOURCE_IDENTITY_PARENT_BLOB_CACHE_BYTES ?= 134217728
DIVERSEVUL_GIT_SOURCE_IDENTITY_PARENT_PLAN_CHUNK_SIZE ?= 16

DIVERSEVUL_GIT_PARENT_BLOB_GATE ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_parent_blob_gate_current
DIVERSEVUL_GIT_PARENT_SOURCE_LOCATIONS ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_parent_source_locations_current
DIVERSEVUL_GIT_PARENT_GATE_ALLOW_NETWORK_AND_WRITE ?= 0
DIVERSEVUL_GIT_PARENT_GATE_MIN_FREE_GIB ?= 20
DIVERSEVUL_GIT_PARENT_GATE_MAX_BLOB_MIB ?= 16
DIVERSEVUL_GIT_PARENT_GATE_TIMEOUT_SECONDS ?= 45
DIVERSEVUL_GIT_PARENT_GATE_MAX_ATTEMPTS_THIS_RUN ?= 0
DIVERSEVUL_GIT_PARENT_GATE_MIRROR_HINTS ?= manifests/project_context/diversevul_final_parent_blob_mirror_candidates.json
DIVERSEVUL_GIT_SOURCE_LOCATIONS_MERGED ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_source_locations_merged_current

.PHONY: \
	diversevul-git-plan \
	diversevul-git-seed-cache \
	diversevul-git-acquire \
	diversevul-git-failure-classification \
	diversevul-git-remediation \
	diversevul-git-object-store-coverage \
	diversevul-git-source-identity-direct \
	diversevul-git-parent-plan \
	diversevul-git-parent-materialize \
	diversevul-git-parent-object-store-coverage \
	diversevul-git-parent-blob-gate \
	diversevul-git-parent-source-locations \
	diversevul-git-source-locations-merge \
	diversevul-git-exact \
	diversevul-git-parent \
	diversevul-git

# Stage 1: deterministic event-commit acquisition plan.
diversevul-git-plan:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_PLAN)" && ! -f "$(DIVERSEVUL_GIT_PLAN)/_COMPLETE.json" ]]; then \
		echo "partial Git-plan artifact exists: $(DIVERSEVUL_GIT_PLAN)" >&2; exit 2; \
	fi; \
	if [[ ! -f "$(DIVERSEVUL_GIT_PLAN)/_COMPLETE.json" ]]; then \
		mkdir -p "$(DIVERSEVUL_GIT_ARTIFACT_ROOT)"; \
		python3 pipeline/project_context/build_diversevul_git_acquisition_plan.py \
			--canonical-root "$(DIVERSEVUL_CANONICALIZED)" \
			--raw-dir "$(DIVERSEVUL_RAW_ROOT)" \
			--release-manifest "$(DIVERSEVUL_RELEASE_MANIFEST)" \
			--output-dir "$(DIVERSEVUL_GIT_PLAN)"; \
	fi

# Optional: seed the local object store from PrimeVul without a lasting dependency.
diversevul-git-seed-cache:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_SEED)" && ! -f "$(DIVERSEVUL_GIT_SEED)/_COMPLETE.json" ]]; then \
		echo "partial Git seed artifact exists: $(DIVERSEVUL_GIT_SEED)" >&2; exit 2; \
	fi; \
	mkdir -p "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)"; \
	if [[ -f "$(DIVERSEVUL_GIT_SEED)/_COMPLETE.json" ]]; then \
		python3 pipeline/project_context/seed_diversevul_git_object_store.py \
			--plan "$(DIVERSEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
			$(DIVERSEVUL_GIT_SEED_SOURCE_ARGS) \
			--destination-cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
			--output-dir "$(DIVERSEVUL_GIT_SEED)" --verify; \
		exit 0; \
	fi; \
	python3 pipeline/project_context/seed_diversevul_git_object_store.py \
		--plan "$(DIVERSEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
		$(DIVERSEVUL_GIT_SEED_SOURCE_ARGS) \
		--destination-cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--output-dir "$(DIVERSEVUL_GIT_SEED)"

# Stage 2: resumable event-commit acquisition with a portable attempt audit.
diversevul-git-acquire:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_ACQUISITION)" && ! -f "$(DIVERSEVUL_GIT_ACQUISITION)/_COMPLETE.json" ]]; then \
		echo "partial Git acquisition artifact exists: $(DIVERSEVUL_GIT_ACQUISITION)" >&2; exit 2; \
	fi; \
	mkdir -p "$(DIVERSEVUL_GIT_ARTIFACT_ROOT)" "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" "$(DIVERSEVUL_GIT_AUDIT_ROOT)"; \
	if [[ -f "$(DIVERSEVUL_GIT_ACQUISITION)/_COMPLETE.json" ]]; then \
		exit 0; \
	fi; \
	work="$$(mktemp -d "$(DIVERSEVUL_GIT_AUDIT_ROOT)/.git-acquire.XXXXXX")"; \
	trap 'rm -rf "$$work"' EXIT; \
	python3 pipeline/project_context/run_git_acquisition_shards.py \
		--plan "$(DIVERSEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--scratch-root "$$work" \
		--shard-count "$(DIVERSEVUL_GIT_ACQUISITION_SHARD_COUNT)" \
		--workers "$(DIVERSEVUL_GIT_ACQUISITION_WORKERS)" \
		--timeout-seconds "$(DIVERSEVUL_GIT_ACQUISITION_TIMEOUT_SECONDS)" \
		--batch-size "$(DIVERSEVUL_GIT_ACQUISITION_BATCH_SIZE)" \
		--min-free-gib "$(DIVERSEVUL_GIT_MIN_FREE_GB)" \
		--label "DiverseVul" \
		--ref-namespace "$(DIVERSEVUL_GIT_REF_NAMESPACE)"; \
	set --; i=0; \
	while [[ $$i -lt "$(DIVERSEVUL_GIT_ACQUISITION_SHARD_COUNT)" ]]; do \
		set -- "$$@" --shard-dir "$$work/shard-$$i"; \
		i=$$((i + 1)); \
	done; \
	python3 pipeline/project_context/merge_git_commit_acquisition_shards.py \
		"$$@" \
		--plan "$(DIVERSEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
		--output-dir "$$work/merged-raw"; \
	python3 pipeline/project_context/normalize_git_commit_acquisition.py \
		--input-dir "$$work/merged-raw" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--output-dir "$$work/portable"; \
	mv "$$work/portable" "$(DIVERSEVUL_GIT_ACQUISITION)"

# Stage 3: classify failed event-commit acquisitions.
diversevul-git-failure-classification:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_FAILURE_CLASSIFICATION)" && ! -f "$(DIVERSEVUL_GIT_FAILURE_CLASSIFICATION)/_COMPLETE.json" ]]; then \
		echo "partial Git failure-classification artifact exists: $(DIVERSEVUL_GIT_FAILURE_CLASSIFICATION)" >&2; exit 2; \
	fi; \
	if [[ -f "$(DIVERSEVUL_GIT_FAILURE_CLASSIFICATION)/_COMPLETE.json" ]]; then \
		exit 0; \
	fi; \
	python3 pipeline/project_context/classify_git_acquisition_failures.py \
		--input "$(DIVERSEVUL_GIT_ACQUISITION)/git_commit_acquisition.jsonl" \
		--output-dir "$(DIVERSEVUL_GIT_FAILURE_CLASSIFICATION)"

# Stage 4: remediate failures using exact commit verification.
diversevul-git-remediation:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_REMEDIATION)" && ! -f "$(DIVERSEVUL_GIT_REMEDIATION)/_COMPLETE.json" ]]; then \
		echo "partial Git remediation artifact exists: $(DIVERSEVUL_GIT_REMEDIATION)" >&2; exit 2; \
	fi; \
	if [[ -f "$(DIVERSEVUL_GIT_REMEDIATION)/_COMPLETE.json" ]]; then \
		exit 0; \
	fi; \
	python3 -c 'import shutil,sys; free=shutil.disk_usage(sys.argv[1]).free; minimum=int(sys.argv[2])*1024**3; print(f"DiverseVul Git free space before remediation: {free/1024**3:.2f} GiB"); sys.exit(0 if free>=minimum else f"free-space guard failed: {free} < {minimum}")' \
		"$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" "$(DIVERSEVUL_GIT_MIN_FREE_GB)"; \
	python3 pipeline/project_context/remediate_git_acquisition_failures.py \
		--failure-classification "$(DIVERSEVUL_GIT_FAILURE_CLASSIFICATION)/git_acquisition_failure_classification.jsonl" \
		--plan "$(DIVERSEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
		--candidate-manifest "$(DIVERSEVUL_GIT_REMEDIATION_CANDIDATES)" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--output-dir "$(DIVERSEVUL_GIT_REMEDIATION)" \
		--timeout-seconds "$(DIVERSEVUL_GIT_REMEDIATION_TIMEOUT_SECONDS)" \
		--batch-size "$(DIVERSEVUL_GIT_REMEDIATION_BATCH_SIZE)" \
		--archive-wait-seconds "$(DIVERSEVUL_GIT_REMEDIATION_ARCHIVE_WAIT_SECONDS)"

# Stage 5: read-only, offline event-commit coverage.
diversevul-git-object-store-coverage:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE)" && ! -f "$(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE)/_COMPLETE.json" ]]; then \
		echo "partial Git object-store coverage artifact exists: $(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE)" >&2; exit 2; \
	fi; \
	if [[ -f "$(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE)/_COMPLETE.json" ]]; then \
		PYTHONDONTWRITEBYTECODE=1 python3 -B pipeline/project_context/audit_git_object_store_coverage.py \
			--check-existing \
			--require-all-available \
			--output-dir "$(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE)" \
			--plan "$(DIVERSEVUL_GIT_PLAN)/git_acquisition_plan.jsonl"; \
		exit 0; \
	fi; \
	python3 pipeline/project_context/audit_git_object_store_coverage.py \
		--plan "$(DIVERSEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--output-dir "$(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE)" \
		--timeout-seconds "$(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE_TIMEOUT_SECONDS)" --ref-namespace "$(DIVERSEVUL_GIT_REF_NAMESPACE)" \
		--require-all-available

# Stage 6: exact source-occurrence resolution at the event commit.
diversevul-git-source-identity-direct:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT)" && ! -f "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT)/_COMPLETE.json" ]]; then \
		echo "partial direct source-identity artifact exists: $(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT)" >&2; exit 2; \
	fi; \
	if [[ -f "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT)/_COMPLETE.json" ]]; then \
		exit 0; \
	fi; \
	python3 pipeline/project_context/resolve_diversevul_source_identity_direct.py \
		--canonical "$(DIVERSEVUL_CANONICALIZED)/canonical/diversevul.jsonl" \
		--plan "$(DIVERSEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
		--coverage "$(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE)/git_object_store_coverage.jsonl" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--output-dir "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT)" \
		--timeout-seconds "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT_TIMEOUT_SECONDS)" \
		--workers "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT_WORKERS)" \
		--blob-cache-bytes "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT_BLOB_CACHE_BYTES)" \
		--plan-chunk-size "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT_PLAN_CHUNK_SIZE)"

# Stage 7: plan parent revisions for unresolved source occurrences.
diversevul-git-parent-plan:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_PARENT_PLAN)" && ! -f "$(DIVERSEVUL_GIT_PARENT_PLAN)/_COMPLETE.json" ]]; then \
		echo "partial parent revision plan exists: $(DIVERSEVUL_GIT_PARENT_PLAN)" >&2; exit 2; \
	fi; \
	if [[ -f "$(DIVERSEVUL_GIT_PARENT_PLAN)/_COMPLETE.json" ]]; then \
		exit 0; \
	fi; \
	python3 pipeline/project_context/build_diversevul_parent_revision_plan.py \
		--direct-resolution "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT)/diversevul_source_identity_direct.jsonl" \
		--event-plan "$(DIVERSEVUL_GIT_PLAN)/git_acquisition_plan.jsonl" \
		--event-coverage "$(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE)/git_object_store_coverage.jsonl" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--output-dir "$(DIVERSEVUL_GIT_PARENT_PLAN)" \
		--timeout-seconds "$(DIVERSEVUL_GIT_PARENT_PLAN_TIMEOUT_SECONDS)"

# Stage 8: materialize parent commits using exact-verified acquisition.
diversevul-git-parent-materialize:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_PARENT_MATERIALIZATION)" && ! -f "$(DIVERSEVUL_GIT_PARENT_MATERIALIZATION)/_COMPLETE.json" ]]; then \
		echo "partial parent materialization artifact exists: $(DIVERSEVUL_GIT_PARENT_MATERIALIZATION)" >&2; exit 2; \
	fi; \
	if [[ -f "$(DIVERSEVUL_GIT_PARENT_MATERIALIZATION)/_COMPLETE.json" ]]; then \
		exit 0; \
	fi; \
	python3 pipeline/project_context/materialize_diversevul_parent_revisions.py \
		--plan "$(DIVERSEVUL_GIT_PARENT_PLAN)/parent_git_acquisition_plan.jsonl" \
		--curated-candidates "$(DIVERSEVUL_GIT_PARENT_MATERIALIZATION_CANDIDATES)" \
		--frozen-candidates "$(DIVERSEVUL_GIT_REMEDIATION_CANDIDATES)" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--output-dir "$(DIVERSEVUL_GIT_PARENT_MATERIALIZATION)" \
		--timeout-seconds "$(DIVERSEVUL_GIT_PARENT_MATERIALIZATION_TIMEOUT_SECONDS)" \
		--min-free-gb "$(DIVERSEVUL_GIT_MIN_FREE_GB)"

# Stage 9: read-only parent coverage; require all planned commits.
diversevul-git-parent-object-store-coverage:
	@set -euo pipefail; \
	if [[ -e "$(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE)" && ! -f "$(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE)/_COMPLETE.json" ]]; then \
		echo "partial parent coverage artifact exists: $(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE)" >&2; exit 2; \
	fi; \
	if [[ -f "$(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE)/_COMPLETE.json" ]]; then \
		PYTHONDONTWRITEBYTECODE=1 python3 -B pipeline/project_context/audit_git_object_store_coverage.py \
			--check-existing \
			--require-all-available \
			--output-dir "$(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE)" \
			--plan "$(DIVERSEVUL_GIT_PARENT_PLAN)/parent_git_acquisition_plan.jsonl"; \
		exit 0; \
	fi; \
	python3 pipeline/project_context/audit_git_object_store_coverage.py \
		--plan "$(DIVERSEVUL_GIT_PARENT_PLAN)/parent_git_acquisition_plan.jsonl" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--output-dir "$(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE)" \
		--timeout-seconds "$(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE_TIMEOUT_SECONDS)" \
		--require-all-available

# Stage 10: verify parent blob availability; network/write remediation is opt-in.
diversevul-git-parent-blob-gate:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_GIT_PARENT_BLOB_GATE)"; \
	producer="pipeline/project_context/run_diversevul_parent_blob_gate.py"; \
	plan="$(DIVERSEVUL_GIT_PARENT_PLAN)/parent_git_acquisition_plan.jsonl"; \
	if [[ -f "$$out/final/_COMPLETE.json" ]]; then \
		python3 -c 'import pathlib,sys; from pipeline.project_context.run_diversevul_parent_blob_gate import verify_completed_gate; verify_completed_gate(final_dir=pathlib.Path(sys.argv[1]),parent_plan=pathlib.Path(sys.argv[2]))' \
			"$$out/final" "$$plan"; \
		exit 0; \
	fi; \
	test -f "$(DIVERSEVUL_GIT_PARENT_PLAN)/_COMPLETE.json"; \
	test -f "$(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE)/_COMPLETE.json"; \
	test -d "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)"; \
	set --; \
	if [[ "$(DIVERSEVUL_GIT_PARENT_GATE_ALLOW_NETWORK_AND_WRITE)" == "1" ]]; then \
		set -- "$$@" --allow-network-and-write; \
	fi; \
	if [[ "$(DIVERSEVUL_GIT_PARENT_GATE_MAX_ATTEMPTS_THIS_RUN)" -gt 0 ]]; then \
		set -- "$$@" --max-attempts-this-run "$(DIVERSEVUL_GIT_PARENT_GATE_MAX_ATTEMPTS_THIS_RUN)"; \
	fi; \
	python3 "$$producer" --plan "$$plan" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--output-root "$$out" \
		--primevul-cache-root "$(DIVERSEVUL_GIT_SEED_SOURCE_CACHE_ROOT)" \
		--curated-candidates "$(DIVERSEVUL_GIT_PARENT_MATERIALIZATION_CANDIDATES)" \
		--frozen-candidates "$(DIVERSEVUL_GIT_REMEDIATION_CANDIDATES)" \
		--mirrors "manifests/project_context/public_repository_mirrors.json" \
		--extra-mirror-candidates "$(DIVERSEVUL_GIT_PARENT_GATE_MIRROR_HINTS)" \
		--min-free-gib "$(DIVERSEVUL_GIT_PARENT_GATE_MIN_FREE_GIB)" \
		--max-blob-mib "$(DIVERSEVUL_GIT_PARENT_GATE_MAX_BLOB_MIB)" \
		--timeout-seconds "$(DIVERSEVUL_GIT_PARENT_GATE_TIMEOUT_SECONDS)" \
		--audit-timeout-seconds "$(DIVERSEVUL_GIT_PARENT_BLOB_COVERAGE_TIMEOUT_SECONDS)" \
		--workers "$(DIVERSEVUL_GIT_PARENT_BLOB_COVERAGE_WORKERS)" \
		--max-cached-oids "$(DIVERSEVUL_GIT_PARENT_BLOB_COVERAGE_MAX_CACHED_OIDS)" \
		"$$@"

# Stage 11: resolve exact source locations at parent revisions.
diversevul-git-parent-source-locations:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_GIT_PARENT_SOURCE_LOCATIONS)"; \
	producer="pipeline/project_context/build_diversevul_parent_source_locations.py"; \
	if [[ -e "$$out" && ! -f "$$out/_COMPLETE.json" ]]; then \
		echo "partial source locations: $$out" >&2; exit 2; \
	fi; \
	set -- \
		--canonical "$(DIVERSEVUL_CANONICALIZED)/canonical/diversevul.jsonl" \
		--direct "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT)/diversevul_source_identity_direct.jsonl" \
		--parent-plan "$(DIVERSEVUL_GIT_PARENT_PLAN)/parent_git_acquisition_plan.jsonl" \
		--parent-unresolved "$(DIVERSEVUL_GIT_PARENT_PLAN)/unresolved_parent_events.jsonl" \
		--commit-coverage "$(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE)/git_object_store_coverage.jsonl" \
		--blob-gate-dir "$(DIVERSEVUL_GIT_PARENT_BLOB_GATE)" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" --output-dir "$$out" \
		--workers "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_PARENT_WORKERS)" \
		--timeout-seconds "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_PARENT_TIMEOUT_SECONDS)" \
		--blob-cache-bytes "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_PARENT_BLOB_CACHE_BYTES)" \
		--plan-chunk-size "$(DIVERSEVUL_GIT_SOURCE_IDENTITY_PARENT_PLAN_CHUNK_SIZE)"; \
	if [[ -f "$$out/_COMPLETE.json" ]]; then \
		python3 "$$producer" "$$@" --check-existing; \
		exit 0; \
	fi; \
	python3 "$$producer" "$$@"

# Stage 12: merge exact-unique source locations for Joern.
diversevul-git-source-locations-merge:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_GIT_SOURCE_LOCATIONS_MERGED)"; \
	producer="pipeline/project_context/merge_diversevul_exact_source_locations.py"; \
	direct="$(DIVERSEVUL_GIT_SOURCE_IDENTITY_DIRECT)"; \
	parent="$(DIVERSEVUL_GIT_PARENT_SOURCE_LOCATIONS)"; \
	if [[ -e "$$out" && ! -f "$$out/_COMPLETE.json" ]]; then \
		echo "partial merged source locations: $$out" >&2; exit 2; \
	fi; \
	if [[ -f "$$out/_COMPLETE.json" ]]; then \
		python3 "$$producer" --direct "$$direct" --parent "$$parent" --output-dir "$$out" --check-existing; \
		exit 0; \
	fi; \
	python3 "$$producer" --direct "$$direct" --parent "$$parent" --output-dir "$$out"

# Explicit orchestration. Stage targets themselves have no upstream Make deps.
diversevul-git-exact:
	$(MAKE) diversevul-git-plan
	$(MAKE) diversevul-git-acquire
	$(MAKE) diversevul-git-failure-classification
	$(MAKE) diversevul-git-remediation
	$(MAKE) diversevul-git-object-store-coverage
	$(MAKE) diversevul-git-source-identity-direct

diversevul-git-parent:
	$(MAKE) diversevul-git-parent-plan
	$(MAKE) diversevul-git-parent-materialize
	$(MAKE) diversevul-git-parent-object-store-coverage
	$(MAKE) diversevul-git-parent-blob-gate
	$(MAKE) diversevul-git-parent-source-locations

diversevul-git:
	$(MAKE) diversevul-git-exact
	$(MAKE) diversevul-git-parent
	$(MAKE) diversevul-git-source-locations-merge
