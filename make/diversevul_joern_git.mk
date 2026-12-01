DIVERSEVUL_JOERN_GIT_PLAN ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_joern_plan_current
DIVERSEVUL_JOERN_GIT_PLAN_WORKERS ?= 8

DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT ?= 128
DIVERSEVUL_JOERN_GIT_RAW_SHARD_INDEX ?= 0
DIVERSEVUL_JOERN_GIT_RAW_MAX_TARGET_FILES ?= 0
DIVERSEVUL_JOERN_GIT_RAW_WORKERS ?= 2
DIVERSEVUL_JOERN_GIT_RAW_REPLICAS ?= 1
DIVERSEVUL_JOERN_GIT_RAW_GIT_TIMEOUT_SECONDS ?= 30
DIVERSEVUL_JOERN_GIT_RAW_TIMEOUT_SECONDS ?= 300
DIVERSEVUL_JOERN_GIT_RAW_JVM_ARGS ?= -J-Xmx3G
DIVERSEVUL_JOERN_GIT_RAW_MIN_FREE_GIB ?= 12
DIVERSEVUL_JOERN_GIT_RAW_ERROR_LOG_TAIL_KIB ?= 64

DIVERSEVUL_JOERN_GIT_RAW_EXTRACT_SCRIPT ?= pipeline/joern/extract_git_targeted_graphs.sc
DIVERSEVUL_JOERN_GIT_RAW_SHARD_ROOT ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_joern_raw_v1
DIVERSEVUL_JOERN_GIT_RAW_SCRATCH_ROOT ?= $(DATA_ROOT)/scratch/diversevul_git_joern_raw_v1
DIVERSEVUL_JOERN_GIT_RAW_SHARD_DIR ?= \
	$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_ROOT)/shard-$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_INDEX)-of-$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)
DIVERSEVUL_JOERN_GIT_RAW_MERGED ?= \
	$(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_authoritative_joern_raw_merged_v1

DIVERSEVUL_STATEMENT_GRAPH_SHARD_ROOT ?= \
	$(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_authoritative_statement_graphs_v12
DIVERSEVUL_STATEMENT_GRAPH_SCRATCH_ROOT ?= \
	$(DATA_ROOT)/scratch/diversevul_statement_graph_v12
DIVERSEVUL_STATEMENT_GRAPH_WORKERS ?= 8
DIVERSEVUL_STATEMENT_GRAPH_MIN_FREE_GIB ?= 32
DIVERSEVUL_STATEMENT_GRAPH_SHARD_DIR ?= \
	$(DIVERSEVUL_STATEMENT_GRAPH_SHARD_ROOT)/shard-$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_INDEX)-of-$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)
DIVERSEVUL_STATEMENT_GRAPH_MERGED ?= \
	$(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_authoritative_statement_graphs_merged_v13

DIVERSEVUL_JOERN_GIT_QUALITY ?= \
	$(DIVERSEVUL_GIT_ARTIFACT_ROOT)/git_authoritative_statement_graphs_effective_v13
DIVERSEVUL_JOERN_GIT_QUALITY_WORKERS ?= 2
DIVERSEVUL_JOERN_GIT_QUALITY_BASE_RESULTS ?= \
	$(DIVERSEVUL_STATEMENT_GRAPH_MERGED)/sample_results.jsonl

.PHONY: \
	diversevul-joern-git-plan \
	diversevul-joern-git-raw-shard \
	diversevul-joern-git-raw-shards \
	diversevul-joern-git-raw-merge \
	diversevul-statement-graph-shard \
	diversevul-statement-graph-shards \
	diversevul-statement-graph-merge \
	diversevul-joern-git-quality \
	diversevul-joern-git

# Stage 1: plan exact target files from merged Git source locations.
diversevul-joern-git-plan:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_JOERN_GIT_PLAN)"; \
	producer="pipeline/joern/build_diversevul_git_joern_plan.py"; \
	common_args=(--merged "$(DIVERSEVUL_GIT_SOURCE_LOCATIONS_MERGED)" \
		--event-coverage "$(DIVERSEVUL_GIT_OBJECT_STORE_COVERAGE)/git_object_store_coverage.jsonl" \
		--parent-coverage "$(DIVERSEVUL_GIT_PARENT_OBJECT_STORE_COVERAGE)/git_object_store_coverage.jsonl" \
		--cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" --output-dir "$$out"); \
	if [[ -e "$$out" && ! -f "$$out/_COMPLETE.json" ]]; then \
		echo "partial DiverseVul Joern plan: $$out" >&2; exit 2; \
	fi; \
	if [[ -f "$$out/_COMPLETE.json" ]]; then \
		python3 "$$producer" "$${common_args[@]}" --check-existing; exit 0; \
	fi; \
	python3 "$$producer" "$${common_args[@]}" --workers "$(DIVERSEVUL_JOERN_GIT_PLAN_WORKERS)"

# Stage 2: extract raw Joern evidence with bounded workers and error logs.
diversevul-joern-git-raw-shard:
	@set -euo pipefail; \
	test -f "$(DIVERSEVUL_JOERN_GIT_PLAN)/_COMPLETE.json"; \
	out="$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_DIR)"; \
	if [[ -f "$$out/_COMPLETE.json" ]]; then \
		echo "Completed DiverseVul raw shard already exists: $$out"; \
		exit 0; \
	fi; \
	source config/toolchain.env; \
	test -x "$$JOERN_HOME/joern"; \
	test -x "$$JAVA_HOME/bin/java"; \
	GIT_OPTIONAL_LOCKS=0 GIT_ALLOW_PROTOCOL='' GIT_NO_LAZY_FETCH=1 \
	python3 pipeline/joern/run_diversevul_joern_raw_shard.py \
		--error-log-tail-kib "$(DIVERSEVUL_JOERN_GIT_RAW_ERROR_LOG_TAIL_KIB)" \
		--min-free-gib "$(DIVERSEVUL_JOERN_GIT_RAW_MIN_FREE_GIB)" \
		--plan "$(DIVERSEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
		--direct-cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--history-cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--joern-home "$$JOERN_HOME" \
		--java-home "$$JAVA_HOME" \
		--extract-script "$(DIVERSEVUL_JOERN_GIT_RAW_EXTRACT_SCRIPT)" \
		--scratch-root "$(DIVERSEVUL_JOERN_GIT_RAW_SCRATCH_ROOT)" \
		--output-dir "$$out" \
		--shard-count "$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)" \
		--shard-index "$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_INDEX)" \
		--max-target-files "$(DIVERSEVUL_JOERN_GIT_RAW_MAX_TARGET_FILES)" \
		--workers "$(DIVERSEVUL_JOERN_GIT_RAW_WORKERS)" \
		--replicas "$(DIVERSEVUL_JOERN_GIT_RAW_REPLICAS)" \
		--git-timeout-seconds "$(DIVERSEVUL_JOERN_GIT_RAW_GIT_TIMEOUT_SECONDS)" \
		--joern-timeout-seconds "$(DIVERSEVUL_JOERN_GIT_RAW_TIMEOUT_SECONDS)" \
		--script-jvm-arg="$(DIVERSEVUL_JOERN_GIT_RAW_JVM_ARGS)"

# Run all shards sequentially; each shard retains its configured workers.
diversevul-joern-git-raw-shards:
	@set -euo pipefail; \
	count="$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)"; \
	if [[ ! "$$count" =~ ^[1-9][0-9]*$$ ]]; then \
		echo "DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT must be a positive integer" >&2; exit 2; \
	fi; \
	if [[ "$(DIVERSEVUL_JOERN_GIT_RAW_MAX_TARGET_FILES)" != "0" ]]; then \
		echo "Full-shard runs require DIVERSEVUL_JOERN_GIT_RAW_MAX_TARGET_FILES=0" >&2; exit 2; \
	fi; \
	if [[ "$(origin DIVERSEVUL_JOERN_GIT_RAW_SHARD_DIR)" != "file" ]]; then \
		echo "Full-shard runs must not override DIVERSEVUL_JOERN_GIT_RAW_SHARD_DIR" >&2; exit 2; \
	fi; \
	for ((i=0; i<count; i++)); do \
		$(MAKE) diversevul-joern-git-raw-shard DIVERSEVUL_JOERN_GIT_RAW_SHARD_INDEX=$$i; \
	done

# Stage 3: merge and deeply verify all raw shards.
diversevul-joern-git-raw-merge:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_JOERN_GIT_RAW_MERGED)"; \
	if [[ -e "$$out" && ! -f "$$out/_COMPLETE.json" ]]; then \
		echo "Partial DiverseVul raw merge exists: $$out" >&2; \
		exit 2; \
	fi; \
	if [[ ! -e "$$out" ]]; then \
		python3 pipeline/joern/merge_git_authoritative_joern_raw_shards.py \
			--shard-root "$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_ROOT)" \
			--shard-count "$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)" \
			--plan "$(DIVERSEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
			--output-dir "$$out" \
			--deep; \
	fi

# Stage 4: project Statement Graphs from frozen raw evidence.
diversevul-statement-graph-shard:
	@set -euo pipefail; \
	test -f "$(DIVERSEVUL_JOERN_GIT_PLAN)/_COMPLETE.json"; \
	test -f "$(DIVERSEVUL_JOERN_GIT_RAW_MERGED)/_COMPLETE.json"; \
	mkdir -p "$(DIVERSEVUL_STATEMENT_GRAPH_SHARD_ROOT)"; \
	mkdir -p "$(DIVERSEVUL_STATEMENT_GRAPH_SCRATCH_ROOT)"; \
	python3 -c 'import shutil, sys; free = shutil.disk_usage(sys.argv[1]).free; minimum = int(sys.argv[2]) * (1024 ** 3); sys.exit(0 if free >= minimum else "insufficient disk space for Statement Graph")' \
		"$(DIVERSEVUL_STATEMENT_GRAPH_SCRATCH_ROOT)" \
		"$(DIVERSEVUL_STATEMENT_GRAPH_MIN_FREE_GIB)"; \
	GIT_OPTIONAL_LOCKS=0 GIT_ALLOW_PROTOCOL='' GIT_NO_LAZY_FETCH=1 \
	python3 pipeline/joern/build_git_authoritative_statement_graph_shard.py \
		--plan "$(DIVERSEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
		--raw-shard-root "$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_ROOT)" \
		--raw-merged-dir "$(DIVERSEVUL_JOERN_GIT_RAW_MERGED)" \
		--direct-cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--history-cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
		--scratch-root "$(DIVERSEVUL_STATEMENT_GRAPH_SCRATCH_ROOT)" \
		--output-dir "$(DIVERSEVUL_STATEMENT_GRAPH_SHARD_DIR)" \
		--shard-count "$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)" \
		--shard-index "$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_INDEX)" \
		--max-target-files "$(DIVERSEVUL_JOERN_GIT_RAW_MAX_TARGET_FILES)" \
		--workers "$(DIVERSEVUL_STATEMENT_GRAPH_WORKERS)" \
		--git-timeout-seconds "$(DIVERSEVUL_JOERN_GIT_RAW_GIT_TIMEOUT_SECONDS)"

# Run all shards sequentially; each shard retains its configured workers.
diversevul-statement-graph-shards:
	@set -euo pipefail; \
	count="$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)"; \
	if [[ ! "$$count" =~ ^[1-9][0-9]*$$ ]]; then \
		echo "DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT must be a positive integer" >&2; exit 2; \
	fi; \
	if [[ "$(DIVERSEVUL_JOERN_GIT_RAW_MAX_TARGET_FILES)" != "0" ]]; then \
		echo "Full-shard runs require DIVERSEVUL_JOERN_GIT_RAW_MAX_TARGET_FILES=0" >&2; exit 2; \
	fi; \
	if [[ "$(origin DIVERSEVUL_STATEMENT_GRAPH_SHARD_DIR)" != "file" ]]; then \
		echo "Full-shard runs must not override DIVERSEVUL_STATEMENT_GRAPH_SHARD_DIR" >&2; exit 2; \
	fi; \
	for ((i=0; i<count; i++)); do \
		$(MAKE) diversevul-statement-graph-shard DIVERSEVUL_JOERN_GIT_RAW_SHARD_INDEX=$$i; \
	done

# Stage 5: merge shards and verify graph bytes.
diversevul-statement-graph-merge:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_STATEMENT_GRAPH_MERGED)"; \
	if [[ -e "$$out" && ! -f "$$out/_COMPLETE.json" ]]; then \
		echo "Partial DiverseVul Statement Graph merge exists: $$out" >&2; \
		exit 2; \
	fi; \
	if [[ ! -e "$$out" ]]; then \
		test -f "$(DIVERSEVUL_JOERN_GIT_PLAN)/_COMPLETE.json"; \
		for ((i = 0; i < $(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT); i++)); do \
			test -f "$(DIVERSEVUL_STATEMENT_GRAPH_SHARD_ROOT)/shard-$$i-of-$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)/_COMPLETE.json"; \
		done; \
		python3 pipeline/joern/merge_git_authoritative_statement_graph_shards.py \
			--shard-root "$(DIVERSEVUL_STATEMENT_GRAPH_SHARD_ROOT)" \
			--shard-count "$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)" \
			--plan "$(DIVERSEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
			--output-dir "$$out" \
			--verify-graph-bytes; \
	fi

# Stage 6: qualify Statement Graphs without a recovery overlay.
diversevul-joern-git-quality:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_JOERN_GIT_QUALITY)"; \
	if [[ -e "$$out" && ! -f "$$out/_COMPLETE.json" ]]; then \
		echo "Partial DiverseVul graph qualification exists: $$out" >&2; \
		exit 2; \
	fi; \
	if [[ ! -e "$$out" ]]; then \
		test -f "$(DIVERSEVUL_STATEMENT_GRAPH_MERGED)/_COMPLETE.json"; \
		test -f "$(DIVERSEVUL_JOERN_GIT_PLAN)/_COMPLETE.json"; \
		test -f "$(DIVERSEVUL_JOERN_GIT_QUALITY_BASE_RESULTS)"; \
		GIT_OPTIONAL_LOCKS=0 GIT_ALLOW_PROTOCOL='' GIT_NO_LAZY_FETCH=1 \
		python3 pipeline/joern/qualify_git_authoritative_statement_graphs.py \
			--base-results "$(DIVERSEVUL_JOERN_GIT_QUALITY_BASE_RESULTS)" \
			--base-graph-root "$(DIVERSEVUL_STATEMENT_GRAPH_SHARD_ROOT)" \
			--base-shard-count "$(DIVERSEVUL_JOERN_GIT_RAW_SHARD_COUNT)" \
			--artifact-root "$(DIVERSEVUL_GIT_ARTIFACT_ROOT)" \
			--plan "$(DIVERSEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
			--direct-cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
			--history-cache-root "$(DIVERSEVUL_GIT_OBJECT_STORE_ROOT)" \
			--git-timeout-seconds "$(DIVERSEVUL_JOERN_GIT_RAW_GIT_TIMEOUT_SECONDS)" \
			--workers "$(DIVERSEVUL_JOERN_GIT_QUALITY_WORKERS)" \
			--output-dir "$$out"; \
	fi

# Explicit orchestration. Stage targets themselves have no upstream Make deps.
diversevul-joern-git:
	$(MAKE) diversevul-joern-git-plan
	$(MAKE) diversevul-joern-git-raw-shards
	$(MAKE) diversevul-joern-git-raw-merge
	$(MAKE) diversevul-statement-graph-shards
	$(MAKE) diversevul-statement-graph-merge
	$(MAKE) diversevul-joern-git-quality
