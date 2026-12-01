PRIMEVUL_JOERN_GIT_PLAN ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_authoritative_joern_plan

PRIMEVUL_JOERN_GIT_SHARD_COUNT ?= 128
PRIMEVUL_JOERN_GIT_SHARD_INDEX ?= 0
PRIMEVUL_JOERN_GIT_MAX_TARGET_FILES ?= 0
PRIMEVUL_JOERN_GIT_WORKERS ?= 4
PRIMEVUL_JOERN_GIT_QUALITY_WORKERS ?= 12
PRIMEVUL_JOERN_GIT_RAW_REPLICAS ?= 1
PRIMEVUL_JOERN_GIT_GIT_TIMEOUT_SECONDS ?= 30
PRIMEVUL_JOERN_GIT_TIMEOUT_SECONDS ?= 300
PRIMEVUL_JOERN_GIT_EXTRACT_SCRIPT ?= pipeline/joern/extract_git_targeted_graphs.sc
PRIMEVUL_JOERN_GIT_QUALITY ?= \
	$(PRIMEVUL_ARTIFACT_ROOT)/git_authoritative_statement_graphs_effective_v13
PRIMEVUL_JOERN_GIT_RAW_SHARD_ROOT ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_authoritative_joern_raw_v1
PRIMEVUL_JOERN_GIT_RAW_SCRATCH_ROOT ?= $(DATA_ROOT)/scratch/primevul_git_joern_raw_v1
PRIMEVUL_JOERN_GIT_RAW_MERGED ?= $(PRIMEVUL_ARTIFACT_ROOT)/git_authoritative_joern_raw_merged_v1
PRIMEVUL_JOERN_GIT_RAW_SHARD_DIR ?= \
	$(PRIMEVUL_JOERN_GIT_RAW_SHARD_ROOT)/shard-$(PRIMEVUL_JOERN_GIT_SHARD_INDEX)-of-$(PRIMEVUL_JOERN_GIT_SHARD_COUNT)
PRIMEVUL_STATEMENT_GRAPH_SHARD_ROOT ?= \
	$(PRIMEVUL_ARTIFACT_ROOT)/git_authoritative_statement_graphs_v12
PRIMEVUL_STATEMENT_GRAPH_MERGED ?= \
	$(PRIMEVUL_ARTIFACT_ROOT)/git_authoritative_statement_graphs_merged_v13
PRIMEVUL_STATEMENT_GRAPH_SHARD_DIR ?= \
	$(PRIMEVUL_STATEMENT_GRAPH_SHARD_ROOT)/shard-$(PRIMEVUL_JOERN_GIT_SHARD_INDEX)-of-$(PRIMEVUL_JOERN_GIT_SHARD_COUNT)
PRIMEVUL_STATEMENT_GRAPH_SCRATCH_ROOT ?= $(DATA_ROOT)/scratch/primevul_statement_graph_v12
PRIMEVUL_STATEMENT_GRAPH_WORKERS ?= 14

.PHONY: \
	primevul-joern-git-plan \
	primevul-joern-git-raw-shard \
	primevul-joern-git-raw-shards \
	primevul-joern-git-raw-merge \
	primevul-statement-graph-shard \
	primevul-statement-graph-shards \
	primevul-statement-graph-merge \
	primevul-joern-git-quality \
	primevul-joern-git

# Stage 1: plan exact revisions and target files from Git authority.
primevul-joern-git-plan:
	@set -euo pipefail; \
	if [[ -e "$(PRIMEVUL_JOERN_GIT_PLAN)" \
		&& ! -f "$(PRIMEVUL_JOERN_GIT_PLAN)/_COMPLETE.json" ]]; then \
		echo "partial immutable artifact exists: $(PRIMEVUL_JOERN_GIT_PLAN)" >&2; \
		exit 2; \
	fi; \
	if [[ ! -f "$(PRIMEVUL_JOERN_GIT_PLAN)/_COMPLETE.json" ]]; then \
		python3 pipeline/joern/build_git_authoritative_joern_plan.py \
			--authoritative-corpus "$(PRIMEVUL_GIT_AUTHORITATIVE_SAMPLE_CORPUS)/sample_git_source_revision_authority.jsonl" \
			--source-context "$(PRIMEVUL_GIT_SOURCE_CONTEXT_ROWS)" \
			--direct-coverage "$(PRIMEVUL_GIT_OBJECT_STORE_COVERAGE)/git_object_store_coverage.jsonl" \
			--history-coverage "$(PRIMEVUL_GIT_HISTORY_COVERAGE)/git_repository_history_coverage.jsonl" \
			--output-dir "$(PRIMEVUL_JOERN_GIT_PLAN)"; \
	fi

# Stage 2: extract raw Joern evidence, one exact Git file per CPG.
primevul-joern-git-raw-shard:
	@set -euo pipefail; \
	if [[ ! -f "$(PRIMEVUL_JOERN_GIT_RAW_SHARD_DIR)/_COMPLETE.json" ]]; then \
		mkdir -p \
			"$(PRIMEVUL_JOERN_GIT_RAW_SHARD_ROOT)" \
			"$(PRIMEVUL_JOERN_GIT_RAW_SCRATCH_ROOT)"; \
		source config/toolchain.env; \
		python3 pipeline/joern/run_git_authoritative_joern_raw_shard.py \
			--plan "$(PRIMEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
			--direct-cache-root "$(PRIMEVUL_GIT_OBJECT_STORE_ROOT)" \
			--history-cache-root "$(PRIMEVUL_GIT_HISTORY_OBJECT_STORE_ROOT)" \
			--joern-home "$$JOERN_HOME" \
			--java-home "$$JAVA_HOME" \
			--extract-script "$(PRIMEVUL_JOERN_GIT_EXTRACT_SCRIPT)" \
			--scratch-root "$(PRIMEVUL_JOERN_GIT_RAW_SCRATCH_ROOT)" \
			--output-dir "$(PRIMEVUL_JOERN_GIT_RAW_SHARD_DIR)" \
			--shard-count "$(PRIMEVUL_JOERN_GIT_SHARD_COUNT)" \
			--shard-index "$(PRIMEVUL_JOERN_GIT_SHARD_INDEX)" \
			--max-target-files "$(PRIMEVUL_JOERN_GIT_MAX_TARGET_FILES)" \
			--workers "$(PRIMEVUL_JOERN_GIT_WORKERS)" \
			--replicas "$(PRIMEVUL_JOERN_GIT_RAW_REPLICAS)" \
			--git-timeout-seconds "$(PRIMEVUL_JOERN_GIT_GIT_TIMEOUT_SECONDS)" \
			--joern-timeout-seconds "$(PRIMEVUL_JOERN_GIT_TIMEOUT_SECONDS)" \
			--script-jvm-arg="$$JOERN_SCRIPT_JVM_ARGS"; \
	fi

# Run all shards sequentially; each shard retains its configured workers.
primevul-joern-git-raw-shards:
	@set -euo pipefail; \
	count="$(PRIMEVUL_JOERN_GIT_SHARD_COUNT)"; \
	if [[ ! "$$count" =~ ^[1-9][0-9]*$$ ]]; then \
		echo "PRIMEVUL_JOERN_GIT_SHARD_COUNT must be a positive integer" >&2; exit 2; \
	fi; \
	if [[ "$(PRIMEVUL_JOERN_GIT_MAX_TARGET_FILES)" != "0" ]]; then \
		echo "Full-shard runs require PRIMEVUL_JOERN_GIT_MAX_TARGET_FILES=0" >&2; exit 2; \
	fi; \
	if [[ "$(origin PRIMEVUL_JOERN_GIT_RAW_SHARD_DIR)" != "file" ]]; then \
		echo "Full-shard runs must not override PRIMEVUL_JOERN_GIT_RAW_SHARD_DIR" >&2; exit 2; \
	fi; \
	for ((i=0; i<count; i++)); do \
		$(MAKE) primevul-joern-git-raw-shard PRIMEVUL_JOERN_GIT_SHARD_INDEX=$$i; \
	done

# Stage 3: merge and deeply verify all raw shards.
primevul-joern-git-raw-merge:
	@set -euo pipefail; \
	if [[ ! -f "$(PRIMEVUL_JOERN_GIT_RAW_MERGED)/_COMPLETE.json" ]]; then \
		python3 pipeline/joern/merge_git_authoritative_joern_raw_shards.py \
			--shard-root "$(PRIMEVUL_JOERN_GIT_RAW_SHARD_ROOT)" \
			--shard-count "$(PRIMEVUL_JOERN_GIT_SHARD_COUNT)" \
			--plan "$(PRIMEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
			--output-dir "$(PRIMEVUL_JOERN_GIT_RAW_MERGED)" \
			--deep; \
	fi

# Stage 4: project Statement Graphs from frozen raw evidence.
primevul-statement-graph-shard:
	@set -euo pipefail; \
	test -f "$(PRIMEVUL_JOERN_GIT_RAW_MERGED)/_COMPLETE.json" || { \
		echo "raw Joern merge is required first" >&2; \
		exit 2; \
	}; \
	if [[ ! -f "$(PRIMEVUL_STATEMENT_GRAPH_SHARD_DIR)/_COMPLETE.json" ]]; then \
		mkdir -p \
			"$(PRIMEVUL_STATEMENT_GRAPH_SHARD_ROOT)" \
			"$(PRIMEVUL_STATEMENT_GRAPH_SCRATCH_ROOT)"; \
		python3 pipeline/joern/build_git_authoritative_statement_graph_shard.py \
			--plan "$(PRIMEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
			--raw-shard-root "$(PRIMEVUL_JOERN_GIT_RAW_SHARD_ROOT)" \
			--raw-merged-dir "$(PRIMEVUL_JOERN_GIT_RAW_MERGED)" \
			--direct-cache-root "$(PRIMEVUL_GIT_OBJECT_STORE_ROOT)" \
			--history-cache-root "$(PRIMEVUL_GIT_HISTORY_OBJECT_STORE_ROOT)" \
			--scratch-root "$(PRIMEVUL_STATEMENT_GRAPH_SCRATCH_ROOT)" \
			--output-dir "$(PRIMEVUL_STATEMENT_GRAPH_SHARD_DIR)" \
			--shard-count "$(PRIMEVUL_JOERN_GIT_SHARD_COUNT)" \
			--shard-index "$(PRIMEVUL_JOERN_GIT_SHARD_INDEX)" \
			--max-target-files "$(PRIMEVUL_JOERN_GIT_MAX_TARGET_FILES)" \
			--workers "$(PRIMEVUL_STATEMENT_GRAPH_WORKERS)" \
			--git-timeout-seconds "$(PRIMEVUL_JOERN_GIT_GIT_TIMEOUT_SECONDS)"; \
	fi

# Run all shards sequentially; each shard retains its configured workers.
primevul-statement-graph-shards:
	@set -euo pipefail; \
	count="$(PRIMEVUL_JOERN_GIT_SHARD_COUNT)"; \
	if [[ ! "$$count" =~ ^[1-9][0-9]*$$ ]]; then \
		echo "PRIMEVUL_JOERN_GIT_SHARD_COUNT must be a positive integer" >&2; exit 2; \
	fi; \
	if [[ "$(PRIMEVUL_JOERN_GIT_MAX_TARGET_FILES)" != "0" ]]; then \
		echo "Full-shard runs require PRIMEVUL_JOERN_GIT_MAX_TARGET_FILES=0" >&2; exit 2; \
	fi; \
	if [[ "$(origin PRIMEVUL_STATEMENT_GRAPH_SHARD_DIR)" != "file" ]]; then \
		echo "Full-shard runs must not override PRIMEVUL_STATEMENT_GRAPH_SHARD_DIR" >&2; exit 2; \
	fi; \
	for ((i=0; i<count; i++)); do \
		$(MAKE) primevul-statement-graph-shard PRIMEVUL_JOERN_GIT_SHARD_INDEX=$$i; \
	done

# Stage 5: merge shards and verify graph bytes.
primevul-statement-graph-merge:
	@set -euo pipefail; \
	if [[ ! -f "$(PRIMEVUL_STATEMENT_GRAPH_MERGED)/_COMPLETE.json" ]]; then \
		python3 pipeline/joern/merge_git_authoritative_statement_graph_shards.py \
			--shard-root "$(PRIMEVUL_STATEMENT_GRAPH_SHARD_ROOT)" \
			--shard-count "$(PRIMEVUL_JOERN_GIT_SHARD_COUNT)" \
			--plan "$(PRIMEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
			--output-dir "$(PRIMEVUL_STATEMENT_GRAPH_MERGED)" \
			--verify-graph-bytes; \
	fi

# Stage 6: qualify Statement Graphs without a recovery overlay.
primevul-joern-git-quality:
	@set -euo pipefail; \
	if [[ -e "$(PRIMEVUL_JOERN_GIT_QUALITY)" \
		&& ! -f "$(PRIMEVUL_JOERN_GIT_QUALITY)/_COMPLETE.json" ]]; then \
		echo "partial immutable artifact exists: $(PRIMEVUL_JOERN_GIT_QUALITY)" >&2; \
		exit 2; \
	fi; \
	if [[ ! -f "$(PRIMEVUL_JOERN_GIT_QUALITY)/_COMPLETE.json" ]]; then \
		python3 pipeline/joern/qualify_git_authoritative_statement_graphs.py \
			--base-results "$(PRIMEVUL_STATEMENT_GRAPH_MERGED)/sample_results.jsonl" \
			--base-graph-root "$(PRIMEVUL_STATEMENT_GRAPH_SHARD_ROOT)" \
			--base-shard-count "$(PRIMEVUL_JOERN_GIT_SHARD_COUNT)" \
			--artifact-root "$(PRIMEVUL_ARTIFACT_ROOT)" \
			--plan "$(PRIMEVUL_JOERN_GIT_PLAN)/revision_clusters.jsonl" \
			--direct-cache-root "$(PRIMEVUL_GIT_OBJECT_STORE_ROOT)" \
			--history-cache-root "$(PRIMEVUL_GIT_HISTORY_OBJECT_STORE_ROOT)" \
			--git-timeout-seconds "$(PRIMEVUL_JOERN_GIT_GIT_TIMEOUT_SECONDS)" \
			--workers "$(PRIMEVUL_JOERN_GIT_QUALITY_WORKERS)" \
			--output-dir "$(PRIMEVUL_JOERN_GIT_QUALITY)"; \
	fi

# Explicit orchestration. Stage targets themselves have no upstream Make deps.
primevul-joern-git:
	$(MAKE) primevul-joern-git-plan
	$(MAKE) primevul-joern-git-raw-shards
	$(MAKE) primevul-joern-git-raw-merge
	$(MAKE) primevul-statement-graph-shards
	$(MAKE) primevul-statement-graph-merge
	$(MAKE) primevul-joern-git-quality
