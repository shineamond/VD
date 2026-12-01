# Independent PDBERT stages for SSL and A/B/C experiments.
PDBERT_DATA_ROOT ?= $(DATA_ROOT)
PDBERT_DATASET_ROOT = $(PDBERT_DATA_ROOT)/artifacts/$(DATASET)
PDBERT_MODEL_DIR ?= ../models/pdbert-base
PDBERT_RELEASE_MANIFEST ?= config/baselines/primevul/pdbert_release_v1.json
PDBERT_DEVICE ?= cuda
PDBERT_PRECISION ?= fp32
PDBERT_METHOD_SPAN_POLICY ?= terminal-brace-v2
PDBERT_THREADS ?= 4
PDBERT_MODE ?= main
PDBERT_CONFIG ?= config/pdbert/$(PDBERT_MODE).json

PDBERT_CANONICAL_ROOT ?= $(PDBERT_DATA_ROOT)/processed/$(DATASET)/canonical
PDBERT_COHORT_DIR ?= $(PDBERT_DATASET_ROOT)/$(DATASET)_evaluation_cohort_v1
PDBERT_PROTOCOL_NAME = $(if $(filter primevul,$(DATASET)),primevul_protocol_pools_v10,diversevul_family_protocol_pools_v5)
PDBERT_PROTOCOL_DIR ?= $(PDBERT_DATASET_ROOT)/$(PDBERT_PROTOCOL_NAME)
PDBERT_HARD_DIR ?= $(PDBERT_DATASET_ROOT)/$(DATASET)_hard_equivalence_v5
PDBERT_GRAPH_EFFECTIVE ?= $(PDBERT_DATASET_ROOT)/git_authoritative_statement_graphs_effective_v13
PDBERT_GRAPH_BASE ?= $(PDBERT_DATASET_ROOT)/git_authoritative_statement_graphs_v12
PDBERT_GRAPH_SHARDS ?= 128

PDBERT_PREPARED_DIR ?= $(PDBERT_DATASET_ROOT)/pdbert_frozen_prepared_v4
PDBERT_CACHE_DIR ?= $(PDBERT_DATASET_ROOT)/pdbert_contextual_ssl_cache_v2
PDBERT_SSL_ROOT ?= $(PDBERT_DATASET_ROOT)/pdbert_ssl_runs_v1/$(PDBERT_MODE)
PDBERT_SSL_DIR ?= $(PDBERT_SSL_ROOT)/seed-$(SEED)
PDBERT_RUN_ROOT ?= $(PDBERT_DATASET_ROOT)/pdbert_abc_runs_v1
# Separate output namespaces for custom configurations.
PDBERT_CONFIG_TAG = $(basename $(notdir $(PDBERT_CONFIG)))
PDBERT_RUN_NAMESPACE = $(if $(filter $(PDBERT_CONFIG_TAG),$(PDBERT_MODE)),,$(PDBERT_CONFIG_TAG)/)
PDBERT_SEED_DIR ?= $(PDBERT_RUN_ROOT)/$(PDBERT_MODE)/$(PDBERT_RUN_NAMESPACE)$(ARM)/seed-$(SEED)
PDBERT_SUMMARY_DIR ?= $(PDBERT_RUN_ROOT)/main/summary

PDBERT_CACHE_SHARD_SIZE ?= 512
PDBERT_CACHE_MAX_BATCH ?= 32
PDBERT_CACHE_ATTENTION_BUDGET ?= 2000000
PDBERT_CACHE_LONG_BATCH ?= 8
PDBERT_SUMMARY_SEEDS ?= 0,1,2,3,4
PDBERT_BOOTSTRAP_RESAMPLES ?= 2000

.PHONY: \
	pdbert-prepare \
	pdbert-cache \
	pdbert-ssl-seed \
	pdbert-run-seed \
	pdbert-score-test \
	pdbert-evaluate \
	pdbert-summary

# Validate inputs without building upstream artifacts.
define pdbert_validate_dataset
case "$(DATASET)" in primevul|diversevul) ;; *) echo "DATASET=primevul|diversevul required" >&2; exit 2;; esac
endef
define pdbert_validate_seed
case "$(SEED)" in ""|*[!0-9]*) echo "nonnegative integer SEED required" >&2; exit 2;; *) ;; esac
endef
define pdbert_validate_model
test -f "$(PDBERT_MODEL_DIR)/pytorch_model.bin" || { echo "Official PDBERT model absent: $(PDBERT_MODEL_DIR)" >&2; exit 2; }; \
"$(PYTHON)" -m pipeline.pdbert.verify_model --model-dir "$(PDBERT_MODEL_DIR)" --release-manifest "$(PDBERT_RELEASE_MANIFEST)"
endef

# Stage 1: prepare model inputs with label-blind TEST rows.
pdbert-prepare:
	@set -euo pipefail; $(pdbert_validate_dataset); $(pdbert_validate_model); \
	test -f "$(PDBERT_COHORT_DIR)/_COMPLETE.json" || { echo "Missing cohort" >&2; exit 2; }; \
	test -f "$(PDBERT_PROTOCOL_DIR)/_COMPLETE.json" || { echo "Missing protocol" >&2; exit 2; }; \
	test -f "$(PDBERT_GRAPH_EFFECTIVE)/_COMPLETE.json" || { echo "Missing effective graphs" >&2; exit 2; }; \
	if test -f "$(PDBERT_PREPARED_DIR)/_COMPLETE.json"; then echo "PREPARED already complete: $(PDBERT_PREPARED_DIR)"; else \
		"$(PYTHON)" -m pipeline.pdbert.source --dataset "$(DATASET)" \
			--canonical-root "$(PDBERT_CANONICAL_ROOT)" --cohort-dir "$(PDBERT_COHORT_DIR)" \
			--protocol-dir "$(PDBERT_PROTOCOL_DIR)" --effective-dir "$(PDBERT_GRAPH_EFFECTIVE)" \
			--artifact-root "$(PDBERT_DATASET_ROOT)" --base-graph-root "$(PDBERT_GRAPH_BASE)" \
			--base-shard-count "$(PDBERT_GRAPH_SHARDS)" --model-dir "$(PDBERT_MODEL_DIR)" \
			--output-dir "$(PDBERT_PREPARED_DIR)" \
    --method-span-policy "$(PDBERT_METHOD_SPAN_POLICY)"; fi

# Stage 2: build the seed-independent TRAIN embedding cache.
pdbert-cache:
	@set -euo pipefail; $(pdbert_validate_dataset); $(pdbert_validate_model); \
	test -f "$(PDBERT_PREPARED_DIR)/_COMPLETE.json" || { echo "Missing prepared data: run make pdbert-prepare first" >&2; exit 2; }; \
	"$(PYTHON)" pipeline/timing_ledger.py run \
		--ledger-root "$(PDBERT_CACHE_DIR)/_timing" --recipe-key pdbert-cache \
		--seed 0 --device "$(PDBERT_DEVICE)" --config-source "$(PDBERT_CONFIG)" -- \
	"$(PYTHON)" -m pipeline.pdbert.cache --prepared "$(PDBERT_PREPARED_DIR)" \
		--model-dir "$(PDBERT_MODEL_DIR)" --cache-dir "$(PDBERT_CACHE_DIR)" \
		--device "$(PDBERT_DEVICE)" --precision "$(PDBERT_PRECISION)" \
		--threads "$(PDBERT_THREADS)" --shard-size "$(PDBERT_CACHE_SHARD_SIZE)" \
		--batch-size "$(PDBERT_CACHE_MAX_BATCH)" \
		--attention-budget "$(PDBERT_CACHE_ATTENTION_BUDGET)" \
		--long-batch "$(PDBERT_CACHE_LONG_BATCH)"

# Stage 3: pretrain one SSL seed from the completed cache.
pdbert-ssl-seed:
	@set -euo pipefail; $(pdbert_validate_dataset); $(pdbert_validate_seed); \
	test -f "$(PDBERT_CACHE_DIR)/_COMPLETE.json" || { echo "Missing SSL cache; run pdbert-cache explicitly" >&2; exit 2; }; \
	"$(PYTHON)" pipeline/timing_ledger.py run \
		--ledger-root "$(PDBERT_SSL_DIR)/_timing" --recipe-key pdbert-ssl-seed \
		--seed "$(SEED)" --device "$(PDBERT_DEVICE)" --config-source "$(PDBERT_CONFIG)" -- \
	"$(PYTHON)" -m pipeline.pdbert.ssl --cache-dir "$(PDBERT_CACHE_DIR)" \
		--output-dir "$(PDBERT_SSL_DIR)" --config "$(PDBERT_CONFIG)" \
		--seed "$(SEED)" --device "$(PDBERT_DEVICE)" --precision "$(PDBERT_PRECISION)"

# Stage 4: train one arm/seed, select by VALID AP; main also scores TEST without labels.
# Pilot runs stop at VALID.
pdbert-run-seed:
	@set -euo pipefail; $(pdbert_validate_dataset); $(pdbert_validate_seed); $(pdbert_validate_model); \
	case "$(ARM)" in A|B|C) ;; *) echo "ARM=A|B|C required" >&2; exit 2;; esac; \
	test -f "$(PDBERT_PREPARED_DIR)/_COMPLETE.json" || { echo "Missing prepared data; run pdbert-prepare first" >&2; exit 2; }; \
	if test "$(ARM)" = C; then \
   test -f "$(PDBERT_SSL_DIR)/_SSL_COMPLETE.json" || { echo "Missing SSL seed checkpoint: $(PDBERT_SSL_DIR)" >&2; exit 2; }; \
   test -f "$(PDBERT_CACHE_DIR)/_COMPLETE.json" || { echo "Missing SSL TRAIN cache: $(PDBERT_CACHE_DIR)" >&2; exit 2; }; fi; \
	"$(PYTHON)" pipeline/timing_ledger.py run \
		--ledger-root "$(PDBERT_SEED_DIR)/_timing" --recipe-key pdbert-run-seed \
		--seed "$(SEED)" --device "$(PDBERT_DEVICE)" --config-source "$(PDBERT_CONFIG)" -- \
	"$(PYTHON)" -m pipeline.pdbert.train run-seed --dataset "$(DATASET)" \
		--arm "$(ARM)" --seed "$(SEED)" --mode "$(PDBERT_MODE)" \
		--prepared "$(PDBERT_PREPARED_DIR)" --cohort-dir "$(PDBERT_COHORT_DIR)" \
		--model-dir "$(PDBERT_MODEL_DIR)" --ssl-dir "$(PDBERT_SSL_DIR)" \
		--cache-dir "$(PDBERT_CACHE_DIR)" \
		--output-dir "$(PDBERT_SEED_DIR)" --config "$(PDBERT_CONFIG)" \
		--device "$(PDBERT_DEVICE)" --precision "$(PDBERT_PRECISION)" --threads "$(PDBERT_THREADS)"

# Optional: regenerate TEST scores without retraining.
pdbert-score-test:
	@set -euo pipefail; $(pdbert_validate_dataset); $(pdbert_validate_seed); \
	case "$(ARM)" in A|B|C) ;; *) echo "ARM=A|B|C required" >&2; exit 2;; esac; \
	test -f "$(PDBERT_SEED_DIR)/_VALID_COMPLETE.json" || { echo "Missing completed VALID run" >&2; exit 2; }; \
	"$(PYTHON)" pipeline/timing_ledger.py run \
		--ledger-root "$(PDBERT_SEED_DIR)/_timing" --recipe-key pdbert-score-test \
		--seed "$(SEED)" --device "$(PDBERT_DEVICE)" --config-source "$(PDBERT_CONFIG)" -- \
	"$(PYTHON)" -m pipeline.pdbert.train score-test --dataset "$(DATASET)" \
		--arm "$(ARM)" --seed "$(SEED)" --mode "$(PDBERT_MODE)" \
		--prepared "$(PDBERT_PREPARED_DIR)" --cohort-dir "$(PDBERT_COHORT_DIR)" \
		--model-dir "$(PDBERT_MODEL_DIR)" --ssl-dir "$(PDBERT_SSL_DIR)" \
		--cache-dir "$(PDBERT_CACHE_DIR)" \
		--output-dir "$(PDBERT_SEED_DIR)" --config "$(PDBERT_CONFIG)" \
		--device "$(PDBERT_DEVICE)" --precision "$(PDBERT_PRECISION)" --threads "$(PDBERT_THREADS)"

# Stage 5: evaluate TEST scores against frozen labels.
pdbert-evaluate:
	@set -euo pipefail; $(pdbert_validate_dataset); $(pdbert_validate_seed); \
	case "$(ARM)" in A|B|C) ;; *) echo "ARM=A|B|C required" >&2; exit 2;; esac; \
	test -f "$(PDBERT_SEED_DIR)/_TEST_SCORES_COMPLETE.json" || { echo "Missing completed score-only TEST receipt" >&2; exit 2; }; \
	"$(PYTHON)" -m pipeline.pdbert.evaluate evaluate --dataset "$(DATASET)" \
		--seed-dir "$(PDBERT_SEED_DIR)" --cohort-dir "$(PDBERT_COHORT_DIR)" \
		--hard-dir "$(PDBERT_HARD_DIR)" --prepared-dir "$(PDBERT_PREPARED_DIR)" \
		--output-dir "$(PDBERT_SEED_DIR)/evaluation"

# Stage 6: summarize A/B/C results and paired bootstrap intervals.
pdbert-summary:
	@set -euo pipefail; $(pdbert_validate_dataset); \
	case "$(PDBERT_MODE)" in main) ;; *) echo "pdbert-summary only reports MAIN TEST scores" >&2; exit 2;; esac; \
	"$(PYTHON)" -m pipeline.pdbert.evaluate summary --dataset "$(DATASET)" \
		--cohort-dir "$(PDBERT_COHORT_DIR)" --run-root "$(PDBERT_RUN_ROOT)" \
		--ssl-root "$(PDBERT_SSL_ROOT)" --cache-dir "$(PDBERT_CACHE_DIR)" \
		--seeds "$(PDBERT_SUMMARY_SEEDS)" --resamples "$(PDBERT_BOOTSTRAP_RESAMPLES)" \
		--output-dir "$(PDBERT_SUMMARY_DIR)"
