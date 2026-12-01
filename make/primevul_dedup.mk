PRIMEVUL_DEDUP_CANONICAL ?= $(PRIMEVUL_CANONICALIZED)
PRIMEVUL_DEDUP_WORKERS ?= 4
PRIMEVUL_DEDUP_NEAR_K ?= 9
PRIMEVUL_DEDUP_NEAR_THRESHOLD ?= 0.975
PRIMEVUL_DEDUP_HARD ?= $(PRIMEVUL_ARTIFACT_ROOT)/primevul_hard_equivalence_v5
PRIMEVUL_DEDUP_SIGNATURES ?= $(PRIMEVUL_ARTIFACT_ROOT)/primevul_near_clone_signature_audit_v6
PRIMEVUL_DEDUP_NEAR_EXACT ?= $(PRIMEVUL_ARTIFACT_ROOT)/primevul_near_clone_exact_audit_v7
PRIMEVUL_DEDUP_NEAR_RELATIONS ?= $(PRIMEVUL_ARTIFACT_ROOT)/primevul_near_clone_relations_v7
PRIMEVUL_DEDUP_FAMILIES ?= $(PRIMEVUL_ARTIFACT_ROOT)/primevul_final_function_family_relations_v4
PRIMEVUL_DEDUP_SPLIT ?= $(PRIMEVUL_ARTIFACT_ROOT)/primevul_split_audit_v3
PRIMEVUL_DEDUP_PROTOCOL ?= $(PRIMEVUL_ARTIFACT_ROOT)/primevul_protocol_pools_v10
PRIMEVUL_DEDUP_COHORT ?= $(PRIMEVUL_ARTIFACT_ROOT)/primevul_evaluation_cohort_v1
PRIMEVUL_EVAL_EXPECT_TEST_TOTAL ?= 25825
PRIMEVUL_EVAL_EXPECT_TEST_CROSS_FAMILY ?= 1101
PRIMEVUL_EVAL_EXPECT_TEST_OFFICIAL_PAIRS ?= 564

.PHONY: \
	primevul-hard-equivalence \
	primevul-near-clone-signature-audit \
	primevul-near-clone-exact-audit \
	primevul-near-clone-relations \
	primevul-final-function-family-relations \
	primevul-source-split-audit \
	primevul-protocol-pools \
	primevul-evaluation-cohort \
	primevul-dedup

# Stage 1: build hard source equivalence.
primevul-hard-equivalence:
	@set -euo pipefail; \
	out="$(PRIMEVUL_DEDUP_HARD)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/build_primevul_hard_equivalence.py --canonical-root "$(PRIMEVUL_DEDUP_CANONICAL)" --output-dir "$(PRIMEVUL_DEDUP_HARD)"; \
	fi

# Stage 2: audit near-clone signatures.
primevul-near-clone-signature-audit:
	@set -euo pipefail; \
	out="$(PRIMEVUL_DEDUP_SIGNATURES)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/audit_primevul_near_clone_signatures.py --canonical-root "$(PRIMEVUL_DEDUP_CANONICAL)" --hard-dir "$(PRIMEVUL_DEDUP_HARD)" --output-dir "$(PRIMEVUL_DEDUP_SIGNATURES)"; \
	fi

# Stage 3: verify exact near-clone similarities.
primevul-near-clone-exact-audit:
	@set -euo pipefail; \
	out="$(PRIMEVUL_DEDUP_NEAR_EXACT)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/audit_primevul_near_clone_exact.py --canonical-root "$(PRIMEVUL_DEDUP_CANONICAL)" --hard-dir "$(PRIMEVUL_DEDUP_HARD)" --signatures-dir "$(PRIMEVUL_DEDUP_SIGNATURES)" --output-dir "$(PRIMEVUL_DEDUP_NEAR_EXACT)" --workers "$(PRIMEVUL_DEDUP_WORKERS)"; \
	fi

# Stage 4: freeze selected near-clone relations.
primevul-near-clone-relations:
	@set -euo pipefail; \
	test -n "$(strip $(PRIMEVUL_DEDUP_NEAR_K))" && test -n "$(strip $(PRIMEVUL_DEDUP_NEAR_THRESHOLD))" || { echo "select PRIMEVUL_DEDUP_NEAR_K and PRIMEVUL_DEDUP_NEAR_THRESHOLD before freezing" >&2; exit 2; }; \
	out="$(PRIMEVUL_DEDUP_NEAR_RELATIONS)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
		$(PYTHON) -c 'import json,sys; p=json.load(open(sys.argv[1]))["policy"]; assert p["shingle_size"] == int(sys.argv[2]) and abs(p["threshold"] - float(sys.argv[3])) < 1e-12, "existing near relations use different k/threshold"' "$$out/summary.json" "$(PRIMEVUL_DEDUP_NEAR_K)" "$(PRIMEVUL_DEDUP_NEAR_THRESHOLD)"; \
	else \
		$(PYTHON) pipeline/dedup/freeze_primevul_near_clone_relations.py --exact-dir "$(PRIMEVUL_DEDUP_NEAR_EXACT)" --output-dir "$(PRIMEVUL_DEDUP_NEAR_RELATIONS)" --k "$(PRIMEVUL_DEDUP_NEAR_K)" --threshold "$(PRIMEVUL_DEDUP_NEAR_THRESHOLD)"; \
	fi

# Stage 5: build final function families.
primevul-final-function-family-relations:
	@set -euo pipefail; \
	out="$(PRIMEVUL_DEDUP_FAMILIES)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/build_primevul_final_function_families.py --hard-dir "$(PRIMEVUL_DEDUP_HARD)" --near-dir "$(PRIMEVUL_DEDUP_NEAR_RELATIONS)" --output-dir "$(PRIMEVUL_DEDUP_FAMILIES)"; \
	fi

# Stage 6: audit source-only split.
primevul-source-split-audit:
	@set -euo pipefail; \
	out="$(PRIMEVUL_DEDUP_SPLIT)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/build_primevul_protocol_pools.py --hard-dir "$(PRIMEVUL_DEDUP_HARD)" --families-dir "$(PRIMEVUL_DEDUP_FAMILIES)" --output-dir "$(PRIMEVUL_DEDUP_SPLIT)" --split-only; \
	fi

# Stage 7: freeze protocol pools.
primevul-protocol-pools:
	@set -euo pipefail; \
	out="$(PRIMEVUL_DEDUP_PROTOCOL)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/build_primevul_protocol_pools.py --hard-dir "$(PRIMEVUL_DEDUP_HARD)" --near-dir "$(PRIMEVUL_DEDUP_NEAR_RELATIONS)" --families-dir "$(PRIMEVUL_DEDUP_FAMILIES)" --split-dir "$(PRIMEVUL_DEDUP_SPLIT)" --output-dir "$(PRIMEVUL_DEDUP_PROTOCOL)"; \
	fi

# Stage 8: freeze evaluation cohort.
primevul-evaluation-cohort:
	@set -euo pipefail; \
	out="$(PRIMEVUL_DEDUP_COHORT)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/freeze_evaluation_cohort.py --dataset primevul --hard-dir "$(PRIMEVUL_DEDUP_HARD)" --families-dir "$(PRIMEVUL_DEDUP_FAMILIES)" --protocol-dir "$(PRIMEVUL_DEDUP_PROTOCOL)" --output-dir "$(PRIMEVUL_DEDUP_COHORT)" --expect-test-total "$(PRIMEVUL_EVAL_EXPECT_TEST_TOTAL)" --expect-test-cross-split-family "$(PRIMEVUL_EVAL_EXPECT_TEST_CROSS_FAMILY)" --expect-test-official-pairs "$(PRIMEVUL_EVAL_EXPECT_TEST_OFFICIAL_PAIRS)"; \
	fi

# Explicit orchestration. Stage targets themselves have no upstream Make deps.
primevul-dedup:
	$(MAKE) primevul-hard-equivalence
	$(MAKE) primevul-near-clone-signature-audit
	$(MAKE) primevul-near-clone-exact-audit
	$(MAKE) primevul-near-clone-relations
	$(MAKE) primevul-final-function-family-relations
	$(MAKE) primevul-source-split-audit
	$(MAKE) primevul-protocol-pools
	$(MAKE) primevul-evaluation-cohort
