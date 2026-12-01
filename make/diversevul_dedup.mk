DIVERSEVUL_DEDUP_CANONICAL ?= $(DIVERSEVUL_CANONICALIZED)
DIVERSEVUL_DEDUP_WORKERS ?= 2
DIVERSEVUL_DEDUP_NEAR_K ?= 9
DIVERSEVUL_DEDUP_NEAR_THRESHOLD ?= 0.975
DIVERSEVUL_DEDUP_HARD ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/diversevul_hard_equivalence_v5
DIVERSEVUL_DEDUP_SIGNATURES ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/diversevul_near_clone_signature_audit_v6
DIVERSEVUL_DEDUP_NEAR_EXACT ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/diversevul_near_clone_exact_audit_v7
DIVERSEVUL_DEDUP_NEAR_RELATIONS ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/diversevul_near_clone_relations_v8
DIVERSEVUL_DEDUP_FAMILIES ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/diversevul_final_function_family_relations_v8
DIVERSEVUL_DEDUP_SPLIT ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/diversevul_family_split_audit_v5
DIVERSEVUL_DEDUP_PROTOCOL ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/diversevul_family_protocol_pools_v5
DIVERSEVUL_DEDUP_COHORT ?= $(DIVERSEVUL_GIT_ARTIFACT_ROOT)/diversevul_evaluation_cohort_v1
DIVERSEVUL_EVAL_EXPECT_TEST_TOTAL ?= 33057
DIVERSEVUL_EVAL_EXPECT_TEST_MIXED ?= 364
DIVERSEVUL_EVAL_EXPECT_VALID_FAMILIES ?= 55
DIVERSEVUL_EVAL_EXPECT_TEST_FAMILIES ?= 50

.PHONY: \
	diversevul-hard-equivalence \
	diversevul-near-clone-signature-audit \
	diversevul-near-clone-exact-audit \
	diversevul-near-clone-relations \
	diversevul-final-function-family-relations \
	diversevul-family-split-audit \
	diversevul-family-protocol-pools \
	diversevul-evaluation-cohort \
	diversevul-dedup

# Stage 1: build hard source equivalence.
diversevul-hard-equivalence:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_DEDUP_HARD)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/build_diversevul_hard_equivalence.py --canonical-root "$(DIVERSEVUL_DEDUP_CANONICAL)" --output-dir "$(DIVERSEVUL_DEDUP_HARD)"; \
	fi

# Stage 2: audit near-clone signatures.
diversevul-near-clone-signature-audit:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_DEDUP_SIGNATURES)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/audit_diversevul_near_clone_signatures.py --canonical-root "$(DIVERSEVUL_DEDUP_CANONICAL)" --hard-dir "$(DIVERSEVUL_DEDUP_HARD)" --output-dir "$(DIVERSEVUL_DEDUP_SIGNATURES)"; \
	fi

# Stage 3: verify exact near-clone similarities.
diversevul-near-clone-exact-audit:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_DEDUP_NEAR_EXACT)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/audit_diversevul_near_clone_exact.py --canonical-root "$(DIVERSEVUL_DEDUP_CANONICAL)" --hard-dir "$(DIVERSEVUL_DEDUP_HARD)" --signatures-dir "$(DIVERSEVUL_DEDUP_SIGNATURES)" --output-dir "$(DIVERSEVUL_DEDUP_NEAR_EXACT)" --workers "$(DIVERSEVUL_DEDUP_WORKERS)"; \
	fi

# Stage 4: freeze selected near-clone relations.
diversevul-near-clone-relations:
	@set -euo pipefail; \
	test -n "$(strip $(DIVERSEVUL_DEDUP_NEAR_K))" && test -n "$(strip $(DIVERSEVUL_DEDUP_NEAR_THRESHOLD))" || { echo "select DIVERSEVUL_DEDUP_NEAR_K and DIVERSEVUL_DEDUP_NEAR_THRESHOLD before freezing" >&2; exit 2; }; \
	out="$(DIVERSEVUL_DEDUP_NEAR_RELATIONS)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
		$(PYTHON) -c 'import json,sys; p=json.load(open(sys.argv[1]))["policy"]; assert p["shingle_size"] == int(sys.argv[2]) and abs(p["threshold"] - float(sys.argv[3])) < 1e-12, "existing near relations use different k/threshold"' "$$out/summary.json" "$(DIVERSEVUL_DEDUP_NEAR_K)" "$(DIVERSEVUL_DEDUP_NEAR_THRESHOLD)"; \
	else \
		$(PYTHON) pipeline/dedup/freeze_diversevul_near_clone_relations.py --exact-dir "$(DIVERSEVUL_DEDUP_NEAR_EXACT)" --output-dir "$(DIVERSEVUL_DEDUP_NEAR_RELATIONS)" --k "$(DIVERSEVUL_DEDUP_NEAR_K)" --threshold "$(DIVERSEVUL_DEDUP_NEAR_THRESHOLD)"; \
	fi

# Stage 5: build final function families.
diversevul-final-function-family-relations:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_DEDUP_FAMILIES)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/build_diversevul_final_function_families.py --hard-dir "$(DIVERSEVUL_DEDUP_HARD)" --near-dir "$(DIVERSEVUL_DEDUP_NEAR_RELATIONS)" --output-dir "$(DIVERSEVUL_DEDUP_FAMILIES)"; \
	fi

# Stage 6: audit source-only split.
diversevul-family-split-audit:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_DEDUP_SPLIT)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/audit_diversevul_family_split.py --hard-dir "$(DIVERSEVUL_DEDUP_HARD)" --families-dir "$(DIVERSEVUL_DEDUP_FAMILIES)" --output-dir "$(DIVERSEVUL_DEDUP_SPLIT)"; \
	fi

# Stage 7: freeze protocol pools.
diversevul-family-protocol-pools:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_DEDUP_PROTOCOL)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/freeze_diversevul_family_pools.py --hard-dir "$(DIVERSEVUL_DEDUP_HARD)" --near-dir "$(DIVERSEVUL_DEDUP_NEAR_RELATIONS)" --families-dir "$(DIVERSEVUL_DEDUP_FAMILIES)" --split-dir "$(DIVERSEVUL_DEDUP_SPLIT)" --output-dir "$(DIVERSEVUL_DEDUP_PROTOCOL)"; \
	fi

# Stage 8: freeze evaluation cohort.
diversevul-evaluation-cohort:
	@set -euo pipefail; \
	out="$(DIVERSEVUL_DEDUP_COHORT)"; \
	if [[ -e "$$out" ]]; then \
		test -f "$$out/_COMPLETE.json" || { echo "partial immutable artifact $$out" >&2; exit 2; }; \
	else \
		$(PYTHON) pipeline/dedup/freeze_evaluation_cohort.py --dataset diversevul --hard-dir "$(DIVERSEVUL_DEDUP_HARD)" --families-dir "$(DIVERSEVUL_DEDUP_FAMILIES)" --protocol-dir "$(DIVERSEVUL_DEDUP_PROTOCOL)" --output-dir "$(DIVERSEVUL_DEDUP_COHORT)" --expect-test-total "$(DIVERSEVUL_EVAL_EXPECT_TEST_TOTAL)" --expect-test-mixed-label "$(DIVERSEVUL_EVAL_EXPECT_TEST_MIXED)" --expect-valid-families "$(DIVERSEVUL_EVAL_EXPECT_VALID_FAMILIES)" --expect-test-families "$(DIVERSEVUL_EVAL_EXPECT_TEST_FAMILIES)"; \
	fi

# Explicit orchestration. Stage targets themselves have no upstream Make deps.
diversevul-dedup:
	$(MAKE) diversevul-hard-equivalence
	$(MAKE) diversevul-near-clone-signature-audit
	$(MAKE) diversevul-near-clone-exact-audit
	$(MAKE) diversevul-near-clone-relations
	$(MAKE) diversevul-final-function-family-relations
	$(MAKE) diversevul-family-split-audit
	$(MAKE) diversevul-family-protocol-pools
	$(MAKE) diversevul-evaluation-cohort
