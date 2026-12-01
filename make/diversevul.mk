DIVERSEVUL_RAW_ROOT ?= $(DATA_ROOT)/raw/diversevul
DIVERSEVUL_RELEASE_DESCRIPTOR := manifests/releases/sources/diversevul_20230702.json
DIVERSEVUL_RELEASE_MANIFEST := manifests/releases/diversevul_20230702.json
DIVERSEVUL_PROCESSED_ROOT ?= $(DATA_ROOT)/processed/diversevul
DIVERSEVUL_CANONICALIZED ?= $(DIVERSEVUL_PROCESSED_ROOT)/canonical

.PHONY: \
	diversevul-release \
	diversevul-adapt \
	diversevul-ingest

diversevul-release:
	python3 scripts/build_release_manifest.py \
		--descriptor "$(DIVERSEVUL_RELEASE_DESCRIPTOR)" \
		--raw-dir "$(DIVERSEVUL_RAW_ROOT)" \
		--output "$(DIVERSEVUL_RELEASE_MANIFEST)"

diversevul-adapt:
	@set -euo pipefail; \
	mkdir -p "$(DIVERSEVUL_PROCESSED_ROOT)"; \
	if [[ -e "$(DIVERSEVUL_CANONICALIZED)" && ! -f "$(DIVERSEVUL_CANONICALIZED)/_COMPLETE.json" ]]; then \
		echo "partial adapter artifact exists: $(DIVERSEVUL_CANONICALIZED)" >&2; exit 2; \
	fi; \
	if [[ ! -f "$(DIVERSEVUL_CANONICALIZED)/_COMPLETE.json" ]]; then \
		python3 pipeline/adapter/diversevul.py \
			--raw-dir "$(DIVERSEVUL_RAW_ROOT)" \
			--release-manifest "$(DIVERSEVUL_RELEASE_MANIFEST)" \
			--output-dir "$(DIVERSEVUL_CANONICALIZED)"; \
	fi

# Workflow targets intentionally call standalone stages in order.
# Individual stage targets above never rebuild their upstream inputs.
diversevul-ingest:
	$(MAKE) diversevul-release
	$(MAKE) diversevul-adapt
