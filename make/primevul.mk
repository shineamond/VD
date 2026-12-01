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
PRIMEVUL_REVISION_METADATA ?= $(DATA_ROOT)/processed/primevul/revision_metadata_rebuilt_v1

.PHONY: primevul-adapt primevul-build-revision-metadata primevul-file-contents-manifest primevul-file-contents-sync primevul-ingest primevul-release primevul-source-context primevul-v01-release

primevul-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_ORIGINAL_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_ORIGINAL_RAW)" --output "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)"

primevul-v01-release:
	python3 scripts/build_release_manifest.py --descriptor "$(PRIMEVUL_V01_RELEASE_DESCRIPTOR)" --raw-dir "$(PRIMEVUL_V01_RAW)" --output "$(PRIMEVUL_V01_RELEASE_MANIFEST)"

primevul-adapt:
	python3 pipeline/adapter/primevul.py --original-dir "$(PRIMEVUL_ORIGINAL_RAW)" --v01-dir "$(PRIMEVUL_V01_RAW)" --original-release-manifest "$(PRIMEVUL_ORIGINAL_RELEASE_MANIFEST)" --v01-release-manifest "$(PRIMEVUL_V01_RELEASE_MANIFEST)" --output-dir "$(PRIMEVUL_CANONICALIZED)"

primevul-file-contents-sync:
	python3 scripts/sync_primevul_file_contents.py --folder-id 1L-k6UxsJ98lY8PB8QAskl-cVK5P5QTTi --output-dir "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --index-output "$(PRIMEVUL_FILE_CONTENTS_INDEX)"

primevul-file-contents-manifest:
	python3 scripts/build_primevul_file_contents_manifest.py --descriptor "$(PRIMEVUL_FILE_CONTENTS_DESCRIPTOR)" --drive-index "$(PRIMEVUL_FILE_CONTENTS_INDEX)" --root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --output "$(PRIMEVUL_FILE_CONTENTS_MANIFEST)"

primevul-source-context:
	python3 pipeline/source/primevul_source_context.py --canonical-dir "$(PRIMEVUL_CANONICALIZED)/canonical" --v01-dir "$(PRIMEVUL_V01_RAW)" --file-root "$(PRIMEVUL_FILE_CONTENTS_ROOT)" --tree-manifest "$(PRIMEVUL_FILE_CONTENTS_MANIFEST)" --output-dir "$(PRIMEVUL_SOURCE_CONTEXT)"

# Reuse revision rows, including legacy artifacts without receipts.
primevul-build-revision-metadata:
	@set -euo pipefail; \
	out="$(PRIMEVUL_REVISION_METADATA)"; \
	if [[ -s "$$out/primevul_revision_metadata.jsonl" ]]; then exit 0; fi; \
	if [[ -e "$$out" ]]; then \
		echo "partial revision metadata exists: $$out" >&2; exit 2; \
	fi; \
	python3 pipeline/source/build_primevul_revision_metadata.py \
		--raw-dir "$(PRIMEVUL_V01_RAW)" --output-dir "$$out"

# Workflow targets intentionally call standalone stages in order.
# Individual stage targets above never rebuild their upstream inputs.
primevul-ingest:
	$(MAKE) primevul-release
	$(MAKE) primevul-v01-release
	$(MAKE) primevul-adapt
	$(MAKE) primevul-file-contents-manifest
	$(MAKE) primevul-source-context
	$(MAKE) primevul-build-revision-metadata
