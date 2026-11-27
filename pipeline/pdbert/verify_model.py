"""Check the six official PDBERT runtime files against the release manifest.

Never silently substitute a CodeBERT/RoBERTa or safetensors/tokenizer override.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from pipeline.pdbert.common import read_json, safe_model_identity

DEFAULT_RELEASE = (
    Path(__file__).resolve().parents[2] / "config/baselines/primevul/pdbert_release_v1.json"
)


def verify_official_model(model_dir, manifest_path=DEFAULT_RELEASE):
    model_dir = Path(model_dir)
    release = read_json(Path(manifest_path))

    if (model_dir / "tokenizer.json").exists() or (model_dir / "model.safetensors").exists():
        raise ValueError(
            "unexpected tokenizer/safetensors override in official PDBERT model directory"
        )
    actual = safe_model_identity(model_dir)
    for name, sha in actual.items():
        expected = release["files"][name]
        if sha != expected["sha256"] or (model_dir / name).stat().st_size != expected["bytes"]:
            raise ValueError(f"PDBERT official release file mismatch: {name}")
    return actual


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-dir", required=True, type=Path)
    ap.add_argument("--release-manifest", default=DEFAULT_RELEASE, type=Path)
    args = ap.parse_args()
    result = verify_official_model(args.model_dir, args.release_manifest)
    print(f"Official PDBERT verified: {len(result)} pinned runtime files", flush=True)


if __name__ == "__main__":
    main()
