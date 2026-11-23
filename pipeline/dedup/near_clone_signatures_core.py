from __future__ import annotations
"""Multi-k token shingles and KMV-16 signatures from canonical source."""
import base64
import hashlib
from pathlib import Path
from pipeline.artifact_io import iter_jsonl, write_jsonl
from pipeline.dedup.dedup_primitives import (
    SourcePolicy, artifact_stage, publish, require
)
from pipeline.dedup.source_normalization import conservative_source_tokens

SHINGLE_SIZES = (5, 7, 9)
SIGNATURE_POLICY = {"kmv_sketch_size": 16, "shingle_sizes": SHINGLE_SIZES}


def _shingle_hashes(tokens: tuple[str, ...], size: int, person: bytes) -> set[int]:
    if len(tokens) < size:
        return set()
    hashes: set[int] = set()
    for index in range(len(tokens) - size + 1):
        payload = "\x1f".join(tokens[index : index + size]).encode("utf-8")
        digest = hashlib.blake2b(
            payload,
            digest_size=16,
            person=person,
        ).digest()
        hashes.add(int.from_bytes(digest, "big"))
    return hashes


def _kmv_signature(shingle_hashes: set[int]) -> tuple[int, ...]:
    if not shingle_hashes:
        return ()
    return tuple(sorted(shingle_hashes)[: SIGNATURE_POLICY["kmv_sketch_size"]])


def _encode_signature(signature: tuple[int, ...]) -> str | None:
    if not signature:
        return None
    raw = b"".join(value.to_bytes(16, "big") for value in signature)
    return base64.b64encode(raw).decode("ascii")


def _decode_signature(value: str | None) -> tuple[int, ...]:
    if value is None:
        return ()
    raw = base64.b64decode(value)
    if len(raw) % 16:
        raise ValueError("invalid KMV signature length")
    signature = tuple(
        int.from_bytes(raw[index : index + 16], "big")
        for index in range(0, len(raw), 16)
    )
    if len(signature) > SIGNATURE_POLICY["kmv_sketch_size"]:
        raise ValueError("KMV signature exceeds policy size")
    return signature


def build_source_signatures(policy: SourcePolicy, *, canonical_root: Path,
                     hard_dir: Path, output_dir: Path):
    hard_summary, hard_sha = require(hard_dir, policy, "hard")
    paths, source_hashes, _ = policy.canonical_files(canonical_root)
    if source_hashes != hard_summary["inputs"]["canonical"]:
        raise ValueError("canonical/hard source identity mismatch")
    valid = {row["sample_id"] for row in iter_jsonl(hard_dir / "sample_keys.jsonl")
             if row["eligible"]}
    with artifact_stage(output_dir) as stage:
        files, counts = [], {}
        # Run each k sequentially to avoid retaining three full-corpus
        # signature tables in RAM simultaneously.
        for k in SHINGLE_SIZES:
            result, seen = [], set()
            for path in paths:
                for record in iter_jsonl(path):
                    sid = record["id"]
                    if sid not in valid:
                        continue
                    if sid in seen:
                        raise ValueError("duplicate canonical sample")
                    seen.add(sid)
                    tokens = conservative_source_tokens(record["code"])
                    hashes = _shingle_hashes(tokens, k, policy.shingle_person)
                    result.append({
                        "sample_id": sid, "unique_shingles": len(hashes),
                        "kmv_b64": _encode_signature(_kmv_signature(hashes)),
                    })
            if seen != valid:
                raise ValueError("missing canonical signature IDs")
            result.sort(key=lambda row: row["sample_id"])
            filename = f"sample_signatures_k{k}.jsonl"
            write_jsonl(stage / filename, result)
            files.append(filename)
            counts[str(k)] = {
                "eligible": len(result),
                "nonempty": sum(row["kmv_b64"] is not None for row in result),
            }
        publish(stage, policy, "signatures", {"hard": hard_sha}, files,
                {"by_k": counts}, {"shingle_sizes": list(SHINGLE_SIZES),
                                   "kmv": SIGNATURE_POLICY["kmv_sketch_size"],
                                   "short_source": "no_k_token_shingles"})
