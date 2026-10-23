"""Exact cross-dataset 7-shingle near-clone audit over preflight-surviving MegaVul G2.

A single complete prefix filter at 0.90 enumerates candidate pairs for
four exact-Jaccard thresholds, including the 0.95 baseline.
This is soft leakage evidence, not hard equivalence or training authority.
"""

from __future__ import annotations

import argparse
import heapq
import json
from array import array
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pipeline.artifact_io import (
    atomic_write_bytes, iter_jsonl, pretty_json_bytes, sha256_file, write_jsonl,
)
from pipeline.dedup import (
    audit_megavul_cross_dataset_leakage_preflight as preflight,
    audit_primevul_near_clone_signatures as prime_signatures,
    cpu_tensor_resource_core as resource,
    megavul_near_clone_common as mega_common,
    near_clone_signatures_core as signatures,
)
from pipeline.dedup.diversevul_dedup_common import (
    load_canonical_classification, validate_completed_artifact,
)
from pipeline.dedup.source_normalization import (
    NORMALIZATION_POLICY, conservative_source_tokens,
)

ARTIFACT = {"name": "megavul_cross_dataset_near_clone_audit", "version": 3}
SHINGLE_SIZE = 7
THRESHOLDS_MILLI = (900, 925, 940, 950)
THRESHOLD_MILLI = THRESHOLDS_MILLI[0]
BASELINE_MILLI = 950
SHINGLE_PERSON = b"MVXNEARv1"
MAX_PROTECTED_SHINGLE_BYTES = 2 * 1024**3
MAX_CANDIDATE_PAIRS = 8_000_000
MAX_PREFIX_POSTINGS = 8_000_000
REVIEW_LIMIT = 100


def canonical_sources(roots: dict[str, Path]) -> tuple[dict[str, list[Path]], dict]:
    mega_paths, mega_hashes = mega_common.canonical_paths(roots["mega_canonical"])
    pv_paths, pv_hashes = prime_signatures._canonical_paths(roots["pv_canonical"])
    _, dv_path, dv_hashes = load_canonical_classification(roots["dv_canonical"])
    return (
        {"mega": mega_paths, "primevul": pv_paths, "diversevul": [dv_path]},
        {"mega": mega_hashes, "primevul": pv_hashes, "diversevul": dv_hashes},
    )


def shingles(code: str) -> set[int]:
    tokens = conservative_source_tokens(code)
    return signatures._shingle_hashes(tokens, SHINGLE_SIZE, SHINGLE_PERSON)


def prefix_size(count: int, threshold_milli: int = THRESHOLD_MILLI) -> int:
    """Jaccard >= t implies overlap >= ceil(t * max(lengths))."""
    return count - (threshold_milli * count + 999) // 1000 + 1


def packed(values: set[int]) -> bytes:
    return b"".join(value.to_bytes(16, "big") for value in sorted(values))


def _read_canonical(
    paths: list[Path], wanted: set[str],
):
    """Scan each source once; never silently drop/duplicate a wanted sample."""
    seen: set[str] = set()
    for path in paths:
        for row in iter_jsonl(path):
            sid = row.get("id")
            if sid not in wanted:
                continue
            if sid in seen or not isinstance(row.get("code"), str):
                raise ValueError(f"duplicate/malformed canonical source: {sid}")
            seen.add(sid)
            yield sid, row["code"]
    if seen != wanted:
        raise ValueError(f"canonical source coverage mismatch: {len(wanted - seen)}")


class ProtectedPrefixIndex:
    def __init__(self, max_bytes: int):
        self.ids: list[tuple[str, str]] = []
        self.counts: list[int] = []
        self.payloads: list[bytes] = []
        self.postings: dict[int, array] = defaultdict(lambda: array("I"))
        self.byte_count = 0
        self.max_bytes = max_bytes
        self.short_sources = 0
        self.posting_entries = 0

    def add(self, dataset: str, sample_id: str, values: set[int]) -> None:
        count = len(values)
        if not count:
            self.short_sources += 1
            return
        encoded = packed(values)
        self.byte_count += len(encoded)
        if self.byte_count > self.max_bytes:
            raise ValueError("cross-dataset protected-shingle RAM budget exceeded")
        index = len(self.ids)
        self.ids.append((dataset, sample_id))
        self.counts.append(count)
        self.payloads.append(encoded)
        for value in sorted(values)[:prefix_size(count)]:
            self.postings[value].append(index)
            self.posting_entries += 1
            if self.posting_entries > MAX_PREFIX_POSTINGS:
                raise ValueError("protected prefix-posting RAM budget exceeded")

    @lru_cache(maxsize=64)
    def exact(self, index: int) -> frozenset[int]:
        encoded = self.payloads[index]
        return frozenset(
            int.from_bytes(encoded[pos:pos + 16], "big")
            for pos in range(0, len(encoded), 16)
        )

    def candidates(
        self, values: set[int], remaining_budget: int | None = None,
    ) -> set[int]:
        n = len(values)
        if not n:
            return set()
        result: set[int] = set()
        for value in sorted(values)[:prefix_size(n)]:
            for idx in self.postings.get(value, ()):
                m = self.counts[idx]
                if min(n, m) * 1000 >= THRESHOLD_MILLI * max(n, m):
                    result.add(idx)
                    if remaining_budget is not None and len(result) > remaining_budget:
                        raise ValueError("cross-dataset candidate-pair budget exceeded")
        return result


def _preflight_universe(
    roots: dict[str, Path],
) -> tuple[set[str], dict[str, str], dict[str, Any], dict[str, set[str]]]:
    preflight.check_existing(
        roots={name: roots[name] for name in (
            *preflight.INPUT_ARTIFACTS, "mega_effective", "pv_effective",
            "dv_effective",
        )},
        output_dir=roots["preflight"],
    )
    summary, _ = validate_completed_artifact(
        roots["preflight"], preflight.ARTIFACT
    )
    if (
        summary["scope"]["cross_dataset_near_clone_complete"] is not False
        or summary["scope"]["universal_pool_frozen"] is not False
    ):
        raise ValueError("expected an unfrozen exact/lineage preflight")
    banned = set()
    for row in iter_jsonl(
        roots["preflight"] / "quarantined_g2_families.jsonl"
    ):
        fid = row["family_component_id"]
        if fid in banned:
            raise ValueError("duplicate preflight quarantined G2 family")
        banned.add(fid)
    if len(banned) != summary["census"]["quarantined_g2_families"]:
        raise ValueError("preflight family quarantine census mismatch")
    family_of: dict[str, str] = {}
    eligible: set[str] = set()
    for row in iter_jsonl(
        roots["mega_g2"] / "sample_family_membership.jsonl"
    ):
        sid, fid = row["sample_id"], row["family_component_id"]
        if sid in family_of:
            raise ValueError("duplicate MegaVul G2 membership")
        family_of[sid] = fid
        if fid not in banned:
            eligible.add(sid)
    if len(family_of) != summary["census"]["mega_post_cap"]:
        raise ValueError("MegaVul closed-world membership census mismatch")
    clean = set(family_of)
    for row in iter_jsonl(
        roots["mega_hard"] / "same_label_aliases.jsonl"
    ):
        clean.discard(row["alias_sample_id"])
    for row in iter_jsonl(
        roots["mega_hard"] / "conflicting_label_components.jsonl"
    ):
        for sid in row["member_ids"]:
            clean.discard(sid)
    if (
        len(clean) != summary["census"]["mega_internal_clean"]
        or len(eligible & clean)
        != summary["census"]["clean_remaining_before_cross_near_clone"]
    ):
        raise ValueError("preflight clean/unquarantined universe mismatch")
    _, loaded = preflight._inputs({
        name: roots[name] for name in preflight.INPUT_ARTIFACTS
    })
    protected, _, _, counts = preflight._protected(
        roots, loaded
    )
    if counts != summary["sources"]:
        raise ValueError("preflight protected evaluation universe changed")
    return eligible, family_of, summary, {
        key: set(value) for key, value in protected.items()
    }


def _better(a: dict[str, Any], b: dict[str, Any]) -> bool:
    left = a["shared_shingles"] * b["union_shingles"]
    right = b["shared_shingles"] * a["union_shingles"]
    return left > right or (
        left == right
        and (a["protected_dataset"], a["protected_sample_id"])
        < (b["protected_dataset"], b["protected_sample_id"])
    )


def _score(
    index: ProtectedPrefixIndex,
    paths: list[Path],
    eligible: set[str],
    family_of: dict[str, str],
    max_candidate_pairs: int,
) -> tuple[dict[int, list[dict]], dict[int, list[dict]], dict[int, dict]]:
    best: dict[str, dict] = {}
    counts: dict[int, Counter] = {
        threshold: Counter({
            "accepted_pairs": 0,
            "accepted_pairs_primevul": 0,
            "accepted_pairs_diversevul": 0,
        })
        for threshold in THRESHOLDS_MILLI
    }
    # Review queues only sample candidate pairs near each threshold.
    # Below-threshold review queues are not an exhaustive pair census.
    boundaries: dict[int, list[tuple[int, str, str, str, dict]]] = {
        threshold: [] for threshold in THRESHOLDS_MILLI
    }
    candidates_total = 0
    short_megavul_sources = 0
    for sid, code in _read_canonical(paths, eligible):
        values = shingles(code)
        if not values:
            short_megavul_sources += 1
            continue
        candidates = index.candidates(
            values, max_candidate_pairs - candidates_total
        )
        candidates_total += len(candidates)
        for idx in sorted(candidates):
            shared = len(values.intersection(index.exact(idx)))
            union = len(values) + index.counts[idx] - shared
            if union <= 0:
                raise ValueError("zero exact shingle union")
            ds, ref = index.ids[idx]
            record = {
                "sample_id": sid, "g2_family_component_id": family_of[sid],
                "protected_dataset": ds, "protected_sample_id": ref,
                "shared_shingles": shared, "union_shingles": union,
                "exact_jaccard": shared / union,
            }
            if 1000 * shared >= THRESHOLD_MILLI * union:
                if sid not in best or _better(record, best[sid]):
                    best[sid] = record
            for threshold in THRESHOLDS_MILLI:
                accepted = 1000 * shared >= threshold * union
                if accepted:
                    counts[threshold]["accepted_pairs"] += 1
                    counts[threshold][f"accepted_pairs_{ds}"] += 1
                distance_milli = abs(1000 * shared - threshold * union) / union
                if distance_milli > 25:
                    continue
                row = {
                    "sample_id": sid, "protected_dataset": ds,
                    "protected_sample_id": ref,
                    "shared_shingles": shared, "union_shingles": union,
                    "exact_jaccard": shared / union, "accepted": accepted,
                    "review_status": "unreviewed",
                }
                item = (
                    -round(distance_milli * 1e9), sid, ds, ref, row
                )
                queue = boundaries[threshold]
                if len(queue) < REVIEW_LIMIT:
                    heapq.heappush(queue, item)
                elif item > queue[0]:
                    heapq.heapreplace(queue, item)
    witnesses = {
        threshold: [
            best[sid] for sid in sorted(best)
            if best[sid]["shared_shingles"] * 1000
            >= threshold * best[sid]["union_shingles"]
        ]
        for threshold in THRESHOLDS_MILLI
    }
    reviews = {
        threshold: [
            item[-1] for item in sorted(
                boundaries[threshold],
                key=lambda x: (-x[0], x[1], x[2], x[3]),
            )
        ]
        for threshold in THRESHOLDS_MILLI
    }
    scoring = {
        threshold: {
            **dict(sorted(counts[threshold].items())),
            "candidate_pairs": candidates_total,
            "short_megavul_sources": short_megavul_sources,
        }
        for threshold in THRESHOLDS_MILLI
    }
    return witnesses, reviews, scoring



def _threshold_filenames(threshold: int) -> tuple[str, str, str]:
    suffix = "" if threshold == BASELINE_MILLI else f"_t{threshold}"
    return (
        f"near_clone_best_witnesses{suffix}.jsonl",
        f"newly_quarantined_g2_families{suffix}.jsonl",
        f"manual_review_queue{suffix}.jsonl",
    )


def _families_and_census(
    witnesses: dict[int, list[dict]],
    reviews: dict[int, list[dict]],
    scoring: dict[int, dict],
    family_of: dict[str, str],
    clean_per_family: Counter,
    preflight_clean: int,
) -> tuple[dict[int, list[dict]], dict[str, Any]]:
    family_rows: dict[int, list[dict]] = {}
    per_threshold: dict[str, Any] = {}
    for threshold in THRESHOLDS_MILLI:
        matches = witnesses[threshold]
        near_families = {
            family_of[row["sample_id"]] for row in matches
        }
        removed = sum(clean_per_family[fid] for fid in near_families)
        if removed > preflight_clean:
            raise ValueError("near-clone quarantine exceeds preflight clean pool")
        family_rows[threshold] = [
            {
                "family_component_id": fid,
                "newly_excluded_clean_samples": clean_per_family[fid],
                "reason": "cross_dataset_token_shingle_near_clone",
            }
            for fid in sorted(near_families)
        ]
        per_threshold[str(threshold)] = {
            "near_matched_megavul_samples": len(matches),
            "newly_quarantined_g2_families": len(near_families),
            "newly_excluded_clean_samples": removed,
            "remaining_clean_samples": preflight_clean - removed,
            "scoring": scoring[threshold],
            "review_examples": len(reviews[threshold]),
        }
    for lower, higher in zip(THRESHOLDS_MILLI, THRESHOLDS_MILLI[1:]):
        lo, hi = per_threshold[str(lower)], per_threshold[str(higher)]
        for field in (
            "near_matched_megavul_samples", "newly_quarantined_g2_families",
            "newly_excluded_clean_samples",
        ):
            if lo[field] < hi[field]:
                raise ValueError("nonmonotonic sensitivity quarantine")
        if lo["remaining_clean_samples"] > hi["remaining_clean_samples"]:
            raise ValueError("nonmonotonic sensitivity retention")
        if lo["scoring"]["accepted_pairs"] < hi["scoring"]["accepted_pairs"]:
            raise ValueError("nonmonotonic sensitivity pair counts")
    return family_rows, per_threshold


def build(
    *, roots: dict[str, Path], output_dir: Path,
    max_protected_bytes: int = MAX_PROTECTED_SHINGLE_BYTES,
    max_candidate_pairs: int = MAX_CANDIDATE_PAIRS,
) -> None:
    if output_dir.exists() or output_dir.is_symlink():
        raise FileExistsError(output_dir)
    if max_protected_bytes < 1 or max_candidate_pairs < 1:
        raise ValueError("resource budgets must be positive")
    eligible, family_of, preflight_summary, protected = _preflight_universe(roots)
    sources, canonical_hashes = canonical_sources(roots)
    index = ProtectedPrefixIndex(max_protected_bytes)
    for dataset in ("primevul", "diversevul"):
        for sid, code in _read_canonical(sources[dataset], protected[dataset]):
            index.add(dataset, sid, shingles(code))
    witnesses, reviews, scoring = _score(
        index, sources["mega"], eligible, family_of, max_candidate_pairs
    )
    clean_remaining = (
        preflight_summary["census"]["clean_remaining_before_cross_near_clone"]
    )
    # The witness may be an internally excluded alias; quarantine full G2.
    aliases = {
        x["alias_sample_id"] for x in iter_jsonl(
            roots["mega_hard"] / "same_label_aliases.jsonl"
        )
    }
    conflicts = {
        sid for x in iter_jsonl(
            roots["mega_hard"] / "conflicting_label_components.jsonl"
        ) for sid in x["member_ids"]
    }
    clean_per_family = Counter(
        family_of[sid] for sid in eligible
        if sid not in aliases and sid not in conflicts
    )
    family_rows, per_threshold = _families_and_census(
        witnesses, reviews, scoring, family_of,
        clean_per_family, clean_remaining,
    )
    inputs = {
        "preflight": {
            "summary_sha256": sha256_file(
                roots["preflight"] / "summary.json"
            ),
            "quarantined_g2_families_sha256": sha256_file(
                roots["preflight"] / "quarantined_g2_families.jsonl"
            ),
        },
        "mega_g2": {
            "summary_sha256": sha256_file(roots["mega_g2"] / "summary.json"),
            "memberships_sha256": sha256_file(
                roots["mega_g2"] / "sample_family_membership.jsonl"
            ),
        },
        "canonical": canonical_hashes,
    }
    baseline = per_threshold[str(BASELINE_MILLI)]
    with resource.staged_resource_artifact(
        output_dir, prefix=".megavul-cross-dataset-near-"
    ) as stage:
        outputs = {}
        for threshold in THRESHOLDS_MILLI:
            files = _threshold_filenames(threshold)
            for filename, rows in zip(
                files,
                (witnesses[threshold], family_rows[threshold], reviews[threshold]),
            ):
                count, sha = write_jsonl(stage / filename, rows)
                outputs[filename] = {"rows": count, "sha256": sha}
        summary = {
            "schema_version": 2, "artifact": ARTIFACT,
            "scope": {
                "cross_dataset_near_clone_complete_for_preflight_survivors": True,
                "full_megavul_universe_scored": False,
                "universal_pool_frozen": False,
                "training_authorized": False, "ranking_authorized": False,
                "sensitivity_only_threshold_selection_unfrozen": True,
            },
            "policy": {
                "normalization": NORMALIZATION_POLICY,
                "shingle_size": SHINGLE_SIZE,
                "shingle_hash": "blake2b-128",
                "shingle_person": SHINGLE_PERSON.decode(),
                "threshold": BASELINE_MILLI / 1000,
                "candidate_threshold": THRESHOLD_MILLI / 1000,
                "sensitivity_thresholds_milli": list(THRESHOLDS_MILLI),
                "candidate_generation":
                    "exact_jaccard_complete_sorted_hash_prefix_filter",
                "coverage": "all_nonpreflight_quarantined_g2_members",
                "quarantine": "whole_megavul_g2_family",
                "candidate_pair_budget": max_candidate_pairs,
                "protected_shingle_byte_budget": max_protected_bytes,
                "protected_prefix_postings_budget": MAX_PREFIX_POSTINGS,
            },
            "census": {
                "protected_eval": preflight_summary["sources"],
                "protected_indexed_samples": len(index.ids),
                "protected_short_sources": index.short_sources,
                "protected_encoded_shingle_bytes": index.byte_count,
                "protected_prefix_posting_entries": index.posting_entries,
                "preflight_surviving_g2_samples": len(eligible),
                **baseline,
                "sensitivity_by_threshold_milli": per_threshold,
            },
            "inputs": inputs, "outputs": outputs,
        }
        provenance = {
            "artifact": ARTIFACT, "inputs": inputs,
            "producer_source_sha256": sha256_file(Path(__file__)),
        }
        atomic_write_bytes(stage / "summary.json", pretty_json_bytes(summary))
        atomic_write_bytes(stage / "provenance.json", pretty_json_bytes(provenance))
        atomic_write_bytes(stage / "_COMPLETE.json", pretty_json_bytes({
            "artifact": ARTIFACT,
            "summary_sha256": sha256_file(stage / "summary.json"),
            "provenance_sha256": sha256_file(stage / "provenance.json"),
            "outputs": {n: x["sha256"] for n, x in outputs.items()},
        }))
        validate_completed_artifact(stage, ARTIFACT)


def verify_existing(*, roots: dict[str, Path], output_dir: Path) -> None:
    """Check only the multi-threshold v3 artifact without rebuilding."""
    summary, _ = validate_completed_artifact(output_dir, ARTIFACT)
    eligible, family_of, pf_summary, protected = _preflight_universe(roots)
    _, canon = canonical_sources(roots)
    expected_inputs = {
        "preflight": {
            "summary_sha256": sha256_file(roots["preflight"] / "summary.json"),
            "quarantined_g2_families_sha256": sha256_file(
                roots["preflight"] / "quarantined_g2_families.jsonl"
            ),
        },
        "mega_g2": {
            "summary_sha256": sha256_file(roots["mega_g2"] / "summary.json"),
            "memberships_sha256": sha256_file(
                roots["mega_g2"] / "sample_family_membership.jsonl"
            ),
        },
        "canonical": canon,
    }
    scope = summary.get("scope", {})
    policy = summary.get("policy", {})
    census = summary.get("census", {})
    if (
        summary.get("schema_version") != 2
        or policy.get("normalization") != NORMALIZATION_POLICY
        or policy.get("shingle_size") != SHINGLE_SIZE
        or policy.get("shingle_hash") != "blake2b-128"
        or policy.get("shingle_person") != SHINGLE_PERSON.decode()
        or policy.get("threshold") != BASELINE_MILLI / 1000
        or policy.get("candidate_threshold") != THRESHOLD_MILLI / 1000
        or policy.get("sensitivity_thresholds_milli") != list(THRESHOLDS_MILLI)
        or policy.get("candidate_generation")
        != "exact_jaccard_complete_sorted_hash_prefix_filter"
        or policy.get("quarantine") != "whole_megavul_g2_family"
        or policy.get("coverage") != "all_nonpreflight_quarantined_g2_members"
        or scope.get("universal_pool_frozen") is not False
        or scope.get("training_authorized") is not False
        or scope.get("ranking_authorized") is not False
        or scope.get("full_megavul_universe_scored") is not False
        or scope.get("sensitivity_only_threshold_selection_unfrozen") is not True
        or scope.get(
            "cross_dataset_near_clone_complete_for_preflight_survivors"
        ) is not True
        or census.get("protected_eval") != pf_summary["sources"]
        or census.get("protected_indexed_samples") + census.get(
            "protected_short_sources", -1
        ) != len(protected["primevul"]) + len(protected["diversevul"])
        or census.get("preflight_surviving_g2_samples") != len(eligible)
        or summary.get("inputs") != expected_inputs
    ):
        raise ValueError("invalid v3 cross-dataset sensitivity contract")
    clean_remaining = pf_summary["census"][
        "clean_remaining_before_cross_near_clone"
    ]
    aliases = {
        x["alias_sample_id"] for x in iter_jsonl(
            roots["mega_hard"] / "same_label_aliases.jsonl"
        )
    }
    conflicts = {
        sid for x in iter_jsonl(
            roots["mega_hard"] / "conflicting_label_components.jsonl"
        ) for sid in x["member_ids"]
    }
    clean_per_family = Counter(
        family_of[sid] for sid in eligible
        if sid not in aliases and sid not in conflicts
    )
    witnesses: dict[int, list[dict]] = {}
    reviews: dict[int, list[dict]] = {}
    scoring: dict[int, dict] = {}
    for threshold in THRESHOLDS_MILLI:
        filenames = _threshold_filenames(threshold)
        matches, families, queue = (
            list(iter_jsonl(output_dir / filename)) for filename in filenames
        )
        if (
            [row["sample_id"] for row in matches]
            != sorted(set(row["sample_id"] for row in matches))
            or any(
                row["sample_id"] not in eligible
                or row["g2_family_component_id"] != family_of[row["sample_id"]]
                or row["protected_sample_id"] not in protected[
                    row["protected_dataset"]
                ]
                or row["union_shingles"] <= 0
                or row["shared_shingles"] < 0
                or row["shared_shingles"] > row["union_shingles"]
                or abs(row["exact_jaccard"] - row["shared_shingles"]
                       / row["union_shingles"]) > 1e-12
                or 1000 * row["shared_shingles"]
                < threshold * row["union_shingles"]
                for row in matches
            )
            or any(
                row.get("review_status") != "unreviewed"
                or row["accepted"] != (
                    row["shared_shingles"] * 1000
                    >= threshold * row["union_shingles"]
                )
                for row in queue
            )
        ):
            raise ValueError(f"invalid v2 threshold {threshold} witnesses/review")
        witnesses[threshold] = matches
        reviews[threshold] = queue
        saved = census["sensitivity_by_threshold_milli"][str(threshold)]
        scoring[threshold] = saved["scoring"]
        if (
            scoring[threshold]["accepted_pairs"] < len(matches)
            or scoring[threshold]["accepted_pairs"] != (
                scoring[threshold]["accepted_pairs_primevul"]
                + scoring[threshold]["accepted_pairs_diversevul"]
            )
            or scoring[threshold]["candidate_pairs"] > policy[
                "candidate_pair_budget"
            ]
            or scoring[threshold]["candidate_pairs"] < scoring[
                threshold
            ]["accepted_pairs"]
        ):
            raise ValueError(f"invalid v2 threshold {threshold} pair census")
    expected_rows, expected_census = _families_and_census(
        witnesses, reviews, scoring, family_of,
        clean_per_family, clean_remaining,
    )
    for threshold in THRESHOLDS_MILLI:
        actual_families = list(
            iter_jsonl(output_dir / _threshold_filenames(threshold)[1])
        )
        if (
            actual_families != expected_rows[threshold]
            or census["sensitivity_by_threshold_milli"][str(threshold)]
            != expected_census[str(threshold)]
        ):
            raise ValueError(f"invalid v2 threshold {threshold} G2 closure/census")
    baseline = expected_census[str(BASELINE_MILLI)]
    for field, value in baseline.items():
        if census.get(field) != value:
            raise ValueError(f"invalid v2 baseline census: {field}")


def main() -> None:
    parser = argparse.ArgumentParser()
    for name in (
        *preflight.INPUT_ARTIFACTS,
        "mega_effective", "pv_effective", "dv_effective",
        "preflight", "mega_canonical", "pv_canonical", "dv_canonical",
    ):
        parser.add_argument(
            f"--{name.replace('_', '-')}-dir", required=True, type=Path
        )
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--max-candidate-pairs", type=int, default=MAX_CANDIDATE_PAIRS)
    parser.add_argument(
        "--max-protected-shingle-bytes", type=int,
        default=MAX_PROTECTED_SHINGLE_BYTES
    )
    parser.add_argument("--check-existing", action="store_true")
    args = parser.parse_args()
    roots = {
        name: getattr(args, f"{name}_dir").resolve()
        for name in (
            *preflight.INPUT_ARTIFACTS,
            "mega_effective", "pv_effective", "dv_effective",
            "preflight", "mega_canonical", "pv_canonical", "dv_canonical",
        )
    }
    if args.check_existing:
        verify_existing(roots=roots, output_dir=args.output_dir)
    else:
        build(
            roots=roots, output_dir=args.output_dir,
            max_protected_bytes=args.max_protected_shingle_bytes,
            max_candidate_pairs=args.max_candidate_pairs,
        )


if __name__ == "__main__":
    main()
