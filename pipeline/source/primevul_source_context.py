#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

SPLITS = ("train", "valid", "test")
CLASSIFICATION_FILES = {split: f"primevul_{split}.jsonl" for split in SPLITS}
ACCEPTED_SLICE_MATCHES = {
    "exact",
    "newline_normalized",
    "outer_whitespace",
    "leading_indentation_normalized",
    "lexical_whitespace_normalized",
    "blank_line_normalized",
}
SOURCE_UNIT_HASH_PREFIX_LENGTH = 16


def iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at {path}:{line_number}: {exc}") from exc
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number}: expected object")
            yield value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def stable_id(payload: dict[str, Any]) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode()).hexdigest()


def decode_source(data: bytes) -> tuple[str, str]:
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def normalize_newlines(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n")


def split_physical_lines(value: str) -> list[str]:
    normalized = normalize_newlines(value)
    if not normalized:
        return []
    lines = normalized.split("\n")
    if normalized.endswith("\n"):
        lines.pop()
    return lines


def is_line_splice_prefix(line: str) -> bool:
    stripped = line.rstrip(" \t")
    return stripped.endswith("\\") or stripped.endswith("??/")


def leading_indentation_equivalent(code: str, source_slice: str) -> bool:
    canonical_lines = split_physical_lines(code)
    source_lines = split_physical_lines(source_slice)
    if len(canonical_lines) != len(source_lines):
        return False

    # Raw-string contents can span physical lines without a line-splice marker,
    # so leading whitespace may be literal payload rather than indentation.
    raw_string_marker = re.compile(r'(?:u8|u|U|L)?R"')
    if raw_string_marker.search(code) or raw_string_marker.search(source_slice):
        return False

    saw_indentation_difference = False
    for index, (canonical_line, source_line) in enumerate(
        zip(canonical_lines, source_lines)
    ):
        if canonical_line == source_line:
            continue
        if canonical_line.lstrip(" \t") != source_line.lstrip(" \t"):
            return False
        if index > 0 and (
            is_line_splice_prefix(canonical_lines[index - 1])
            or is_line_splice_prefix(source_lines[index - 1])
        ):
            return False
        saw_indentation_difference = True
    return saw_indentation_difference


MULTI_CHAR_PUNCTUATORS = tuple(
    sorted(
        {
            "%:%:", "<<=", ">>=", "...", "->*", ".*", "++", "--", "->",
            "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "*=", "/=",
            "%=", "+=", "-=", "&=", "^=", "|=", "##", "<:", ":>", "<%",
            "%>", "%:", "::",
        },
        key=len,
        reverse=True,
    )
)


def horizontal_edge_whitespace(line: str) -> tuple[str, str]:
    leading_length = len(line) - len(line.lstrip(" \t"))
    trailing_length = len(line) - len(line.rstrip(" \t"))
    leading = line[:leading_length]
    trailing = line[len(line) - trailing_length :] if trailing_length else ""
    return leading, trailing


def has_line_splice(value: str) -> bool:
    return any(is_line_splice_prefix(line) for line in split_physical_lines(value))


def scan_quoted_token(value: str, start: int, quote_index: int) -> tuple[str, int] | None:
    quote = value[quote_index]
    index = quote_index + 1
    escaped = False
    while index < len(value):
        character = value[index]
        if character == "\n":
            return None
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == quote:
            return value[start : index + 1], index + 1
        index += 1
    return None


def preprocessing_tokens_without_horizontal_whitespace(value: str) -> list[str] | None:
    normalized = normalize_newlines(value)
    if re.search(r'(?:u8|u|U|L)?R"', normalized):
        return None
    if has_line_splice(normalized):
        return None

    tokens: list[str] = []
    index = 0
    while index < len(normalized):
        character = normalized[index]
        if character in " \t":
            index += 1
            continue
        if character == "\n":
            tokens.append("\n")
            index += 1
            continue

        if normalized.startswith("//", index):
            end = normalized.find("\n", index)
            if end < 0:
                end = len(normalized)
            tokens.append(normalized[index:end])
            index = end
            continue
        if normalized.startswith("/*", index):
            end = normalized.find("*/", index + 2)
            if end < 0:
                return None
            end += 2
            tokens.append(normalized[index:end])
            index = end
            continue

        quote_index: int | None = None
        if character in {'"', "'"}:
            quote_index = index
        else:
            for prefix in ("u8", "u", "U", "L"):
                candidate = index + len(prefix)
                if normalized.startswith(prefix, index) and candidate < len(normalized):
                    if normalized[candidate] in {'"', "'"}:
                        quote_index = candidate
                        break
        if quote_index is not None:
            quoted = scan_quoted_token(normalized, index, quote_index)
            if quoted is None:
                return None
            token, index = quoted
            tokens.append(token)
            continue

        if character.isalpha() or character in {"_", "$"}:
            end = index + 1
            while end < len(normalized) and (
                normalized[end].isalnum() or normalized[end] in {"_", "$"}
            ):
                end += 1
            tokens.append(normalized[index:end])
            index = end
            continue

        if character.isdigit() or (
            character == "." and index + 1 < len(normalized) and normalized[index + 1].isdigit()
        ):
            end = index + 1
            while end < len(normalized):
                current = normalized[end]
                previous = normalized[end - 1]
                if current.isalnum() or current in {"_", ".", "'"}:
                    end += 1
                    continue
                if current in {"+", "-"} and previous in {"e", "E", "p", "P"}:
                    end += 1
                    continue
                break
            tokens.append(normalized[index:end])
            index = end
            continue

        matched = next(
            (punctuator for punctuator in MULTI_CHAR_PUNCTUATORS if normalized.startswith(punctuator, index)),
            None,
        )
        if matched is not None:
            if "#" in matched:
                return None
            tokens.append(matched)
            index += len(matched)
            continue
        if character == "#":
            return None

        # Single-character punctuation/other bytes are preserved exactly. This is
        # intentionally fail-closed for token classes not modeled above.
        tokens.append(character)
        index += 1

    return tokens


def lexical_whitespace_equivalent(code: str, source_slice: str) -> bool:
    canonical_lines = split_physical_lines(code)
    source_lines = split_physical_lines(source_slice)
    if len(canonical_lines) != len(source_lines):
        return False

    saw_difference = False
    for canonical_line, source_line in zip(canonical_lines, source_lines):
        if canonical_line == source_line:
            continue
        canonical_edges = horizontal_edge_whitespace(canonical_line)
        source_edges = horizontal_edge_whitespace(source_line)
        if canonical_edges != source_edges:
            return False
        saw_difference = True
    if not saw_difference:
        return False

    canonical_tokens = preprocessing_tokens_without_horizontal_whitespace(code)
    source_tokens = preprocessing_tokens_without_horizontal_whitespace(source_slice)
    return canonical_tokens is not None and canonical_tokens == source_tokens


def blank_line_equivalent(code: str, source_slice: str) -> bool:
    canonical_lines = split_physical_lines(code)
    source_lines = split_physical_lines(source_slice)
    if len(canonical_lines) == len(source_lines):
        return False

    def unsafe(lines: list[str]) -> bool:
        if any(line.lstrip(" \t").startswith("#") for line in lines):
            return True
        if any(is_line_splice_prefix(line) for line in lines):
            return True
        joined = "\n".join(lines)
        if re.search(r'(?:u8|u|U|L)?R"', joined):
            return True
        if re.search(r'(?<![A-Za-z0-9_$])__LINE__(?![A-Za-z0-9_$])', joined):
            return True
        return False

    if unsafe(canonical_lines) or unsafe(source_lines):
        return False

    canonical_nonblank = [line for line in canonical_lines if line.strip(" \t") != ""]
    source_nonblank = [line for line in source_lines if line.strip(" \t") != ""]
    return canonical_nonblank == source_nonblank


def slice_match(
    code: str,
    source_text: str,
    start_line: int | None,
    end_line: int | None,
) -> tuple[str, bool]:
    if (
        not isinstance(start_line, int)
        or not isinstance(end_line, int)
        or start_line < 1
        or end_line < start_line
    ):
        return "invalid_line_range", False

    source_lines = split_physical_lines(source_text)
    if end_line > len(source_lines):
        return "line_range_out_of_bounds", False

    source_slice = "\n".join(source_lines[start_line - 1 : end_line])
    canonical_code = normalize_newlines(code)
    if source_slice == canonical_code:
        return "exact", True
    if source_slice.rstrip("\n") == canonical_code.rstrip("\n"):
        return "newline_normalized", True
    if source_slice.strip() == canonical_code.strip():
        return "outer_whitespace", True
    if leading_indentation_equivalent(canonical_code, source_slice):
        return "leading_indentation_normalized", True
    if lexical_whitespace_equivalent(canonical_code, source_slice):
        return "lexical_whitespace_normalized", True
    if blank_line_equivalent(canonical_code, source_slice):
        return "blank_line_normalized", True
    if canonical_code.strip() and canonical_code.strip() in source_slice:
        return "canonical_contained_in_slice", True
    if source_slice.strip() and source_slice.strip() in canonical_code:
        return "slice_contained_in_canonical", True
    return "mismatch", True


def locate_unique_in_file(
    code: str,
    source_text: str,
) -> tuple[str, int | None, int | None]:
    normalized_source = normalize_newlines(source_text)
    normalized_code = normalize_newlines(code).strip("\n")
    if normalized_code:
        first_match = normalized_source.find(normalized_code)
        second_match = normalized_source.find(normalized_code, first_match + 1)
        if first_match >= 0 and second_match < 0:
            start_line = normalized_source.count("\n", 0, first_match) + 1
            end_line = start_line + normalized_code.count("\n")
            return "exact_unique_in_file", start_line, end_line

    rstrip_source = "\n".join(line.rstrip() for line in split_physical_lines(normalized_source))
    rstrip_code = "\n".join(line.rstrip() for line in split_physical_lines(normalized_code)).strip("\n")
    if rstrip_code:
        first_match = rstrip_source.find(rstrip_code)
        second_match = rstrip_source.find(rstrip_code, first_match + 1)
        if first_match >= 0 and second_match < 0:
            start_line = rstrip_source.count("\n", 0, first_match) + 1
            end_line = start_line + rstrip_code.count("\n")
            return "rstrip_unique_in_file", start_line, end_line

    return "not_found_in_file", None, None


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(path.name + ".tmp")
    digest = hashlib.sha256()

    with temporary_path.open("wb") as handle:
        for row in rows:
            payload = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode()
            handle.write(payload)
            digest.update(payload)
        handle.flush()
        os.fsync(handle.fileno())

    os.replace(temporary_path, path)
    return len(rows), digest.hexdigest()


def load_v01(v01_dir: Path) -> dict[int, dict[str, Any]]:
    rows_by_idx: dict[int, dict[str, Any]] = {}
    for split in SPLITS:
        path = v01_dir / CLASSIFICATION_FILES[split]
        for row in iter_jsonl(path):
            idx = row["idx"]
            if idx in rows_by_idx:
                raise ValueError(f"duplicate v0.1 idx {idx}")
            rows_by_idx[idx] = row
    return rows_by_idx


def build_count_summary(
    sample_count: int,
    source_units: list[dict[str, Any]],
    counts: Counter[str],
    slice_counts: Counter[str],
    path_counts: Counter[str],
    decode_counts: Counter[str],
) -> tuple[dict[str, Any], dict[str, bool]]:
    unmatched_v01 = counts["unmatched_v0.1"]
    matched_v01 = sample_count - unmatched_v01
    no_file_info = counts["no_file_info"]
    file_info_available = matched_v01 - no_file_info
    file_contents_missing = counts["file_contents_missing"]
    file_contents_available = sum(path_counts.values())
    full_file = counts["full_file"]
    snippet_fallback = counts["snippet_fallback"]
    file_mapping_not_verified = counts["file_mapping_not_verified"]

    source_unit_modes = Counter(row["source_mode"] for row in source_units)
    snippet_reasons = {
        "unmatched_v0.1": unmatched_v01,
        "no_file_info": no_file_info,
        "file_contents_missing": file_contents_missing,
        "file_mapping_not_verified": file_mapping_not_verified,
    }

    summary = {
        "samples": {
            "total": sample_count,
            "v0.1_join": {
                "total": sample_count,
                "matched": matched_v01,
                "unmatched": unmatched_v01,
            },
            "file_info": {
                "scope": "v0.1_matched",
                "total": matched_v01,
                "available": file_info_available,
                "missing": no_file_info,
            },
            "file_contents": {
                "scope": "file_info_available",
                "total": file_info_available,
                "available": file_contents_available,
                "missing": file_contents_missing,
            },
            "source_mode": {
                "total": sample_count,
                "full_file": full_file,
                "canonical_snippet": snippet_fallback,
            },
        },
        "file_context": {
            "total": file_contents_available,
            "path_resolution": {
                "total": sum(path_counts.values()),
                **dict(sorted(path_counts.items())),
            },
            "decoding": {
                "total": sum(decode_counts.values()),
                "by_encoding": dict(sorted(decode_counts.items())),
            },
            "slice_validation": {
                "total": sum(slice_counts.values()),
                "verified": full_file,
                "not_verified": file_mapping_not_verified,
                "by_result": dict(sorted(slice_counts.items())),
            },
        },
        "snippet_fallback": {
            "total": snippet_fallback,
            "by_reason": snippet_reasons,
        },
        "source_units": {
            "total": len(source_units),
            "full_file": source_unit_modes["full_file"],
            "canonical_snippet": source_unit_modes["canonical_snippet"],
        },
    }

    invariants = {
        "v0.1_join_partitions_samples": matched_v01 + unmatched_v01 == sample_count,
        "file_info_partitions_v0.1_matched": file_info_available + no_file_info == matched_v01,
        "file_contents_partitions_file_info_available": (
            file_contents_available + file_contents_missing == file_info_available
        ),
        "path_resolution_partitions_file_contents_available": (
            sum(path_counts.values()) == file_contents_available
        ),
        "decoding_partitions_file_contents_available": (
            sum(decode_counts.values()) == file_contents_available
        ),
        "slice_results_partition_file_contents_available": (
            sum(slice_counts.values()) == file_contents_available
        ),
        "slice_verification_partitions_file_contents_available": (
            full_file + file_mapping_not_verified == file_contents_available
        ),
        "full_file_equals_verified_slice_mapping": full_file == summary["file_context"]["slice_validation"]["verified"],
        "snippet_reasons_partition_snippet_fallback": (
            sum(snippet_reasons.values()) == snippet_fallback
        ),
        "source_mode_partitions_samples": full_file + snippet_fallback == sample_count,
        "source_unit_modes_partition_source_units": (
            sum(source_unit_modes.values()) == len(source_units)
        ),
    }
    failed = [name for name, passed in invariants.items() if not passed]
    if failed:
        raise ValueError(f"source-context count invariants failed: {failed}")
    return summary, invariants


def build(
    canonical_dir: Path,
    v01_dir: Path,
    file_root: Path,
    tree_manifest_path: Path,
    output_dir: Path,
) -> dict[str, Any]:
    tree_manifest = json.loads(tree_manifest_path.read_text(encoding="utf-8"))
    tree_rows = tree_manifest["files"]
    files_by_path = {row["drive_path"]: row for row in tree_rows}
    files_by_basename = {Path(row["drive_path"]).name: row for row in tree_rows}
    if len(files_by_basename) != len(tree_rows):
        raise ValueError("tree manifest basenames are not unique")

    v01_rows = load_v01(v01_dir)
    file_info = json.loads((v01_dir / "file_info.json").read_text(encoding="utf-8"))
    source_units: dict[str, dict[str, Any]] = {}
    sample_contexts: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    slice_counts: Counter[str] = Counter()
    path_counts: Counter[str] = Counter()
    decode_counts: Counter[str] = Counter()
    file_cache: dict[str, tuple[str, str, str]] = {}

    def add_snippet(
        canonical_row: dict[str, Any],
        base_context: dict[str, Any],
        reason: str,
        **audit: Any,
    ) -> None:
        code_bytes = canonical_row["code"].encode("utf-8")
        source_sha256 = hashlib.sha256(code_bytes).hexdigest()
        source_unit_id = f"snippet_{canonical_row['id']}"
        source_units.setdefault(
            source_unit_id,
            {
                "source_unit_id": source_unit_id,
                "dataset": "primevul",
                "project": canonical_row["project"],
                "source_mode": "canonical_snippet",
                "source_locator": {
                    "kind": "canonical_sample_code",
                    "sample_id": canonical_row["id"],
                },
                "source_sha256": source_sha256,
                "size_bytes": len(code_bytes),
            },
        )
        sample_contexts.append(
            {
                **base_context,
                "source_mode": "canonical_snippet",
                "source_unit_id": source_unit_id,
                "fallback_reason": reason,
                **audit,
            }
        )
        counts["snippet_fallback"] += 1
        counts[reason] += 1

    for split in SPLITS:
        canonical_path = canonical_dir / CLASSIFICATION_FILES[split]
        for canonical_row in iter_jsonl(canonical_path):
            sample_id = canonical_row["id"]
            idx = int(sample_id.removeprefix("primevul_"))
            v01_row = v01_rows.get(idx)
            base_context = {
                "id": sample_id,
                "orig_split": split,
                "label": canonical_row["label"],
            }

            if v01_row is None:
                add_snippet(canonical_row, base_context, "unmatched_v0.1")
                continue

            info = file_info.get(str(v01_row["func_hash"]))
            if info is None:
                add_snippet(canonical_row, base_context, "no_file_info")
                continue

            declared_path = str(info["local_file_path"]).removeprefix("file_contents/")
            tree_entry = files_by_path.get(declared_path)
            path_resolution = "exact_declared_path"
            if tree_entry is None:
                tree_entry = files_by_basename.get(Path(declared_path).name)
                path_resolution = "unique_file_hash_basename"
            if tree_entry is None:
                add_snippet(
                    canonical_row,
                    base_context,
                    "file_contents_missing",
                    declared_path=declared_path,
                )
                continue

            drive_path = tree_entry["drive_path"]
            path_counts[path_resolution] += 1
            if drive_path not in file_cache:
                raw_bytes = (file_root / drive_path).read_bytes()
                source_text, encoding = decode_source(raw_bytes)
                source_sha256 = hashlib.sha256(raw_bytes).hexdigest()
                file_cache[drive_path] = (source_text, encoding, source_sha256)

            source_text, encoding, source_sha256 = file_cache[drive_path]
            decode_counts[encoding] += 1
            match, line_range_valid = slice_match(
                canonical_row["code"],
                source_text,
                info.get("start_line"),
                info.get("end_line"),
            )
            usable = line_range_valid and match in ACCEPTED_SLICE_MATCHES
            snippet_match_start_line = info.get("start_line") if usable else None
            snippet_match_end_line = info.get("end_line") if usable else None

            if not usable:
                located_match, start_line, end_line = locate_unique_in_file(
                    canonical_row["code"],
                    source_text,
                )
                if located_match != "not_found_in_file":
                    match = located_match
                    snippet_match_start_line = start_line
                    snippet_match_end_line = end_line
                    usable = True

            slice_counts[match] += 1
            source_identity = {
                "project": canonical_row["project"],
                "source_sha256": source_sha256,
            }
            source_identity_sha256 = stable_id(source_identity)
            source_unit_id = (
                "file_primevul_"
                + source_identity_sha256[:SOURCE_UNIT_HASH_PREFIX_LENGTH]
            )
            existing_unit = source_units.get(source_unit_id)
            if existing_unit is not None and (
                existing_unit["project"] != canonical_row["project"]
                or existing_unit["source_sha256"] != source_sha256
            ):
                raise ValueError(
                    f"source_unit_id prefix collision for {source_unit_id}; "
                    "increase SOURCE_UNIT_HASH_PREFIX_LENGTH"
                )
            if existing_unit is not None and existing_unit["drive_path"] != drive_path:
                raise ValueError(
                    f"full-file identity (project, source_sha256) maps to multiple files: "
                    f"{source_unit_id}"
                )

            if usable:
                source_units.setdefault(
                    source_unit_id,
                    {
                        "source_unit_id": source_unit_id,
                        "dataset": "primevul",
                        "project": canonical_row["project"],
                        "source_mode": "full_file",
                        "file_name": info.get("file_name"),
                        "declared_local_file_path": declared_path,
                        "drive_path": drive_path,
                        "source_locator": {"kind": "raw_tree_path", "path": drive_path},
                        "path_resolution": path_resolution,
                        "source_sha256": source_sha256,
                        "size_bytes": (file_root / drive_path).stat().st_size,
                        "text_encoding_for_audit": encoding,
                    },
                )
                sample_contexts.append(
                    {
                        **base_context,
                        "source_mode": "full_file",
                        "source_unit_id": source_unit_id,
                        "snippet_match_start_line": snippet_match_start_line,
                        "snippet_match_end_line": snippet_match_end_line,
                        "declared_start_line": info.get("start_line"),
                        "declared_end_line": info.get("end_line"),
                        "slice_match": match,
                        "path_resolution": path_resolution,
                    }
                )
                counts["full_file"] += 1
                continue

            fallback_audit = {
                "candidate_drive_path": drive_path,
                "declared_start_line": info.get("start_line"),
                "declared_end_line": info.get("end_line"),
                "slice_match": match,
                "path_resolution": path_resolution,
            }
            if snippet_match_start_line is not None and snippet_match_end_line is not None:
                fallback_audit["snippet_match_start_line"] = snippet_match_start_line
                fallback_audit["snippet_match_end_line"] = snippet_match_end_line
            add_snippet(
                canonical_row,
                base_context,
                "file_mapping_not_verified",
                **fallback_audit,
            )

    units = sorted(source_units.values(), key=lambda row: row["source_unit_id"])
    sample_contexts.sort(key=lambda row: int(row["id"].removeprefix("primevul_")))
    unit_count, unit_sha256 = write_jsonl(
        output_dir / "primevul_source_units.jsonl",
        units,
    )
    sample_count, sample_sha256 = write_jsonl(
        output_dir / "primevul_sample_source_context.jsonl",
        sample_contexts,
    )

    count_summary, count_invariants = build_count_summary(
        sample_count,
        units,
        counts,
        slice_counts,
        path_counts,
        decode_counts,
    )

    manifest = {
        "schema_version": 8,
        "manifest_type": "source_context",
        "dataset": "primevul",
        "generator": {
            "path": "pipeline/source/primevul_source_context.py",
            "version": 8,
        },
        "policy": {
            "name": "primevul_source_context",
            "version": 5,
            "precedence": ["verified_full_file", "canonical_snippet"],
            "accepted_declared_slice_matches": sorted(ACCEPTED_SLICE_MATCHES),
            "leading_indentation_match_contract": {
                "same_physical_line_count": True,
                "normalization": "leading_spaces_and_tabs_only_per_line",
                "internal_and_trailing_whitespace_preserved": True,
                "line_splice_payload_changes_rejected": True,
                "raw_string_sources_rejected": True,
            },
            "lexical_whitespace_match_contract": {
                "same_physical_line_count": True,
                "leading_and_trailing_horizontal_whitespace_preserved": True,
                "ignored_whitespace": "internal_spaces_and_tabs_between_equal_preprocessing_tokens",
                "token_sequence_must_match": True,
                "preprocessor_hash_tokens_rejected": True,
                "line_splices_rejected": True,
                "raw_string_sources_rejected": True,
                "comments_and_literals_compared_as_exact_tokens": True,
            },
            "blank_line_match_contract": {
                "normalization": "insert_or_delete_whitespace_only_physical_lines",
                "nonblank_lines_preserved_exactly": True,
                "preprocessor_directives_rejected": True,
                "line_splices_rejected": True,
                "raw_string_sources_rejected": True,
                "line_macro___LINE___rejected": True,
            },
            "whole_file_unique_localization": [
                "exact_unique_in_file",
                "rstrip_unique_in_file",
            ],
            "canonical_code_is_never_overwritten": True,
            "line_coordinate_contract": {
                "newline_normalization": "CRLF_and_CR_to_LF",
                "line_boundary": "LF_only",
                "non_newline_whitespace_does_not_advance_line": True,
            },
            "sample_context_span_contract": {
                "declared_span": "upstream file_info start_line/end_line metadata",
                "snippet_match_span": "verified location of canonical snippet in selected full file",
                "target_method_span": "not asserted at source-context stage; resolved downstream by parser",
            },
            "source_unit_id_contract": {
                "canonical_snippet": "snippet_<sample_id>",
                "full_file": "file_primevul_<first_16_hex_of_identity_sha256>",
                "full_file_identity": ["project", "source_sha256"],
                "hash_prefix_length": SOURCE_UNIT_HASH_PREFIX_LENGTH,
                "collision_policy": "fail_closed",
            },
        },
        "inputs": {
            "tree_manifest_sha256": sha256_file(tree_manifest_path),
            "file_info_sha256": sha256_file(v01_dir / "file_info.json"),
            "canonical_split_sha256": {
                split: sha256_file(canonical_dir / CLASSIFICATION_FILES[split])
                for split in SPLITS
            },
            "v0.1_classification_sha256": {
                split: sha256_file(v01_dir / CLASSIFICATION_FILES[split])
                for split in SPLITS
            },
        },
        "counts": count_summary,
        "count_invariants": count_invariants,
        "outputs": {
            "source_units": {
                "path": "primevul_source_units.jsonl",
                "rows": unit_count,
                "sha256": unit_sha256,
            },
            "sample_context": {
                "path": "primevul_sample_source_context.jsonl",
                "rows": sample_count,
                "sha256": sample_sha256,
            },
        },
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "source_context_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--canonical-dir", type=Path, required=True)
    parser.add_argument("--v01-dir", type=Path, required=True)
    parser.add_argument("--file-root", type=Path, required=True)
    parser.add_argument("--tree-manifest", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    manifest = build(
        args.canonical_dir.resolve(),
        args.v01_dir.resolve(),
        args.file_root.resolve(),
        args.tree_manifest.resolve(),
        args.output_dir.resolve(),
    )
    print(
        json.dumps(
            {
                "status": "PASS",
                "samples": manifest["counts"]["samples"]["total"],
                "full_file": manifest["counts"]["samples"]["source_mode"]["full_file"],
                "snippet_fallback": manifest["counts"]["snippet_fallback"]["total"],
                "source_units": manifest["counts"]["source_units"]["total"],
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
