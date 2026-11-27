"""Build model-facing token/graph rows from frozen cohort and trusted graph locators.

TEST label is never propagated into the prepared scoring rows. TRAIN/VALID
labels are verified against the approved protocol. TEST truth is consulted
only by the separate CPU evaluator.
"""

from __future__ import annotations

import argparse
import bisect
import json
import os
import re
from pathlib import Path

from pipeline.pdbert.common import (
    atomic_json,
    digest,
    ids,
    json_hash,
    read_json,
    rows,
    safe_model_identity,
)

RELATIONS = {"CFG": 0, "CDG": 1, "DDG": 2}
EDGE_LABELS = {"NONE": 0, "TRUE": 1, "FALSE": 2, "FALLTHROUGH": 3, "SWITCH_CASE": 4, "OTHER": 5}
METHOD_SPAN_POLICIES = ("strict", "terminal-newline-v1", "terminal-brace-v2")


def _edge_label(edge):
    if edge["type"].upper() != "CFG":
        return EDGE_LABELS["NONE"]
    label = edge.get("label")
    if label is None or label == "":
        return EDGE_LABELS["NONE"]
    value = str(label).strip().upper()
    if value in EDGE_LABELS:
        return EDGE_LABELS[value]
    if value.startswith("CASE") or value == "DEFAULT":
        return EDGE_LABELS["SWITCH_CASE"]
    return EDGE_LABELS["OTHER"]


def _line_starts(text):
    return [0] + [i + 1 for i, char in enumerate(text) if char == "\n" and i + 1 < len(text)]


def _clean_origin(code):
    code = code if code.endswith("\n") else code + "\n"
    result, starts, ends = [], [], []
    cursor = 0
    for match in re.finditer(r" +|\t+", code):
        for i in range(cursor, match.start()):
            result.append(code[i])
            starts.append(i)
            ends.append(i + 1)
        result.append(" ")
        starts.append(match.start())
        ends.append(match.end())
        cursor = match.end()
    for i in range(cursor, len(code)):
        result.append(code[i])
        starts.append(i)
        ends.append(i + 1)
    return "".join(result), starts, ends


def _has_terminal_closing_brace(code):
    """Conservative C/C++ function ending: } optionally followed by inline comments.

    Do not infer a missing final brace from method metadata. Multiline trailing
    comments and incomplete function snippets deliberately do not qualify.
    """
    last_line = code.rstrip(" \t\r").rsplit("\n", 1)[-1]
    while True:
        without_comment = re.sub(
            r"[ \t]*(?://[^\r\n]*|/\*[^\r\n]*\*/)[ \t]*$",
            "",
            last_line,
        )
        if without_comment == last_line:
            break
        last_line = without_comment.rstrip(" \t\r")
    return last_line.endswith("}")


def _positive_line(value, name):
    if type(value) is not int or value < 1:
        raise ValueError(f"{name}: positive integer required")
    return value


def _node_clean_span(
    node, graph, code, cleaned, origin_starts, origin_ends, *, original_lines, cleaned_lines
):
    """Map ORIGINAL Python/Unicode character coordinates to cleaned code.

    Schema-4 default is source-relative inclusive line span; arbitrary Joern
    character offsets are NOT assumed to be canonical code character offsets.
    Explicit original-code spans require a declared coordinate basis.
    """
    method = graph.get("method")
    if not isinstance(method, dict):
        raise ValueError("method: missing graph method")
    origin = _positive_line(method.get("line_start"), "method.line_start")
    first = _positive_line(node.get("line_start"), "node.line_start")
    last = _positive_line(node.get("line_end"), "node.line_end")
    first = first - origin + 1
    last = last - origin + 1
    if first < 1 or last < first or last > len(original_lines):
        raise ValueError("node_span: outside canonical method code")
    line_span = (
        cleaned_lines[first - 1],
        cleaned_lines[last] if last < len(cleaned_lines) else len(cleaned),
    )
    has_char = "char_start" in node or "char_end" in node
    if not has_char:
        return line_span
    if graph.get("character_offset_basis") != "canonical_original_code":
        raise ValueError("char_basis: explicit canonical original-code offset basis required")
    a, b = node.get("char_start"), node.get("char_end")
    if type(a) is not int or type(b) is not int or not 0 <= a < b <= len(code):
        raise ValueError("char_span: invalid original Unicode character offsets")
    a_line = bisect.bisect_right(original_lines, a)
    b_line = bisect.bisect_right(original_lines, b - 1)
    if a_line != first or b_line != last:
        raise ValueError("char_line_disagreement: original character/line spans disagree")
    # One collapsed whitespace character may cover many original characters.
    clean_a = bisect.bisect_right(origin_ends, a)
    clean_b = bisect.bisect_left(origin_starts, b)
    if clean_a >= clean_b:
        raise ValueError("char_span: no visible cleaned source characters")
    return clean_a, clean_b


def _visible_token_indices(visible, token_starts, prefix_max_ends, start, end):
    """Find overlapping tokens without scanning the entire visible sequence.

    Token starts are monotone (validated during encode); token ends need not be.
    The prefix maximum lets us skip all tokens unable to overlap the span.
    """
    left = bisect.bisect_right(prefix_max_ends, start)
    right = bisect.bisect_left(token_starts, end)
    return [
        index + 1
        for index in range(left, right)
        if visible[index][0] < visible[index][1] and visible[index][1] > start
    ]


def encode(code, graph, tokenizer, max_length=512, *, method_span_policy="strict"):
    if method_span_policy not in METHOD_SPAN_POLICIES:
        raise ValueError(f"unsupported method span policy: {method_span_policy}")
    if not isinstance(code, str) or not code:
        raise ValueError("canonical source code must be non-empty")
    if not 3 <= max_length <= 512:
        raise ValueError("PDBERT max_length must be 3..512")
    cleaned, origin_starts, origin_ends = _clean_origin(code)
    reference = re.sub(r" +|\t+", " ", code if code.endswith("\n") else code + "\n")
    if cleaned != reference:
        raise AssertionError("PDBERT cleaner/original-code origin mapping mismatch")
    tok = tokenizer(
        cleaned,
        add_special_tokens=False,
        padding=False,
        truncation=False,
        return_offsets_mapping=True,
        return_attention_mask=False,
        return_token_type_ids=False,
    )
    content = tok["input_ids"]
    offsets = tok["offset_mapping"]
    if len(content) != len(offsets):
        raise ValueError("token-offset: number of token ids differs from offsets")
    validated = []
    previous_start = -1
    for offset in offsets:
        if (
            not isinstance(offset, (list, tuple))
            or len(offset) != 2
            or type(offset[0]) is not int
            or type(offset[1]) is not int
        ):
            raise ValueError("token-offset: malformed offset pair")
        a, b = offset
        if not (0 <= a <= b <= len(cleaned)) or a < previous_start:
            raise ValueError("token-offset: outside cleaned code or nonmonotone")
        validated.append((a, b))
        previous_start = a
    if type(tokenizer.bos_token_id) is not int or type(tokenizer.eos_token_id) is not int:
        raise ValueError("tokenizer: BOS/EOS token IDs must be integers")
    content = content[: max_length - 2]
    if any(type(x) is not int or x < 0 for x in content):
        raise ValueError("tokenizer: invalid input token ID")
    visible = validated[: max_length - 2]
    result = {
        "input_ids": [int(tokenizer.bos_token_id), *content, int(tokenizer.eos_token_id)],
        "node_tokens": [],
        "edge_src": [],
        "edge_dst": [],
        "edge_type": [],
        "edge_label": [],
        "graph_present": False,
        "total_content_tokens": len(tok["input_ids"]),
        "visible_content_tokens": len(content),
        "truncated_content_tokens": max(0, len(tok["input_ids"]) - len(content)),
        "original_nodes": 0,
        "visible_nodes": 0,
        "retained_node_coverage": 0.0,
        "overlapping_token_assignments": 0,
    }
    if graph is None:
        return result
    if (
        not isinstance(graph, dict)
        or graph.get("schema_version") != 4
        or not isinstance(graph.get("nodes"), list)
        or not isinstance(graph.get("edges"), list)
    ):
        raise ValueError("graph_schema: statement schema 4 nodes/edges required")
    method = graph.get("method")
    if not isinstance(method, dict):
        raise ValueError("method: missing graph method")
    origin = _positive_line(method.get("line_start"), "method.line_start")
    original_lines = _line_starts(code)
    cleaned_lines = _line_starts(cleaned)
    if "line_end" in method:
        end_line = _positive_line(method["line_end"], "method.line_end")
        excess = end_line - origin + 1 - len(original_lines)
        if end_line < origin:
            raise ValueError("method_span: graph extends beyond canonical method code")
        if excess > 0:
            # One extra method-envelope line is tolerable only with
            # verified node spans. v1 requires a final newline; v2 additionally
            # permits a missing newline if the canonical function terminates
            # with a syntactically visible closing brace (or trailing C comment).
            # A truncated source with no final brace remains a CLS fallback.
            terminal_newline = code.endswith("\n")
            valid_ending = terminal_newline or (
                method_span_policy == "terminal-brace-v2" and _has_terminal_closing_brace(code)
            )
            if (
                method_span_policy == "strict"
                or excess != 1
                or not valid_ending
                or not graph["nodes"]
            ):
                raise ValueError("method_span: graph extends beyond canonical method code")
            last_code_line = origin + len(original_lines) - 1
            for node in graph["nodes"]:
                if not isinstance(node, dict):
                    raise ValueError("method_span: invalid node in terminal-line exception")
                first, last = node.get("line_start"), node.get("line_end")
                if (
                    type(first) is not int
                    or type(last) is not int
                    or first < origin
                    or first > last
                    or last > last_code_line
                ):
                    raise ValueError("method_span: graph node extends beyond canonical method code")
            if terminal_newline:
                result["method_span_terminal_newline_accepted"] = True
            else:
                result["method_span_terminal_brace_accepted"] = True

    # Build the shared overlap index once; repeated node queries use O(log T)
    # search plus the candidate token window instead of scanning every token.
    token_starts = [start for start, _ in visible]
    prefix_max_ends = []
    max_end = 0
    for _, end in visible:
        max_end = max(max_end, end)
        prefix_max_ends.append(max_end)

    kept = {}
    all_nodes = set()
    uses = {}
    original_nodes = len(graph["nodes"])
    for node in graph["nodes"]:
        if not isinstance(node, dict):
            raise ValueError("node_schema: expected object")
        nid = node.get("id")
        if type(nid) not in (str, int) or nid in all_nodes:
            raise ValueError("node_schema: duplicate or invalid node ID")
        all_nodes.add(nid)
        a, b = _node_clean_span(
            node,
            graph,
            code,
            cleaned,
            origin_starts,
            origin_ends,
            original_lines=original_lines,
            cleaned_lines=cleaned_lines,
        )
        indices = _visible_token_indices(visible, token_starts, prefix_max_ends, a, b)
        if not indices:
            continue
        kept[nid] = len(result["node_tokens"])
        result["node_tokens"].append(indices)
        for index in indices:
            uses[index] = uses.get(index, 0) + 1
    edges_seen = set()
    for edge in graph["edges"]:
        if not isinstance(edge, dict) or not isinstance(edge.get("type"), str):
            raise ValueError("edge_schema: edge must contain relation type")
        kind = edge["type"].upper()
        if kind not in RELATIONS:
            raise ValueError(f"edge_schema: unexpected relation {kind}")
        a, b = edge.get("src"), edge.get("dst")
        if a not in all_nodes or b not in all_nodes:
            raise ValueError("edge_schema: endpoint missing from original nodes")
        if a not in kept or b not in kept:
            continue
        # Keep same-endpoint CFG arcs with different TRUE/FALSE/etc labels;
        # GraphBackbone uses relation IDs but must still receive both messages.
        quadruple = (kept[a], kept[b], RELATIONS[kind], _edge_label(edge))
        if quadruple in edges_seen:
            continue
        edges_seen.add(quadruple)
        result["edge_src"].append(quadruple[0])
        result["edge_dst"].append(quadruple[1])
        result["edge_type"].append(quadruple[2])
        result["edge_label"].append(quadruple[3])
    result["original_nodes"] = original_nodes
    result["visible_nodes"] = len(kept)
    result["retained_node_coverage"] = len(kept) / original_nodes if original_nodes else 0.0
    result["overlapping_token_assignments"] = sum(count - 1 for count in uses.values())
    result["graph_present"] = bool(kept)
    return result


def _graph_paths(effective_dir, artifact_root, base_graph_root, base_shard_count, selected):
    from pipeline.joern.qualify_git_authoritative_statement_graphs import (
        resolve_graph_file,
    )

    results = {}
    for row in rows(effective_dir / "sample_results.jsonl"):
        sid = row.get("sample_id")
        if sid not in selected:
            continue
        qualified = row.get("quality_status") == "qualified"
        locator = row.get("graph_locator")
        if qualified != (isinstance(locator, dict)):
            raise ValueError(f"{sid}: qualified graph status and trusted locator disagree")
        if not qualified:
            continue
        if row.get("graph_sha256") != locator.get("sha256"):
            raise ValueError(f"{sid}: trusted graph locator checksum mismatch")
        path = resolve_graph_file(
            row=row,
            artifact_root=artifact_root,
            base_graph_root=base_graph_root,
            base_shard_count=base_shard_count,
        )
        results[sid] = (path, row.get("graph_sha256"))
    return results


def _canonical_paths(root, dataset):
    """Resolve immutable canonical inputs without merging or rewriting source files."""
    for directory in (root / "canonical", root):
        # PrimeVul's canonical adapter emits three split files, not one
        # monolithic primevul.jsonl. Refuse partial split inputs.
        if dataset == "primevul":
            split_files = [
                directory / f"primevul_{split}.jsonl" for split in ("train", "valid", "test")
            ]
            if any(path.is_file() for path in split_files):
                if not all(path.is_file() for path in split_files):
                    raise FileNotFoundError(
                        f"incomplete canonical PrimeVul split files under {directory}"
                    )
                return split_files
        single = directory / f"{dataset}.jsonl"
        if single.is_file():
            return [single]
    raise FileNotFoundError(f"canonical not found under {root}")


def prepare(
    *,
    dataset,
    canonical_root,
    cohort_dir,
    protocol_dir,
    effective_dir,
    artifact_root,
    base_graph_root,
    base_shard_count,
    model_dir,
    output_dir,
    max_length=512,
    method_span_policy="strict",
):
    if method_span_policy not in METHOD_SPAN_POLICIES:
        raise ValueError(f"unsupported method span policy: {method_span_policy}")
    if (output_dir / "_COMPLETE.json").is_file():
        raise FileExistsError(f"prepared artifact already complete: {output_dir}")
    if dataset not in ("primevul", "diversevul"):
        raise ValueError("unsupported dataset")
    for path in (
        cohort_dir / "_COMPLETE.json",
        protocol_dir / "_COMPLETE.json",
        effective_dir / "_COMPLETE.json",
    ):
        if not path.is_file():
            raise FileNotFoundError(path)
    from transformers import RobertaTokenizerFast

    tokenizer = RobertaTokenizerFast.from_pretrained(
        str(model_dir), local_files_only=True, additional_special_tokens=["<MLM>"]
    )
    if (
        not tokenizer.is_fast
        or tokenizer.vocab_size != 50265
        or len(tokenizer) != 50266
        or (tokenizer.bos_token_id, tokenizer.pad_token_id, tokenizer.eos_token_id) != (0, 1, 2)
        or tokenizer.convert_tokens_to_ids("<MLM>") != 50265
    ):
        raise ValueError("fast tokenizer must match the official PDBERT <MLM> vocabulary")
    tokenizer.padding_side = "right"
    tokenizer.truncation_side = "right"
    split_ids = {
        "train": ids(cohort_dir / "train.ids"),
        "valid": ids(cohort_dir / "valid.ids"),
        "test": ids(cohort_dir / "test_full.ids"),
    }
    if any(
        set(split_ids[a]) & set(split_ids[b])
        for a, b in (("train", "valid"), ("train", "test"), ("valid", "test"))
    ):
        raise ValueError("frozen cohort splits overlap")
    owned = {sid: split for split, values in split_ids.items() for sid in values}
    labels = {}
    for split in ("train", "valid"):
        expected = set(split_ids[split])
        label_map = {}
        for row in rows(protocol_dir / f"{dataset}_{split}.labels.jsonl"):
            sid = row.get("sample_id", row.get("id"))
            label = row.get("label")
            if (
                sid in label_map
                or sid not in expected
                or type(label) is not int
                or label not in (0, 1)
            ):
                raise ValueError(f"{split} label authority mismatch: {sid}")
            label_map[sid] = label
        if set(label_map) != expected:
            raise ValueError(f"{split} label coverage mismatch")
        labels.update(label_map)
    lookup = _graph_paths(
        effective_dir, artifact_root, base_graph_root, base_shard_count, set(owned)
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    temporary = {s: output_dir / f".{s}.jsonl.partial" for s in split_ids}
    counts = {
        s: {
            "rows": 0,
            "graphs": 0,
            "nodes": 0,
            "fallback": 0,
            "truncated": 0,
            "truncated_content_tokens": 0,
            "total_content_tokens": 0,
            "visible_content_tokens": 0,
            "fully_visible_functions": 0,
            "original_nodes": 0,
            "visible_nodes": 0,
            "overlapping_token_assignments": 0,
            "fallback_missing_graph": 0,
            "fallback_unalignable_graph": 0,
            "qualified_graph_locators": 0,
            "ssl_eligible_graphs": 0,
            "fallback_reasons": {},
        }
        for s in split_ids
    }
    if method_span_policy != "strict":
        for split in counts:
            counts[split]["method_span_terminal_newline_accepted"] = 0
            if method_span_policy == "terminal-brace-v2":
                counts[split]["method_span_terminal_brace_accepted"] = 0
    seen = set()
    from itertools import chain

    canonical_paths = _canonical_paths(canonical_root, dataset)
    files = {s: p.open("w", encoding="utf-8") for s, p in temporary.items()}
    try:
        for record in chain.from_iterable(rows(path) for path in canonical_paths):
            sid = record.get("sample_id", record.get("id"))
            if sid not in owned:
                continue
            if sid in seen:
                raise ValueError(f"duplicate canonical active id: {sid}")
            seen.add(sid)
            split = owned[sid]
            code = record.get("code")
            if not isinstance(code, str) or not code:
                raise ValueError(f"{sid}: active canonical code missing")
            graph = None
            location = lookup.get(sid)
            if location is not None:
                path, expected_sha = location
                if not path.is_file():
                    raise FileNotFoundError(f"trusted graph missing: {path}")
                if not isinstance(expected_sha, str) or digest(path) != expected_sha:
                    raise ValueError(f"{sid}: trusted graph SHA mismatch")
                graph = read_json(path)
                if graph.get("sample_id") != sid:
                    raise ValueError(f"{sid}: graph/sample identity mismatch")
            invalid_graph = False
            try:
                encoded = encode(
                    code, graph, tokenizer, max_length, method_span_policy=method_span_policy
                )
            except ValueError as error:
                if graph is None:
                    raise
                # Malformed/unprovable graphs are a CLS fallback, never guessed.
                # Keep the reason so graph coverage can be audited before GPU.
                encoded = encode(
                    code, None, tokenizer, max_length, method_span_policy=method_span_policy
                )
                invalid_graph = True
                fallback_reason = str(error).split(":", 1)[0][:90]
            encoded["id"] = sid
            if split != "test":
                if type(record.get("label")) is not int or record["label"] != labels[sid]:
                    raise ValueError(f"{sid}: canonical/protocol label mismatch")
                encoded["label"] = labels[sid]
            files[split].write(
                json.dumps(encoded, ensure_ascii=False, separators=(",", ":")) + "\n"
            )
            item = counts[split]
            item["rows"] += 1
            item["graphs"] += int(encoded["graph_present"])
            item["nodes"] += len(encoded["node_tokens"])
            item["fallback"] += int(not encoded["graph_present"])
            item["truncated"] += int(bool(encoded["truncated_content_tokens"]))
            item["truncated_content_tokens"] += encoded["truncated_content_tokens"]
            item["fallback_missing_graph"] += int(graph is None)
            item["fallback_unalignable_graph"] += int(invalid_graph)
            item["qualified_graph_locators"] += int(location is not None)
            if method_span_policy != "strict":
                item["method_span_terminal_newline_accepted"] += int(
                    encoded.get("method_span_terminal_newline_accepted", False)
                )
                if method_span_policy == "terminal-brace-v2":
                    item["method_span_terminal_brace_accepted"] += int(
                        encoded.get("method_span_terminal_brace_accepted", False)
                    )
            from pipeline.pdbert.ssl_sampling import eligible as ssl_eligible

            item["ssl_eligible_graphs"] += int(
                encoded["graph_present"]
                and ssl_eligible(
                    len(encoded["node_tokens"]),
                    encoded["edge_src"],
                    encoded["edge_dst"],
                    encoded["edge_type"],
                )
            )
            item["total_content_tokens"] += encoded["total_content_tokens"]
            item["visible_content_tokens"] += encoded["visible_content_tokens"]
            item["fully_visible_functions"] += int(not encoded["truncated_content_tokens"])
            item["original_nodes"] += encoded["original_nodes"]
            item["visible_nodes"] += encoded["visible_nodes"]
            item["overlapping_token_assignments"] += encoded["overlapping_token_assignments"]
            if invalid_graph:
                reasons = item["fallback_reasons"]
                reasons[fallback_reason] = reasons.get(fallback_reason, 0) + 1
    finally:
        for handle in files.values():
            handle.close()
    if seen != set(owned):
        raise ValueError(f"canonical missing active ids: {len(set(owned)-seen)}")
    if counts["train"]["graphs"] == 0 or counts["valid"]["rows"] == 0:
        raise ValueError(
            "no trusted TRAIN graph or empty VALID: check graph locators "
            "and canonical/graph source alignment before freezing prepared input"
        )
    for item in counts.values():
        item["retained_node_coverage"] = (
            item["visible_nodes"] / item["original_nodes"] if item["original_nodes"] else None
        )
    from pipeline.pdbert.indexed import build_index

    for split, path in temporary.items():
        finished = output_dir / f"{split}.jsonl"
        os.replace(path, finished)
        if build_index(finished) != counts[split]["rows"]:
            raise ValueError("prepared row/index census mismatch")
    manifest = {
        "artifact": "pdbert_prepared_frozen_cohort_v2",
        "dataset": dataset,
        "max_length": max_length,
        "counts": counts,
        "inputs": {
            "cohort_complete": digest(cohort_dir / "_COMPLETE.json"),
            "protocol_complete": digest(protocol_dir / "_COMPLETE.json"),
            "graph_complete": digest(effective_dir / "_COMPLETE.json"),
            "canonical": (
                digest(canonical_paths[0])
                if len(canonical_paths) == 1
                else json_hash({path.name: digest(path) for path in canonical_paths})
            ),
            **(
                {"canonical_files": {path.name: digest(path) for path in canonical_paths}}
                if len(canonical_paths) > 1
                else {}
            ),
            "model": safe_model_identity(model_dir),
        },
        "files": {s: digest(output_dir / f"{s}.jsonl") for s in split_ids},
        "indexes": {
            s: {name: digest(output_dir / f"{s}.{name}.npy") for name in ("offsets", "lengths")}
            for s in split_ids
        },
        "cfg_parallel_edge_policy": "dedup_by_src_dst_relation_cfg_label_v1",
        "alignment_policy": {
            "code_origin": "canonical_code_starts_at_graph_method_line_start",
            "character_offsets": "accepted_only_with_canonical_original_code_basis",
            "original_character_indexing": "Python_Unicode_codepoints",
            "token_alignment": "overlap_with_visible_fast_tokenizer_offsets",
        },
        "test_labels_written": False,
    }
    if method_span_policy != "strict":
        manifest["alignment_policy"]["method_end_overrun"] = method_span_policy
    atomic_json(output_dir / "manifest.json", manifest)
    atomic_json(
        output_dir / "_COMPLETE.json", {"manifest_sha256": digest(output_dir / "manifest.json")}
    )
    print(json.dumps(counts, sort_keys=True), flush=True)


def main():
    ap = argparse.ArgumentParser()
    for key in (
        "dataset",
        "canonical-root",
        "cohort-dir",
        "protocol-dir",
        "effective-dir",
        "artifact-root",
        "base-graph-root",
        "model-dir",
        "output-dir",
    ):
        ap.add_argument("--" + key, required=True)
    ap.add_argument("--base-shard-count", type=int, default=128)
    ap.add_argument("--max-length", type=int, default=512)
    ap.add_argument("--method-span-policy", choices=METHOD_SPAN_POLICIES, default="strict")
    a = ap.parse_args()
    prepare(
        dataset=a.dataset,
        canonical_root=Path(a.canonical_root),
        cohort_dir=Path(a.cohort_dir),
        protocol_dir=Path(a.protocol_dir),
        effective_dir=Path(a.effective_dir),
        artifact_root=Path(a.artifact_root),
        base_graph_root=Path(a.base_graph_root),
        base_shard_count=a.base_shard_count,
        model_dir=Path(a.model_dir),
        output_dir=Path(a.output_dir),
        max_length=a.max_length,
        method_span_policy=a.method_span_policy,
    )


if __name__ == "__main__":
    main()
