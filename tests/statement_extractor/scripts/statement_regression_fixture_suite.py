from __future__ import annotations

import json
from pathlib import Path

from statement_fixture_runner import ROOT, run_fixture_suite

REGRESSION_CASES = ROOT / "tests/statement_extractor/cases/regression.tsv"
FIXTURES = ROOT / "tests/statement_extractor/fixtures/regression"


def assert_regression_graphs(root: Path) -> None:
    paths = sorted(root.glob("*.json"))
    assert [path.stem for path in paths] == [
        "primevul_0", "primevul_101916", "primevul_101918", "primevul_101919",
        "primevul_10289", "primevul_105169", "primevul_11355",
    ], paths
    graphs = {path.stem: json.loads(path.read_text(encoding="utf-8")) for path in paths}

    graph = graphs["primevul_0"]
    nodes = {node["id"]: node for node in graph["nodes"]}
    predicate = next(node for node in graph["nodes"] if node["kind"] == "predicate")
    assert predicate["code"] == (
        "TLS1_get_version(s) >= TLS1_2_VERSION && "
        "alg2 == (SSL_HANDSHAKE_MAC_DEFAULT|TLS1_PRF)"
    ), predicate
    assert "..." not in predicate["code"], predicate
    assert [node["kind"] for node in graph["nodes"]] == [
        "parameter", "declaration", "predicate", "return", "return",
    ], graph["nodes"]
    forbidden = {
        "TLS1_2_VERSION", "SSL_HANDSHAKE_MAC_DEFAULT", "TLS1_PRF",
        "SSL_HANDSHAKE_MAC_SHA256", "TLS1_PRF_SHA256",
    }
    assert all(node["declared_name"] not in forbidden for node in graph["nodes"])
    cfg = {
        (nodes[e["src"]]["kind"], nodes[e["dst"]]["kind"], e["label"])
        for e in graph["edges"] if e["type"] == "CFG"
    }
    assert cfg == {
        ("declaration", "predicate", None),
        ("predicate", "return", "true"),
        ("predicate", "return", "false"),
    }, cfg
    assert graph["counts"]["cfg_edges"] == 3, graph["counts"]

    projection = graphs["primevul_101916"]
    projection_nodes = {node["id"]: node for node in projection["nodes"]}
    outer = next(
        node for node in projection["nodes"]
        if node["kind"] == "predicate"
        and 'xmlStrEqual(name, (const xmlChar *)"id")' in node["code"]
    )
    outer_cfg = [
        edge for edge in projection["edges"]
        if edge["type"] == "CFG" and edge["src"] == outer["id"]
    ]
    assert len(outer_cfg) == 2, outer_cfg
    labeled_targets = {
        edge["label"]: projection_nodes[edge["dst"]]["code"]
        for edge in outer_cfg
    }
    assert labeled_targets["true"] == "axis != 0", labeled_targets
    assert 'xmlStrEqual(name, (const xmlChar *)"key")' in labeled_targets["false"], labeled_targets
    assert set(labeled_targets) == {"true", "false"}, labeled_targets

    abrupt = graphs["primevul_101918"]
    abrupt_nodes = {node["id"]: node for node in abrupt["nodes"]}
    abrupt_predicate = next(
        node for node in abrupt["nodes"]
        if node["kind"] == "predicate" and node["code"] == "ctxt->error"
    )
    abrupt_cfg = [
        edge for edge in abrupt["edges"]
        if edge["type"] == "CFG" and edge["src"] == abrupt_predicate["id"]
    ]
    labeled_targets = {
        edge["label"]: abrupt_nodes[edge["dst"]]["code"]
        for edge in abrupt_cfg
    }
    assert len(abrupt_cfg) == 2, abrupt_cfg
    assert labeled_targets == {
        "true": "return;",
        "false": "SKIP_BLANKS;",
    }, labeled_targets
    skip_blanks = next(
        node for node in abrupt["nodes"]
        if node["kind"] == "statement" and node["code"] == "SKIP_BLANKS;"
    )
    skip_cfg = [
        edge for edge in abrupt["edges"]
        if edge["type"] == "CFG" and edge["src"] == skip_blanks["id"]
    ]
    assert len(skip_cfg) == 1, skip_cfg
    assert skip_cfg[0]["label"] is None, skip_cfg
    assert abrupt_nodes[skip_cfg[0]["dst"]]["code"] == "CUR != 0", skip_cfg
    loop = next(
        node for node in abrupt["nodes"]
        if node["kind"] == "predicate" and node["code"] == "CUR != 0"
    )
    body = next(
        node for node in abrupt["nodes"]
        if node["kind"] == "statement" and node["code"] == "ctxt->cur++;"
    )
    loop_cfg = [
        edge for edge in abrupt["edges"]
        if edge["type"] == "CFG" and edge["src"] == loop["id"]
    ]
    assert {
        (edge["label"], abrupt_nodes[edge["dst"]]["code"])
        for edge in loop_cfg
    } == {("true", "ctxt->cur++;"), ("false", "return;")}, loop_cfg
    assert any(
        edge["type"] == "CFG"
        and edge["src"] == body["id"]
        and edge["dst"] == loop["id"]
        and edge["label"] is None
        for edge in abrupt["edges"]
    ), abrupt["edges"]
    assert not any(
        node["kind"] == "predicate" and node["line_start"] == skip_blanks["line_start"]
        for node in abrupt["nodes"]
    ), abrupt["nodes"]
    
    break_graph = graphs["primevul_101919"]
    break_nodes = {node["id"]: node for node in break_graph["nodes"]}
    break_predicate = next(
        node for node in break_graph["nodes"]
        if node["kind"] == "predicate" and node["code"] == "level == 0"
    )
    break_cfg = [
        edge for edge in break_graph["edges"]
        if edge["type"] == "CFG" and edge["src"] == break_predicate["id"]
    ]
    exit_predicate = next(
        node for node in break_graph["nodes"]
        if node["kind"] == "predicate" and node["code"] == "CUR == 0"
    )
    exit_cfg = [
        edge for edge in break_graph["edges"]
        if edge["type"] == "CFG" and edge["src"] == exit_predicate["id"]
    ]
    assert len(exit_cfg) == 1, exit_cfg
    assert exit_cfg[0]["label"] == "true", exit_cfg
    assert break_nodes[exit_cfg[0]["dst"]]["code"] == "return;", exit_cfg

    break_targets = {
        edge["label"]: break_nodes[edge["dst"]]["code"]
        for edge in break_cfg
    }
    assert break_targets == {
        "true": "CUR == 0",
        "false": "NEXT;",
    }, break_targets

    multi_update = graphs["primevul_10289"]
    multi_nodes = {node["id"]: node for node in multi_update["nodes"]}
    for_predicate = next(
        node for node in multi_update["nodes"]
        if node["kind"] == "predicate" and node["code"] == "k < count"
    )
    for_cfg = [
        edge for edge in multi_update["edges"]
        if edge["type"] == "CFG" and edge["src"] == for_predicate["id"]
    ]
    assert {
        (edge["label"], multi_nodes[edge["dst"]]["code"])
        for edge in for_cfg
    } == {
        ("true", "samples[j] = k;"),
        ("false", "samples[0] = count;"),
    }, for_cfg
    updates = {
        node["code"]: node for node in multi_update["nodes"]
        if node["kind"] == "for_update"
    }
    assert set(updates) == {"k++", "j++"}, updates
    body_stmt = next(
        node for node in multi_update["nodes"]
        if node["kind"] == "statement" and node["code"] == "samples[j] = k;"
    )
    expected_chain = {
        (body_stmt["id"], updates["k++"]["id"]),
        (updates["k++"]["id"], updates["j++"]["id"]),
        (updates["j++"]["id"], for_predicate["id"]),
    }
    actual_cfg = {
        (edge["src"], edge["dst"])
        for edge in multi_update["edges"] if edge["type"] == "CFG"
    }
    assert expected_chain <= actual_cfg, (expected_chain, actual_cfg)

    empty_for = graphs["primevul_105169"]
    empty_nodes = {node["id"]: node for node in empty_for["nodes"]}
    empty_predicate = next(
        node for node in empty_for["nodes"]
        if node["kind"] == "predicate" and node["code"] == "*buf"
    )
    empty_cfg = [
        edge for edge in empty_for["edges"]
        if edge["type"] == "CFG" and edge["src"] == empty_predicate["id"]
    ]
    assert {
        (edge["label"], empty_nodes[edge["dst"]]["code"])
        for edge in empty_cfg
    } == {
        ("true", "buf++"),
        ("false", "*out = 1;"),
    }, empty_cfg
    empty_update = next(
        node for node in empty_for["nodes"]
        if node["kind"] == "for_update" and node["code"] == "buf++"
    )
    assert any(
        edge["type"] == "CFG"
        and edge["src"] == empty_update["id"]
        and edge["dst"] == empty_predicate["id"]
        and edge["label"] is None
        for edge in empty_for["edges"]
    ), empty_for["edges"]

    continue_graph = graphs["primevul_11355"]
    continue_nodes = {node["id"]: node for node in continue_graph["nodes"]}
    continue_predicate = next(
        node for node in continue_graph["nodes"]
        if node["kind"] == "predicate" and node["code"] == "i < n && items[i] != 0"
    )
    continue_cfg = [
        edge for edge in continue_graph["edges"]
        if edge["type"] == "CFG" and edge["src"] == continue_predicate["id"]
    ]
    assert {
        (edge["label"], continue_nodes[edge["dst"]]["code"])
        for edge in continue_cfg
    } == {
        ("true", "items[i] = i;"),
        ("false", "items[i] = 0;"),
    }, continue_cfg

    assert not any(
        node["kind"] == "predicate"
        and str(node.get("control_type") or "").startswith("PUSH(")
        for node in projection["nodes"]
    ), projection["nodes"]
    push = next(
        node for node in projection["nodes"]
        if node["code"] == "PUSH(1, lit, 0, 0);"
    )
    assert push["kind"] == "statement", push
    assert push["control_type"] is None, push
    push_cfg = [
        edge for edge in projection["edges"]
        if edge["type"] == "CFG" and edge["src"] == push["id"]
    ]
    assert len(push_cfg) == 2, push_cfg
    assert all(edge["label"] is None for edge in push_cfg), push_cfg
    assert all(
        node["line_end"] <= graph["method"]["line_end"]
        for node in graph["nodes"]
    )
    print("Statement regression assertions: PASS")


def run_regression_suite(run_dir: Path | None = None) -> Path:
    return run_fixture_suite(
        suite_slug="statement-regression-suite",
        cases_tsv=REGRESSION_CASES,
        fixtures=FIXTURES,
        languages=("c",),
        candidate_name="statement-regression-candidates",
        assertions=assert_regression_graphs,
        run_dir=run_dir,
    )


def main() -> None:
    run_regression_suite()


if __name__ == "__main__":
    main()
