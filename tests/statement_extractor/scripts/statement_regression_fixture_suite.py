from __future__ import annotations

import json
from pathlib import Path

from statement_fixture_runner import ROOT, run_fixture_suite

REGRESSION_CASES = ROOT / "tests/statement_extractor/cases/regression.tsv"
FIXTURES = ROOT / "tests/statement_extractor/fixtures/regression"


def assert_regression_graphs(root: Path) -> None:
    paths = sorted(root.glob("*.json"))
    assert [path.stem for path in paths] == ["primevul_0"], paths
    graph = json.loads(paths[0].read_text(encoding="utf-8"))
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
