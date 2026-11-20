"""End-to-end regressions for statement graph semantic repairs via real Joern.

Usage (after installing pinned Joern toolchain):
  JOERN_HOME=/path/to/joern-cli JAVA_HOME=/path/to/java21 \
  JOERN_PARSE_JVM_ARGS=-J-Xmx1800m JOERN_SCRIPT_JVM_ARGS=-J-Xmx1800m \
  python3 tests/statement_extractor/scripts/statement_repair_fixture_suite.py

Set REPAIR_E2E_RUN_DIR to put temporary outputs outside the repository.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from statement_fixture_runner import ROOT, run_fixture_suite

CASES = ROOT / "tests/statement_extractor/cases/repair.tsv"
FIXTURES = ROOT / "tests/statement_extractor/fixtures/repairs"


def assert_repair_graphs(output: Path) -> None:
    def load(name):
        return json.loads((output / f"{name}.json").read_text())

    def ddg(graph):
        return {
            (edge["src"], edge["dst"], tuple(edge["symbols"]))
            for edge in graph["edges"] if edge["type"] == "DDG"
        }

    repeated = load("audit_same_line")
    repeated_increments = [node for node in repeated["nodes"]
                           if node["code"] == "x++;"]
    assert len(repeated_increments) == 2, repeated["nodes"]
    inc1, inc2 = repeated_increments
    assert inc1["id"] != inc2["id"]
    assert (inc1["id"], inc2["id"], ("x",)) in ddg(repeated), repeated["edges"]
    repeated_return = next(n for n in repeated["nodes"] if n["code"] == "return x;")
    assert (inc2["id"], repeated_return["id"], ("x",)) in ddg(repeated)

    conditional = load("audit_conditional")
    lookup = {node["code"]: node["id"] for node in conditional["nodes"]}
    for source in ("int x", "flag && (x = 1);"):
        assert (lookup[source], lookup["return x;"], ("x",)) in ddg(conditional), (
            source, conditional["edges"]
        )

    memory = load("audit_memory")
    lookup = {node["code"]: node["id"] for node in memory["nodes"]}
    assert (lookup["*pp = q;"], lookup["**pp = 7;"], ("*pp",)) in ddg(memory), (
        "nested dereference must read *pp as its target address", memory["edges"]
    )
    assert (lookup["*pp = q;"], lookup["return **pp;"], ("*pp",)) in ddg(memory)
    # Nested pointer value-flow: do not infer aliases from surface code text.
    read = load("audit_nested_write_read")
    lookup = {node["code"]: node["id"] for node in read["nodes"]}
    assert (lookup["**pp = 7;"], lookup["return **pp;"], ("**pp",)) in ddg(read), (
        "nested store-to-load DDG missing", read["edges"]
    )

    overwrite = load("audit_nested_overwrite")
    lookup = {node["code"]: node["id"] for node in overwrite["nodes"]}
    assert (lookup["**pp = 9;"], lookup["return **pp;"], ("**pp",)) in ddg(overwrite), (
        "last nested write should reach return", overwrite["edges"]
    )
    assert not any(edge[0] == lookup["**pp = 7;"] and edge[1] == lookup["return **pp;"]
                   for edge in ddg(overwrite)), (
        "overwritten nested value must not reach return", overwrite["edges"]
    )

    change = load("audit_nested_pointer_change")
    lookup = {node["code"]: node["id"] for node in change["nodes"]}
    assert not any(edge[0] == lookup["**pp = 7;"] and edge[1] == lookup["return **pp;"]
                   for edge in ddg(change)), (
        "old nested target after pointer replacement must not be assumed same", change["edges"]
    )

    distinct = load("audit_nested_distinct_pointer")
    lookup = {node["code"]: node["id"] for node in distinct["nodes"]}
    assert not any(edge[0] == lookup["**pp = 7;"] and edge[1] == lookup["return **other;"]
                   for edge in ddg(distinct)), (
        "no points-to evidence for cross-pointer must-alias", distinct["edges"]
    )

    # The write can survive or be invalidated by the conditional pointer
    # replacement. Unknown branch-dependent pointer identity must fail closed.
    conditional_rebind = load("audit_nested_conditional_rebind")
    lookup = {node["code"]: node["id"] for node in conditional_rebind["nodes"]}
    assert not any(edge[0] == lookup["**pp = 7;"] and edge[1] == lookup["return **pp;"]
                   for edge in ddg(conditional_rebind)), (
        "conditional pointer replacement cannot imply must-alias",
        conditional_rebind["edges"],
    )

    triple = load("audit_triple_deref")
    lookup = {node["code"]: node["id"] for node in triple["nodes"]}
    assert (lookup["***ppp = 7;"], lookup["return ***ppp;"], ("***ppp",)) in ddg(triple), (
        "three-level nested dereference must retain stable value flow",
        triple["edges"],
    )

    print("Statement graph repair end-to-end assertions: PASS")


def run_repair_suite(run_dir: Path | None = None) -> Path:
    return run_fixture_suite(
        suite_slug="statement-repair-suite",
        cases_tsv=CASES,
        fixtures=FIXTURES,
        languages=("c",),
        candidate_name="statement-repair-graphs",
        assertions=assert_repair_graphs,
        run_dir=run_dir,
    )


def main() -> None:
    target = os.getenv("REPAIR_E2E_RUN_DIR")
    run_repair_suite(Path(target) if target else None)


if __name__ == "__main__":
    main()
