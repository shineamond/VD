from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = SCRIPT_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tests/joern/scripts"))
from runtime import (
    JOERN, JOERN_PARSE, JOERN_SCRIPT_JVM_ARGS,
    capture_toolchain, new_run_dir, parse_cpg, require_executable, require_file, run
)

PROBE_SC = ROOT / "pipeline/statement_extract/probe_statement_repr.sc"
PROBE_CASES = ROOT / "tests/statement_extractor/probe_cases.tsv"
FIXTURES = ROOT / "tests/statement_extractor/fixtures/core"
GENERATOR = ROOT / "pipeline/statement_extract/generate_statement_graph.py"


def run_extract(cpg_path: Path, language: str, run_dir: Path) -> None:
    isolate = run_dir / f"isolate-{language}"
    scratch, home, tmp, workspace = [isolate / name for name in ("scratch", "home", "tmp", "workspace")]
    for path in (scratch, home, tmp, workspace, run_dir / "raw"):
        path.mkdir(parents=True, exist_ok=True)
    run([JOERN, *JOERN_SCRIPT_JVM_ARGS, "--script", PROBE_SC, "--param", f"cpgPath={cpg_path.resolve()}",
        "--param", f"casesTsv={PROBE_CASES.resolve()}", "--param", f"outDir={(run_dir / 'raw').resolve()}",
        "--param", f"workspaceDir={workspace.resolve()}", "--param", f"language={language}"],
        cwd=scratch, env={"HOME": str(home), "TMPDIR": str(tmp)})


def assert_statement_graphs(root: Path) -> None:
    def load(name):
        return json.loads((root / f"{name}.json").read_text(encoding="utf-8"))

    def codes(graph):
        return [node["code"] for node in graph["nodes"] if node["kind"] != "parameter"]

    def parameters(graph):
        return [node for node in graph["nodes"] if node["kind"] == "parameter"]

    def edges(graph, edge_type):
        nodes = {node["id"]: node for node in graph["nodes"]}
        return {(nodes[e["src"]]["code"], nodes[e["dst"]]["code"], e.get("label"))
                for e in graph["edges"] if e["type"] == edge_type}

    def ddg_symbols(graph):
        nodes = {node["id"]: node for node in graph["nodes"]}
        return {(nodes[e["src"]]["code"], nodes[e["dst"]]["code"]): tuple(e["symbols"])
                for e in graph["edges"] if e["type"] == "DDG"}

    paths = sorted(root.glob("*.json"))
    assert len(paths) == 38, len(paths)
    for path in paths:
        graph = json.loads(path.read_text(encoding="utf-8"))
        assert graph["schema_version"] == 4, path.name
        assert graph["abstraction"] == "statement_ir", path.name
        assert len({n["id"] for n in graph["nodes"]}) == len(graph["nodes"]), path.name
        assert all(set(node) == {
            "id", "kind", "code", "line_start", "line_end", "scope_depth",
            "control_type", "declared_name", "declared_type",
        } for node in graph["nodes"]), path.name
        assert all(
            isinstance(node["scope_depth"], int) and node["scope_depth"] >= 0
            for node in graph["nodes"]
        ), path.name
        assert all("{" not in n["code"] for n in graph["nodes"]), path.name
        parameter_ids = {n["id"] for n in graph["nodes"] if n["kind"] == "parameter"}
        assert all(
            edge["src"] not in parameter_ids and edge["dst"] not in parameter_ids
            for edge in graph["edges"] if edge["type"] == "CFG"
        ), path.name
        seen = set()
        for edge in graph["edges"]:
            assert set(edge) == {"type", "src", "dst", "label", "symbols"}, (path.name, edge)
            assert edge["symbols"] == sorted(set(edge["symbols"])), (path.name, edge)
            if edge["type"] == "DDG":
                assert edge["label"] is None and edge["symbols"], (path.name, edge)
            else:
                assert edge["symbols"] == [], (path.name, edge)
            key = (edge["type"], edge["src"], edge["dst"], edge.get("label"))
            assert key not in seen and edge["src"] != edge["dst"], (path.name, key)
            seen.add(key)

    assert parameters(load("p02_call_assignment")) == []
    assert codes(load("p04_if_else")) == ["x > 0", "return x;", "return -x;"]
    assert codes(load("p05_short_circuit")) == ["p != 0 && *p > 0", "return *p;", "return 0;"]
    assert codes(load("p11_ternary")) == ["int y = x > 0 ? x : -x;", "return y;"]
    local_declaration = load("p12_local_declaration")
    assert codes(local_declaration) == [
        "int a;", "int b = 3;", "a = x + b;", "return a;",
    ]
    local_cfg = edges(local_declaration, "CFG")
    assert ("int a;", "int b = 3;", None) in local_cfg
    local_ddg = ddg_symbols(local_declaration)
    assert ("int a;", "a = x + b;") not in local_ddg
    assert ("int a;", "return a;") not in local_ddg
    assert codes(load("p13_multiline_expression")) == ["int value = a + b * c;", "return value;"]

    for_graph = load("p06_for_continue")
    assert parameters(for_graph) == [{
        "id": 0,
        "kind": "parameter",
        "code": "int n",
        "line_start": 1,
        "line_end": 1,
        "scope_depth": 0,
        "control_type": None,
        "declared_name": "n",
        "declared_type": "int",
    }], parameters(for_graph)
    assert ("int n", "i < n", None) in edges(for_graph, "DDG")
    for_ddg = ddg_symbols(for_graph)
    assert for_ddg[("int n", "i < n")] == ("n",), for_ddg
    assert for_ddg[("int i = 0;", "i < n")] == ("i",), for_ddg
    assert for_ddg[("int sum = 0;", "sum += i;")] == ("sum",), for_ddg
    for_init = next(node for node in for_graph["nodes"] if node["kind"] == "for_init")
    assert for_init["code"] == "int i = 0;"
    assert for_init["declared_name"] == "i", for_init
    assert for_init["declared_type"] == "int", for_init

    short_cfg = edges(load("p05_short_circuit"), "CFG")
    assert short_cfg == {
        ("p != 0 && *p > 0", "return *p;", "true"),
        ("p != 0 && *p > 0", "return 0;", "false"),
    }
    switch_graph = load("p09_switch_fallthrough")
    switch_node = next(node for node in switch_graph["nodes"] if node["control_type"] == "SWITCH")
    assert switch_node["kind"] == "switch", switch_node
    switch_cfg = edges(switch_graph, "CFG")
    for expected in {
        ("switch (x)", "y += 1;", "case 0"),
        ("switch (x)", "y += 2;", "case 1"),
        ("switch (x)", "y = -1;", "default"),
        ("y += 1;", "y += 2;", "fallthrough"),
    }:
        assert expected in switch_cfg, expected

    nested_cfg = edges(load("p16_nested_control"), "CFG")
    assert ("total < n", "total += i;", "true") in nested_cfg
    assert ("total < n", "i++", "false") in nested_cfg

    shadow = load("p17_shadowing")
    shadow_params = parameters(shadow)
    assert [(node["code"], node["declared_name"]) for node in shadow_params] == [("int x", "x")]
    shadow_ddg = ddg_symbols(shadow)
    assert shadow_ddg[("int x = result + 1;", "result = x;")] == ("x",)
    assert shadow_ddg[("int x", "return result + x;")] == ("x",)
    assert ("int x = result + 1;", "return result + x;") not in shadow_ddg

    nested_switch_cfg = edges(load("p18_nested_switch_loop"), "CFG")
    for expected in {
        ("n > 0", "switch (code)", "true"),
        ("n > 0", "return result;", "false"),
        ("switch (code)", "result += n;", "case 0"),
        ("switch (code)", "code = 0;", "case 1"),
        ("switch (code)", "result = -1;", "default"),
    }:
        assert expected in nested_switch_cfg, expected

    pointer = load("p19_pointer_access")
    pointer_param = parameters(pointer)
    assert len(pointer_param) == 1 and pointer_param[0]["declared_type"] == "ProbeNode*"
    pointer_ddg = ddg_symbols(pointer)
    assert pointer_ddg[("struct ProbeNode *node", "int value = node->value;")] == ("node",)
    assert pointer_ddg[("struct ProbeNode *node", "node->next != 0")] == ("node",)

    unnamed = parameters(load("p20_unnamed_parameter"))
    assert [(node["declared_name"], node["declared_type"]) for node in unnamed] == [
        (None, "int"), ("value", "int&"),
    ]

    ordered = parameters(load("p21_parameter_order"))
    assert [node["declared_name"] for node in ordered] == ["z", "a", "middle"], ordered

    same_line = load("p22_same_line_multi_declarator")
    assert codes(same_line) == [
        "int a = x, b = a + 1;", "a += b;", "b += a;", "return b;",
    ]
    assert ("a += b;", "b += a;", None) in edges(same_line, "CFG")
    same_line_ddg = ddg_symbols(same_line)
    assert same_line_ddg[("int a = x, b = a + 1;", "a += b;")] == ("a", "b")
    assert same_line_ddg[("int a = x, b = a + 1;", "b += a;")] == ("b",)
    assert same_line_ddg[("a += b;", "b += a;")] == ("a",)

    negated_cfg = edges(load("p23_negated_dangling_else"), "CFG")
    for expected in {
        ("!(a > 0)", "b > 0", "true"),
        ("!(a > 0)", "result = 3;", "false"),
        ("b > 0", "result = 1;", "true"),
        ("b > 0", "result = 2;", "false"),
    }:
        assert expected in negated_cfg, expected

    do_graph = load("p24_do_while_continue")
    do_cfg = edges(do_graph, "CFG")
    assert ("!(x <= 0)", "!(x < 0)", "true") in do_cfg
    assert ("!(x <= 0)", "return total;", "false") in do_cfg
    do_ddg = ddg_symbols(do_graph)
    assert ("!(x < 0)", "total += x;") not in do_ddg
    assert do_ddg[("int total = 0;", "total += x;")] == ("total",)
    assert do_ddg[("int x", "total += x;")] == ("x",)
    assert do_ddg[("x--;", "total += x;")] == ("x",)

    array_graph = load("p25_array_deref_write")
    assert codes(array_graph) == [
        "array[index] = *value;",
        "*value = array[index + 1];",
        "return *value + array[index];",
    ]
    assert [node["declared_name"] for node in parameters(array_graph)] == [
        "array", "index", "value",
    ]
    array_ddg = ddg_symbols(array_graph)
    for source, symbol in {
        "int *array": "array",
        "int index": "index",
        "int *value": "value",
    }.items():
        for target in codes(array_graph):
            assert array_ddg[(source, target)] == (symbol,), (source, target, array_ddg)
    assert array_ddg[(
        "array[index] = *value;",
        "return *value + array[index];",
    )] == ("array[index]",), array_ddg
    assert array_ddg[(
        "*value = array[index + 1];",
        "return *value + array[index];",
    )] == ("*value",), array_ddg
    assert (
        "array[index] = *value;",
        "*value = array[index + 1];",
    ) not in array_ddg

    pure_write = ddg_symbols(load("p26_pure_write"))
    assert ("int x", "x = 1;") not in pure_write
    assert ("int x", "return x;") not in pure_write
    assert pure_write == {("x = 1;", "return x;"): ("x",)}, pure_write

    compound = ddg_symbols(load("p27_compound_deref"))
    assert compound[("int *p", "*p += x;")] == ("p",)
    assert compound[("int x", "*p += x;")] == ("x",)
    assert compound[("*p += x;", "return *p;")] == ("*p",)

    distinct = ddg_symbols(load("p28_distinct_index_access"))
    assert distinct[("int *array", "array[i] = 1;")] == ("array",)
    assert distinct[("int i", "array[i] = 1;")] == ("i",)
    assert distinct[("int *array", "return array[j];")] == ("array",)
    assert distinct[("int j", "return array[j];")] == ("j",)
    assert ("array[i] = 1;", "return array[j];") not in distinct

    pointer_shadow = ddg_symbols(load("p29_pointer_shadowing"))
    assert pointer_shadow[("int *p", "int value = *p;")] == ("p",)
    assert pointer_shadow[("int *p", "return *p;")] == ("p",)
    assert pointer_shadow[("int *p = &value;", "*p = 1;")] == ("p",)
    assert ("*p = 1;", "return *p;") not in pointer_shadow

    alias_boundary = ddg_symbols(load("p30_pointer_alias_boundary"))
    assert alias_boundary[("int *p", "int *q = p;")] == ("p",)
    assert alias_boundary[("int *q = p;", "*q = 1;")] == ("q",)
    assert ("*q = 1;", "return *p;") not in alias_boundary

    scope_graph = load("p31_scope_depth")
    scope_by_code = {node["code"]: node["scope_depth"] for node in scope_graph["nodes"]}
    assert scope_by_code["int n"] == 0, scope_by_code
    assert scope_by_code["int outer = 0;"] == 0, scope_by_code
    assert scope_by_code["int inner = 1;"] == 1, scope_by_code
    assert scope_by_code["outer += inner;"] == 1, scope_by_code
    assert scope_by_code["int i = 0;"] == 1, scope_by_code
    assert scope_by_code["i < n"] == 1, scope_by_code
    assert scope_by_code["i++"] == 1, scope_by_code
    assert scope_by_code["outer += i;"] == 2, scope_by_code
    assert scope_by_code["return outer;"] == 0, scope_by_code

    array_loop = load("p32_array_loop_index")
    array_loop_cfg = edges(array_loop, "CFG")
    assert ("int i;", "i = 0;", None) in array_loop_cfg, array_loop_cfg
    assert ("int i;", "++i", None) not in array_loop_cfg, array_loop_cfg
    array_loop_ddg = ddg_symbols(array_loop)
    assert array_loop_ddg == {
        ("int arr[]", "arr[i] = i;"): ("arr",),
        ("int arr[]", "return arr[len / 2];"): ("arr",),
        ("int len", "i < len / 2"): ("len",),
        ("int len", "return arr[len / 2];"): ("len",),
        ("i = 0;", "i < len / 2"): ("i",),
        ("i = 0;", "++i"): ("i",),
        ("i = 0;", "arr[i] = i;"): ("i",),
        ("++i", "i < len / 2"): ("i",),
        ("++i", "arr[i] = i;"): ("i",),
    }, array_loop_ddg
    assert ("int i;", "i = 0;") not in array_loop_ddg
    assert ("arr[i] = i;", "return arr[len / 2];") not in array_loop_ddg
    assert array_loop["method"]["name"] == "probe_array_loop_index", array_loop["method"]

    incremented = load("p33_incremented_index_access")
    assert incremented["method"]["name"] == "probe_incremented_index_access", incremented["method"]
    incremented_ddg = ddg_symbols(incremented)
    assert incremented_ddg[("int *value", "arr[i] = *value * 2;")] == ("value",), incremented_ddg
    assert incremented_ddg[("int *value", "return arr[i] + *value;")] == ("value",), incremented_ddg
    assert incremented_ddg[("int i = 0;", "arr[i] = *value * 2;")] == ("i",), incremented_ddg
    assert incremented_ddg[("int i = 0;", "arr[i++] = 0;")] == ("i",), incremented_ddg
    assert incremented_ddg[("arr[i++] = 0;", "arr[i] = arr[i] - 4;")] == ("i",), incremented_ddg
    assert incremented_ddg[("arr[i++] = 0;", "arr[++i] = 0;")] == ("i",), incremented_ddg
    assert incremented_ddg[("arr[++i] = 0;", "arr[i] = arr[i] / 3;")] == ("arr[i]", "i"), incremented_ddg
    assert incremented_ddg[("arr[++i] = 0;", "return arr[i] + *value;")] == ("i",), incremented_ddg
    assert incremented_ddg[("arr[i] = arr[i] / 3;", "return arr[i] + *value;")] == ("arr[i]",), incremented_ddg
    assert incremented_ddg[("arr[i++] = 0;", "arr[i] = arr[i] - 4;")] == ("i",), incremented_ddg
    assert ("arr[i] = *value * 2;", "arr[i] = arr[i] - 4;") not in incremented_ddg
    assert ("arr[i] = arr[i] - 4;", "arr[i] = arr[i] / 3;") not in incremented_ddg
    branch_memory = load("p34_memory_branch_join")
    assert branch_memory["method"]["name"] == "probe_memory_branch_join", branch_memory["method"]
    branch_memory_ddg = ddg_symbols(branch_memory)
    assert branch_memory_ddg[("*p = 0;", "return *p;")] == ("*p",), branch_memory_ddg
    assert branch_memory_ddg[("*p = 1;", "return *p;")] == ("*p",), branch_memory_ddg

    pointer_version = load("p35_pointer_version_change")
    assert pointer_version["method"]["name"] == "probe_pointer_version_change", pointer_version["method"]
    pointer_version_ddg = ddg_symbols(pointer_version)
    assert pointer_version_ddg[("int *p", "*p = 1;")] == ("p",), pointer_version_ddg
    assert pointer_version_ddg[("int *q", "p = q;")] == ("q",), pointer_version_ddg
    assert pointer_version_ddg[("p = q;", "return *p;")] == ("p",), pointer_version_ddg
    assert ("*p = 1;", "return *p;") not in pointer_version_ddg

    ambiguous_index = load("p36_ambiguous_index_join")
    assert ambiguous_index["method"]["name"] == "probe_ambiguous_index_join", ambiguous_index["method"]
    ambiguous_index_ddg = ddg_symbols(ambiguous_index)
    for source in ("int i = 0;", "i = 1;"):
        assert ambiguous_index_ddg[(source, "arr[i] = 1;")] == ("i",), ambiguous_index_ddg
        assert ambiguous_index_ddg[(source, "return arr[i];")] == ("i",), ambiguous_index_ddg
    assert ("arr[i] = 1;", "return arr[i];") not in ambiguous_index_ddg

    full_branch_kill = load("p37_memory_full_branch_kill")
    assert full_branch_kill["method"]["name"] == "probe_memory_full_branch_kill", full_branch_kill["method"]
    full_branch_kill_ddg = ddg_symbols(full_branch_kill)
    assert full_branch_kill_ddg[("*p = 1;", "return *p;")] == ("*p",), full_branch_kill_ddg
    assert full_branch_kill_ddg[("*p = 2;", "return *p;")] == ("*p",), full_branch_kill_ddg
    assert ("*p = 0;", "return *p;") not in full_branch_kill_ddg, full_branch_kill_ddg

    branch_readwrite = load("p38_memory_branch_readwrite")
    assert branch_readwrite["method"]["name"] == "probe_memory_branch_readwrite", branch_readwrite["method"]
    branch_readwrite_ddg = ddg_symbols(branch_readwrite)
    assert branch_readwrite_ddg[("*p = 0;", "*p += 1;")] == ("*p",), branch_readwrite_ddg
    assert branch_readwrite_ddg[("*p = 0;", "return *p;")] == ("*p",), branch_readwrite_ddg
    assert branch_readwrite_ddg[("*p += 1;", "return *p;")] == ("*p",), branch_readwrite_ddg

    print("Statement graph assertions: PASS")



def run_fixture_suite(run_dir: Path | None = None) -> Path:
    for path in (PROBE_SC, PROBE_CASES, GENERATOR):
        require_file(path)
    require_executable(JOERN)
    require_executable(JOERN_PARSE)
    run_dir = run_dir.resolve() if run_dir else new_run_dir("statement-fixture-suite")
    for path in (run_dir / "cpg", run_dir / "raw", run_dir / "summary"):
        path.mkdir(parents=True, exist_ok=True)
    parse_cpg(FIXTURES / "c", run_dir / "cpg/c.bin")
    parse_cpg(FIXTURES / "cpp", run_dir / "cpg/cpp.bin")
    run_extract(run_dir / "cpg/c.bin", "c", run_dir)
    run_extract(run_dir / "cpg/cpp.bin", "cpp", run_dir)
    candidate = run_dir / "summary/statement-candidates"
    run(["python3", GENERATOR, "--raw", run_dir / "raw", "--fixtures", FIXTURES, "--out-dir", candidate])
    assert_statement_graphs(candidate)
    capture_toolchain(run_dir / "toolchain.json")
    print("Statement fixture suite: PASS")
    print(f"Artifacts: {run_dir}")
    print(f"CANDIDATE={candidate}")
    return candidate


def main() -> None:
    run_fixture_suite()


if __name__ == "__main__":
    main()
