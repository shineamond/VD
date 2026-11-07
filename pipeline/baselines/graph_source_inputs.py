"""Source-role authority for baseline *native graph* inputs.

Split membership belongs to verified supervised roles, not the graph
representation or native Joern source. The native source proves its artifact identity and
physical lineage; a separate verified role authorizes dataset-specific TRAIN,
VALID and TEST memberships. Only derived protocol-bound caches carry that role.
PrimeVul and DiverseVul use the same supervised role schema.

No TEST label file is opened here; only TEST IDs are authorized.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from pipeline.artifact_io import iter_jsonl, sha256_file
from pipeline.baselines import protocol_inputs
from pipeline.evaluation.artifacts import load_expected_ids, load_labels_jsonl
from pipeline.model.source_role_membership import verify_source_role_artifact


@dataclass(frozen=True)
class GraphSourceAuthority:
    dataset: str
    protocol: str
    split_ids: Mapping[str, frozenset[str]]
    role_sha256: str | None
    pool_sha256: str
    native_binding: Mapping[str, Any] | None

    def split_for(self, sample_id: str) -> str:
        for split, ids in self.split_ids.items():
            if sample_id in ids:
                return split
        raise ValueError(f"graph source sample not in protocol: {sample_id}")

    def verify_coverage(self, sample_ids: set[str], *, splits: tuple[str, ...]) -> None:
        required = set().union(*(self.split_ids[s] for s in splits))
        if sample_ids != required:
            raise ValueError(
                f"graph source membership/coverage mismatch: "
                f"missing={len(required-sample_ids)}, extra={len(sample_ids-required)}"
            )


def configured_protocol(
    config: Mapping[str, Any], policy: Mapping[str, Any],
) -> str:
    return protocol_inputs.verified_protocol(config, policy)


def authorize(
    *,
    config: Mapping[str, Any],
    policy: Mapping[str, Any],
    protocol_ids_file: Path,
    policy_dir: Path,
    source_role_manifest: Path | None = None,
) -> GraphSourceAuthority:
    if source_role_manifest is None:
        raise ValueError("supervised graph source-role required for every dataset")
    # Verify the exact on-disk policy before trusting caller-provided metadata.
    # Text, graph and MaskGAE consumers must share the same v1 authority.
    physical_policy, verified_pool, _ = protocol_inputs.load_verified_policy(
        policy_dir=policy_dir, protocol_ids_file=protocol_ids_file,
    )
    if policy != physical_policy:
        raise ValueError("native graph caller/frozen training policy mismatch")
    protocol = configured_protocol(config, physical_policy)
    dataset, role = protocol_inputs.verified_supervised_authority(
        protocol=protocol,
        source_role_manifest=source_role_manifest,
        policy=physical_policy,
    )
    pool = frozenset(verified_pool)

    # The shared verified role is also the native graph membership authority.
    ids = {split: role.require_ids(split) for split in ("train", "valid", "test")}
    if (
        set().union(*ids.values()) != set(pool)
        or any(ids[a] & ids[b] for a, b in (
            ("train", "valid"), ("train", "test"), ("valid", "test")
        ))
    ):
        raise ValueError("graph role/pool membership mismatch")
    if frozenset(load_expected_ids(policy_dir / "valid.ids")) != ids["valid"]:
        raise ValueError("graph supervised VALID membership mismatch")
    if frozenset(load_expected_ids(policy_dir / "test.ids")) != ids["test"]:
        raise ValueError("graph supervised TEST membership mismatch")
    role_sha = role.identity_sha256

    return GraphSourceAuthority(
        dataset=dataset, protocol=protocol, split_ids=ids,
        role_sha256=role_sha, pool_sha256=sha256_file(protocol_ids_file),
        native_binding={
            "dataset": dataset,
            "protocol_id": protocol,
            "source_role_identity_sha256": role_sha,
            "protocol_ids_sha256": sha256_file(protocol_ids_file),
        },
    )


def require_native_source(
    *, authority: GraphSourceAuthority, native_complete: Mapping[str, Any],
    producer: str, accepted_artifacts: Mapping[str, dict[str, Any]],
    role_bound: bool = False,
) -> None:
    """Check native artifact type or a derived, protocol-bound cache.

    An unsplit native source cannot claim a Family/Project split: the frozen
    source is verified independently by its consumer (checksums and lineage),
    and the supervised role is applied only at the consumption boundary.
    Derived TRAIN/VALID caches must carry the exact authorized role binding.
    """
    expected = accepted_artifacts.get(authority.dataset)
    if expected is None:
        raise ValueError(
            f"{producer}: native {authority.dataset} graph producer not approved"
        )
    if native_complete.get("artifact") != expected:
        raise ValueError(
            f"{producer}: {authority.dataset} native graph artifact schema mismatch"
        )
    if authority.native_binding is None:
        return
    if role_bound:
        if native_complete.get("source_binding") != authority.native_binding:
            raise ValueError(
                f"{producer}: derived graph role binding missing/mismatch"
            )
    elif "source_binding" in native_complete:
        raise ValueError(
            f"{producer}: protocol-bound metadata in unsplit native artifact"
        )



def require_deepdfa_native_raw(
    *, authority: GraphSourceAuthority, native_complete: Mapping[str, Any],
    artifact: dict[str, Any],
) -> None:
    """Native Joern wire format is shared; protocol authority is separate."""
    require_native_source(
        authority=authority,
        native_complete=native_complete,
        producer="deepdfa_joern",
        accepted_artifacts={"primevul": artifact, "diversevul": artifact},
    )


def require_deepdfa_encoded_cache(
    *, authority: GraphSourceAuthority, prep_complete: Mapping[str, Any],
) -> None:
    """Validate derived cache kind and its protocol binding where required."""
    binding = prep_complete.get("graph_source_contract", {}).get("source_binding")
    complete = {**prep_complete, "source_binding": binding}
    artifact = {"name": "deepdfa_train_valid_test_cache", "version": 3}
    if (
        prep_complete.get("test_graph_cache_prepared") is not True
        or prep_complete.get("test_labels_opened") is not False
        or prep_complete.get("test_opened") is not False
        or not isinstance(prep_complete.get("test_cache_identity_sha256"), str)
        or not isinstance(prep_complete.get("test_cache_sample_count"), int)
    ):
        raise ValueError("DeepDFA TEST cache prepare receipt is missing or not label-blind")
    require_native_source(
        authority=authority,
        native_complete=complete,
        producer="deepdfa_encoded_cache",
        accepted_artifacts={"primevul": artifact, "diversevul": artifact},
        role_bound=True,
    )


def verify_split_rows(
    *,
    authority: GraphSourceAuthority,
    rows: Mapping[str, Any],
    split: str,
    source_split_key: str = "orig_split",
) -> None:
    """Fail on mismatched ID membership. PV additionally honors native split."""
    ids = set(rows)
    authority.verify_coverage(ids, splits=(split,))
    if authority.dataset == "primevul":
        for sid, record in rows.items():
            observed = (
                record.get(source_split_key)
                if isinstance(record, Mapping)
                else getattr(record, source_split_key, None)
            )
            if observed != split:
                raise ValueError(f"{sid}: PrimeVul graph native split mismatch")

def authorized_maskgae_supervision(
    *,
    authority: GraphSourceAuthority,
    graph_ids: set[str],
    policy: Mapping[str, Any],
    policy_dir: Path,
    source_role_manifest: Path,
) -> tuple[dict[str, dict[str, Any]], Mapping[str, Mapping[str, int]]]:
    """Unified PV/DV supervised projection: TRAIN/VALID labels, TEST ID-only.

    Graph representations never contain supervision. Dataset-specific native
    labels cannot enter this boundary, and TEST label files are never opened.
    """
    authority.verify_coverage(graph_ids, splits=("train", "valid", "test"))
    role = verify_source_role_artifact(source_role_manifest)
    if (
        role.dataset != authority.dataset
        or role.role != "supervised_target"
        or role.protocol_id != authority.protocol
        or role.identity_sha256 != authority.role_sha256
        or any(role.require_ids(split) != authority.split_ids[split]
               for split in ("train", "valid", "test"))
        or policy.get("protocol", {}).get("source_role_identity_sha256")
        != role.identity_sha256
    ):
        raise ValueError("MaskGAE supervised source-role authority mismatch")
    rows = {sid: {"sample_id": sid} for sid in graph_ids}
    expected: dict[str, dict[str, int]] = {}
    for split in ("train", "valid"):
        labels = role.labels[split]
        if set(labels) != authority.split_ids[split]:
            raise ValueError("MaskGAE supervised role label coverage mismatch")
        if any(type(label) is not int or label not in (0, 1)
               for label in labels.values()):
            raise ValueError("MaskGAE supervised role labels invalid")
        for sid, label in labels.items():
            rows[sid]["label"] = label
        expected[split] = {
            "0": sum(label == 0 for label in labels.values()),
            "1": sum(label == 1 for label in labels.values()),
        }
    balance = policy.get("class_balance", {})
    if (
        int(balance.get("expected_train_samples", -1))
        != len(authority.split_ids["train"])
        or int(balance.get("expected_n_pos", -1)) != expected["train"]["1"]
        or int(balance.get("expected_n_neg", -1)) != expected["train"]["0"]
    ):
        raise ValueError("MaskGAE authorized TRAIN class balance mismatch")
    valid_labels = load_labels_jsonl(policy_dir / "valid.labels.jsonl")
    if valid_labels != role.labels["valid"]:
        raise ValueError("MaskGAE verified VALID label mismatch")
    if any("label" in rows[sid] for sid in authority.split_ids["test"]):
        raise ValueError("MaskGAE TEST supervision leaked")
    return rows, expected


def load_authorized_raw_locators(
    *,
    authority: GraphSourceAuthority,
    merged_rows_path: Path,
    wanted_ids: set[str],
    splits: tuple[str, ...],
    approved_labels: Mapping[str, int] | None = None,
    label_blind: bool = False,
) -> dict[str, Any]:
    """Read Joern graph locators under a verified protocol without dataset logic in cores.

    PV additionally checks its historical native split and approved labels;
    DV derives both from verified role membership and approved rows. For TEST
    score-only, raw labels are never accessed by the native locator reader.
    """
    from pipeline.baselines.deepdfa_graph import load_raw_locators

    if not splits or any(split not in {"train", "valid", "test"} for split in splits):
        raise ValueError("invalid authorized graph splits")
    if label_blind and (splits != ("test",) or approved_labels is not None):
        raise ValueError("label-blind raw graph view requires TEST IDs only")
    authority.verify_coverage(wanted_ids, splits=splits)
    if approved_labels is not None and set(approved_labels) != wanted_ids:
        raise ValueError("raw graph approved label coverage mismatch")
    authorized_splits = (
        {sid: split for split in splits for sid in authority.split_ids[split]}
        if authority.dataset == "diversevul" else None
    )
    locators = load_raw_locators(
        merged_rows_path=merged_rows_path,
        wanted_ids=wanted_ids,
        label_blind=label_blind,
        authorized_splits=authorized_splits,
        authorized_labels=(
            approved_labels if authority.dataset == "diversevul" else None
        ),
    )
    for split in splits:
        verify_split_rows(
            authority=authority,
            rows={sid: locators[sid] for sid in authority.split_ids[split]},
            split=split,
            source_split_key="split",
        )
    if approved_labels is not None and any(
        locators[sid].label != approved_labels[sid] for sid in wanted_ids
    ):
        raise ValueError("raw graph labels differ from approved protocol labels")
    return locators
