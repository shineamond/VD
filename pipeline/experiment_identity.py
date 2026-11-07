from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping, Sequence


DEFAULT_NON_SCIENTIFIC_CONFIG_KEYS = ("pilot_seeds", "environment")


def sha256_json(value: Any) -> str:
    payload = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def scientific_config_payload(
    config: Mapping[str, Any],
    *,
    excluded_keys: Sequence[str] = DEFAULT_NON_SCIENTIFIC_CONFIG_KEYS,
) -> dict[str, Any]:
    excluded = set(excluded_keys)
    return {key: value for key, value in config.items() if key not in excluded}


def build_experiment_identity(
    *,
    baseline_id: str,
    scientific_config: Mapping[str, Any],
    contract_components: Mapping[str, Any],
    seed: int,
) -> dict[str, Any]:
    scientific_config_sha256 = sha256_json(dict(scientific_config))
    experiment_contract = {
        "baseline_id": str(baseline_id),
        "scientific_config_sha256": scientific_config_sha256,
        **dict(contract_components),
    }
    experiment_contract_sha256 = sha256_json(experiment_contract)
    seed_run_identity = {
        "experiment_contract_sha256": experiment_contract_sha256,
        "seed": int(seed),
    }
    return {
        "experiment_contract": experiment_contract,
        "experiment_contract_sha256": experiment_contract_sha256,
        "seed_run_identity": seed_run_identity,
        "run_identity_sha256": sha256_json(seed_run_identity),
    }


def same_seed_run_identity(
    existing: Mapping[str, Any],
    expected: Mapping[str, Any],
) -> bool:
    keys = (
        "experiment_contract",
        "experiment_contract_sha256",
        "seed_run_identity",
        "run_identity_sha256",
    )
    return all(existing.get(key) == expected.get(key) for key in keys)
