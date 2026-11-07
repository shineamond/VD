"""Resolve a seed-free scientific recipe into a per-run training config.

The recipe fingerprint excludes execution seed, filesystem paths and hardware,
but binds the separately versioned model contract. The trainer hashes exact
runtime input/parent contracts separately when allocating its run identity.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any


RECIPE_KEY_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,99}\Z")
RECIPE_SCHEMA_VERSION = 2
FORBIDDEN_RECIPE_FIELDS = frozenset(
    {
        "global_seed",
        "master_seed",
        "seed",
        "run_name",
        "config_id",
        "attempt_id",
        "output_dir",
        "run_id",
        "model_contract",
    }
)


def _json_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def scientific_recipe_payload(
    recipe: dict[str, Any], model_contract: dict[str, Any],
) -> dict[str, Any]:
    """Exclude physical artifact identifiers and recipe aliases from fingerprint.

    Behavior-sensitive representation relation maps remain included. The
    source/role/graph/embedding contents are bound separately by a verified
    semantic receipt, not by producer schema/version or file SHA.
    """
    non_scientific = {
        "recipe_key", "schema_version", "artifact_contract",
        "data_artifact_contract", "training_policy_contract",
        "dag",  # Routing metadata: physical parent SHA is bound separately.
    }
    model = {k: v for k, v in model_contract.items()
             if k not in {"name", "schema_version"}}
    representation = model.get("representation_schema")
    if isinstance(representation, dict):
        model["representation_schema"] = {
            k: v for k, v in representation.items() if k != "name"
        }
    scientific = {k: v for k, v in recipe.items() if k not in non_scientific}
    # Execution-bound S3 identities never belong in a canonical recipe.
    # They are injected only after resolving the selected seeded parent.
    sequential = scientific.get("sequential_ssl")
    if isinstance(sequential, dict):
        scientific["sequential_ssl"] = {
            k: v for k, v in sequential.items()
            if k not in {
                "source_run_identity_sha256",
                "source_ssl_role_identity_sha256",
                "target_ssl_role_identity_sha256",
            }
        }
    return {**scientific, "model_contract": model}


def resolve_seeded_training_recipe(
    *,
    recipe_path: Path,
    model_contract_path: Path,
    seed: int,
) -> dict[str, Any]:
    if type(seed) is not int or seed < 0:
        raise ValueError("execution seed must be a nonnegative integer")
    recipe = _json_object(recipe_path)
    if recipe.get("schema_version") != RECIPE_SCHEMA_VERSION:
        raise ValueError("training recipe schema_version must be 2")
    forbidden = FORBIDDEN_RECIPE_FIELDS & recipe.keys()
    if forbidden:
        raise ValueError(f"execution-only fields forbidden in recipe: {sorted(forbidden)}")
    sequential = recipe.get("sequential_ssl")
    execution_fields = {
        "source_run_identity_sha256",
        "source_ssl_role_identity_sha256",
        "target_ssl_role_identity_sha256",
    }
    if isinstance(sequential, dict) and execution_fields & sequential.keys():
        raise ValueError("execution-only S3 identities forbidden in seed-free recipe")
    key = recipe.get("recipe_key")
    if not isinstance(key, str) or not RECIPE_KEY_PATTERN.fullmatch(key):
        raise ValueError("recipe_key must be a safe nonempty canonical identifier")
    model_contract = _json_object(model_contract_path)
    # DAG routing belongs to the orchestration validator, not to the model
    # config or scientific fingerprint. Keep existing scientific identities.
    resolved_recipe = {
        **{k: v for k, v in recipe.items() if k != "dag"},
        "model_contract": model_contract,
    }
    fingerprint = hashlib.sha256(
        json.dumps(
            scientific_recipe_payload(recipe, model_contract),
            sort_keys=True, separators=(",", ":"), allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()
    return {
        **resolved_recipe,
        "recipe_fingerprint_sha256": fingerprint,
        "config_id": key,
        "global_seed": seed,
        "run_name": f"{key}_seed{seed}",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--recipe", type=Path, required=True)
    parser.add_argument("--model-contract", type=Path, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--expected-recipe-key", required=True)
    args = parser.parse_args()
    config = resolve_seeded_training_recipe(
        recipe_path=args.recipe,
        model_contract_path=args.model_contract,
        seed=args.seed,
    )
    if config["recipe_key"] != args.expected_recipe_key:
        raise ValueError("EXPERIMENT and training recipe key mismatch")
    print(config["recipe_fingerprint_sha256"])


if __name__ == "__main__":
    main()
