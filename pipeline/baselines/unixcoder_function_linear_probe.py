from __future__ import annotations

from pathlib import Path
from typing import Any

from pipeline.baselines import function_sequence_linear_probe_core as core


IMPLEMENTATION = {"name": "unixcoder_function_linear_probe", "version": 1}


def validate_config(config: dict[str, Any]) -> None:
    core.validate_config(config)
    if config["baseline_id"] != "unixcoder_function_linear_probe_v5":
        raise ValueError("UniXcoder requires baseline_id=unixcoder_function_linear_probe_v5")
    if config["training_policy_contract"] != core.baseline_inputs.POLICY_ARTIFACT:
        raise ValueError("UniXcoder v5 requires shared training policy contract")
    encoder = config["encoder"]
    if encoder.get("adapter") != "unixcoder_encoder_only_v2":
        raise ValueError("unexpected UniXcoder adapter")
    if (
        encoder.get("adapter_module")
        != "pipeline.baselines.adapters.unixcoder_encoder_only"
    ):
        raise ValueError("unexpected UniXcoder adapter module")


def train_and_validate(**kwargs: Any) -> dict[str, Any]:
    return core.train_and_validate(
        **kwargs,
        baseline_source=Path(__file__).resolve(),
        baseline_implementation=IMPLEMENTATION,
        config_validator=validate_config,
    )


def export_test_scores(**kwargs: Any) -> dict[str, Any]:
    return core.export_test_scores(
        **kwargs,
        baseline_source=Path(__file__).resolve(),
        baseline_implementation=IMPLEMENTATION,
        config_validator=validate_config,
    )


def main() -> None:
    core.main(
        baseline_source=Path(__file__).resolve(),
        baseline_implementation=IMPLEMENTATION,
        config_validator=validate_config,
    )


if __name__ == "__main__":
    main()
