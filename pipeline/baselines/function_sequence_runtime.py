from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

from pipeline import experiment_identity
from pipeline import model_identity
from pipeline import runtime_identity
from pipeline.baselines.function_sequence_adapter_contract import (
    resolve_encoder_adapter,
    validate_encoder_contract,
)


IMPLEMENTATION = {"name": "function_sequence_runtime", "version": 3}


def runtime_versions() -> dict[str, str]:
    import numpy
    import scipy
    import sklearn
    import torch
    import transformers

    return {
        "python_major_minor": f"{sys.version_info.major}.{sys.version_info.minor}",
        "numpy": numpy.__version__,
        "scipy": scipy.__version__,
        "scikit_learn": sklearn.__version__,
        "torch": runtime_identity.base_package_version(torch.__version__),
        "transformers": transformers.__version__,
    }


def validate_runtime_capabilities(config: dict[str, Any]) -> dict[str, str]:
    """Check required runtime capabilities without enforcing exact package versions."""

    import torch
    import transformers

    encoder = config["encoder"]
    validate_encoder_contract(encoder)

    required_torch = (
        "manual_seed",
        "use_deterministic_algorithms",
        "inference_mode",
        "nn",
        "optim",
    )
    missing_torch = [name for name in required_torch if not hasattr(torch, name)]
    if missing_torch:
        raise RuntimeError(
            f"torch runtime lacks required capabilities: {missing_torch}"
        )

    if not hasattr(transformers, "AutoConfig"):
        raise RuntimeError("transformers runtime lacks AutoConfig")

    precision = str(encoder.get("precision", "fp32"))
    if precision not in {"fp32", "bf16"}:
        raise ValueError(f"unsupported encoder precision: {precision}")
    if precision == "bf16" and not hasattr(torch, "autocast"):
        raise RuntimeError("bf16 requires torch.autocast")

    # Import metric dependencies now so failures happen before a long training run.
    versions = runtime_versions()
    return versions


def load_encoder_runtime(
    *,
    config: dict[str, Any],
    model_dir: Path,
    device: str,
    threads: int,
    training: bool = False,
) -> dict[str, Any]:
    if threads <= 0:
        raise ValueError("threads must be positive")
    if device not in {"cpu", "cuda"}:
        raise ValueError("device must be cpu or cuda")

    import torch
    import transformers

    validate_runtime_capabilities(config)
    encoder = config["encoder"]
    adapter = resolve_encoder_adapter(encoder)

    if device == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA device requested but torch.cuda.is_available() is false")

    torch.set_num_threads(threads)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        if int(torch.get_num_interop_threads()) != 1:
            raise

    torch.use_deterministic_algorithms(True)
    if device == "cuda":
        os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
        torch.backends.cudnn.benchmark = False
        torch.backends.cudnn.deterministic = True
    if hasattr(torch, "set_float32_matmul_precision"):
        torch.set_float32_matmul_precision("highest")

    precision = str(encoder.get("precision", "fp32"))
    if (
        precision == "bf16"
        and device == "cuda"
        and not torch.cuda.is_bf16_supported()
    ):
        raise RuntimeError("configured bf16 but CUDA device does not support BF16")

    components = adapter.load_model_components(
        transformers=transformers,
        model_dir=model_dir,
        encoder=encoder,
        training=training,
    )
    model = components["model"]
    model.to("cuda:0" if device == "cuda" else "cpu")

    tree = model_identity.model_tree(model_dir)
    return {
        "torch": torch,
        "transformers_version": transformers.__version__,
        "adapter": adapter,
        "adapter_name": adapter.name,
        "tokenizer": components["tokenizer"],
        "model": model,
        "model_config": components["model_config"],
        "adapter_state": components.get("adapter_state", {}),
        "device": device,
        "runtime_device": runtime_identity.runtime_device_identity(torch, device),
        "model_tree": tree,
        "model_tree_sha256": experiment_identity.sha256_json(tree),
        "threads": threads,
        "training": bool(training),
        "precision": precision,
        "runtime_versions": runtime_versions(),
    }


def release_encoder_runtime(runtime: dict[str, Any]) -> None:
    torch = runtime["torch"]
    model = runtime.pop("model", None)
    if model is not None:
        model.to("cpu")
        del model
    if runtime.get("device") == "cuda":
        torch.cuda.empty_cache()
