from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any, Protocol, Sequence


IMPLEMENTATION = {"name": "function_sequence_adapter_contract", "version": 1}


class SequenceEncoderAdapter(Protocol):
    name: str

    def validate_encoder_contract(self, encoder: dict[str, Any]) -> None: ...

    def load_model_components(
        self,
        *,
        transformers: Any,
        model_dir: Path,
        encoder: dict[str, Any],
        training: bool,
    ) -> dict[str, Any]: ...

    def tokenize(
        self,
        *,
        tokenizer: Any,
        code: str,
        encoder: dict[str, Any],
    ) -> tuple[list[int], dict[str, int | bool]]: ...

    def build_batch(
        self,
        *,
        torch: Any,
        runtime: dict[str, Any],
        token_rows: Sequence[Sequence[int]],
        max_length: int,
    ) -> dict[str, Any]: ...

    def forward_pooled(
        self,
        *,
        runtime: dict[str, Any],
        batch: dict[str, Any],
    ) -> Any: ...


def resolve_encoder_adapter(
    encoder: dict[str, Any],
) -> SequenceEncoderAdapter:
    if not isinstance(encoder, dict):
        raise ValueError("encoder contract missing")

    adapter_name = encoder.get("adapter")
    if not isinstance(adapter_name, str) or not adapter_name:
        raise ValueError("encoder.adapter must be a non-empty string")

    module_name = encoder.get("adapter_module")
    if not isinstance(module_name, str) or not module_name:
        raise ValueError(
            "encoder.adapter_module must be a non-empty module path"
        )

    module = importlib.import_module(module_name)
    adapter = getattr(module, "ADAPTER", None)
    if adapter is None:
        raise ValueError(
            f"{module_name}: external adapter module must expose ADAPTER"
        )
    if str(getattr(adapter, "name", "")) != adapter_name:
        raise ValueError(
            f"{module_name}: ADAPTER.name mismatch "
            f"expected={adapter_name!r} "
            f"actual={getattr(adapter, 'name', None)!r}"
        )
    return adapter


def validate_encoder_contract(encoder: dict[str, Any]) -> None:
    resolve_encoder_adapter(encoder).validate_encoder_contract(encoder)
