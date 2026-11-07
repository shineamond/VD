from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence


IMPLEMENTATION = {"name": "codebert_sequence", "version": 3}

REQUIRED_ENCODER_KEYS = {
    "framework",
    "tokenizer_class",
    "model_class",
    "hidden_size",
    "max_length",
    "max_content_tokens",
    "special_token_layout",
    "truncation",
    "padding",
    "pooling",
    "attention_mask",
    "config_is_decoder",
    "precision",
}


@dataclass(frozen=True)
class CodeBERTSequence:
    name: str = "codebert_sequence_v3"

    def validate_encoder_contract(self, encoder: dict[str, Any]) -> None:
        if not isinstance(encoder, dict):
            raise ValueError(f"{self.name}: encoder must be a JSON object")
        missing = sorted(REQUIRED_ENCODER_KEYS - set(encoder))
        if missing:
            raise ValueError(f"{self.name}: missing encoder keys: {missing}")

        for key in ("hidden_size", "max_length", "max_content_tokens"):
            value = encoder[key]
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{self.name}: {key} must be a positive integer")
        if int(encoder["max_content_tokens"]) + 2 > int(encoder["max_length"]):
            raise ValueError(
                f"{self.name}: max_content_tokens leaves no room for BOS/EOS"
            )

        supported = {
            "framework": "transformers_roberta",
            "tokenizer_class": "RobertaTokenizerFast",
            "model_class": "RobertaModel",
            "special_token_layout": "cls_content_sep",
            "truncation": "right_keep_prefix",
            "padding": "fixed_right_to_max_length",
            "pooling": "cls_first_hidden_state",
            "attention_mask": "standard_2d_nonpadding",
            "config_is_decoder": False,
        }
        for key, expected in supported.items():
            if encoder.get(key) != expected:
                raise ValueError(
                    f"{self.name}: unsupported {key}: "
                    f"expected={expected!r} actual={encoder.get(key)!r}"
                )
        if encoder["precision"] not in {"fp32", "bf16"}:
            raise ValueError(f"{self.name}: unsupported precision")

    def load_model_components(
        self,
        *,
        transformers: Any,
        model_dir: Path,
        encoder: dict[str, Any],
        training: bool,
    ) -> dict[str, Any]:
        self.validate_encoder_contract(encoder)
        RobertaConfig = transformers.RobertaConfig
        RobertaModel = transformers.RobertaModel
        RobertaTokenizerFast = transformers.RobertaTokenizerFast

        tokenizer = RobertaTokenizerFast.from_pretrained(
            model_dir,
            local_files_only=True,
        )
        if not bool(getattr(tokenizer, "is_fast", False)):
            raise ValueError("CodeBERT contract requires a fast tokenizer")
        if tokenizer.padding_side != "right" or tokenizer.truncation_side != "right":
            raise ValueError("CodeBERT tokenizer must right-pad and right-truncate")

        model_config = RobertaConfig.from_pretrained(
            model_dir,
            local_files_only=True,
        )
        if int(model_config.hidden_size) != int(encoder["hidden_size"]):
            raise ValueError("local CodeBERT hidden size violates config")
        if int(model_config.max_position_embeddings) < int(encoder["max_length"]) + 2:
            raise ValueError("local CodeBERT positional capacity is too small")
        if bool(getattr(model_config, "is_decoder", False)) != bool(
            encoder["config_is_decoder"]
        ):
            raise ValueError("local CodeBERT decoder mode violates config")
        for token_name in ("pad_token_id", "bos_token_id", "eos_token_id"):
            tokenizer_id = getattr(tokenizer, token_name)
            model_id = getattr(model_config, token_name)
            if tokenizer_id is None or model_id is None or int(tokenizer_id) != int(model_id):
                raise ValueError(f"CodeBERT tokenizer/model {token_name} mismatch")
        if int(tokenizer.vocab_size) != int(model_config.vocab_size):
            raise ValueError("CodeBERT tokenizer/model base vocabulary mismatch")
        if len(tokenizer) != int(model_config.vocab_size):
            raise ValueError("CodeBERT config does not permit added runtime tokens")

        model = RobertaModel.from_pretrained(
            model_dir,
            config=model_config,
            local_files_only=True,
            add_pooling_layer=False,
        )
        model.train(training)
        return {
            "tokenizer": tokenizer,
            "model": model,
            "model_config": model_config,
            "adapter_state": {},
        }

    @staticmethod
    def normalize_code(code: str) -> str:
        # Match CodeXGLUE Defect Detection preprocessing without mutating source data.
        return " ".join(code.split())

    def tokenize(
        self,
        *,
        tokenizer: Any,
        code: str,
        encoder: dict[str, Any],
    ) -> tuple[list[int], dict[str, int | bool]]:
        max_length = int(encoder["max_length"])
        code = self.normalize_code(code)
        if bool(getattr(tokenizer, "is_fast", False)):
            encoded = tokenizer(
                code,
                add_special_tokens=False,
                truncation=False,
                padding=False,
                return_attention_mask=False,
                return_token_type_ids=False,
                verbose=False,
            )
            content_ids = [int(value) for value in encoded["input_ids"]]
        else:
            tokens = tokenizer.tokenize(code)
            content_ids = [
                int(value) for value in tokenizer.convert_tokens_to_ids(tokens)
            ]
        original_count = len(content_ids)
        kept = content_ids[: int(encoder["max_content_tokens"])]
        token_ids = [
            int(tokenizer.bos_token_id),
            *kept,
            int(tokenizer.eos_token_id),
        ]
        if len(token_ids) > max_length:
            raise RuntimeError("CodeBERT token builder exceeded max_length")
        return token_ids, {
            "original_content_tokens": original_count,
            "kept_content_tokens": len(kept),
            "sequence_tokens": len(token_ids),
            "truncated": original_count > len(kept),
        }

    def build_batch(
        self,
        *,
        torch: Any,
        runtime: dict[str, Any],
        token_rows: Sequence[Sequence[int]],
        max_length: int,
    ) -> dict[str, Any]:
        if max_length <= 0 or max_length > int(runtime["model_config"].max_position_embeddings):
            raise ValueError("invalid CodeBERT batch sequence length")
        try:
            input_ids = torch.as_tensor(token_rows, dtype=torch.long)
            if input_ids.ndim != 2:
                raise ValueError
        except (TypeError, ValueError):
            pad_id = int(runtime["model_config"].pad_token_id)
            input_ids = torch.full(
                (len(token_rows), max_length),
                pad_id,
                dtype=torch.long,
            )
            for row_index, token_ids in enumerate(token_rows):
                if len(token_ids) > max_length:
                    raise ValueError("token row exceeds batch max_length")
                input_ids[row_index, : len(token_ids)] = torch.as_tensor(
                    token_ids,
                    dtype=torch.long,
                )
        if int(input_ids.shape[1]) != int(max_length):
            raise ValueError("rectangular CodeBERT token batch length mismatch")

        device = runtime["device"]
        if device == "cuda":
            input_ids = input_ids.to("cuda:0", non_blocking=False)
        elif device != "cpu":
            raise ValueError("device must be cpu or cuda")
        attention_mask = input_ids.ne(int(runtime["model_config"].pad_token_id))
        return {"input_ids": input_ids, "attention_mask": attention_mask}

    def forward_pooled(
        self,
        *,
        runtime: dict[str, Any],
        batch: dict[str, Any],
    ) -> Any:
        hidden = runtime["model"](
            input_ids=batch["input_ids"],
            attention_mask=batch["attention_mask"],
        ).last_hidden_state
        if hidden.ndim != 3 or hidden.shape[-1] != int(runtime["model_config"].hidden_size):
            raise ValueError("unexpected CodeBERT hidden-state shape")
        return hidden[:, 0, :]


ADAPTER = CodeBERTSequence()
