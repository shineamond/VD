from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence


IMPLEMENTATION = {"name": "unixcoder_encoder_only", "version": 2}


CONTRACT = {
    "adapter_module": "pipeline.baselines.adapters.unixcoder_encoder_only",
    "framework": "transformers_roberta",
    "repo_id": "microsoft/unixcoder-base-nine",
    "revision": "5f0dc256eb0904af496d427451da5d7f90261676",
    "hidden_size": 768,
    "max_length": 512,
    "max_content_tokens": 508,
    "mode_token": "<encoder-only>",
    "special_token_layout": "cls_mode_sep_content_sep",
    "truncation": "right_keep_prefix",
    "padding": "right_to_max_length",
    "pooling": "mean_all_nonpadding_hidden_states",
    "attention_mask": "outer_product_nonpadding",
    "config_is_decoder": True,
    "precision": "bf16",
}


@dataclass(frozen=True)
class UnixCoderEncoderOnly:
    name: str = "unixcoder_encoder_only_v2"

    def validate_encoder_contract(self, encoder: dict[str, Any]) -> None:
        for key, expected in CONTRACT.items():
            if encoder.get(key) != expected:
                raise ValueError(
                    f"{self.name}: encoder contract mismatch for {key}: "
                    f"expected={expected!r} actual={encoder.get(key)!r}"
                )
        allowed = {"adapter", "adapter_module", *CONTRACT.keys()}
        extras = sorted(set(encoder) - allowed)
        if extras:
            raise ValueError(f"{self.name}: unexpected encoder keys: {extras}")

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
        RobertaTokenizer = transformers.RobertaTokenizer

        tokenizer = RobertaTokenizer.from_pretrained(
            model_dir,
            local_files_only=True,
        )
        model_config = RobertaConfig.from_pretrained(
            model_dir,
            local_files_only=True,
        )
        if (
            int(model_config.hidden_size) != int(encoder["hidden_size"])
            or int(model_config.max_position_embeddings) != 1026
            or int(model_config.pad_token_id) != 1
            or int(model_config.bos_token_id) != 0
            or int(model_config.eos_token_id) != 2
        ):
            raise ValueError("local UniXcoder config violates frozen contract")

        model_config.is_decoder = True
        model = RobertaModel.from_pretrained(
            model_dir,
            config=model_config,
            local_files_only=True,
        )
        if training:
            model.train()
        else:
            model.eval()

        tokenizer.add_tokens(["<mask0>"], special_tokens=True)
        mode_token = str(encoder["mode_token"])
        mode_id = int(tokenizer.convert_tokens_to_ids(mode_token))
        if mode_id == int(tokenizer.unk_token_id):
            raise ValueError(
                f"mode token {mode_token!r} is unknown to the tokenizer"
            )
        return {
            "tokenizer": tokenizer,
            "model": model,
            "model_config": model_config,
            "adapter_state": {"mode_id": mode_id},
        }

    def tokenize(
        self,
        *,
        tokenizer: Any,
        code: str,
        encoder: dict[str, Any],
    ) -> tuple[list[int], dict[str, int | bool]]:
        max_length = int(encoder["max_length"])
        if max_length != 512:
            raise ValueError(f"{self.name} requires max_length=512")
        tokens = tokenizer.tokenize(code)
        original_count = len(tokens)
        kept = tokens[: max_length - 4]
        sequence = [
            tokenizer.cls_token,
            str(encoder["mode_token"]),
            tokenizer.sep_token,
            *kept,
            tokenizer.sep_token,
        ]
        token_ids = [
            int(value) for value in tokenizer.convert_tokens_to_ids(sequence)
        ]
        if len(token_ids) > max_length:
            raise RuntimeError("UniXcoder token builder exceeded max_length")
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
        model_config = runtime["model_config"]
        input_ids = torch.full(
            (len(token_rows), max_length),
            int(model_config.pad_token_id),
            dtype=torch.long,
        )
        for row_index, token_ids in enumerate(token_rows):
            if len(token_ids) > max_length:
                raise ValueError("token row exceeds max_length")
            input_ids[row_index, : len(token_ids)] = torch.tensor(
                token_ids,
                dtype=torch.long,
            )
        device = runtime["device"]
        if device == "cuda":
            input_ids = input_ids.to("cuda:0", non_blocking=False)
        elif device != "cpu":
            raise ValueError("device must be cpu or cuda")

        nonpadding_mask = input_ids.ne(int(model_config.pad_token_id))
        attention_mask = (
            nonpadding_mask.unsqueeze(1) * nonpadding_mask.unsqueeze(2)
        )
        return {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
            "nonpadding_mask": nonpadding_mask,
        }

    @staticmethod
    def pool_hidden(hidden: Any, nonpadding_mask: Any) -> Any:
        denom = nonpadding_mask.sum(-1).unsqueeze(-1)
        if bool((denom <= 0).any()):
            raise RuntimeError("empty UniXcoder sequence encountered")
        return (hidden * nonpadding_mask.unsqueeze(-1)).sum(1) / denom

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
        return self.pool_hidden(hidden, batch["nonpadding_mask"])


ADAPTER = UnixCoderEncoderOnly()
