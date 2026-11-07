from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Sequence

from pipeline import experiment_identity
from pipeline.artifact_io import sha256_file


IMPLEMENTATION = {"name": "pdbert_sequence", "version": 1}

MODEL_FILES = (
    "config.json",
    "merges.txt",
    "pytorch_model.bin",
    "special_tokens_map.json",
    "tokenizer_config.json",
    "vocab.json",
)

REQUIRED_ENCODER_KEYS = {
    "model_tree_sha256",
    "hidden_size",
    "max_length",
    "max_content_tokens",
    "precision",
    "additional_special_tokens",
    "checkpoint_vocab_size",
    "runtime_vocab_size",
    "resize_token_embeddings_mean_resizing",
}



def _model_tree(model_dir: Path) -> list[dict[str, Any]]:
    rows = []
    for name in MODEL_FILES:
        path = model_dir / name
        if not path.is_file():
            raise FileNotFoundError(path)
        rows.append(
            {
                "path": name,
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    rows.sort(key=lambda row: str(row["path"]))
    return rows


def clean_code_space_sub_v1(code: str) -> str:
    """Exact PDBERT SpaceSubCodeCleaner behavior for non-empty function code."""

    if not isinstance(code, str) or not code:
        raise ValueError("PDBERT code must be a non-empty string")
    if code[-1] != "\n":
        code += "\n"
    return re.sub(r" +|\t+", " ", code)


@dataclass(frozen=True)
class PDBERTSequence:
    name: str = "pdbert_sequence_v1"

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

        tree_sha = encoder["model_tree_sha256"]
        if (
            not isinstance(tree_sha, str)
            or len(tree_sha) != 64
            or any(ch not in "0123456789abcdef" for ch in tree_sha)
        ):
            raise ValueError(f"{self.name}: model_tree_sha256 must be lowercase SHA256")

        special_tokens = encoder["additional_special_tokens"]
        if not isinstance(special_tokens, list) or not all(
            isinstance(value, str) and value for value in special_tokens
        ):
            raise ValueError(
                f"{self.name}: additional_special_tokens must be non-empty strings"
            )

        checkpoint_vocab = encoder["checkpoint_vocab_size"]
        runtime_vocab = encoder["runtime_vocab_size"]
        for key, value in (
            ("checkpoint_vocab_size", checkpoint_vocab),
            ("runtime_vocab_size", runtime_vocab),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{self.name}: {key} must be a positive integer")
        if runtime_vocab < checkpoint_vocab:
            raise ValueError(
                f"{self.name}: runtime vocabulary cannot shrink the checkpoint vocabulary"
            )

        if encoder["precision"] not in {"fp32", "bf16"}:
            raise ValueError(f"{self.name}: unsupported precision")
        if not isinstance(
            encoder["resize_token_embeddings_mean_resizing"], bool
        ):
            raise ValueError(
                f"{self.name}: resize_token_embeddings_mean_resizing must be boolean"
            )

    def clean_code(self, code: str) -> str:
        return clean_code_space_sub_v1(code)

    def load_model_components(
        self,
        *,
        transformers: Any,
        model_dir: Path,
        encoder: dict[str, Any],
        training: bool,
    ) -> dict[str, Any]:
        self.validate_encoder_contract(encoder)
        actual_tree_sha = experiment_identity.sha256_json(_model_tree(model_dir))
        expected_tree_sha = str(encoder["model_tree_sha256"])
        if actual_tree_sha != expected_tree_sha:
            raise ValueError(
                "PDBERT released model tree drift: "
                f"{actual_tree_sha} != {expected_tree_sha}"
            )

        RobertaConfig = transformers.RobertaConfig
        RobertaModel = transformers.RobertaModel
        RobertaTokenizerFast = transformers.RobertaTokenizerFast

        tokenizer = RobertaTokenizerFast.from_pretrained(
            model_dir,
            local_files_only=True,
            additional_special_tokens=list(encoder["additional_special_tokens"]),
        )
        if not bool(getattr(tokenizer, "is_fast", False)):
            raise ValueError("PDBERT contract requires the AllenNLP-default fast tokenizer")
        if tokenizer.padding_side != "right" or tokenizer.truncation_side != "right":
            raise ValueError("PDBERT tokenizer must right-pad and right-truncate")
        if int(tokenizer.vocab_size) != int(encoder["checkpoint_vocab_size"]):
            raise ValueError("PDBERT base tokenizer vocabulary drift")
        if len(tokenizer) != int(encoder["runtime_vocab_size"]):
            raise ValueError("PDBERT tokenizer runtime vocabulary drift")
        mlm_id = int(tokenizer.convert_tokens_to_ids("<MLM>"))
        if mlm_id != int(encoder["checkpoint_vocab_size"]):
            raise ValueError("PDBERT <MLM> token ID drift")

        model_config = RobertaConfig.from_pretrained(
            model_dir,
            local_files_only=True,
        )
        expected = (
            int(model_config.hidden_size) == int(encoder["hidden_size"])
            and int(model_config.max_position_embeddings) == 514
            and int(model_config.pad_token_id) == 1
            and int(model_config.bos_token_id) == 0
            and int(model_config.eos_token_id) == 2
            and int(model_config.vocab_size) == int(encoder["checkpoint_vocab_size"])
            and not bool(getattr(model_config, "is_decoder", False))
        )
        if not expected:
            raise ValueError("local PDBERT config violates frozen contract")

        model = RobertaModel.from_pretrained(
            model_dir,
            config=model_config,
            local_files_only=True,
        )
        before = int(model.get_input_embeddings().num_embeddings)
        if before != int(encoder["checkpoint_vocab_size"]):
            raise ValueError("PDBERT checkpoint embedding-row count drift")
        model.resize_token_embeddings(
            int(encoder["runtime_vocab_size"]),
            mean_resizing=bool(encoder["resize_token_embeddings_mean_resizing"]),
        )
        if int(model.get_input_embeddings().num_embeddings) != len(tokenizer):
            raise ValueError("PDBERT tokenizer/model vocabulary mismatch after resize")
        model.train(training)
        return {
            "tokenizer": tokenizer,
            "model": model,
            "model_config": model.config,
            "adapter_state": {
                "mlm_token_id": mlm_id,
                "checkpoint_vocab_size": before,
                "runtime_vocab_size": len(tokenizer),
                "model_tree_sha256": actual_tree_sha,
            },
        }

    def tokenize(
        self,
        *,
        tokenizer: Any,
        code: str,
        encoder: dict[str, Any],
    ) -> tuple[list[int], dict[str, int | bool]]:
        cleaned = self.clean_code(code)
        encoded = tokenizer(
            cleaned,
            add_special_tokens=False,
            truncation=False,
            padding=False,
            return_attention_mask=False,
            return_token_type_ids=False,
            verbose=False,
        )
        content_ids = [int(value) for value in encoded["input_ids"]]
        original_count = len(content_ids)
        kept = content_ids[: int(encoder["max_content_tokens"])]
        token_ids = [
            int(tokenizer.bos_token_id),
            *kept,
            int(tokenizer.eos_token_id),
        ]
        if len(token_ids) > int(encoder["max_length"]):
            raise RuntimeError("PDBERT token builder exceeded max_length")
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
            raise ValueError("invalid PDBERT batch sequence length")
        pad_id = int(runtime["model_config"].pad_token_id)
        input_ids = torch.full(
            (len(token_rows), max_length),
            pad_id,
            dtype=torch.long,
        )
        for row_index, token_ids in enumerate(token_rows):
            if len(token_ids) > max_length:
                raise ValueError("PDBERT token row exceeds batch max_length")
            input_ids[row_index, : len(token_ids)] = torch.as_tensor(
                token_ids, dtype=torch.long
            )
        device = runtime["device"]
        if device == "cuda":
            input_ids = input_ids.to("cuda:0", non_blocking=False)
        elif device != "cpu":
            raise ValueError("device must be cpu or cuda")
        attention_mask = input_ids.ne(pad_id)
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
            raise ValueError("unexpected PDBERT hidden-state shape")
        return hidden[:, 0, :]


ADAPTER = PDBERTSequence()
