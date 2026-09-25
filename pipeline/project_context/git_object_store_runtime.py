from __future__ import annotations

from pathlib import Path


def object_store_from_key(cache_root: Path, object_store_key: str) -> Path:
    """Resolve a coverage artifact's relative object-store locator safely."""

    key = Path(object_store_key)
    if key.is_absolute() or ".." in key.parts:
        raise ValueError(f"invalid object_store_key: {object_store_key!r}")
    root = cache_root.resolve()
    store = (root / key).resolve()
    try:
        store.relative_to(root)
    except ValueError as exc:
        raise ValueError(
            f"object_store_key escapes cache root: {object_store_key!r}"
        ) from exc
    return store
