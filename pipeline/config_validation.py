from __future__ import annotations

from typing import Any, Mapping, Sequence


def require_mapping(
    value: Any,
    name: str,
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    return value


def require_nonempty_string(
    mapping: Mapping[str, Any],
    key: str,
    *,
    prefix: str,
) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{prefix}.{key} must be a non-empty string")
    return value


def require_positive_int(
    mapping: Mapping[str, Any],
    key: str,
    *,
    prefix: str,
) -> int:
    value = mapping.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{prefix}.{key} must be a positive integer")
    return int(value)


def require_positive_number(
    mapping: Mapping[str, Any],
    key: str,
    *,
    prefix: str,
) -> float:
    value = mapping.get(key)
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or float(value) <= 0.0
    ):
        raise ValueError(f"{prefix}.{key} must be a positive number")
    return float(value)


def require_nonnegative_number(
    mapping: Mapping[str, Any],
    key: str,
    *,
    prefix: str,
) -> float:
    value = mapping.get(key)
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or float(value) < 0.0
    ):
        raise ValueError(f"{prefix}.{key} must be a non-negative number")
    return float(value)


def require_fraction(
    mapping: Mapping[str, Any],
    key: str,
    *,
    prefix: str,
    upper_inclusive: bool = False,
) -> float:
    value = mapping.get(key)
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{prefix}.{key} must be numeric")
    numeric = float(value)
    upper_ok = numeric <= 1.0 if upper_inclusive else numeric < 1.0
    if numeric < 0.0 or not upper_ok:
        interval = "[0,1]" if upper_inclusive else "[0,1)"
        raise ValueError(f"{prefix}.{key} must be in {interval}")
    return numeric


def require_unique_ints(
    value: Any,
    name: str,
    *,
    nonempty: bool = True,
) -> list[int]:
    if (
        not isinstance(value, list)
        or (nonempty and not value)
        or any(not isinstance(item, int) or isinstance(item, bool) for item in value)
        or len(set(value)) != len(value)
    ):
        qualifier = "non-empty " if nonempty else ""
        raise ValueError(f"{name} must be a {qualifier}list of unique integers")
    return [int(item) for item in value]


def require_nonempty_strings(
    value: Any,
    name: str,
) -> list[str]:
    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(item, str) and item for item in value)
    ):
        raise ValueError(f"{name} must be a non-empty list of non-empty strings")
    return list(value)


def require_positive_int_sequence(
    value: Any,
    name: str,
    *,
    strictly_increasing: bool = False,
) -> list[int]:
    if (
        not isinstance(value, list)
        or not value
        or any(
            not isinstance(item, int) or isinstance(item, bool) or item <= 0
            for item in value
        )
    ):
        raise ValueError(f"{name} must contain positive integers")
    result = [int(item) for item in value]
    if strictly_increasing and any(
        left >= right for left, right in zip(result, result[1:])
    ):
        raise ValueError(f"{name} must be strictly increasing")
    return result


def require_number_pair_in_unit_interval(
    value: Any,
    name: str,
) -> tuple[float, float]:
    if (
        not isinstance(value, list)
        or len(value) != 2
        or any(
            not isinstance(item, (int, float))
            or isinstance(item, bool)
            or not 0.0 <= float(item) < 1.0
            for item in value
        )
    ):
        raise ValueError(f"{name} must contain two numbers in [0,1)")
    return float(value[0]), float(value[1])


def require_parallel_lengths(
    values: Sequence[Sequence[Any]],
    name: str,
) -> None:
    lengths = {len(value) for value in values}
    if len(lengths) != 1:
        raise ValueError(f"{name} must have matching lengths")
