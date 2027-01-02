"""Validate Vault response envelopes and classify sanitized response errors."""

RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})


def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key in Vault response.")
        result[key] = value
    return result


def successful_section(body: object, section: str) -> dict[str, object] | None:
    if isinstance(body, dict) and body.get("errors", []) == []:
        data = body.get(section)
        if isinstance(data, dict):
            return data
    return None


def retryable_failure(
    status: int | None,
    transport_retryable: bool,
    *,
    detail_statuses: frozenset[int] = frozenset({200}),
) -> bool:
    # Once a response is known to be a rejection, a cleanup error cannot
    # replace the provider status. Responses whose body carries the outcome
    # still depend on successful read/disposal (including batch 400/500).
    if status is not None and status not in detail_statuses:
        return status in RETRYABLE_STATUSES
    return transport_retryable
