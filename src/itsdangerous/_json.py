from __future__ import annotations

import json as _json
import typing as t


def canonicalize_json(payload: str | bytes | bytearray | memoryview) -> bytes:
    """Normalize a JSON payload to a stable byte representation.

    The payload is decoded, parsed, and dumped again with sorted keys,
    compact separators, and UTF-8 text. If the payload is not valid
    JSON, it is returned as bytes unchanged. This allows serializers
    that use other formats to continue to work.
    """
    if isinstance(payload, str):
        text = payload
        data = payload.encode("utf-8")
    else:
        data = bytes(payload)

        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return data

    try:
        value = _json.loads(text)
    except (TypeError, ValueError):
        return data

    try:
        return _json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except UnicodeEncodeError:
        return _json.dumps(
            value,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")


class _CompactJSON:
    """Wrapper around json module that strips whitespace."""

    @staticmethod
    def loads(payload: str | bytes) -> t.Any:
        return _json.loads(payload)

    @staticmethod
    def dumps(obj: t.Any, **kwargs: t.Any) -> str:
        kwargs.setdefault("ensure_ascii", False)
        kwargs.setdefault("separators", (",", ":"))
        kwargs.setdefault("sort_keys", True)
        return _json.dumps(obj, **kwargs)
