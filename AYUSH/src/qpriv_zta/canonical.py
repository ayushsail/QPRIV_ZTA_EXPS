"""Canonical, domain-tagged, unambiguous serialization for E11 structures.

The encoding is deliberately simple and fully specified so that a signature
over the encoding covers every field and field boundary without ambiguity.

Wire format (all integers are unsigned big-endian)::

    magic            13 bytes   b"QPRIVZTA-E11\\x00"
    format version   u16        current value: 1
    domain length    u16
    domain           ASCII      ^[A-Za-z0-9._/-]+$
    field count      u16
    repeated entry, sorted by field-name byte order:
        name length  u16
        name         ASCII      ^[A-Za-z][A-Za-z0-9_]*$
        type tag     u8         1 = bytes, 2 = text, 3 = uint64, 4 = bool
        value length u32
        value        tag-specific payload

Each value is length-prefixed and type-tagged. Field names are length-prefixed
and strictly increasing. These rules remove the field-boundary ambiguity of
naive concatenation (``("ab", "c")`` vs ``("a", "bc")``), separate the same byte
string from its textual/boolean/integer interpretation, and make the encoding
of a given mapping independent of insertion order.

``decode`` enforces canonical form: unknown versions, unknown type tags,
duplicate or unsorted field names, non-canonical integer lengths, invalid UTF-8,
truncated input, oversized values and trailing bytes are all rejected.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Mapping
from typing import Union

MAGIC = b"QPRIVZTA-E11\x00"
FORMAT_VERSION = 1

TYPE_BYTES = 0x01
TYPE_TEXT = 0x02
TYPE_UINT64 = 0x03
TYPE_BOOL = 0x04

MAX_DOMAIN_BYTES = 255
MAX_FIELD_NAME_BYTES = 255
MAX_FIELDS = 256
MAX_VALUE_BYTES = 1_048_576  # 1 MiB, far above any E11 structure (~1.2 KiB)

_DOMAIN_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

FieldValue = Union[bytes, str, int, bool]

_HEADER_BASE_LEN = len(MAGIC) + 2 + 2  # magic + version + domain length


class CanonicalEncodingError(ValueError):
    """Raised when a structure is not valid canonical E11 encoding."""


def _validate_domain(domain: str) -> bytes:
    if not isinstance(domain, str):
        raise CanonicalEncodingError("domain must be a string")
    if not domain:
        raise CanonicalEncodingError("domain must not be empty")
    try:
        encoded = domain.encode("ascii")
    except UnicodeEncodeError as exc:
        raise CanonicalEncodingError("domain must be ASCII") from exc
    if len(encoded) > MAX_DOMAIN_BYTES:
        raise CanonicalEncodingError("domain is too long")
    if not _DOMAIN_RE.fullmatch(domain):
        raise CanonicalEncodingError(
            "domain must match ^[A-Za-z0-9._/-]+$"
        )
    return encoded


def _validate_field_name(name: object) -> bytes:
    if not isinstance(name, str):
        raise CanonicalEncodingError("field names must be strings")
    if not name:
        raise CanonicalEncodingError("field names must not be empty")
    try:
        encoded = name.encode("ascii")
    except UnicodeEncodeError as exc:
        raise CanonicalEncodingError("field names must be ASCII") from exc
    if len(encoded) > MAX_FIELD_NAME_BYTES:
        raise CanonicalEncodingError(f"field name too long: {name!r}")
    if not _FIELD_NAME_RE.fullmatch(name):
        raise CanonicalEncodingError(
            f"invalid field name {name!r}: expected ^[A-Za-z][A-Za-z0-9_]*$"
        )
    return encoded


def _encode_value(name: str, value: object) -> tuple[int, bytes]:
    # bool must be checked before int: bool is a subclass of int in Python.
    if isinstance(value, bool):
        return TYPE_BOOL, b"\x01" if value else b"\x00"
    if isinstance(value, int):
        if value < 0 or value > 0xFFFF_FFFF_FFFF_FFFF:
            raise CanonicalEncodingError(
                f"field {name!r}: uint64 value out of range"
            )
        return TYPE_UINT64, struct.pack(">Q", value)
    if isinstance(value, bytes):
        if len(value) > MAX_VALUE_BYTES:
            raise CanonicalEncodingError(f"field {name!r}: value too long")
        return TYPE_BYTES, bytes(value)
    if isinstance(value, str):
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalEncodingError(
                f"field {name!r}: text is not valid UTF-8"
            ) from exc
        if len(encoded) > MAX_VALUE_BYTES:
            raise CanonicalEncodingError(f"field {name!r}: value too long")
        return TYPE_TEXT, encoded
    if isinstance(value, (bytearray, memoryview)):
        raise CanonicalEncodingError(
            f"field {name!r}: pass bytes, not {type(value).__name__}"
        )
    raise CanonicalEncodingError(
        f"field {name!r}: unsupported value type {type(value).__name__}"
    )


def encode(domain: str, fields: Mapping[str, FieldValue]) -> bytes:
    """Encode ``fields`` canonically under ``domain``.

    The output is deterministic for a given domain and field mapping, and is
    independent of the mapping's insertion order.
    """

    domain_bytes = _validate_domain(domain)
    if not isinstance(fields, Mapping):
        raise CanonicalEncodingError("fields must be a mapping")

    items = list(fields.items())
    if len(items) > MAX_FIELDS:
        raise CanonicalEncodingError("too many fields")

    checked: list[tuple[bytes, int, bytes]] = []
    for name, value in items:
        name_bytes = _validate_field_name(name)
        tag, payload = _encode_value(name, value)
        checked.append((name_bytes, tag, payload))

    checked.sort(key=lambda entry: entry[0])

    out = bytearray(MAGIC)
    out += struct.pack(">H", FORMAT_VERSION)
    out += struct.pack(">H", len(domain_bytes)) + domain_bytes
    out += struct.pack(">H", len(checked))
    for name_bytes, tag, payload in checked:
        out += struct.pack(">H", len(name_bytes)) + name_bytes
        out += bytes((tag,))
        out += struct.pack(">I", len(payload)) + payload
    return bytes(out)


def decode(
    blob: bytes, expected_domain: str | None = None
) -> dict[str, FieldValue]:
    """Decode and strictly validate a canonical E11 structure.

    Raises :class:`CanonicalEncodingError` on any non-canonical, malformed or
    truncated input. If ``expected_domain`` is given, the embedded domain must
    match exactly.
    """

    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise CanonicalEncodingError("blob must be bytes")
    data = bytes(blob)

    if len(data) < _HEADER_BASE_LEN:
        raise CanonicalEncodingError("truncated header")
    if data[: len(MAGIC)] != MAGIC:
        raise CanonicalEncodingError("bad magic")

    pos = len(MAGIC)

    def take(n: int, what: str) -> bytes:
        nonlocal pos
        if n < 0 or pos + n > len(data):
            raise CanonicalEncodingError(f"truncated {what}")
        chunk = data[pos : pos + n]
        pos += n
        return chunk

    def read_u16(what: str) -> int:
        return struct.unpack(">H", take(2, what))[0]

    def read_u32(what: str) -> int:
        return struct.unpack(">I", take(4, what))[0]

    version = read_u16("format version")
    if version != FORMAT_VERSION:
        raise CanonicalEncodingError(
            f"unsupported format version {version}"
        )

    domain_len = read_u16("domain length")
    if domain_len == 0 or domain_len > MAX_DOMAIN_BYTES:
        raise CanonicalEncodingError("invalid domain length")
    domain_raw = take(domain_len, "domain")
    try:
        domain = domain_raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise CanonicalEncodingError("domain is not ASCII") from exc
    if not _DOMAIN_RE.fullmatch(domain):
        raise CanonicalEncodingError("invalid domain syntax")
    if expected_domain is not None and domain != expected_domain:
        raise CanonicalEncodingError(
            f"domain mismatch: expected {expected_domain!r}, got {domain!r}"
        )

    (field_count,) = struct.unpack(">H", take(2, "field count"))
    if field_count > MAX_FIELDS:
        raise CanonicalEncodingError("too many fields")

    result: dict[str, FieldValue] = {}
    previous_name: bytes | None = None

    for _ in range(field_count):
        name_len = read_u16("field-name length")
        if name_len == 0 or name_len > MAX_FIELD_NAME_BYTES:
            raise CanonicalEncodingError("invalid field-name length")
        name_raw = take(name_len, "field name")
        try:
            name = name_raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise CanonicalEncodingError("field name is not ASCII") from exc
        if not _FIELD_NAME_RE.fullmatch(name):
            raise CanonicalEncodingError(
                f"invalid field name {name!r}"
            )

        # Strictly increasing byte order catches both duplicates and
        # non-canonical field ordering.
        if previous_name is not None and name_raw <= previous_name:
            if name_raw == previous_name:
                raise CanonicalEncodingError(f"duplicate field {name!r}")
            raise CanonicalEncodingError("fields are not in canonical order")
        previous_name = name_raw

        tag = take(1, "type tag")[0]
        value_len = read_u32("value length")
        if value_len > MAX_VALUE_BYTES:
            raise CanonicalEncodingError(f"field {name!r}: value too long")
        value_raw = take(value_len, f"value of {name!r}")

        if tag == TYPE_BYTES:
            value: FieldValue = value_raw
        elif tag == TYPE_TEXT:
            try:
                value = value_raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CanonicalEncodingError(
                    f"field {name!r}: invalid UTF-8"
                ) from exc
        elif tag == TYPE_UINT64:
            if value_len != 8:
                raise CanonicalEncodingError(
                    f"field {name!r}: uint64 must be 8 bytes"
                )
            (value,) = struct.unpack(">Q", value_raw)
        elif tag == TYPE_BOOL:
            if value_len != 1 or value_raw not in (b"\x00", b"\x01"):
                raise CanonicalEncodingError(
                    f"field {name!r}: invalid bool encoding"
                )
            value = value_raw == b"\x01"
        else:
            raise CanonicalEncodingError(
                f"field {name!r}: unknown type tag 0x{tag:02x}"
            )

        result[name] = value

    if pos != len(data):
        raise CanonicalEncodingError("trailing bytes after structure")

    return result
