"""Tests for the canonical E11 serialization.

The tests target the properties that matter for signed key packages:

* unique, unambiguous encoding of every field boundary and value type;
* deterministic output independent of mapping insertion order;
* strict rejection of malformed, non-canonical and truncated input;
* domain separation.
"""

import struct

import pytest

from qpriv_zta.canonical import (
    FORMAT_VERSION,
    MAGIC,
    MAX_FIELDS,
    MAX_VALUE_BYTES,
    TYPE_BOOL,
    TYPE_BYTES,
    TYPE_TEXT,
    TYPE_UINT64,
    CanonicalEncodingError,
    decode,
    encode,
)

DOMAIN = "qpriv-zta/e11/test"


def raw_struct(
    domain: str = DOMAIN,
    entries: tuple = (),
    *,
    version: int = FORMAT_VERSION,
    magic: bytes = MAGIC,
    field_count: int | None = None,
) -> bytes:
    """Build a wire structure without encoder-side validation.

    An entry is ``(name, tag, payload)`` or ``(name, tag, payload,
    declared_length)``. This lets the tests construct deliberately malformed
    input that ``encode`` would refuse to produce.
    """

    out = bytearray(magic)
    out += struct.pack(">H", version)
    domain_bytes = domain.encode("ascii")
    out += struct.pack(">H", len(domain_bytes)) + domain_bytes
    count = len(entries) if field_count is None else field_count
    out += struct.pack(">H", count)
    for entry in entries:
        name, tag, payload = entry[0], entry[1], entry[2]
        declared = entry[3] if len(entry) == 4 else len(payload)
        name_bytes = name.encode("ascii")
        out += struct.pack(">H", len(name_bytes)) + name_bytes
        out += bytes((tag,)) + struct.pack(">I", declared) + payload
    return bytes(out)


def test_roundtrip_all_types():
    fields = {
        "bytes_value": b"\x00\x01\xfe\xff",
        "text_value": "hello",
        "uint_value": 42,
        "bool_value": True,
        "empty_bytes": b"",
        "empty_text": "",
        "zero": 0,
        "false": False,
    }
    blob = encode(DOMAIN, fields)
    assert decode(blob, expected_domain=DOMAIN) == fields


def test_encoding_is_deterministic_across_insertion_order():
    fields_a = {"gamma": b"3", "alpha": b"1", "beta": b"2"}
    fields_b = {"beta": b"2", "gamma": b"3", "alpha": b"1"}
    assert encode(DOMAIN, fields_a) == encode(DOMAIN, fields_b)


def test_field_boundary_ambiguity_does_not_collide():
    # Naive concatenation of names and values would make these collide.
    left = encode(DOMAIN, {"a": "bc", "ab": "c"})
    right = encode(DOMAIN, {"a": "b", "ab": "cc"})
    assert left != right

    left = encode(DOMAIN, {"x": "ab", "y": "c"})
    right = encode(DOMAIN, {"x": "a", "y": "bc"})
    assert left != right
    assert decode(left)["x"] == "ab"
    assert decode(right)["y"] == "bc"


def test_same_bytes_with_different_types_are_distinct():
    blobs = {
        encode(DOMAIN, {"k": b"1"}),
        encode(DOMAIN, {"k": "1"}),
        encode(DOMAIN, {"k": 1}),
        encode(DOMAIN, {"k": True}),
    }
    assert len(blobs) == 4


def test_empty_values_remain_distinct_by_type():
    assert encode(DOMAIN, {"k": b""}) != encode(DOMAIN, {"k": ""})
    assert encode(DOMAIN, {"k": b""}) != encode(DOMAIN, {"k": 0})
    assert encode(DOMAIN, {"k": 0}) != encode(DOMAIN, {"k": False})


def test_domain_separation():
    fields = {"server_id": "server-a", "key_id": b"\x01\x02"}
    a = encode("qpriv-zta/e11/key-package", fields)
    b = encode("qpriv-zta/e11/other", fields)
    assert a != b
    assert decode(a, expected_domain="qpriv-zta/e11/key-package") == fields
    with pytest.raises(CanonicalEncodingError, match="domain mismatch"):
        decode(a, expected_domain="qpriv-zta/e11/other")


def test_unicode_text_is_not_normalized():
    composed = encode(DOMAIN, {"k": "\u00e9"})       # é
    decomposed = encode(DOMAIN, {"k": "e\u0301"})    # e + combining acute
    assert composed != decomposed
    assert decode(composed)["k"] == "\u00e9"
    assert decode(decomposed)["k"] == "e\u0301"


def test_uint64_boundaries_roundtrip():
    blob = encode(DOMAIN, {"low": 0, "high": 0xFFFF_FFFF_FFFF_FFFF})
    decoded = decode(blob)
    assert decoded["low"] == 0
    assert decoded["high"] == 0xFFFF_FFFF_FFFF_FFFF


def test_empty_structure_roundtrip():
    blob = encode(DOMAIN, {})
    assert decode(blob) == {}


def test_output_starts_with_magic_and_version():
    blob = encode(DOMAIN, {"k": b"v"})
    assert blob.startswith(MAGIC)
    assert struct.unpack(">H", blob[len(MAGIC) : len(MAGIC) + 2])[0] == (
        FORMAT_VERSION
    )


def test_golden_encoding_is_stable():
    # Pinned regression vector: changing the wire format must be a deliberate
    # version bump, not an accident.
    fields = {"a": 1, "b": b"\x00\x01", "c": True, "d": "x"}
    expected = bytes.fromhex(
        "51505249565a54412d453131000001001271707269762d7a74612f6531312f"
        "74657374000400016103000000080000000000000001000162010000000200"
        "01000163040000000101000164020000000178"
    )
    assert encode(DOMAIN, fields) == expected
    assert decode(expected) == fields


@pytest.mark.parametrize(
    "value",
    [-1, 0x1_0000_0000_0000_0000, 1.5, None, [1], bytearray(b"x")],
)
def test_encode_rejects_unsupported_values(value):
    with pytest.raises(CanonicalEncodingError):
        encode(DOMAIN, {"k": value})


@pytest.mark.parametrize("name", ["", "1abc", "bad-name", "caf\u00e9", "a b"])
def test_encode_rejects_invalid_field_names(name):
    with pytest.raises(CanonicalEncodingError):
        encode(DOMAIN, {name: 1})


def test_encode_rejects_non_string_field_name():
    with pytest.raises(CanonicalEncodingError):
        encode(DOMAIN, {1: "x"})


def test_encode_rejects_oversized_value():
    with pytest.raises(CanonicalEncodingError, match="too long"):
        encode(DOMAIN, {"k": b"x" * (MAX_VALUE_BYTES + 1)})


def test_encode_rejects_too_many_fields():
    fields = {f"k{i}": i for i in range(MAX_FIELDS + 1)}
    with pytest.raises(CanonicalEncodingError, match="too many fields"):
        encode(DOMAIN, fields)


def test_decode_rejects_non_bytes_input():
    with pytest.raises(CanonicalEncodingError, match="must be bytes"):
        decode("not-bytes")  # type: ignore[arg-type]


def test_decode_rejects_bad_magic():
    blob = encode(DOMAIN, {"k": 1})
    tampered = b"X" + blob[1:]
    with pytest.raises(CanonicalEncodingError, match="magic"):
        decode(tampered)


def test_decode_rejects_unknown_version():
    blob = raw_struct(entries=(("k", TYPE_UINT64, b"\x00" * 8),), version=2)
    with pytest.raises(CanonicalEncodingError, match="version"):
        decode(blob)


def test_decode_rejects_zero_length_domain():
    blob = raw_struct(domain="", entries=())
    with pytest.raises(CanonicalEncodingError, match="domain length"):
        decode(blob)


def test_decode_rejects_oversized_field_count():
    blob = raw_struct(entries=(), field_count=MAX_FIELDS + 1)
    with pytest.raises(CanonicalEncodingError, match="too many fields"):
        decode(blob)


def test_decode_rejects_duplicate_field_names():
    entries = (
        ("a", TYPE_UINT64, struct.pack(">Q", 1)),
        ("a", TYPE_UINT64, struct.pack(">Q", 2)),
    )
    with pytest.raises(CanonicalEncodingError, match="duplicate"):
        decode(raw_struct(entries=entries))


def test_decode_rejects_non_canonical_field_order():
    entries = (
        ("b", TYPE_UINT64, struct.pack(">Q", 2)),
        ("a", TYPE_UINT64, struct.pack(">Q", 1)),
    )
    with pytest.raises(CanonicalEncodingError, match="canonical order"):
        decode(raw_struct(entries=entries))


def test_decode_rejects_invalid_field_name():
    entries = (("bad-name", TYPE_UINT64, struct.pack(">Q", 1)),)
    with pytest.raises(CanonicalEncodingError, match="invalid field name"):
        decode(raw_struct(entries=entries))


def test_decode_rejects_unknown_type_tag():
    entries = (("k", 0x7F, b""),)
    with pytest.raises(CanonicalEncodingError, match="unknown type tag"):
        decode(raw_struct(entries=entries))


def test_decode_rejects_wrong_length_uint():
    entries = (("k", TYPE_UINT64, b"\x00\x01"),)
    with pytest.raises(CanonicalEncodingError, match="uint64"):
        decode(raw_struct(entries=entries))


def test_decode_rejects_invalid_bool_payload():
    entries = (("k", TYPE_BOOL, b"\x02"),)
    with pytest.raises(CanonicalEncodingError, match="bool"):
        decode(raw_struct(entries=entries))


def test_decode_rejects_invalid_utf8_text():
    entries = (("k", TYPE_TEXT, b"\xff\xfe"),)
    with pytest.raises(CanonicalEncodingError, match="UTF-8"):
        decode(raw_struct(entries=entries))


def test_decode_rejects_declared_value_length_above_limit():
    entries = (("k", TYPE_BYTES, b"", MAX_VALUE_BYTES + 1),)
    with pytest.raises(CanonicalEncodingError, match="too long"):
        decode(raw_struct(entries=entries))


def test_decode_rejects_trailing_bytes():
    blob = encode(DOMAIN, {"k": 1})
    with pytest.raises(CanonicalEncodingError, match="trailing"):
        decode(blob + b"\x00")


def test_decode_rejects_every_truncated_prefix():
    blob = encode(
        DOMAIN,
        {"server_id": "server-a", "nonce": b"\xaa" * 32, "epoch": 1},
    )
    for cut in range(len(blob)):
        with pytest.raises(CanonicalEncodingError):
            decode(blob[:cut])
