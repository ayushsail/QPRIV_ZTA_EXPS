"""Identifier syntax shared by the trust store and protocol messages."""

from __future__ import annotations

import re

SERVER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RESOURCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")


def is_valid_server_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(SERVER_ID_RE.fullmatch(value))
    )


def is_valid_resource(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(RESOURCE_RE.fullmatch(value))
    )
