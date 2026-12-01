#!/usr/bin/env python3
"""Shared rules for system-generated RT attachment records."""

from __future__ import annotations

from typing import Any


IGNORED_ATTACHMENT_MD5S = frozenset({
    "4adaa64111b14cdc04cfe515ac7ce9b7",
    "50a29513223c0678884f6b2fda0bad94",
    "d17d7648674ad441fb86d5ded91a49a3",
})


def is_ignored_attachment_md5(value: Any) -> bool:
    return str(value or "").strip().casefold() in IGNORED_ATTACHMENT_MD5S
