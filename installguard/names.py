"""Package-name and version rules: PEP 503 names, exact PEP 440 versions."""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

# PEP 508 project name.
_NAME_RE = re.compile(r"^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$", re.IGNORECASE)
_SPECIFIER_CHARS = set("<>=!~,*; ")


def normalize_name(name: str) -> str:
    """Return the PEP 503 normalised form of a package name, or raise ValueError."""
    name = (name or "").strip()
    if not _NAME_RE.match(name):
        raise ValueError(f"invalid package name {name!r}")
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_exact_version(raw: str) -> str:
    """Accept one exact version ("2.19.1" or "==2.19.1"); reject ranges like ">=2.0"."""
    value = (raw or "").strip()
    if value.startswith("==="):
        raise ValueError(f"arbitrary equality is not supported: {raw!r}")
    if value.startswith("=="):
        value = value[2:].strip()
    if not value:
        raise ValueError("missing version")
    if _SPECIFIER_CHARS & set(value):
        raise ValueError(f"not an exact == version: {raw!r}")
    try:
        return str(Version(value))
    except InvalidVersion:
        raise ValueError(f"not a valid PEP 440 version: {raw!r}") from None


def pair_key(package: str, version: str) -> str:
    return f"{package}=={version}"
