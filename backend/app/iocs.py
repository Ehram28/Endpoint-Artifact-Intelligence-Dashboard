"""Indicator of compromise (IOC) handling: types, import, matching.

IOCs are scoped to a case. Supported types: ``sha1``, ``md5``, ``ip``,
``domain`` and ``filename``. Matching runs against the normalised
artifact record — Amcache SHA1s (any hash-shaped detail value), browser
domains / URL hosts, event-log source IPs (any IP-shaped detail value),
and file names / paths appearing in details or the title.

A match is stored in the ``artifact_ioc_matches`` table and surfaces as
a distinct flag reason (``IOC match: ...``) computed at read time, so
deleting an IOC cleanly un-flags artifacts that were only flagged by
that match.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from urllib.parse import urlparse

IOC_TYPES = ("sha1", "md5", "ip", "domain", "filename")

_SHA1_RE = re.compile(r"^[0-9a-f]{40}$")
_MD5_RE = re.compile(r"^[0-9a-f]{32}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$"
)
_IPV4_IN_TEXT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HEX_IN_TEXT_RE = re.compile(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b")


class IocError(ValueError):
    """Raised for invalid IOC values or unparseable import content."""


def detect_ioc_type(value: str) -> str:
    """Best-effort type detection for a raw indicator value."""
    candidate = value.strip().strip("\"'")
    lowered = candidate.lower()
    if _SHA1_RE.match(lowered):
        return "sha1"
    if _MD5_RE.match(lowered):
        return "md5"
    try:
        ipaddress.ip_address(candidate)
        return "ip"
    except ValueError:
        pass
    # URLs reduce to their host for domain indicators.
    host = _url_host(candidate)
    if host and _DOMAIN_RE.match(host):
        return "domain"
    if _DOMAIN_RE.match(lowered):
        return "domain"
    return "filename"


def _url_host(value: str) -> str | None:
    if "://" not in value:
        return None
    host = urlparse(value).hostname
    return host.lower() if host else None


def normalise_ioc(ioc_type: str, value: str) -> str:
    """Canonical form used for storage, dedupe and matching."""
    if ioc_type not in IOC_TYPES:
        raise IocError(
            f"Unknown IOC type '{ioc_type}' (expected one of {', '.join(IOC_TYPES)})"
        )
    candidate = value.strip().strip("\"'")
    if not candidate:
        raise IocError("IOC value must not be empty")
    if ioc_type in ("sha1", "md5"):
        lowered = candidate.lower()
        # Amcache FileId style: "0000" + sha1.
        if ioc_type == "sha1" and lowered.startswith("0000") and len(lowered) == 44:
            lowered = lowered[4:]
        pattern = _SHA1_RE if ioc_type == "sha1" else _MD5_RE
        if not pattern.match(lowered):
            raise IocError(f"'{value}' is not a valid {ioc_type.upper()} hash")
        return lowered
    if ioc_type == "ip":
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError as exc:
            raise IocError(f"'{value}' is not a valid IP address") from exc
    if ioc_type == "domain":
        host = _url_host(candidate) or candidate.lower().rstrip(".")
        if not _DOMAIN_RE.match(host):
            raise IocError(f"'{value}' is not a valid domain")
        return host
    # filename: keep as given (path or bare name), compared case-insensitively
    return candidate


def parse_ioc_import(content: str) -> list[dict]:
    """Parse IOC import content: JSON, CSV, or one-per-line text.

    Returns a list of ``{type, value, label}`` dicts (type may be None
    for auto-detection). Raises IocError when nothing parseable is found.
    """
    text = content.strip()
    if not text:
        raise IocError("Import content is empty")

    if text[0] in "[{":
        return _parse_json_import(text)

    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if not lines:
        raise IocError("Import content has no indicator lines")

    # CSV when the first line looks like a header or rows contain commas
    # with a recognised type in some column.
    if "," in lines[0]:
        parsed = _parse_csv_import(lines)
        if parsed is not None:
            return parsed

    entries = []
    for line in lines:
        # Allow "value  # comment" / "value,label" plain-text rows.
        value, _, label = line.partition("#")
        entries.append(
            {"type": None, "value": value.strip(), "label": label.strip()}
        )
    return [e for e in entries if e["value"]]


def _parse_json_import(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IocError(f"Invalid JSON import: {exc}") from exc
    if isinstance(data, dict):
        data = data.get("iocs") or data.get("indicators") or [data]
    if not isinstance(data, list):
        raise IocError("JSON import must be a list of indicators")
    entries = []
    for item in data:
        if isinstance(item, str):
            entries.append({"type": None, "value": item, "label": ""})
        elif isinstance(item, dict):
            value = item.get("value") or item.get("indicator") or item.get("ioc")
            if not value:
                continue
            entries.append(
                {
                    "type": item.get("type") or item.get("ioc_type"),
                    "value": str(value),
                    "label": str(item.get("label") or item.get("description") or ""),
                }
            )
    if not entries:
        raise IocError("JSON import contained no indicators")
    return entries


def _parse_csv_import(lines: list[str]) -> list[dict] | None:
    reader = csv.reader(io.StringIO("\n".join(lines)))
    rows = [row for row in reader if any(cell.strip() for cell in row)]
    if not rows:
        return None
    header = [cell.strip().lower() for cell in rows[0]]
    entries: list[dict] = []
    if any(name in header for name in ("value", "indicator", "ioc")):
        value_idx = next(
            i for i, name in enumerate(header) if name in ("value", "indicator", "ioc")
        )
        type_idx = header.index("type") if "type" in header else None
        label_idx = next(
            (i for i, name in enumerate(header) if name in ("label", "description")),
            None,
        )
        for row in rows[1:]:
            if value_idx >= len(row) or not row[value_idx].strip():
                continue
            entries.append(
                {
                    "type": row[type_idx].strip().lower()
                    if type_idx is not None and type_idx < len(row) and row[type_idx].strip()
                    else None,
                    "value": row[value_idx].strip(),
                    "label": row[label_idx].strip()
                    if label_idx is not None and label_idx < len(row)
                    else "",
                }
            )
        return entries or None

    # Headerless CSV: "type,value[,label]" or "value,label" rows.
    for row in rows:
        cells = [cell.strip() for cell in row]
        if cells[0].lower() in IOC_TYPES and len(cells) >= 2:
            entries.append(
                {
                    "type": cells[0].lower(),
                    "value": cells[1],
                    "label": cells[2] if len(cells) > 2 else "",
                }
            )
        elif len(cells) >= 2 and detect_ioc_type(cells[0]) != "filename":
            entries.append({"type": None, "value": cells[0], "label": cells[1]})
        else:
            return None  # not recognisably CSV — fall back to plain text
    return entries or None


# ----------------------------------------------------------------------
# Matching
# ----------------------------------------------------------------------

def _iter_strings(value) -> list[str]:
    """All string values inside a details structure, recursively."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for item in value.values():
            out.extend(_iter_strings(item))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out.extend(_iter_strings(item))
        return out
    return []


def extract_indicators(record) -> dict[str, set[str]]:
    """Candidate indicator values present in one artifact record."""
    strings = _iter_strings(record.details)
    found: dict[str, set[str]] = {t: set() for t in IOC_TYPES}

    for text in strings:
        lowered = text.strip().lower()
        if _SHA1_RE.match(lowered):
            found["sha1"].add(lowered)
        elif lowered.startswith("0000") and _SHA1_RE.match(lowered[4:]):
            found["sha1"].add(lowered[4:])
        elif _MD5_RE.match(lowered):
            found["md5"].add(lowered)
        # IPs embedded in longer strings (titles, commands, URLs).
        for candidate in _IPV4_IN_TEXT_RE.findall(text):
            try:
                found["ip"].add(str(ipaddress.ip_address(candidate)))
            except ValueError:
                continue
        host = _url_host(text)
        if host:
            found["domain"].add(host)

    domain = record.details.get("domain")
    if isinstance(domain, str) and domain:
        found["domain"].add(domain.lower())

    # File names: basenames of path-like detail values, plus the full
    # normalised paths for path-style filename IOCs.
    for text in strings:
        if "\\" in text or "/" in text:
            normalised = text.replace("/", "\\").lower()
            found["filename"].add(normalised)
            found["filename"].add(normalised.rsplit("\\", 1)[-1])
    return found


def ioc_matches_record(ioc_type: str, value_norm: str, record, extracted=None) -> bool:
    """True when one IOC matches one artifact record."""
    extracted = extracted if extracted is not None else extract_indicators(record)
    if ioc_type == "domain":
        return any(
            host == value_norm or host.endswith(f".{value_norm}")
            for host in extracted["domain"]
        )
    if ioc_type == "filename":
        needle = value_norm.replace("/", "\\").lower()
        if needle in extracted["filename"]:
            return True
        # Path-style IOC matches any artifact path ending with it.
        if "\\" in needle and any(
            path.endswith(needle) for path in extracted["filename"]
        ):
            return True
        # Bare filename mentioned in the title (e.g. Prefetch titles).
        return "\\" not in needle and needle in record.title.lower()
    return value_norm in extracted[ioc_type]


def ioc_flag_reason(ioc: dict) -> str:
    """Distinct flag reason shown for an IOC match."""
    label = f" — {ioc['label']}" if ioc.get("label") else ""
    return f"IOC match: {ioc['type']} '{ioc['value']}'{label}"
