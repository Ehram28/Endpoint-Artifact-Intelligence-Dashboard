"""MITRE ATT&CK mapping for the explainable flag rules.

Every flag rule maps to one ATT&CK technique. When a parser (or the
cross-record burst rule) adds a flag reason, the reason is tagged with
the technique id, e.g. ``"... (possible password guessing) [T1110.001]"``,
so the mapping travels with the stored record and shows up in the API,
exports and PDF report without a separate lookup table.

IOC-match reasons are deliberately *not* tagged: an indicator match is
evidence correlation, not observed attacker behaviour.
"""

from __future__ import annotations

import re
from collections import Counter

# technique id -> (name, tactic)
TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1547.001": (
        "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "Persistence",
    ),
    "T1070.006": ("Indicator Removal: Timestomp", "Defense Evasion"),
    "T1070.004": ("Indicator Removal: File Deletion", "Defense Evasion"),
    "T1052.001": ("Exfiltration Over Physical Medium: Exfiltration Over USB", "Exfiltration"),
    "T1567.002": ("Exfiltration Over Web Service: Exfiltration to Cloud Storage", "Exfiltration"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1036": ("Masquerading", "Defense Evasion"),
}

# Ordered (substring, technique id) rules matched against flag-reason
# text. First match wins, so specific rules come before generic ones.
_REASON_RULES: list[tuple[str, str]] = [
    ("Failed-logon burst", "T1110.001"),
    ("Autostart (Run key)", "T1547.001"),
    ("timestomping", "T1070.006"),
    # Deletion / cleanup
    ("Deleted executable/script", "T1070.004"),
    ("Archive deleted from", "T1070.004"),
    ("Deleted file came from", "T1070.004"),
    ("Deleted executable/script still present", "T1070.004"),
    # Removable-media / USB activity
    ("USB mass-storage device connected", "T1052.001"),
    ("removable media", "T1052.001"),
    ("not the system drive", "T1052.001"),
    # Cloud / file-sharing exfiltration channel
    ("file-sharing/paste site", "T1567.002"),
    # Unsigned / unknown-origin binary
    ("no publisher for this binary", "T1036"),
    # Execution / presence in user-writable staging locations
    ("executed from a suspicious location", "T1204.002"),
    ("execution flag is set", "T1204.002"),
    ("in a suspicious location", "T1204.002"),
    ("opened from a user-writable", "T1204.002"),
    ("Executable/script in RecentDocs", "T1204.002"),
]

_TAG_RE = re.compile(r"\[(T\d{4}(?:\.\d{3})?)\]\s*$")


def technique_for_reason(reason: str) -> str | None:
    """ATT&CK technique id for one flag reason, or None if unmapped."""
    match = _TAG_RE.search(reason)
    if match:
        return match.group(1)
    if reason.startswith("IOC match:"):
        return None
    for substring, technique_id in _REASON_RULES:
        if substring in reason:
            return technique_id
    return None


def tag_reason(reason: str) -> str:
    """Append the ``[Txxxx]`` technique tag to a flag reason (idempotent)."""
    if _TAG_RE.search(reason):
        return reason
    technique_id = technique_for_reason(reason)
    if technique_id is None:
        return reason
    return f"{reason} [{technique_id}]"


def techniques_for_reasons(reasons: list[str]) -> list[dict]:
    """Distinct techniques for a record's reasons, in first-seen order."""
    seen: list[str] = []
    for reason in reasons:
        technique_id = technique_for_reason(reason)
        if technique_id and technique_id not in seen:
            seen.append(technique_id)
    return [
        {
            "id": technique_id,
            "name": TECHNIQUES.get(technique_id, (technique_id, ""))[0],
            "tactic": TECHNIQUES.get(technique_id, ("", ""))[1],
        }
        for technique_id in seen
    ]


def summarise_techniques(records) -> list[dict]:
    """Techniques observed across records, with artifact counts.

    Counted per artifact (an artifact with two reasons mapping to the
    same technique counts once), sorted by count desc then id.
    """
    counts: Counter[str] = Counter()
    for record in records:
        for technique in techniques_for_reasons(record.flag_reasons):
            counts[technique["id"]] += 1
    summary = [
        {
            "id": technique_id,
            "name": TECHNIQUES.get(technique_id, (technique_id, ""))[0],
            "tactic": TECHNIQUES.get(technique_id, ("", ""))[1],
            "count": count,
        }
        for technique_id, count in counts.items()
    ]
    summary.sort(key=lambda item: (-item["count"], item["id"]))
    return summary
