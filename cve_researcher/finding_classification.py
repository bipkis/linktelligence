"""Deterministic classification for scanner findings.

Classification describes the kind of observation, not exploitability or remediation
priority. Nuclei metadata is used conservatively: references alone never establish CVEs.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
FINDING_TYPES = frozenset({
    "vulnerability",
    "misconfiguration",
    "exposure",
    "service_detection",
    "threat_detection",
    "informational",
    "unclassified",
})

VULNERABILITY_TAGS = {
    "cve", "vuln", "vulnerability", "rce", "remote-code-execution",
}
THREAT_TAGS = {
    "c2", "malware", "botnet", "rat", "ransomware", "trojan", "backdoor", "implant",
}
MISCONFIGURATION_TAGS = {"misconfig", "misconfiguration"}
EXPOSURE_TAGS = {
    "exposure", "unauth", "unauthenticated", "disclosure", "info-leak", "infoleak",
    "default-login", "weak-password", "weak-credentials", "open-proxy", "anonymous",
    "takeover",
}
SERVICE_DETECTION_TAGS = {
    "detect", "detection", "discovery", "fingerprint", "banner", "service-detection",
    "version-detection",
}


def _values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable) and not isinstance(value, (bytes, bytearray, dict)):
        return [str(item) for item in value if item is not None]
    return [str(value)]


def extract_explicit_cve_ids(
    template_id: str,
    classification: Any = None,
) -> list[str]:
    """Extract CVEs only from the template ID or structured classification metadata.

    Do not scan references: detection templates often link to historical CVEs that
    explain their purpose but do not claim those CVEs are present on the target.
    """
    candidates = [str(template_id or "")]
    if isinstance(classification, dict):
        candidates.extend(_values(classification.get("cve-id")))
        candidates.extend(_values(classification.get("cve_id")))
    elif classification is not None:
        candidates.extend(_values(classification))

    found: set[str] = set()
    for candidate in candidates:
        found.update(match.upper() for match in CVE_RE.findall(candidate))
    return sorted(found)


def classify_nuclei_finding(
    template_id: str,
    tags: Iterable[str] = (),
    severity: str = "unknown",
    cve_ids: Iterable[str] = (),
) -> str:
    """Map Nuclei template metadata to a stable, non-exploitability category."""
    normalized_tags = {
        str(tag).strip().lower().replace("_", "-")
        for tag in tags
        if str(tag).strip()
    }
    template = str(template_id or "").strip().lower()
    normalized_severity = str(severity or "unknown").strip().lower()

    if (
        CVE_RE.fullmatch(template)
        or any(CVE_RE.fullmatch(str(value).strip()) for value in cve_ids)
        or normalized_tags & VULNERABILITY_TAGS
    ):
        return "vulnerability"
    if normalized_tags & THREAT_TAGS:
        return "threat_detection"
    if normalized_tags & MISCONFIGURATION_TAGS:
        return "misconfiguration"
    if normalized_tags & EXPOSURE_TAGS:
        return "exposure"
    if normalized_tags & SERVICE_DETECTION_TAGS or template.endswith(("-detect", "-detection")):
        return "service_detection"
    if normalized_severity == "info":
        return "informational"
    return "unclassified"
