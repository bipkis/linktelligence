"""Curated vendor advisory facts used for conservative applicability decisions.

Entries are snapshots, not a live feed. Each rule exposes its source and review
date in the remediation plan; update/review these records as vendor advisories
change. Missing or unmatched metadata always falls back to unknown/manual review.
"""

CURATED_ADVISORIES = {
    "CVE-2026-143211": {
        "kind": "exclusive_architecture_scope",
        "affected_architecture_families": ["x86"],
        "source_name": "Red Hat CVE record",
        "source_urls": [
            "https://access.redhat.com/security/cve/cve-2026-143211",
            "https://git.kernel.org/stable/c/2219a9aef37cbdf8fcb853d7d76c8749fb49658e",
        ],
        "reviewed_at": "2026-12-06",
        "reason": (
            "The vendor advisory describes the affected KVM PTP driver as x86-specific. "
            "This asset reports a non-x86 architecture."
        ),
    },
    "CVE-2026-102267": {
        "kind": "distribution_status",
        "os_id": "debian",
        "os_codenames": ["trixie"],
        "package_names": ["python3-jwt", "pyjwt"],
        "status": "vendor_fix_pending",
        "source_name": "Debian Security Tracker",
        "source_urls": [
            "https://security-tracker.debian.org/tracker/CVE-2026-102267",
        ],
        "reviewed_at": "2026-12-06",
        "upstream_fixed_version": "2.14.0",
        "fixed_version_other_release": "2.14.0-1",
        "reason": (
            "Debian Security Tracker marks pyjwt as vulnerable in Trixie; the "
            "recorded fixed package version is for unstable, not Trixie."
        ),
    },
}
