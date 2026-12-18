"""Shared release allowlist for the API and standalone APT workers."""
from __future__ import annotations

APT_POLICY = "apt-platform-v2"
RELEASES = {
    ("debian", "10"): "buster",
    ("debian", "11"): "bullseye",
    ("debian", "12"): "bookworm",
    ("debian", "13"): "trixie",
    ("ubuntu", "22.04"): "jammy",
    ("ubuntu", "24.04"): "noble",
}


def apt_platform(os_id: str, version: str, codename: str, architecture: str) -> dict[str, str]:
    """Normalize explicit os-release data. Never infer support from ID_LIKE."""
    distro = str(os_id or "").strip().lower()
    version = str(version or "").strip()
    name = str(codename or "").strip().lower()
    expected = RELEASES.get((distro, version))
    if not expected or (name and name != expected):
        raise ValueError("Unsupported APT release or inconsistent OS codename")
    if architecture not in {"amd64", "arm64"}:
        raise ValueError("Native APT execution supports amd64 and arm64 only")
    return {"os_id": distro, "os_version": version, "os_codename": expected,
            "architecture": architecture}
