"""SHA-256 streaming checksum calculation and artifact safety verification."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re

from .models import ArtifactSpec, CheckResult, CheckStatus, Severity

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

UNSAFE_PICKLE_EXTENSIONS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt"}
PREFERRED_SAFE_EXTENSIONS = {".safetensors", ".onnx", ".gguf", ".json"}


def normalize_sha256(digest: str) -> str:
    """Normalize and validate a SHA-256 hex digest string.

    Accepts optional ``sha256:`` prefix and case-insensitive hex characters.
    """
    cleaned = digest.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :].strip()
    if not _HEX64_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid SHA-256 digest '{digest}': expected 64 hexadecimal characters."
        )
    return cleaned


def compute_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute the SHA-256 hex digest of a file using constant-memory streaming."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_artifact_checksum(artifact: ArtifactSpec, base_dir: Path) -> list[CheckResult]:
    """Verify artifact existence, SHA-256 integrity, and serialization format safety."""
    results: list[CheckResult] = []
    candidate_path = Path(artifact.path)
    resolved = candidate_path if candidate_path.is_absolute() else (base_dir / candidate_path)
    try:
        resolved_real = resolved.resolve()
        base_real = base_dir.resolve()
        if not candidate_path.is_absolute():
            resolved_real.relative_to(base_real)
    except ValueError:
        results.append(
            CheckResult(
                check_id=f"checksum.path_traversal.{artifact.path}",
                category="checksum",
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                message=f"Artifact path escapes model directory: {artifact.path}",
                details={"path": artifact.path},
                remediation="Keep artifact paths strictly inside the audited model directory.",
            )
        )
        return results

    if not resolved.exists() or not resolved.is_file():
        status = CheckStatus.FAIL if artifact.required else CheckStatus.WARN
        severity = Severity.CRITICAL if artifact.required else Severity.MEDIUM
        results.append(
            CheckResult(
                check_id=f"checksum.exists.{artifact.path}",
                category="checksum",
                status=status,
                severity=severity,
                message=f"Artifact file missing: {artifact.path}",
                details={"resolved_path": str(resolved), "required": artifact.required},
                remediation="Download the verified artifact or mark optional artifacts as required=false.",
            )
        )
        return results

    if not artifact.expected_sha256.strip():
        results.append(
            CheckResult(
                check_id=f"checksum.expected_present.{artifact.path}",
                category="checksum",
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                message=f"No expected SHA-256 digest declared for {artifact.path}",
                details={"path": artifact.path},
                remediation="Pin an immutable SHA-256 digest from the upstream model provider.",
            )
        )
        return results

    try:
        expected = normalize_sha256(artifact.expected_sha256)
    except ValueError as exc:
        results.append(
            CheckResult(
                check_id=f"checksum.format.{artifact.path}",
                category="checksum",
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                message=str(exc),
                details={"path": artifact.path, "expected_sha256": artifact.expected_sha256},
                remediation="Provide a valid 64-character hexadecimal SHA-256 digest.",
            )
        )
        return results

    actual = compute_sha256(resolved)
    size_bytes = resolved.stat().st_size
    if actual != expected:
        results.append(
            CheckResult(
                check_id=f"checksum.sha256.{artifact.path}",
                category="checksum",
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                message=f"SHA-256 mismatch for {artifact.path}",
                details={
                    "path": artifact.path,
                    "expected_sha256": expected,
                    "actual_sha256": actual,
                    "size_bytes": size_bytes,
                },
                remediation="Reject artifact immediately; re-fetch from trusted upstream and re-verify.",
            )
        )
    else:
        results.append(
            CheckResult(
                check_id=f"checksum.sha256.{artifact.path}",
                category="checksum",
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                message=f"SHA-256 verified for {artifact.path} ({size_bytes} bytes)",
                details={
                    "path": artifact.path,
                    "sha256": actual,
                    "size_bytes": size_bytes,
                },
            )
        )

    suffix = resolved.suffix.lower()
    if suffix in UNSAFE_PICKLE_EXTENSIONS:
        results.append(
            CheckResult(
                check_id=f"integrity.serialization.{artifact.path}",
                category="integrity",
                status=CheckStatus.WARN,
                severity=Severity.MEDIUM,
                message=f"Artifact '{artifact.path}' uses '{suffix}', which may rely on unsafe pickle deserialization.",
                details={"extension": suffix, "recommended": sorted(PREFERRED_SAFE_EXTENSIONS)},
                remediation="Prefer .safetensors, .onnx, or .gguf formats to mitigate arbitrary code execution on load.",
            )
        )
    elif suffix in PREFERRED_SAFE_EXTENSIONS:
        results.append(
            CheckResult(
                check_id=f"integrity.serialization.{artifact.path}",
                category="integrity",
                status=CheckStatus.PASS,
                severity=Severity.INFO,
                message=f"Artifact '{artifact.path}' uses safe tensor/config format '{suffix}'.",
                details={"extension": suffix},
            )
        )

    return results
