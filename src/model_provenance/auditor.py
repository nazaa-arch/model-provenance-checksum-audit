"""Core orchestrator combining checksum, license, and model card verification."""

from __future__ import annotations

from pathlib import Path

from .checksum import verify_artifact_checksum
from .license_checker import evaluate_license
from .model_card import audit_model_card
from .models import (
    ArtifactSpec,
    AuditReport,
    CheckResult,
    CheckStatus,
    LicensePolicy,
    ModelCardRequirements,
    ProvenanceManifest,
    Severity,
)

WEIGHT_EXTENSIONS = {".safetensors", ".onnx", ".gguf", ".bin", ".pt", ".pth", ".pkl"}
CARD_CANDIDATES = ("model_card.json", "MODEL_CARD.md", "README.md")


def _compute_score(checks: list[CheckResult]) -> int:
    if not checks:
        return 0
    penalty_map = {
        CheckStatus.PASS: 0,
        CheckStatus.WARN: 10,
        CheckStatus.FAIL: 25,
    }
    total_penalty = sum(penalty_map[c.status] for c in checks)
    return max(0, 100 - total_penalty)


def _overall_gate(checks: list[CheckResult], strict_mode: bool) -> CheckStatus:
    has_fail = any(c.status == CheckStatus.FAIL for c in checks)
    has_warn = any(c.status == CheckStatus.WARN for c in checks)
    if has_fail:
        return CheckStatus.FAIL
    if has_warn:
        return CheckStatus.FAIL if strict_mode else CheckStatus.WARN
    return CheckStatus.PASS


def run_audit(
    manifest: ProvenanceManifest,
    base_dir: Path,
    strict: bool = False,
) -> AuditReport:
    """Execute a complete provenance, checksum, license, and model-card audit."""
    checks: list[CheckResult] = []

    if not manifest.artifacts:
        checks.append(
            CheckResult(
                check_id="checksum.artifacts_declared",
                category="checksum",
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                message="Manifest declares zero model artifacts to verify.",
                remediation="Add at least one artifact entry with its expected SHA-256 checksum.",
            )
        )
    else:
        for artifact in manifest.artifacts:
            checks.extend(verify_artifact_checksum(artifact, base_dir))

    checks.extend(evaluate_license(manifest.license, manifest.policy))

    card_path = Path(manifest.model_card_path)
    resolved_card = card_path if card_path.is_absolute() else (base_dir / card_path)
    _, card_checks = audit_model_card(
        resolved_card,
        requirements=manifest.card_requirements,
        manifest_license=manifest.license,
        manifest_provider=manifest.provider,
    )
    checks.extend(card_checks)

    summary = {
        CheckStatus.PASS.value: sum(1 for c in checks if c.status == CheckStatus.PASS),
        CheckStatus.WARN.value: sum(1 for c in checks if c.status == CheckStatus.WARN),
        CheckStatus.FAIL.value: sum(1 for c in checks if c.status == CheckStatus.FAIL),
    }

    return AuditReport(
        model_id=manifest.model_id,
        version=manifest.version,
        provider=manifest.provider,
        overall_status=_overall_gate(checks, strict_mode=strict),
        strict_mode=strict,
        score=_compute_score(checks),
        checks=tuple(checks),
        summary=summary,
    )


def audit_manifest_file(manifest_path: Path, strict: bool = False) -> AuditReport:
    """Load a provenance manifest JSON file and run an audit relative to its directory."""
    manifest = ProvenanceManifest.from_file(manifest_path)
    return run_audit(manifest, base_dir=manifest_path.parent, strict=strict)


def discover_model_card(model_dir: Path) -> str:
    """Locate the primary model card file inside a directory."""
    for candidate in CARD_CANDIDATES:
        if (model_dir / candidate).is_file():
            return candidate
    return "README.md"


def audit_directory(
    model_dir: Path,
    expected_license: str | None = None,
    expected_sha256: dict[str, str] | None = None,
    strict: bool = False,
) -> AuditReport:
    """Perform a zero-manifest directory audit using discovered artifacts and model card."""
    checksum_map = expected_sha256 or {}
    artifacts: list[ArtifactSpec] = []
    for entry in sorted(model_dir.iterdir()):
        if entry.is_file() and entry.suffix.lower() in WEIGHT_EXTENSIONS:
            artifacts.append(
                ArtifactSpec(
                    path=entry.name,
                    expected_sha256=checksum_map.get(entry.name, ""),
                    format=entry.suffix.lstrip("."),
                    required=True,
                )
            )

    card_name = discover_model_card(model_dir)
    inferred_license = expected_license or "Unknown"
    card_path = model_dir / card_name
    if not expected_license and card_path.is_file():
        from .model_card import parse_model_card

        try:
            parsed = parse_model_card(card_path)
            fm_lic = parsed.get("frontmatter", {}).get("license")
            if isinstance(fm_lic, str) and fm_lic.strip():
                inferred_license = fm_lic.strip()
        except Exception:
            pass

    manifest = ProvenanceManifest(
        model_id=model_dir.name,
        version="unpinned",
        provider="",
        license=inferred_license,
        model_card_path=card_name,
        artifacts=tuple(artifacts),
        policy=LicensePolicy.default(),
        card_requirements=ModelCardRequirements.trace_act_baseline(),
    )
    return run_audit(manifest, base_dir=model_dir, strict=strict)
