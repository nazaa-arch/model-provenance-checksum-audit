"""TRACE-Act-inspired model provenance, checksum, license, and model card auditor."""

from .auditor import audit_directory, audit_manifest_file, run_audit
from .checksum import compute_sha256, normalize_sha256, verify_artifact_checksum
from .license_checker import evaluate_license, normalize_spdx
from .model_card import audit_model_card, parse_model_card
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

__all__ = [
    "ArtifactSpec",
    "AuditReport",
    "CheckResult",
    "CheckStatus",
    "LicensePolicy",
    "ModelCardRequirements",
    "ProvenanceManifest",
    "Severity",
    "audit_directory",
    "audit_manifest_file",
    "audit_model_card",
    "compute_sha256",
    "evaluate_license",
    "normalize_sha256",
    "normalize_spdx",
    "parse_model_card",
    "run_audit",
    "verify_artifact_checksum",
]

__version__ = "0.1.0"
