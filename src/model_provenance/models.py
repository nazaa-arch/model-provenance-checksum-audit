"""Data models and policy definitions for model provenance audits."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from pathlib import Path
from typing import Any


class CheckStatus(str, Enum):
    """Outcome status for an individual check or full audit gate."""

    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"


class Severity(str, Enum):
    """Risk severity associated with a provenance check finding."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class ArtifactSpec:
    """Expected model weight or configuration artifact to verify."""

    path: str
    expected_sha256: str
    format: str = ""
    source_url: str = ""
    required: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ArtifactSpec":
        return cls(
            path=str(data["path"]),
            expected_sha256=str(data.get("expected_sha256", "")),
            format=str(data.get("format", "")),
            source_url=str(data.get("source_url", "")),
            required=bool(data.get("required", True)),
        )


@dataclass(frozen=True)
class LicensePolicy:
    """Enterprise license policy governing external model deployment."""

    allowed_spdx: tuple[str, ...] = (
        "Apache-2.0",
        "MIT",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "CC-BY-4.0",
    )
    review_spdx: tuple[str, ...] = (
        "MPL-2.0",
        "Llama-3.1",
        "Llama-3.2",
        "Llama-3.3",
        "Gemma",
        "OpenRAIL-M",
        "Rail-M",
    )
    denied_spdx: tuple[str, ...] = (
        "CC-BY-NC-4.0",
        "CC-BY-NC-SA-4.0",
        "GPL-2.0-only",
        "GPL-3.0-only",
        "AGPL-3.0-only",
        "Proprietary",
    )
    require_commercial_use: bool = True
    disallow_copyleft: bool = True
    allow_unknown: bool = False

    @classmethod
    def default(cls) -> "LicensePolicy":
        return cls()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LicensePolicy":
        defaults = cls.default()
        return cls(
            allowed_spdx=tuple(data.get("allowed_spdx", defaults.allowed_spdx)),
            review_spdx=tuple(data.get("review_spdx", defaults.review_spdx)),
            denied_spdx=tuple(data.get("denied_spdx", defaults.denied_spdx)),
            require_commercial_use=bool(
                data.get("require_commercial_use", defaults.require_commercial_use)
            ),
            disallow_copyleft=bool(
                data.get("disallow_copyleft", defaults.disallow_copyleft)
            ),
            allow_unknown=bool(data.get("allow_unknown", defaults.allow_unknown)),
        )


@dataclass(frozen=True)
class ModelCardRequirements:
    """TRACE-Act-inspired metadata and transparency requirements for model cards."""

    require_provider: bool = True
    require_training_data_summary: bool = True
    require_eval_metrics: bool = True
    require_intended_use: bool = True
    require_limitations: bool = True
    require_release_date: bool = False
    require_license_match: bool = True

    @classmethod
    def trace_act_baseline(cls) -> "ModelCardRequirements":
        return cls()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ModelCardRequirements":
        defaults = cls.trace_act_baseline()
        return cls(
            require_provider=bool(data.get("require_provider", defaults.require_provider)),
            require_training_data_summary=bool(
                data.get(
                    "require_training_data_summary",
                    defaults.require_training_data_summary,
                )
            ),
            require_eval_metrics=bool(
                data.get("require_eval_metrics", defaults.require_eval_metrics)
            ),
            require_intended_use=bool(
                data.get("require_intended_use", defaults.require_intended_use)
            ),
            require_limitations=bool(
                data.get("require_limitations", defaults.require_limitations)
            ),
            require_release_date=bool(
                data.get("require_release_date", defaults.require_release_date)
            ),
            require_license_match=bool(
                data.get("require_license_match", defaults.require_license_match)
            ),
        )


@dataclass(frozen=True)
class ProvenanceManifest:
    """Declarative manifest describing an external AI model candidate for production."""

    model_id: str
    version: str
    provider: str
    license: str
    source_repo: str = ""
    release_date: str = ""
    model_card_path: str = "README.md"
    artifacts: tuple[ArtifactSpec, ...] = ()
    policy: LicensePolicy = field(default_factory=LicensePolicy.default)
    card_requirements: ModelCardRequirements = field(
        default_factory=ModelCardRequirements.trace_act_baseline
    )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProvenanceManifest":
        artifacts_raw = data.get("artifacts", [])
        artifacts = tuple(ArtifactSpec.from_dict(item) for item in artifacts_raw)
        policy = (
            LicensePolicy.from_dict(data["policy"])
            if "policy" in data and isinstance(data["policy"], dict)
            else LicensePolicy.default()
        )
        card_reqs = (
            ModelCardRequirements.from_dict(data["card_requirements"])
            if "card_requirements" in data
            and isinstance(data["card_requirements"], dict)
            else ModelCardRequirements.trace_act_baseline()
        )
        return cls(
            model_id=str(data.get("model_id", "unknown-model")),
            version=str(data.get("version", "0.0.0")),
            provider=str(data.get("provider", "")),
            license=str(data.get("license", "Unknown")),
            source_repo=str(data.get("source_repo", "")),
            release_date=str(data.get("release_date", "")),
            model_card_path=str(data.get("model_card_path", "README.md")),
            artifacts=artifacts,
            policy=policy,
            card_requirements=card_reqs,
        )

    @classmethod
    def from_file(cls, path: Path) -> "ProvenanceManifest":
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Manifest must be a JSON object: {path}")
        return cls.from_dict(raw)


@dataclass(frozen=True)
class CheckResult:
    """Single verification result within a provenance audit."""

    check_id: str
    category: str
    status: CheckStatus
    severity: Severity
    message: str
    details: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["status"] = self.status.value
        payload["severity"] = self.severity.value
        return payload


@dataclass(frozen=True)
class AuditReport:
    """Aggregated provenance, integrity, license, and model card audit report."""

    model_id: str
    version: str
    provider: str
    overall_status: CheckStatus
    strict_mode: bool
    score: int
    checks: tuple[CheckResult, ...]
    summary: dict[str, int]
    timestamp_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    @property
    def passed(self) -> bool:
        if self.strict_mode:
            return self.overall_status == CheckStatus.PASS
        return self.overall_status != CheckStatus.FAIL

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "version": self.version,
            "provider": self.provider,
            "overall_status": self.overall_status.value,
            "deploy_allowed": self.passed,
            "strict_mode": self.strict_mode,
            "score": self.score,
            "summary": self.summary,
            "timestamp_utc": self.timestamp_utc,
            "checks": [check.to_dict() for check in self.checks],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        lines = [
            f"# Model Provenance Audit: `{self.model_id}` (`{self.version}`)",
            "",
            f"- **Provider**: {self.provider or 'Unspecified'}",
            f"- **Gate Decision**: **{self.overall_status.value}** "
            f"({'DEPLOY ALLOWED' if self.passed else 'DEPLOY BLOCKED'})",
            f"- **Compliance Score**: {self.score}/100",
            f"- **Strict Mode**: {'Enabled' if self.strict_mode else 'Disabled'}",
            f"- **Timestamp (UTC)**: {self.timestamp_utc}",
            "",
            "## Summary",
            f"- Pass: {self.summary.get('PASS', 0)}",
            f"- Warn: {self.summary.get('WARN', 0)}",
            f"- Fail: {self.summary.get('FAIL', 0)}",
            "",
            "## Check Results",
            "",
            "| Check ID | Category | Status | Severity | Message |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for check in self.checks:
            lines.append(
                f"| `{check.check_id}` | {check.category} | **{check.status.value}** "
                f"| {check.severity.value} | {check.message} |"
            )
        remediations = [c for c in self.checks if c.remediation and c.status != CheckStatus.PASS]
        if remediations:
            lines.extend(["", "## Required / Recommended Remediations", ""])
            for check in remediations:
                lines.append(f"- **`{check.check_id}`**: {check.remediation}")
        return "\n".join(lines)
