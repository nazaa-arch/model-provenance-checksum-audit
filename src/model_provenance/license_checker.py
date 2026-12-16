"""SPDX license normalization and enterprise deployment policy checks."""

from __future__ import annotations

from dataclasses import dataclass
import re

from .models import CheckResult, CheckStatus, LicensePolicy, Severity


@dataclass(frozen=True)
class LicenseMetadata:
    """Properties of a known license identifier."""

    spdx: str
    commercial_use: bool
    copyleft: bool
    osi_approved: bool
    notes: str = ""


KNOWN_LICENSES: dict[str, LicenseMetadata] = {
    "Apache-2.0": LicenseMetadata("Apache-2.0", True, False, True, "Permissive with patent grant."),
    "MIT": LicenseMetadata("MIT", True, False, True, "Permissive."),
    "BSD-2-Clause": LicenseMetadata("BSD-2-Clause", True, False, True, "Permissive."),
    "BSD-3-Clause": LicenseMetadata("BSD-3-Clause", True, False, True, "Permissive."),
    "ISC": LicenseMetadata("ISC", True, False, True, "Permissive."),
    "MPL-2.0": LicenseMetadata("MPL-2.0", True, True, True, "Weak file-level copyleft."),
    "GPL-2.0-only": LicenseMetadata("GPL-2.0-only", True, True, True, "Strong copyleft."),
    "GPL-3.0-only": LicenseMetadata("GPL-3.0-only", True, True, True, "Strong copyleft."),
    "AGPL-3.0-only": LicenseMetadata("AGPL-3.0-only", True, True, True, "Network copyleft."),
    "CC-BY-4.0": LicenseMetadata("CC-BY-4.0", True, False, False, "Attribution required."),
    "CC-BY-SA-4.0": LicenseMetadata("CC-BY-SA-4.0", True, True, False, "ShareAlike obligation."),
    "CC-BY-NC-4.0": LicenseMetadata("CC-BY-NC-4.0", False, False, False, "Non-commercial only."),
    "CC-BY-NC-SA-4.0": LicenseMetadata("CC-BY-NC-SA-4.0", False, True, False, "Non-commercial + ShareAlike."),
    "Llama-3.1": LicenseMetadata("Llama-3.1", True, False, False, "Custom community license with MAU threshold & acceptable use policy."),
    "Llama-3.2": LicenseMetadata("Llama-3.2", True, False, False, "Custom community license with MAU threshold & acceptable use policy."),
    "Llama-3.3": LicenseMetadata("Llama-3.3", True, False, False, "Custom community license with MAU threshold & acceptable use policy."),
    "Gemma": LicenseMetadata("Gemma", True, False, False, "Custom terms of use; verify prohibited use policy."),
    "OpenRAIL-M": LicenseMetadata("OpenRAIL-M", True, False, False, "Responsible AI use restrictions apply."),
    "Rail-M": LicenseMetadata("Rail-M", True, False, False, "Responsible AI use restrictions apply."),
    "Proprietary": LicenseMetadata("Proprietary", False, False, False, "Requires explicit commercial contract."),
}

_ALIASES: dict[str, str] = {
    "apache2": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "mit": "MIT",
    "mit license": "MIT",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "isc": "ISC",
    "mpl-2.0": "MPL-2.0",
    "gpl-2.0": "GPL-2.0-only",
    "gpl-2.0-only": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0-only": "GPL-3.0-only",
    "gplv3": "GPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "agpl-3.0-only": "AGPL-3.0-only",
    "cc-by-4.0": "CC-BY-4.0",
    "cc-by-sa-4.0": "CC-BY-SA-4.0",
    "cc-by-nc-4.0": "CC-BY-NC-4.0",
    "cc-by-nc-sa-4.0": "CC-BY-NC-SA-4.0",
    "llama3": "Llama-3.1",
    "llama-3.1": "Llama-3.1",
    "llama3.1": "Llama-3.1",
    "llama-3.2": "Llama-3.2",
    "llama3.2": "Llama-3.2",
    "llama-3.3": "Llama-3.3",
    "llama3.3": "Llama-3.3",
    "gemma": "Gemma",
    "openrail-m": "OpenRAIL-M",
    "openrail++": "OpenRAIL-M",
    "rail-m": "Rail-M",
    "proprietary": "Proprietary",
    "other": "Unknown",
    "unknown": "Unknown",
    "": "Unknown",
}


def normalize_spdx(raw_license: str) -> str:
    """Normalize common license strings into canonical SPDX or model-license identifiers."""
    cleaned = raw_license.strip()
    lowered = cleaned.lower()
    if lowered in _ALIASES:
        return _ALIASES[lowered]
    for canonical in KNOWN_LICENSES:
        if canonical.lower() == lowered:
            return canonical
    return cleaned if cleaned else "Unknown"


def _split_expression(raw_license: str) -> tuple[str, list[str]]:
    """Split simple SPDX OR/AND expressions into operator and normalized tokens."""
    stripped = raw_license.strip()
    if re.search(r"\s+OR\s+", stripped, re.IGNORECASE):
        parts = [normalize_spdx(p) for p in re.split(r"\s+OR\s+", stripped, flags=re.IGNORECASE)]
        return "OR", parts
    if re.search(r"\s+AND\s+", stripped, re.IGNORECASE):
        parts = [normalize_spdx(p) for p in re.split(r"\s+AND\s+", stripped, flags=re.IGNORECASE)]
        return "AND", parts
    return "SINGLE", [normalize_spdx(stripped)]


def _evaluate_single(spdx_id: str, policy: LicensePolicy) -> CheckResult:
    if spdx_id == "Unknown":
        status = CheckStatus.PASS if policy.allow_unknown else CheckStatus.FAIL
        severity = Severity.INFO if policy.allow_unknown else Severity.CRITICAL
        return CheckResult(
            check_id="license.spdx",
            category="license",
            status=status,
            severity=severity,
            message="Model license is unknown or undeclared.",
            details={"spdx": spdx_id},
            remediation="Declare an explicit SPDX or verified model license before production deployment.",
        )

    meta = KNOWN_LICENSES.get(spdx_id)
    if spdx_id in policy.denied_spdx:
        return CheckResult(
            check_id="license.spdx",
            category="license",
            status=CheckStatus.FAIL,
            severity=Severity.CRITICAL,
            message=f"License '{spdx_id}' is explicitly denied by policy.",
            details={"spdx": spdx_id, "notes": meta.notes if meta else ""},
            remediation="Replace model with a permissively licensed alternative or obtain legal exemption.",
        )

    if meta is not None:
        if policy.require_commercial_use and not meta.commercial_use:
            return CheckResult(
                check_id="license.spdx",
                category="license",
                status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                message=f"License '{spdx_id}' prohibits unrestricted commercial use.",
                details={"spdx": spdx_id, "commercial_use": False, "notes": meta.notes},
                remediation="Select a model licensed for commercial production use.",
            )
        if policy.disallow_copyleft and meta.copyleft and spdx_id not in policy.allowed_spdx:
            if spdx_id in policy.review_spdx:
                return CheckResult(
                    check_id="license.spdx",
                    category="license",
                    status=CheckStatus.WARN,
                    severity=Severity.MEDIUM,
                    message=f"License '{spdx_id}' has copyleft obligations and requires legal review.",
                    details={"spdx": spdx_id, "copyleft": True, "notes": meta.notes},
                    remediation="Complete legal review for copyleft compliance before shipping.",
                )
            return CheckResult(
                check_id="license.spdx",
                category="license",
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                message=f"License '{spdx_id}' violates no-copyleft deployment policy.",
                details={"spdx": spdx_id, "copyleft": True, "notes": meta.notes},
                remediation="Avoid copyleft model artifacts or waive copyleft restriction in policy.",
            )

    if spdx_id in policy.allowed_spdx:
        return CheckResult(
            check_id="license.spdx",
            category="license",
            status=CheckStatus.PASS,
            severity=Severity.INFO,
            message=f"License '{spdx_id}' is approved for production deployment.",
            details={"spdx": spdx_id, "notes": meta.notes if meta else ""},
        )

    if spdx_id in policy.review_spdx:
        return CheckResult(
            check_id="license.spdx",
            category="license",
            status=CheckStatus.WARN,
            severity=Severity.MEDIUM,
            message=f"License '{spdx_id}' requires legal/compliance review (custom AI terms).",
            details={"spdx": spdx_id, "notes": meta.notes if meta else ""},
            remediation="Verify acceptable-use policy, user thresholds, and attribution clauses.",
        )

    return CheckResult(
        check_id="license.spdx",
        category="license",
        status=CheckStatus.WARN,
        severity=Severity.HIGH,
        message=f"Unrecognized license '{spdx_id}' is not in the approved SPDX allowlist.",
        details={"spdx": spdx_id},
        remediation="Map license to a canonical SPDX identifier or add to policy allowlist after legal sign-off.",
    )


def evaluate_license(raw_license: str, policy: LicensePolicy | None = None) -> list[CheckResult]:
    """Evaluate a license identifier or simple SPDX AND/OR expression against policy."""
    active_policy = policy or LicensePolicy.default()
    operator, parts = _split_expression(raw_license)

    if operator == "SINGLE":
        return [_evaluate_single(parts[0], active_policy)]

    sub_results = [_evaluate_single(part, active_policy) for part in parts]
    if operator == "OR":
        # Pick the best outcome available under OR choice
        rank = {CheckStatus.PASS: 0, CheckStatus.WARN: 1, CheckStatus.FAIL: 2}
        best = min(sub_results, key=lambda r: rank[r.status])
        return [
            CheckResult(
                check_id="license.spdx",
                category="license",
                status=best.status,
                severity=best.severity,
                message=f"Disjunctive license '{raw_license}' evaluated via '{best.details.get('spdx')}': {best.message}",
                details={"expression": raw_license, "selected": best.details.get("spdx"), "candidates": parts},
                remediation=best.remediation,
            )
        ]

    # AND requires every branch to satisfy policy
    rank = {CheckStatus.FAIL: 0, CheckStatus.WARN: 1, CheckStatus.PASS: 2}
    worst = min(sub_results, key=lambda r: rank[r.status])
    return [
        CheckResult(
            check_id="license.spdx",
            category="license",
            status=worst.status,
            severity=worst.severity,
            message=f"Conjunctive license '{raw_license}' constrained by '{worst.details.get('spdx')}': {worst.message}",
            details={"expression": raw_license, "constraining": worst.details.get("spdx"), "clauses": parts},
            remediation=worst.remediation,
        )
    ]
