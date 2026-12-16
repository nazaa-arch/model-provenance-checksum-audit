"""TRACE-Act-inspired model card parser and metadata completeness validator."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from .license_checker import normalize_spdx
from .models import CheckResult, CheckStatus, ModelCardRequirements, Severity

_FRONTMATTER_RE = re.compile(r"^---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", re.DOTALL)
_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)\s*$", re.MULTILINE)


def _parse_simple_yaml_frontmatter(block: str) -> dict[str, Any]:
    """Parse lightweight YAML frontmatter common in Hugging Face model cards without PyYAML."""
    result: dict[str, Any] = {}
    current_key: str | None = None
    for raw_line in block.splitlines():
        line = raw_line.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if re.match(r"^\s*-\s+", line) and current_key is not None:
            item = re.sub(r"^\s*-\s+", "", line).strip().strip("\"'")
            existing = result.get(current_key)
            if isinstance(existing, list):
                existing.append(item)
            else:
                result[current_key] = [item]
            continue
        if ":" in line and not line.startswith(" "):
            key, val = line.split(":", 1)
            key = key.strip()
            val = val.strip()
            current_key = key
            if val == "":
                result[key] = []
            elif val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                result[key] = [
                    x.strip().strip("\"'") for x in inner.split(",") if x.strip()
                ]
            else:
                result[key] = val.strip("\"'")
    return result


def _extract_markdown_sections(body: str) -> dict[str, str]:
    """Map normalized markdown heading titles to their body text."""
    matches = list(_HEADING_RE.finditer(body))
    sections: dict[str, str] = {}
    for idx, match in enumerate(matches):
        title = match.group(1).strip().lower()
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body)
        content = body[start:end].strip()
        sections[title] = content
    return sections


def _has_section_or_field(
    metadata: dict[str, Any],
    sections: dict[str, str],
    field_keys: tuple[str, ...],
    heading_keywords: tuple[str, ...],
) -> bool:
    placeholders = {"", "tbd", "todo", "n/a", "none", "unknown"}
    for key in field_keys:
        val = metadata.get(key)
        if isinstance(val, str) and val.strip().lower() not in placeholders:
            return True
        if isinstance(val, (list, dict)) and len(val) > 0:
            return True
    for title, content in sections.items():
        cleaned = content.strip()
        if (
            any(kw in title for kw in heading_keywords)
            and len(cleaned) >= 3
            and cleaned.lower() not in placeholders
        ):
            return True
    return False


def parse_model_card(card_path: Path) -> dict[str, Any]:
    """Parse a JSON or Markdown model card into a normalized metadata dictionary."""
    text = card_path.read_text(encoding="utf-8")
    if card_path.suffix.lower() == ".json":
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError(f"JSON model card must be an object: {card_path}")
        return {
            "format": "json",
            "frontmatter": parsed,
            "sections": {},
            "raw_length": len(text),
        }

    frontmatter: dict[str, Any] = {}
    body = text
    fm_match = _FRONTMATTER_RE.match(text)
    if fm_match:
        frontmatter = _parse_simple_yaml_frontmatter(fm_match.group(1))
        body = text[fm_match.end() :]
    sections = _extract_markdown_sections(body)
    return {
        "format": "markdown",
        "frontmatter": frontmatter,
        "sections": sections,
        "raw_length": len(text),
    }


def audit_model_card(
    card_path: Path,
    requirements: ModelCardRequirements | None = None,
    manifest_license: str = "",
    manifest_provider: str = "",
) -> tuple[dict[str, Any], list[CheckResult]]:
    """Audit a model card for TRACE-Act-aligned provenance and transparency disclosures."""
    reqs = requirements or ModelCardRequirements.trace_act_baseline()
    results: list[CheckResult] = []

    if not card_path.exists() or not card_path.is_file():
        results.append(
            CheckResult(
                check_id="model_card.exists",
                category="model_card",
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                message=f"Model card file missing: {card_path.name}",
                details={"path": str(card_path)},
                remediation="Include a README.md or model_card.json documenting provenance, training data, and limitations.",
            )
        )
        return {}, results

    try:
        parsed = parse_model_card(card_path)
    except (ValueError, json.JSONDecodeError) as exc:
        results.append(
            CheckResult(
                check_id="model_card.parse",
                category="model_card",
                status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                message=f"Failed to parse model card '{card_path.name}': {exc}",
                details={"path": str(card_path)},
                remediation="Fix malformed JSON or Markdown frontmatter syntax in the model card.",
            )
        )
        return {}, results

    fm: dict[str, Any] = parsed["frontmatter"]
    sections: dict[str, str] = parsed["sections"]

    results.append(
        CheckResult(
            check_id="model_card.exists",
            category="model_card",
            status=CheckStatus.PASS,
            severity=Severity.INFO,
            message=f"Model card parsed successfully ({parsed['format']}, {parsed['raw_length']} chars).",
            details={"path": str(card_path), "format": parsed["format"]},
        )
    )

    # 1. Provider / Origin attribution
    has_provider = bool(manifest_provider.strip()) or _has_section_or_field(
        fm,
        sections,
        ("provider", "developer", "author", "organization", "developed_by"),
        ("model details", "developed by", "provider", "origin", "provenance"),
    )
    if reqs.require_provider:
        results.append(
            CheckResult(
                check_id="model_card.provider",
                category="model_card",
                status=CheckStatus.PASS if has_provider else CheckStatus.FAIL,
                severity=Severity.INFO if has_provider else Severity.HIGH,
                message=(
                    "Developer/provider provenance attributed."
                    if has_provider
                    else "Missing developer/provider attribution in model card and manifest."
                ),
                remediation="" if has_provider else "Specify the originating organization or maintainer.",
            )
        )

    # 2. Training Data / Dataset disclosure (key TRACE Act transparency element)
    has_training_data = _has_section_or_field(
        fm,
        sections,
        ("datasets", "training_data", "training_summary", "base_model"),
        ("training data", "training details", "datasets", "data provenance", "corpus"),
    )
    if reqs.require_training_data_summary:
        results.append(
            CheckResult(
                check_id="model_card.training_data",
                category="model_card",
                status=CheckStatus.PASS if has_training_data else CheckStatus.FAIL,
                severity=Severity.INFO if has_training_data else Severity.HIGH,
                message=(
                    "Training data / dataset provenance summary present."
                    if has_training_data
                    else "Missing training data / dataset summary (TRACE Act disclosure gap)."
                ),
                remediation=""
                if has_training_data
                else "Document training datasets, base model lineage, or curated data sources.",
            )
        )

    # 3. Evaluation / Benchmarks
    has_eval = _has_section_or_field(
        fm,
        sections,
        ("eval_results", "benchmarks", "model-index", "metrics"),
        ("evaluation", "benchmark", "results", "performance"),
    )
    if reqs.require_eval_metrics:
        results.append(
            CheckResult(
                check_id="model_card.evaluation",
                category="model_card",
                status=CheckStatus.PASS if has_eval else CheckStatus.WARN,
                severity=Severity.INFO if has_eval else Severity.MEDIUM,
                message=(
                    "Evaluation benchmarks or metrics documented."
                    if has_eval
                    else "Missing quantitative evaluation benchmarks in model card."
                ),
                remediation=""
                if has_eval
                else "Add benchmark methodology, test datasets, and observed accuracy/safety metrics.",
            )
        )

    # 4. Intended Use & Out-of-Scope
    has_intended_use = _has_section_or_field(
        fm,
        sections,
        ("intended_use", "pipeline_tag", "tasks"),
        ("intended use", "uses", "direct use", "downstream use"),
    )
    if reqs.require_intended_use:
        results.append(
            CheckResult(
                check_id="model_card.intended_use",
                category="model_card",
                status=CheckStatus.PASS if has_intended_use else CheckStatus.WARN,
                severity=Severity.INFO if has_intended_use else Severity.MEDIUM,
                message=(
                    "Intended use scope documented."
                    if has_intended_use
                    else "Missing intended use / scope section in model card."
                ),
                remediation=""
                if has_intended_use
                else "Document approved production tasks and out-of-scope uses.",
            )
        )

    # 5. Limitations, Bias & Risks
    has_limitations = _has_section_or_field(
        fm,
        sections,
        ("limitations", "risks", "bias"),
        ("limitation", "bias", "risk", "ethical", "safety"),
    )
    if reqs.require_limitations:
        results.append(
            CheckResult(
                check_id="model_card.limitations",
                category="model_card",
                status=CheckStatus.PASS if has_limitations else CheckStatus.WARN,
                severity=Severity.INFO if has_limitations else Severity.MEDIUM,
                message=(
                    "Limitations and risk disclosures documented."
                    if has_limitations
                    else "Missing limitations, bias, or safety risk disclosures."
                ),
                remediation=""
                if has_limitations
                else "Document known failure modes, bias risks, and safety mitigations.",
            )
        )

    # 6. License consistency between manifest and model card frontmatter
    if reqs.require_license_match and manifest_license and "license" in fm:
        card_license_raw = str(fm["license"])
        norm_manifest = normalize_spdx(manifest_license)
        norm_card = normalize_spdx(card_license_raw)
        if norm_manifest != "Unknown" and norm_card != "Unknown" and norm_manifest != norm_card:
            results.append(
                CheckResult(
                    check_id="model_card.license_consistency",
                    category="model_card",
                    status=CheckStatus.FAIL,
                    severity=Severity.HIGH,
                    message=(
                        f"License mismatch: manifest declares '{norm_manifest}' "
                        f"but model card declares '{norm_card}'."
                    ),
                    details={"manifest_license": norm_manifest, "card_license": norm_card},
                    remediation="Reconcile manifest and model card license metadata before deployment.",
                )
            )
        else:
            results.append(
                CheckResult(
                    check_id="model_card.license_consistency",
                    category="model_card",
                    status=CheckStatus.PASS,
                    severity=Severity.INFO,
                    message=f"Model card license '{norm_card}' matches manifest.",
                    details={"license": norm_card},
                )
            )

    return parsed, results
