"""Command-line interface for model-provenance-checksum-audit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .auditor import WEIGHT_EXTENSIONS, audit_directory, audit_manifest_file, discover_model_card
from .checksum import compute_sha256, normalize_sha256
from .license_checker import evaluate_license
from .model_card import parse_model_card
from .models import AuditReport, CheckStatus


def _format_text_report(report: AuditReport) -> str:
    lines = [
        f"Model Provenance Audit :: {report.model_id} ({report.version})",
        f"Provider : {report.provider or 'Unspecified'}",
        f"Decision : {report.overall_status.value} ({'DEPLOY ALLOWED' if report.passed else 'DEPLOY BLOCKED'})",
        f"Score    : {report.score}/100",
        f"Summary  : PASS={report.summary['PASS']} WARN={report.summary['WARN']} FAIL={report.summary['FAIL']}",
        "-" * 72,
    ]
    for check in report.checks:
        lines.append(
            f"[{check.status.value:4s}] [{check.severity.value:8s}] {check.check_id}: {check.message}"
        )
        if check.remediation and check.status != CheckStatus.PASS:
            lines.append(f"       Remediation: {check.remediation}")
    return "\n".join(lines)


def _cmd_audit(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        print(f"Error: target not found: {target}", file=sys.stderr)
        return 2

    if target.is_dir():
        checksum_map: dict[str, str] = {}
        for pair in args.sha256 or []:
            if "=" not in pair:
                print(f"Error: --sha256 expects NAME=DIGEST, got '{pair}'", file=sys.stderr)
                return 2
            name, digest = pair.split("=", 1)
            checksum_map[name.strip()] = digest.strip()
        report = audit_directory(
            target,
            expected_license=args.license,
            expected_sha256=checksum_map,
            strict=args.strict,
        )
    else:
        report = audit_manifest_file(target, strict=args.strict)

    if args.format == "json":
        output = report.to_json()
    elif args.format == "markdown":
        output = report.to_markdown()
    else:
        output = _format_text_report(report)

    if args.out:
        Path(args.out).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    return 0 if report.passed else 1


def _cmd_hash(args: argparse.Namespace) -> int:
    file_path = Path(args.file)
    if not file_path.is_file():
        print(f"Error: file not found: {file_path}", file=sys.stderr)
        return 2
    digest = compute_sha256(file_path)
    if args.expected:
        try:
            expected = normalize_sha256(args.expected)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        matched = digest == expected
        print(f"sha256:{digest} ({'MATCH' if matched else 'MISMATCH'})")
        return 0 if matched else 1
    print(f"sha256:{digest}")
    return 0


def _cmd_init_manifest(args: argparse.Namespace) -> int:
    model_dir = Path(args.directory)
    if not model_dir.is_dir():
        print(f"Error: directory not found: {model_dir}", file=sys.stderr)
        return 2

    artifacts = []
    for entry in sorted(model_dir.iterdir()):
        if entry.is_file() and entry.suffix.lower() in WEIGHT_EXTENSIONS:
            artifacts.append(
                {
                    "path": entry.name,
                    "expected_sha256": compute_sha256(entry),
                    "format": entry.suffix.lstrip("."),
                    "required": True,
                }
            )

    card_name = discover_model_card(model_dir)
    inferred_license = args.license or "Unknown"
    card_path = model_dir / card_name
    if not args.license and card_path.is_file():
        try:
            parsed = parse_model_card(card_path)
            fm_lic = parsed.get("frontmatter", {}).get("license")
            if isinstance(fm_lic, str) and fm_lic.strip():
                inferred_license = fm_lic.strip()
        except Exception:
            pass

    manifest = {
        "model_id": args.model_id or model_dir.name,
        "version": args.version,
        "provider": args.provider,
        "license": inferred_license,
        "model_card_path": card_name,
        "artifacts": artifacts,
    }
    out_path = Path(args.out) if args.out else (model_dir / "provenance.manifest.json")
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Generated manifest at {out_path} ({len(artifacts)} artifact(s) hashed).")
    return 0


def _cmd_check_license(args: argparse.Namespace) -> int:
    results = evaluate_license(args.spdx)
    for res in results:
        print(f"[{res.status.value}] {res.message}")
        if res.remediation:
            print(f"Remediation: {res.remediation}")
    return 0 if all(r.status != CheckStatus.FAIL for r in results) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="model-provenance",
        description="TRACE-Act-inspired verifier for model SHA-256 checksums, licenses, and model cards.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audit a provenance.manifest.json or model directory.")
    p_audit.add_argument("target", help="Path to manifest JSON file or model directory.")
    p_audit.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output report format.",
    )
    p_audit.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings (WARN) as blocking deployment failures.",
    )
    p_audit.add_argument("--license", help="Override license for directory audits.")
    p_audit.add_argument(
        "--sha256",
        action="append",
        help="Expected checksum for directory audit in NAME=HEX format (repeatable).",
    )
    p_audit.add_argument("--out", help="Write report output to file instead of stdout.")
    p_audit.set_defaults(func=_cmd_audit)

    p_hash = sub.add_parser("hash", help="Compute or verify SHA-256 digest of a model file.")
    p_hash.add_argument("file", help="Path to artifact file.")
    p_hash.add_argument("--expected", help="Optional expected SHA-256 hex digest.")
    p_hash.set_defaults(func=_cmd_hash)

    p_init = sub.add_parser(
        "init-manifest",
        help="Scan a model directory and generate a provenance.manifest.json with computed SHA-256 digests.",
    )
    p_init.add_argument("directory", help="Path to model directory.")
    p_init.add_argument("--model-id", help="Model identifier (defaults to directory name).")
    p_init.add_argument("--version", default="1.0.0", help="Model version string.")
    p_init.add_argument("--provider", default="", help="Model developer or organization.")
    p_init.add_argument("--license", help="SPDX license identifier.")
    p_init.add_argument("--out", help="Output manifest path.")
    p_init.set_defaults(func=_cmd_init_manifest)

    p_lic = sub.add_parser("check-license", help="Evaluate an SPDX license against default policy.")
    p_lic.add_argument("spdx", help="SPDX identifier or expression (e.g. 'Apache-2.0', 'CC-BY-NC-4.0').")
    p_lic.set_defaults(func=_cmd_check_license)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
