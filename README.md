# Model Provenance & Checksum Audit Client

[![CI](https://github.com/nazaa-arch/model-provenance-checksum-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/model-provenance-checksum-audit/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A **TRACE-Act-inspired** pre-deployment verification client that audits **SHA-256 weight checksums**, **SPDX licenses**, **serialization safety**, and **model card provenance disclosures** before external AI models are promoted into production environments.

> Inspired by emerging AI transparency and provenance discussions such as the TRACE Act ([explainx.ai](https://explainx.ai/catch-up-on-ai/2026-12-10)), giving engineering and governance teams a deterministic, zero-dependency gate in CI/CD and an interactive Next.js audit UI.

---

## Purpose & Key Features

Deploying third-party or open-weight models into production introduces supply-chain, legal, and compliance risks: tampered weight files, unsafe `pickle`-based checkpoints, non-commercial licenses (`CC-BY-NC-4.0`), or undocumented training data origins.

This repository provides both a **Python standard-library CLI/SDK** and a **TypeScript / Next.js dashboard starter**:

- **Streaming SHA-256 Verification (`checksum.py`)**: Constant-memory SHA-256 verification for multi-gigabyte model files, path-traversal protection, and unsafe pickle format detection (`.pkl`, `.pt`, `.bin` vs `.safetensors`, `.onnx`, `.gguf`).
- **SPDX License Policy Engine (`license_checker.py`)**: Normalizes aliases and compound `AND`/`OR` expressions, enforces commercial-use and copyleft policies, and separates approved, legal-review (`Llama-3.1`, `Gemma`, `OpenRAIL-M`), and denied licenses.
- **TRACE-Act Model Card Validator (`model_card.py`)**: Parses Markdown frontmatter + sections (`README.md`, `MODEL_CARD.md`) or `model_card.json` without external YAML dependencies; checks provider attribution, training data disclosure, evaluation benchmarks, intended use, limitations, and license consistency.
- **Deployment Gate & Reporting (`auditor.py`, `cli.py`)**: Produces `PASS` / `WARN` / `FAIL` gate decisions, compliance scores (0–100), `--strict` enforcement for CI/CD pipelines, and `text` / `json` / `markdown` reports.
- **Next.js / TypeScript Dashboard (`src/app/page.tsx`, `src/lib/provenance.ts`)**: Interactive client-side verifier featuring browser-native Web Crypto (`crypto.subtle.digest`) SHA-256 hashing and real-time policy evaluation.

---

## Architecture

```text
model-provenance-checksum-audit/
├── pyproject.toml                   # Python package metadata (zero external deps)
├── src/
│   ├── model_provenance/            # Pure stdlib Python core
│   │   ├── models.py                # Manifest, LicensePolicy, CheckResult, AuditReport
│   │   ├── checksum.py              # Streaming SHA-256 + serialization safety checks
│   │   ├── license_checker.py       # SPDX normalization & commercial/copyleft gate
│   │   ├── model_card.py            # Markdown/JSON model card parser & TRACE checks
│   │   ├── auditor.py               # Orchestrator, scoring, and zero-config dir audit
│   │   ├── cli.py                   # CLI commands: audit, hash, init-manifest, check-license
│   │   └── __main__.py              # `python -m model_provenance` entrypoint
│   ├── lib/
│   │   └── provenance.ts            # TypeScript mirror + Web Crypto SHA-256 helper
│   └── app/
│       ├── layout.tsx               # Next.js App Router root layout
│       ├── globals.css              # Responsive dark/light dashboard styles
│       └── page.tsx                 # Interactive Provenance Audit Dashboard UI
├── examples/
│   └── sample-model/                # Ready-to-run sample manifest, card, and weights
└── tests/                           # Python unittest suite
```

---

## Installation

### Python CLI & SDK (Zero External Dependencies)

Requires **Python 3.10+**. No third-party `pip` packages are needed.

```bash
# Run directly from the repository root
PYTHONPATH=src python -m model_provenance --help

# Or install in editable mode
pip install -e .
model-provenance --help
```

### Next.js / TypeScript Dashboard

Requires **Node.js 18+**:

```bash
npm install
npm run dev
```

Open `http://localhost:3000` in your browser.

---

## Concrete Usage Examples

### 1. Audit the included sample model manifest

```bash
PYTHONPATH=src python -m model_provenance audit examples/sample-model/provenance.manifest.json
```

JSON or Markdown report for CI/CD artifacts:

```bash
PYTHONPATH=src python -m model_provenance audit examples/sample-model/provenance.manifest.json --format json --strict
PYTHONPATH=src python -m model_provenance audit examples/sample-model/provenance.manifest.json --format markdown --out audit-report.md
```

### 2. Generate a manifest for a downloaded model directory

```bash
PYTHONPATH=src python -m model_provenance init-manifest ./my-model-dir --provider "Acme AI" --license Apache-2.0
```

### 3. Verify a single weight file's SHA-256 checksum

```bash
PYTHONPATH=src python -m model_provenance hash examples/sample-model/model.safetensors \
  --expected e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

### 4. Evaluate an SPDX license against production policy

```bash
PYTHONPATH=src python -m model_provenance check-license "CC-BY-NC-4.0"
PYTHONPATH=src python -m model_provenance check-license "Apache-2.0 OR GPL-3.0-only"
```

### 5. Use as a Python Library

```python
from pathlib import Path
from model_provenance import audit_manifest_file

report = audit_manifest_file(Path("examples/sample-model/provenance.manifest.json"), strict=True)
if not report.passed:
    raise RuntimeError(f"Model blocked by provenance gate: {report.overall_status.value}")
print(f"Approved with score {report.score}/100")
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## License

MIT License — Copyright (c) 2026 Muhammad Naza Firmansyah. See [LICENSE](LICENSE).
