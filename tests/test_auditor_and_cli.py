import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import tests  # noqa: F401
from model_provenance.auditor import audit_directory, audit_manifest_file
from model_provenance.cli import main as cli_main
from model_provenance.models import CheckStatus


class AuditorAndCliTests(unittest.TestCase):
    def test_sample_manifest_passes_with_perfect_score(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        manifest_path = repo_root / "examples" / "sample-model" / "provenance.manifest.json"
        report = audit_manifest_file(manifest_path, strict=True)
        self.assertEqual(report.overall_status, CheckStatus.PASS)
        self.assertTrue(report.passed)
        self.assertEqual(report.score, 100)
        self.assertIn("DEPLOY ALLOWED", report.to_markdown())
        parsed_json = json.loads(report.to_json())
        self.assertEqual(parsed_json["model_id"], "acme/fin-embed-v2")

    def test_strict_mode_blocks_warnings(self) -> None:
        payload = b"demo-weights"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "model.pkl").write_bytes(payload)
            (base / "README.md").write_text(
                "---\nlicense: MIT\ndatasets: [public-ds]\n---\n"
                "## Evaluation\n90% acc\n## Intended Use\nDemo\n## Limitations\nNone\n",
                encoding="utf-8",
            )
            manifest = {
                "model_id": "demo/pkl-model",
                "version": "1.0.0",
                "provider": "Demo Org",
                "license": "MIT",
                "model_card_path": "README.md",
                "artifacts": [{"path": "model.pkl", "expected_sha256": digest}],
            }
            manifest_path = base / "provenance.manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            normal = audit_manifest_file(manifest_path, strict=False)
            self.assertEqual(normal.overall_status, CheckStatus.WARN)
            self.assertTrue(normal.passed)

            strict = audit_manifest_file(manifest_path, strict=True)
            self.assertEqual(strict.overall_status, CheckStatus.FAIL)
            self.assertFalse(strict.passed)

    def test_audit_directory_zero_manifest(self) -> None:
        payload = b"onnx-weights"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "model.onnx").write_bytes(payload)
            (base / "README.md").write_text(
                "---\nlicense: Apache-2.0\nprovider: Lab\ndatasets: [c4]\n---\n"
                "## Evaluation\nScore 95 on dev\n## Intended Use\nNER\n## Limitations\nShort text\n",
                encoding="utf-8",
            )
            report = audit_directory(
                base,
                expected_sha256={"model.onnx": digest},
                strict=True,
            )
            self.assertEqual(report.overall_status, CheckStatus.PASS)

    def test_cli_init_manifest_hash_audit_and_check_license(self) -> None:
        payload = b"cli-test-safetensors"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            weights = base / "model.safetensors"
            weights.write_bytes(payload)
            (base / "README.md").write_text(
                "---\nlicense: Apache-2.0\ndatasets: [open-data]\n---\n"
                "## Model Details\nBuilt by CLI Org\n"
                "## Evaluation\n95% F1 on internal set\n"
                "## Intended Use\nText classification\n"
                "## Limitations\nTrained on English only\n",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_hash = cli_main(["hash", str(weights), "--expected", digest])
            self.assertEqual(rc_hash, 0)
            self.assertIn("MATCH", buf.getvalue())

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_init = cli_main(
                    ["init-manifest", str(base), "--provider", "CLI Org", "--version", "1.2.0"]
                )
            self.assertEqual(rc_init, 0)
            manifest_file = base / "provenance.manifest.json"
            self.assertTrue(manifest_file.is_file())

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_audit = cli_main(["audit", str(manifest_file), "--format", "json", "--strict"])
            self.assertEqual(rc_audit, 0)
            out_json = json.loads(buf.getvalue())
            self.assertEqual(out_json["overall_status"], "PASS")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_lic = cli_main(["check-license", "CC-BY-NC-4.0"])
            self.assertEqual(rc_lic, 1)


if __name__ == "__main__":
    unittest.main()
