import hashlib
from pathlib import Path
import tempfile
import unittest

import tests  # noqa: F401
from model_provenance.checksum import (
    compute_sha256,
    normalize_sha256,
    verify_artifact_checksum,
)
from model_provenance.models import ArtifactSpec, CheckStatus


class ChecksumTests(unittest.TestCase):
    def test_normalize_sha256_accepts_prefix_and_uppercase(self) -> None:
        raw = "SHA256: " + ("AB" * 32)
        self.assertEqual(normalize_sha256(raw), "ab" * 32)

    def test_normalize_sha256_rejects_invalid_digest(self) -> None:
        with self.assertRaises(ValueError):
            normalize_sha256("not-a-valid-sha256")
        with self.assertRaises(ValueError):
            normalize_sha256("a" * 63)

    def test_compute_sha256_streaming(self) -> None:
        payload = b"trace-act-model-weights-" * 200
        expected = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "weights.safetensors"
            target.write_bytes(payload)
            self.assertEqual(compute_sha256(target, chunk_size=64), expected)

    def test_verify_safetensors_pass_and_mismatch_fail(self) -> None:
        payload = b"safe-tensor-bytes"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "model.safetensors").write_bytes(payload)

            ok = verify_artifact_checksum(
                ArtifactSpec(path="model.safetensors", expected_sha256=digest),
                base,
            )
            self.assertEqual([r.status for r in ok], [CheckStatus.PASS, CheckStatus.PASS])

            bad = verify_artifact_checksum(
                ArtifactSpec(path="model.safetensors", expected_sha256="0" * 64),
                base,
            )
            self.assertEqual(bad[0].status, CheckStatus.FAIL)

    def test_unsafe_pickle_extension_warns(self) -> None:
        payload = b"pickle-bytes"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "weights.pkl").write_bytes(payload)
            results = verify_artifact_checksum(
                ArtifactSpec(path="weights.pkl", expected_sha256=digest),
                base,
            )
            statuses = {r.check_id: r.status for r in results}
            self.assertEqual(statuses["checksum.sha256.weights.pkl"], CheckStatus.PASS)
            self.assertEqual(statuses["integrity.serialization.weights.pkl"], CheckStatus.WARN)

    def test_missing_required_vs_optional_and_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            req_missing = verify_artifact_checksum(
                ArtifactSpec(path="missing.safetensors", expected_sha256="a" * 64, required=True),
                base,
            )
            self.assertEqual(req_missing[0].status, CheckStatus.FAIL)

            opt_missing = verify_artifact_checksum(
                ArtifactSpec(path="opt.safetensors", expected_sha256="a" * 64, required=False),
                base,
            )
            self.assertEqual(opt_missing[0].status, CheckStatus.WARN)

            traversal = verify_artifact_checksum(
                ArtifactSpec(path="../outside.safetensors", expected_sha256="a" * 64),
                base,
            )
            self.assertEqual(traversal[0].status, CheckStatus.FAIL)
            self.assertIn("escapes", traversal[0].message)


if __name__ == "__main__":
    unittest.main()
