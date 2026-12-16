import json
from pathlib import Path
import tempfile
import unittest

import tests  # noqa: F401
from model_provenance.model_card import audit_model_card
from model_provenance.models import CheckStatus


class ModelCardTests(unittest.TestCase):
    def test_complete_markdown_model_card_passes(self) -> None:
        content = """---
license: MIT
datasets:
  - open-corpus/clean-qa
---

# Example Model

## Model Details
Maintained by Example Org.

## Training Data
Trained on clean public Q&A datasets with PII filtering.

## Evaluation
Achieved 82.4% accuracy on MMLU-Pro subset.

## Intended Use
Customer support triage in English.

## Limitations
May hallucinate dates on unseen proprietary schemas.
"""
        with tempfile.TemporaryDirectory() as tmp:
            card = Path(tmp) / "README.md"
            card.write_text(content, encoding="utf-8")
            _, results = audit_model_card(
                card,
                manifest_license="MIT",
                manifest_provider="Example Org",
            )
            self.assertTrue(all(r.status == CheckStatus.PASS for r in results))

    def test_missing_training_data_and_license_mismatch_fail(self) -> None:
        content = """---
license: CC-BY-NC-4.0
---

# Incomplete Card

## Intended Use
Internal classification prototype.
"""
        with tempfile.TemporaryDirectory() as tmp:
            card = Path(tmp) / "README.md"
            card.write_text(content, encoding="utf-8")
            _, results = audit_model_card(
                card,
                manifest_license="Apache-2.0",
                manifest_provider="",
            )
            by_id = {r.check_id: r.status for r in results}
            self.assertEqual(by_id["model_card.provider"], CheckStatus.FAIL)
            self.assertEqual(by_id["model_card.training_data"], CheckStatus.FAIL)
            self.assertEqual(by_id["model_card.evaluation"], CheckStatus.WARN)
            self.assertEqual(by_id["model_card.limitations"], CheckStatus.WARN)
            self.assertEqual(by_id["model_card.license_consistency"], CheckStatus.FAIL)

    def test_json_model_card_and_malformed_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            card = Path(tmp) / "model_card.json"
            card.write_text(
                json.dumps(
                    {
                        "provider": "Acme Lab",
                        "license": "Apache-2.0",
                        "training_data": "Curated domain corpus v2",
                        "benchmarks": "F1 = 0.91",
                        "intended_use": "Document extraction",
                        "limitations": "English text only",
                    }
                ),
                encoding="utf-8",
            )
            _, ok_results = audit_model_card(card, manifest_license="Apache-2.0")
            self.assertTrue(all(r.status == CheckStatus.PASS for r in ok_results))

            bad_card = Path(tmp) / "bad_card.json"
            bad_card.write_text("{invalid json", encoding="utf-8")
            _, bad_results = audit_model_card(bad_card)
            self.assertEqual(bad_results[0].status, CheckStatus.FAIL)


if __name__ == "__main__":
    unittest.main()
