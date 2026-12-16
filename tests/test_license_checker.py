import unittest

import tests  # noqa: F401
from model_provenance.license_checker import evaluate_license, normalize_spdx
from model_provenance.models import CheckStatus, LicensePolicy


class LicenseCheckerTests(unittest.TestCase):
    def test_normalize_spdx_aliases(self) -> None:
        self.assertEqual(normalize_spdx("apache 2.0"), "Apache-2.0")
        self.assertEqual(normalize_spdx("llama3.1"), "Llama-3.1")
        self.assertEqual(normalize_spdx("cc-by-nc-4.0"), "CC-BY-NC-4.0")
        self.assertEqual(normalize_spdx(""), "Unknown")

    def test_approved_and_denied_licenses(self) -> None:
        self.assertEqual(evaluate_license("MIT")[0].status, CheckStatus.PASS)
        self.assertEqual(evaluate_license("Apache-2.0")[0].status, CheckStatus.PASS)
        self.assertEqual(evaluate_license("CC-BY-NC-4.0")[0].status, CheckStatus.FAIL)
        self.assertEqual(evaluate_license("GPL-3.0-only")[0].status, CheckStatus.FAIL)
        self.assertEqual(evaluate_license("Proprietary")[0].status, CheckStatus.FAIL)

    def test_review_and_unknown_licenses(self) -> None:
        self.assertEqual(evaluate_license("Llama-3.1")[0].status, CheckStatus.WARN)
        self.assertEqual(evaluate_license("OpenRAIL-M")[0].status, CheckStatus.WARN)
        self.assertEqual(evaluate_license("Unknown")[0].status, CheckStatus.FAIL)

        relaxed = LicensePolicy(allow_unknown=True)
        self.assertEqual(evaluate_license("Unknown", relaxed)[0].status, CheckStatus.PASS)

    def test_compound_spdx_expressions(self) -> None:
        or_res = evaluate_license("Apache-2.0 OR GPL-3.0-only")
        self.assertEqual(or_res[0].status, CheckStatus.PASS)

        and_res = evaluate_license("MIT AND CC-BY-NC-4.0")
        self.assertEqual(and_res[0].status, CheckStatus.FAIL)


if __name__ == "__main__":
    unittest.main()
