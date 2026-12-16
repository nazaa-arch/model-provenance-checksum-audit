export type CheckStatus = "PASS" | "WARN" | "FAIL";
export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface ArtifactInput {
  path: string;
  expectedSha256: string;
  actualSha256?: string;
  sizeBytes?: number;
}

export interface LicensePolicy {
  allowedSpdx: string[];
  reviewSpdx: string[];
  deniedSpdx: string[];
  requireCommercialUse: boolean;
  disallowCopyleft: boolean;
  allowUnknown: boolean;
}

export interface ModelCardInput {
  provider: string;
  license: string;
  trainingDataSummary: string;
  evaluationMetrics: string;
  intendedUse: string;
  limitations: string;
}

export interface ProvenanceManifestInput {
  modelId: string;
  version: string;
  provider: string;
  license: string;
  artifacts: ArtifactInput[];
  modelCard: ModelCardInput;
}

export interface CheckResult {
  checkId: string;
  category: "checksum" | "integrity" | "license" | "model_card";
  status: CheckStatus;
  severity: Severity;
  message: string;
  remediation?: string;
}

export interface AuditReport {
  modelId: string;
  version: string;
  provider: string;
  overallStatus: CheckStatus;
  deployAllowed: boolean;
  strictMode: boolean;
  score: number;
  summary: Record<CheckStatus, number>;
  checks: CheckResult[];
}

export const DEFAULT_LICENSE_POLICY: LicensePolicy = {
  allowedSpdx: ["Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC-BY-4.0"],
  reviewSpdx: ["MPL-2.0", "Llama-3.1", "Llama-3.2", "Llama-3.3", "Gemma", "OpenRAIL-M", "Rail-M"],
  deniedSpdx: ["CC-BY-NC-4.0", "CC-BY-NC-SA-4.0", "GPL-2.0-only", "GPL-3.0-only", "AGPL-3.0-only", "Proprietary"],
  requireCommercialUse: true,
  disallowCopyleft: true,
  allowUnknown: false,
};

const LICENSE_META: Record<string, { commercialUse: boolean; copyleft: boolean }> = {
  "Apache-2.0": { commercialUse: true, copyleft: false },
  MIT: { commercialUse: true, copyleft: false },
  "BSD-2-Clause": { commercialUse: true, copyleft: false },
  "BSD-3-Clause": { commercialUse: true, copyleft: false },
  ISC: { commercialUse: true, copyleft: false },
  "MPL-2.0": { commercialUse: true, copyleft: true },
  "GPL-2.0-only": { commercialUse: true, copyleft: true },
  "GPL-3.0-only": { commercialUse: true, copyleft: true },
  "AGPL-3.0-only": { commercialUse: true, copyleft: true },
  "CC-BY-4.0": { commercialUse: true, copyleft: false },
  "CC-BY-NC-4.0": { commercialUse: false, copyleft: false },
  "CC-BY-NC-SA-4.0": { commercialUse: false, copyleft: true },
  "Llama-3.1": { commercialUse: true, copyleft: false },
  "Llama-3.2": { commercialUse: true, copyleft: false },
  "Llama-3.3": { commercialUse: true, copyleft: false },
  Gemma: { commercialUse: true, copyleft: false },
  "OpenRAIL-M": { commercialUse: true, copyleft: false },
  "Rail-M": { commercialUse: true, copyleft: false },
  Proprietary: { commercialUse: false, copyleft: false },
};

const LICENSE_ALIASES: Record<string, string> = {
  "apache 2.0": "Apache-2.0",
  "apache-2.0": "Apache-2.0",
  apache2: "Apache-2.0",
  mit: "MIT",
  "bsd-3-clause": "BSD-3-Clause",
  "cc-by-4.0": "CC-BY-4.0",
  "cc-by-nc-4.0": "CC-BY-NC-4.0",
  "gpl-3.0": "GPL-3.0-only",
  "gpl-3.0-only": "GPL-3.0-only",
  "llama-3.1": "Llama-3.1",
  llama3: "Llama-3.1",
  gemma: "Gemma",
  "openrail-m": "OpenRAIL-M",
};

const UNSAFE_EXTENSIONS = [".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt"];
const HEX64_RE = /^[0-9a-f]{64}$/;

export function normalizeSha256(digest: string): string {
  const cleaned = digest.trim().toLowerCase().replace(/^sha256:/, "").trim();
  if (!HEX64_RE.test(cleaned)) {
    throw new Error("Expected a 64-character hexadecimal SHA-256 digest.");
  }
  return cleaned;
}

export function normalizeSpdx(rawLicense: string): string {
  const trimmed = rawLicense.trim();
  if (!trimmed) return "Unknown";
  const alias = LICENSE_ALIASES[trimmed.toLowerCase()];
  if (alias) return alias;
  const exact = Object.keys(LICENSE_META).find((k) => k.toLowerCase() === trimmed.toLowerCase());
  return exact ?? trimmed;
}

export async function computeBrowserSha256(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  const digestBuffer = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digestBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function evaluateLicense(rawLicense: string, policy: LicensePolicy = DEFAULT_LICENSE_POLICY): CheckResult {
  const spdx = normalizeSpdx(rawLicense);
  if (spdx === "Unknown") {
    return {
      checkId: "license.spdx",
      category: "license",
      status: policy.allowUnknown ? "PASS" : "FAIL",
      severity: policy.allowUnknown ? "INFO" : "CRITICAL",
      message: "Model license is unknown or undeclared.",
      remediation: "Declare an explicit SPDX or verified model license before production deployment.",
    };
  }

  if (policy.deniedSpdx.includes(spdx)) {
    return {
      checkId: "license.spdx",
      category: "license",
      status: "FAIL",
      severity: "CRITICAL",
      message: `License '${spdx}' is explicitly denied by policy.`,
      remediation: "Replace model with a permissively licensed alternative or obtain legal exemption.",
    };
  }

  const meta = LICENSE_META[spdx];
  if (meta) {
    if (policy.requireCommercialUse && !meta.commercialUse) {
      return {
        checkId: "license.spdx",
        category: "license",
        status: "FAIL",
        severity: "CRITICAL",
        message: `License '${spdx}' prohibits unrestricted commercial use.`,
        remediation: "Select a model licensed for commercial production use.",
      };
    }
    if (policy.disallowCopyleft && meta.copyleft && !policy.allowedSpdx.includes(spdx)) {
      return {
        checkId: "license.spdx",
        category: "license",
        status: policy.reviewSpdx.includes(spdx) ? "WARN" : "FAIL",
        severity: policy.reviewSpdx.includes(spdx) ? "MEDIUM" : "HIGH",
        message: `License '${spdx}' introduces copyleft obligations.`,
        remediation: "Complete legal review or switch to a permissive artifact.",
      };
    }
  }

  if (policy.allowedSpdx.includes(spdx)) {
    return {
      checkId: "license.spdx",
      category: "license",
      status: "PASS",
      severity: "INFO",
      message: `License '${spdx}' is approved for production deployment.`,
    };
  }

  if (policy.reviewSpdx.includes(spdx)) {
    return {
      checkId: "license.spdx",
      category: "license",
      status: "WARN",
      severity: "MEDIUM",
      message: `License '${spdx}' requires legal/compliance review (custom AI terms).`,
      remediation: "Verify acceptable-use policy, user thresholds, and attribution clauses.",
    };
  }

  return {
    checkId: "license.spdx",
    category: "license",
    status: "WARN",
    severity: "HIGH",
    message: `Unrecognized license '${spdx}' is not in the approved SPDX allowlist.`,
    remediation: "Map license to a canonical SPDX identifier or obtain legal sign-off.",
  };
}

export function runProvenanceAudit(
  manifest: ProvenanceManifestInput,
  options: { policy?: LicensePolicy; strict?: boolean } = {}
): AuditReport {
  const policy = options.policy ?? DEFAULT_LICENSE_POLICY;
  const strict = Boolean(options.strict);
  const checks: CheckResult[] = [];

  if (manifest.artifacts.length === 0) {
    checks.push({
      checkId: "checksum.artifacts_declared",
      category: "checksum",
      status: "FAIL",
      severity: "HIGH",
      message: "Manifest declares zero model artifacts to verify.",
      remediation: "Add at least one artifact entry with its expected SHA-256 checksum.",
    });
  } else {
    for (const artifact of manifest.artifacts) {
      let expected = "";
      try {
        expected = normalizeSha256(artifact.expectedSha256);
      } catch {
        checks.push({
          checkId: `checksum.format.${artifact.path}`,
          category: "checksum",
          status: "FAIL",
          severity: "HIGH",
          message: `Invalid expected SHA-256 digest for '${artifact.path}'.`,
          remediation: "Provide a valid 64-character hexadecimal SHA-256 digest.",
        });
        continue;
      }

      if (!artifact.actualSha256) {
        checks.push({
          checkId: `checksum.sha256.${artifact.path}`,
          category: "checksum",
          status: "WARN",
          severity: "MEDIUM",
          message: `Pending local file verification for '${artifact.path}'.`,
          remediation: "Select the downloaded weight file or run the Python CLI to verify bytes.",
        });
      } else {
        const actual = normalizeSha256(artifact.actualSha256);
        checks.push(
          actual === expected
            ? {
                checkId: `checksum.sha256.${artifact.path}`,
                category: "checksum",
                status: "PASS",
                severity: "INFO",
                message: `SHA-256 verified for '${artifact.path}'.`,
              }
            : {
                checkId: `checksum.sha256.${artifact.path}`,
                category: "checksum",
                status: "FAIL",
                severity: "CRITICAL",
                message: `SHA-256 mismatch for '${artifact.path}' (expected ${expected.slice(0, 12)}..., got ${actual.slice(0, 12)}...).`,
                remediation: "Reject artifact immediately and re-fetch from trusted upstream.",
              }
        );
      }

      const lower = artifact.path.toLowerCase();
      if (UNSAFE_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
        checks.push({
          checkId: `integrity.serialization.${artifact.path}`,
          category: "integrity",
          status: "WARN",
          severity: "MEDIUM",
          message: `Artifact '${artifact.path}' uses a pickle-backed extension.`,
          remediation: "Prefer .safetensors, .onnx, or .gguf to eliminate arbitrary code execution on load.",
        });
      }
    }
  }

  checks.push(evaluateLicense(manifest.license, policy));

  const card = manifest.modelCard;
  checks.push({
    checkId: "model_card.provider",
    category: "model_card",
    status: card.provider.trim() || manifest.provider.trim() ? "PASS" : "FAIL",
    severity: card.provider.trim() || manifest.provider.trim() ? "INFO" : "HIGH",
    message:
      card.provider.trim() || manifest.provider.trim()
        ? "Developer/provider provenance attributed."
        : "Missing developer/provider attribution.",
    remediation: "Specify the originating organization or maintainer.",
  });

  checks.push({
    checkId: "model_card.training_data",
    category: "model_card",
    status: card.trainingDataSummary.trim().length >= 12 ? "PASS" : "FAIL",
    severity: card.trainingDataSummary.trim().length >= 12 ? "INFO" : "HIGH",
    message:
      card.trainingDataSummary.trim().length >= 12
        ? "Training data / dataset provenance summary present."
        : "Missing training data summary (TRACE Act disclosure gap).",
    remediation: "Document training datasets, base model lineage, or curated data sources.",
  });

  checks.push({
    checkId: "model_card.evaluation",
    category: "model_card",
    status: card.evaluationMetrics.trim().length >= 10 ? "PASS" : "WARN",
    severity: card.evaluationMetrics.trim().length >= 10 ? "INFO" : "MEDIUM",
    message:
      card.evaluationMetrics.trim().length >= 10
        ? "Evaluation benchmarks documented."
        : "Missing quantitative evaluation benchmarks.",
    remediation: "Add benchmark methodology and observed accuracy/safety metrics.",
  });

  checks.push({
    checkId: "model_card.intended_use",
    category: "model_card",
    status: card.intendedUse.trim().length >= 10 ? "PASS" : "WARN",
    severity: card.intendedUse.trim().length >= 10 ? "INFO" : "MEDIUM",
    message:
      card.intendedUse.trim().length >= 10
        ? "Intended use scope documented."
        : "Missing intended use scope.",
    remediation: "Document approved production tasks and out-of-scope uses.",
  });

  checks.push({
    checkId: "model_card.limitations",
    category: "model_card",
    status: card.limitations.trim().length >= 10 ? "PASS" : "WARN",
    severity: card.limitations.trim().length >= 10 ? "INFO" : "MEDIUM",
    message:
      card.limitations.trim().length >= 10
        ? "Limitations and risk disclosures documented."
        : "Missing limitations or bias risk disclosures.",
    remediation: "Document known failure modes and safety mitigations.",
  });

  const manifestLic = normalizeSpdx(manifest.license);
  const cardLic = normalizeSpdx(card.license);
  if (manifestLic !== "Unknown" && cardLic !== "Unknown" && manifestLic !== cardLic) {
    checks.push({
      checkId: "model_card.license_consistency",
      category: "model_card",
      status: "FAIL",
      severity: "HIGH",
      message: `License mismatch: manifest declares '${manifestLic}' while model card declares '${cardLic}'.`,
      remediation: "Reconcile manifest and model card license metadata.",
    });
  }

  const summary: Record<CheckStatus, number> = {
    PASS: checks.filter((c) => c.status === "PASS").length,
    WARN: checks.filter((c) => c.status === "WARN").length,
    FAIL: checks.filter((c) => c.status === "FAIL").length,
  };

  let overallStatus: CheckStatus = "PASS";
  if (summary.FAIL > 0) overallStatus = "FAIL";
  else if (summary.WARN > 0) overallStatus = strict ? "FAIL" : "WARN";

  const penalty = summary.WARN * 10 + summary.FAIL * 25;
  const score = Math.max(0, 100 - penalty);

  return {
    modelId: manifest.modelId,
    version: manifest.version,
    provider: manifest.provider,
    overallStatus,
    deployAllowed: strict ? overallStatus === "PASS" : overallStatus !== "FAIL",
    strictMode: strict,
    score,
    summary,
    checks,
  };
}

export const SAMPLE_PRESETS: Record<string, ProvenanceManifestInput> = {
  "compliant-safetensors": {
    modelId: "acme/fin-embed-v2",
    version: "2.1.0",
    provider: "Acme Open AI Lab",
    license: "Apache-2.0",
    artifacts: [
      {
        path: "model.safetensors",
        expectedSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        actualSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      },
    ],
    modelCard: {
      provider: "Acme Open AI Lab",
      license: "Apache-2.0",
      trainingDataSummary: "Curated public financial filings (2018-2025), filtered for PII and licensed synthetic pairs.",
      evaluationMetrics: "MTEB Retrieval avg 64.8; toxicity false-positive rate < 0.4%.",
      intendedUse: "Enterprise semantic search and RAG document indexing in English.",
      limitations: "Not calibrated for legal advice or non-English regulatory filings.",
    },
  },
  "blocked-nc-pickle": {
    modelId: "community/vision-classify-exp",
    version: "0.9.3",
    provider: "",
    license: "CC-BY-NC-4.0",
    artifacts: [
      {
        path: "weights.pkl",
        expectedSha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        actualSha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      },
    ],
    modelCard: {
      provider: "",
      license: "MIT",
      trainingDataSummary: "",
      evaluationMetrics: "",
      intendedUse: "Research only",
      limitations: "",
    },
  },
};
