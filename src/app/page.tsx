"use client";

import React, { useMemo, useState } from "react";
import {
  computeBrowserSha256,
  ProvenanceManifestInput,
  runProvenanceAudit,
  SAMPLE_PRESETS,
} from "../lib/provenance";

export default function ProvenanceDashboardPage() {
  const [manifest, setManifest] = useState<ProvenanceManifestInput>(
    SAMPLE_PRESETS["compliant-safetensors"]
  );
  const [strictMode, setStrictMode] = useState(false);
  const [hashingStatus, setHashingStatus] = useState<string>("");

  const report = useMemo(
    () => runProvenanceAudit(manifest, { strict: strictMode }),
    [manifest, strictMode]
  );

  const primaryArtifact = manifest.artifacts[0] ?? {
    path: "model.safetensors",
    expectedSha256: "",
    actualSha256: "",
  };

  async function handleFileSelect(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setHashingStatus(`Computing SHA-256 for ${file.name}...`);
    const digest = await computeBrowserSha256(file);
    setManifest((prev) => ({
      ...prev,
      artifacts: [
        {
          path: file.name,
          expectedSha256: prev.artifacts[0]?.expectedSha256 || digest,
          actualSha256: digest,
          sizeBytes: file.size,
        },
      ],
    }));
    setHashingStatus(`Computed sha256:${digest}`);
  }

  return (
    <main className="container">
      <header className="header">
        <div>
          <h1 className="title">Model Provenance &amp; Checksum Audit Client</h1>
          <p className="subtitle">
            TRACE-Act-inspired pre-deployment gate verifying SHA-256 weight integrity, SPDX
            licensing, serialization safety, and model card disclosures.
          </p>
        </div>
        <div className="btn-row">
          <button
            type="button"
            className="btn"
            onClick={() => setManifest(SAMPLE_PRESETS["compliant-safetensors"])}
          >
            Load Compliant Preset
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setManifest(SAMPLE_PRESETS["blocked-nc-pickle"])}
          >
            Load Blocked Preset
          </button>
          <button
            type="button"
            className={`btn ${strictMode ? "primary" : ""}`}
            onClick={() => setStrictMode((v) => !v)}
            aria-pressed={strictMode}
          >
            Strict Mode: {strictMode ? "ON" : "OFF"}
          </button>
        </div>
      </header>

      <section className="gate-banner" aria-live="polite">
        <div>
          <div className="muted">Deployment Gate Decision</div>
          <strong style={{ fontSize: "1.25rem" }}>
            {report.modelId} ({report.version})
          </strong>{" "}
          <span className={`badge ${report.overallStatus}`}>{report.overallStatus}</span>
          <div className="muted" style={{ marginTop: "0.25rem" }}>
            {report.deployAllowed
              ? "Approved for staging/production promotion."
              : "Deployment blocked until failing checks are remediated."}
          </div>
        </div>
        <div style={{ textAlign: "right" }}>
          <div className="muted">Compliance Score</div>
          <strong style={{ fontSize: "1.6rem" }}>{report.score}/100</strong>
          <div className="muted">
            PASS {report.summary.PASS} · WARN {report.summary.WARN} · FAIL {report.summary.FAIL}
          </div>
        </div>
      </section>

      <section className="grid">
        <div className="card">
          <h2>1. Artifact &amp; License Metadata</h2>
          <div className="field">
            <label htmlFor="model-id">Model ID</label>
            <input
              id="model-id"
              value={manifest.modelId}
              onChange={(e) => setManifest({ ...manifest, modelId: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="provider">Provider / Developer</label>
            <input
              id="provider"
              value={manifest.provider}
              onChange={(e) =>
                setManifest({
                  ...manifest,
                  provider: e.target.value,
                  modelCard: { ...manifest.modelCard, provider: e.target.value },
                })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="license">Declared License (SPDX)</label>
            <input
              id="license"
              value={manifest.license}
              onChange={(e) => setManifest({ ...manifest, license: e.target.value })}
            />
          </div>
          <div className="field">
            <label htmlFor="artifact-path">Artifact Filename</label>
            <input
              id="artifact-path"
              className="mono"
              value={primaryArtifact.path}
              onChange={(e) =>
                setManifest({
                  ...manifest,
                  artifacts: [{ ...primaryArtifact, path: e.target.value }],
                })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="expected-sha">Expected SHA-256 Digest</label>
            <input
              id="expected-sha"
              className="mono"
              value={primaryArtifact.expectedSha256}
              onChange={(e) =>
                setManifest({
                  ...manifest,
                  artifacts: [{ ...primaryArtifact, expectedSha256: e.target.value }],
                })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="local-file">Verify Local File via Web Crypto SHA-256</label>
            <input id="local-file" type="file" onChange={handleFileSelect} />
            {hashingStatus && <span className="muted mono">{hashingStatus}</span>}
          </div>
        </div>

        <div className="card">
          <h2>2. TRACE-Act Model Card Disclosures</h2>
          <div className="field">
            <label htmlFor="card-license">Model Card License</label>
            <input
              id="card-license"
              value={manifest.modelCard.license}
              onChange={(e) =>
                setManifest({
                  ...manifest,
                  modelCard: { ...manifest.modelCard, license: e.target.value },
                })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="training-data">Training Data Provenance Summary</label>
            <textarea
              id="training-data"
              rows={2}
              value={manifest.modelCard.trainingDataSummary}
              onChange={(e) =>
                setManifest({
                  ...manifest,
                  modelCard: { ...manifest.modelCard, trainingDataSummary: e.target.value },
                })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="eval-metrics">Evaluation Benchmarks</label>
            <textarea
              id="eval-metrics"
              rows={2}
              value={manifest.modelCard.evaluationMetrics}
              onChange={(e) =>
                setManifest({
                  ...manifest,
                  modelCard: { ...manifest.modelCard, evaluationMetrics: e.target.value },
                })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="intended-use">Intended Use Scope</label>
            <input
              id="intended-use"
              value={manifest.modelCard.intendedUse}
              onChange={(e) =>
                setManifest({
                  ...manifest,
                  modelCard: { ...manifest.modelCard, intendedUse: e.target.value },
                })
              }
            />
          </div>
          <div className="field">
            <label htmlFor="limitations">Limitations &amp; Risk Disclosures</label>
            <input
              id="limitations"
              value={manifest.modelCard.limitations}
              onChange={(e) =>
                setManifest({
                  ...manifest,
                  modelCard: { ...manifest.modelCard, limitations: e.target.value },
                })
              }
            />
          </div>
        </div>
      </section>

      <section aria-labelledby="audit-results-heading">
        <h2 id="audit-results-heading" style={{ marginBottom: "0.75rem" }}>
          Audit Check Results
        </h2>
        <div
          tabIndex={0}
          role="region"
          aria-labelledby="audit-results-heading"
          className="table-wrap"
        >
          <table>
            <thead>
              <tr>
                <th scope="col">Check ID</th>
                <th scope="col">Category</th>
                <th scope="col">Status</th>
                <th scope="col">Severity</th>
                <th scope="col">Finding &amp; Remediation</th>
              </tr>
            </thead>
            <tbody>
              {report.checks.map((check) => (
                <tr key={check.checkId}>
                  <th scope="row" className="mono">
                    {check.checkId}
                  </th>
                  <td data-label="Category">{check.category}</td>
                  <td data-label="Status">
                    <span className={`badge ${check.status}`}>{check.status}</span>
                  </td>
                  <td data-label="Severity">{check.severity}</td>
                  <td data-label="Finding">
                    <div>{check.message}</div>
                    {check.status !== "PASS" && check.remediation && (
                      <div className="muted" style={{ marginTop: "0.25rem" }}>
                        Remediation: {check.remediation}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}
