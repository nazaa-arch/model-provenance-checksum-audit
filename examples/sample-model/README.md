---
license: Apache-2.0
language:
  - en
datasets:
  - acme-open/financial-qa-curated-2025
tags:
  - embeddings
  - provenance-verified
---

# Acme Fin-Embed v2

## Model Details
Developed by Acme Open AI Lab as an enterprise semantic retrieval embedding model.

## Training Data
Trained on curated public financial filings (2018-2025) and de-duplicated synthetic question-answer pairs with PII scrubbing applied.

## Evaluation
Evaluated on MTEB Retrieval (average score 64.8) and internal domain benchmark suites with < 0.4% toxicity false-positive rate.

## Intended Use
Enterprise semantic search, document clustering, and Retrieval-Augmented Generation (RAG) pipelines in English.

## Limitations
Not calibrated for legal advice, medical triage, or non-English regulatory disclosures.
