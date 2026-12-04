# Claim — CAIN-A75-056 Benchmark Evidence Review

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

**Deliverable.** A bounded engine run on the buyer's sample: findings, a written report, and a SHA-256 artifact manifest. The manifest is unsigned: it is not a signature and not an attestation.

**Scope.** One incident or action sample; one evidence package; verifier included.

## What this repository proves

- The sample in `sample/` is a real engine run for this SKU.
- Its Ed25519 attestation verifies offline: `cd sample/signed-sample && python3 -I verify_offline.py` → `VERIFIED_RUN`, 0 failures (result captured in `EVIDENCE.json`).
- The published rules in `rules/rules.py` are the rules the engine applies.

## What it does not prove

- It is **one bounded sample**, not a production assessment of any system.
- The artifact `manifest.json` is a SHA-256 integrity record, **not a signature**.
- It is **not** a third-party audit, SOC 2, ISO certification, legal opinion or insurance underwriting.
- No vendor partnership or integration is claimed.
- The parent bundle is not OMEGA-sealed (it predates the scheme); no sealed-corpus claim is made.

## Exclusions

- No vendor integration or partnership is included or implied.
- No legal, tax, clinical, insurance or safety certification advice.
- No third-party audit, SOC 2 report, ISO certification or patent filing.
- No production write access; work runs on samples the buyer supplies.
- No 24/7 response unless a separate retainer is signed.
