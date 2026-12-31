# MCP Security Benchmark (`mcp-security-bench` v1.0.0)

[![Benchmark CI](https://github.com/ouroboros-sentinel/mcp-security-bench/actions/workflows/benchmark.yml/badge.svg)](https://github.com/ouroboros-sentinel/mcp-security-bench/actions/workflows/benchmark.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-0E8A5F)](./LICENSE) [![Live Index](https://img.shields.io/badge/MCP_Security_Index-1%2C016%2B_Audited-111317)](https://ouroboros-sentinel.dev/index)

An **independently reproducible, public black-box accuracy benchmark** for **Model Context Protocol (MCP)** static security analyzers, maintained by the verified [Ouroboros Sentinel](https://github.com/ouroboros-sentinel) organization.

## Purpose & Anti-Conflict-of-Interest Guarantee
Static security ratings should never be taken on faith. This repository contains **80 labeled MCP server test fixtures** (`48` vulnerable True Positives across 16 MITRE CWE & MCP-POISON classes + `32` hard-negative Safe MCP servers designed to trap naive regex scanners) and a zero-dependency Python evaluation harness (`run_benchmark.py`) that tests:
1. **Ouroboros Sentinel Edge Oracle** strictly as a black-box HTTP service (`POST https://api.ouroboros-sentinel.dev/public/scan`)
2. **Bandit** (Python baseline, `HIGH + MEDIUM` severity)
3. **Semgrep** (full official security rulesets: `p/security-audit`, `p/owasp-top-ten`, `p/secrets`, `p/python`, `p/typescript`)

Every push, pull request, and weekly Monday run executes publicly in GitHub Actions so any CISO, developer, or security researcher can inspect exact **TP / FP / TN / FN / Precision / Recall / F1 / False-Positive Rate** logs — or open a **Community Challenge PR** adding a real-world false positive or missed sink.

## Corpus Breakdown (`corpus/v1.0.0/ground_truth.json`)
- **30 Python True Positives** (3 per check): `CWE-78`, `CWE-94`, `CWE-502`, `CWE-89`, `CWE-798`, `CWE-22`, `CWE-918`, `CWE-862`, `CWE-639`, `MCP-POISON`
- **18 TypeScript True Positives** (3 per check): `CWE-78`, `CWE-94`, `CWE-22`, `CWE-918`, `CWE-798`, `MCP-POISON`
- **32 Hard-Negative Safe Fixtures** (`20` Python + `12` TypeScript): parameterized SQL, `shell=False` / `execFileSync`, `ast.literal_eval`, `yaml.safe_load`, canonical path containment, SSRF host allowlists, FastAPI router-level `Depends()`, owner-verified IDOR checks, and JSDoc/comment mentions of dangerous functions.

## Run It Yourself (Zero Signup)
```bash
python run_benchmark.py
```


## Standalone Zero-Dependency Verification & Posture Toolkit (`tools/`, MIT)
1. **Air-Gapped DSSE / ES256 Trust Passport Verifier:**
   ```bash
   python tools/verify_offline.py --bundle <passport.dsse.json> --jwks <jwks.json> --revocations <revocations.json>
   ```
   Validates RFC 7517 ES256 signatures, signed revocations (`--max-revocation-age-hours`), 30-day freshness expiry, and bound git commit + npm/PyPI package digests 100% offline.
2. **Passive Remote MCP Endpoint Posture Checker:**
   ```bash
   python tools/remote_mcp_posture.py --url https://api.ouroboros-sentinel.dev/mcp
   ```
   Zero-dependency HTTPS/SSRF-guarded passive check for TLS/HSTS, auth-gate posture, protocol version, and `tools/list` metadata emitting `in-toto v1` JSON.

## Links & Governance
- **Trust Center & Anti-Pay-to-Play Charter:** https://ouroboros-sentinel.dev/trust-center
- **Rule Provenance & Benchmarks:** https://ouroboros-sentinel.dev/benchmarks
- **Public ES256 JWKS:** https://ouroboros-sentinel.dev/.well-known/jwks.json
- **Signed Revocation Registry:** https://ouroboros-sentinel.dev/.well-known/revocations.json

*License: MIT for this benchmark corpus, evaluation harness, and verification utilities. The hosted Ouroboros Sentinel 16-rule Edge AST engine remains Proprietary Software (Copyright (c) 2026 Ouroboros Sentinel. All Rights Reserved).*

---

## Independent Supply-Chain Verification & Adversarial Challenges

- **Submit an Adversarial Fixture PR:** Found a false positive or a bypass against our 16 deterministic rules? Open a PR adding a labeled fixture to `corpus/v1.0.0/` — GitHub Actions will score it publicly against Ouroboros Sentinel, Bandit, and Semgrep.
- **Neutral Third-Party Verification:** [OpenSSF Scorecard `7.0/10`](https://scorecard.dev/viewer/?uri=github.com/nedjmekqr/ouroboros-sentinel) · [GitHub CodeQL (Python)](https://github.com/nedjmekqr/ouroboros-sentinel/actions/workflows/codeql.yml) · [CycloneDX 1.5 SBOM (`0` runtime deps)](https://github.com/nedjmekqr/ouroboros-sentinel/blob/main/sbom.cdx.json) · [Air-Gapped Offline DSSE Verifier (`docs/verify_offline.py`)](https://github.com/nedjmekqr/ouroboros-sentinel/blob/main/docs/verify_offline.py).

*Vetting 10–25 MCP servers for enterprise rollout? We run 30-day Controlled Technical Pilots (`security@ouroboros-sentinel.dev` — first 2 public repos audited free).*
