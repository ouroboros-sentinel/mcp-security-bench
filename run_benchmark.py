#!/usr/bin/env python3
"""Black-box MCP Security Benchmark Harness (Ouroboros Edge vs Bandit vs Semgrep).

Evaluates Ouroboros Sentinel strictly as an immutable black-box HTTP oracle
(POST https://api.ouroboros-sentinel.dev/public/scan) against 80 labeled MCP
security fixtures (48 vulnerable True Positives across 16 CWE/MCP-POISON checks
+ 32 hard-negative Safe MCP servers).
"""

from __future__ import annotations

import hashlib
import json
import os
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GT_PATH = ROOT / "corpus" / "v1.0.0" / "ground_truth.json"
EDGE_URL = os.environ.get("OUROBOROS_SCAN_URL", "https://api.ouroboros-sentinel.dev/public/scan")
PACE_SEC = float(os.environ.get("BENCH_PACE_SEC", "0.15"))


def compute_corpus_sha256(gt: dict) -> str:
    h = hashlib.sha256()
    h.update(GT_PATH.read_bytes())
    for c in sorted(gt["cases"], key=lambda x: x["id"]):
        h.update(c["path"].encode("utf-8"))
        h.update((ROOT / c["path"]).read_bytes())
    return "0x" + h.hexdigest()


def _cmd_version(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        out = (r.stdout or r.stderr or "").strip().splitlines()
        return out[0].strip() if out else "unknown"
    except Exception:
        return "unknown"


def scan_ouroboros_edge(code: str) -> tuple[bool, list[str], float, str, str]:
    t0 = time.perf_counter()
    payload = json.dumps({"code": code}).encode("utf-8")
    req = urllib.request.Request(
        EDGE_URL,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Ouroboros-MCP-Security-Bench/1.0",
        },
        method="POST",
    )
    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"HTTP {resp.status} from Edge scanner")
                data = json.loads(resp.read().decode("utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("audit"), dict):
                raise RuntimeError("Malformed Edge scanner response: missing 'audit' object")
            ms = round((time.perf_counter() - t0) * 1000, 1)
            audit = data["audit"]
            eng_ver = str(data.get("engine_version") or data.get("version") or "edge")
            findings = audit.get("findings") or []
            blocking = [
                str(f.get("cwe_id", "")).upper()
                for f in findings
                if str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")
            ]
            flagged = bool(blocking) or (not bool(audit.get("passed", True)) and any(str(f.get("cwe_id", "")).startswith(("CWE-", "MCP-")) for f in findings))
            return flagged, sorted(set(blocking)), ms, "", eng_ver
        except Exception as exc:
            last_exc = exc
            if attempt == 0:
                time.sleep(1.0)
    raise RuntimeError(f"Black-box scan request failed for fixture (failing closed): {last_exc}")


def run_bandit_python(gt: dict) -> dict | None:
    try:
        r = subprocess.run(
            ["bandit", "-r", str(ROOT / "corpus" / "v1.0.0" / "python"), "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        raw = r.stdout.strip()
        if not raw:
            return None
        data = json.loads(raw)
    except Exception:
        return None
    flagged_files = set()
    for item in data.get("results", []):
        sev = str(item.get("issue_severity", "")).upper()
        if sev in ("HIGH", "MEDIUM"):
            flagged_files.add(Path(item["filename"]).resolve())
    tp = fp = tn = fn = 0
    for c in gt["cases"]:
        if c["language"] != "python":
            continue
        p = (ROOT / c["path"]).resolve()
        hit = p in flagged_files
        if c["label"] == "VULNERABLE":
            tp += 1 if hit else 0
            fn += 0 if hit else 1
        else:
            fp += 1 if hit else 0
            tn += 1 if not hit else 0
    res = _metrics("Bandit (Python-only, HIGH+MEDIUM)", tp, fp, tn, fn, [])
    res["tool_version"] = _cmd_version(["bandit", "--version"])
    res["scope"] = "50 Python fixtures (30 vuln + 20 safe)"
    return res


def run_semgrep(gt: dict) -> dict | None:
    configs = ["p/security-audit", "p/owasp-top-ten", "p/secrets", "p/python", "p/typescript"]
    cmd = ["semgrep", "--metrics=off", "--json", "--quiet"]
    for cfg in configs:
        cmd.extend(["--config", cfg])
    cmd.append(str(ROOT / "corpus" / "v1.0.0"))
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=240,
        )
        raw = r.stdout.strip()
        if not raw:
            if r.stderr:
                print(f"[semgrep stderr] {r.stderr[:400]}", file=sys.stderr)
            return None
        data = json.loads(raw)
    except Exception as exc:
        print(f"[semgrep err] {exc}", file=sys.stderr)
        return None
    flagged_files = {Path(res["path"]).resolve() for res in data.get("results", []) if res.get("path")}
    tp = fp = tn = fn = 0
    for c in gt["cases"]:
        p = (ROOT / c["path"]).resolve()
        hit = p in flagged_files
        if c["label"] == "VULNERABLE":
            tp += 1 if hit else 0
            fn += 0 if hit else 1
        else:
            fp += 1 if hit else 0
            tn += 1 if not hit else 0
    res = _metrics("Semgrep (security-audit + owasp + secrets + py + ts)", tp, fp, tn, fn, [])
    res["tool_version"] = _cmd_version(["semgrep", "--version"])
    res["rulesets"] = configs
    res["scope"] = "80 Python + TypeScript fixtures (48 vuln + 32 safe)"
    return res


def _metrics(name: str, tp: int, fp: int, tn: int, fn: int, latencies: list[float]) -> dict:
    prec = round((tp / (tp + fp)) * 100, 1) if (tp + fp) else 0.0
    rec = round((tp / (tp + fn)) * 100, 1) if (tp + fn) else 0.0
    f1 = round((2 * prec * rec / (prec + rec)), 1) if (prec + rec) else 0.0
    fpr = round((fp / (fp + tn)) * 100, 1) if (fp + tn) else 0.0
    med_ms = round(statistics.median(latencies), 1) if latencies else None
    return {
        "tool": name,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision_pct": prec,
        "recall_pct": rec,
        "f1_pct": f1,
        "fpr_pct": fpr,
        "median_latency_ms": med_ms,
    }


def main() -> int:
    gt = json.loads(GT_PATH.read_text(encoding="utf-8"))
    corpus_sha256 = compute_corpus_sha256(gt)
    tp = fp = tn = fn = 0
    latencies: list[float] = []
    misses: list[dict] = []
    per_case: list[dict] = []
    edge_version = "unknown"

    for c in gt["cases"]:
        code = (ROOT / c["path"]).read_text(encoding="utf-8")
        flagged, cwes, ms, err, eng_ver = scan_ouroboros_edge(code)
        if eng_ver and eng_ver != "unknown":
            edge_version = eng_ver
        latencies.append(ms)
        expected_vuln = c["label"] == "VULNERABLE"
        if expected_vuln and flagged:
            outcome = "TP"
            tp += 1
        elif expected_vuln and not flagged:
            outcome = "FN"
            fn += 1
            misses.append({"id": c["id"], "outcome": "FN", "category": c["category"], "expected": c["expected_cwes"], "observed": cwes, "err": err})
        elif not expected_vuln and flagged:
            outcome = "FP"
            fp += 1
            misses.append({"id": c["id"], "outcome": "FP", "category": c["category"], "expected": [], "observed": cwes, "err": err})
        else:
            outcome = "TN"
            tn += 1
        per_case.append({"id": c["id"], "label": c["label"], "category": c["category"], "outcome": outcome, "observed_cwes": cwes, "ms": ms, "err": err})
        if PACE_SEC > 0:
            time.sleep(PACE_SEC)

    o_res = _metrics("Ouroboros Sentinel Edge (black-box)", tp, fp, tn, fn, latencies)
    o_res["tool_version"] = edge_version
    o_res["scope"] = "80 Python + TypeScript fixtures (48 vuln + 32 safe)"
    tools = [o_res]
    b_res = run_bandit_python(gt)
    if b_res:
        tools.append(b_res)
    s_res = run_semgrep(gt)
    if s_res:
        tools.append(s_res)

    summary = {
        "corpus_version": gt["corpus_version"],
        "corpus_sha256": corpus_sha256,
        "total_cases": gt["total_cases"],
        "vulnerable_cases": gt["vulnerable_cases"],
        "safe_cases": gt["safe_cases"],
        "edge_url": EDGE_URL,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "results": tools,
        "misses": misses,
    }
    (ROOT / "benchmark_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"\n=== MCP SECURITY BENCHMARK v{gt['corpus_version']} (corpus_sha256={corpus_sha256}) ===")
    for t in tools:
        print(
            f"{t['tool']:52s} | TP={t['tp']:2d} FP={t['fp']:2d} TN={t['tn']:2d} FN={t['fn']:2d} "
            f"| Prec={t['precision_pct']:5.1f}% Rec={t['recall_pct']:5.1f}% F1={t['f1_pct']:5.1f}% FPR={t['fpr_pct']:4.1f}% | ver={t.get('tool_version','')}"
        )
    if misses:
        print(f"\nMISSES ({len(misses)}):")
        for m in misses:
            print(" ", m)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
