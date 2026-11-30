#!/usr/bin/env python3
"""
Pre-Ingestion MCP Scoring, Cross-Layer Correlation & OWASP SAMM/DSOMM Triage Server.

Dual-Mode Execution:
1. MCP Server Mode (stdio): Exposes `triage_staged_artifacts` as a standard Model Context Protocol tool.
2. CI Batch Mode (`--stage-dir`): Parses staged SARIF/JSON scanner artifacts, correlates cross-layer
   toxic paths (SAST + SCA + DAST), computes OWASP SAMM/DSOMM maturity scores, writes CSV/JSON
   benchmark metrics, and enforces the configured CI quality gate.
"""

import argparse
import csv
import json
import re
import sys
from pathlib import Path
from typing import Any

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    FastMCP = None

mcp = FastMCP("secops-preingestion-triage-brain") if FastMCP else None

WEB_EXPLOITABLE_CWES = {"79", "89", "22", "78", "94", "352", "434", "502", "601", "611", "918", "943"}


def _normalize_cwe(raw_cwe: Any) -> str:
    if not raw_cwe:
        return ""
    match = re.search(r"(\d+)", str(raw_cwe))
    return match.group(1) if match else ""


def parse_staged_artifacts(stage_dir: Path) -> list[dict[str, Any]]:
    """Parses raw SARIF and JSON artifacts across all scanner layers."""
    findings: list[dict[str, Any]] = []

    # 1. SARIF inputs (CodeQL / Semgrep -> code-layer, Scorecard -> governance-posture)
    for pattern, default_layer, prefix in [
        ("*codeql*.sarif", "code-layer", "[SAST]"),
        ("*semgrep*.sarif", "code-layer", "[SAST]"),
        ("*scorecard*.sarif", "governance-posture", "[Supply Chain Posture]"),
    ]:
        for path in stage_dir.rglob(pattern):
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            for run in data.get("runs", []):
                rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", []) if "id" in r}
                for res in run.get("results", []):
                    rule_id = res.get("ruleId", "UNKNOWN")
                    rule_meta = rules.get(rule_id, {})
                    tags = rule_meta.get("properties", {}).get("tags", [])
                    cwe = next((_normalize_cwe(t) for t in tags if "cwe-" in t.lower()), "")
                    level = res.get("level", "warning")
                    sev = {"error": "High", "warning": "Medium", "note": "Low"}.get(level, "Medium")
                    loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                    file_path = loc.get("artifactLocation", {}).get("uri", "")
                    line = loc.get("region", {}).get("startLine", 1)
                    raw_msg = res.get("message", {}).get("text", rule_id).splitlines()[0]
                    findings.append({
                        "layer": default_layer,
                        "tool": path.stem,
                        "rule_id": rule_id,
                        "title": f"{prefix} {raw_msg[:140]}",
                        "severity": sev,
                        "cwe": cwe,
                        "cve": "",
                        "package": "",
                        "file_path": file_path,
                        "line": line,
                        "endpoints": [],
                        "malware": False,
                    })

    # 2. Trivy FS & Container JSON (dependency-layer & container-layer)
    for pattern, layer, prefix in [
        ("trivy-results.json", "dependency-layer", "[SCA]"),
        ("trivy-image-results.json", "container-layer", "[Container]"),
    ]:
        for path in stage_dir.rglob(pattern):
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            for result in data.get("Results", []):
                target = result.get("Target", "")
                for vuln in result.get("Vulnerabilities", []):
                    cve = vuln.get("VulnerabilityID", "")
                    pkg = vuln.get("PkgName", "")
                    installed = vuln.get("InstalledVersion", "")
                    sev = vuln.get("Severity", "MEDIUM").capitalize()
                    if sev not in ("Critical", "High", "Medium", "Low"):
                        sev = "Medium"
                    cwes = vuln.get("CweIDs") or []
                    cwe = _normalize_cwe(cwes[0]) if cwes else ""
                    is_mal = cve.startswith("MAL-") or "malicious" in vuln.get("Title", "").lower()
                    findings.append({
                        "layer": layer,
                        "tool": "trivy",
                        "rule_id": cve,
                        "title": f"{prefix}: {pkg}@{installed}] {vuln.get('Title', cve)[:110]}",
                        "severity": "Critical" if is_mal else sev,
                        "cwe": cwe,
                        "cve": cve,
                        "package": pkg,
                        "file_path": target,
                        "line": 1,
                        "endpoints": [],
                        "malware": is_mal,
                    })

    # 3. Checkov JSON (iac-cicd-layer)
    for path in stage_dir.rglob("*results_json.json"):
        raw_ckv = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        reports = raw_ckv if isinstance(raw_ckv, list) else [raw_ckv]
        for rep in reports:
            for check in rep.get("results", {}).get("failed_checks", []):
                cid = check.get("check_id", "CKV_UNKNOWN")
                is_secret = "SECRET" in cid.upper()
                findings.append({
                    "layer": "iac-cicd-layer",
                    "tool": "checkov",
                    "rule_id": cid,
                    "title": f"[{'Secret' if is_secret else 'IaC'}] {check.get('check_name', cid)}",
                    "severity": "High" if is_secret else "Medium",
                    "cwe": "798" if is_secret else "",
                    "cve": "",
                    "package": "",
                    "file_path": check.get("file_path", "").lstrip("/"),
                    "line": (check.get("file_line_range") or [1])[0],
                    "endpoints": [],
                    "malware": False,
                })

    # 4. OWASP ZAP JSON (runtime-layer)
    for path in stage_dir.rglob("zap-report.json"):
        zap = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        risk_map = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}
        for site in zap.get("site", []):
            for alert in site.get("alerts", []):
                risk = str(alert.get("riskcode", "1"))
                conf = str(alert.get("confidence", "2"))
                if risk == "0" or conf == "1":
                    continue  # Filter informational & low-confidence heuristic noise
                cwe = _normalize_cwe(alert.get("cweid", ""))
                endpoints = list({
                    f"{i.get('method', 'GET')} {i.get('uri', '/')}"
                    for i in alert.get("instances", [])[:15]
                })
                findings.append({
                    "layer": "runtime-layer",
                    "tool": "owasp-zap",
                    "rule_id": f"ZAP-{alert.get('pluginid', '0')}",
                    "title": f"[DAST] {alert.get('name', 'ZAP Alert')}",
                    "severity": risk_map.get(risk, "Medium"),
                    "cwe": cwe,
                    "cve": "",
                    "package": "",
                    "file_path": "Dockerfile",
                    "line": 1,
                    "endpoints": endpoints,
                    "malware": False,
                })

    return findings


def correlate_and_prioritize(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Deduplicates findings, links static CWEs with live DAST CWEs, and assigns P0-P3 priorities."""
    dast_cwes = {f["cwe"] for f in findings if f["layer"] == "runtime-layer" and f["cwe"]}
    sast_cwes = {f["cwe"] for f in findings if f["layer"] == "code-layer" and f["cwe"]}

    deduped: dict[str, dict[str, Any]] = {}
    toxic_paths = 0

    for item in findings:
        key = f"{item['layer']}|{item['rule_id']}|{item['package']}|{item['file_path']}|{item['line']}"
        if key in deduped:
            continue

        is_toxic_path = bool(item["cwe"] and item["cwe"] in dast_cwes and item["cwe"] in sast_cwes)
        if is_toxic_path:
            toxic_paths += 1

        if item["malware"] or is_toxic_path:
            priority = "P0"
            rationale = (
                "Confirmed Cross-Layer Toxic Path (SAST + Live DAST CWE match)"
                if is_toxic_path
                else "Active Supply-Chain Malware Indicator (OSV MAL-*)"
            )
        elif item["severity"] in ("Critical", "High") and (
            item["layer"] == "runtime-layer" or item["cwe"] in WEB_EXPLOITABLE_CWES
        ):
            priority = "P1"
            rationale = "High-severity exploitable weakness in runtime or web-facing code path"
        elif item["severity"] in ("Critical", "High"):
            priority = "P2"
            rationale = "High-severity static/dependency finding without confirmed live runtime exposure"
        else:
            priority = "P3"
            rationale = "Moderate/low severity backlog item"

        item["priority"] = priority
        item["toxic_path"] = is_toxic_path
        item["rationale"] = rationale
        deduped[key] = item

    triaged_list = list(deduped.values())
    return {
        "raw_count": len(findings),
        "triaged_count": len(triaged_list),
        "noise_reduction_pct": round((1 - len(triaged_list) / max(len(findings), 1)) * 100, 2),
        "confirmed_toxic_paths": toxic_paths,
        "priority_breakdown": {
            p: sum(1 for f in triaged_list if f["priority"] == p) for p in ("P0", "P1", "P2", "P3")
        },
        "findings": triaged_list,
    }


def compute_samm_dsomm_scores(triage_summary: dict[str, Any], enabled_layers: set[str]) -> dict[str, Any]:
    """Computes objective 0-100% OWASP SAMM & DSOMM maturity scores."""
    p0_count = triage_summary["priority_breakdown"]["P0"]

    governance = 100.0 if {"scorecard", "mcp-gate"}.issubset(enabled_layers) else 60.0
    design = 100.0 if "threat-model" in enabled_layers else 40.0
    implementation = 100.0 if {"sast", "sca", "iac"}.issubset(enabled_layers) else 65.0
    verification_base = 100.0 if {"sast", "dast"}.issubset(enabled_layers) else 60.0
    verification = max(0.0, verification_base - min(p0_count * 5.0, 40.0))
    operations = 100.0 if "container" in enabled_layers else 50.0
    samm_overall = round((governance + design + implementation + verification + operations) / 5.0, 2)

    dsomm_static = 100.0 if {"sast", "sca", "iac", "container"}.issubset(enabled_layers) else 70.0
    dsomm_dynamic = 100.0 if "dast" in enabled_layers else 0.0
    dsomm_triage = 100.0 if triage_summary["triaged_count"] > 0 else 80.0
    dsomm_overall = round((dsomm_static + dsomm_dynamic + dsomm_triage) / 3.0, 2)

    return {
        "owasp_samm": {
            "Governance": governance,
            "Design": design,
            "Implementation": implementation,
            "Verification": verification,
            "Operations": operations,
            "Overall_Pct": samm_overall,
        },
        "owasp_dsomm": {
            "Static_Depth": dsomm_static,
            "Dynamic_Depth": dsomm_dynamic,
            "Consolidation_And_Triage": dsomm_triage,
            "Overall_Pct": dsomm_overall,
        },
    }


def export_defectdojo_generic_json(triaged_findings: list[dict[str, Any]], out_path: Path) -> None:
    """Exports pre-triaged findings into DefectDojo's Generic Findings Import JSON schema."""
    dd_findings = []
    for f in triaged_findings:
        tags = [f["priority"].lower(), f["layer"].replace("-layer", ""), f["tool"]]
        if f["toxic_path"]:
            tags.append("toxic-path")
        desc = (
            f"**Pre-Ingestion MCP Priority:** `{f['priority']}` — {f['rationale']}\n\n"
            f"- **Layer:** `{f['layer']}` | **Scanner:** `{f['tool']}`\n"
            f"- **Location:** `{f['file_path']}:{f['line']}`\n"
        )
        if f["endpoints"]:
            desc += "- **Live Runtime Endpoints:**\n" + "\n".join(f"  - `{ep}`" for ep in f["endpoints"][:10])

        entry: dict[str, Any] = {
            "title": f["title"],
            "severity": f["severity"],
            "description": desc,
            "mitigation": f"Remediate {f['rule_id']} in {f['file_path']} (Priority {f['priority']}).",
            "file_path": f["file_path"],
            "line": f["line"],
            "tags": tags,
            "active": True,
            "verified": f["toxic_path"] or f["layer"] == "runtime-layer",
        }
        if f["cwe"] and f["cwe"].isdigit():
            entry["cwe"] = int(f["cwe"])
        if f["cve"]:
            entry["cve"] = f["cve"]
        dd_findings.append(entry)

    out_path.write_text(json.dumps({"findings": dd_findings}, indent=2), encoding="utf-8")


if mcp:

    @mcp.tool()
    def triage_staged_artifacts(stage_dir: str, gate_threshold: str = "P0") -> dict[str, Any]:
        """Parses, correlates, and scores staged scanner outputs and computes OWASP SAMM/DSOMM maturity."""
        raw = parse_staged_artifacts(Path(stage_dir))
        triage = correlate_and_prioritize(raw)
        maturity = compute_samm_dsomm_scores(
            triage, {"sast", "sca", "container", "iac", "scorecard", "dast", "threat-model", "mcp-gate"}
        )
        pb = triage["priority_breakdown"]
        gate_failed = (gate_threshold == "P0" and pb["P0"] > 0) or (
            gate_threshold == "P1" and (pb["P0"] + pb["P1"]) > 0
        )
        return {
            "gate_status": "FAIL" if gate_failed else "PASS",
            "gate_threshold": gate_threshold,
            "summary": {k: v for k, v in triage.items() if k != "findings"},
            "maturity": maturity,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Pre-Ingestion MCP Scoring & Triage Server")
    parser.add_argument("--stage-dir", help="Directory containing staged scanner SARIF/JSON artifacts")
    parser.add_argument("--out-dir", default="mcp-triage-out", help="Directory for output JSON & CSV metrics")
    parser.add_argument("--repo-name", default="unknown-repo", help="Repository name for reporting")
    parser.add_argument("--gate-threshold", default="P0", choices=["P0", "P1", "NONE"], help="CI quality gate")
    args = parser.parse_args()

    if args.stage_dir:
        out_path = Path(args.out_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        raw = parse_staged_artifacts(Path(args.stage_dir))
        triage = correlate_and_prioritize(raw)
        maturity = compute_samm_dsomm_scores(
            triage, {"sast", "sca", "container", "iac", "scorecard", "dast", "threat-model", "mcp-gate"}
        )

        export_defectdojo_generic_json(triage["findings"], out_path / "defectdojo-pretriaged.json")
        report = {
            "repository": args.repo_name,
            "summary": {k: v for k, v in triage.items() if k != "findings"},
            "maturity": maturity,
        }
        (out_path / "mcp-evaluation-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

        with (out_path / "benchmark-metrics.csv").open("w", newline="", encoding="utf-8") as csvf:
            writer = csv.writer(csvf)
            writer.writerow([
                "Repository", "Raw_Findings", "Triaged_Findings", "Noise_Reduction_Pct",
                "Toxic_Paths", "P0", "P1", "P2", "P3", "SAMM_Overall_Pct", "DSOMM_Overall_Pct",
            ])
            pb = triage["priority_breakdown"]
            writer.writerow([
                args.repo_name, triage["raw_count"], triage["triaged_count"], triage["noise_reduction_pct"],
                triage["confirmed_toxic_paths"], pb["P0"], pb["P1"], pb["P2"], pb["P3"],
                maturity["owasp_samm"]["Overall_Pct"], maturity["owasp_dsomm"]["Overall_Pct"],
            ])

        print(json.dumps(report, indent=2))
        p0 = triage["priority_breakdown"]["P0"]
        p1 = triage["priority_breakdown"]["P1"]
        if args.gate_threshold == "P0" and p0 > 0:
            print(f"CI QUALITY GATE FAILED: {p0} P0 finding(s) detected.", file=sys.stderr)
            sys.exit(1)
        if args.gate_threshold == "P1" and (p0 + p1) > 0:
            print(f"CI QUALITY GATE FAILED: {p0} P0 and {p1} P1 finding(s) detected.", file=sys.stderr)
            sys.exit(1)
    else:
        if mcp is None:
            print("Install the MCP SDK first: pip install mcp", file=sys.stderr)
            sys.exit(1)
        mcp.run()


if __name__ == "__main__":
    main()