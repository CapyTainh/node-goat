#!/usr/bin/env python3
"""
Pre-Ingestion MCP Scoring, Cross-Layer Correlation & Finding-Aware OWASP SAMM/DSOMM Engine.

Capabilities:
1. Ingests & normalizes all 6 CI/CD scanner layers (CodeQL, Semgrep, Trivy FS, Trivy Image,
   Checkov, OpenSSF Scorecard, and OWASP ZAP).
2. Deduplicates repeated CVEs/rules across files/packages and correlates static SAST CWEs
   with live DAST CWEs to surface Confirmed Cross-Layer Toxic Paths (P0).
3. Computes Finding-Aware OWASP SAMM v2 & Scoped 8-Axis DSOMM maturity scores (50% active
   control coverage + 50% empirical finding hygiene).
4. Exports DefectDojo Generic Findings JSON, dissertation CSV/JSON metrics, and a management
   PDF report (`management-maturity-report.pdf`) with an 8-axis OWASP DSOMM circular heatmap.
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
    """Parses raw SARIF and JSON artifacts across all 6 scanner layers."""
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
                    if not cwe:
                        cwe = _normalize_cwe(rule_id)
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
                    continue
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
    """Deduplicates repeated CVEs/rules, links SAST + DAST CWEs into P0 Toxic Paths, and assigns P0-P3."""
    dast_cwes = {f["cwe"] for f in findings if f["layer"] == "runtime-layer" and f["cwe"]}
    sast_cwes = {f["cwe"] for f in findings if f["layer"] == "code-layer" and f["cwe"]}

    deduped: dict[str, dict[str, Any]] = {}
    for item in findings:
        key = (
            f"{item['layer']}|{item['cve']}|{item['package']}"
            if item["cve"]
            else f"{item['layer']}|{item['rule_id']}|{item['file_path']}|{item['line']}"
        )
        if key in deduped:
            deduped[key]["occurrences"] += 1
            continue

        is_toxic_path = bool(item["cwe"] and item["cwe"] in dast_cwes and item["cwe"] in sast_cwes)

        if item["malware"] or is_toxic_path:
            priority = "P0"
            rationale = (
                f"Confirmed Cross-Layer Toxic Path (CWE-{item['cwe']} found in both SAST & Live DAST)"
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

        item["occurrences"] = 1
        item["priority"] = priority
        item["toxic_path"] = is_toxic_path
        item["rationale"] = rationale
        deduped[key] = item

    triaged_list = list(deduped.values())
    toxic_paths = sum(1 for f in triaged_list if f["toxic_path"])
    layer_breakdown = {}
    for f in triaged_list:
        layer_breakdown[f["layer"]] = layer_breakdown.get(f["layer"], 0) + 1

    return {
        "raw_count": len(findings),
        "triaged_count": len(triaged_list),
        "noise_reduction_pct": round((1 - len(triaged_list) / max(len(findings), 1)) * 100, 2),
        "confirmed_toxic_paths": toxic_paths,
        "layer_breakdown": layer_breakdown,
        "priority_breakdown": {
            p: sum(1 for f in triaged_list if f["priority"] == p) for p in ("P0", "P1", "P2", "P3")
        },
        "findings": triaged_list,
    }


def compute_samm_dsomm_scores(triage_summary: dict[str, Any], enabled_layers: set[str]) -> dict[str, Any]:
    """
    Finding-Aware OWASP SAMM & DSOMM Maturity Scoring:
    - 50% Control Coverage (L1-L3): Earned by active automated security controls in CI.
    - 50% Empirical Hygiene (L3-L5): Earned by low open P0/P1/P2 finding density in each layer.
    """
    findings = triage_summary["findings"]
    pb = triage_summary["priority_breakdown"]

    def _layer_crit_high(layer_name: str) -> int:
        return sum(1 for f in findings if f["layer"] == layer_name and f["severity"] in ("Critical", "High"))

    def _hygiene_score(crit_high_count: int, p0_penalty: int = 0) -> float:
        base = 50.0 - min(crit_high_count * 2.5, 35.0) - min(p0_penalty * 10.0, 15.0)
        return max(5.0, round(base, 1))

    gov_ctrl = 50.0 if {"scorecard", "mcp-gate"}.issubset(enabled_layers) else 30.0
    governance = round(gov_ctrl + _hygiene_score(_layer_crit_high("governance-posture")), 1)

    design_ctrl = 50.0 if "threat-model" in enabled_layers else 20.0
    design = round(design_ctrl + (35.0 if pb["P0"] == 0 else 15.0), 1)

    impl_ctrl = 50.0 if {"sast", "sca", "iac"}.issubset(enabled_layers) else 30.0
    impl_issues = _layer_crit_high("code-layer") + _layer_crit_high("dependency-layer") + _layer_crit_high("iac-cicd-layer")
    implementation = round(impl_ctrl + _hygiene_score(impl_issues, pb["P0"]), 1)

    ver_ctrl = 50.0 if {"sast", "dast"}.issubset(enabled_layers) else 30.0
    verification = round(ver_ctrl + _hygiene_score(_layer_crit_high("runtime-layer"), pb["P0"]), 1)

    ops_ctrl = 50.0 if "container" in enabled_layers else 25.0
    operations = round(ops_ctrl + _hygiene_score(_layer_crit_high("container-layer")), 1)

    samm_overall = round((governance + design + implementation + verification + operations) / 5.0, 2)

    axes_pct = {
        "Static_Depth_Apps": round((50.0 if "sast" in enabled_layers else 0.0) + _hygiene_score(_layer_crit_high("code-layer"), pb["P0"]), 1),
        "Static_Depth_Infra": round((50.0 if "iac" in enabled_layers else 0.0) + _hygiene_score(_layer_crit_high("iac-cicd-layer")), 1),
        "Dynamic_Depth_Apps": round((50.0 if "dast" in enabled_layers else 0.0) + _hygiene_score(_layer_crit_high("runtime-layer"), pb["P0"]), 1),
        "Dynamic_Depth_Container": round((50.0 if "container" in enabled_layers else 0.0) + _hygiene_score(_layer_crit_high("container-layer")), 1),
        "Patch_Management_SCA": round((50.0 if "sca" in enabled_layers else 0.0) + _hygiene_score(_layer_crit_high("dependency-layer")), 1),
        "Build_And_Source_Control": governance,
        "Design_Threat_Modeling": design,
        "Consolidation_And_Gate": round(50.0 + (50.0 if pb["P0"] == 0 else 20.0), 1),
    }
    dsomm_overall = round(sum(axes_pct.values()) / len(axes_pct), 2)
    axes_levels = {k: max(1, min(5, round(v / 20.0))) for k, v in axes_pct.items()}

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
            **axes_pct,
            "Levels_L1_L5": axes_levels,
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
            f"- **Layer:** `{f['layer']}` | **Scanner:** `{f['tool']}` | **Occurrences Collapsed:** `{f['occurrences']}`\n"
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


def generate_executive_pdf(repo_name: str, triage: dict[str, Any], maturity: dict[str, Any], out_dir: Path) -> None:
    """Generates an Executive Management PDF with an 8-axis OWASP DSOMM Circular Heatmap."""
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
        from fpdf import FPDF
    except ImportError:
        return

    levels_map = maturity["owasp_dsomm"]["Levels_L1_L5"]
    labels = [k.replace("_", " ") for k in levels_map.keys()]
    levels = list(levels_map.values())
    n = len(labels)
    angles = np.linspace(0, 2 * np.pi, n, endpoint=False)
    width = (2 * np.pi) / n

    fig, ax = plt.subplots(figsize=(7.2, 7.2), subplot_kw={"projection": "polar"})
    ax.set_theta_offset(np.pi / 2)
    ax.set_theta_direction(-1)

    for ring in range(1, 6):
        colors = ["#2b6cb0" if lvl >= ring else "#edf2f7" for lvl in levels]
        ax.bar(angles, [1] * n, width=width, bottom=ring - 1, color=colors, edgecolor="#4a5568", linewidth=0.9)

    ax.set_ylim(0, 5)
    ax.set_yticks([1, 2, 3, 4, 5])
    ax.set_yticklabels(["L1", "L2", "L3", "L4", "L5"], fontsize=8, color="#2d3748")
    ax.set_xticks(angles)
    ax.set_xticklabels(labels, fontsize=8.5, fontweight="bold")
    ax.tick_params(axis="x", pad=16)
    ax.set_title(f"OWASP DSOMM Scoped Maturity Heatmap - {repo_name}", fontsize=12, fontweight="bold", pad=26)

    heatmap_png = out_dir / "dsomm-circular-heatmap.png"
    plt.tight_layout()
    plt.savefig(heatmap_png, dpi=200)
    plt.close(fig)

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, f"Executive DevSecOps & Maturity Report: {repo_name}", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 6, "Finding-Aware Pre-Ingestion MCP Assessment (OWASP SAMM v2 & Scoped DSOMM)", ln=True)
    pdf.ln(3)

    pb = triage["priority_breakdown"]
    samm = maturity["owasp_samm"]
    dsomm = maturity["owasp_dsomm"]
    pdf.set_text_color(20, 20, 20)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "1. Executive Posture & Cross-Layer Risk Summary", ln=True)
    pdf.set_font("Helvetica", "", 10)
    for line in [
        f"- Overall OWASP SAMM Score: {samm['Overall_Pct']}%   |   Overall OWASP DSOMM Score: {dsomm['Overall_Pct']}%",
        f"- Signal Consolidation: {triage['raw_count']} raw alerts -> {triage['triaged_count']} unique findings ({triage['noise_reduction_pct']}% reduction)",
        f"- Confirmed Cross-Layer Toxic Paths (SAST + Live DAST CWE Match): {triage['confirmed_toxic_paths']}",
        f"- Priority Queue: P0 (Blocker): {pb['P0']}  |  P1 (Exploitable High): {pb['P1']}  |  P2 (Static High): {pb['P2']}  |  P3 (Backlog): {pb['P3']}",
    ]:
        pdf.cell(0, 6, line, ln=True)
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "2. Scoped OWASP DSOMM Circular Heatmap (Levels 1-5)", ln=True)
    pdf.image(str(heatmap_png), x=33, w=142)

    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "3. Top Priority Findings & Remediation Roadmap to Level 5", ln=True)
    pdf.set_font("Helvetica", "", 10)
    top_issues = sorted(triage["findings"], key=lambda x: (x["priority"], x["severity"]))[:12]
    for idx, f in enumerate(top_issues, 1):
        safe_title = f["title"].encode("latin-1", "replace").decode("latin-1")
        pdf.multi_cell(0, 5.5, f"{idx}. [{f['priority']}] {safe_title} ({f['file_path']}:{f['line']}) - {f['rationale']}")
        pdf.ln(1)

    pdf.output(str(out_dir / "management-maturity-report.pdf"))


if mcp:

    @mcp.tool()
    def triage_staged_artifacts(stage_dir: str, gate_threshold: str = "P0") -> dict[str, Any]:
        """Parses, correlates, and scores staged scanner outputs across all 6 layers."""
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
            "summary": {k: v for k, v in triage.items() if k != "findings"},
            "maturity": maturity,
        }

    @mcp.tool()
    def explain_toxic_paths(stage_dir: str) -> list[dict[str, Any]]:
        """Returns only P0 and P1 findings with exact code locations, live endpoints, and remediation rationale."""
        raw = parse_staged_artifacts(Path(stage_dir))
        triage = correlate_and_prioritize(raw)
        return [f for f in triage["findings"] if f["priority"] in ("P0", "P1")]


def main() -> None:
    parser = argparse.ArgumentParser(description="Pre-Ingestion MCP Scoring & Triage Server")
    parser.add_argument("--stage-dir", help="Directory containing staged scanner SARIF/JSON artifacts")
    parser.add_argument("--out-dir", default="mcp-triage-out", help="Directory for output JSON, CSV & PDF")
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

        generate_executive_pdf(args.repo_name, triage, maturity, out_path)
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