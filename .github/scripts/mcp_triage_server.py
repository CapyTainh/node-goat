#!/usr/bin/env python3
"""
Pre-Ingestion MCP Scoring, Root-Cause Grouping & Finding-Aware OWASP DSOMM Engine.
Outputs:
1. `mcp-triage.sarif` -> Uploaded to GitHub Code Scanning (P0/P1 grouped actionable alerts)
2. `defectdojo-pretriaged.json` -> Imported to DefectDojo (deduplicated P0-P3 root findings)
3. `management-maturity-report.pdf` + `dsomm-circular-heatmap.png` -> Executive DSOMM report
4. `benchmark-metrics.csv` + `mcp-evaluation-report.json` -> Dissertation empirical metrics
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
                    # Suppress Scorecard workflow-level pinning noise already covered by Semgrep/Checkov
                    if default_layer == "governance-posture" and rule_id in (
                        "PinnedDependenciesID",
                        "TokenPermissionsID",
                    ):
                        continue
                    rule_meta = rules.get(rule_id, {})
                    tags = rule_meta.get("properties", {}).get("tags", [])
                    cwe = next((_normalize_cwe(t) for t in tags if "cwe-" in t.lower()), "")
                    if not cwe:
                        cwe = _normalize_cwe(rule_id)
                    level = res.get("level", "warning")
                    sev = {"error": "High", "warning": "Medium", "note": "Low"}.get(level, "Medium")
                    if default_layer == "code-layer" and cwe in WEB_EXPLOITABLE_CWES and sev == "Medium":
                        sev = "High"
                    loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
                    file_path = loc.get("artifactLocation", {}).get("uri", "")
                    line = loc.get("region", {}).get("startLine", 1)
                    raw_msg = res.get("message", {}).get("text", rule_id).splitlines()[0]
                    findings.append({
                        "layer": default_layer,
                        "tool": path.stem,
                        "rule_id": rule_id,
                        "title": f"{prefix} {raw_msg[:130]}",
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
                    # Strict OSV malware prefix check (avoids false positives on words like "malicious X server")
                    is_mal = cve.startswith("MAL-")
                    findings.append({
                        "layer": layer,
                        "tool": "trivy",
                        "rule_id": cve,
                        "title": f"{prefix} {cve}: {vuln.get('Title', cve)[:110]}",
                        "severity": "Critical" if is_mal else sev,
                        "cwe": cwe,
                        "cve": cve,
                        "package": f"{pkg}@{installed}" if pkg else "",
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
    """
    Groups findings by root cause:
    - Collapses shared CVEs across Debian/OS sub-packages into 1 finding with affected_packages list.
    - Collapses repeated SAST/IaC rule violations across files into 1 grouped finding with affected_locations.
    - Links static SAST CWEs with live DAST CWEs into P0 Confirmed Cross-Layer Toxic Paths.
    """
    dast_cwes = {f["cwe"] for f in findings if f["layer"] == "runtime-layer" and f["cwe"]}
    sast_cwes = {f["cwe"] for f in findings if f["layer"] == "code-layer" and f["cwe"]}

    grouped: dict[str, dict[str, Any]] = {}
    for item in findings:
        # Root-cause grouping key: (layer + cve) for CVEs, or (layer + rule_id) for code/IaC/DAST rules
        key = f"{item['layer']}|{item['cve']}" if item["cve"] else f"{item['layer']}|{item['rule_id']}"
        loc_str = f"{item['file_path']}:{item['line']}" if item["file_path"] else ""

        if key in grouped:
            entry = grouped[key]
            entry["occurrences"] += 1
            if item["package"] and item["package"] not in entry["affected_packages"]:
                entry["affected_packages"].append(item["package"])
            if loc_str and loc_str not in entry["affected_locations"]:
                entry["affected_locations"].append(loc_str)
            for ep in item["endpoints"]:
                if ep not in entry["endpoints"]:
                    entry["endpoints"].append(ep)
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
        item["affected_packages"] = [item["package"]] if item["package"] else []
        item["affected_locations"] = [loc_str] if loc_str else []
        item["priority"] = priority
        item["toxic_path"] = is_toxic_path
        item["rationale"] = rationale
        grouped[key] = item

    triaged_list = sorted(grouped.values(), key=lambda x: (x["priority"], -x["occurrences"]))

    toxic_paths = sum(1 for f in triaged_list if f["toxic_path"])
    layer_breakdown: dict[str, int] = {}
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


def compute_dsomm_scores(triage_summary: dict[str, Any], enabled_layers: set[str]) -> dict[str, Any]:
    """
    Finding-Aware Scoped 8-Axis OWASP DSOMM Maturity Scoring:
    - 50% Control Coverage (L1-L3): Earned by active automated security controls in CI.
    - 50% Empirical Hygiene (L3-L5): Penalizes open P0, P1, P2, and P3 root issues per layer.
    """
    findings = triage_summary["findings"]
    pb = triage_summary["priority_breakdown"]

    def _layer_hygiene(layer_name: str, extra_p0: int = 0) -> float:
        layer_items = [f for f in findings if f["layer"] == layer_name]
        p0_cnt = sum(1 for f in layer_items if f["priority"] == "P0") + extra_p0
        p1_cnt = sum(1 for f in layer_items if f["priority"] == "P1")
        p2_cnt = sum(1 for f in layer_items if f["priority"] == "P2")
        p3_cnt = sum(1 for f in layer_items if f["priority"] == "P3")
        penalty = min(p0_cnt * 15.0 + p1_cnt * 6.0 + p2_cnt * 2.5 + p3_cnt * 1.0, 45.0)
        return max(5.0, round(50.0 - penalty, 1))

    axes_pct = {
        "Static_Depth_Apps": round((50.0 if "sast" in enabled_layers else 0.0) + _layer_hygiene("code-layer"), 1),
        "Static_Depth_Infra": round((50.0 if "iac" in enabled_layers else 0.0) + _layer_hygiene("iac-cicd-layer"), 1),
        "Dynamic_Depth_Apps": round((50.0 if "dast" in enabled_layers else 0.0) + _layer_hygiene("runtime-layer"), 1),
        "Dynamic_Depth_Container": round((50.0 if "container" in enabled_layers else 0.0) + _layer_hygiene("container-layer"), 1),
        "Patch_Management_SCA": round((50.0 if "sca" in enabled_layers else 0.0) + _layer_hygiene("dependency-layer"), 1),
        "Build_And_Source_Control": round((50.0 if "scorecard" in enabled_layers else 0.0) + _layer_hygiene("governance-posture"), 1),
        "Design_Threat_Modeling": round((50.0 if "threat-model" in enabled_layers else 20.0) + (30.0 if (pb["P0"] + pb["P1"]) == 0 else 10.0), 1),
        "Consolidation_And_Gate": round(50.0 + (50.0 if pb["P0"] == 0 else 15.0), 1),
    }
    dsomm_overall = round(sum(axes_pct.values()) / len(axes_pct), 2)
    axes_levels = {k: max(1, min(5, round(v / 20.0))) for k, v in axes_pct.items()}

    return {
        "owasp_dsomm": {
            **axes_pct,
            "Levels_L1_L5": axes_levels,
            "Overall_Pct": dsomm_overall,
        }
    }


def export_defectdojo_generic_json(triaged_findings: list[dict[str, Any]], out_path: Path) -> None:
    """Exports grouped, prioritized findings into DefectDojo's Generic Findings Import JSON schema."""
    dd_findings = []
    for f in triaged_findings:
        tags = [f["priority"].lower(), f["layer"].replace("-layer", ""), f["tool"]]
        if f["toxic_path"]:
            tags.append("toxic-path")

        desc_lines = [
            f"**Pre-Ingestion MCP Priority:** `{f['priority']}` — {f['rationale']}",
            f"- **Layer:** `{f['layer']}` | **Scanner:** `{f['tool']}` | **Grouped Occurrences:** `{f['occurrences']}`",
        ]
        if f["affected_packages"]:
            desc_lines.append(f"- **Affected Packages ({len(f['affected_packages'])}):** `{', '.join(f['affected_packages'][:15])}`")
        if f["affected_locations"]:
            desc_lines.append("- **Affected Code / File Locations:**\n" + "\n".join(f"  - `{loc}`" for loc in f["affected_locations"][:15]))
        if f["endpoints"]:
            desc_lines.append("- **Live Runtime Endpoints:**\n" + "\n".join(f"  - `{ep}`" for ep in f["endpoints"][:10]))

        entry: dict[str, Any] = {
            "title": f["title"],
            "severity": f["severity"],
            "description": "\n".join(desc_lines),
            "mitigation": f"Remediate {f['rule_id']} across affected locations/packages (Priority {f['priority']}).",
            "file_path": f["file_path"] or "repository-root",
            "line": max(int(f["line"] or 1), 1),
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


def export_grouped_sarif(triaged_findings: list[dict[str, Any]], out_path: Path) -> None:
    """Exports all deduplicated root issues (P0-P3) as a single clean SARIF for GitHub Code Scanning."""
    rules_map: dict[str, dict[str, Any]] = {}
    results = []

    level_map = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}

    for f in triaged_findings:
        rid = f"{f['priority']}-{f['rule_id']}"
        sarif_level = level_map.get(f["priority"], "warning")
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "shortDescription": {"text": f"[{f['priority']}] {f['title'][:120]}"},
                "defaultConfiguration": {"level": sarif_level},
                "properties": {"tags": [f["priority"].lower(), f["layer"], "mcp-triaged"]},
            }

        loc_uri = (f["file_path"] or "Dockerfile").lstrip("/")
        if loc_uri.startswith("local-scan:") or loc_uri == "no file associated with this alert":
            loc_uri = "Dockerfile"

        detail = f"[{f['priority']}] {f['rationale']} | Grouped occurrences: {f['occurrences']}."
        if f["affected_packages"]:
            detail += f" Packages: {', '.join(f['affected_packages'][:10])}."
        if f["endpoints"]:
            detail += f" Live endpoints: {', '.join(f['endpoints'][:5])}."

        results.append({
            "ruleId": rid,
            "level": sarif_level,
            "message": {"text": detail},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": loc_uri},
                    "region": {"startLine": max(int(f["line"] or 1), 1)},
                }
            }],
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SecOps MCP Cross-Layer Triage",
                    "version": "2.0.0",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }
    out_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")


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
    pdf.cell(0, 10, f"Executive DevSecOps & OWASP DSOMM Report: {repo_name}", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 6, "Finding-Aware Pre-Ingestion MCP Correlation & Root-Cause Triage", ln=True)
    pdf.ln(3)

    pb = triage["priority_breakdown"]
    dsomm = maturity["owasp_dsomm"]
    pdf.set_text_color(20, 20, 20)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "1. Executive Posture & Cross-Layer Risk Summary", ln=True)
    pdf.set_font("Helvetica", "", 10)
    for line in [
        f"- Overall OWASP DSOMM Maturity Score: {dsomm['Overall_Pct']}%",
        f"- Root-Cause Consolidation: {triage['raw_count']} raw alerts -> {triage['triaged_count']} unique root issues ({triage['noise_reduction_pct']}% noise reduction)",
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
    pdf.cell(0, 8, "3. Top Prioritized Root Issues & Remediation Roadmap", ln=True)
    pdf.set_font("Helvetica", "", 10)
    for idx, f in enumerate(triage["findings"][:12], 1):
        safe_title = f["title"].encode("latin-1", "replace").decode("latin-1")
        pdf.multi_cell(0, 5.5, f"{idx}. [{f['priority']}] {safe_title} - {f['rationale']}")
        pdf.ln(1)

    pdf.output(str(out_dir / "management-maturity-report.pdf"))


if mcp:

    @mcp.tool()
    def triage_staged_artifacts(stage_dir: str, gate_threshold: str = "P0") -> dict[str, Any]:
        """Parses, groups, correlates, and scores staged scanner outputs across all 6 layers."""
        raw = parse_staged_artifacts(Path(stage_dir))
        triage = correlate_and_prioritize(raw)
        maturity = compute_dsomm_scores(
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
        maturity = compute_dsomm_scores(
            triage, {"sast", "sca", "container", "iac", "scorecard", "dast", "threat-model", "mcp-gate"}
        )

        export_defectdojo_generic_json(triage["findings"], out_path / "defectdojo-pretriaged.json")
        export_grouped_sarif(triage["findings"], out_path / "mcp-triage.sarif")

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
                "Toxic_Paths", "P0", "P1", "P2", "P3", "DSOMM_Overall_Pct",
            ])
            pb = triage["priority_breakdown"]
            writer.writerow([
                args.repo_name, triage["raw_count"], triage["triaged_count"], triage["noise_reduction_pct"],
                triage["confirmed_toxic_paths"], pb["P0"], pb["P1"], pb["P2"], pb["P3"],
                maturity["owasp_dsomm"]["Overall_Pct"],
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