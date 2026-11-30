#!/usr/bin/env python3
"""
Pre-Ingestion MCP Scoring, Selective Root-Cause Grouping & Finding-Aware OWASP DSOMM Engine.
Outputs:
1. `defectdojo-pretriaged.json` -> Sole ingestion into DefectDojo (accurate 5-level severities, enriched descriptions & references)
2. `triage-audit-log.json` -> Full trace of raw -> grouped reductions, merged items, and priority assignments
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


def _clean_html(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text or "").strip()


def _severity_from_sarif(level: str, sec_sev: Any) -> str:
    """Maps SARIF CVSS security-severity or level to DefectDojo's 5-level severity scale."""
    try:
        score = float(sec_sev)
        if score >= 9.0:
            return "Critical"
        if score >= 7.0:
            return "High"
        if score >= 4.0:
            return "Medium"
        if score > 0.0:
            return "Low"
        return "Informational"
    except (TypeError, ValueError):
        return {"error": "High", "warning": "Medium", "note": "Low"}.get(level, "Medium")


def parse_staged_artifacts(stage_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Parses raw SARIF and JSON artifacts across scanner layers.
    - Extracts full rule help, descriptions, mitigation, and reference URLs safely (null-guarded).
    - Separates OpenSSF Scorecard governance checks into posture metrics (no misplaced code tickets).
    """
    findings: list[dict[str, Any]] = []
    governance_checks: list[dict[str, Any]] = []

    # 1. SARIF inputs (CodeQL / Semgrep -> code-layer, Scorecard -> governance-posture)
    for pattern, default_layer, prefix in [
        ("*codeql*.sarif", "code-layer", "[SAST]"),
        ("*semgrep*.sarif", "code-layer", "[SAST]"),
        ("*scorecard*.sarif", "governance-posture", "[Supply Chain Posture]"),
    ]:
        for path in stage_dir.rglob(pattern):
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            for run in data.get("runs") or []:
                driver_rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
                rules = {r["id"]: r for r in driver_rules if isinstance(r, dict) and "id" in r}
                for res in run.get("results") or []:
                    rule_id = res.get("ruleId") or "UNKNOWN"
                    rule_meta = rules.get(rule_id) or {}
                    props = rule_meta.get("properties") or {}
                    tags = props.get("tags") or []
                    msg_text = (res.get("message") or {}).get("text") or rule_id
                    raw_msg = msg_text.splitlines()[0] if msg_text else rule_id

                    if default_layer == "governance-posture":
                        governance_checks.append({
                            "rule_id": rule_id,
                            "summary": raw_msg,
                            "passed": "score is 10" in raw_msg.lower() or "score is 9" in raw_msg.lower(),
                        })
                        continue

                    cwe = next((_normalize_cwe(t) for t in tags if "cwe-" in str(t).lower()), "")
                    if not cwe:
                        cwe = _normalize_cwe(rule_id)

                    level = res.get("level") or "warning"
                    sev = _severity_from_sarif(level, props.get("security-severity"))
                    if default_layer == "code-layer" and cwe in WEB_EXPLOITABLE_CWES and sev in ("Medium", "Low"):
                        sev = "High"

                    locations = res.get("locations") or [{}]
                    first_loc = locations[0] if locations and isinstance(locations[0], dict) else {}
                    loc = first_loc.get("physicalLocation") or {}
                    file_path = (loc.get("artifactLocation") or {}).get("uri") or ""
                    line = (loc.get("region") or {}).get("startLine") or 1

                    full_desc = (
                        (rule_meta.get("fullDescription") or {}).get("text")
                        or (rule_meta.get("shortDescription") or {}).get("text")
                        or raw_msg
                    )
                    help_text = (rule_meta.get("help") or {}).get("text") or ""
                    help_uri = rule_meta.get("helpUri") or ""
                    refs = [help_uri] if help_uri else []
                    if cwe.isdigit():
                        refs.append(f"https://cwe.mitre.org/data/definitions/{cwe}.html")

                    findings.append({
                        "layer": default_layer,
                        "tool": "CodeQL" if "codeql" in path.stem.lower() else "Semgrep",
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
                        "detail_text": full_desc,
                        "remediation_text": help_text or f"Review and remediate `{rule_id}` at `{file_path}:{line}`.",
                        "references": list(dict.fromkeys(refs)),
                    })

    # 2. Trivy FS & Container JSON (dependency-layer & container-layer)
    for pattern, layer, prefix in [
        ("trivy-results.json", "dependency-layer", "[SCA]"),
        ("trivy-image-results.json", "container-layer", "[Container]"),
    ]:
        for path in stage_dir.rglob(pattern):
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            for result in data.get("Results") or []:
                target = result.get("Target") or ""
                for vuln in result.get("Vulnerabilities") or []:
                    cve = vuln.get("VulnerabilityID") or ""
                    pkg = vuln.get("PkgName") or ""
                    installed = vuln.get("InstalledVersion") or ""
                    fixed = vuln.get("FixedVersion") or ""
                    sev = (vuln.get("Severity") or "MEDIUM").capitalize()
                    if sev not in ("Critical", "High", "Medium", "Low", "Informational"):
                        sev = "Medium"
                    cwes = vuln.get("CweIDs") or []
                    cwe = _normalize_cwe(cwes[0]) if cwes else ""
                    is_mal = cve.startswith("MAL-")

                    refs = list(vuln.get("References") or [])[:6]
                    if vuln.get("PrimaryURL") and vuln["PrimaryURL"] not in refs:
                        refs.insert(0, vuln["PrimaryURL"])
                    if cwe.isdigit():
                        refs.append(f"https://cwe.mitre.org/data/definitions/{cwe}.html")

                    fix_advice = (
                        f"Upgrade `{pkg}` from `{installed}` to `{fixed}`."
                        if fixed
                        else f"No upstream patch version reported yet for `{pkg}@{installed}`; apply vendor mitigation or restrict exposure."
                    )
                    findings.append({
                        "layer": layer,
                        "tool": "Trivy",
                        "rule_id": cve,
                        "title": f"{prefix} {cve}: {(vuln.get('Title') or cve)[:110]}",
                        "severity": "Critical" if is_mal else sev,
                        "cwe": cwe,
                        "cve": cve,
                        "package": f"{pkg}@{installed}" if pkg else "",
                        "file_path": target,
                        "line": 1,
                        "endpoints": [],
                        "malware": is_mal,
                        "detail_text": vuln.get("Description") or vuln.get("Title") or cve,
                        "remediation_text": fix_advice,
                        "references": list(dict.fromkeys(refs)),
                    })

    # 3. Checkov JSON (iac-cicd-layer -> kept ungrouped per file/line for direct remediation)
    for path in stage_dir.rglob("*results_json.json"):
        raw_ckv = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        reports = raw_ckv if isinstance(raw_ckv, list) else [raw_ckv]
        for rep in reports:
            if not isinstance(rep, dict):
                continue
            for check in (rep.get("results") or {}).get("failed_checks") or []:
                cid = check.get("check_id") or "CKV_UNKNOWN"
                is_secret = "SECRET" in cid.upper()
                guideline = check.get("guideline") or ""
                fpath = (check.get("file_path") or "").lstrip("/")
                line_range = check.get("file_line_range") or [1]
                fline = line_range[0] if line_range else 1
                findings.append({
                    "layer": "iac-cicd-layer",
                    "tool": "Checkov",
                    "rule_id": cid,
                    "title": f"[{'Secret' if is_secret else 'IaC'}] {check.get('check_name') or cid}",
                    "severity": "High" if is_secret else "Medium",
                    "cwe": "798" if is_secret else "",
                    "cve": "",
                    "package": "",
                    "file_path": fpath,
                    "line": fline,
                    "endpoints": [],
                    "malware": False,
                    "detail_text": f"Checkov policy `{cid}` failed in `{fpath}` (line {fline}): {check.get('check_name') or cid}.",
                    "remediation_text": f"Follow Checkov guideline for `{cid}` to harden `{fpath}` at line {fline}.",
                    "references": [guideline] if guideline else [],
                })

    # 4. OWASP ZAP JSON (runtime-layer)
    for path in stage_dir.rglob("zap-report.json"):
        zap = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        risk_map = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
        for site in zap.get("site") or []:
            for alert in site.get("alerts") or []:
                risk = str(alert.get("riskcode") or "1")
                conf = str(alert.get("confidence") or "2")
                if conf == "1":
                    continue
                cwe = _normalize_cwe(alert.get("cweid") or "")
                endpoints = list({
                    f"{i.get('method', 'GET')} {i.get('uri', '/')}"
                    for i in (alert.get("instances") or [])[:15]
                    if isinstance(i, dict)
                })
                refs = [u.strip() for u in _clean_html(alert.get("reference") or "").split() if u.startswith("http")][:5]
                if cwe.isdigit() and int(cwe) > 0:
                    refs.append(f"https://cwe.mitre.org/data/definitions/{cwe}.html")

                findings.append({
                    "layer": "runtime-layer",
                    "tool": "OWASP ZAP",
                    "rule_id": f"ZAP-{alert.get('pluginid') or '0'}",
                    "title": f"[DAST] {alert.get('name') or 'ZAP Alert'}",
                    "severity": risk_map.get(risk, "Medium"),
                    "cwe": cwe if (cwe.isdigit() and int(cwe) > 0) else "",
                    "cve": "",
                    "package": "",
                    "file_path": "Dockerfile",
                    "line": 1,
                    "endpoints": endpoints,
                    "malware": False,
                    "detail_text": _clean_html(alert.get("desc") or alert.get("name") or ""),
                    "remediation_text": _clean_html(alert.get("solution") or "") or "Apply recommended HTTP/runtime hardening.",
                    "references": list(dict.fromkeys(refs)),
                })

    gov_summary = {
        "total_checks": len(governance_checks),
        "failed_checks": sum(1 for g in governance_checks if not g["passed"]),
        "checks": governance_checks,
    }
    return findings, gov_summary


def correlate_and_prioritize(findings: list[dict[str, Any]], gov_summary: dict[str, Any]) -> dict[str, Any]:
    """
    Selective Root-Cause Grouping & Audit Trace:
    - Groups ONLY shared CVEs across OS/dependency sub-packages and repeated DAST alerts across endpoints.
    - Preserves individual line-level SAST & IaC findings so every code line remains actionable.
    - Keeps DefectDojo technical severity (`Critical`/`High`/`Medium`/`Low`/`Informational`) accurate and distinct from P0-P3 tags.
    """
    dast_cwes = {f["cwe"] for f in findings if f["layer"] == "runtime-layer" and f["cwe"]}
    sast_cwes = {f["cwe"] for f in findings if f["layer"] == "code-layer" and f["cwe"]}

    grouped: dict[str, dict[str, Any]] = {}
    merge_events: list[dict[str, Any]] = []

    for item in findings:
        if item["layer"] in ("container-layer", "dependency-layer") and item["cve"]:
            key = f"{item['layer']}|{item['cve']}"
            group_reason = f"Shared CVE `{item['cve']}` across multiple sub-packages in `{item['layer']}`"
        elif item["layer"] == "runtime-layer":
            key = f"{item['layer']}|{item['rule_id']}"
            group_reason = f"Same OWASP ZAP rule `{item['rule_id']}` across multiple live endpoints"
        else:
            key = f"{item['layer']}|{item['rule_id']}|{item['file_path']}|{item['line']}"
            group_reason = "Line-level preservation (not grouped across distinct code/IaC lines)"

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
            merge_events.append({
                "group_key": key,
                "title": entry["title"],
                "merged_package_or_endpoint": item["package"] or (", ".join(item["endpoints"]) if item["endpoints"] else loc_str),
                "reason": group_reason,
                "new_occurrence_count": entry["occurrences"],
            })
            continue

        is_toxic_path = bool(item["cwe"] and item["cwe"] in dast_cwes and item["cwe"] in sast_cwes)

        if item["malware"] or is_toxic_path:
            priority = "P0"
            item["severity"] = "Critical"
            rationale = (
                f"Confirmed Cross-Layer Toxic Path (CWE-{item['cwe']} verified in both SAST & Live DAST)"
                if is_toxic_path
                else "Active Supply-Chain Malware Indicator (OSV MAL-*)"
            )
        elif item["severity"] in ("Critical", "High") and (
            item["layer"] == "runtime-layer" or item["cwe"] in WEB_EXPLOITABLE_CWES
        ):
            priority = "P1"
            rationale = "Exploitable high/critical weakness in live runtime or web-facing code path"
        elif item["severity"] in ("Critical", "High"):
            priority = "P2"
            rationale = f"{item['severity']}-severity static/container finding without confirmed live runtime exposure"
        else:
            priority = "P3"
            rationale = f"{item['severity']}-severity hygiene or hardening backlog item"

        item["occurrences"] = 1
        item["affected_packages"] = [item["package"]] if item["package"] else []
        item["affected_locations"] = [loc_str] if loc_str else []
        item["priority"] = priority
        item["toxic_path"] = is_toxic_path
        item["rationale"] = rationale
        item["group_reason"] = group_reason
        grouped[key] = item

    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    triaged_list = sorted(
        grouped.values(),
        key=lambda x: (x["priority"], sev_rank.get(x["severity"], 5), -x["occurrences"]),
    )

    toxic_paths = sum(1 for f in triaged_list if f["toxic_path"])
    raw_by_layer: dict[str, int] = {}
    for f in findings:
        raw_by_layer[f["layer"]] = raw_by_layer.get(f["layer"], 0) + 1

    triaged_by_layer: dict[str, int] = {}
    for f in triaged_list:
        triaged_by_layer[f["layer"]] = triaged_by_layer.get(f["layer"], 0) + 1

    audit_log = {
        "raw_total": len(findings),
        "triaged_total": len(triaged_list),
        "eliminated_duplicates": len(findings) - len(triaged_list),
        "noise_reduction_pct": round((1 - len(triaged_list) / max(len(findings), 1)) * 100, 2),
        "layer_comparison": {
            layer: {
                "raw": raw_by_layer.get(layer, 0),
                "triaged": triaged_by_layer.get(layer, 0),
                "collapsed": raw_by_layer.get(layer, 0) - triaged_by_layer.get(layer, 0),
            }
            for layer in sorted(set(raw_by_layer) | set(triaged_by_layer))
        },
        "governance_posture_excluded_from_code_tickets": gov_summary,
        "merge_events": merge_events,
    }

    return {
        "raw_count": len(findings),
        "triaged_count": len(triaged_list),
        "noise_reduction_pct": audit_log["noise_reduction_pct"],
        "confirmed_toxic_paths": toxic_paths,
        "layer_breakdown": triaged_by_layer,
        "priority_breakdown": {
            p: sum(1 for f in triaged_list if f["priority"] == p) for p in ("P0", "P1", "P2", "P3")
        },
        "severity_breakdown": {
            s: sum(1 for f in triaged_list if f["severity"] == s)
            for s in ("Critical", "High", "Medium", "Low", "Informational")
        },
        "findings": triaged_list,
        "audit_log": audit_log,
    }


def compute_dsomm_scores(triage_summary: dict[str, Any], enabled_layers: set[str], gov_summary: dict[str, Any]) -> dict[str, Any]:
    """
    Finding-Aware Scoped 8-Axis OWASP DSOMM Maturity Scoring:
    - 50% Control Coverage (L1-L3): Earned by active automated security controls in CI.
    - 50% Empirical Hygiene (L3-L5): Penalizes open P0, P1, P2, and P3 root issues per layer.
    """
    findings = triage_summary["findings"]
    pb = triage_summary["priority_breakdown"]

    def _layer_hygiene(layer_name: str) -> float:
        layer_items = [f for f in findings if f["layer"] == layer_name]
        p0_cnt = sum(1 for f in layer_items if f["priority"] == "P0")
        p1_cnt = sum(1 for f in layer_items if f["priority"] == "P1")
        p2_cnt = sum(1 for f in layer_items if f["priority"] == "P2")
        p3_cnt = sum(1 for f in layer_items if f["priority"] == "P3")
        penalty = min(p0_cnt * 15.0 + p1_cnt * 5.0 + p2_cnt * 2.5 + p3_cnt * 1.0, 45.0)
        return max(5.0, round(50.0 - penalty, 1))

    gov_failed = gov_summary.get("failed_checks", 0)
    gov_hygiene = max(5.0, round(50.0 - min(gov_failed * 4.0, 40.0), 1))

    axes_pct = {
        "Static_Depth_Apps": round((50.0 if "sast" in enabled_layers else 0.0) + _layer_hygiene("code-layer"), 1),
        "Static_Depth_Infra": round((50.0 if "iac" in enabled_layers else 0.0) + _layer_hygiene("iac-cicd-layer"), 1),
        "Dynamic_Depth_Apps": round((50.0 if "dast" in enabled_layers else 0.0) + _layer_hygiene("runtime-layer"), 1),
        "Dynamic_Depth_Container": round((50.0 if "container" in enabled_layers else 0.0) + _layer_hygiene("container-layer"), 1),
        "Patch_Management_SCA": round((50.0 if "sca" in enabled_layers else 0.0) + _layer_hygiene("dependency-layer"), 1),
        "Build_And_Source_Control": round((50.0 if "scorecard" in enabled_layers else 0.0) + gov_hygiene, 1),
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
    """Exports selectively grouped, prioritized findings into DefectDojo's Generic Findings Import JSON schema."""
    dd_findings = []
    for f in triaged_findings:
        tags = [f["priority"].lower(), f["layer"].replace("-layer", ""), f["tool"].lower().replace(" ", "-")]
        if f["toxic_path"]:
            tags.append("toxic-path")

        desc_lines = [
            f"### Triage Summary",
            f"- **MCP Priority:** `{f['priority']}` | **Technical Severity:** `{f['severity']}`",
            f"- **Rationale:** {f['rationale']}",
            f"- **Layer:** `{f['layer']}` | **Scanner:** `{f['tool']}` | **Rule ID:** `{f['rule_id']}` | **Occurrences:** `{f['occurrences']}`",
            "",
            f"### Vulnerability Details",
            f"{f['detail_text']}",
        ]
        if f["affected_packages"]:
            desc_lines.extend([
                "",
                f"### Affected Packages ({len(f['affected_packages'])})",
                "\n".join(f"- `{pkg}`" for pkg in f["affected_packages"][:25]),
            ])
        if f["affected_locations"] and f["layer"] not in ("container-layer", "runtime-layer"):
            desc_lines.extend([
                "",
                f"### Affected File Location",
                "\n".join(f"- `{loc}`" for loc in f["affected_locations"][:15]),
            ])
        if f["endpoints"]:
            desc_lines.extend([
                "",
                f"### Live Runtime Endpoints ({len(f['endpoints'])})",
                "\n".join(f"- `{ep}`" for ep in f["endpoints"][:15]),
            ])

        entry: dict[str, Any] = {
            "title": f["title"],
            "severity": f["severity"],
            "description": "\n".join(desc_lines),
            "mitigation": f["remediation_text"],
            "references": "\n".join(f["references"]) if f["references"] else "",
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
    pdf.cell(0, 6, "Finding-Aware Pre-Ingestion MCP Correlation & Selective Root-Cause Triage", ln=True)
    pdf.ln(3)

    pb = triage["priority_breakdown"]
    sb = triage["severity_breakdown"]
    dsomm = maturity["owasp_dsomm"]
    pdf.set_text_color(20, 20, 20)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "1. Executive Posture & Cross-Layer Risk Summary", ln=True)
    pdf.set_font("Helvetica", "", 10)
    for line in [
        f"- Overall OWASP DSOMM Maturity Score: {dsomm['Overall_Pct']}%",
        f"- Selective Consolidation: {triage['raw_count']} raw alerts -> {triage['triaged_count']} triaged issues ({triage['noise_reduction_pct']}% noise reduction)",
        f"- Confirmed Cross-Layer Toxic Paths (SAST + Live DAST CWE Match): {triage['confirmed_toxic_paths']}",
        f"- Priority Queue: P0: {pb['P0']} | P1: {pb['P1']} | P2: {pb['P2']} | P3: {pb['P3']}",
        f"- Severities: Critical: {sb['Critical']} | High: {sb['High']} | Medium: {sb['Medium']} | Low: {sb['Low']} | Info: {sb['Informational']}",
    ]:
        pdf.cell(0, 6, line, ln=True)
    pdf.ln(2)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "2. Scoped OWASP DSOMM Circular Heatmap (Levels 1-5)", ln=True)
    pdf.image(str(heatmap_png), x=33, w=142)

    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "3. Top Prioritized Issues & Remediation Roadmap", ln=True)
    pdf.set_font("Helvetica", "", 10)
    for idx, f in enumerate(triage["findings"][:12], 1):
        safe_title = f["title"].encode("latin-1", "replace").decode("latin-1")
        pdf.multi_cell(0, 5.5, f"{idx}. [{f['priority']} | {f['severity']}] {safe_title} - {f['rationale']}")
        pdf.ln(1)

    pdf.output(str(out_dir / "management-maturity-report.pdf"))


if mcp:

    @mcp.tool()
    def triage_staged_artifacts(stage_dir: str, gate_threshold: str = "P0") -> dict[str, Any]:
        """Parses, selectively groups, correlates, and scores staged scanner outputs."""
        raw, gov = parse_staged_artifacts(Path(stage_dir))
        triage = correlate_and_prioritize(raw, gov)
        maturity = compute_dsomm_scores(
            triage, {"sast", "sca", "container", "iac", "scorecard", "dast", "threat-model", "mcp-gate"}, gov
        )
        pb = triage["priority_breakdown"]
        gate_failed = (gate_threshold == "P0" and pb["P0"] > 0) or (
            gate_threshold == "P1" and (pb["P0"] + pb["P1"]) > 0
        )
        return {
            "gate_status": "FAIL" if gate_failed else "PASS",
            "summary": {k: v for k, v in triage.items() if k not in ("findings", "audit_log")},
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

        raw, gov = parse_staged_artifacts(Path(args.stage_dir))
        triage = correlate_and_prioritize(raw, gov)
        maturity = compute_dsomm_scores(
            triage, {"sast", "sca", "container", "iac", "scorecard", "dast", "threat-model", "mcp-gate"}, gov
        )

        export_defectdojo_generic_json(triage["findings"], out_path / "defectdojo-pretriaged.json")
        (out_path / "triage-audit-log.json").write_text(json.dumps(triage["audit_log"], indent=2), encoding="utf-8")

        report = {
            "repository": args.repo_name,
            "summary": {k: v for k, v in triage.items() if k not in ("findings", "audit_log")},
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