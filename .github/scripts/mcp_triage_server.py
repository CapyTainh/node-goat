#!/usr/bin/env python3
"""
100% GitHub-Native MCP Scoring, Selective Root-Cause Grouping, Inline SCA Dependency-Tree Triage
& SLA-Aware OWASP DSOMM Engine.

Outputs:
1. `mcp-correlated.sarif` -> Uploaded directly into GitHub Code Scanning (`category: mcp-correlated`)
   so deduplicated Container CVEs and confirmed P0 cross-layer toxic paths appear natively in GitHub Security.
2. `pretriaged-findings.json` & `triage-audit-log.json` -> Full JSON audit trace of reductions & classifications
3. `management-maturity-report.pdf` + `dsomm-circular-heatmap.png` -> 4-Page Executive, Audit & Engineering PDF report
4. `job-summary.md` -> Standalone GitHub Actions `$GITHUB_STEP_SUMMARY` with DSOMM roadmap & engineering playbook
5. `benchmark-metrics.csv` + `mcp-evaluation-report.json` -> Empirical dissertation metrics
"""

import argparse
import csv
import datetime as dt
import json
import re
import sys
import urllib.request
from collections import deque
from pathlib import Path
from typing import Any

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    FastMCP = None

mcp = FastMCP("secops-github-native-triage-brain") if FastMCP else None

WEB_EXPLOITABLE_CWES = {"79", "89", "22", "78", "94", "352", "434", "502", "601", "611", "918", "943"}

SLA_DAYS_BY_PRIORITY = {"P0": 3, "P1": 14, "P2": 30, "P3": 90}

DSOMM_AXIS_LABELS = {
    "Static_Depth_Apps": "1. SAST (App Code)",
    "Static_Depth_Infra": "2. IaC & CI/CD Hardening",
    "Dynamic_Depth_Apps": "3. DAST (Runtime App)",
    "Dynamic_Depth_Container": "4. Container Security",
    "Patch_Management_SCA": "5. SCA & Dependency Tree",
    "Build_And_Source_Control": "6. Source & Supply Chain",
    "Design_Threat_Modeling": "7. Threat Modeling",
    "Consolidation_And_Gate": "8. DevSecOps Gate & Triage",
}

LAYER_DISPLAY_INFO = {
    "code-layer": ("SAST (App & Workflow Code)", "Preserved per file:line (no cross-file grouping)"),
    "iac-cicd-layer": ("IaC & CI/CD Policies", "Preserved per file:line (no cross-file grouping)"),
    "dependency-layer": ("SCA (Repo Dependencies)", "Grouped by shared CVE across lockfile packages"),
    "container-layer": ("Container Image OS/Libs", "Grouped by shared CVE across OS sub-packages"),
    "runtime-layer": ("DAST (Live Runtime App)", "Grouped by ZAP rule across repeated endpoints"),
}

DSOMM_LEVEL_DEFINITIONS = [
    ("L1 (0-20%)", "Ad-Hoc", "No automated scanner or policy check active in CI/CD."),
    ("L2 (21-40%)", "Initial", "Scanner active, but P0 toxic paths/malware exist or P1 flaws breached SLA."),
    ("L3 (41-60%)", "Repeatable", "Automated CI scanning active; open P1 flaws or unscanned manifests remain."),
    ("L4 (61-80%)", "Managed", "Zero P0 & Zero SLA-breached P1 flaws; automated triage active (P2/P3 backlog)."),
    ("L5 (81-100%)", "Optimized", "Zero P0-P3 debt + custom policies, SLA compliance & verified governance."),
]

DSOMM_DOMAIN_PROGRESSION = [
    (
        "1. SAST (App Code)",
        "L1: No SAST | L2: P0 toxic path open | L3: Semgrep/CodeQL active with P1 sinks open | L4: Zero P0/P1 sinks | L5: Zero P0-P3 + custom rules & PR blocking.",
    ),
    (
        "2. IaC & CI/CD Hardening",
        "L1: No IaC scan | L2: Secrets/privileged flaws (P0) | L3: Checkov active with P1 flaws | L4: Zero P0/P1 IaC flaws | L5: Zero P0-P3 (HEALTHCHECK, non-root USER, scoped GHA perms).",
    ),
    (
        "3. DAST (Runtime App)",
        "L1: No DAST | L2: Live P0 exploit verified | L3: ZAP baseline active with P1 alerts | L4: Zero P0/P1 runtime alerts | L5: Zero P0-P3 (CSP, HSTS, X-Frame-Options, SameSite).",
    ),
    (
        "4. Container Security",
        "L1: No image scan | L2: Malware/P0 image flaw | L3: Trivy image scan with P1 CVEs | L4: Zero P0/P1 + MCP CVE deduplication | L5: Zero P0-P3 via distroless/minimal base images.",
    ),
    (
        "5. SCA & Dependency Tree",
        "L1: No SCA | L2: Malware/P0 package | L3: Trivy FS active (P1 open or no lockfiles) | L4: Zero P0/P1 direct CVEs | L5: Zero P0-P3 + verified Direct/Transitive dependency graph.",
    ),
    (
        "6. Source & Supply Chain",
        "L1: No repo checks | L2: Scorecard <40% (no branch protection/unpinned actions) | L3: 40-60% checks passed | L4: 61-80% passed (SHA-pinned actions, Dependabot) | L5: >80% passed + signed provenance.",
    ),
    (
        "7. Threat Modeling",
        "L1: No threat model | L2: Manual/stale docs | L3: On-demand STRIDE DFD workflow active | L4: STRIDE controls verified with zero P0/P1 sinks | L5: Continuous threat-to-test traceability.",
    ),
    (
        "8. DevSecOps Gate & Triage",
        "L1: Raw scanner spam | L2: Gate failing on P0/SLA breach | L3: Basic ingestion without deduplication | L4: MCP grouping + GitHub SLA tracking | L5: Zero P0/P1 + strict P1 release gate.",
    ),
]

SCORECARD_GUIDANCE = {
    "BranchProtectionID": ("High", "Enable branch protection on default branch (require PR reviews & status checks)."),
    "PinnedDependenciesID": ("High", "Pin third-party GitHub Actions & base images to full 40-char commit SHAs."),
    "TokenPermissionsID": ("High", "Declare explicit least-privilege `permissions: contents: read` at workflow top level."),
    "DependencyUpdateToolID": ("Medium", "Configure Dependabot or Renovate (`.github/dependabot.yml`) for automated PR bumps."),
    "CodeReviewID": ("Medium", "Enforce mandatory peer code review approval before merging pull requests."),
    "SecurityPolicyID": ("Low", "Add a complete `SECURITY.md` vulnerability disclosure policy with contact & SLA details."),
    "FuzzingID": ("Low", "Integrate continuous fuzzing (e.g., OSS-Fuzz / ClusterFuzzLite) for parsers & input handlers."),
    "CIIBestPracticesID": ("Low", "Register repository with OpenSSF Best Practices badge criteria."),
    "MaintainedID": ("Info", "Repository activity metric (automatically improves as commit/issue history matures)."),
}


def _normalize_cwe(raw_cwe: Any) -> str:
    if not raw_cwe:
        return ""
    match = re.search(r"(\d+)", str(raw_cwe))
    return match.group(1) if match else ""


def _clean_html(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text or "").strip()


def _clean_semgrep_text(text: str) -> str:
    """Removes Semgrep CLI promotional footers and normalizes whitespace."""
    if not text:
        return ""
    cleaned = re.sub(
        r"[^\x00-\x7F]*\s*Enable cross-file analysis and Pro rules.*$",
        "",
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    return cleaned.strip()


def _short_sast_name(rule_id: str, cwe: str) -> str:
    """Converts `semgrep/php.lang.security.injection.tainted-sql-string` -> `Tainted Sql String (CWE-89)`."""
    clean_id = rule_id.split("/")[-1]
    slug = clean_id.split(".")[-1].replace("-", " ").replace("_", " ").title()
    return f"{slug} (CWE-{cwe})" if cwe else slug


def _smart_title(text: str, max_len: int = 115) -> str:
    """Truncates cleanly at a sentence or word boundary without cutting words in half."""
    clean = " ".join((text or "").split())
    if len(clean) <= max_len:
        return clean
    first_sentence = clean.split(". ")[0]
    if 20 <= len(first_sentence) <= max_len:
        return first_sentence + "."
    cut = clean[: max_len - 3].rsplit(" ", 1)[0]
    return f"{cut}..."


def _pdf_safe(text: str) -> str:
    """Sanitizes strings for core Helvetica PDF rendering."""
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2192": "->",
        "\u2229": "AND",
    }
    out = text or ""
    for k, v in replacements.items():
        out = out.replace(k, v)
    return out.encode("latin-1", "replace").decode("latin-1")


def _severity_from_sarif(level: str, sec_sev: Any) -> str:
    """Maps SARIF CVSS security-severity or level to a 5-level severity scale."""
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


def _fetch_github_sla_metrics(repo_slug: str = "", gh_token: str = "") -> dict[str, Any]:
    """
    Queries GitHub Code Scanning's native API for open alert ages and SLA compliance.
    """
    default_metrics = {
        "connected": False,
        "source": "Current CI Snapshot",
        "active_count": 0,
        "sla_breached_total": 0,
        "sla_breached_by_layer": {},
        "avg_age_days": 0.0,
    }
    if not repo_slug or not gh_token:
        return default_metrics

    today = dt.date.today()
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts?state=open&per_page=100",
            headers={
                "Authorization": f"Bearer {gh_token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            alerts = json.loads(resp.read().decode("utf-8", errors="ignore"))

        if isinstance(alerts, list):
            ages: list[int] = []
            breached_by_layer: dict[str, int] = {}
            total_breached = 0
            for a in alerts:
                created_str = (a.get("created_at") or "")[:10]
                if not created_str:
                    continue
                try:
                    created_dt = dt.date.fromisoformat(created_str)
                except ValueError:
                    continue
                age_days = max((today - created_dt).days, 0)
                ages.append(age_days)

                sev = ((a.get("rule") or {}).get("security_severity_level") or "medium").lower()
                prio = "P1" if sev in ("critical", "high") else "P3"
                if age_days > SLA_DAYS_BY_PRIORITY.get(prio, 30):
                    total_breached += 1
                    tool_name = ((a.get("tool") or {}).get("name") or "").lower()
                    layer = "code-layer"
                    if "trivy" in tool_name:
                        layer = "dependency-layer"
                    elif "checkov" in tool_name:
                        layer = "iac-cicd-layer"
                    elif "zap" in tool_name:
                        layer = "runtime-layer"
                    elif "mcp" in tool_name:
                        layer = "container-layer"
                    breached_by_layer[layer] = breached_by_layer.get(layer, 0) + 1

            return {
                "connected": True,
                "source": "GitHub Code Scanning API",
                "active_count": len(alerts),
                "sla_breached_total": total_breached,
                "sla_breached_by_layer": breached_by_layer,
                "avg_age_days": round(sum(ages) / len(ages), 1) if ages else 0.0,
            }
    except Exception:
        pass

    return default_metrics


def _resolve_trivy_result_graph(result: dict[str, Any], target: str) -> dict[str, dict[str, Any]]:
    """
    Builds a Direct vs. Transitive dependency lookup directly from Trivy's native `Packages`
    and `DependsOn` graph in `trivy-results.json`.
    """
    pkgs = result.get("Packages") or []
    id_to_label: dict[str, str] = {}
    id_to_keys: dict[str, list[str]] = {}
    adj: dict[str, list[str]] = {}
    direct_ids: list[str] = []

    for p in pkgs:
        if not isinstance(p, dict):
            continue
        pid = p.get("ID") or ""
        name = p.get("Name") or ""
        ver = p.get("Version") or ""
        rel = (p.get("Relationship") or "").lower()
        label = f"{name}@{ver}" if ver else name
        if pid:
            id_to_label[pid] = label
            id_to_keys[pid] = [k for k in (pid, label, name) if k]
            adj[pid] = list(p.get("DependsOn") or [])
            if rel in ("direct", "root"):
                direct_ids.append(pid)

    visited: dict[str, list[str]] = {}
    q: deque[str] = deque()
    for did in direct_ids:
        visited[did] = [target or "lockfile", id_to_label.get(did, did)]
        q.append(did)

    while q:
        curr = q.popleft()
        curr_chain = visited[curr]
        for nxt in adj.get(curr) or []:
            if nxt not in visited:
                visited[nxt] = curr_chain + [id_to_label.get(nxt, nxt)]
                q.append(nxt)

    lookup: dict[str, dict[str, Any]] = {}
    for pid, chain in visited.items():
        depth = max(len(chain) - 1, 1)
        dep_type = "Direct" if depth == 1 else "Transitive"
        info = {
            "dependency_type": dep_type,
            "depth": depth,
            "chain": " -> ".join(chain),
            "top_parent": chain[1] if len(chain) > 1 else chain[-1],
        }
        for k in id_to_keys.get(pid, []):
            if k not in lookup or depth < lookup[k]["depth"]:
                lookup[k] = info

    return lookup


def parse_staged_artifacts(stage_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """
    Parses raw SARIF and JSON artifacts across scanner layers (including CodeQL `sarif-results/*.sarif`).
    """
    findings: list[dict[str, Any]] = []
    governance_checks: list[dict[str, Any]] = []
    sca_targets_scanned: list[str] = []
    seen_sarif_paths: set[Path] = set()

    sarif_specs = [
        ("sarif-results/*.sarif", "code-layer", "[SAST]"),
        ("*codeql*.sarif", "code-layer", "[SAST]"),
        ("*semgrep*.sarif", "code-layer", "[SAST]"),
        ("*scorecard*.sarif", "governance-posture", "[Supply Chain Posture]"),
    ]
    for pattern, default_layer, prefix in sarif_specs:
        for path in stage_dir.rglob(pattern):
            resolved = path.resolve()
            if resolved in seen_sarif_paths:
                continue
            seen_sarif_paths.add(resolved)

            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            for run in data.get("runs") or []:
                tool_name = ((run.get("tool") or {}).get("driver") or {}).get("name") or ""
                is_codeql = "codeql" in tool_name.lower() or "sarif-results" in str(path)
                driver_rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
                rules = {r["id"]: r for r in driver_rules if isinstance(r, dict) and "id" in r}

                for res in run.get("results") or []:
                    rule_id = res.get("ruleId") or "UNKNOWN"
                    rule_meta = rules.get(rule_id) or {}
                    props = rule_meta.get("properties") or {}
                    tags = props.get("tags") or []
                    msg_text = _clean_semgrep_text((res.get("message") or {}).get("text") or rule_id)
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

                    short_label = _short_sast_name(rule_id, cwe)
                    full_desc = _clean_semgrep_text(
                        (rule_meta.get("fullDescription") or {}).get("text")
                        or msg_text
                    )
                    help_text = _clean_semgrep_text((rule_meta.get("help") or {}).get("text") or "")
                    if not help_text:
                        sentences = [s.strip() for s in msg_text.split(". ") if s.strip()]
                        remed_sentences = [
                            s for s in sentences
                            if any(k in s.lower() for k in ("instead", "use ", "ensure", "pin ", "sanitize", "escape", "avoid"))
                        ]
                        help_text = (
                            ". ".join(remed_sentences)
                            if remed_sentences
                            else f"Sanitize untrusted input and remediate `{rule_id}` at `{file_path}:{line}`."
                        )

                    help_uri = rule_meta.get("helpUri") or ""
                    refs = [help_uri] if help_uri else []
                    if cwe.isdigit():
                        refs.append(f"https://cwe.mitre.org/data/definitions/{cwe}.html")

                    findings.append({
                        "layer": default_layer,
                        "tool": "CodeQL" if is_codeql else "Semgrep",
                        "rule_id": rule_id,
                        "short_title": f"{prefix} {short_label}",
                        "title": f"{prefix} {short_label}: {_smart_title(raw_msg, 85)}",
                        "severity": sev,
                        "cwe": cwe,
                        "cve": "",
                        "package": "",
                        "dependency_type": "",
                        "dependency_chain": "",
                        "file_path": file_path,
                        "line": line,
                        "endpoints": [],
                        "malware": False,
                        "detail_text": full_desc,
                        "remediation_text": help_text,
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
                res_class = (result.get("Class") or "").lower()
                if layer == "dependency-layer" and target and res_class == "lang-pkgs":
                    sca_targets_scanned.append(target)
                graph_lookup = _resolve_trivy_result_graph(result, target) if layer == "dependency-layer" else {}

                for vuln in result.get("Vulnerabilities") or []:
                    cve = vuln.get("VulnerabilityID") or ""
                    pkg_id = vuln.get("PkgID") or ""
                    pkg = vuln.get("PkgName") or ""
                    installed = vuln.get("InstalledVersion") or ""
                    fixed = vuln.get("FixedVersion") or ""
                    pkg_full = f"{pkg}@{installed}" if pkg else ""
                    sev = (vuln.get("Severity") or "MEDIUM").capitalize()
                    if sev not in ("Critical", "High", "Medium", "Low", "Informational"):
                        sev = "Medium"
                    cwes = vuln.get("CweIDs") or []
                    cwe = _normalize_cwe(cwes[0]) if cwes else ""
                    is_mal = cve.startswith("MAL-")

                    pre_type = vuln.get("MCP_DependencyType") or ""
                    pre_chain = vuln.get("MCP_DependencyChain") or ""
                    pre_parent = vuln.get("MCP_TopParent") or ""
                    trivy_rel = str((vuln.get("PkgIdentifier") or {}).get("Relationship") or "").lower()
                    g_info = graph_lookup.get(pkg_id) or graph_lookup.get(pkg_full) or graph_lookup.get(pkg) or {}

                    if layer == "container-layer":
                        dep_type = "OS/Base-Image Package"
                        dep_chain = f"{target} -> {pkg_full}" if target else pkg_full
                        top_parent = ""
                    elif pre_type and pre_chain:
                        dep_type = "Direct" if "direct" in pre_type.lower() else "Transitive"
                        dep_chain = pre_chain
                        top_parent = pre_parent
                    elif g_info:
                        dep_type = g_info["dependency_type"]
                        dep_chain = g_info["chain"]
                        top_parent = g_info["top_parent"]
                    elif trivy_rel == "indirect":
                        dep_type = "Transitive"
                        dep_chain = f"{target} -> (transitive) -> {pkg_full}"
                        top_parent = ""
                    else:
                        dep_type = "Direct"
                        dep_chain = f"{target} -> {pkg_full}"
                        top_parent = pkg_full

                    refs = list(vuln.get("References") or [])[:6]
                    if vuln.get("PrimaryURL") and vuln["PrimaryURL"] not in refs:
                        refs.insert(0, vuln["PrimaryURL"])
                    if cwe.isdigit():
                        refs.append(f"https://cwe.mitre.org/data/definitions/{cwe}.html")

                    if fixed:
                        if dep_type == "Transitive" and top_parent:
                            fix_advice = (
                                f"Upgrade parent `{top_parent}` or override `{pkg}` -> `{fixed}` (`{dep_chain}`)."
                            )
                        else:
                            fix_advice = f"Upgrade `{pkg}` from `{installed}` to `{fixed}`."
                    else:
                        fix_advice = (
                            f"No upstream patch yet for `{pkg_full}` ({dep_type}); verify reachability or restrict exposure."
                        )

                    raw_vuln_title = vuln.get("Title") or cve
                    findings.append({
                        "layer": layer,
                        "tool": "Trivy",
                        "rule_id": cve,
                        "short_title": f"{prefix} {cve} ({pkg})",
                        "title": f"{prefix} {cve}: {_smart_title(raw_vuln_title, 95)}",
                        "severity": "Critical" if is_mal else sev,
                        "cwe": cwe,
                        "cve": cve,
                        "package": pkg_full,
                        "dependency_type": dep_type,
                        "dependency_chain": dep_chain,
                        "file_path": target,
                        "line": 1,
                        "endpoints": [],
                        "malware": is_mal,
                        "detail_text": vuln.get("Description") or raw_vuln_title,
                        "remediation_text": fix_advice,
                        "references": list(dict.fromkeys(refs)),
                    })

    # 3. Checkov JSON (iac-cicd-layer)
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
                fline = max(int(line_range[0] or 1), 1)
                cname = check.get("check_name") or cid
                tag_lbl = "[Secret]" if is_secret else "[IaC]"
                findings.append({
                    "layer": "iac-cicd-layer",
                    "tool": "Checkov",
                    "rule_id": cid,
                    "short_title": f"{tag_lbl} {_smart_title(cname, 55)}",
                    "title": f"{tag_lbl} {_smart_title(cname, 105)}",
                    "severity": "High" if is_secret else "Medium",
                    "cwe": "798" if is_secret else "",
                    "cve": "",
                    "package": "",
                    "dependency_type": "",
                    "dependency_chain": "",
                    "file_path": fpath,
                    "line": fline,
                    "endpoints": [],
                    "malware": False,
                    "detail_text": f"Checkov policy `{cid}` failed in `{fpath}` (line {fline}): {cname}.",
                    "remediation_text": f"Apply Checkov `{cid}` hardening in `{fpath}:{fline}`.",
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

                alert_name = alert.get("name") or "ZAP Alert"
                findings.append({
                    "layer": "runtime-layer",
                    "tool": "OWASP ZAP",
                    "rule_id": f"ZAP-{alert.get('pluginid') or '0'}",
                    "short_title": f"[DAST] {_smart_title(alert_name, 55)}",
                    "title": f"[DAST] {_smart_title(alert_name, 105)}",
                    "severity": risk_map.get(risk, "Medium"),
                    "cwe": cwe if (cwe.isdigit() and int(cwe) > 0) else "",
                    "cve": "",
                    "package": "",
                    "dependency_type": "",
                    "dependency_chain": "",
                    "file_path": "Dockerfile",
                    "line": 1,
                    "endpoints": endpoints,
                    "malware": False,
                    "detail_text": _clean_html(alert.get("desc") or alert_name),
                    "remediation_text": _clean_html(alert.get("solution") or "") or "Apply recommended HTTP/runtime hardening.",
                    "references": list(dict.fromkeys(refs)),
                })

    gov_summary = {
        "total_checks": len(governance_checks),
        "failed_checks": sum(1 for g in governance_checks if not g["passed"]),
        "passed_checks": sum(1 for g in governance_checks if g["passed"]),
        "checks": governance_checks,
        "sca_targets_scanned": sorted(set(sca_targets_scanned)),
    }
    return findings, gov_summary


def correlate_and_prioritize(findings: list[dict[str, Any]], gov_summary: dict[str, Any]) -> dict[str, Any]:
    """
    Selective Root-Cause Grouping, Cross-Layer Toxic-Path Correlation & Audit Trace.
    """
    dast_cwes = {f["cwe"] for f in findings if f["layer"] == "runtime-layer" and f["cwe"]}
    sast_cwes = {f["cwe"] for f in findings if f["layer"] == "code-layer" and f["cwe"]}
    matched_cwes = sorted(dast_cwes & sast_cwes)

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
            if item["dependency_chain"] and item["dependency_chain"] not in entry["dependency_chains"]:
                entry["dependency_chains"].append(item["dependency_chain"])
            if item["dependency_type"] == "Direct":
                entry["dependency_type"] = "Direct"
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
        is_ci_file = item["file_path"].startswith(".github/")

        if item["malware"] or is_toxic_path:
            priority = "P0"
            item["severity"] = "Critical"
            rationale = (
                f"Confirmed Cross-Layer Toxic Path (CWE-{item['cwe']} verified in both SAST & Live DAST)"
                if is_toxic_path
                else "Active Supply-Chain Malware Indicator (OSV MAL-*)"
            )
        elif item["severity"] in ("Critical", "High") and is_ci_file:
            priority = "P1"
            rationale = "High/Critical CI/CD pipeline injection or supply-chain control weakness"
        elif item["severity"] in ("Critical", "High") and item["layer"] == "dependency-layer" and item["dependency_type"] == "Transitive":
            priority = "P2"
            rationale = f"{item['severity']} transitive dependency vulnerability (verify reachability via parent package)"
        elif item["severity"] in ("Critical", "High") and (
            item["layer"] == "runtime-layer" or item["cwe"] in WEB_EXPLOITABLE_CWES
        ):
            priority = "P1"
            rationale = "Exploitable high/critical weakness in live runtime or web-facing application code"
        elif item["severity"] in ("Critical", "High"):
            priority = "P2"
            rationale = f"{item['severity']}-severity static/container/transitive finding without confirmed live runtime exposure"
        else:
            priority = "P3"
            rationale = f"{item['severity']}-severity hygiene or hardening backlog item"

        item["occurrences"] = 1
        item["affected_packages"] = [item["package"]] if item["package"] else []
        item["dependency_chains"] = [item["dependency_chain"]] if item["dependency_chain"] else []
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

    layer_comparison = {}
    for layer in sorted(set(raw_by_layer) | set(triaged_by_layer)):
        raw_n = raw_by_layer.get(layer, 0)
        tri_n = triaged_by_layer.get(layer, 0)
        collapsed_n = raw_n - tri_n
        disp_name, rule_desc = LAYER_DISPLAY_INFO.get(layer, (layer, "Standard triage"))
        layer_comparison[layer] = {
            "display_name": disp_name,
            "raw": raw_n,
            "triaged": tri_n,
            "collapsed": collapsed_n,
            "reduction_pct": round((collapsed_n / max(raw_n, 1)) * 100, 1),
            "rule": rule_desc,
        }

    correlation_summary = {
        "sast_cwes_detected": sorted(sast_cwes),
        "dast_cwes_detected": sorted(dast_cwes),
        "matched_toxic_cwes": matched_cwes,
        "confirmed_toxic_findings": toxic_paths,
        "explanation": (
            f"Matched CWE(s) {', '.join('CWE-' + c for c in matched_cwes)} across SAST source sinks and live DAST endpoints -> escalated to P0."
            if matched_cwes
            else f"Checked {len(sast_cwes)} distinct SAST CWE(s) against {len(dast_cwes)} live DAST CWE(s): 0 overlapping CWEs found (no P0 toxic paths)."
        ),
    }

    audit_log = {
        "raw_total": len(findings),
        "triaged_total": len(triaged_list),
        "eliminated_duplicates": len(findings) - len(triaged_list),
        "noise_reduction_pct": round((1 - len(triaged_list) / max(len(findings), 1)) * 100, 2),
        "layer_comparison": layer_comparison,
        "cross_layer_correlation": correlation_summary,
        "governance_posture_excluded_from_code_tickets": gov_summary,
        "merge_events": merge_events,
    }

    return {
        "raw_count": len(findings),
        "triaged_count": len(triaged_list),
        "noise_reduction_pct": audit_log["noise_reduction_pct"],
        "confirmed_toxic_paths": toxic_paths,
        "layer_breakdown": triaged_by_layer,
        "layer_comparison": layer_comparison,
        "cross_layer_correlation": correlation_summary,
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


def export_mcp_correlated_sarif(triaged_findings: list[dict[str, Any]], out_path: Path) -> None:
    """
    Exports deduplicated Container CVEs and confirmed P0 Cross-Layer Toxic Paths into a valid
    SARIF v2.1.0 file (`mcp-correlated.sarif`) so engineers can view and manage them directly
    inside GitHub -> Security -> Code scanning without needing any external platform.
    """
    sev_to_score = {"Critical": "9.5", "High": "7.8", "Medium": "5.3", "Low": "2.5", "Informational": "0.0"}
    sev_to_level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Informational": "note"}

    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in triaged_findings:
        # Publish container-layer CVEs (which aren't uploaded by Trivy FS) and confirmed P0 toxic paths
        if f["layer"] != "container-layer" and not f["toxic_path"]:
            continue

        rid = f"mcp/{f['rule_id']}" if not f["toxic_path"] else f"mcp/toxic-path-{f['rule_id']}"
        pkg_list = "\n".join(f"- `{p}`" for p in f.get("affected_packages") or [])
        chain_list = "\n".join(f"- `{c}`" for c in f.get("dependency_chains") or [])

        if rid not in rules_map:
            tags = ["security", f"priority-{f['priority'].lower()}", f["layer"]]
            if f["toxic_path"]:
                tags.append("toxic-path")
            if f.get("cwe") and f["cwe"].isdigit():
                tags.append(f"external/cwe/cwe-{int(f['cwe']):03d}")

            md_parts = [
                f"### MCP Correlation & Triage Summary",
                f"- **Priority:** `{f['priority']}` | **Technical Severity:** `{f['severity']}`",
                f"- **Rationale:** {f['rationale']}",
                f"- **Deduplicated Occurrences:** `{f['occurrences']}`",
                "",
                f"### Details",
                f"{f['detail_text']}",
                "",
                f"### Remediation",
                f"{f['remediation_text']}",
            ]
            if chain_list:
                md_parts.extend(["", "### Dependency / Image Path", chain_list])
            if pkg_list:
                md_parts.extend(["", "### Collapsed Affected Packages", pkg_list])

            rules_map[rid] = {
                "id": rid,
                "name": f.get("short_title") or f["rule_id"],
                "shortDescription": {"text": _smart_title(f["title"], 120)},
                "fullDescription": {"text": _smart_title(f["detail_text"], 500)},
                "help": {
                    "text": f["remediation_text"],
                    "markdown": "\n".join(md_parts),
                },
                "defaultConfiguration": {"level": sev_to_level.get(f["severity"], "warning")},
                "properties": {
                    "security-severity": sev_to_score.get(f["severity"], "5.3"),
                    "tags": tags,
                },
            }

        # Map container-layer location cleanly to Dockerfile (line 1) so GitHub SARIF validation succeeds
        raw_fp = f.get("file_path") or "Dockerfile"
        uri_path = "Dockerfile" if f["layer"] == "container-layer" else raw_fp.lstrip("/")
        line_num = max(int(f.get("line") or 1), 1)

        msg_lines = [
            f"[{f['priority']} | {f['severity']}] {f['title']}",
            f"Rationale: {f['rationale']}",
        ]
        if f.get("affected_packages"):
            msg_lines.append(f"Affected Packages ({f['occurrences']}): {', '.join(f['affected_packages'][:10])}")
        msg_lines.append(f"Fix: {f['remediation_text']}")

        results.append({
            "ruleId": rid,
            "level": sev_to_level.get(f["severity"], "warning"),
            "message": {"text": "\n".join(msg_lines)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri_path},
                        "region": {"startLine": line_num},
                    }
                }
            ],
        })

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "MCP-Correlated-Triage",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    out_path.write_text(json.dumps(sarif_doc, indent=2), encoding="utf-8")


def compute_dsomm_scores(
    triage_summary: dict[str, Any],
    enabled_layers: set[str],
    gov_summary: dict[str, Any],
    sla_metrics: dict[str, Any],
) -> dict[str, Any]:
    """
    Calibrated, SLA-Aware 8-Domain OWASP DSOMM Scoring & Actionable Improvement Rubric.
    """
    findings = triage_summary["findings"]
    pb = triage_summary["priority_breakdown"]
    breached_by_layer = sla_metrics.get("sla_breached_by_layer") or {}

    def _evaluate_domain(
        key: str,
        layer_name: str,
        control_enabled: bool,
        control_evidence: str,
        l4_target: str,
        l5_target: str,
        has_targets: bool = True,
    ) -> dict[str, Any]:
        items = [f for f in findings if f["layer"] == layer_name]
        p0 = sum(1 for f in items if f["priority"] == "P0")
        p1 = sum(1 for f in items if f["priority"] == "P1")
        p2 = sum(1 for f in items if f["priority"] == "P2")
        p3 = sum(1 for f in items if f["priority"] == "P3")
        sla_breached = breached_by_layer.get(layer_name, 0)

        if not control_enabled:
            score, level, status_label = 15.0, 1, "L1 Ad-Hoc"
            next_step = f"Enable automated CI scanning for {DSOMM_AXIS_LABELS[key]} to reach L2-L3."
        elif not has_targets:
            score, level, status_label = 60.0, 3, "L3 Baseline"
            next_step = "Scanner active, but 0 target manifests/files detected in repo; add lockfiles/targets to verify L4."
        elif p0 > 0:
            score = max(25.0, round(40.0 - min(p0 * 5.0, 15.0), 1))
            level, status_label = 2, "L2 Initial"
            next_step = f"Eliminate {p0} P0 toxic/malware finding(s) within 3-day SLA to advance to L3."
        elif p1 > 0 and sla_breached > 0:
            score = max(35.0, round(48.0 - min(sla_breached * 2.0, 13.0), 1))
            level, status_label = 2, "L2 SLA Breach"
            next_step = f"Remediate {sla_breached} SLA-overdue finding(s) (>14d) and {p1} open P1 flaw(s) ({l4_target}) to reach L4."
        elif p1 > 0:
            score = max(45.0, round(60.0 - min(p1 * 0.5, 15.0), 1))
            level, status_label = 3, "L3 Repeatable"
            next_step = f"Remediate {p1} P1 finding(s) ({l4_target}) within 14-day SLA to reach L4."
        elif p2 > 0 or p3 > 0:
            penalty = min(p2 * 0.3 + p3 * 0.4 + sla_breached * 1.0, 13.0)
            score = max(65.0, round(78.0 - penalty, 1))
            level, status_label = 4, "L4 Managed"
            next_step = f"Clear {p2} P2 & {p3} P3 item(s) and {l5_target} to reach L5."
        else:
            score, level, status_label = 80.0, 4, "L4 Managed"
            next_step = f"Zero open findings; {l5_target} to advance from L4 to L5 Optimized."

        return {
            "axis_key": key,
            "label": DSOMM_AXIS_LABELS[key],
            "score_pct": score,
            "level": level,
            "status_label": status_label,
            "counts": {"P0": p0, "P1": p1, "P2": p2, "P3": p3, "SLA_Breached": sla_breached},
            "evidence": control_evidence,
            "improvement_action": next_step,
        }

    sca_targets = gov_summary.get("sca_targets_scanned") or []

    domains: list[dict[str, Any]] = [
        _evaluate_domain(
            "Static_Depth_Apps",
            "code-layer",
            "sast" in enabled_layers,
            "CodeQL / Semgrep SAST active on PR & schedule",
            "sanitize SQLi/CmdInj/XSS/GHA sinks",
            "add custom org Semgrep/CodeQL rules & strict PR blocking",
        ),
        _evaluate_domain(
            "Static_Depth_Infra",
            "iac-cicd-layer",
            "iac" in enabled_layers,
            "Checkov IaC, Dockerfile & GHA policy scanner active",
            "remove hardcoded secrets & privileged containers",
            "enforce Docker HEALTHCHECK, non-root USER & scoped GHA perms",
        ),
        _evaluate_domain(
            "Dynamic_Depth_Apps",
            "runtime-layer",
            "dast" in enabled_layers,
            "Ephemeral Docker + OWASP ZAP baseline DAST active",
            "patch runtime High/Critical endpoints",
            "run authenticated ZAP active scan & enforce CSP/HSTS headers",
        ),
        _evaluate_domain(
            "Dynamic_Depth_Container",
            "container-layer",
            "container" in enabled_layers,
            "Trivy container image scan + MCP CVE deduplication",
            "patch runtime-reachable container CVEs",
            "adopt distroless/minimal base images & image signing",
        ),
        _evaluate_domain(
            "Patch_Management_SCA",
            "dependency-layer",
            "sca" in enabled_layers,
            f"Trivy FS + Dependency Graph ({', '.join(sca_targets) if sca_targets else 'no lockfile in repo'})",
            "upgrade vulnerable Direct dependencies",
            "enable Medium/Low SCA checks, VEX triage & automated Renovate PRs",
            has_targets=bool(sca_targets),
        ),
    ]

    # 6. Source & Supply Chain
    gov_total = max(gov_summary.get("total_checks", 1), 1)
    gov_failed = gov_summary.get("failed_checks", 0)
    gov_pass_ratio = max(0.0, (gov_total - gov_failed) / gov_total)
    sc_score = round(35.0 + gov_pass_ratio * 65.0, 1) if "scorecard" in enabled_layers else 15.0
    sc_lvl = max(1, min(5, round(sc_score / 20.0)))
    sc_status = {1: "L1 Ad-Hoc", 2: "L2 Initial", 3: "L3 Repeatable", 4: "L4 Managed", 5: "L5 Optimized"}[sc_lvl]
    domains.append({
        "axis_key": "Build_And_Source_Control",
        "label": DSOMM_AXIS_LABELS["Build_And_Source_Control"],
        "score_pct": sc_score,
        "level": sc_lvl,
        "status_label": sc_status,
        "counts": {"P0": 0, "P1": 0, "P2": gov_failed, "P3": 0, "SLA_Breached": 0},
        "evidence": f"OpenSSF Scorecard ({gov_total - gov_failed}/{gov_total} checks passed)",
        "improvement_action": "Pin GitHub Actions to 40-char SHAs, enable branch protection & Dependabot.",
    })

    # 7. Threat Modeling
    if "threat-model" not in enabled_layers:
        tm_score, tm_lvl, tm_status = 35.0, 2, "L2 Initial"
    elif pb["P0"] == 0 and pb["P1"] == 0:
        tm_score, tm_lvl, tm_status = 75.0, 4, "L4 Managed"
    else:
        tm_score, tm_lvl, tm_status = 55.0, 3, "L3 Repeatable"

    domains.append({
        "axis_key": "Design_Threat_Modeling",
        "label": DSOMM_AXIS_LABELS["Design_Threat_Modeling"],
        "score_pct": tm_score,
        "level": tm_lvl,
        "status_label": tm_status,
        "counts": {"P0": pb["P0"], "P1": pb["P1"], "P2": 0, "P3": 0, "SLA_Breached": 0},
        "evidence": "On-demand STRIDE DFD threat model workflow deployed",
        "improvement_action": "Validate STRIDE mitigations against P1 code/runtime sinks to reach L4-L5.",
    })

    # 8. DevSecOps Gate & Triage
    total_sla_breached = sla_metrics.get("sla_breached_total", 0)
    if pb["P0"] > 0:
        gate_score, gate_lvl, gate_status = 40.0, 2, "L2 Initial"
        gate_next = f"CI Gate blocked on {pb['P0']} P0 finding(s); remediate toxic paths first."
    elif pb["P1"] > 0:
        gate_score = max(62.0, round(74.0 - min(total_sla_breached * 0.5, 12.0), 1))
        gate_lvl, gate_status = 4, "L4 Managed"
        gate_next = f"MCP grouping & GitHub SLA tracking active ({total_sla_breached} SLA-overdue); enforce P1 gate ({pb['P1']} open) for L5."
    else:
        gate_score, gate_lvl, gate_status = 88.0, 5, "L5 Optimized"
        gate_next = "MCP correlation, GitHub SLA tracking & zero-P0/P1 gate verified (L5)."

    domains.append({
        "axis_key": "Consolidation_And_Gate",
        "label": DSOMM_AXIS_LABELS["Consolidation_And_Gate"],
        "score_pct": gate_score,
        "level": gate_lvl,
        "status_label": gate_status,
        "counts": {"P0": pb["P0"], "P1": pb["P1"], "P2": pb["P2"], "P3": pb["P3"], "SLA_Breached": total_sla_breached},
        "evidence": f"MCP Triage ({triage_summary['noise_reduction_pct']}% reduction) + {sla_metrics.get('source', 'GitHub')} SLA tracking",
        "improvement_action": gate_next,
    })

    axes_pct = {d["axis_key"]: d["score_pct"] for d in domains}
    axes_levels = {d["axis_key"]: d["level"] for d in domains}
    dsomm_overall = round(sum(d["score_pct"] for d in domains) / len(domains), 2)
    overall_lvl = max(1, min(5, round(dsomm_overall / 20.0)))

    return {
        "owasp_dsomm": {
            **axes_pct,
            "Levels_L1_L5": axes_levels,
            "Overall_Pct": dsomm_overall,
            "Overall_Level": f"L{overall_lvl}",
            "SLA_Metrics": sla_metrics,
            "Domain_Details": domains,
        }
    }


def export_pretriaged_json(triaged_findings: list[dict[str, Any]], out_path: Path) -> None:
    """Exports structured, deduplicated findings JSON as a portable audit artifact."""
    records = []
    for f in triaged_findings:
        records.append({
            "priority": f["priority"],
            "severity": f["severity"],
            "title": f["title"],
            "short_title": f.get("short_title") or f["title"],
            "layer": f["layer"],
            "tool": f["tool"],
            "rule_id": f["rule_id"],
            "cwe": f["cwe"],
            "cve": f["cve"],
            "occurrences": f["occurrences"],
            "dependency_type": f.get("dependency_type") or "",
            "dependency_chains": f.get("dependency_chains") or [],
            "affected_packages": f.get("affected_packages") or [],
            "affected_locations": f.get("affected_locations") or [],
            "endpoints": f.get("endpoints") or [],
            "rationale": f["rationale"],
            "remediation": f["remediation_text"],
            "references": f.get("references") or [],
        })
    out_path.write_text(json.dumps({"findings": records}, indent=2), encoding="utf-8")


def generate_job_summary_markdown(repo_name: str, triage: dict[str, Any], maturity: dict[str, Any], out_path: Path) -> None:
    """
    Generates a standalone GitHub Actions Job Summary containing the Executive Summary,
    Layer Consolidation Breakdown, 8-Domain OWASP DSOMM Roadmap, and Top 15 Engineer Fixes.
    """
    pb = triage["priority_breakdown"]
    dsomm = maturity["owasp_dsomm"]
    corr = triage["cross_layer_correlation"]
    lcomp = triage["layer_comparison"]
    sla = dsomm.get("SLA_Metrics") or {}

    sla_str = (
        f"Source: `{sla['source']}` | Open Alerts: `{sla['active_count']}` | SLA Breached: **{sla['sla_breached_total']}** | Avg Age: `{sla['avg_age_days']}d`"
        if sla.get("connected")
        else "Evaluated on current CI scan snapshot"
    )

    lines = [
        f"## SecOps MCP Triage & OWASP DSOMM Scorecard (`{repo_name}`)",
        "",
        "### 1. Executive Summary",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Overall OWASP DSOMM Maturity** | **{dsomm['Overall_Pct']}% ({dsomm['Overall_Level']})** |",
        f"| **Raw vs. Selectively Grouped Issues** | `{triage['raw_count']}` -> `{triage['triaged_count']}` (**{triage['noise_reduction_pct']}% noise reduction**, `{triage['audit_log']['eliminated_duplicates']}` duplicates collapsed) |",
        f"| **Cross-Layer Correlation (`SAST` & `DAST`)** | **{triage['confirmed_toxic_paths']} Toxic Path(s)** - {corr['explanation']} |",
        f"| **Priority Queue** | `P0`: **{pb['P0']}** | `P1`: **{pb['P1']}** | `P2`: **{pb['P2']}** | `P3`: **{pb['P3']}** |",
        f"| **SLA & Finding Age Telemetry** | {sla_str} |",
        "",
        "### 2. Why Findings Decreased (Layer-by-Layer Consolidation Breakdown)",
        "| Security Layer | Raw Alerts | Triaged Issues | Collapsed | Reduction | Grouping / Preservation Rule |",
        "| :--- | :---: | :---: | :---: | :---: | :--- |",
    ]
    for info in lcomp.values():
        lines.append(
            f"| {info['display_name']} | {info['raw']} | {info['triaged']} | -{info['collapsed']} | {info['reduction_pct']}% | {info['rule']} |"
        )

    lines.extend([
        "",
        "### 3. OWASP DSOMM 8-Domain Maturity & Improvement Feedback",
        "| DSOMM Domain | Level | Score | Open (`P0/P1/P2/P3`) | How to Improve to Next Level |",
        "| :--- | :---: | :---: | :---: | :--- |",
    ])
    for d in dsomm.get("Domain_Details") or []:
        c = d["counts"]
        lines.append(
            f"| {d['label']} | **{d['status_label']}** | {d['score_pct']}% | `{c['P0']}/{c['P1']}/{c['P2']}/{c['P3']}` | {d['improvement_action']} |"
        )

    lines.extend([
        "",
        "### 4. Top 15 Prioritized Engineering Remediation Actions",
        "| Priority / Sev | Vulnerability | Location / Dependency Path | Concrete Engineering Fix |",
        "| :---: | :--- | :--- | :--- |",
    ])
    for f in triage["findings"][:15]:
        loc_info = (
            f"`{f['dependency_type']}`: `{f['dependency_chain']}`"
            if f.get("dependency_chain")
            else f"`{f['file_path']}:{f['line']}`"
        )
        short_issue = f.get("short_title") or f["title"]
        lines.append(
            f"| **{f['priority']}** ({f['severity']}) | {short_issue} | {loc_info} | {f['remediation_text']} |"
        )

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_executive_pdf(repo_name: str, triage: dict[str, Any], maturity: dict[str, Any], out_dir: Path) -> None:
    """
    Generates a 4-Page Management, Audit & Engineering Maturity PDF.
    """
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
        from fpdf import FPDF
    except ImportError:
        return

    domains = maturity["owasp_dsomm"].get("Domain_Details") or []
    labels = [d["label"] for d in domains]
    levels = [d["level"] for d in domains]
    n = len(labels)
    angles = np.linspace(0, 2 * np.pi, n, endpoint=False)
    width = (2 * np.pi) / n

    fig, ax = plt.subplots(figsize=(7.6, 7.6), subplot_kw={"projection": "polar"})
    ax.set_theta_offset(np.pi / 2)
    ax.set_theta_direction(-1)

    for ring in range(1, 6):
        colors = ["#1e4e8c" if lvl >= ring else "#edf2f7" for lvl in levels]
        ax.bar(angles, [1] * n, width=width, bottom=ring - 1, color=colors, edgecolor="#4a5568", linewidth=0.9)

    ax.set_ylim(0, 5)
    ax.set_yticks([1, 2, 3, 4, 5])
    ax.set_yticklabels(["L1", "L2", "L3", "L4", "L5"], fontsize=8.5, fontweight="bold", color="#1a202c")
    ax.set_xticks(angles)
    ax.set_xticklabels(labels, fontsize=8.5, fontweight="bold")
    ax.tick_params(axis="x", pad=20)
    ax.set_title(f"OWASP DSOMM 8-Domain Maturity Heatmap - {repo_name}", fontsize=12, fontweight="bold", pad=28)

    heatmap_png = out_dir / "dsomm-circular-heatmap.png"
    plt.tight_layout()
    plt.savefig(heatmap_png, dpi=200)
    plt.close(fig)

    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=13)

    # --- PAGE 1: EXECUTIVE SUMMARY, LAYER REDUCTION MATH & CIRCULAR HEATMAP ---
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 15)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 8, _pdf_safe(f"DevSecOps Audit & OWASP DSOMM Maturity Report: {repo_name}"), ln=True)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 5, "GitHub-Native MCP Cross-Layer Correlation, Selective Deduplication & Engineering Roadmap", ln=True)
    pdf.ln(2)

    pb = triage["priority_breakdown"]
    sb = triage["severity_breakdown"]
    dsomm = maturity["owasp_dsomm"]
    corr = triage["cross_layer_correlation"]
    sla = dsomm.get("SLA_Metrics") or {}
    sla_text = (
        f"{sla['source']}: {sla['active_count']} open | SLA Breached: {sla['sla_breached_total']} | Avg Age: {sla['avg_age_days']} days"
        if sla.get("connected")
        else "Evaluated on current CI scan snapshot"
    )

    pdf.set_font("Helvetica", "B", 10.5)
    pdf.set_text_color(20, 20, 20)
    pdf.cell(0, 6.5, "1. Executive Posture & Cross-Layer Correlation Summary", ln=True)

    pdf.set_font("Helvetica", "", 8.5)
    with pdf.table(col_widths=(56, 134), text_align=("LEFT", "LEFT"), line_height=4.8) as table:
        rows = [
            ("Overall DSOMM Maturity", f"{dsomm['Overall_Pct']}% ({dsomm['Overall_Level']}) - Average across 8 DevSecOps domains"),
            ("Consolidation Summary", f"{triage['raw_count']} raw alerts -> {triage['triaged_count']} triaged issues ({triage['noise_reduction_pct']}% reduction; {triage['audit_log']['eliminated_duplicates']} duplicates merged)"),
            ("Cross-Layer Correlation", corr["explanation"]),
            ("Priority Queue (Risk)", f"P0 (Toxic/Malware): {pb['P0']} | P1 (Exploitable Crit/High): {pb['P1']} | P2 (Static/Transitive): {pb['P2']} | P3 (Hygiene): {pb['P3']}"),
            ("Technical Severities", f"Critical: {sb['Critical']} | High: {sb['High']} | Medium: {sb['Medium']} | Low: {sb['Low']} | Info: {sb['Informational']}"),
            ("SLA & Finding Age", sla_text),
        ]
        for k, v in rows:
            r = table.row()
            r.cell(_pdf_safe(k))
            r.cell(_pdf_safe(v))

    pdf.ln(2.5)
    pdf.set_font("Helvetica", "B", 10.5)
    pdf.cell(0, 6.5, "2. Why Findings Decreased (Layer-by-Layer Consolidation Breakdown)", ln=True)
    pdf.set_font("Helvetica", "", 8)
    with pdf.table(col_widths=(46, 18, 20, 22, 84), text_align=("LEFT", "CENTER", "CENTER", "CENTER", "LEFT"), line_height=4.5) as table:
        hdr = table.row()
        for h in ("Security Layer", "Raw", "Triaged", "Collapsed", "Consolidation / Preservation Rule"):
            hdr.cell(h)
        for info in triage["layer_comparison"].values():
            r = table.row()
            r.cell(_pdf_safe(info["display_name"]))
            r.cell(str(info["raw"]))
            r.cell(str(info["triaged"]))
            r.cell(f"-{info['collapsed']} ({info['reduction_pct']}%)")
            r.cell(_pdf_safe(info["rule"]))

    pdf.ln(2.5)
    pdf.set_font("Helvetica", "B", 10.5)
    pdf.cell(0, 6.5, "3. OWASP DSOMM 8-Domain Circular Heatmap (Levels 1-5)", ln=True)
    pdf.image(str(heatmap_png), x=48, w=110)

    # --- PAGE 2: DSOMM LEVEL RUBRIC & 8-DOMAIN AUDIT IMPROVEMENT MATRIX ---
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 7.5, "4. OWASP DSOMM Maturity Level Rubric (L1 - L5)", ln=True)
    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(20, 20, 20)
    with pdf.table(col_widths=(28, 30, 132), text_align=("CENTER", "LEFT", "LEFT"), line_height=4.6) as table:
        hdr = table.row()
        for h in ("Level & Range", "Stage", "Empirical Gate & Engineering Definition"):
            hdr.cell(h)
        for lvl_rng, stage, defn in DSOMM_LEVEL_DEFINITIONS:
            r = table.row()
            r.cell(lvl_rng)
            r.cell(stage)
            r.cell(_pdf_safe(defn))

    pdf.ln(3.5)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 7.5, "5. Domain-by-Domain Assessment & Improvement Roadmap", ln=True)
    pdf.set_font("Helvetica", "", 7.8)
    pdf.set_text_color(20, 20, 20)
    with pdf.table(col_widths=(42, 26, 24, 42, 56), text_align=("LEFT", "CENTER", "CENTER", "LEFT", "LEFT"), line_height=4.8) as table:
        hdr = table.row()
        for h in ("DSOMM Domain", "Current Level", "Open P0-P3", "Active Control Evidence", "Project Feedback: How to Improve"):
            hdr.cell(h)
        for d in domains:
            c = d["counts"]
            r = table.row()
            r.cell(_pdf_safe(d["label"]))
            r.cell(_pdf_safe(f"{d['status_label']} ({d['score_pct']}%)"))
            r.cell(f"{c['P0']}/{c['P1']}/{c['P2']}/{c['P3']}")
            r.cell(_pdf_safe(d["evidence"]))
            r.cell(_pdf_safe(d["improvement_action"]))

    # --- PAGE 3: CONCISE ENGINEERING PLAYBOOK & SUPPLY CHAIN GOVERNANCE ---
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 7.5, "6. Prioritized Engineering Remediation Playbook (Top 16 Root Issues)", ln=True)
    pdf.set_font("Helvetica", "", 7.6)
    pdf.set_text_color(20, 20, 20)
    with pdf.table(col_widths=(24, 52, 48, 66), text_align=("CENTER", "LEFT", "LEFT", "LEFT"), line_height=4.6) as table:
        hdr = table.row()
        for h in ("Priority / Sev", "Vulnerability & Scanner", "Location / Dependency Path", "Concrete Engineering Fix"):
            hdr.cell(h)
        for f in triage["findings"][:16]:
            loc_info = (
                f"{f['dependency_type']}: {f['dependency_chain']}"
                if f.get("dependency_chain")
                else f"{f['file_path']}:{f['line']}"
            )
            short_issue = f.get("short_title") or f["title"]
            scanner_tag = f["tool"] if f["rule_id"] in short_issue else f"{f['tool']} | {f['rule_id']}"
            r = table.row()
            r.cell(f"{f['priority']} | {f['severity']}")
            r.cell(_pdf_safe(f"{short_issue}\n({scanner_tag})"))
            r.cell(_pdf_safe(loc_info[:95]))
            r.cell(_pdf_safe(f["remediation_text"][:125]))

    gov = triage["audit_log"].get("governance_posture_excluded_from_code_tickets") or {}
    failed_gov = [c for c in (gov.get("checks") or []) if not c.get("passed")]
    if failed_gov:
        gov_counts: dict[str, dict[str, Any]] = {}
        for c in failed_gov:
            rid = c.get("rule_id") or "Governance"
            if rid not in gov_counts:
                gov_counts[rid] = {"count": 0, "summary": c.get("summary") or ""}
            gov_counts[rid]["count"] += 1

        pdf.ln(3.5)
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_text_color(20, 45, 85)
        pdf.cell(0, 7, "7. Supply-Chain & Repository Governance Hardening (OpenSSF Scorecard)", ln=True)
        pdf.set_font("Helvetica", "", 7.6)
        pdf.set_text_color(20, 20, 20)
        with pdf.table(col_widths=(42, 20, 56, 72), text_align=("LEFT", "CENTER", "LEFT", "LEFT"), line_height=4.5) as table:
            hdr = table.row()
            for h in ("Scorecard Check", "Impact / Hits", "Detected Gap", "Recommended Pulumi / GitHub Fix"):
                hdr.cell(h)
            for rid, info in list(gov_counts.items())[:9]:
                impact, fix_txt = SCORECARD_GUIDANCE.get(
                    rid, ("Medium", "Remediate repository supply-chain policy per OpenSSF guidelines.")
                )
                r = table.row()
                r.cell(_pdf_safe(rid))
                r.cell(f"{impact} ({info['count']})")
                r.cell(_pdf_safe(info["summary"][:80]))
                r.cell(_pdf_safe(fix_txt))

    # --- PAGE 4: 8-DOMAIN L1-L5 PROGRESSION REFERENCE GUIDE ---
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 7.5, "8. OWASP DSOMM 8-Domain Reference & Level Progression Guide (L1 -> L5)", ln=True)
    pdf.set_font("Helvetica", "", 8.2)
    pdf.set_text_color(60, 60, 60)
    pdf.cell(0, 5, "Defines each DevSecOps domain and the exact technical criteria required to advance from Level 1 to Level 5.", ln=True)
    pdf.ln(2)

    pdf.set_font("Helvetica", "", 7.8)
    pdf.set_text_color(20, 20, 20)
    with pdf.table(col_widths=(44, 146), text_align=("LEFT", "LEFT"), line_height=4.8) as table:
        hdr = table.row()
        hdr.cell("OWASP DSOMM Domain")
        hdr.cell("Maturity Progression Criteria (L1 -> L2 -> L3 -> L4 -> L5)")
        for dom_name, prog_desc in DSOMM_DOMAIN_PROGRESSION:
            r = table.row()
            r.cell(_pdf_safe(dom_name))
            r.cell(_pdf_safe(prog_desc))

    pdf.output(str(out_dir / "management-maturity-report.pdf"))


if mcp:

    @mcp.tool()
    def triage_staged_artifacts(stage_dir: str, gate_threshold: str = "P0") -> dict[str, Any]:
        """Parses, selectively groups, correlates, and scores staged scanner outputs."""
        raw, gov = parse_staged_artifacts(Path(stage_dir))
        triage = correlate_and_prioritize(raw, gov)
        sla = _fetch_github_sla_metrics("", "")
        maturity = compute_dsomm_scores(
            triage, {"sast", "sca", "container", "iac", "scorecard", "dast", "threat-model", "mcp-gate"}, gov, sla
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
    parser = argparse.ArgumentParser(description="GitHub-Native MCP Scoring & Triage Server")
    parser.add_argument("--stage-dir", help="Directory containing staged scanner SARIF/JSON artifacts")
    parser.add_argument("--out-dir", default="mcp-triage-out", help="Directory for output SARIF, JSON, CSV & PDF")
    parser.add_argument("--repo-name", default="unknown-repo", help="Repository name for reporting")
    parser.add_argument("--repo-slug", default="", help="GitHub owner/repo slug for GitHub SLA queries")
    parser.add_argument("--gh-token", default="", help="GitHub token for Code Scanning API SLA queries")
    parser.add_argument("--gate-threshold", default="P0", choices=["P0", "P1", "NONE"], help="CI quality gate")
    args = parser.parse_args()

    if args.stage_dir:
        out_path = Path(args.out_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        raw, gov = parse_staged_artifacts(Path(args.stage_dir))
        triage = correlate_and_prioritize(raw, gov)
        sla = _fetch_github_sla_metrics(args.repo_slug, args.gh_token)
        maturity = compute_dsomm_scores(
            triage, {"sast", "sca", "container", "iac", "scorecard", "dast", "threat-model", "mcp-gate"}, gov, sla
        )

        export_mcp_correlated_sarif(triage["findings"], out_path / "mcp-correlated.sarif")
        export_pretriaged_json(triage["findings"], out_path / "pretriaged-findings.json")
        (out_path / "triage-audit-log.json").write_text(json.dumps(triage["audit_log"], indent=2), encoding="utf-8")
        generate_job_summary_markdown(args.repo_name, triage, maturity, out_path / "job-summary.md")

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