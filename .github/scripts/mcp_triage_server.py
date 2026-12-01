#!/usr/bin/env python3
"""
100% GitHub-Native MCP Scoring, Image-Level Container Consolidation, Inline SCA Dependency-Tree Triage,
False-Positive/Reachability Guidance & SLA-Aware OWASP DSOMM Engine.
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

LANG_PKG_TYPES = {
    "npm", "yarn", "pnpm", "composer", "pip", "pipenv", "poetry",
    "gomod", "cargo", "maven", "gradle", "nuget", "bundler", "pub", "hex",
}

TEST_OR_FIXTURE_MARKERS = ("test/", "tests/", "__tests__/", "spec/", ".spec.", ".test.", "mock", "fixture", "example/")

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
    "container-layer": ("Container Image OS/Libs", "Consolidated into 1 image-level hardening alert"),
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
        "L1: No image scan | L2: Malware/P0 image flaw | L3: Trivy image scan with P1 CVEs | L4: Zero P0/P1 + image-level CVE consolidation | L5: Zero P0-P3 via distroless/minimal base images.",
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
    return str(int(match.group(1))) if match else ""


def _clean_html(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text or "").strip()


def _clean_semgrep_text(text: str) -> str:
    if not text:
        return ""
    cleaned = re.sub(
        r"[^\x00-\x7F]*\s*Enable cross-file analysis and Pro rules.*$",
        "",
        text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    return cleaned.strip()


def _md_cell(text: str, max_len: int = 160) -> str:
    """Strips Markdown headings, code blocks, newlines, and pipes so a table row never breaks."""
    if not text:
        return ""
    cleaned = re.split(r"(?:^|\n)##+\s*(?:Recommendation|Example|References)\b", text, maxsplit=1, flags=re.IGNORECASE)[0]
    cleaned = re.sub(r"```[\s\S]*?```", " ", cleaned)
    cleaned = re.sub(r"^#+\s*", "", cleaned.strip())
    cleaned = cleaned.replace("|", "/").replace("\r", " ").replace("\n", " ")
    cleaned = " ".join(cleaned.split())
    if len(cleaned) <= max_len:
        return cleaned
    cut = cleaned[: max_len - 3].rsplit(" ", 1)[0]
    return f"{cut}..."


def _concise_sast_fix(rule_id: str, cwe: str, raw_help: str, file_path: str, line: int) -> str:
    """Produces a crisp 1-line engineering fix instead of dumping multi-paragraph SARIF docs."""
    cwe_fixes = {
        "78": "Avoid shell execution with untrusted input; use parameterized process args (`execFile` / `escapeshellarg`).",
        "79": "Context-encode untrusted output and enforce a strict Content-Security-Policy (CSP).",
        "89": "Replace string-concatenated queries with parameterized prepared statements / ORM bindings.",
        "94": "Remove dynamic code evaluation (`eval` / `Function` / template injection) on user-controlled input.",
        "22": "Canonicalize file paths and enforce an allowlisted base directory to block path traversal.",
        "352": "Enforce anti-CSRF tokens and `SameSite=Strict/Lax` session cookies on state-changing routes.",
        "502": "Avoid deserializing untrusted payloads; use safe JSON schemas with strict type validation.",
        "601": "Validate redirect targets against a strict allowlist of relative paths or trusted domains.",
        "611": "Disable external entity resolution (XXE) in XML parser configuration.",
        "798": "Remove hardcoded credential/secret and load it via GitHub Secrets or a vault at runtime.",
        "918": "Validate outbound URLs against an allowlist and block private/metadata IP ranges (SSRF).",
    }
    if cwe in cwe_fixes:
        return f"{cwe_fixes[cwe]} (`{file_path}:{line}`)"

    stripped = _md_cell(raw_help, max_len=240)
    for sent in stripped.split(". "):
        s = sent.strip()
        if any(k in s.lower() for k in ("instead", "use ", "ensure", "pin ", "sanitize", "escape", "avoid", "replace")):
            return _md_cell(s, max_len=145)
    return f"Validate/sanitize untrusted input for `{rule_id.split('/')[-1]}` at `{file_path}:{line}`."


def _short_sast_name(rule_id: str, cwe: str) -> str:
    clean_id = rule_id.split("/")[-1]
    slug = clean_id.split(".")[-1].replace("-", " ").replace("_", " ").title()
    return f"{slug} (CWE-{cwe})" if cwe else slug


def _smart_title(text: str, max_len: int = 115) -> str:
    clean = " ".join((text or "").split())
    if len(clean) <= max_len:
        return clean
    first_sentence = clean.split(". ")[0]
    if 20 <= len(first_sentence) <= max_len:
        return first_sentence + "."
    cut = clean[: max_len - 3].rsplit(" ", 1)[0]
    return f"{cut}..."


def _pdf_safe(text: str) -> str:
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


def _collect_sarif_rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Collects rules from both `tool.driver.rules` and `tool.extensions[].rules` (used by CodeQL)."""
    rules: dict[str, dict[str, Any]] = {}
    tool = run.get("tool") or {}
    for r in ((tool.get("driver") or {}).get("rules") or []):
        if isinstance(r, dict) and "id" in r:
            rules[r["id"]] = r
    for ext in (tool.get("extensions") or []):
        if not isinstance(ext, dict):
            continue
        for r in (ext.get("rules") or []):
            if isinstance(r, dict) and "id" in r and r["id"] not in rules:
                rules[r["id"]] = r
    return rules


def parse_staged_artifacts(stage_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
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
                rules = _collect_sarif_rules(run)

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

                    cwe = next((_normalize_cwe(t) for t in tags if "cwe" in str(t).lower()), "")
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
                    raw_help = _clean_semgrep_text((rule_meta.get("help") or {}).get("text") or msg_text)
                    clean_fix = _concise_sast_fix(rule_id, cwe, raw_help, file_path, line)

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
                        "fixed_version": "",
                        "dependency_type": "",
                        "dependency_chain": "",
                        "file_path": file_path,
                        "line": line,
                        "endpoints": [],
                        "malware": False,
                        "detail_text": full_desc,
                        "remediation_text": clean_fix,
                        "references": list(dict.fromkeys(refs)),
                    })

    # 2. Trivy FS & Container JSON (dependency-layer & container-layer)
    for pattern, layer, prefix in [
        ("trivy-results.json", "dependency-layer", "[SCA]"),
        ("trivy-image-results.json", "container-layer", "[Container]"),
    ]:
        for path in stage_dir.rglob(pattern):
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            artifact_name = data.get("ArtifactName") or "Dockerfile"
            for result in data.get("Results") or []:
                target = result.get("Target") or ""
                res_class = (result.get("Class") or "").lower()
                res_type = (result.get("Type") or "").lower()
                if layer == "dependency-layer" and target and (res_class == "lang-pkgs" or res_type in LANG_PKG_TYPES):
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

                    refs = list(vuln.get("References") or [])[:4]
                    if vuln.get("PrimaryURL") and vuln["PrimaryURL"] not in refs:
                        refs.insert(0, vuln["PrimaryURL"])
                    elif cve.startswith("CVE-"):
                        refs.insert(0, f"https://nvd.nist.gov/vuln/detail/{cve}")
                    elif cve.startswith("GHSA-"):
                        refs.insert(0, f"https://github.com/advisories/{cve}")
                    if cwe.isdigit():
                        refs.append(f"https://cwe.mitre.org/data/definitions/{cwe}.html")

                    if fixed:
                        if dep_type == "Transitive" and top_parent:
                            fix_advice = (
                                f"Upgrade parent `{top_parent}` or override `{pkg}` -> `{fixed}`."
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
                        "fixed_version": fixed,
                        "image_name": artifact_name if layer == "container-layer" else "",
                        "dependency_type": dep_type,
                        "dependency_chain": dep_chain,
                        "file_path": "Dockerfile" if layer == "container-layer" else target,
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
                cname = check.get("check_name") or cid
                desc_lower = f"{cid} {cname}".lower()
                is_secret = "secret" in desc_lower or "private key" in desc_lower or "entropy" in desc_lower
                is_crit = is_secret or any(k in desc_lower for k in ("privileged", "host", "curl", "pipe", "sudo"))
                is_high = is_crit or any(k in desc_lower for k in ("root", "user", "add", "write-all"))

                if is_crit:
                    ckv_sev = "Critical"
                elif is_high:
                    ckv_sev = "High"
                elif any(k in desc_lower for k in ("healthcheck", "update", "pin")):
                    ckv_sev = "Low"
                else:
                    ckv_sev = "Medium"

                guideline = check.get("guideline") or ""
                fpath = (check.get("file_path") or "").lstrip("/")
                line_range = check.get("file_line_range") or [1]
                fline = max(int(line_range[0] or 1), 1)
                tag_lbl = "[Secret]" if is_secret else "[IaC]"
                findings.append({
                    "layer": "iac-cicd-layer",
                    "tool": "Checkov",
                    "rule_id": cid,
                    "short_title": f"{tag_lbl} {_smart_title(cname, 55)} ({cid})",
                    "title": f"{tag_lbl} {_smart_title(cname, 105)}",
                    "severity": ckv_sev,
                    "cwe": "798" if is_secret else ("78" if "curl" in desc_lower else ""),
                    "cve": "",
                    "package": "",
                    "fixed_version": "",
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
                refs = [u.strip() for u in _clean_html(alert.get("reference") or "").split() if u.startswith("http")][:4]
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
                    "fixed_version": "",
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


def _build_triage_insight(item: dict[str, Any], is_toxic: bool, is_test_file: bool) -> str:
    if item.get("malware"):
        return "CONFIRMED MALWARE: Remove package immediately and rotate CI/runtime secrets."
    if is_toxic:
        return "VERIFIED EXPLOITABLE: Static sink CWE matches live DAST finding; fix immediately."
    if item["layer"] == "container-layer":
        return "IMAGE-WIDE CONSOLIDATION: Patch base image / upgrade runtime packages in Dockerfile."
    if is_test_file:
        return "LIKELY TEST/FIXTURE FP: Located in test/spec/mock file; verify non-production exposure before dismissing."
    if item["layer"] == "dependency-layer":
        if item.get("dependency_type") == "Direct":
            return "DIRECT DEPENDENCY: Directly imported in lockfile; upgrade package version directly."
        return "TRANSITIVE REACHABILITY CHECK: Confirm whether vulnerable function is called before overriding."
    if item["layer"] == "code-layer" and item.get("cwe") in WEB_EXPLOITABLE_CWES:
        return "HIGH-CONFIDENCE SINK: Trace user-controlled input to sink; if sanitized, dismiss as False Positive."
    if item["layer"] == "iac-cicd-layer":
        if "SECRET" in item.get("rule_id", "").upper() or item.get("cwe") == "798":
            return "SECRET ENTROPY CHECK: Verify if dummy/test key or real credential; rotate if real."
        return "IAC / DOCKER HARDENING: Fix privileged/curl/root config before container build."
    return "HARDENING / HYGIENE: Apply defense-in-depth config or baseline security header."


def correlate_and_prioritize(findings: list[dict[str, Any]], gov_summary: dict[str, Any]) -> dict[str, Any]:
    """
    Selective Root-Cause Grouping (including 1-alert-per-image consolidation for Container Scans),
    Cross-Layer Toxic-Path Correlation & Multi-Layer Priority Scoring (P0 -> P3).
    """
    dast_cwes = {f["cwe"] for f in findings if f["layer"] == "runtime-layer" and f["cwe"]}
    sast_cwes = {f["cwe"] for f in findings if f["layer"] == "code-layer" and f["cwe"]}
    matched_cwes = sorted(dast_cwes & sast_cwes)

    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    grouped: dict[str, dict[str, Any]] = {}
    merge_events: list[dict[str, Any]] = []

    for item in findings:
        is_container = item["layer"] == "container-layer"

        if is_container:
            img_id = item.get("image_name") or "Dockerfile"
            key = f"container-layer|{img_id}"
            group_reason = f"All container image CVEs consolidated into 1 image-level alert (`{img_id}`)"
        elif item["layer"] == "dependency-layer" and item["cve"]:
            key = f"{item['layer']}|{item['cve']}"
            group_reason = f"Shared CVE `{item['cve']}` across multiple lockfile packages"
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
            if item["cve"] and item["cve"] not in entry["affected_cves"]:
                entry["affected_cves"].append(item["cve"])
            if item["package"] and item["package"] not in entry["affected_packages"]:
                entry["affected_packages"].append(item["package"])
            if item["dependency_chain"] and item["dependency_chain"] not in entry["dependency_chains"]:
                entry["dependency_chains"].append(item["dependency_chain"])
            if item["dependency_type"] == "Direct":
                entry["dependency_type"] = "Direct"
                if entry["severity"] in ("Critical", "High") and entry["priority"] == "P2":
                    entry["priority"] = "P1"
                    entry["rationale"] = f"{entry['severity']} direct dependency vulnerability in lockfile"
            if loc_str and loc_str not in entry["affected_locations"]:
                entry["affected_locations"].append(loc_str)
            for ep in item["endpoints"]:
                if ep not in entry["endpoints"]:
                    entry["endpoints"].append(ep)

            if is_container:
                if sev_rank.get(item["severity"], 5) < sev_rank.get(entry["severity"], 5):
                    entry["severity"] = item["severity"]
                if item.get("malware"):
                    entry["malware"] = True
                    entry["priority"] = "P0"
                    entry["severity"] = "Critical"
                elif entry["severity"] in ("Critical", "High") and entry["priority"] != "P0":
                    entry["priority"] = "P1"
                pkg_fix = f"{item['package']} -> {item['fixed_version']}" if item.get("fixed_version") else f"{item['package']} (no patch)"
                if pkg_fix and pkg_fix not in entry["container_fix_items"]:
                    entry["container_fix_items"].append(pkg_fix)

            merge_events.append({
                "group_key": key,
                "title": entry["title"],
                "merged_package_or_endpoint": item["cve"] or item["package"] or loc_str,
                "reason": group_reason,
                "new_occurrence_count": entry["occurrences"],
            })
            continue

        is_toxic_path = bool(item["cwe"] and item["cwe"] in dast_cwes and item["cwe"] in sast_cwes)
        fp_lower = (item["file_path"] or "").lower()
        is_test_file = any(m in fp_lower for m in TEST_OR_FIXTURE_MARKERS)
        is_ci_file = fp_lower.startswith(".github/")

        if item["malware"] or is_toxic_path:
            priority = "P0"
            item["severity"] = "Critical"
            rationale = (
                f"Confirmed Cross-Layer Toxic Path (CWE-{item['cwe']} verified in both SAST & Live DAST)"
                if is_toxic_path
                else "Active Supply-Chain Malware Indicator (OSV MAL-*)"
            )
        elif is_test_file and item["layer"] in ("code-layer", "iac-cicd-layer"):
            priority = "P3"
            rationale = "Test/fixture/spec file finding (verify non-production scope; candidate False Positive)"
        elif item["severity"] in ("Critical", "High") and (
            is_ci_file
            or item["layer"] in ("runtime-layer", "container-layer", "iac-cicd-layer")
            or (item["layer"] == "dependency-layer" and item["dependency_type"] == "Direct")
            or item["cwe"] in WEB_EXPLOITABLE_CWES
        ):
            priority = "P1"
            if is_container:
                rationale = "Consolidated container base-image & runtime package vulnerabilities"
            elif item["layer"] == "dependency-layer":
                rationale = f"{item['severity']} direct dependency vulnerability in lockfile"
            elif item["layer"] == "iac-cicd-layer":
                rationale = f"{item['severity']} IaC/Dockerfile/CI secret or privilege weakness"
            else:
                rationale = "Exploitable high/critical weakness in live runtime or web-facing application code"
        elif item["severity"] in ("Critical", "High"):
            priority = "P2"
            rationale = f"{item['severity']} transitive/static finding without confirmed direct runtime exposure"
        else:
            priority = "P3"
            rationale = f"{item['severity']}-severity hygiene or hardening backlog item"

        item["occurrences"] = 1
        item["affected_cves"] = [item["cve"]] if item["cve"] else []
        item["affected_packages"] = [item["package"]] if item["package"] else []
        item["dependency_chains"] = [item["dependency_chain"]] if item["dependency_chain"] else []
        item["affected_locations"] = [loc_str] if loc_str else []
        item["container_fix_items"] = (
            [f"{item['package']} -> {item['fixed_version']}" if item.get("fixed_version") else f"{item['package']} (no patch)"]
            if is_container and item["package"]
            else []
        )
        item["priority"] = priority
        item["toxic_path"] = is_toxic_path
        item["is_test_file"] = is_test_file
        item["rationale"] = rationale
        item["triage_insight"] = _build_triage_insight(item, is_toxic_path, is_test_file)
        item["group_reason"] = group_reason
        grouped[key] = item

    # Finalize summary text for the single consolidated Container Image item
    for entry in grouped.values():
        if entry["layer"] == "container-layer":
            unique_cves = len(entry["affected_cves"])
            unique_pkgs = len(entry["affected_packages"])
            raw_hits = entry["occurrences"]
            top_fixes = ", ".join(entry["container_fix_items"][:5])
            entry["rule_id"] = "CONTAINER-IMAGE-HARDENING"
            entry["short_title"] = f"[Container Image] {unique_cves} Unique CVEs across {unique_pkgs} Packages"
            entry["title"] = (
                f"[Container Image] Base Image Hardening: {unique_cves} Unique CVEs "
                f"({raw_hits} raw hits across {unique_pkgs} packages)"
            )
            entry["dependency_type"] = "Docker Image"
            entry["dependency_chains"] = [f"Dockerfile -> {unique_pkgs} vulnerable OS/runtime packages"]
            entry["detail_text"] = (
                f"Trivy image scan detected {unique_cves} unique CVEs ({raw_hits} raw sub-package hits) "
                f"across {unique_pkgs} packages in the built container image. Consolidated into 1 image-level "
                f"action item to prevent alert spam in GitHub Code Scanning."
            )
            entry["remediation_text"] = (
                f"Update base image in `Dockerfile` and upgrade key packages: {top_fixes}."
                if top_fixes
                else "Rebuild container against an updated slim/distroless base image in `Dockerfile`."
            )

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


def _select_balanced_top_findings(triaged_findings: list[dict[str, Any]], limit: int = 15) -> list[dict[str, Any]]:
    """
    Ensures the Top 15 table includes all P0 items first, then surfaces top P1/P2 findings
    across ALL active layers (Container, SAST, SCA, IaC/Secrets, DAST) so one noisy layer
    cannot crowd out critical findings from Trivy SCA or Checkov.
    """
    if len(triaged_findings) <= limit:
        return triaged_findings

    selected: list[dict[str, Any]] = []
    seen_ids: set[int] = set()

    for f in triaged_findings:
        if f["priority"] == "P0" and len(selected) < limit:
            selected.append(f)
            seen_ids.add(id(f))

    by_layer: dict[str, list[dict[str, Any]]] = {}
    for f in triaged_findings:
        if id(f) not in seen_ids and f["priority"] in ("P1", "P2"):
            by_layer.setdefault(f["layer"], []).append(f)

    layer_order = ["container-layer", "code-layer", "dependency-layer", "iac-cicd-layer", "runtime-layer"]
    for idx in range(3):
        for lyr in layer_order:
            items = by_layer.get(lyr) or []
            if idx < len(items) and len(selected) < limit:
                cand = items[idx]
                if id(cand) not in seen_ids:
                    selected.append(cand)
                    seen_ids.add(id(cand))

    for f in triaged_findings:
        if len(selected) >= limit:
            break
        if id(f) not in seen_ids:
            selected.append(f)
            seen_ids.add(id(f))

    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    return sorted(selected, key=lambda x: (x["priority"], sev_rank.get(x["severity"], 5), -x["occurrences"]))


def export_mcp_correlated_sarif(triaged_findings: list[dict[str, Any]], out_path: Path) -> None:
    """
    Exports the 1 consolidated Container Image Hardening alert plus any confirmed P0 Cross-Layer
    Toxic Paths into `mcp-correlated.sarif` so GitHub Code Scanning stays clean and spam-free.
    """
    sev_to_score = {"Critical": "9.5", "High": "7.8", "Medium": "5.3", "Low": "2.5", "Informational": "0.0"}
    sev_to_level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Informational": "note"}

    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in triaged_findings:
        if f["layer"] != "container-layer" and not f["toxic_path"]:
            continue

        rid = "mcp/container-image-hardening" if f["layer"] == "container-layer" else f"mcp/toxic-path-{f['rule_id']}"
        pkg_list = "\n".join(f"- `{p}`" for p in (f.get("container_fix_items") or f.get("affected_packages") or [])[:35])
        cve_list = ", ".join(f"`{c}`" for c in (f.get("affected_cves") or [])[:40])

        if rid not in rules_map:
            tags = ["security", f"priority-{f['priority'].lower()}", f["layer"]]
            if f["toxic_path"]:
                tags.append("toxic-path")
            if f.get("cwe") and f["cwe"].isdigit():
                tags.append(f"external/cwe/cwe-{int(f['cwe']):03d}")

            md_parts = [
                "### MCP Correlation & Triage Summary",
                f"- **Priority:** `{f['priority']}` | **Technical Severity:** `{f['severity']}`",
                f"- **Triage Insight:** {f['triage_insight']}",
                f"- **Consolidated Hits:** `{f['occurrences']}` raw finding(s)",
                "",
                "### Summary",
                f"{f['detail_text']}",
                "",
                "### Recommended Fix",
                f"{f['remediation_text']}",
            ]
            if cve_list:
                md_parts.extend(["", "### Consolidated CVEs", cve_list])
            if pkg_list:
                md_parts.extend(["", "### Affected Packages & Target Versions", pkg_list])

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
                    "security-severity": sev_to_score.get(f["severity"], "7.8"),
                    "tags": tags,
                },
            }

        raw_fp = f.get("file_path") or "Dockerfile"
        uri_path = "Dockerfile" if f["layer"] == "container-layer" else raw_fp.lstrip("/")
        line_num = max(int(f.get("line") or 1), 1)

        msg_lines = [
            f"[{f['priority']} | {f['severity']}] {f['title']}",
            f"Triage Insight: {f['triage_insight']}",
            f"Fix: {f['remediation_text']}",
        ]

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
                        "version": "2.0.0",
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
            score = max(45.0, round(60.0 - min(p1 * 1.5, 15.0), 1))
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
            "Trivy container image scan + 1-alert image consolidation",
            "upgrade base image & runtime packages in Dockerfile",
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
            "triage_insight": f.get("triage_insight") or "",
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


def generate_job_summary_markdown(
    repo_name: str,
    triage: dict[str, Any],
    maturity: dict[str, Any],
    out_path: Path,
    mode: str = "engineer-triage",
) -> None:
    pb = triage["priority_breakdown"]
    dsomm = maturity["owasp_dsomm"]
    corr = triage["cross_layer_correlation"]
    lcomp = triage["layer_comparison"]
    sla = dsomm.get("SLA_Metrics") or {}
    fp_candidates = sum(1 for f in triage["findings"] if f.get("is_test_file"))

    sla_str = (
        f"Source: `{sla['source']}` | Open Alerts: `{sla['active_count']}` | SLA Breached: **{sla['sla_breached_total']}** | Avg Age: `{sla['avg_age_days']}d`"
        if sla.get("connected")
        else "Evaluated on current CI scan snapshot"
    )

    header_title = (
        f"## OWASP DSOMM Management & Audit Report (`{repo_name}`)"
        if mode == "dsomm-audit"
        else f"## Developer Security Triage & Prioritization Queue (`{repo_name}`)"
    )

    lines = [
        header_title,
        "",
        "### 1. Executive & Triage Summary",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Execution Mode** | `{mode}` |",
        f"| **Overall OWASP DSOMM Maturity** | **{dsomm['Overall_Pct']}% ({dsomm['Overall_Level']})** |",
        f"| **Raw vs. Consolidated Issues** | `{triage['raw_count']}` -> `{triage['triaged_count']}` (**{triage['noise_reduction_pct']}% noise reduction**, `{triage['audit_log']['eliminated_duplicates']}` duplicates/image CVEs collapsed) |",
        f"| **Cross-Layer Correlation (`SAST` & `DAST`)** | **{triage['confirmed_toxic_paths']} Toxic Path(s)** - {_md_cell(corr['explanation'], 220)} |",
        f"| **Priority Queue** | `P0`: **{pb['P0']}** | `P1`: **{pb['P1']}** | `P2`: **{pb['P2']}** | `P3`: **{pb['P3']}** (`{fp_candidates}` test/fixture FP candidates) |",
        f"| **SLA & Finding Age Telemetry** | {sla_str} |",
        "",
        "### 2. Layer-by-Layer Consolidation Breakdown",
        "| Security Layer | Raw Alerts | Triaged Issues | Collapsed | Reduction | Grouping / Preservation Rule |",
        "| :--- | :---: | :---: | :---: | :---: | :--- |",
    ]
    for info in lcomp.values():
        lines.append(
            f"| {info['display_name']} | {info['raw']} | {info['triaged']} | -{info['collapsed']} | {info['reduction_pct']}% | {_md_cell(info['rule'], 120)} |"
        )

    if mode == "dsomm-audit":
        lines.extend([
            "",
            "### 3. OWASP DSOMM 8-Domain Maturity & Improvement Feedback",
            "| DSOMM Domain | Level | Score | Open (`P0/P1/P2/P3`) | How to Improve to Next Level |",
            "| :--- | :---: | :---: | :---: | :--- |",
        ])
        for d in dsomm.get("Domain_Details") or []:
            c = d["counts"]
            lines.append(
                f"| {d['label']} | **{d['status_label']}** | {d['score_pct']}% | `{c['P0']}/{c['P1']}/{c['P2']}/{c['P3']}` | {_md_cell(d['improvement_action'], 160)} |"
            )

    top_items = _select_balanced_top_findings(triage["findings"], limit=15)

    lines.extend([
        "",
        "### Top 15 Prioritized Engineering Remediation Actions (Balanced Across All Layers)",
        "| Priority / Sev | Layer / Tool | Vulnerability | Location / Dependency Path | Reachability & FP Check | Concrete Engineering Fix |",
        "| :---: | :---: | :--- | :--- | :--- | :--- |",
    ])
    for f in top_items:
        loc_info = (
            f"`{f['dependency_type']}`: `{_md_cell(f['dependency_chains'][0], 95)}`"
            if f.get("dependency_chains")
            else f"`{_md_cell(f['file_path'], 70)}:{f['line']}`"
        )
        short_issue = _md_cell(f.get("short_title") or f["title"], 90)
        insight_cell = _md_cell(f.get("triage_insight", ""), 120)
        fix_cell = _md_cell(f["remediation_text"], 145)
        lines.append(
            f"| **{f['priority']}** ({f['severity']}) | {f['tool']} | {short_issue} | {loc_info} | {insight_cell} | {fix_cell} |"
        )

    # Compact CWE / CVE & Reference Lookup Table
    ref_rows: dict[str, dict[str, str]] = {}
    for f in top_items:
        identifiers: list[tuple[str, str]] = []
        if f.get("cve"):
            identifiers.append((f["cve"], "CVE / Advisory"))
        elif f["layer"] == "container-layer":
            for c in (f.get("affected_cves") or [])[:8]:
                identifiers.append((c, "Container Image CVE"))
        if f.get("cwe"):
            identifiers.append((f"CWE-{f['cwe']}", "Weakness Class"))
        if not identifiers and f.get("rule_id"):
            identifiers.append((f["rule_id"], f"{f['tool']} Policy"))

        ref_url = next((r for r in (f.get("references") or []) if str(r).startswith("http")), "")
        for ident, kind in identifiers:
            if ident in ref_rows:
                continue
            url = ref_url
            if ident.startswith("CWE-"):
                cwe_num = ident.split("-", 1)[1]
                url = f"https://cwe.mitre.org/data/definitions/{cwe_num}.html"
            elif ident.startswith("CVE-"):
                url = f"https://nvd.nist.gov/vuln/detail/{ident}"
            elif ident.startswith("GHSA-"):
                url = f"https://github.com/advisories/{ident}"
            ref_rows[ident] = {
                "kind": kind,
                "summary": _md_cell(f.get("short_title") or f["title"], 90),
                "link": f"[Reference]({url})" if url else "See GitHub Security Alert",
            }

    if ref_rows:
        lines.extend([
            "",
            "### CWE, CVE & Policy Reference Directory",
            "| Identifier | Type | Associated Finding | Advisory / Standard Reference |",
            "| :--- | :---: | :--- | :--- |",
        ])
        for ident, info in list(ref_rows.items())[:25]:
            lines.append(
                f"| `{ident}` | {info['kind']} | {info['summary']} | {info['link']} |"
            )

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_executive_pdf(repo_name: str, triage: dict[str, Any], maturity: dict[str, Any], out_dir: Path) -> None:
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

    pdf.add_page()
    pdf.set_font("Helvetica", "B", 15)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 8, _pdf_safe(f"DevSecOps Audit & OWASP DSOMM Maturity Report: {repo_name}"), ln=True)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 5, "GitHub-Native MCP Cross-Layer Correlation, Image-Level Consolidation & Engineering Roadmap", ln=True)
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
            ("Priority Queue (Risk)", f"P0 (Toxic/Malware): {pb['P0']} | P1 (Exploitable Crit/High): {pb['P1']} | P2 (Static/Transitive): {pb['P2']} | P3 (Hygiene/FP): {pb['P3']}"),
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

    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 7.5, "6. Prioritized Engineering Remediation Playbook (Balanced Top 16 Issues)", ln=True)
    pdf.set_font("Helvetica", "", 7.6)
    pdf.set_text_color(20, 20, 20)
    with pdf.table(col_widths=(24, 52, 48, 66), text_align=("CENTER", "LEFT", "LEFT", "LEFT"), line_height=4.6) as table:
        hdr = table.row()
        for h in ("Priority / Sev", "Vulnerability & Scanner", "Location / Dependency Path", "Concrete Engineering Fix"):
            hdr.cell(h)
        for f in _select_balanced_top_findings(triage["findings"], limit=16):
            loc_info = (
                f"{f['dependency_type']}: {f['dependency_chains'][0]}"
                if f.get("dependency_chains")
                else f"{f['file_path']}:{f['line']}"
            )
            short_issue = f.get("short_title") or f["title"]
            scanner_tag = f["tool"] if f["rule_id"] in short_issue else f"{f['tool']} | {f['rule_id']}"
            r = table.row()
            r.cell(f"{f['priority']} | {f['severity']}")
            r.cell(_pdf_safe(f"{short_issue}\n({scanner_tag})"))
            r.cell(_pdf_safe(loc_info[:95]))
            r.cell(_pdf_safe(_md_cell(f["remediation_text"], 125)))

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
        """Parses, consolidates image CVEs into 1 item, correlates, and scores staged scanner outputs."""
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
    parser.add_argument(
        "--mode",
        default="engineer-triage",
        choices=["engineer-triage", "dsomm-audit", "enforce-gate"],
        help="engineer-triage (auto backlog) | dsomm-audit (8-domain PDF) | enforce-gate (CI gate)",
    )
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
        generate_job_summary_markdown(args.repo_name, triage, maturity, out_path / "job-summary.md", mode=args.mode)

        report = {
            "repository": args.repo_name,
            "mode": args.mode,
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

        if args.mode == "dsomm-audit":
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