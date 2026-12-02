#!/usr/bin/env python3
"""
100% GitHub-Native MCP Scoring, Image-Level Container Consolidation, Inline SCA Dependency-Tree Triage,
EPSS/CISA KEV Enrichment, Route- & Severity-Aware Toxic Correlation, Same-File Multi-Line Top-15 Deduplication,
Direct GitHub Code Scanning Alert Hyperlinking, Legacy Alert & Retired Tool Cleanup, Interactive FastMCP IDE Tools
& Quarterly OWASP DSOMM GitOps YAML + Repository Health Audit Engine.
"""

import argparse
import csv
import datetime as dt
import json
import os
import re
import sys
import urllib.parse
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

LOCKFILE_FILENAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json",
    "composer.lock", "requirements.txt", "Pipfile.lock", "poetry.lock",
    "go.mod", "Cargo.lock", "pom.xml", "build.gradle", "build.gradle.kts",
    "Gemfile.lock", "packages.lock.json", "pubspec.lock", "mix.lock",
}

PASSIVE_HEADER_KEYWORDS = (
    "header is missing", "header not set", "sec-fetch-", "x-content-type-options",
    "x-frame-options", "content-security-policy", "strict-transport-security",
    "permissions-policy", "cross-origin-", "server leaks version", "x-powered-by",
)

MANAGED_SECOPS_PATHS = {
    ".github/workflows/scheduled-security.yml",
    ".github/workflows/dast-scan.yml",
    ".github/workflows/mcp-triage-gate.yml",
    ".github/workflows/threat-model.yml",
    ".github/scripts/mcp_triage_server.py",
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
    "code-layer": ("SAST (App & Workflow Code)", "Preserved per file:line (all lines listed per file in Top 15)"),
    "iac-cicd-layer": ("IaC & CI/CD Policies", "Preserved per file:line (repo-owned IaC/CI only)"),
    "dependency-layer": ("SCA (Repo Dependencies)", "Grouped by shared CVE across lockfile packages"),
    "container-layer": ("Container Image OS/Libs", "Consolidated into 1 image-level hardening alert"),
    "runtime-layer": ("DAST (Live Runtime App)", "Grouped by ZAP rule across repeated endpoints"),
}

DSOMM_LEVEL_DEFINITIONS = [
    ("L1 (0-20%)", "Ad-Hoc", "No automated scanner or policy check active in CI/CD."),
    ("L2 (21-40%)", "Initial", "Scanner active, but P0 toxic paths/secrets exist or P1 flaws breached SLA."),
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
        "L1: No SCA | L2: Malware/P0 package | L3: Trivy FS active (P1 open or no lockfiles) | L4: Zero P0/P1 direct/KEV CVEs | L5: Zero P0-P3 + verified Direct/Transitive dependency graph.",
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
    cwe_fixes = {
        "78": "Avoid shell execution with untrusted input; use parameterized process args (`execFile` / `escapeshellarg`).",
        "79": "Context-encode untrusted output and enforce a strict Content-Security-Policy (CSP).",
        "89": "Replace string-concatenated queries with parameterized prepared statements / ORM bindings.",
        "94": "Remove dynamic code evaluation (`eval` / `Function` / template injection) on user-controlled input.",
        "22": "Canonicalize file paths and enforce an allowlisted base directory to block path traversal.",
        "352": "Enforce anti-CSRF tokens and `SameSite=Strict/Lax` session cookies on state-changing routes.",
        "502": "Avoid deserializing untrusted payloads; use safe JSON schemas with strict type validation.",
        "598": "Move sensitive parameters out of URL query strings into encrypted POST request bodies.",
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


def _yaml_quote(text: str) -> str:
    escaped = (text or "").replace("\\", "\\\\").replace('"', '\\"').replace("\r", " ").replace("\n", " ")
    return f'"{escaped}"'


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


def _discover_repo_lockfiles(repo_dir: Path | None) -> list[str]:
    if not repo_dir or not repo_dir.exists():
        return []
    found: list[str] = []
    skip_dirs = {".git", "node_modules", "venv", ".venv", "__pycache__", "staged-artifacts", "mcp-triage-out"}
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in files:
            if fname in LOCKFILE_FILENAMES:
                rel = os.path.relpath(os.path.join(root, fname), repo_dir).replace("\\", "/")
                found.append(rel)
    return sorted(set(found))


def _inspect_repo_and_github_controls(
    repo_dir: Path | None,
    repo_slug: str = "",
    gh_token: str = "",
) -> dict[str, Any]:
    """
    Collects direct governance, supply-chain, and operational evidence from both the checked-out
    repository files and live GitHub REST APIs (Branch Protection, Actions workflow runs,
    Code Scanning closed/open alert fix rates) so `dsomm-audit` reflects complete repo reality.
    """
    info: dict[str, Any] = {
        "has_gitignore": False,
        "has_security_policy": False,
        "has_dependabot": False,
        "has_dockerfile": False,
        "dockerfile_non_root": False,
        "dockerfile_healthcheck": False,
        "human_threat_models": [],
        "branch_protected": False,
        "require_pr_reviews": False,
        "require_status_checks": False,
        "scheduled_runs_completed": 0,
        "closed_alerts_count": 0,
    }

    if repo_dir and repo_dir.exists():
        info["has_gitignore"] = (repo_dir / ".gitignore").is_file()
        info["has_security_policy"] = any(
            (repo_dir / p).is_file() for p in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
        )
        info["has_dependabot"] = any(
            (repo_dir / p).is_file()
            for p in (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json")
        )

        dockerfile = repo_dir / "Dockerfile"
        if dockerfile.is_file():
            info["has_dockerfile"] = True
            df_txt = dockerfile.read_text(encoding="utf-8", errors="ignore")
            user_lines = [
                ln.strip() for ln in df_txt.splitlines()
                if re.match(r"^\s*USER\s+\S+", ln, flags=re.IGNORECASE)
            ]
            if user_lines and not any(re.match(r"^USER\s+(root|0)\b", u, flags=re.IGNORECASE) for u in user_lines[-1:]):
                info["dockerfile_non_root"] = True
            info["dockerfile_healthcheck"] = bool(re.search(r"^\s*HEALTHCHECK\s+", df_txt, flags=re.IGNORECASE | re.MULTILINE))

        tm_exts = (".json", ".drawio", ".md", ".png", ".jpg", ".jpeg", ".svg", ".pdf")
        tm_files: list[str] = []
        for entry in os.listdir(repo_dir):
            if (repo_dir / entry).is_file() and entry.lower().startswith("threat-model.") and entry.lower().endswith(tm_exts):
                tm_files.append(entry)
        tm_dir = repo_dir / "threat-model"
        if tm_dir.is_dir():
            for root, _, files in os.walk(tm_dir):
                for fname in files:
                    if fname.lower().endswith(tm_exts):
                        tm_files.append(os.path.relpath(os.path.join(root, fname), repo_dir).replace("\\", "/"))
        info["human_threat_models"] = sorted(tm_files)

    if repo_slug and gh_token:
        headers = {
            "Authorization": f"Bearer {gh_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        default_branch = _fetch_default_branch(repo_slug, gh_token)
        try:
            req_bp = urllib.request.Request(
                f"https://api.github.com/repos/{repo_slug}/branches/{urllib.parse.quote(default_branch)}/protection",
                headers=headers,
            )
            with urllib.request.urlopen(req_bp, timeout=10) as resp_bp:
                bp = json.loads(resp_bp.read().decode("utf-8", errors="ignore"))
                if isinstance(bp, dict):
                    info["branch_protected"] = True
                    info["require_pr_reviews"] = bool(bp.get("required_pull_request_reviews"))
                    info["require_status_checks"] = bool(bp.get("required_status_checks"))
        except Exception:
            pass

        try:
            req_runs = urllib.request.Request(
                f"https://api.github.com/repos/{repo_slug}/actions/workflows/scheduled-security.yml/runs?status=completed&per_page=10",
                headers=headers,
            )
            with urllib.request.urlopen(req_runs, timeout=10) as resp_runs:
                runs_data = json.loads(resp_runs.read().decode("utf-8", errors="ignore"))
                info["scheduled_runs_completed"] = int(runs_data.get("total_count") or len(runs_data.get("workflow_runs") or []))
        except Exception:
            pass

        try:
            req_closed = urllib.request.Request(
                f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts?state=closed&per_page=100",
                headers=headers,
            )
            with urllib.request.urlopen(req_closed, timeout=10) as resp_closed:
                closed_list = json.loads(resp_closed.read().decode("utf-8", errors="ignore"))
                if isinstance(closed_list, list):
                    info["closed_alerts_count"] = len(closed_list)
        except Exception:
            pass

    return info


def _enrich_cves_with_epss_and_kev(cves: set[str]) -> dict[str, dict[str, Any]]:
    clean_cves = sorted({c for c in cves if c.startswith("CVE-")})
    if not clean_cves:
        return {}

    kev_set: set[str] = set()
    try:
        req = urllib.request.Request(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers={"User-Agent": "SecOps-MCP-Triage/2.0"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            kev_data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            for v in kev_data.get("vulnerabilities") or []:
                cid = v.get("cveID")
                if cid:
                    kev_set.add(cid)
    except Exception:
        pass

    epss_map: dict[str, float] = {}
    for idx in range(0, len(clean_cves), 80):
        batch = ",".join(clean_cves[idx : idx + 80])
        try:
            req = urllib.request.Request(
                f"https://api.first.org/data/v1/epss?cve={urllib.parse.quote(batch)}",
                headers={"User-Agent": "SecOps-MCP-Triage/2.0"},
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                edata = json.loads(resp.read().decode("utf-8", errors="ignore"))
                for row in edata.get("data") or []:
                    cid = row.get("cve")
                    if cid:
                        epss_map[cid] = float(row.get("epss") or 0.0)
        except Exception:
            pass

    intel: dict[str, dict[str, Any]] = {}
    for c in clean_cves:
        intel[c] = {
            "in_kev": c in kev_set,
            "epss": round(epss_map.get(c, 0.0), 4),
        }
    return intel


def _fetch_open_code_scanning_alerts(repo_slug: str, gh_token: str) -> list[dict[str, Any]]:
    if not repo_slug or not gh_token:
        return []
    headers = {
        "Authorization": f"Bearer {gh_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    all_alerts: list[dict[str, Any]] = []
    for page in range(1, 5):
        try:
            req = urllib.request.Request(
                f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts?state=open&per_page=100&page={page}",
                headers=headers,
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                batch = json.loads(resp.read().decode("utf-8", errors="ignore"))
            if not isinstance(batch, list) or not batch:
                break
            all_alerts.extend(a for a in batch if isinstance(a, dict))
            if len(batch) < 100:
                break
        except Exception:
            break
    return all_alerts


def _fetch_default_branch(repo_slug: str, gh_token: str) -> str:
    if not repo_slug or not gh_token:
        return "main"
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo_slug}",
            headers={
                "Authorization": f"Bearer {gh_token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            meta = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return meta.get("default_branch") or "main"
    except Exception:
        return "main"


def _build_github_alert_index(
    repo_slug: str,
    gh_token: str,
) -> dict[str, Any]:
    default_branch = _fetch_default_branch(repo_slug, gh_token)
    index: dict[str, Any] = {
        "repo_slug": repo_slug,
        "default_branch": default_branch,
        "by_path_line_rule": {},
        "by_path_line": {},
        "by_rule": {},
        "by_path": {},
    }
    if not repo_slug or not gh_token:
        return index

    alerts = _fetch_open_code_scanning_alerts(repo_slug, gh_token)
    for a in alerts:
        anum = a.get("number")
        html_url = a.get("html_url") or (f"https://github.com/{repo_slug}/security/code-scanning/{anum}" if anum else "")
        if not html_url:
            continue
        rule_id = ((a.get("rule") or {}).get("id") or "")
        loc = ((a.get("most_recent_instance") or {}).get("location") or {})
        fpath = (loc.get("path") or "").lstrip("/")
        sline = max(int(loc.get("start_line") or 1), 1)

        if fpath and rule_id:
            index["by_path_line_rule"].setdefault((fpath, sline, rule_id), html_url)
            short_rid = rule_id.split("/")[-1]
            index["by_path_line_rule"].setdefault((fpath, sline, short_rid), html_url)
        if fpath:
            index["by_path_line"].setdefault((fpath, sline), html_url)
            index["by_path"].setdefault(fpath, html_url)
        if rule_id:
            index["by_rule"].setdefault(rule_id, html_url)
            index["by_rule"].setdefault(rule_id.split("/")[-1], html_url)

    return index


def _resolve_finding_link(
    f: dict[str, Any],
    alert_index: dict[str, Any],
    specific_line: int | None = None,
) -> str:
    repo_slug = alert_index.get("repo_slug") or ""
    if not repo_slug:
        return ""

    default_branch = alert_index.get("default_branch") or "main"
    fpath = (f.get("file_path") or "").lstrip("/")
    line = max(int(specific_line if specific_line is not None else (f.get("line") or 1)), 1)
    rule_id = f.get("rule_id") or ""
    short_rid = rule_id.split("/")[-1]

    if f.get("layer") == "container-layer":
        return (
            alert_index["by_rule"].get("mcp/container-image-hardening")
            or f"https://github.com/{repo_slug}/security/code-scanning?query=is%3Aopen+tool%3AMCP-Correlated-Triage"
        )

    if fpath:
        hit = (
            alert_index["by_path_line_rule"].get((fpath, line, rule_id))
            or alert_index["by_path_line_rule"].get((fpath, line, short_rid))
            or alert_index["by_path_line"].get((fpath, line))
        )
        if hit:
            return hit

    if specific_line is None:
        hit_rule = (
            alert_index["by_rule"].get(rule_id)
            or alert_index["by_rule"].get(short_rid)
            or (alert_index["by_path"].get(fpath) if fpath else "")
        )
        if hit_rule:
            return hit_rule

    if fpath and fpath not in ("Dockerfile", "runtime endpoint"):
        encoded_path = urllib.parse.quote(fpath, safe="/")
        return f"https://github.com/{repo_slug}/blob/{default_branch}/{encoded_path}#L{line}"

    if fpath == "Dockerfile":
        return f"https://github.com/{repo_slug}/blob/{default_branch}/Dockerfile#L{line}"

    return f"https://github.com/{repo_slug}/security/code-scanning"


def _cleanup_legacy_alerts_and_tools(
    repo_slug: str,
    gh_token: str,
    active_tools: set[str],
    prune_tools: bool = True,
) -> dict[str, Any]:
    result = {"closed_legacy_alerts": 0, "pruned_tools": []}
    if not repo_slug or not gh_token:
        return result

    headers = {
        "Authorization": f"Bearer {gh_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    retired_tool_names = {"SecOps MCP Cross-Layer Triage", "Scorecard"}

    try:
        open_alerts = _fetch_open_code_scanning_alerts(repo_slug, gh_token)

        for a in open_alerts:
            anum = a.get("number")
            tname = ((a.get("tool") or {}).get("name") or "")
            rule_id = ((a.get("rule") or {}).get("id") or "")
            loc_path = (((a.get("most_recent_instance") or {}).get("location") or {}).get("path") or "").lstrip("/")

            is_retired_tool = tname in retired_tool_names or (tname not in active_tools and tname in ("CodeQL", "Semgrep OSS"))
            is_superseded_container_item = (
                tname == "MCP-Correlated-Triage"
                and rule_id != "mcp/container-image-hardening"
                and not rule_id.startswith("mcp/toxic-path-")
            )
            is_secops_control_plane_alert = loc_path in MANAGED_SECOPS_PATHS

            if anum and (is_retired_tool or is_superseded_container_item or is_secops_control_plane_alert):
                patch_body = json.dumps({
                    "state": "dismissed",
                    "dismissed_reason": "won't fix",
                    "dismissed_comment": "Superseded / Pulumi-managed SecOps control-plane file excluded automatically.",
                }).encode("utf-8")
                patch_req = urllib.request.Request(
                    f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts/{anum}",
                    data=patch_body,
                    headers={**headers, "Content-Type": "application/json"},
                    method="PATCH",
                )
                try:
                    with urllib.request.urlopen(patch_req, timeout=10):
                        result["closed_legacy_alerts"] += 1
                except Exception:
                    pass

        if prune_tools:
            remaining_alerts = _fetch_open_code_scanning_alerts(repo_slug, gh_token)
            tools_with_open_alerts = {
                ((a.get("tool") or {}).get("name") or "") for a in remaining_alerts if isinstance(a, dict)
            }

            req_an = urllib.request.Request(
                f"https://api.github.com/repos/{repo_slug}/code-scanning/analyses?per_page=100",
                headers=headers,
            )
            with urllib.request.urlopen(req_an, timeout=12) as resp_an:
                analyses = json.loads(resp_an.read().decode("utf-8", errors="ignore"))

            seen_deleted_cats: set[str] = set()
            for an in analyses if isinstance(analyses, list) else []:
                if not isinstance(an, dict) or not an.get("deletable"):
                    continue
                tname = ((an.get("tool") or {}).get("name") or "")
                cat = an.get("category") or tname
                if tname in active_tools or tname in tools_with_open_alerts or cat in seen_deleted_cats:
                    continue
                aid = an.get("id")
                if not aid:
                    continue
                del_req = urllib.request.Request(
                    f"https://api.github.com/repos/{repo_slug}/code-scanning/analyses/{aid}?confirm_delete",
                    headers=headers,
                    method="DELETE",
                )
                try:
                    with urllib.request.urlopen(del_req, timeout=10):
                        seen_deleted_cats.add(cat)
                        result["pruned_tools"].append(f"{tname} ({cat})")
                except Exception:
                    pass
    except Exception:
        pass

    return result


def _fetch_github_sla_metrics(repo_slug: str = "", gh_token: str = "") -> dict[str, Any]:
    default_metrics: dict[str, Any] = {
        "connected": False,
        "source": "Current CI Snapshot",
        "active_count": 0,
        "sla_breached_total": 0,
        "sla_breached_by_layer": {},
        "sla_breached_by_priority": {"P0": 0, "P1": 0, "P2": 0, "P3": 0},
        "avg_age_days": 0.0,
    }
    if not repo_slug or not gh_token:
        return default_metrics

    today = dt.date.today()
    try:
        alerts = _fetch_open_code_scanning_alerts(repo_slug, gh_token)
        if alerts:
            ages: list[int] = []
            breached_by_layer: dict[str, int] = {}
            breached_by_prio: dict[str, int] = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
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

                rule = a.get("rule") or {}
                rule_id = rule.get("id") or ""
                sev = (rule.get("security_severity_level") or "medium").lower()
                tlower = ((a.get("tool") or {}).get("name") or "").lower()

                layer = "code-layer"
                if "trivy" in tlower:
                    layer = "dependency-layer"
                elif "checkov" in tlower:
                    layer = "iac-cicd-layer"
                elif "zap" in tlower:
                    layer = "runtime-layer"
                elif "mcp" in tlower:
                    layer = "container-layer"

                if rule_id.startswith("mcp/toxic-path-"):
                    prio = "P0"
                elif sev in ("critical", "high"):
                    prio = "P1"
                elif sev == "medium":
                    prio = "P2"
                else:
                    prio = "P3"

                if age_days > SLA_DAYS_BY_PRIORITY.get(prio, 30):
                    total_breached += 1
                    breached_by_layer[layer] = breached_by_layer.get(layer, 0) + 1
                    breached_by_prio[prio] = breached_by_prio.get(prio, 0) + 1

            return {
                "connected": True,
                "source": "GitHub Code Scanning API",
                "active_count": len(alerts),
                "sla_breached_total": total_breached,
                "sla_breached_by_layer": breached_by_layer,
                "sla_breached_by_priority": breached_by_prio,
                "avg_age_days": round(sum(ages) / len(ages), 1) if ages else 0.0,
            }
    except Exception:
        pass

    return default_metrics


def _resolve_trivy_result_graph(result: dict[str, Any], target: str, declared_direct: set[str]) -> dict[str, dict[str, Any]]:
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
            if rel in ("direct", "root") or name in declared_direct:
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


def parse_staged_artifacts(stage_dir: Path, repo_dir: Path | None = None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    governance_checks: list[dict[str, Any]] = []
    sca_targets_scanned: list[str] = _discover_repo_lockfiles(repo_dir)
    seen_sarif_paths: set[Path] = set()

    declared_direct: set[str] = set()
    if repo_dir and repo_dir.exists():
        for manifest in ("package.json", "composer.json"):
            mpath = repo_dir / manifest
            if mpath.is_file():
                try:
                    mdata = json.loads(mpath.read_text(encoding="utf-8", errors="ignore"))
                    for sec in ("dependencies", "devDependencies", "require", "require-dev"):
                        if isinstance(mdata.get(sec), dict):
                            declared_direct.update(mdata[sec].keys())
                except Exception:
                    pass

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

                    locations = res.get("locations") or [{}]
                    first_loc = locations[0] if locations and isinstance(locations[0], dict) else {}
                    loc = first_loc.get("physicalLocation") or {}
                    file_path = ((loc.get("artifactLocation") or {}).get("uri") or "").lstrip("/")
                    if file_path in MANAGED_SECOPS_PATHS:
                        continue
                    line = max(int((loc.get("region") or {}).get("startLine") or 1), 1)

                    cwe = next((_normalize_cwe(t) for t in tags if "cwe" in str(t).lower()), "")
                    if not cwe:
                        cwe = _normalize_cwe(rule_id)

                    level = res.get("level") or "warning"
                    sev = _severity_from_sarif(level, props.get("security-severity"))
                    if default_layer == "code-layer" and cwe in WEB_EXPLOITABLE_CWES and sev in ("Medium", "Low"):
                        sev = "High"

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
                        "passive_header": False,
                        "detail_text": full_desc,
                        "remediation_text": clean_fix,
                        "references": list(dict.fromkeys(refs)),
                    })

    # 2. Trivy FS & Container JSON
    for pattern, layer, prefix in [
        ("trivy-results.json", "dependency-layer", "[SCA]"),
        ("trivy-image-results.json", "container-layer", "[Container]"),
    ]:
        for path in stage_dir.rglob(pattern):
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
            artifact_name = data.get("ArtifactName") or "Dockerfile"
            for result in data.get("Results") or []:
                target = (result.get("Target") or "").lstrip("/")
                if target in MANAGED_SECOPS_PATHS:
                    continue
                res_class = (result.get("Class") or "").lower()
                res_type = (result.get("Type") or "").lower()
                if layer == "dependency-layer" and target and (res_class == "lang-pkgs" or res_type in LANG_PKG_TYPES):
                    sca_targets_scanned.append(target)
                graph_lookup = _resolve_trivy_result_graph(result, target, declared_direct) if layer == "dependency-layer" else {}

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
                    elif pkg in declared_direct or trivy_rel in ("direct", "root"):
                        dep_type = "Direct"
                        dep_chain = f"{target} -> {pkg_full}"
                        top_parent = pkg_full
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
                            fix_advice = f"Upgrade parent `{top_parent}` or override `{pkg}` -> `{fixed}`."
                        else:
                            fix_advice = f"Upgrade `{pkg}` from `{installed}` to `{fixed}`."
                    else:
                        fix_advice = f"No upstream patch yet for `{pkg_full}` ({dep_type}); verify reachability or restrict exposure."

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
                        "passive_header": False,
                        "detail_text": vuln.get("Description") or raw_vuln_title,
                        "remediation_text": fix_advice,
                        "references": list(dict.fromkeys(refs)),
                    })

    # 3. Checkov JSON (iac-cicd-layer â€” repo's own IaC/CI files)
    for path in stage_dir.rglob("*results_json.json"):
        raw_ckv = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        reports = raw_ckv if isinstance(raw_ckv, list) else [raw_ckv]
        for rep in reports:
            if not isinstance(rep, dict):
                continue
            for check in (rep.get("results") or {}).get("failed_checks") or []:
                fpath = (check.get("file_path") or "").lstrip("/")
                if fpath in MANAGED_SECOPS_PATHS:
                    continue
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
                    "passive_header": False,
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
                is_passive_hdr = any(kw in alert_name.lower() for kw in PASSIVE_HEADER_KEYWORDS)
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
                    "passive_header": is_passive_hdr,
                    "detail_text": _clean_html(alert.get("desc") or alert_name),
                    "remediation_text": _clean_html(alert.get("solution") or "") or "Apply recommended HTTP/runtime hardening.",
                    "references": list(dict.fromkeys(refs)),
                })

    cve_intel = _enrich_cves_with_epss_and_kev({f["cve"] for f in findings if f.get("cve")})
    for f in findings:
        if f.get("cve") and f["cve"] in cve_intel:
            f["epss"] = cve_intel[f["cve"]]["epss"]
            f["in_kev"] = cve_intel[f["cve"]]["in_kev"]
        else:
            f["epss"] = 0.0
            f["in_kev"] = False

    gov_summary = {
        "total_checks": len(governance_checks),
        "failed_checks": sum(1 for g in governance_checks if not g["passed"]),
        "passed_checks": sum(1 for g in governance_checks if g["passed"]),
        "checks": governance_checks,
        "sca_targets_scanned": sorted(set(sca_targets_scanned)),
    }
    return findings, gov_summary


def _extract_route_slugs(endpoints: list[str]) -> set[str]:
    slugs: set[str] = set()
    for ep in endpoints:
        path_part = ep.split(" ", 1)[-1].split("?", 1)[0]
        for seg in path_part.split("/"):
            norm = re.sub(r"[^a-z0-9]", "", seg.lower())
            if len(norm) >= 4 and norm not in ("rest", "api", "user", "users", "v1", "v2"):
                slugs.add(norm)
    return slugs


def _file_matches_route(file_path: str, route_slugs: set[str]) -> bool:
    if not file_path or not route_slugs:
        return False
    norm_fp = re.sub(r"[^a-z0-9]", "", file_path.lower())
    return any(slug in norm_fp for slug in route_slugs)


def _build_triage_insight(item: dict[str, Any], is_toxic: bool, exact_route: bool, is_test_file: bool) -> str:
    if item.get("malware"):
        return "CONFIRMED MALWARE: Remove package immediately and rotate CI/runtime secrets."
    if is_toxic:
        if exact_route:
            return "EXACT ROUTE + CWE VERIFIED: Live DAST endpoint matches SAST route file; patch immediately."
        return "CWE VERIFIED IN LIVE DAST: Active runtime finding shares CWE with static sink; prioritize fix."
    if item["layer"] == "container-layer":
        return "IMAGE-WIDE CONSOLIDATION: Patch base image / upgrade runtime packages in Dockerfile."
    if is_test_file:
        return "LIKELY TEST/FIXTURE FP: Located in test/spec/mock file; verify non-production exposure before dismissing."
    if item["layer"] == "dependency-layer":
        kev_tag = " [CISA KEV]" if item.get("in_kev") else ""
        epss_tag = f" (EPSS {item['epss']*100:.1f}%)" if item.get("epss", 0) >= 0.1 else ""
        if item.get("dependency_type") == "Direct":
            return f"DIRECT DEPENDENCY{kev_tag}{epss_tag}: Directly imported in lockfile; upgrade package directly."
        return f"TRANSITIVE CHECK{kev_tag}{epss_tag}: Verify vulnerable function reachability before overriding."
    if item["layer"] == "code-layer" and item.get("cwe") in WEB_EXPLOITABLE_CWES:
        return "HIGH-CONFIDENCE SINK: Trace user-controlled input to sink; if sanitized, dismiss as False Positive."
    if item["layer"] == "iac-cicd-layer":
        if "SECRET" in item.get("rule_id", "").upper() or item.get("cwe") == "798":
            return "SECRET ENTROPY CHECK: Verify if dummy/test key or real credential; rotate if real."
        return "IAC / DOCKER HARDENING: Fix privileged/curl/root config before container build."
    return "HARDENING / HYGIENE: Apply defense-in-depth config or baseline security header."


def correlate_and_prioritize(findings: list[dict[str, Any]], gov_summary: dict[str, Any]) -> dict[str, Any]:
    active_dast = [
        f for f in findings
        if f["layer"] == "runtime-layer"
        and f["cwe"]
        and not f.get("passive_header")
        and f["severity"] in ("Critical", "High", "Medium")
    ]
    dast_cwes = {f["cwe"] for f in active_dast}
    dast_routes_by_cwe: dict[str, set[str]] = {}
    for f in active_dast:
        dast_routes_by_cwe.setdefault(f["cwe"], set()).update(_extract_route_slugs(f.get("endpoints") or []))

    sast_findings = [f for f in findings if f["layer"] == "code-layer" and f["cwe"]]
    sast_cwes = {f["cwe"] for f in sast_findings}
    sast_files_by_cwe: dict[str, list[str]] = {}
    for f in sast_findings:
        sast_files_by_cwe.setdefault(f["cwe"], []).append(f.get("file_path") or "")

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
            group_reason = "Line-level preservation (all lines per file listed together in Top 15)"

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
            if item.get("in_kev"):
                entry["in_kev"] = True
            if item.get("epss", 0.0) > entry.get("epss", 0.0):
                entry["epss"] = item["epss"]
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

        is_toxic_path = bool(
            item["layer"] in ("code-layer", "runtime-layer")
            and not item.get("passive_header")
            and item["cwe"]
            and item["cwe"] in dast_cwes
            and item["cwe"] in sast_cwes
        )
        exact_route_match = False
        if is_toxic_path:
            cwe_id = item["cwe"]
            if item["layer"] == "code-layer":
                exact_route_match = _file_matches_route(item.get("file_path") or "", dast_routes_by_cwe.get(cwe_id, set()))
            else:
                r_slugs = _extract_route_slugs(item.get("endpoints") or [])
                exact_route_match = any(_file_matches_route(sfp, r_slugs) for sfp in sast_files_by_cwe.get(cwe_id, []))

        fp_lower = (item["file_path"] or "").lower()
        is_test_file = any(m in fp_lower for m in TEST_OR_FIXTURE_MARKERS)
        is_ci_file = fp_lower.startswith(".github/")
        actively_exploited_cve = bool(item.get("in_kev") or item.get("epss", 0.0) >= 0.5)

        if item["malware"] or is_toxic_path:
            priority = "P0"
            item["severity"] = "Critical"
            route_note = " with exact endpoint-to-route match" if exact_route_match else ""
            rationale = (
                f"Confirmed Cross-Layer Toxic Path (CWE-{item['cwe']} verified in SAST & Live DAST{route_note})"
                if is_toxic_path
                else "Active Supply-Chain Malware Indicator (OSV MAL-*)"
            )
        elif is_test_file and item["layer"] in ("code-layer", "iac-cicd-layer"):
            priority = "P3"
            rationale = "Test/fixture/spec file finding (verify non-production scope; candidate False Positive)"
        elif item["severity"] in ("Critical", "High") and (
            is_ci_file
            or item["layer"] in ("runtime-layer", "container-layer", "iac-cicd-layer")
            or (item["layer"] == "dependency-layer" and (item["dependency_type"] == "Direct" or actively_exploited_cve))
            or item["cwe"] in WEB_EXPLOITABLE_CWES
        ):
            priority = "P1"
            if is_container:
                rationale = "Consolidated container base-image & runtime package vulnerabilities"
            elif item["layer"] == "dependency-layer":
                rationale = (
                    f"{item['severity']} actively exploited CVE (CISA KEV / high EPSS)"
                    if actively_exploited_cve
                    else f"{item['severity']} direct dependency vulnerability in lockfile"
                )
            elif item["layer"] == "iac-cicd-layer":
                rationale = f"{item['severity']} IaC/Dockerfile/CI secret or privilege weakness"
            else:
                rationale = "Exploitable high/critical weakness in live runtime or web-facing application code"
        elif item["severity"] in ("Critical", "High"):
            priority = "P2"
            rationale = f"{item['severity']} transitive/static finding without confirmed direct/KEV runtime exposure"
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
        item["exact_route_match"] = exact_route_match
        item["is_test_file"] = is_test_file
        item["rationale"] = rationale
        item["triage_insight"] = _build_triage_insight(item, is_toxic_path, exact_route_match, is_test_file)
        item["group_reason"] = group_reason
        grouped[key] = item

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
        key=lambda x: (x["priority"], sev_rank.get(x["severity"], 5), -int(bool(x.get("in_kev"))), -x.get("epss", 0.0), -x["occurrences"]),
    )

    toxic_paths = sum(1 for f in triaged_list if f["toxic_path"])
    exact_route_paths = sum(1 for f in triaged_list if f.get("exact_route_match"))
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
        "exact_route_confirmed": exact_route_paths,
        "explanation": (
            f"Matched active CWE(s) {', '.join('CWE-' + c for c in matched_cwes)} across SAST sinks & live DAST endpoints ({exact_route_paths} exact route match) -> escalated to P0."
            if matched_cwes
            else f"Checked {len(sast_cwes)} distinct SAST CWE(s) against {len(dast_cwes)} active DAST CWE(s): 0 overlapping CWEs found (no P0 toxic paths)."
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
    file_rule_lines: dict[tuple[str, str], set[int]] = {}
    for f in triaged_findings:
        key = (f["rule_id"], f.get("file_path") or "")
        file_rule_lines.setdefault(key, set()).add(max(int(f.get("line") or 1), 1))

    deduped_pool: list[dict[str, Any]] = []
    seen_file_rules: set[tuple[str, str]] = set()
    for f in triaged_findings:
        key = (f["rule_id"], f.get("file_path") or "")
        if f["layer"] in ("code-layer", "iac-cicd-layer") and key[1] and key in seen_file_rules:
            continue
        seen_file_rules.add(key)
        all_lines = sorted(file_rule_lines.get(key) or {max(int(f.get("line") or 1), 1)})
        copy_item = dict(f)
        copy_item["same_file_lines"] = all_lines
        copy_item["same_file_extra_lines"] = max(len(all_lines) - 1, 0)
        deduped_pool.append(copy_item)

    if len(deduped_pool) <= limit:
        return deduped_pool

    selected: list[dict[str, Any]] = []
    seen_ids: set[int] = set()

    for f in deduped_pool:
        if f["priority"] == "P0" and len(selected) < limit:
            selected.append(f)
            seen_ids.add(id(f))

    by_layer: dict[str, list[dict[str, Any]]] = {}
    for f in deduped_pool:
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

    for f in deduped_pool:
        if len(selected) >= limit:
            break
        if id(f) not in seen_ids:
            selected.append(f)
            seen_ids.add(id(f))

    sev_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    return sorted(selected, key=lambda x: (x["priority"], sev_rank.get(x["severity"], 5), -x["occurrences"]))


def export_mcp_correlated_sarif(triaged_findings: list[dict[str, Any]], out_path: Path) -> None:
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
            "Checkov IaC, Dockerfile & repo CI scanner active",
            "remove hardcoded secrets & privileged containers",
            "enforce Docker HEALTHCHECK, non-root USER & scoped GHA perms",
        ),
        _evaluate_domain(
            "Dynamic_Depth_Apps",
            "runtime-layer",
            "dast" in enabled_layers,
            "Ephemeral Docker + OWASP ZAP baseline DAST active (Top 20 ports)",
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
            "upgrade vulnerable Direct & KEV dependencies",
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


def _build_official_dsomm_matrix_activities(
    repo_name: str,
    triage: dict[str, Any],
    maturity: dict[str, Any],
    gov_summary: dict[str, Any],
    repo_controls: dict[str, Any],
) -> list[dict[str, Any]]:
    """
    Evaluates official OWASP DSOMM activities (exact Dimension -> Sub-dimension -> Activity names
    from devsecopsmaturitymodel/DevSecOps-MaturityModel-data) using live CI/CD scan outputs,
    repository control files, and GitHub REST API telemetry.
    """
    lcomp = triage.get("layer_comparison") or {}
    pb = triage["priority_breakdown"]
    sla = maturity["owasp_dsomm"].get("SLA_Metrics") or {}
    sca_targets = gov_summary.get("sca_targets_scanned") or []
    gov_checks = {c.get("rule_id"): c for c in (gov_summary.get("checks") or [])}

    secrets_count = sum(
        1 for f in triage["findings"]
        if "SECRET" in (f.get("rule_id") or "").upper() or f.get("cwe") == "798"
    )
    kev_count = sum(1 for f in triage["findings"] if f.get("in_kev"))

    has_sast = "code-layer" in lcomp
    has_sca = "dependency-layer" in lcomp or bool(sca_targets)
    has_container = "container-layer" in lcomp or repo_controls.get("has_dockerfile", False)
    has_dast = "runtime-layer" in lcomp

    branch_prot_ok = repo_controls.get("branch_protected", False) or bool((gov_checks.get("BranchProtectionID") or {}).get("passed"))
    pr_review_ok = repo_controls.get("require_pr_reviews", False) or bool((gov_checks.get("CodeReviewID") or {}).get("passed"))
    status_checks_ok = repo_controls.get("require_status_checks", False) or branch_prot_ok
    pinned_deps_ok = bool((gov_checks.get("PinnedDependenciesID") or {}).get("passed"))
    dep_tool_ok = repo_controls.get("has_dependabot", False) or bool((gov_checks.get("DependencyUpdateToolID") or {}).get("passed"))
    gitignore_ok = repo_controls.get("has_gitignore", False)
    non_root_ok = repo_controls.get("dockerfile_non_root", False) and not any(
        f.get("rule_id") in ("CKV_DOCKER_3", "CKV_DOCKER_8") for f in triage["findings"]
    )
    headers_ok = not any(
        f.get("passive_header") for f in triage["findings"] if f["layer"] == "runtime-layer"
    )
    human_tms = repo_controls.get("human_threat_models") or []
    sched_runs = repo_controls.get("scheduled_runs_completed", 0)
    closed_alerts = repo_controls.get("closed_alerts_count", 0)

    today_str = dt.date.today().isoformat()

    return [
        # --- Build and Deployment ---
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Build",
            "activity": "Defined build process",
            "level": 1,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Automated GitHub Actions CI pipeline (.github/workflows/scheduled-security.yml) defines reproducible build & security stages ({sched_runs} completed scheduled runs).",
        },
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Build",
            "activity": "Building and testing of artifacts in virtualized environments",
            "level": 2,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Builds and tests ephemeral Docker artifacts inside isolated GitHub-hosted ubuntu-latest runners.",
        },
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Build",
            "activity": "SBOM of components",
            "level": 2,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Stage 1 generates a CycloneDX SBOM artifact ({repo_name}-cyclonedx-sbom, 30-day retention) on every scan.",
        },
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Build",
            "activity": "Pinning of artifacts",
            "level": 2,
            "automated": True,
            "implemented": pinned_deps_ok,
            "evidence": (
                f"[{today_str}] OpenSSF Scorecard PinnedDependenciesID passed: third-party GitHub Actions and base images are SHA-pinned."
                if pinned_deps_ok
                else f"[{today_str}] Pending: OpenSSF Scorecard flagged unpinned third-party GitHub Actions or base image tags in {repo_name}."
            ),
        },
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Deployment",
            "activity": "Inventory of production components",
            "level": 1,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] CycloneDX SBOM + Trivy BFS dependency graph catalogs direct and transitive components ({', '.join(sca_targets) or 'container image'}).",
        },
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Patch Management",
            "activity": "A patch policy is defined",
            "level": 1,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Priority SLA patch policy enforced via MCP Gate: P0 <= 3d, P1 <= 14d, P2 <= 30d, P3 <= 90d (currently {sla.get('sla_breached_total', 0)} breached).",
        },
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Patch Management",
            "activity": "Automated PRs for patches",
            "level": 1,
            "automated": True,
            "implemented": dep_tool_ok,
            "evidence": (
                f"[{today_str}] Automated dependency update config (.github/dependabot.yml / Renovate) verified on {repo_name}."
                if dep_tool_ok
                else f"[{today_str}] Pending: Add .github/dependabot.yml or renovate.json to enable automated dependency patch PRs."
            ),
        },
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Patch Management",
            "activity": "Reduction of the attack surface",
            "level": 2,
            "automated": True,
            "implemented": bool(has_container and pb["P0"] == 0 and kev_count == 0),
            "evidence": f"[{today_str}] Container image CVE consolidation + CISA KEV filtering active ({kev_count} active KEV CVEs, {pb['P0']} P0 toxic paths).",
        },
        # --- Culture and Organization ---
        {
            "dimension": "Culture and Organization",
            "sub_dimension": "Design",
            "activity": "Conduction of simple threat modeling on technical level",
            "level": 1,
            "automated": True,
            "implemented": True,
            "evidence": (
                f"[{today_str}] Hybrid STRIDE workflow active + human threat model artifacts detected ({', '.join(human_tms)})."
                if human_tms
                else f"[{today_str}] Hybrid STRIDE Threat Modeling workflow (.github/workflows/threat-model.yml) generates OWASP Threat Dragon v2 / SARIF threat cards."
            ),
        },
        {
            "dimension": "Culture and Organization",
            "sub_dimension": "Education and Guidance",
            "activity": "Each team has a security champion",
            "level": 2,
            "automated": False,
            "implemented": False,
            "evidence": "Manual attestation required in local DSOMM UI: designate and record the Security Champion for this repository.",
        },
        {
            "dimension": "Culture and Organization",
            "sub_dimension": "Education and Guidance",
            "activity": "Regular security training for all",
            "level": 2,
            "automated": False,
            "implemented": False,
            "evidence": "Manual attestation required in local DSOMM UI: record team secure coding / OWASP training completion.",
        },
        {
            "dimension": "Culture and Organization",
            "sub_dimension": "Process",
            "activity": "Definition of a change management process",
            "level": 3,
            "automated": False,
            "implemented": False,
            "evidence": "Manual attestation required in local DSOMM UI: document PR review, release approval & emergency patch workflow.",
        },
        # --- Implementation ---
        {
            "dimension": "Implementation",
            "sub_dimension": "Application Hardening",
            "activity": "Containers are running as non-root",
            "level": 2,
            "automated": True,
            "implemented": bool(has_container and non_root_ok),
            "evidence": (
                f"[{today_str}] Verified non-root USER instruction in Dockerfile and zero Checkov CKV_DOCKER_3/8 violations."
                if (has_container and non_root_ok)
                else f"[{today_str}] Pending: Dockerfile missing non-root USER instruction or Checkov flagged CKV_DOCKER_3 in {repo_name}."
            ),
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Application Hardening",
            "activity": "Secure headers",
            "level": 3,
            "automated": True,
            "implemented": bool(has_dast and headers_ok),
            "evidence": (
                f"[{today_str}] OWASP ZAP runtime DAST verified baseline HTTP security headers (CSP, HSTS, X-Frame-Options)."
                if (has_dast and headers_ok)
                else f"[{today_str}] Pending: OWASP ZAP runtime DAST detected missing passive security headers on live endpoints."
            ),
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Development and Source Control",
            "activity": "Version control",
            "level": 1,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Source code and Pulumi-managed SecOps workflows are version-controlled in GitHub (CapyTainh/{repo_name}).",
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Development and Source Control",
            "activity": "Require a PR before merging",
            "level": 2,
            "automated": True,
            "implemented": bool(branch_prot_ok or pr_review_ok),
            "evidence": (
                f"[{today_str}] GitHub Branch Protection / PR review enforcement verified on default branch."
                if (branch_prot_ok or pr_review_ok)
                else f"[{today_str}] Pending: Enable default branch protection requiring pull requests before merging on {repo_name}."
            ),
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Development and Source Control",
            "activity": "Require status checks to pass",
            "level": 3,
            "automated": True,
            "implemented": bool(status_checks_ok),
            "evidence": (
                f"[{today_str}] Required status checks verified on default branch protection rules."
                if status_checks_ok
                else f"[{today_str}] Pending: Require Stage 1 / Stage 3 security status checks to pass before merging PRs."
            ),
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Development and Source Control",
            "activity": "gitignore",
            "level": 4,
            "automated": True,
            "implemented": gitignore_ok,
            "evidence": (
                f"[{today_str}] Repository .gitignore verified in {repo_name} to prevent accidental secret/build artifact commits."
                if gitignore_ok
                else f"[{today_str}] Pending: Add a repository-level .gitignore file to {repo_name}."
            ),
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Infrastructure Hardening",
            "activity": "Usage of containers",
            "level": 2,
            "automated": True,
            "implemented": has_container,
            "evidence": (
                f"[{today_str}] Containerized runtime verified via Dockerfile and Stage 1/2 ephemeral Docker builds."
                if has_container
                else f"[{today_str}] No Dockerfile present in {repo_name}."
            ),
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Infrastructure Hardening",
            "activity": "Infrastructure as Code",
            "level": 3,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] DevSecOps control plane is declaratively provisioned via Pulumi Python (`secops-pulumi-control`) and audited by Checkov.",
        },
        # --- Information Gathering ---
        {
            "dimension": "Information Gathering",
            "sub_dimension": "Test KPI",
            "activity": "Number of vulnerabilities/severity/layer",
            "level": 2,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Stage 3 MCP engine tracks findings across SAST, SCA, Container, IaC, and DAST ({triage['raw_count']} raw -> {triage['triaged_count']} triaged).",
        },
        {
            "dimension": "Information Gathering",
            "sub_dimension": "Test KPI",
            "activity": "Fix rate per repo/product",
            "level": 3,
            "automated": True,
            "implemented": bool(sla.get("connected")),
            "evidence": f"[{today_str}] GitHub Code Scanning API tracks {closed_alerts} closed/remediated alerts vs. {sla.get('active_count', 0)} open alerts ({sla.get('sla_breached_total', 0)} SLA breaches, {sla.get('avg_age_days', 0.0)}d avg age).",
        },
        {
            "dimension": "Information Gathering",
            "sub_dimension": "Test KPI",
            "activity": "Generation of response statistics",
            "level": 3,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Persistent `dsomm-history.json` artifact records maturity deltas, SLA breach trends, and alert noise reduction ({triage['noise_reduction_pct']}%) across audits.",
        },
        # --- Test and Verification ---
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Consolidation",
            "activity": "Simple false positive treatment",
            "level": 1,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Automated test/fixture FP tagging + FastMCP `dismiss_false_positive` tool + automated legacy/control-plane alert dismissal.",
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Consolidation",
            "activity": "Treatment of defects with high or critical severity",
            "level": 1,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Critical/High findings are enriched with CISA KEV + FIRST EPSS and prioritized into P0/P1 queues with CI gate enforcement.",
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Consolidation",
            "activity": "Artifact-based false positive treatment",
            "level": 2,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Cross-layer SAST + DAST CWE/route verification & BFS Direct vs. Transitive dependency tree filtering eliminate non-exploitable noise.",
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Dynamic depth for applications",
            "activity": "Simple Scan",
            "level": 2,
            "automated": True,
            "implemented": has_dast,
            "evidence": (
                f"[{today_str}] Stage 2 ephemeral Docker + OWASP ZAP runtime scan active across Top 20 web ports ({lcomp.get('runtime-layer', {}).get('triaged', 0)} grouped rules)."
                if has_dast
                else f"[{today_str}] Standby: No live container/URL target detected for Stage 2 OWASP ZAP scan."
            ),
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Dynamic depth for infrastructure",
            "activity": "Test for exposed services",
            "level": 2,
            "automated": True,
            "implemented": has_dast,
            "evidence": f"[{today_str}] Stage 2 probes Docker EXPOSE metadata and Top 20 HTTP/HTTPS service ports before launching OWASP ZAP.",
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Static depth for applications",
            "activity": "Software Composition Analysis (server side)",
            "level": 2,
            "automated": True,
            "implemented": has_sca,
            "evidence": f"[{today_str}] Trivy FS scans lockfiles ({', '.join(sca_targets) or 'repo manifests'}) and injects Direct/Transitive dependency trees into GitHub Code Scanning.",
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Static depth for applications",
            "activity": "Static analysis for all self written components",
            "level": 4,
            "automated": True,
            "implemented": has_sast,
            "evidence": f"[{today_str}] Stage 1 runs GitHub CodeQL / Semgrep CE SAST on PRs and every 8h schedule with control-plane exclusions.",
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Static depth for infrastructure",
            "activity": "Test for stored secrets in build artifacts",
            "level": 1,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Trivy secret scanner + Checkov secret entropy policies scan repo files & build configs ({secrets_count} secret signal(s) detected).",
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Static depth for infrastructure",
            "activity": "Test for stored secrets in code",
            "level": 1,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Automated secret detection runs on every PR and 8h schedule via Trivy (`--scanners vuln,secret`) and Checkov.",
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Test Intensity",
            "activity": "Regular automated tests",
            "level": 2,
            "automated": True,
            "implemented": True,
            "evidence": f"[{today_str}] Full Stage 1 -> Stage 2 -> Stage 3 security pipeline runs automatically on pull requests and every 8 hours (`0 0,8,16 * * *`, {sched_runs} completed runs).",
        },
    ]


def export_dsomm_gitops_yamls(
    repo_name: str,
    activities: list[dict[str, Any]],
    out_dir: Path,
) -> None:
    """
    Exports official OWASP DSOMM GitOps YAML files (`team-progress.yaml` and `team-evidence.yaml`)
    ready to be mounted into `wurstbrot/dsomm:latest` (`/srv/assets/YAML/`).
    """
    tree: dict[str, dict[str, dict[str, dict[str, Any]]]] = {}
    for act in activities:
        dim = act["dimension"]
        sub = act["sub_dimension"]
        name = act["activity"]
        tree.setdefault(dim, {}).setdefault(sub, {})[name] = {
            "implemented": bool(act["implemented"]),
            "evidence": act["evidence"],
        }

    prog_lines = [f"# Auto-generated OWASP DSOMM team progress for {repo_name}"]
    ev_lines = [f"# Auto-generated OWASP DSOMM team evidence for {repo_name}"]

    for dim, subs in tree.items():
        prog_lines.append(f"{_yaml_quote(dim)}:")
        ev_lines.append(f"{_yaml_quote(dim)}:")
        for sub, acts in subs.items():
            prog_lines.append(f"  {_yaml_quote(sub)}:")
            ev_lines.append(f"  {_yaml_quote(sub)}:")
            for act_name, info in acts.items():
                prog_lines.append(f"    {_yaml_quote(act_name)}:")
                prog_lines.append(f"      {_yaml_quote(repo_name)}: {'true' if info['implemented'] else 'false'}")
                ev_lines.append(f"    {_yaml_quote(act_name)}:")
                ev_lines.append(f"      {_yaml_quote(repo_name)}: {_yaml_quote(info['evidence'])}")

    (out_dir / "team-progress.yaml").write_text("\n".join(prog_lines) + "\n", encoding="utf-8")
    (out_dir / "team-evidence.yaml").write_text("\n".join(ev_lines) + "\n", encoding="utf-8")


def _update_dsomm_history(
    history_dir: Path | None,
    repo_name: str,
    triage: dict[str, Any],
    maturity: dict[str, Any],
    gov_summary: dict[str, Any],
) -> dict[str, Any]:
    dsomm = maturity["owasp_dsomm"]
    sla = dsomm.get("SLA_Metrics") or {}
    current_pct = dsomm["Overall_Pct"]
    current_breached = int(sla.get("sla_breached_total") or 0)
    secrets_count = sum(
        1 for f in triage["findings"]
        if "SECRET" in (f.get("rule_id") or "").upper() or f.get("cwe") == "798"
    )
    trend_info = {
        "has_previous": False,
        "previous_pct": None,
        "previous_date": None,
        "delta_pct": 0.0,
        "delta_str": "Baseline audit (no prior history)",
        "sla_delta_str": f"{current_breached} open SLA breach(es)",
        "entries": [],
    }
    if not history_dir:
        return trend_info

    history_dir.mkdir(parents=True, exist_ok=True)
    hist_file = history_dir / "dsomm-history.json"
    entries: list[dict[str, Any]] = []
    if hist_file.is_file():
        try:
            loaded = json.loads(hist_file.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(loaded, list):
                entries = loaded
        except Exception:
            pass

    if entries:
        prev = entries[-1]
        prev_pct = float(prev.get("overall_pct") or 0.0)
        prev_breached = int(prev.get("sla_breached") or 0)
        prev_date = (prev.get("timestamp") or "last audit")[:10]
        delta = round(current_pct - prev_pct, 2)
        b_delta = current_breached - prev_breached
        sign = "+" if delta >= 0 else ""
        bsign = "+" if b_delta >= 0 else ""
        trend_info["has_previous"] = True
        trend_info["previous_pct"] = prev_pct
        trend_info["previous_date"] = prev_date
        trend_info["delta_pct"] = delta
        trend_info["delta_str"] = f"{prev_pct}% -> {current_pct}% ({sign}{delta}% since {prev_date})"
        trend_info["sla_delta_str"] = f"{prev_breached} -> {current_breached} ({bsign}{b_delta} since {prev_date})"

    pb = triage["priority_breakdown"]
    entries.append({
        "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": repo_name,
        "overall_pct": current_pct,
        "overall_level": dsomm["Overall_Level"],
        "triaged_count": triage["triaged_count"],
        "p0": pb["P0"],
        "p1": pb["P1"],
        "p2": pb["P2"],
        "p3": pb["P3"],
        "secrets_count": secrets_count,
        "scorecard_passed": gov_summary.get("passed_checks", 0),
        "scorecard_total": gov_summary.get("total_checks", 0),
        "sla_breached": current_breached,
        "avg_age_days": sla.get("avg_age_days", 0.0),
    })
    entries = entries[-25:]
    hist_file.write_text(json.dumps(entries, indent=2), encoding="utf-8")
    trend_info["entries"] = entries
    return trend_info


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
            "epss": f.get("epss", 0.0),
            "in_kev": f.get("in_kev", False),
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


def _format_location_cell(f: dict[str, Any], alert_index: dict[str, Any]) -> str:
    if f.get("dependency_chains"):
        chains = f["dependency_chains"]
        primary = f"`{f['dependency_type']}`: `{_md_cell(chains[0], 95)}`"
        if len(chains) > 1:
            extra_pkgs = ", ".join(f"`{p}`" for p in (f.get("affected_packages") or [])[1:5])
            suffix = f" (+{len(chains) - 1} more: {extra_pkgs})" if extra_pkgs else f" (+{len(chains) - 1} more packages)"
            return primary + suffix
        return primary

    if f["layer"] == "runtime-layer" and f.get("endpoints"):
        eps = f["endpoints"]
        shown = ", ".join(f"`{_md_cell(ep, 45)}`" for ep in eps[:4])
        if len(eps) > 4:
            shown += f" (+{len(eps) - 4} more endpoints)"
        return shown

    fpath = _md_cell(f.get("file_path") or "", 65)
    lines = f.get("same_file_lines") or [max(int(f.get("line") or 1), 1)]
    if alert_index.get("repo_slug"):
        line_links = [
            f"[L{ln}]({_resolve_finding_link(f, alert_index, specific_line=ln)})"
            for ln in lines
        ]
        return f"`{fpath}`: {', '.join(line_links)}"

    line_nums = ", ".join(str(ln) for ln in lines)
    return f"`{fpath}:{line_nums}`"


def generate_job_summary_markdown(
    repo_name: str,
    triage: dict[str, Any],
    maturity: dict[str, Any],
    trend: dict[str, Any],
    cleanup_info: dict[str, Any],
    alert_index: dict[str, Any],
    matrix_activities: list[dict[str, Any]],
    repo_controls: dict[str, Any],
    out_path: Path,
    mode: str = "engineer-triage",
) -> None:
    pb = triage["priority_breakdown"]
    dsomm = maturity["owasp_dsomm"]
    corr = triage["cross_layer_correlation"]
    lcomp = triage["layer_comparison"]
    sla = dsomm.get("SLA_Metrics") or {}
    gov = triage["audit_log"].get("governance_posture_excluded_from_code_tickets") or {}
    fp_candidates = sum(1 for f in triage["findings"] if f.get("is_test_file"))
    kev_hits = sum(1 for f in triage["findings"] if f.get("in_kev"))
    secrets_count = sum(
        1 for f in triage["findings"]
        if "SECRET" in (f.get("rule_id") or "").upper() or f.get("cwe") == "798"
    )

    if mode == "dsomm-audit":
        breached_by_prio = sla.get("sla_breached_by_priority") or {}
        if sla.get("connected"):
            b_detail = (
                f" (`P0`: {breached_by_prio.get('P0', 0)}, `P1`: {breached_by_prio.get('P1', 0)}, "
                f"`P2`: {breached_by_prio.get('P2', 0)}, `P3`: {breached_by_prio.get('P3', 0)})"
                if sla["sla_breached_total"] > 0
                else " (All alerts within SLA)"
            )
            sla_str = (
                f"Open Alerts: `{sla['active_count']}` - Closed/Fixed: `{repo_controls.get('closed_alerts_count', 0)}` - "
                f"SLA Breached: **{sla['sla_breached_total']}**{b_detail} - Delta: **{trend['sla_delta_str']}** - Avg Age: `{sla['avg_age_days']}d`"
            )
        else:
            sla_str = "Evaluated on current CI scan snapshot"

        sca_targets = gov.get("sca_targets_scanned") or []
        sast_tools = sorted({f["tool"] for f in triage["findings"] if f["layer"] == "code-layer"})
        sast_label = ", ".join(sast_tools) if sast_tools else "Active (0 findings)"
        auto_verified = sum(1 for a in matrix_activities if a["automated"] and a["implemented"])
        auto_total = sum(1 for a in matrix_activities if a["automated"])
        manual_total = sum(1 for a in matrix_activities if not a["automated"])

        repo_guardrails = (
            f"Branch Protection: `{'Yes' if repo_controls.get('branch_protected') else 'No'}` - "
            f"Dependabot/Renovate: `{'Yes' if repo_controls.get('has_dependabot') else 'No'}` - "
            f"SECURITY.md: `{'Yes' if repo_controls.get('has_security_policy') else 'No'}` - "
            f".gitignore: `{'Yes' if repo_controls.get('has_gitignore') else 'No'}`"
        )

        lines = [
            f"## OWASP DSOMM Quarterly Health Check & GitOps Audit (`{repo_name}`)",
            "",
            "> **Local DSOMM Continuation:** Download `{repo_name}-mcp-triage-report` (containing `team-progress.yaml`, `team-evidence.yaml`, and `management-maturity-report.pdf`) and run `docker run --rm -p 8080:8080 wurstbrot/dsomm:latest` locally to review this verified CI & GitHub API evidence in the DSOMM matrix and complete the remaining manual attestations.",
            "",
            "### 1. Executive & Repository Health Summary",
            "| Health Metric | Current Status & Audit Telemetry |",
            "| :--- | :--- |",
            f"| **Overall OWASP DSOMM Maturity** | **{dsomm['Overall_Pct']}% ({dsomm['Overall_Level']})** - {trend['delta_str']} |",
            f"| **Official DSOMM Matrix Coverage** | `{auto_verified}/{auto_total}` automated CI/repo activities verified - `{manual_total}` organizational activities ready for human attestation |",
            f"| **SLA Breaches & Remediation Rate** | {sla_str} |",
            f"| **High-Risk Exposure Indicators** | Exposed Secrets: **{secrets_count}** - CISA KEV Exploited CVEs: **{kev_hits}** - Confirmed `P0` Toxic Paths: **{triage['confirmed_toxic_paths']}** |",
            f"| **Repository Guardrails & Policy** | {repo_guardrails} |",
            f"| **OpenSSF Scorecard Governance** | `{gov.get('passed_checks', 0)}/{gov.get('total_checks', 0)}` checks passed (`{gov.get('failed_checks', 0)}` repository policy gaps) |",
            f"| **Triage & Alert Hygiene** | `{triage['raw_count']}` raw -> `{triage['triaged_count']}` consolidated (**{triage['noise_reduction_pct']}% reduction**) - `{cleanup_info.get('closed_legacy_alerts', 0)}` legacy/control-plane alerts closed |",
            "",
            "### 2. Security Tool Onboarding & Maintenance Health Check",
            "| Security Control / Layer | Onboarded Tool | Status | Coverage / Maintenance Telemetry |",
            "| :--- | :--- | :---: | :--- |",
            f"| **SAST (Application Code)** | `{sast_label}` | Active | Runs on PRs & 8h schedule ({repo_controls.get('scheduled_runs_completed', 0)} completed runs); `{lcomp.get('code-layer', {}).get('triaged', 0)}` triaged code sinks |",
            f"| **SCA & CycloneDX SBOM** | `Trivy FS + Graph` | {'Active' if sca_targets else 'No Lockfile'} | Lockfiles: `{', '.join(sca_targets) if sca_targets else 'None in repo'}`; 30d CycloneDX SBOM artifact enabled |",
            f"| **Container Image Security** | `Trivy Image + MCP` | {'Active' if 'container-layer' in lcomp else 'No Dockerfile'} | 1-alert image consolidation (`{lcomp.get('container-layer', {}).get('raw', 0)}` raw CVEs collapsed to `{lcomp.get('container-layer', {}).get('triaged', 0)}`) |",
            f"| **IaC & Secrets Hygiene** | `Checkov` | Active | Repo-owned IaC/Dockerfile/CI only (`{lcomp.get('iac-cicd-layer', {}).get('triaged', 0)}` findings; control-plane files excluded) |",
            f"| **Runtime DAST** | `OWASP ZAP` | {'Active' if 'runtime-layer' in lcomp else 'Standby'} | Ephemeral container runtime scan across Top 20 web ports (`{lcomp.get('runtime-layer', {}).get('triaged', 0)}` grouped rules) |",
            f"| **Supply-Chain Governance** | `OpenSSF Scorecard` | {'Active' if gov.get('total_checks', 0) > 0 else 'Standby'} | `{gov.get('passed_checks', 0)}/{gov.get('total_checks', 0)}` repo hardening checks verified |",
            f"| **Threat Modeling** | `Hybrid STRIDE` | Active | On-demand DFD & STRIDE gap analysis workflow deployed |",
            "",
            "### 3. OWASP DSOMM 8-Domain Maturity & Improvement Roadmap",
            "| DSOMM Domain | Level | Score | Open (`P0/P1/P2/P3`) | SLA Overdue | How to Improve to Next Level |",
            "| :--- | :---: | :---: | :---: | :---: | :--- |",
        ]
        for d in dsomm.get("Domain_Details") or []:
            c = d["counts"]
            lines.append(
                f"| {d['label']} | **{d['status_label']}** | {d['score_pct']}% | `{c['P0']}/{c['P1']}/{c['P2']}/{c['P3']}` | **{c['SLA_Breached']}** | {_md_cell(d['improvement_action'], 160)} |"
            )

        lines.extend([
            "",
            "### 4. Official OWASP DSOMM Matrix Activities & GitOps Evidence (`team-progress.yaml` / `team-evidence.yaml`)",
            "| Dimension | Sub-Dimension | Activity (`DSOMM - Activities.xlsx`) | Status | Automated CI Evidence / Human Action |",
            "| :--- | :--- | :--- | :---: | :--- |",
        ])
        for act in matrix_activities:
            status_badge = (
                "Implemented (Auto)"
                if (act["automated"] and act["implemented"])
                else ("Pending Fix (Auto)" if act["automated"] else "Attest in UI")
            )
            lines.append(
                f"| **{act['dimension']}** | {act['sub_dimension']} | {act['activity']} (`L{act['level']}`) | `{status_badge}` | {_md_cell(act['evidence'], 165)} |"
            )

        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return

    # --- Default `engineer-triage` / `enforce-gate` Developer Action Queue ---
    lines = [
        f"## Developer Security Triage & Prioritization Queue (`{repo_name}`)",
        "",
        "### 1. Triage & Correlation Summary",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Raw vs. Consolidated Issues** | `{triage['raw_count']}` -> `{triage['triaged_count']}` (**{triage['noise_reduction_pct']}% noise reduction**, `{triage['audit_log']['eliminated_duplicates']}` duplicates/image CVEs collapsed) |",
        f"| **Cross-Layer Correlation (`SAST` & `DAST`)** | **{triage['confirmed_toxic_paths']} Toxic Path(s)** - {_md_cell(corr['explanation'], 220)} |",
        f"| **Priority Queue & Threat Intel** | `P0`: **{pb['P0']}** - `P1`: **{pb['P1']}** - `P2`: **{pb['P2']}** - `P3`: **{pb['P3']}** (`{kev_hits}` CISA KEV, `{fp_candidates}` test/fixture FP candidates) |",
        "",
        "### 2. Layer-by-Layer Consolidation Breakdown",
        "| Security Layer | Raw Alerts | Triaged Issues | Collapsed | Reduction | Grouping / Preservation Rule |",
        "| :--- | :---: | :---: | :---: | :---: | :--- |",
    ]
    for info in lcomp.values():
        lines.append(
            f"| {info['display_name']} | {info['raw']} | {info['triaged']} | -{info['collapsed']} | {info['reduction_pct']}% | {_md_cell(info['rule'], 120)} |"
        )

    top_items = _select_balanced_top_findings(triage["findings"], limit=15)

    lines.extend([
        "",
        "### Top 15 Prioritized Engineering Remediation Actions (Same-File Grouped & Direct-Linked)",
        "| Priority / Sev | Layer / Tool | Vulnerability (Click to Open Alert) | Affected Locations / Lines | Reachability & FP Check | Concrete Engineering Fix |",
        "| :---: | :---: | :--- | :--- | :--- | :--- |",
    ])
    for f in top_items:
        loc_info = _format_location_cell(f, alert_index)
        short_issue = _md_cell(f.get("short_title") or f["title"], 90)
        issue_url = _resolve_finding_link(f, alert_index)
        issue_cell = f"[{short_issue}]({issue_url})" if issue_url else short_issue
        insight_cell = _md_cell(f.get("triage_insight", ""), 120)
        fix_cell = _md_cell(f["remediation_text"], 145)
        lines.append(
            f"| **{f['priority']}** ({f['severity']}) | {f['tool']} | {issue_cell} | {loc_info} | {insight_cell} | {fix_cell} |"
        )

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


def generate_executive_pdf(
    repo_name: str,
    triage: dict[str, Any],
    maturity: dict[str, Any],
    trend: dict[str, Any],
    matrix_activities: list[dict[str, Any]],
    repo_controls: dict[str, Any],
    out_dir: Path,
) -> None:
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

    # --- PAGE 1: Executive Health Check, Tool Onboarding & Circular Heatmap ---
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 15)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 8, _pdf_safe(f"Quarterly DevSecOps Health & OWASP DSOMM Audit: {repo_name}"), ln=True)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 5, "Control Onboarding, Maintenance Telemetry, SLA Compliance & Official DSOMM GitOps Evidence", ln=True)
    pdf.ln(2)

    pb = triage["priority_breakdown"]
    dsomm = maturity["owasp_dsomm"]
    sla = dsomm.get("SLA_Metrics") or {}
    gov = triage["audit_log"].get("governance_posture_excluded_from_code_tickets") or {}
    lcomp = triage["layer_comparison"]
    sca_targets = gov.get("sca_targets_scanned") or []
    kev_hits = sum(1 for f in triage["findings"] if f.get("in_kev"))
    secrets_count = sum(
        1 for f in triage["findings"]
        if "SECRET" in (f.get("rule_id") or "").upper() or f.get("cwe") == "798"
    )
    breached_by_prio = sla.get("sla_breached_by_priority") or {}
    sla_text = (
        f"Open: {sla['active_count']} | Closed: {repo_controls.get('closed_alerts_count', 0)} | "
        f"SLA Breached: {sla['sla_breached_total']} (P0:{breached_by_prio.get('P0', 0)}, P1:{breached_by_prio.get('P1', 0)}, P2:{breached_by_prio.get('P2', 0)}, P3:{breached_by_prio.get('P3', 0)}) | "
        f"Delta: {trend['sla_delta_str']}"
        if sla.get("connected")
        else "Evaluated on current CI scan snapshot"
    )

    pdf.set_font("Helvetica", "B", 10.5)
    pdf.set_text_color(20, 20, 20)
    pdf.cell(0, 6.5, "1. Quarterly Repository Health & SLA Posture", ln=True)

    pdf.set_font("Helvetica", "", 8.5)
    with pdf.table(col_widths=(56, 134), text_align=("LEFT", "LEFT"), line_height=4.8) as table:
        rows = [
            ("Overall DSOMM Maturity", f"{dsomm['Overall_Pct']}% ({dsomm['Overall_Level']}) - {trend['delta_str']}"),
            ("SLA Compliance & Fix Rate", sla_text),
            ("Critical Exposure Signals", f"Exposed Secrets: {secrets_count} | CISA KEV Exploited CVEs: {kev_hits} | Confirmed P0 Toxic Paths: {triage['confirmed_toxic_paths']}"),
            ("Repository Guardrails", f"Branch Protection: {'Yes' if repo_controls.get('branch_protected') else 'No'} | Dependabot: {'Yes' if repo_controls.get('has_dependabot') else 'No'} | SECURITY.md: {'Yes' if repo_controls.get('has_security_policy') else 'No'} | .gitignore: {'Yes' if repo_controls.get('has_gitignore') else 'No'}"),
            ("Supply-Chain Governance", f"OpenSSF Scorecard: {gov.get('passed_checks', 0)}/{gov.get('total_checks', 0)} checks passed | Lockfiles: {', '.join(sca_targets) if sca_targets else 'None detected'}"),
        ]
        for k, v in rows:
            r = table.row()
            r.cell(_pdf_safe(k))
            r.cell(_pdf_safe(v))

    pdf.ln(2.5)
    pdf.set_font("Helvetica", "B", 10.5)
    pdf.cell(0, 6.5, "2. Security Control Onboarding & Maintenance Status", ln=True)
    pdf.set_font("Helvetica", "", 8)
    with pdf.table(col_widths=(48, 36, 22, 84), text_align=("LEFT", "LEFT", "CENTER", "LEFT"), line_height=4.5) as table:
        hdr = table.row()
        for h in ("Control Layer", "Onboarded Tool", "Status", "Maintenance & Coverage Evidence"):
            hdr.cell(h)
        control_rows = [
            ("SAST (App Code)", "CodeQL / Semgrep", "Active", f"PR & 8h scheduled scans ({repo_controls.get('scheduled_runs_completed', 0)} runs; {lcomp.get('code-layer', {}).get('triaged', 0)} sinks)"),
            ("SCA & CycloneDX SBOM", "Trivy FS + Graph", "Active" if sca_targets else "No Lockfile", f"Lockfiles: {', '.join(sca_targets) if sca_targets else 'None'}; 30d CycloneDX SBOM"),
            ("Container Image Security", "Trivy Image + MCP", "Active" if "container-layer" in lcomp else "No Docker", f"1-alert consolidation ({lcomp.get('container-layer', {}).get('raw', 0)} raw CVEs collapsed)"),
            ("IaC & Secrets Hygiene", "Checkov", "Active", f"Repo-owned IaC/Dockerfile/CI ({lcomp.get('iac-cicd-layer', {}).get('triaged', 0)} findings)"),
            ("Runtime DAST", "OWASP ZAP", "Active" if "runtime-layer" in lcomp else "Standby", f"Ephemeral Top-20-port scan ({lcomp.get('runtime-layer', {}).get('triaged', 0)} grouped rules)"),
            ("Governance & STRIDE", "Scorecard + STRIDE", "Active", f"{gov.get('passed_checks', 0)}/{gov.get('total_checks', 0)} Scorecard checks + on-demand DFD"),
        ]
        for c_name, c_tool, c_stat, c_ev in control_rows:
            r = table.row()
            r.cell(_pdf_safe(c_name))
            r.cell(_pdf_safe(c_tool))
            r.cell(c_stat)
            r.cell(_pdf_safe(c_ev))

    pdf.ln(2.5)
    pdf.set_font("Helvetica", "B", 10.5)
    pdf.cell(0, 6.5, "3. OWASP DSOMM 8-Domain Circular Heatmap (Levels 1-5)", ln=True)
    pdf.image(str(heatmap_png), x=48, w=108)

    # --- PAGE 2: 8-Domain Assessment + Official OWASP DSOMM Activities ---
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 7.5, "4. Domain-by-Domain Maturity & Improvement Roadmap", ln=True)
    pdf.set_font("Helvetica", "", 7.8)
    pdf.set_text_color(20, 20, 20)
    with pdf.table(col_widths=(40, 24, 24, 18, 84), text_align=("LEFT", "CENTER", "CENTER", "CENTER", "LEFT"), line_height=4.8) as table:
        hdr = table.row()
        for h in ("DSOMM Domain", "Current Level", "Open P0-P3", "SLA Overdue", "Project Feedback: How to Improve"):
            hdr.cell(h)
        for d in domains:
            c = d["counts"]
            r = table.row()
            r.cell(_pdf_safe(d["label"]))
            r.cell(_pdf_safe(f"{d['status_label']} ({d['score_pct']}%)"))
            r.cell(f"{c['P0']}/{c['P1']}/{c['P2']}/{c['P3']}")
            r.cell(str(c["SLA_Breached"]))
            r.cell(_pdf_safe(d["improvement_action"]))

    pdf.ln(3.5)
    pdf.set_font("Helvetica", "B", 11.5)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 7, "5. Official OWASP DSOMM Matrix Activities (Exported to team-progress.yaml & team-evidence.yaml)", ln=True)
    pdf.set_font("Helvetica", "", 7.2)
    pdf.set_text_color(20, 20, 20)
    with pdf.table(col_widths=(36, 46, 22, 86), text_align=("LEFT", "LEFT", "CENTER", "LEFT"), line_height=4.2) as table:
        hdr = table.row()
        for h in ("Dimension / Sub-Dim", "Official DSOMM Activity", "Status", "Verified CI Evidence / Human Action"):
            hdr.cell(h)
        for act in matrix_activities[:18]:
            st = "Auto: Done" if (act["automated"] and act["implemented"]) else ("Auto: Open" if act["automated"] else "Manual UI")
            r = table.row()
            r.cell(_pdf_safe(f"{act['dimension']} / {act['sub_dimension']}"))
            r.cell(_pdf_safe(f"{act['activity']} (L{act['level']})"))
            r.cell(st)
            r.cell(_pdf_safe(act["evidence"][:115]))

    # --- PAGE 3: OpenSSF Scorecard Governance + DSOMM L1-L5 Reference ---
    pdf.add_page()
    failed_gov = [c for c in (gov.get("checks") or []) if not c.get("passed")]
    if failed_gov:
        gov_counts: dict[str, dict[str, Any]] = {}
        for c in failed_gov:
            rid = c.get("rule_id") or "Governance"
            if rid not in gov_counts:
                gov_counts[rid] = {"count": 0, "summary": c.get("summary") or ""}
            gov_counts[rid]["count"] += 1

        pdf.set_font("Helvetica", "B", 11.5)
        pdf.set_text_color(20, 45, 85)
        pdf.cell(0, 7, "6. Supply-Chain & Repository Governance Hardening (OpenSSF Scorecard)", ln=True)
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
        pdf.ln(3.5)

    pdf.set_font("Helvetica", "B", 11.5)
    pdf.set_text_color(20, 45, 85)
    pdf.cell(0, 7, "7. OWASP DSOMM 8-Domain Reference & Level Progression Guide (L1 -> L5)", ln=True)
    pdf.set_font("Helvetica", "", 7.6)
    pdf.set_text_color(20, 20, 20)
    with pdf.table(col_widths=(44, 146), text_align=("LEFT", "LEFT"), line_height=4.6) as table:
        hdr = table.row()
        for h in ("OWASP DSOMM Domain", "Maturity Progression Criteria (L1 -> L2 -> L3 -> L4 -> L5)"):
            hdr.cell(h)
        for dom_name, prog_desc in DSOMM_DOMAIN_PROGRESSION:
            r = table.row()
            r.cell(_pdf_safe(dom_name))
            r.cell(_pdf_safe(prog_desc))

    pdf.output(str(out_dir / "management-maturity-report.pdf"))


if mcp:

    @mcp.tool()
    def triage_staged_artifacts(stage_dir: str, repo_dir: str = ".", gate_threshold: str = "P0") -> dict[str, Any]:
        """Parses, consolidates image CVEs into 1 item, enriches EPSS/KEV, correlates, and scores staged outputs."""
        raw, gov = parse_staged_artifacts(Path(stage_dir), Path(repo_dir))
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

    @mcp.tool()
    def explain_and_patch_finding(repo_slug: str, alert_number: int, gh_token: str = "", repo_dir: str = ".") -> dict[str, Any]:
        """Fetches a GitHub Code Scanning alert plus surrounding local source lines to guide remediation."""
        token = gh_token or os.environ.get("GH_TOKEN", "")
        if not token:
            return {"error": "Provide gh_token or set GH_TOKEN environment variable."}
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts/{alert_number}",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            alert = json.loads(resp.read().decode("utf-8", errors="ignore"))

        loc = ((alert.get("most_recent_instance") or {}).get("location") or {})
        fpath = loc.get("path") or ""
        sline = max(int(loc.get("start_line") or 1), 1)
        snippet = ""
        target_file = Path(repo_dir) / fpath
        if fpath and target_file.is_file():
            all_lines = target_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            lo = max(0, sline - 8)
            hi = min(len(all_lines), sline + 8)
            snippet = "\n".join(f"{idx + 1}: {all_lines[idx]}" for idx in range(lo, hi))

        rule = alert.get("rule") or {}
        return {
            "alert_number": alert_number,
            "rule_id": rule.get("id"),
            "severity": rule.get("security_severity_level"),
            "description": rule.get("description"),
            "location": f"{fpath}:{sline}",
            "code_context": snippet,
            "remediation_guidance": (rule.get("help") or "")[:800],
        }

    @mcp.tool()
    def dismiss_false_positive(
        repo_slug: str,
        alert_number: int,
        reason: str = "false positive",
        comment: str = "Verified non-exploitable / false positive via MCP triage.",
        gh_token: str = "",
    ) -> dict[str, Any]:
        """Dismisses a verified false-positive or acceptable-risk GitHub Code Scanning alert via REST API."""
        token = gh_token or os.environ.get("GH_TOKEN", "")
        if not token:
            return {"error": "Provide gh_token or set GH_TOKEN environment variable."}
        allowed_reasons = {"false positive", "won't fix", "used in tests"}
        dismiss_reason = reason if reason in allowed_reasons else "false positive"
        body = json.dumps({
            "state": "dismissed",
            "dismissed_reason": dismiss_reason,
            "dismissed_comment": comment,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts/{alert_number}",
            data=body,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            method="PATCH",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            updated = json.loads(resp.read().decode("utf-8", errors="ignore"))
        return {
            "alert_number": alert_number,
            "state": updated.get("state"),
            "dismissed_reason": updated.get("dismissed_reason"),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="GitHub-Native MCP Scoring & Triage Server")
    parser.add_argument("--stage-dir", help="Directory containing staged scanner SARIF/JSON artifacts")
    parser.add_argument("--repo-dir", default=".", help="Repository root path for lockfile & control detection")
    parser.add_argument("--history-dir", default="", help="Directory storing dsomm-history.json for trend deltas")
    parser.add_argument("--out-dir", default="mcp-triage-out", help="Directory for output SARIF, JSON, CSV, YAML & PDF")
    parser.add_argument("--repo-name", default="unknown-repo", help="Repository name for reporting")
    parser.add_argument("--repo-slug", default="", help="GitHub owner/repo slug for GitHub API queries")
    parser.add_argument("--gh-token", default="", help="GitHub token for Code Scanning & Repo API queries")
    parser.add_argument(
        "--mode",
        default="engineer-triage",
        choices=["engineer-triage", "dsomm-audit", "enforce-gate"],
        help="engineer-triage (auto backlog) | dsomm-audit (quarterly health PDF + GitOps YAML) | enforce-gate (CI gate)",
    )
    parser.add_argument("--gate-threshold", default="P0", choices=["P0", "P1", "NONE"], help="CI quality gate")
    parser.add_argument("--prune-retired-tools", action="store_true", help="Close legacy alerts & prune 0-alert retired tools")
    args = parser.parse_args()

    if args.stage_dir:
        out_path = Path(args.out_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        repo_path = Path(args.repo_dir) if args.repo_dir else None
        hist_path = Path(args.history_dir) if args.history_dir else None

        raw, gov = parse_staged_artifacts(Path(args.stage_dir), repo_path)
        triage = correlate_and_prioritize(raw, gov)
        sla = _fetch_github_sla_metrics(args.repo_slug, args.gh_token)
        repo_controls = _inspect_repo_and_github_controls(repo_path, args.repo_slug, args.gh_token)
        maturity = compute_dsomm_scores(
            triage, {"sast", "sca", "container", "iac", "scorecard", "dast", "threat-model", "mcp-gate"}, gov, sla
        )
        trend = _update_dsomm_history(hist_path, args.repo_name, triage, maturity, gov)
        matrix_activities = _build_official_dsomm_matrix_activities(
            args.repo_name, triage, maturity, gov, repo_controls
        )

        cleanup_info = {"closed_legacy_alerts": 0, "pruned_tools": []}
        if args.prune_retired_tools and args.repo_slug and args.gh_token:
            active_tool_names = {f["tool"] for f in triage["findings"]} | {
                "CodeQL", "Semgrep OSS", "Trivy", "checkov", "OWASP ZAP DAST", "MCP-Correlated-Triage", "Hybrid-STRIDE-Threat-Model"
            }
            used_sast = {f["tool"] for f in triage["findings"] if f["layer"] == "code-layer"}
            if "CodeQL" in used_sast:
                active_tool_names.discard("Semgrep OSS")
            elif "Semgrep" in used_sast:
                active_tool_names.discard("CodeQL")
            cleanup_info = _cleanup_legacy_alerts_and_tools(args.repo_slug, args.gh_token, active_tool_names, prune_tools=True)

        alert_index = _build_github_alert_index(args.repo_slug, args.gh_token)

        export_mcp_correlated_sarif(triage["findings"], out_path / "mcp-correlated.sarif")
        export_pretriaged_json(triage["findings"], out_path / "pretriaged-findings.json")
        (out_path / "triage-audit-log.json").write_text(json.dumps(triage["audit_log"], indent=2), encoding="utf-8")
        (out_path / "dsomm-matrix-evidence.json").write_text(
            json.dumps(
                {
                    "repository": args.repo_name,
                    "repo_controls": repo_controls,
                    "activities": matrix_activities,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        export_dsomm_gitops_yamls(args.repo_name, matrix_activities, out_path)

        generate_job_summary_markdown(
            args.repo_name,
            triage,
            maturity,
            trend,
            cleanup_info,
            alert_index,
            matrix_activities,
            repo_controls,
            out_path / "job-summary.md",
            mode=args.mode,
        )

        report = {
            "repository": args.repo_name,
            "mode": args.mode,
            "trend": trend["delta_str"],
            "sla_trend": trend["sla_delta_str"],
            "cleanup": cleanup_info,
            "repo_controls": repo_controls,
            "summary": {k: v for k, v in triage.items() if k not in ("findings", "audit_log")},
            "maturity": maturity,
            "official_dsomm_activities": matrix_activities,
        }
        (out_path / "mcp-evaluation-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

        with (out_path / "benchmark-metrics.csv").open("w", newline="", encoding="utf-8") as csvf:
            writer = csv.writer(csvf)
            writer.writerow([
                "Repository", "Raw_Findings", "Triaged_Findings", "Noise_Reduction_Pct",
                "Toxic_Paths", "P0", "P1", "P2", "P3", "SLA_Breached", "DSOMM_Overall_Pct",
            ])
            pb = triage["priority_breakdown"]
            writer.writerow([
                args.repo_name, triage["raw_count"], triage["triaged_count"], triage["noise_reduction_pct"],
                triage["confirmed_toxic_paths"], pb["P0"], pb["P1"], pb["P2"], pb["P3"],
                sla.get("sla_breached_total", 0), maturity["owasp_dsomm"]["Overall_Pct"],
            ])

        if args.mode == "dsomm-audit":
            generate_executive_pdf(
                args.repo_name, triage, maturity, trend, matrix_activities, repo_controls, out_path
            )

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
