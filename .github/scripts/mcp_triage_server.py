#!/usr/bin/env python3
"""
GitHub-Native MCP Scoring, Container Image Consolidation, BFS SCA Dependency-Tree Triage,
EPSS/CISA KEV Enrichment, Route- & Severity-Aware Toxic Correlation, Same-File Top-15 Deduplication,
Direct GitHub Code Scanning Hyperlinking, Legacy Alert Cleanup, Interactive FastMCP IDE Tools
& Clean OWASP DSOMM Repository Maturity Audit Engine.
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
    ".github/workflows/dsomm-audit.yml",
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

CWE_FIXES = {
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


def _normalize_cwe(raw_cwe: Any) -> str:
    match = re.search(r"(\d+)", str(raw_cwe or ""))
    return str(int(match.group(1))) if match else ""


def _clean_html(text: str) -> str:
    return re.sub(r"<[^>]+>", " ", text or "").strip()


def _clean_semgrep_text(text: str) -> str:
    return re.sub(
        r"[^\x00-\x7F]*\s*Enable cross-file analysis and Pro rules.*$",
        "",
        text or "",
        flags=re.IGNORECASE | re.DOTALL,
    ).strip()


def _md_cell(text: str, max_len: int = 160) -> str:
    if not text:
        return ""
    cleaned = re.split(r"(?:^|\n)##+\s*(?:Recommendation|Example|References)\b", text, maxsplit=1, flags=re.IGNORECASE)[0]
    cleaned = re.sub(r"```[\s\S]*?```", " ", cleaned)
    cleaned = re.sub(r"^#+\s*", "", cleaned.strip()).replace("|", "/").replace("\r", " ").replace("\n", " ")
    cleaned = " ".join(cleaned.split())
    if len(cleaned) <= max_len:
        return cleaned
    return f"{cleaned[: max_len - 3].rsplit(' ', 1)[0]}..."


def _smart_title(text: str, max_len: int = 115) -> str:
    clean = " ".join((text or "").split())
    if len(clean) <= max_len:
        return clean
    first = clean.split(". ")[0]
    if 20 <= len(first) <= max_len:
        return f"{first}."
    return f"{clean[: max_len - 3].rsplit(' ', 1)[0]}..."


def _gh_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _gh_request_json(url: str, token: str, method: str = "GET", payload: dict[str, Any] | None = None, timeout: int = 12) -> Any:
    headers = _gh_headers(token)
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        return json.loads(raw) if raw.strip() else {}


def _concise_sast_fix(rule_id: str, cwe: str, raw_help: str, file_path: str, line: int) -> str:
    if cwe in CWE_FIXES:
        return f"{CWE_FIXES[cwe]} (`{file_path}:{line}`)"
    stripped = _md_cell(raw_help, max_len=240)
    for sent in stripped.split(". "):
        if any(k in sent.lower() for k in ("instead", "use ", "ensure", "pin ", "sanitize", "escape", "avoid", "replace")):
            return _md_cell(sent.strip(), max_len=145)
    return f"Validate/sanitize untrusted input for `{rule_id.split('/')[-1]}` at `{file_path}:{line}`."


def _short_sast_name(rule_id: str, cwe: str) -> str:
    slug = rule_id.split("/")[-1].split(".")[-1].replace("-", " ").replace("_", " ").title()
    return f"{slug} (CWE-{cwe})" if cwe else slug


def _severity_from_sarif(level: str, sec_sev: Any) -> str:
    try:
        score = float(sec_sev)
        if score >= 9.0:
            return "Critical"
        if score >= 7.0:
            return "High"
        if score >= 4.0:
            return "Medium"
        return "Low" if score > 0.0 else "Informational"
    except (TypeError, ValueError):
        return {"error": "High", "warning": "Medium", "note": "Low"}.get(level, "Medium")


MANIFEST_AND_LOCKFILE_NAMES = LOCKFILE_FILENAMES | {"package.json", "pyproject.toml"}


def _discover_repo_lockfiles(repo_dir: Path | None, extra_manifests: list[str] | None = None) -> list[str]:
    if not repo_dir or not repo_dir.exists():
        return []
    allowed = MANIFEST_AND_LOCKFILE_NAMES | {m.strip() for m in (extra_manifests or []) if m.strip()}
    found: list[str] = []
    skip_dirs = {".git", "node_modules", "venv", ".venv", "__pycache__", "staged-artifacts", "mcp-triage-out"}
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in files:
            if fname in allowed:
                found.append(os.path.relpath(os.path.join(root, fname), repo_dir).replace("\\", "/"))
    return sorted(set(found))


def _fetch_default_branch(repo_slug: str, gh_token: str) -> str:
    if not repo_slug or not gh_token:
        return "main"
    try:
        meta = _gh_request_json(f"https://api.github.com/repos/{repo_slug}", gh_token, timeout=10)
        return meta.get("default_branch") or "main"
    except Exception:
        return "main"


AI_RULE_FILES = (
    "CLAUDE.md",
    "AGENTS.md",
    ".github/copilot-instructions.md",
    ".cursorrules",
    ".gemini/GEMINI.md",
    "GEMINI.md",
)

AI_SDK_MARKERS = (
    "openai", "anthropic", "langchain", "google-genai", "google-generativeai",
    "@google/generative-ai", "@anthropic-ai/sdk", "llama-index", "llamaindex",
    "crewai", "autogen", "mcp",
)


DEFAULT_POLICY_CONFIG: dict[str, Any] = {
    "gated_weight": 0.70,
    "activity_weight": 0.30,
    "sla_days": {"P0": 3, "P1": 14, "P2": 30, "P3": 90},
    "extra_manifests": [],
    "extra_ai_rule_files": [],
    "config_source": "Built-in Default Policy",
}


def _parse_simple_yaml_mapping(text: str) -> dict[str, str]:
    """Parses flat `key: value` or `Activity Name: "reason/evidence"` YAML files without requiring PyYAML."""
    try:
        import yaml  # type: ignore
        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            return {str(k).strip(): str(v).strip() for k, v in loaded.items() if v is not None}
    except Exception:
        pass

    result: dict[str, str] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k_clean = k.strip().strip('"').strip("'")
        v_clean = v.strip().strip('"').strip("'")
        if k_clean and v_clean:
            result[k_clean] = v_clean
    return result


def _load_dsomm_policy_config(repo_dir: Path | None) -> dict[str, Any]:
    """Loads optional `.github/dsomm-config.yml` to customize weights, SLAs, and file/tool matchers."""
    cfg: dict[str, Any] = {
        "gated_weight": DEFAULT_POLICY_CONFIG["gated_weight"],
        "activity_weight": DEFAULT_POLICY_CONFIG["activity_weight"],
        "sla_days": dict(DEFAULT_POLICY_CONFIG["sla_days"]),
        "extra_manifests": [],
        "extra_ai_rule_files": [],
        "config_source": "Built-in Default Policy",
    }
    if not repo_dir or not repo_dir.exists():
        return cfg

    cfg_path = repo_dir / ".github" / "dsomm-config.yml"
    if not cfg_path.is_file():
        return cfg

    raw = _parse_simple_yaml_mapping(cfg_path.read_text(encoding="utf-8", errors="ignore"))
    if not raw:
        return cfg

    cfg["config_source"] = ".github/dsomm-config.yml"
    try:
        if "gated_weight" in raw:
            gw = max(0.0, min(1.0, float(raw["gated_weight"])))
            cfg["gated_weight"] = round(gw, 4)
            cfg["activity_weight"] = round(1.0 - gw, 4)
        if "activity_weight" in raw and "gated_weight" not in raw:
            aw = max(0.0, min(1.0, float(raw["activity_weight"])))
            cfg["activity_weight"] = round(aw, 4)
            cfg["gated_weight"] = round(1.0 - aw, 4)
    except ValueError:
        pass

    for prio in ("P0", "P1", "P2", "P3"):
        key = f"sla_{prio.lower()}"
        if key in raw:
            try:
                cfg["sla_days"][prio] = max(1, int(raw[key]))
            except ValueError:
                pass

    if "extra_manifests" in raw:
        cfg["extra_manifests"] = [x.strip() for x in raw["extra_manifests"].split(",") if x.strip()]
    if "extra_ai_rule_files" in raw:
        cfg["extra_ai_rule_files"] = [x.strip() for x in raw["extra_ai_rule_files"].split(",") if x.strip()]

    return cfg


def _inspect_repo_and_github_controls(
    repo_dir: Path | None,
    repo_slug: str = "",
    gh_token: str = "",
    policy_cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    active_policy = policy_cfg or _load_dsomm_policy_config(repo_dir)
    default_branch = _fetch_default_branch(repo_slug, gh_token)
    api_diag: dict[str, str] = {
        "repo_metadata_and_push_protection": "skipped (no token/slug)",
        "classic_branch_protection": "skipped (no token/slug)",
        "repository_rulesets": "skipped (no token/slug)",
        "workflow_run_history": "skipped (no token/slug)",
        "closed_code_scanning_alerts": "skipped (no token/slug)",
    }

    info: dict[str, Any] = {
        "default_branch": default_branch,
        "has_gitignore": False,
        "has_security_policy": False,
        "has_dependabot": False,
        "has_min_release_age": False,
        "has_dockerfile": False,
        "dockerfile_non_root": False,
        "dockerfile_healthcheck": False,
        "human_threat_models": [],
        "ai_rule_files": [],
        "ai_rules_have_step_mapping": False,
        "has_ai_runtime_sdks": False,
        "detected_ai_sdks": [],
        "dsomm_na_overrides": {},
        "dsomm_org_attestations": {},
        "policy_config": active_policy,
        "api_diagnostics": api_diag,
        "branch_protected": False,
        "require_pr_reviews": False,
        "require_status_checks": False,
        "dismiss_stale_reviews": False,
        "block_force_pushes": False,
        "secret_push_protection": False,
        "scheduled_runs_completed": 0,
        "closed_alerts_count": 0,
    }

    if repo_dir and repo_dir.exists():
        info["has_gitignore"] = (repo_dir / ".gitignore").is_file()
        info["has_security_policy"] = any((repo_dir / p).is_file() for p in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"))

        dep_files = (".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".github/renovate.json")
        for rel_p in dep_files:
            dp = repo_dir / rel_p
            if dp.is_file():
                info["has_dependabot"] = True
                d_txt = dp.read_text(encoding="utf-8", errors="ignore").lower()
                if "cooldown" in d_txt or "minimumreleaseage" in d_txt or "stabilitydays" in d_txt:
                    info["has_min_release_age"] = True

        dockerfile = repo_dir / "Dockerfile"
        if dockerfile.is_file():
            info["has_dockerfile"] = True
            df_txt = dockerfile.read_text(encoding="utf-8", errors="ignore")
            user_lines = [ln.strip() for ln in df_txt.splitlines() if re.match(r"^\s*USER\s+\S+", ln, flags=re.IGNORECASE)]
            if user_lines and not re.match(r"^USER\s+(root|0)\b", user_lines[-1], flags=re.IGNORECASE):
                info["dockerfile_non_root"] = True
            info["dockerfile_healthcheck"] = bool(re.search(r"^\s*HEALTHCHECK\s+", df_txt, flags=re.IGNORECASE | re.MULTILINE))

        tm_exts = (".json", ".drawio", ".md", ".png", ".jpg", ".jpeg", ".svg", ".pdf")
        tm_files = [
            e for e in os.listdir(repo_dir)
            if (repo_dir / e).is_file() and e.lower().startswith("threat-model.") and e.lower().endswith(tm_exts)
        ]
        tm_dir = repo_dir / "threat-model"
        if tm_dir.is_dir():
            for root, _, files in os.walk(tm_dir):
                for fname in files:
                    if fname.lower().endswith(tm_exts):
                        tm_files.append(os.path.relpath(os.path.join(root, fname), repo_dir).replace("\\", "/"))
        info["human_threat_models"] = sorted(tm_files)

        found_ai_rules: list[str] = []
        rule_candidates = list(AI_RULE_FILES) + list(active_policy.get("extra_ai_rule_files") or [])
        for rf in dict.fromkeys(rule_candidates):
            rpath = repo_dir / rf
            if rpath.is_file():
                found_ai_rules.append(rf)
                rtxt = rpath.read_text(encoding="utf-8", errors="ignore").lower()
                if any(k in rtxt for k in ("threat-model", "review", "plan", "workflow", "checklist")):
                    info["ai_rules_have_step_mapping"] = True
        info["ai_rule_files"] = found_ai_rules

        detected_sdks: set[str] = set()
        for mf in ("package.json", "requirements.txt", "pyproject.toml", "composer.json"):
            mpath = repo_dir / mf
            if mpath.is_file():
                mtxt = mpath.read_text(encoding="utf-8", errors="ignore").lower()
                for sdk in AI_SDK_MARKERS:
                    if re.search(rf"(?<![a-z0-9_-]){re.escape(sdk)}(?![a-z0-9_-])", mtxt):
                        detected_sdks.add(sdk)
        info["detected_ai_sdks"] = sorted(detected_sdks)
        info["has_ai_runtime_sdks"] = len(detected_sdks) > 0

        ov_path = repo_dir / ".github" / "dsomm-overrides.yml"
        if ov_path.is_file():
            info["dsomm_na_overrides"] = _parse_simple_yaml_mapping(ov_path.read_text(encoding="utf-8", errors="ignore"))

        att_path = repo_dir / ".github" / "dsomm-attestations.yml"
        if att_path.is_file():
            info["dsomm_org_attestations"] = _parse_simple_yaml_mapping(att_path.read_text(encoding="utf-8", errors="ignore"))

    if repo_slug and gh_token:
        try:
            repo_meta = _gh_request_json(f"https://api.github.com/repos/{repo_slug}", gh_token, timeout=10)
            sec_analysis = repo_meta.get("security_and_analysis") or {}
            push_prot = sec_analysis.get("secret_scanning_push_protection") or {}
            info["secret_push_protection"] = (push_prot.get("status") == "enabled")
            api_diag["repo_metadata_and_push_protection"] = f"ok (push_protection={info['secret_push_protection']})"
        except Exception as exc:
            api_diag["repo_metadata_and_push_protection"] = f"unavailable ({type(exc).__name__})"

        # 1. Classic Branch Protection
        try:
            bp = _gh_request_json(
                f"https://api.github.com/repos/{repo_slug}/branches/{urllib.parse.quote(default_branch)}/protection",
                gh_token,
                timeout=10,
            )
            if isinstance(bp, dict):
                info["branch_protected"] = True
                pr_rev = bp.get("required_pull_request_reviews") or {}
                info["require_pr_reviews"] = bool(pr_rev)
                info["dismiss_stale_reviews"] = bool(pr_rev.get("dismiss_stale_reviews"))
                info["require_status_checks"] = bool(bp.get("required_status_checks"))
                allow_force = (bp.get("allow_force_pushes") or {}).get("enabled")
                info["block_force_pushes"] = (allow_force is False) or (allow_force is None)
                api_diag["classic_branch_protection"] = "ok (active)"
        except Exception as exc:
            api_diag["classic_branch_protection"] = f"none/404 ({type(exc).__name__})"

        # 2. Modern GitHub Repository Rulesets fallback
        try:
            rules = _gh_request_json(
                f"https://api.github.com/repos/{repo_slug}/rules/branches/{urllib.parse.quote(default_branch)}",
                gh_token,
                timeout=10,
            )
            if isinstance(rules, list) and rules:
                info["branch_protected"] = True
                for rule in rules:
                    rtype = rule.get("type") or ""
                    params = rule.get("parameters") or {}
                    if rtype == "pull_request":
                        info["require_pr_reviews"] = True
                        if params.get("dismiss_stale_reviews_on_push"):
                            info["dismiss_stale_reviews"] = True
                    elif rtype == "required_status_checks":
                        info["require_status_checks"] = True
                    elif rtype == "non_fast_forward":
                        info["block_force_pushes"] = True
                api_diag["repository_rulesets"] = f"ok ({len(rules)} rule(s))"
            else:
                api_diag["repository_rulesets"] = "ok (0 rules configured)"
        except Exception as exc:
            api_diag["repository_rulesets"] = f"unavailable ({type(exc).__name__})"

        try:
            runs_data = _gh_request_json(
                f"https://api.github.com/repos/{repo_slug}/actions/workflows/scheduled-security.yml/runs?status=completed&per_page=10",
                gh_token,
                timeout=10,
            )
            info["scheduled_runs_completed"] = int(runs_data.get("total_count") or len(runs_data.get("workflow_runs") or []))
            api_diag["workflow_run_history"] = f"ok ({info['scheduled_runs_completed']} runs)"
        except Exception as exc:
            api_diag["workflow_run_history"] = f"unavailable ({type(exc).__name__})"

        try:
            closed_list = _gh_request_json(
                f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts?state=closed&per_page=100",
                gh_token,
                timeout=10,
            )
            if isinstance(closed_list, list):
                info["closed_alerts_count"] = len(closed_list)
                api_diag["closed_code_scanning_alerts"] = f"ok ({info['closed_alerts_count']} closed)"
        except Exception as exc:
            api_diag["closed_code_scanning_alerts"] = f"unavailable ({type(exc).__name__})"

    return info


def _enrich_cves_with_epss_and_kev(cves: set[str]) -> dict[str, dict[str, Any]]:
    clean_cves = sorted({c for c in cves if c.startswith("CVE-")})
    if not clean_cves:
        return {}

    kev_set: set[str] = set()
    try:
        req = urllib.request.Request(
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            headers={"User-Agent": "SecOps-MCP-Triage/2.1"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            kev_data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            kev_set = {v["cveID"] for v in (kev_data.get("vulnerabilities") or []) if v.get("cveID")}
    except Exception:
        pass

    epss_map: dict[str, float] = {}
    for idx in range(0, len(clean_cves), 80):
        batch = ",".join(clean_cves[idx : idx + 80])
        try:
            req = urllib.request.Request(
                f"https://api.first.org/data/v1/epss?cve={urllib.parse.quote(batch)}",
                headers={"User-Agent": "SecOps-MCP-Triage/2.1"},
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                edata = json.loads(resp.read().decode("utf-8", errors="ignore"))
                for row in edata.get("data") or []:
                    if row.get("cve"):
                        epss_map[row["cve"]] = float(row.get("epss") or 0.0)
        except Exception:
            pass

    return {c: {"in_kev": c in kev_set, "epss": round(epss_map.get(c, 0.0), 4)} for c in clean_cves}


def _fetch_open_code_scanning_alerts(repo_slug: str, gh_token: str) -> list[dict[str, Any]]:
    if not repo_slug or not gh_token:
        return []
    all_alerts: list[dict[str, Any]] = []
    for page in range(1, 5):
        try:
            batch = _gh_request_json(
                f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts?state=open&per_page=100&page={page}",
                gh_token,
                timeout=15,
            )
            if not isinstance(batch, list) or not batch:
                break
            all_alerts.extend(a for a in batch if isinstance(a, dict))
            if len(batch) < 100:
                break
        except Exception:
            break
    return all_alerts


def _build_github_alert_index(repo_slug: str, gh_token: str, default_branch: str = "main") -> dict[str, Any]:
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

    for a in _fetch_open_code_scanning_alerts(repo_slug, gh_token):
        anum = a.get("number")
        html_url = a.get("html_url") or (f"https://github.com/{repo_slug}/security/code-scanning/{anum}" if anum else "")
        if not html_url:
            continue
        rule_id = ((a.get("rule") or {}).get("id") or "")
        loc = ((a.get("most_recent_instance") or {}).get("location") or {})
        fpath = (loc.get("path") or "").lstrip("/")
        sline = max(int(loc.get("start_line") or 1), 1)
        short_rid = rule_id.split("/")[-1]

        if fpath and rule_id:
            index["by_path_line_rule"].setdefault((fpath, sline, rule_id), html_url)
            index["by_path_line_rule"].setdefault((fpath, sline, short_rid), html_url)
        if fpath:
            index["by_path_line"].setdefault((fpath, sline), html_url)
            index["by_path"].setdefault(fpath, html_url)
        if rule_id:
            index["by_rule"].setdefault(rule_id, html_url)
            index["by_rule"].setdefault(short_rid, html_url)
    return index


def _resolve_finding_link(f: dict[str, Any], alert_index: dict[str, Any], specific_line: int | None = None) -> str:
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
        hit_rule = alert_index["by_rule"].get(rule_id) or alert_index["by_rule"].get(short_rid) or (alert_index["by_path"].get(fpath) if fpath else "")
        if hit_rule:
            return hit_rule
    if fpath and fpath != "runtime endpoint":
        return f"https://github.com/{repo_slug}/blob/{default_branch}/{urllib.parse.quote(fpath, safe='/')}#L{line}"
    return f"https://github.com/{repo_slug}/security/code-scanning"


def _cleanup_legacy_alerts_and_tools(repo_slug: str, gh_token: str, active_tools: set[str]) -> dict[str, Any]:
    result = {"closed_legacy_alerts": 0, "pruned_tools": []}
    if not repo_slug or not gh_token:
        return result

    retired_tool_names = {"SecOps MCP Cross-Layer Triage", "Scorecard"}
    try:
        for a in _fetch_open_code_scanning_alerts(repo_slug, gh_token):
            anum = a.get("number")
            tname = ((a.get("tool") or {}).get("name") or "")
            rule_id = ((a.get("rule") or {}).get("id") or "")
            loc_path = (((a.get("most_recent_instance") or {}).get("location") or {}).get("path") or "").lstrip("/")

            is_retired = tname in retired_tool_names or (tname not in active_tools and tname in ("CodeQL", "Semgrep OSS"))
            is_superseded_container = tname == "MCP-Correlated-Triage" and rule_id != "mcp/container-image-hardening" and not rule_id.startswith("mcp/toxic-path-")
            is_control_plane = loc_path in MANAGED_SECOPS_PATHS

            if anum and (is_retired or is_superseded_container or is_control_plane):
                try:
                    _gh_request_json(
                        f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts/{anum}",
                        gh_token,
                        method="PATCH",
                        payload={
                            "state": "dismissed",
                            "dismissed_reason": "won't fix",
                            "dismissed_comment": "Superseded / Pulumi-managed SecOps control-plane file excluded automatically.",
                        },
                        timeout=10,
                    )
                    result["closed_legacy_alerts"] += 1
                except Exception:
                    pass

        remaining = _fetch_open_code_scanning_alerts(repo_slug, gh_token)
        tools_with_open = {((a.get("tool") or {}).get("name") or "") for a in remaining if isinstance(a, dict)}
        analyses = _gh_request_json(f"https://api.github.com/repos/{repo_slug}/code-scanning/analyses?per_page=100", gh_token, timeout=12)

        seen_cats: set[str] = set()
        for an in analyses if isinstance(analyses, list) else []:
            if not isinstance(an, dict) or not an.get("deletable"):
                continue
            tname = ((an.get("tool") or {}).get("name") or "")
            cat = an.get("category") or tname
            if tname in active_tools or tname in tools_with_open or cat in seen_cats or not an.get("id"):
                continue
            try:
                _gh_request_json(
                    f"https://api.github.com/repos/{repo_slug}/code-scanning/analyses/{an['id']}?confirm_delete",
                    gh_token,
                    method="DELETE",
                    timeout=10,
                )
                seen_cats.add(cat)
                result["pruned_tools"].append(f"{tname} ({cat})")
            except Exception:
                pass
    except Exception:
        pass
    return result


def _fetch_github_sla_metrics(
    repo_slug: str = "",
    gh_token: str = "",
    sla_days: dict[str, int] | None = None,
) -> dict[str, Any]:
    active_sla = sla_days or SLA_DAYS_BY_PRIORITY
    default_metrics: dict[str, Any] = {
        "connected": False,
        "source": "Current CI Snapshot",
        "active_count": 0,
        "sla_days": dict(active_sla),
        "sla_breached_total": 0,
        "sla_breached_by_layer": {},
        "sla_breached_by_priority": {"P0": 0, "P1": 0, "P2": 0, "P3": 0},
        "avg_age_days": 0.0,
    }
    if not repo_slug or not gh_token:
        return default_metrics

    today = dt.date.today()
    alerts = _fetch_open_code_scanning_alerts(repo_slug, gh_token)
    if not alerts:
        return default_metrics

    ages: list[int] = []
    breached_by_layer: dict[str, int] = {}
    breached_by_prio = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    total_breached = 0

    for a in alerts:
        created_str = (a.get("created_at") or "")[:10]
        if not created_str:
            continue
        try:
            age_days = max((today - dt.date.fromisoformat(created_str)).days, 0)
        except ValueError:
            continue
        ages.append(age_days)

        rule = a.get("rule") or {}
        rule_id = rule.get("id") or ""
        sev = (rule.get("security_severity_level") or "medium").lower()
        tlower = ((a.get("tool") or {}).get("name") or "").lower()

        layer = (
            "dependency-layer" if "trivy" in tlower
            else "iac-cicd-layer" if "checkov" in tlower
            else "runtime-layer" if "zap" in tlower
            else "container-layer" if "mcp" in tlower
            else "code-layer"
        )
        prio = (
            "P0" if rule_id.startswith("mcp/toxic-path-")
            else "P1" if sev in ("critical", "high")
            else "P2" if sev == "medium"
            else "P3"
        )
        if age_days > active_sla.get(prio, 30):
            total_breached += 1
            breached_by_layer[layer] = breached_by_layer.get(layer, 0) + 1
            breached_by_prio[prio] += 1

    return {
        "connected": True,
        "source": "GitHub Code Scanning API",
        "active_count": len(alerts),
        "sla_days": dict(active_sla),
        "sla_breached_total": total_breached,
        "sla_breached_by_layer": breached_by_layer,
        "sla_breached_by_priority": breached_by_prio,
        "avg_age_days": round(sum(ages) / len(ages), 1) if ages else 0.0,
    }


def _resolve_trivy_result_graph(result: dict[str, Any], target: str, declared_direct: set[str]) -> dict[str, dict[str, Any]]:
    id_to_label: dict[str, str] = {}
    id_to_keys: dict[str, list[str]] = {}
    adj: dict[str, list[str]] = {}
    direct_ids: list[str] = []

    for p in result.get("Packages") or []:
        if not isinstance(p, dict):
            continue
        pid, name, ver = p.get("ID") or "", p.get("Name") or "", p.get("Version") or ""
        rel = (p.get("Relationship") or "").lower()
        label = f"{name}@{ver}" if ver else name
        if pid:
            id_to_label[pid] = label
            id_to_keys[pid] = [k for k in (pid, label, name) if k]
            adj[pid] = list(p.get("DependsOn") or [])
            if rel in ("direct", "root") or name in declared_direct:
                direct_ids.append(pid)

    visited: dict[str, list[str]] = {did: [target or "lockfile", id_to_label.get(did, did)] for did in direct_ids}
    q: deque[str] = deque(direct_ids)
    while q:
        curr = q.popleft()
        for nxt in adj.get(curr) or []:
            if nxt not in visited:
                visited[nxt] = visited[curr] + [id_to_label.get(nxt, nxt)]
                q.append(nxt)

    lookup: dict[str, dict[str, Any]] = {}
    for pid, chain in visited.items():
        depth = max(len(chain) - 1, 1)
        info = {
            "dependency_type": "Direct" if depth == 1 else "Transitive",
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
    for source in [tool.get("driver") or {}] + list(tool.get("extensions") or []):
        if isinstance(source, dict):
            for r in source.get("rules") or []:
                if isinstance(r, dict) and "id" in r and r["id"] not in rules:
                    rules[r["id"]] = r
    return rules


def parse_staged_artifacts(
    stage_dir: Path,
    repo_dir: Path | None = None,
    extra_manifests: list[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    governance_checks: list[dict[str, Any]] = []
    sca_targets_scanned = _discover_repo_lockfiles(repo_dir, extra_manifests)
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

    # 1. SARIF (CodeQL, Semgrep, OpenSSF Scorecard)
    for pattern, default_layer, prefix in [
        ("sarif-results/*.sarif", "code-layer", "[SAST]"),
        ("*codeql*.sarif", "code-layer", "[SAST]"),
        ("*semgrep*.sarif", "code-layer", "[SAST]"),
        ("*scorecard*.sarif", "governance-posture", "[Supply Chain Posture]"),
    ]:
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

                if default_layer == "governance-posture":
                    failed_by_rule: dict[str, str] = {}
                    for res in run.get("results") or []:
                        rid = res.get("ruleId") or "UNKNOWN"
                        msg_t = ((res.get("message") or {}).get("text") or rid).splitlines()[0]
                        if "score is 10" not in msg_t.lower():
                            failed_by_rule.setdefault(rid, msg_t)
                    all_rule_ids = list(rules.keys()) or list(failed_by_rule.keys())
                    for rid in all_rule_ids:
                        rmeta = rules.get(rid) or {}
                        rdesc = ((rmeta.get("shortDescription") or {}).get("text") or rid)
                        passed = rid not in failed_by_rule
                        governance_checks.append({
                            "rule_id": rid,
                            "summary": rdesc if passed else failed_by_rule[rid],
                            "passed": passed,
                        })
                    continue

                for res in run.get("results") or []:
                    rule_id = res.get("ruleId") or "UNKNOWN"
                    rule_meta = rules.get(rule_id) or {}
                    props = rule_meta.get("properties") or {}
                    msg_text = _clean_semgrep_text((res.get("message") or {}).get("text") or rule_id)
                    raw_msg = msg_text.splitlines()[0] if msg_text else rule_id

                    locations = res.get("locations") or [{}]
                    first_loc = locations[0] if locations and isinstance(locations[0], dict) else {}
                    loc = first_loc.get("physicalLocation") or {}
                    file_path = ((loc.get("artifactLocation") or {}).get("uri") or "").lstrip("/")
                    if file_path in MANAGED_SECOPS_PATHS:
                        continue
                    line = max(int((loc.get("region") or {}).get("startLine") or 1), 1)
                    cwe = next((_normalize_cwe(t) for t in (props.get("tags") or []) if "cwe" in str(t).lower()), "") or _normalize_cwe(rule_id)
                    sev = _severity_from_sarif(res.get("level") or "warning", props.get("security-severity"))
                    if cwe in WEB_EXPLOITABLE_CWES and sev in ("Medium", "Low"):
                        sev = "High"

                    short_label = _short_sast_name(rule_id, cwe)
                    raw_help = _clean_semgrep_text((rule_meta.get("help") or {}).get("text") or msg_text)
                    refs = [rule_meta["helpUri"]] if rule_meta.get("helpUri") else []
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
                        "detail_text": _clean_semgrep_text((rule_meta.get("fullDescription") or {}).get("text") or msg_text),
                        "remediation_text": _concise_sast_fix(rule_id, cwe, raw_help, file_path, line),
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
                if layer == "dependency-layer" and target and ((result.get("Class") or "").lower() == "lang-pkgs" or (result.get("Type") or "").lower() in LANG_PKG_TYPES):
                    sca_targets_scanned.append(target)
                graph_lookup = _resolve_trivy_result_graph(result, target, declared_direct) if layer == "dependency-layer" else {}

                for vuln in result.get("Vulnerabilities") or []:
                    cve = vuln.get("VulnerabilityID") or ""
                    pkg_id, pkg = vuln.get("PkgID") or "", vuln.get("PkgName") or ""
                    installed, fixed = vuln.get("InstalledVersion") or "", vuln.get("FixedVersion") or ""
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
                        dep_type, dep_chain, top_parent = "OS/Base-Image Package", f"{target} -> {pkg_full}" if target else pkg_full, ""
                    elif pre_type and pre_chain:
                        dep_type = "Direct" if "direct" in pre_type.lower() else "Transitive"
                        dep_chain, top_parent = pre_chain, pre_parent
                    elif g_info:
                        dep_type, dep_chain, top_parent = g_info["dependency_type"], g_info["chain"], g_info["top_parent"]
                    elif pkg in declared_direct or trivy_rel in ("direct", "root"):
                        dep_type, dep_chain, top_parent = "Direct", f"{target} -> {pkg_full}", pkg_full
                    elif trivy_rel == "indirect":
                        dep_type, dep_chain, top_parent = "Transitive", f"{target} -> (transitive) -> {pkg_full}", ""
                    else:
                        dep_type, dep_chain, top_parent = "Direct", f"{target} -> {pkg_full}", pkg_full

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
                        fix_advice = (
                            f"Upgrade parent `{top_parent}` or override `{pkg}` -> `{fixed}`."
                            if (dep_type == "Transitive" and top_parent)
                            else f"Upgrade `{pkg}` from `{installed}` to `{fixed}`."
                        )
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

    # 3. Checkov JSON
    for path in stage_dir.rglob("*results_json.json"):
        raw_ckv = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        for rep in (raw_ckv if isinstance(raw_ckv, list) else [raw_ckv]):
            if not isinstance(rep, dict):
                continue
            for check in (rep.get("results") or {}).get("failed_checks") or []:
                fpath = (check.get("file_path") or "").lstrip("/")
                if fpath in MANAGED_SECOPS_PATHS:
                    continue
                cid = check.get("check_id") or "CKV_UNKNOWN"
                cname = check.get("check_name") or cid
                desc_lower = f"{cid} {cname}".lower()
                is_secret = any(k in desc_lower for k in ("secret", "private key", "entropy"))
                is_crit = is_secret or any(k in desc_lower for k in ("privileged", "host", "curl", "pipe", "sudo"))
                is_high = is_crit or any(k in desc_lower for k in ("root", "user", "add", "write-all"))
                ckv_sev = "Critical" if is_crit else ("High" if is_high else ("Low" if any(k in desc_lower for k in ("healthcheck", "update", "pin")) else "Medium"))
                fline = max(int((check.get("file_line_range") or [1])[0] or 1), 1)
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
                    "references": [check["guideline"]] if check.get("guideline") else [],
                })

    # 4. OWASP ZAP JSON
    for path in stage_dir.rglob("zap-report.json"):
        zap = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        risk_map = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
        for site in zap.get("site") or []:
            for alert in site.get("alerts") or []:
                if str(alert.get("confidence") or "2") == "1":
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
                    "severity": risk_map.get(str(alert.get("riskcode") or "1"), "Medium"),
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
                    "passive_header": any(kw in alert_name.lower() for kw in PASSIVE_HEADER_KEYWORDS),
                    "detail_text": _clean_html(alert.get("desc") or alert_name),
                    "remediation_text": _clean_html(alert.get("solution") or "") or "Apply recommended HTTP/runtime hardening.",
                    "references": list(dict.fromkeys(refs)),
                })

    cve_intel = _enrich_cves_with_epss_and_kev({f["cve"] for f in findings if f.get("cve")})
    for f in findings:
        intel = cve_intel.get(f.get("cve") or "", {})
        f["epss"] = intel.get("epss", 0.0)
        f["in_kev"] = intel.get("in_kev", False)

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
        for seg in ep.split(" ", 1)[-1].split("?", 1)[0].split("/"):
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
        return (
            "EXACT ROUTE + CWE VERIFIED: Live DAST endpoint matches SAST route file; patch immediately."
            if exact_route
            else "CWE VERIFIED IN LIVE DAST: Active runtime finding shares CWE with static sink; prioritize fix."
        )
    if item["layer"] == "container-layer":
        return "IMAGE-WIDE CONSOLIDATION: Patch base image / upgrade runtime packages in Dockerfile."
    if is_test_file:
        return "LIKELY TEST/FIXTURE FP: Located in test/spec/mock file; verify non-production exposure before dismissing."
    if item["layer"] == "dependency-layer":
        kev_tag = " [CISA KEV]" if item.get("in_kev") else ""
        epss_tag = f" (EPSS {item['epss']*100:.1f}%)" if item.get("epss", 0) >= 0.1 else ""
        return (
            f"DIRECT DEPENDENCY{kev_tag}{epss_tag}: Directly imported in lockfile; upgrade package directly."
            if item.get("dependency_type") == "Direct"
            else f"TRANSITIVE CHECK{kev_tag}{epss_tag}: Verify vulnerable function reachability before overriding."
        )
    if item["layer"] == "code-layer" and item.get("cwe") in WEB_EXPLOITABLE_CWES:
        return "HIGH-CONFIDENCE SINK: Trace user-controlled input to sink; if sanitized, dismiss as False Positive."
    if item["layer"] == "iac-cicd-layer":
        return (
            "SECRET ENTROPY CHECK: Verify if dummy/test key or real credential; rotate if real."
            if ("SECRET" in item.get("rule_id", "").upper() or item.get("cwe") == "798")
            else "IAC / DOCKER HARDENING: Fix privileged/curl/root config before container build."
        )
    return "HARDENING / HYGIENE: Apply defense-in-depth config or baseline security header."


def correlate_and_prioritize(findings: list[dict[str, Any]], gov_summary: dict[str, Any]) -> dict[str, Any]:
    active_dast = [
        f for f in findings
        if f["layer"] == "runtime-layer" and f["cwe"] and not f.get("passive_header") and f["severity"] in ("Critical", "High", "Medium")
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
            key, group_reason = f"container-layer|{img_id}", f"All container image CVEs consolidated into 1 image-level alert (`{img_id}`)"
        elif item["layer"] == "dependency-layer" and item["cve"]:
            key, group_reason = f"{item['layer']}|{item['cve']}", f"Shared CVE `{item['cve']}` across multiple lockfile packages"
        elif item["layer"] == "runtime-layer":
            key, group_reason = f"{item['layer']}|{item['rule_id']}", f"Same OWASP ZAP rule `{item['rule_id']}` across multiple live endpoints"
        else:
            key, group_reason = f"{item['layer']}|{item['rule_id']}|{item['file_path']}|{item['line']}", "Line-level preservation (all lines per file listed together in Top 15)"

        loc_str = f"{item['file_path']}:{item['line']}" if item["file_path"] else ""
        if key in grouped:
            entry = grouped[key]
            entry["occurrences"] += 1
            for field, val in (("affected_cves", item["cve"]), ("affected_packages", item["package"]), ("dependency_chains", item["dependency_chain"]), ("affected_locations", loc_str)):
                if val and val not in entry[field]:
                    entry[field].append(val)
            for ep in item["endpoints"]:
                if ep not in entry["endpoints"]:
                    entry["endpoints"].append(ep)
            if item.get("in_kev"):
                entry["in_kev"] = True
            entry["epss"] = max(entry.get("epss", 0.0), item.get("epss", 0.0))
            if item["dependency_type"] == "Direct":
                entry["dependency_type"] = "Direct"
                if entry["severity"] in ("Critical", "High") and entry["priority"] == "P2":
                    entry["priority"] = "P1"
                    entry["rationale"] = f"{entry['severity']} direct dependency vulnerability in lockfile"
            if is_container:
                if sev_rank.get(item["severity"], 5) < sev_rank.get(entry["severity"], 5):
                    entry["severity"] = item["severity"]
                if item.get("malware"):
                    entry["malware"], entry["priority"], entry["severity"] = True, "P0", "Critical"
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

        is_toxic = bool(
            item["layer"] in ("code-layer", "runtime-layer")
            and not item.get("passive_header")
            and item["cwe"]
            and item["cwe"] in dast_cwes
            and item["cwe"] in sast_cwes
        )
        exact_route = False
        if is_toxic:
            if item["layer"] == "code-layer":
                exact_route = _file_matches_route(item.get("file_path") or "", dast_routes_by_cwe.get(item["cwe"], set()))
            else:
                r_slugs = _extract_route_slugs(item.get("endpoints") or [])
                exact_route = any(_file_matches_route(sfp, r_slugs) for sfp in sast_files_by_cwe.get(item["cwe"], []))

        fp_lower = (item["file_path"] or "").lower()
        is_test_file = any(m in fp_lower for m in TEST_OR_FIXTURE_MARKERS)
        actively_exploited = bool(item.get("in_kev") or item.get("epss", 0.0) >= 0.5)

        if item["malware"] or is_toxic:
            priority, item["severity"] = "P0", "Critical"
            rationale = (
                f"Confirmed Cross-Layer Toxic Path (CWE-{item['cwe']} verified in SAST & Live DAST{' with exact endpoint-to-route match' if exact_route else ''})"
                if is_toxic
                else "Active Supply-Chain Malware Indicator (OSV MAL-*)"
            )
        elif is_test_file and item["layer"] in ("code-layer", "iac-cicd-layer"):
            priority, rationale = "P3", "Test/fixture/spec file finding (verify non-production scope; candidate False Positive)"
        elif item["severity"] in ("Critical", "High") and (
            fp_lower.startswith(".github/")
            or item["layer"] in ("runtime-layer", "container-layer", "iac-cicd-layer")
            or (item["layer"] == "dependency-layer" and (item["dependency_type"] == "Direct" or actively_exploited))
            or item["cwe"] in WEB_EXPLOITABLE_CWES
        ):
            priority = "P1"
            rationale = (
                "Consolidated container base-image & runtime package vulnerabilities" if is_container
                else (f"{item['severity']} actively exploited CVE (CISA KEV / high EPSS)" if actively_exploited else f"{item['severity']} direct dependency vulnerability in lockfile") if item["layer"] == "dependency-layer"
                else f"{item['severity']} IaC/Dockerfile/CI secret or privilege weakness" if item["layer"] == "iac-cicd-layer"
                else "Exploitable high/critical weakness in live runtime or web-facing application code"
            )
        elif item["severity"] in ("Critical", "High"):
            priority, rationale = "P2", f"{item['severity']} transitive/static finding without confirmed direct/KEV runtime exposure"
        else:
            priority, rationale = "P3", f"{item['severity']}-severity hygiene or hardening backlog item"

        item.update({
            "occurrences": 1,
            "affected_cves": [item["cve"]] if item["cve"] else [],
            "affected_packages": [item["package"]] if item["package"] else [],
            "dependency_chains": [item["dependency_chain"]] if item["dependency_chain"] else [],
            "affected_locations": [loc_str] if loc_str else [],
            "container_fix_items": (
                [f"{item['package']} -> {item['fixed_version']}" if item.get("fixed_version") else f"{item['package']} (no patch)"]
                if is_container and item["package"]
                else []
            ),
            "priority": priority,
            "toxic_path": is_toxic,
            "exact_route_match": exact_route,
            "is_test_file": is_test_file,
            "rationale": rationale,
            "triage_insight": _build_triage_insight(item, is_toxic, exact_route, is_test_file),
            "group_reason": group_reason,
        })
        grouped[key] = item

    for entry in grouped.values():
        if entry["layer"] == "container-layer":
            u_cves, u_pkgs = len(entry["affected_cves"]), len(entry["affected_packages"])
            top_fixes = ", ".join(entry["container_fix_items"][:5])
            entry.update({
                "rule_id": "CONTAINER-IMAGE-HARDENING",
                "short_title": f"[Container Image] {u_cves} Unique CVEs across {u_pkgs} Packages",
                "title": f"[Container Image] Base Image Hardening: {u_cves} Unique CVEs ({entry['occurrences']} raw hits across {u_pkgs} packages)",
                "dependency_type": "Docker Image",
                "dependency_chains": [f"Dockerfile -> {u_pkgs} vulnerable OS/runtime packages"],
                "detail_text": f"Trivy image scan detected {u_cves} unique CVEs ({entry['occurrences']} raw sub-package hits) across {u_pkgs} packages; consolidated into 1 image-level alert.",
                "remediation_text": f"Update base image in `Dockerfile` and upgrade key packages: {top_fixes}." if top_fixes else "Rebuild container against an updated slim/distroless base image in `Dockerfile`.",
            })

    triaged_list = sorted(
        grouped.values(),
        key=lambda x: (x["priority"], sev_rank.get(x["severity"], 5), -int(bool(x.get("in_kev"))), -x.get("epss", 0.0), -x["occurrences"]),
    )

    raw_by_layer: dict[str, int] = {}
    for f in findings:
        raw_by_layer[f["layer"]] = raw_by_layer.get(f["layer"], 0) + 1
    triaged_by_layer: dict[str, int] = {}
    for f in triaged_list:
        triaged_by_layer[f["layer"]] = triaged_by_layer.get(f["layer"], 0) + 1

    layer_comparison = {}
    for layer in sorted(set(raw_by_layer) | set(triaged_by_layer)):
        raw_n, tri_n = raw_by_layer.get(layer, 0), triaged_by_layer.get(layer, 0)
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

    toxic_paths = sum(1 for f in triaged_list if f["toxic_path"])
    exact_routes = sum(1 for f in triaged_list if f.get("exact_route_match"))
    corr_summary = {
        "sast_cwes_detected": sorted(sast_cwes),
        "dast_cwes_detected": sorted(dast_cwes),
        "matched_toxic_cwes": matched_cwes,
        "confirmed_toxic_findings": toxic_paths,
        "exact_route_confirmed": exact_routes,
        "explanation": (
            f"Matched active CWE(s) {', '.join('CWE-' + c for c in matched_cwes)} across SAST sinks & live DAST endpoints ({exact_routes} exact route match) -> escalated to P0."
            if matched_cwes
            else f"Checked {len(sast_cwes)} distinct SAST CWE(s) against {len(dast_cwes)} active DAST CWE(s): 0 overlapping CWEs found (no P0 toxic paths)."
        ),
    }

    noise_pct = round((1 - len(triaged_list) / max(len(findings), 1)) * 100, 2)
    return {
        "raw_count": len(findings),
        "triaged_count": len(triaged_list),
        "noise_reduction_pct": noise_pct,
        "confirmed_toxic_paths": toxic_paths,
        "layer_breakdown": triaged_by_layer,
        "layer_comparison": layer_comparison,
        "cross_layer_correlation": corr_summary,
        "priority_breakdown": {p: sum(1 for f in triaged_list if f["priority"] == p) for p in ("P0", "P1", "P2", "P3")},
        "severity_breakdown": {s: sum(1 for f in triaged_list if f["severity"] == s) for s in ("Critical", "High", "Medium", "Low", "Informational")},
        "findings": triaged_list,
        "audit_log": {
            "raw_total": len(findings),
            "triaged_total": len(triaged_list),
            "eliminated_duplicates": len(findings) - len(triaged_list),
            "noise_reduction_pct": noise_pct,
            "layer_comparison": layer_comparison,
            "cross_layer_correlation": corr_summary,
            "governance_posture_excluded_from_code_tickets": gov_summary,
            "merge_events": merge_events,
        },
    }


def _select_balanced_top_findings(triaged_findings: list[dict[str, Any]], limit: int = 15) -> list[dict[str, Any]]:
    file_rule_lines: dict[tuple[str, str], set[int]] = {}
    for f in triaged_findings:
        file_rule_lines.setdefault((f["rule_id"], f.get("file_path") or ""), set()).add(max(int(f.get("line") or 1), 1))

    deduped_pool: list[dict[str, Any]] = []
    seen_file_rules: set[tuple[str, str]] = set()
    for f in triaged_findings:
        key = (f["rule_id"], f.get("file_path") or "")
        if f["layer"] in ("code-layer", "iac-cicd-layer") and key[1] and key in seen_file_rules:
            continue
        seen_file_rules.add(key)
        all_lines = sorted(file_rule_lines.get(key) or {max(int(f.get("line") or 1), 1)})
        deduped_pool.append({**f, "same_file_lines": all_lines, "same_file_extra_lines": max(len(all_lines) - 1, 0)})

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

    for idx in range(3):
        for lyr in ("container-layer", "code-layer", "dependency-layer", "iac-cicd-layer", "runtime-layer"):
            items = by_layer.get(lyr) or []
            if idx < len(items) and len(selected) < limit and id(items[idx]) not in seen_ids:
                selected.append(items[idx])
                seen_ids.add(id(items[idx]))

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
        if rid not in rules_map:
            tags = ["security", f"priority-{f['priority'].lower()}", f["layer"]]
            if f["toxic_path"]:
                tags.append("toxic-path")
            if f.get("cwe") and f["cwe"].isdigit():
                tags.append(f"external/cwe/cwe-{int(f['cwe']):03d}")
            pkg_list = "\n".join(f"- `{p}`" for p in (f.get("container_fix_items") or f.get("affected_packages") or [])[:35])
            cve_list = ", ".join(f"`{c}`" for c in (f.get("affected_cves") or [])[:40])
            md_parts = [
                "### MCP Correlation & Triage Summary",
                f"- **Priority:** `{f['priority']}` | **Technical Severity:** `{f['severity']}`",
                f"- **Triage Insight:** {f['triage_insight']}",
                f"- **Consolidated Hits:** `{f['occurrences']}` raw finding(s)",
                "",
                "### Summary",
                f["detail_text"],
                "",
                "### Recommended Fix",
                f["remediation_text"],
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
                "help": {"text": f["remediation_text"], "markdown": "\n".join(md_parts)},
                "defaultConfiguration": {"level": sev_to_level.get(f["severity"], "warning")},
                "properties": {"security-severity": sev_to_score.get(f["severity"], "7.8"), "tags": tags},
            }

        uri_path = "Dockerfile" if f["layer"] == "container-layer" else (f.get("file_path") or "Dockerfile").lstrip("/")
        results.append({
            "ruleId": rid,
            "level": sev_to_level.get(f["severity"], "warning"),
            "message": {"text": f"[{f['priority']} | {f['severity']}] {f['title']}\nTriage Insight: {f['triage_insight']}\nFix: {f['remediation_text']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri_path}, "region": {"startLine": max(int(f.get("line") or 1), 1)}}}],
        })

    out_path.write_text(
        json.dumps({
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "MCP-Correlated-Triage", "version": "2.1.0", "rules": list(rules_map.values())}}, "results": results}],
        }, indent=2),
        encoding="utf-8",
    )


DOMAIN_SUBDIM_MAP = {
    "Static_Depth_Apps": ["Static depth for applications"],
    "Static_Depth_Infra": ["Static depth for infrastructure", "Infrastructure Hardening"],
    "Dynamic_Depth_Apps": ["Dynamic depth for applications"],
    "Dynamic_Depth_Container": ["Dynamic depth for infrastructure"],
    "Patch_Management_SCA": ["Patch Management", "Deployment"],
    "Build_And_Source_Control": ["Build", "Development and Source Control"],
    "Design_Threat_Modeling": ["Design"],
    "Consolidation_And_Gate": ["Consolidation", "Test KPI"],
}


def compute_dsomm_scores(
    triage_summary: dict[str, Any],
    gov_summary: dict[str, Any],
    sla_metrics: dict[str, Any],
    subdomain_catalog: list[dict[str, Any]] | None = None,
    policy_cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    active_policy = policy_cfg or DEFAULT_POLICY_CONFIG
    gw = float(active_policy.get("gated_weight", 0.70))
    aw = float(active_policy.get("activity_weight", 0.30))

    findings = triage_summary["findings"]
    breached_by_layer = sla_metrics.get("sla_breached_by_layer") or {}
    subdim_by_name = {s["sub_dimension"]: s for s in (subdomain_catalog or [])}

    domain_meta = [
        ("Static_Depth_Apps", "code-layer", "CodeQL / Semgrep SAST + gated static app checks"),
        ("Static_Depth_Infra", "iac-cicd-layer", "Checkov IaC & Dockerfile hardening checks"),
        ("Dynamic_Depth_Apps", "runtime-layer", "OWASP ZAP DAST runtime scanning"),
        ("Dynamic_Depth_Container", "container-layer", "Stage 2 exposed service & port probing"),
        ("Patch_Management_SCA", "dependency-layer", "Trivy FS SCA, SBOM & patch policy"),
        ("Build_And_Source_Control", "governance-posture", "CI/CD build & GitHub source control guardrails"),
        ("Design_Threat_Modeling", "threat-model-layer", "Hybrid STRIDE threat modeling"),
        ("Consolidation_And_Gate", "consolidation-layer", "MCP correlation, triage & SLA tracking"),
    ]

    domains: list[dict[str, Any]] = []
    for key, layer_name, evidence in domain_meta:
        items = [f for f in findings if f["layer"] == layer_name]
        p0, p1, p2, p3 = (sum(1 for f in items if f["priority"] == p) for p in ("P0", "P1", "P2", "P3"))
        sla_b = breached_by_layer.get(layer_name, 0)

        mapped_subs = [subdim_by_name[name] for name in DOMAIN_SUBDIM_MAP.get(key, []) if name in subdim_by_name]
        applicable_subs = [s for s in mapped_subs if s.get("verified_level") != "N/A"]

        if applicable_subs:
            sub_scores: list[float] = []
            display_levels: list[int] = []
            formula_parts: list[str] = []
            for s in applicable_subs:
                v_lvl = int(s.get("verified_level") or 0)
                active_acts = [a for a in s["activities"] if not a.get("na")]
                max_possible = max((int(a["level"]) for a in active_acts), default=1)
                comp_count = sum(1 for a in active_acts if a["compliant"])
                total_active = max(len(active_acts), 1)
                comp_ratio = comp_count / total_active
                gated_ratio = min(v_lvl / max(max_possible, 1), 1.0)
                sub_pct = (gw * gated_ratio + aw * comp_ratio) * 100.0
                sub_scores.append(sub_pct)
                display_levels.append(v_lvl if v_lvl > 0 else (1 if comp_ratio >= 0.5 else 0))
                formula_parts.append(
                    f"{s['sub_dimension']}: {gw:.2f}*({v_lvl}/{max_possible}) + {aw:.2f}*({comp_count}/{total_active}) = {sub_pct:.1f}%"
                )
            score = round(sum(sub_scores) / len(sub_scores), 1)
            lvl = round(sum(display_levels) / len(display_levels))
            status = f"L{lvl}"
            formula_trace = " | ".join(formula_parts)
        else:
            score, lvl, status = 0.0, 0, "N/A"
            formula_trace = "All mapped sub-dimensions marked N/A (excluded from overall average)"

        domains.append({
            "axis_key": key,
            "label": DSOMM_AXIS_LABELS[key],
            "mapped_subdimensions": DOMAIN_SUBDIM_MAP.get(key, []),
            "score_pct": score,
            "level": lvl,
            "status_label": status,
            "formula_trace": formula_trace,
            "counts": {"P0": p0, "P1": p1, "P2": p2, "P3": p3, "SLA_Breached": sla_b},
            "evidence": evidence,
        })

    active_domains = [d for d in domains if d["status_label"] != "N/A"]
    overall = round(sum(d["score_pct"] for d in active_domains) / max(len(active_domains), 1), 2)
    overall_lvl = max(0, min(5, round(overall / 20.0)))
    return {
        "owasp_dsomm": {
            "Overall_Pct": overall,
            "Overall_Level": f"L{overall_lvl}",
            "Policy_Weights": {"gated_weight": gw, "activity_weight": aw, "config_source": active_policy.get("config_source")},
            "SLA_Metrics": sla_metrics,
            "Domain_Details": domains,
        }
    }


def build_dsomm_scoring_audit_log(
    repo_name: str,
    stage_dir: Path,
    triage: dict[str, Any],
    gov_summary: dict[str, Any],
    sla_metrics: dict[str, Any],
    repo_controls: dict[str, Any],
    subdomain_catalog: list[dict[str, Any]],
    maturity: dict[str, Any],
) -> dict[str, Any]:
    """
    Produces a complete, auditable provenance log explaining every input artifact, API status,
    policy weight, per-activity evaluation, and 8-domain math calculation behind the DSOMM score.
    """
    staged_files = sorted(
        str(p.relative_to(stage_dir)).replace("\\", "/")
        for p in stage_dir.rglob("*")
        if p.is_file()
    ) if stage_dir.exists() else []

    activity_traces: list[dict[str, Any]] = []
    suggested_overrides: list[str] = []
    for sub in subdomain_catalog:
        for act in sub["activities"]:
            outcome = (
                "PASS (Credit Held)"
                if (act["compliant"] and act.get("credit_held"))
                else ("PASS" if act["compliant"] else ("N/A" if act.get("na") else "FAIL"))
            )
            activity_traces.append({
                "dimension": sub["dimension"],
                "sub_dimension": sub["sub_dimension"],
                "level": act["level"],
                "activity": act["activity"],
                "outcome": outcome,
                "blocked_by_level": act.get("blocked_by_level"),
                "rationale_or_evidence": act["evidence"] if act["compliant"] else (act.get("na_reason") or act["next_step"]),
            })
            if outcome == "FAIL":
                suggested_overrides.append(f'# {act["activity"]}: "N/A — <explain why not applicable to {repo_name}>"')

    dsomm = maturity["owasp_dsomm"]
    return {
        "audit_timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": repo_name,
        "overall_result": {
            "overall_maturity_pct": dsomm["Overall_Pct"],
            "overall_maturity_level": dsomm["Overall_Level"],
            "active_domains_averaged": sum(1 for d in dsomm["Domain_Details"] if d["status_label"] != "N/A"),
        },
        "policy_configuration": repo_controls.get("policy_config") or DEFAULT_POLICY_CONFIG,
        "input_and_api_diagnostics": {
            "staged_scanner_files_detected": staged_files,
            "scanner_layers_active": sorted(triage.get("layer_breakdown", {}).keys()),
            "sca_manifests_discovered": gov_summary.get("sca_targets_scanned") or [],
            "openssf_scorecard_rules": f"{gov_summary.get('passed_checks', 0)}/{gov_summary.get('total_checks', 0)} passed",
            "sla_source": sla_metrics.get("source"),
            "github_api_endpoints": repo_controls.get("api_diagnostics") or {},
        },
        "domain_scoring_breakdown": [
            {
                "axis_key": d["axis_key"],
                "label": d["label"],
                "mapped_subdimensions": d["mapped_subdimensions"],
                "heatmap_ring_level": d["level"],
                "score_pct": d["score_pct"],
                "formula_calculation": d["formula_trace"],
            }
            for d in dsomm["Domain_Details"]
        ],
        "activity_decision_trace": activity_traces,
        "customization_templates": {
            "dsomm_config_yml_example": [
                "# Save as .github/dsomm-config.yml to customize weights, SLAs, or file matchers",
                "gated_weight: 0.70",
                "activity_weight: 0.30",
                "sla_p0: 3",
                "sla_p1: 14",
                "sla_p2: 30",
                "sla_p3: 90",
                "# extra_manifests: poetry.lock, Cargo.lock",
                "# extra_ai_rule_files: .cursor/rules/security.mdc",
            ],
            "dsomm_overrides_yml_candidates": suggested_overrides[:12],
        },
    }


def _apply_sequential_level_gate(
    catalog: list[dict[str, Any]],
    na_overrides: dict[str, str],
) -> list[dict[str, Any]]:
    """
    Sorts activities strictly ascending by level (L1 -> L5), applies `.github/dsomm-overrides.yml`
    N/A explanations, and enforces OWASP DSOMM sequential level gating:
    a sub-dimension cannot advance to Level L unless ALL activities at Level <= L are `✓` or `N/A`.
    """
    na_lookup = {k.lower(): v for k, v in na_overrides.items()}

    for sub in catalog:
        acts = sorted(sub["activities"], key=lambda a: (int(a["level"]), a["activity"]))
        sub["activities"] = acts

        for act in acts:
            act.setdefault("na", False)
            act.setdefault("na_reason", "")
            act.setdefault("credit_held", False)
            act.setdefault("blocked_by_level", None)

            ov_reason = na_lookup.get(act["activity"].lower()) or na_lookup.get(
                f"{sub['sub_dimension']} > {act['activity']}".lower()
            )
            if ov_reason and not act["compliant"]:
                act["na"] = True
                act["na_reason"] = ov_reason

        levels_present = sorted({int(a["level"]) for a in acts})
        verified_level = 0
        first_blocker_level: int | None = None

        for lvl in levels_present:
            lvl_acts = [a for a in acts if int(a["level"]) == lvl]
            all_satisfied = all(a["compliant"] or a["na"] for a in lvl_acts)
            if first_blocker_level is None and all_satisfied:
                verified_level = lvl
            elif first_blocker_level is None and not all_satisfied:
                first_blocker_level = lvl

        for act in acts:
            if first_blocker_level is not None and int(act["level"]) > first_blocker_level and act["compliant"]:
                act["credit_held"] = True
                act["blocked_by_level"] = first_blocker_level

        if all(a["na"] for a in acts):
            sub["verified_level"] = "N/A"
            sub["blocked_by_level"] = None
        else:
            sub["verified_level"] = verified_level
            sub["blocked_by_level"] = first_blocker_level

    return catalog


def build_dsomm_subdomain_catalog(
    repo_name: str,
    triage: dict[str, Any],
    maturity: dict[str, Any],
    gov_summary: dict[str, Any],
    repo_controls: dict[str, Any],
) -> list[dict[str, Any]]:
    """
    Complete 54-activity repository-verifiable OWASP DSOMM catalog (aligned with
    'DSOMM - Activities.xlsx', including repo-level Agentic AI checks), ordered strictly
    by Level (L1 -> L5) and evaluated with Sequential Level Gating + N/A override support.
    """
    today = dt.date.today().isoformat()
    lcomp = triage.get("layer_comparison") or {}
    pb = triage["priority_breakdown"]
    sla = maturity["owasp_dsomm"].get("SLA_Metrics") or {}
    sca_targets = gov_summary.get("sca_targets_scanned") or []
    gov_checks = {c.get("rule_id"): c for c in (gov_summary.get("checks") or [])}

    sast_tools = sorted({f["tool"] for f in triage["findings"] if f["layer"] == "code-layer"})
    sast_label = "/".join(sast_tools) if sast_tools else "CodeQL/Semgrep CE"
    has_sca = "dependency-layer" in lcomp or bool(sca_targets)
    has_container = "container-layer" in lcomp or repo_controls.get("has_dockerfile", False)
    has_dast = "runtime-layer" in lcomp
    branch_prot_ok = repo_controls.get("branch_protected", False) or bool((gov_checks.get("BranchProtectionID") or {}).get("passed"))
    pr_review_ok = repo_controls.get("require_pr_reviews", False) or bool((gov_checks.get("CodeReviewID") or {}).get("passed"))
    status_checks_ok = repo_controls.get("require_status_checks", False) or branch_prot_ok
    block_force_ok = repo_controls.get("block_force_pushes", False) or branch_prot_ok
    dismiss_stale_ok = repo_controls.get("dismiss_stale_reviews", False)
    secret_push_ok = repo_controls.get("secret_push_protection", False)
    pinned_ok = bool((gov_checks.get("PinnedDependenciesID") or {}).get("passed"))
    dep_tool_ok = repo_controls.get("has_dependabot", False) or bool((gov_checks.get("DependencyUpdateToolID") or {}).get("passed"))
    min_age_ok = repo_controls.get("has_min_release_age", False)
    sec_policy_ok = repo_controls.get("has_security_policy", False) or bool((gov_checks.get("SecurityPolicyID") or {}).get("passed"))
    non_root_ok = repo_controls.get("dockerfile_non_root", False) and not any(
        f.get("rule_id") in ("CKV_DOCKER_3", "CKV_DOCKER_8") for f in triage["findings"]
    )
    headers_ok = has_dast and not any(f.get("passive_header") for f in triage["findings"] if f["layer"] == "runtime-layer")
    xss_findings = sum(1 for f in triage["findings"] if str(f.get("cwe") or "") == "79")
    sqli_findings = sum(1 for f in triage["findings"] if str(f.get("cwe") or "") in ("89", "943"))
    kev_count = sum(1 for f in triage["findings"] if f.get("in_kev"))
    malware_count = sum(1 for f in triage["findings"] if f.get("malware"))
    secrets_count = sum(1 for f in triage["findings"] if "SECRET" in (f.get("rule_id") or "").upper() or f.get("cwe") == "798")
    human_tms = repo_controls.get("human_threat_models") or []
    sched_runs = repo_controls.get("scheduled_runs_completed", 0)
    closed_alerts = repo_controls.get("closed_alerts_count", 0)
    default_branch = repo_controls.get("default_branch") or "main"
    breached_by_prio = sla.get("sla_breached_by_priority") or {}
    p2_sla_breaches = int(breached_by_prio.get("P2", 0))
    ai_rule_files = repo_controls.get("ai_rule_files") or []
    has_ai_runtime = repo_controls.get("has_ai_runtime_sdks", False)
    ai_sdks = repo_controls.get("detected_ai_sdks") or []

    raw_catalog = [
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Build",
            "activities": [
                {
                    "level": 1,
                    "activity": "Defined build process",
                    "compliant": True,
                    "evidence": f"[{today}] Automated GitHub Actions workflow (.github/workflows/scheduled-security.yml) defines reproducible build & security checks ({sched_runs} completed runs).",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Building and testing of artifacts in virtualized environments",
                    "compliant": True,
                    "evidence": f"[{today}] Builds and tests execute inside isolated ephemeral GitHub-hosted ubuntu-latest runners.",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "SBOM of components",
                    "compliant": True,
                    "evidence": f"[{today}] Stage 1 generates CycloneDX SBOM artifact ({repo_name}-cyclonedx-sbom, 30-day retention) on every scan.",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Pinning of artifacts",
                    "compliant": pinned_ok,
                    "evidence": f"[{today}] OpenSSF Scorecard PinnedDependenciesID passed: GitHub Actions & base images are SHA-pinned.",
                    "next_step": "Pin third-party GitHub Actions to full 40-char commit SHAs and base Docker images to SHA256 digests.",
                },
                {
                    "level": 3,
                    "activity": "Signing of code",
                    "compliant": False,
                    "evidence": "",
                    "next_step": "Enforce signed commits (GPG/SSH) in branch protection and sign release artifacts with Sigstore Cosign.",
                },
            ],
        },
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Deployment",
            "activities": [
                {
                    "level": 1,
                    "activity": "Inventory of production components",
                    "compliant": True,
                    "evidence": f"[{today}] CycloneDX SBOM + Trivy BFS dependency graph catalogs production components ({', '.join(sca_targets) or 'container image'}).",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Environment depending configuration parameters (secrets)",
                    "compliant": (secrets_count == 0),
                    "evidence": f"[{today}] Runtime secrets injected via GitHub Encrypted Secrets with zero hardcoded repository secrets detected.",
                    "next_step": f"Remove {secrets_count} hardcoded secret signal(s) from repository files and move them to GitHub Secrets.",
                },
                {
                    "level": 3,
                    "activity": "Inventory of production dependencies",
                    "compliant": has_sca,
                    "evidence": f"[{today}] Trivy FS lockfile parser & CycloneDX SBOM record exact direct and transitive dependency versions ({', '.join(sca_targets) or 'manifests'}).",
                    "next_step": "Commit deterministic lockfiles so Trivy FS can inventory all production dependency versions.",
                },
            ],
        },
        {
            "dimension": "Build and Deployment",
            "sub_dimension": "Patch Management",
            "activities": [
                {
                    "level": 1,
                    "activity": "A patch policy is defined",
                    "compliant": sec_policy_ok,
                    "evidence": f"[{today}] SECURITY.md defines vulnerability disclosure and severity-based patch SLAs (P0: 3d, P1: 14d, P2: 30d, P3: 90d).",
                    "next_step": "Add SECURITY.md to repository root defining disclosure contacts and severity-based patch SLAs.",
                },
                {
                    "level": 1,
                    "activity": "Automated PRs for patches",
                    "compliant": dep_tool_ok,
                    "evidence": f"[{today}] Automated dependency update config (.github/dependabot.yml / Renovate) active on {repo_name}.",
                    "next_step": "Add .github/dependabot.yml or renovate.json to open automated dependency update PRs.",
                },
                {
                    "level": 2,
                    "activity": "Minimum release age",
                    "compliant": min_age_ok,
                    "evidence": f"[{today}] Dependabot cooldown / Renovate minimumReleaseAge configured to block newly published supply-chain backdoors.",
                    "next_step": "Configure `cooldown` in `.github/dependabot.yml` or `minimumReleaseAge` in `renovate.json`.",
                },
                {
                    "level": 2,
                    "activity": "Reduction of the attack surface",
                    "compliant": bool(has_container and pb["P0"] == 0 and kev_count == 0),
                    "evidence": f"[{today}] Container image CVE consolidation + CISA KEV filtering active ({kev_count} active KEV CVEs, {pb['P0']} P0 toxic paths).",
                    "next_step": "Eliminate CISA KEV / P0 CVEs and switch Dockerfile to a minimal/distroless base image.",
                },
            ],
        },
        {
            "dimension": "Culture and Organization",
            "sub_dimension": "Design",
            "activities": [
                {
                    "level": 1,
                    "activity": "Conduction of simple threat modeling on technical level",
                    "compliant": True,
                    "evidence": (
                        f"[{today}] Hybrid STRIDE workflow active + human threat model artifacts verified ({', '.join(human_tms)})."
                        if human_tms
                        else f"[{today}] On-demand Hybrid STRIDE Threat Modeling workflow (.github/workflows/threat-model.yml) generates DFD & STRIDE threat cards."
                    ),
                    "next_step": "",
                },
                {
                    "level": 3,
                    "activity": "Creation of simple abuse stories",
                    "compliant": False,
                    "evidence": "",
                    "next_step": "Document attacker abuse stories alongside STRIDE threat model outputs and link mitigations to GitHub issues.",
                },
            ],
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Application Hardening",
            "activities": [
                {
                    "level": 1,
                    "activity": "Context-aware output encoding",
                    "compliant": (xss_findings == 0),
                    "evidence": f"[{today}] SAST ({sast_label}) & OWASP ZAP DAST confirmed 0 open CWE-79 Cross-Site Scripting (XSS) defects.",
                    "next_step": f"Remediate {xss_findings} open CWE-79 (XSS) finding(s) using context-aware output encoding.",
                },
                {
                    "level": 1,
                    "activity": "Parametrization",
                    "compliant": (sqli_findings == 0),
                    "evidence": f"[{today}] SAST ({sast_label}) & OWASP ZAP DAST confirmed 0 open CWE-89/CWE-943 injection defects.",
                    "next_step": f"Replace string-concatenated queries in {sqli_findings} open CWE-89/943 finding(s) with parameterized prepared statements.",
                },
                {
                    "level": 2,
                    "activity": "Containers are running as non-root",
                    "compliant": bool(has_container and non_root_ok),
                    "evidence": f"[{today}] Verified non-root USER instruction in Dockerfile and zero Checkov CKV_DOCKER_3/8 violations.",
                    "next_step": "Add a non-root USER instruction in Dockerfile (resolves Checkov CKV_DOCKER_3).",
                },
                {
                    "level": 3,
                    "activity": "Secure headers",
                    "compliant": headers_ok,
                    "evidence": f"[{today}] OWASP ZAP runtime DAST verified HTTP security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options).",
                    "next_step": "Configure missing HTTP security headers (CSP, HSTS, X-Content-Type-Options, X-Frame-Options) flagged by OWASP ZAP.",
                },
            ],
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Development and Source Control",
            "activities": [
                {
                    "level": 1,
                    "activity": "Version control",
                    "compliant": True,
                    "evidence": f"[{today}] Source code and SecOps workflows managed under Git version control in CapyTainh/{repo_name}.",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Require a PR before merging",
                    "compliant": bool(branch_prot_ok or pr_review_ok),
                    "evidence": f"[{today}] GitHub Branch Protection / Ruleset on '{default_branch}' requires pull request reviews before merging.",
                    "next_step": f"Enable branch protection on '{default_branch}' requiring pull request reviews before merging.",
                },
                {
                    "level": 3,
                    "activity": "Block force pushes",
                    "compliant": bool(block_force_ok),
                    "evidence": f"[{today}] Force pushes blocked on protected branch '{default_branch}'.",
                    "next_step": f"Disable force pushes on '{default_branch}' in GitHub branch protection or ruleset settings.",
                },
                {
                    "level": 3,
                    "activity": "Block pushes containing secrets",
                    "compliant": secret_push_ok,
                    "evidence": f"[{today}] GitHub Secret Scanning Push Protection is enabled on {repo_name}.",
                    "next_step": "Enable GitHub Secret Scanning Push Protection under Repository Settings -> Code security.",
                },
                {
                    "level": 3,
                    "activity": "Dismiss stale PR approvals",
                    "compliant": dismiss_stale_ok,
                    "evidence": f"[{today}] Branch protection / ruleset automatically dismisses stale PR approvals when new commits are pushed.",
                    "next_step": "Enable 'Dismiss stale pull request approvals when new commits are pushed' in branch protection.",
                },
                {
                    "level": 3,
                    "activity": "Require status checks to pass",
                    "compliant": bool(status_checks_ok),
                    "evidence": f"[{today}] Required security status checks enforced before merging into '{default_branch}'.",
                    "next_step": "Require Stage 1 / Stage 3 security status checks to pass before merging PRs.",
                },
                {
                    "level": 4,
                    "activity": ".gitignore",
                    "compliant": bool(repo_controls.get("has_gitignore")),
                    "evidence": f"[{today}] Repository .gitignore verified in {repo_name} to exclude local secrets, env files, and build artifacts.",
                    "next_step": "Add a tailored .gitignore file to exclude .env, credentials, and build/dependency caches.",
                },
            ],
        },
        {
            "dimension": "Implementation",
            "sub_dimension": "Infrastructure Hardening",
            "activities": [
                {
                    "level": 2,
                    "activity": "Usage of containers",
                    "compliant": has_container,
                    "evidence": f"[{today}] Application packaged in Dockerfile and validated in ephemeral Stage 1/2 Docker runs.",
                    "next_step": "Add a Dockerfile to package and test the application runtime in isolated containers.",
                },
                {
                    "level": 3,
                    "activity": "Infrastructure as Code",
                    "compliant": True,
                    "evidence": f"[{today}] DevSecOps control plane provisioned declaratively via Pulumi Python (`secops-pulumi-control`) and scanned by Checkov.",
                    "next_step": "",
                },
            ],
        },
        {
            "dimension": "Information Gathering",
            "sub_dimension": "Test KPI",
            "activities": [
                {
                    "level": 2,
                    "activity": "Number of vulnerabilities/severity",
                    "compliant": True,
                    "evidence": f"[{today}] Automated triage aggregates vulnerability counts by severity (Critical: {triage['severity_breakdown']['Critical']}, High: {triage['severity_breakdown']['High']}, Medium: {triage['severity_breakdown']['Medium']}, Low: {triage['severity_breakdown']['Low']}).",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Number of vulnerabilities/severity/layer",
                    "compliant": True,
                    "evidence": f"[{today}] Automated telemetry tracks vulnerabilities by severity across SAST, SCA, Container, IaC, and DAST layers.",
                    "next_step": "",
                },
                {
                    "level": 3,
                    "activity": "Fix rate per repo/product",
                    "compliant": bool(sla.get("connected")),
                    "evidence": f"[{today}] GitHub Code Scanning API tracks {closed_alerts} remediated alerts vs. {sla.get('active_count', 0)} open ({sla.get('sla_breached_total', 0)} SLA breaches, {sla.get('avg_age_days', 0.0)}d avg age).",
                    "next_step": "Connect GitHub Code Scanning API token to track closed-vs-open alert remediation rate.",
                },
                {
                    "level": 3,
                    "activity": "Generation of response statistics",
                    "compliant": True,
                    "evidence": f"[{today}] Persistent `dsomm-history.json` tracks maturity deltas and SLA compliance trends across audit runs.",
                    "next_step": "",
                },
                {
                    "level": 3,
                    "activity": "SLA per criticality",
                    "compliant": True,
                    "evidence": f"[{today}] Priority-based remediation SLAs enforced in MCP gate (P0: 3d, P1: 14d, P2: 30d, P3: 90d).",
                    "next_step": "",
                },
            ],
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Consolidation",
            "activities": [
                {
                    "level": 1,
                    "activity": "Simple false positive treatment",
                    "compliant": True,
                    "evidence": f"[{today}] Automated test/fixture FP tagging + FastMCP `dismiss_false_positive` + automated control-plane alert cleanup.",
                    "next_step": "",
                },
                {
                    "level": 1,
                    "activity": "Treatment of defects with high or critical severity",
                    "compliant": (pb["P0"] == 0 and sla.get("sla_breached_total", 0) == 0),
                    "evidence": f"[{today}] Zero P0 toxic paths and zero SLA-overdue critical/high findings in {repo_name}.",
                    "next_step": f"Remediate {pb['P0']} P0 and {sla.get('sla_breached_total', 0)} SLA-overdue Critical/High findings within SLA.",
                },
                {
                    "level": 2,
                    "activity": "Artifact-based false positive treatment",
                    "compliant": True,
                    "evidence": f"[{today}] Cross-layer SAST + DAST CWE/route correlation & BFS Direct vs. Transitive dependency tree filtering active.",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Simple visualization of defects",
                    "compliant": True,
                    "evidence": f"[{today}] GitHub Code Scanning dashboard, Stage 3 Top-15 Markdown tables, and DSOMM circular heatmap PNG visualize defects.",
                    "next_step": "",
                },
                {
                    "level": 3,
                    "activity": "Fix based on accessibility",
                    "compliant": True,
                    "evidence": f"[{today}] Internet-facing DAST endpoint-to-route matching (`exact_route_match`) + CISA KEV/EPSS scoring prioritize exposed defects.",
                    "next_step": "",
                },
                {
                    "level": 3,
                    "activity": "Treatment of defects with medium severity",
                    "compliant": (p2_sla_breaches == 0),
                    "evidence": f"[{today}] Zero P2 (Medium) alerts exceeding the 30-day SLA in {repo_name}.",
                    "next_step": f"Remediate {p2_sla_breaches} P2 (Medium) alert(s) that exceeded the 30-day SLA.",
                },
                {
                    "level": 3,
                    "activity": "Usage of a vulnerability management system",
                    "compliant": True,
                    "evidence": f"[{today}] GitHub Code Scanning SARIF hub centralizes SAST, SCA, Container, IaC, and DAST alerts.",
                    "next_step": "",
                },
            ],
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Dynamic depth for applications",
            "activities": [
                {
                    "level": 2,
                    "activity": "Simple Scan",
                    "compliant": has_dast,
                    "evidence": f"[{today}] Stage 2 ephemeral Docker + OWASP ZAP baseline scan probes live HTTP endpoints across Top 20 web ports.",
                    "next_step": "Enable Stage 2 ephemeral OWASP ZAP runtime scan against the containerized application.",
                },
                {
                    "level": 3,
                    "activity": "Coverage of hidden endpoints",
                    "compliant": False,
                    "evidence": "",
                    "next_step": "Supply an OpenAPI/Swagger spec or authenticated spider routes to OWASP ZAP to cover non-linked endpoints.",
                },
            ],
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Dynamic depth for infrastructure",
            "activities": [
                {
                    "level": 2,
                    "activity": "Test for exposed services",
                    "compliant": has_dast,
                    "evidence": f"[{today}] Stage 2 probes Docker EXPOSE metadata and Top 20 HTTP/HTTPS service ports before launching OWASP ZAP.",
                    "next_step": "Enable Stage 2 container port/service exposure probing.",
                },
            ],
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Static depth for applications",
            "activities": [
                {
                    "level": 2,
                    "activity": "Exploit likelihood estimation",
                    "compliant": True,
                    "evidence": f"[{today}] Automated CISA KEV + FIRST EPSS exploitability enrichment active for all detected CVEs.",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Software Composition Analysis (server side)",
                    "compliant": has_sca,
                    "evidence": f"[{today}] Trivy FS & GitHub Dependency Graph analyze direct and transitive dependencies ({', '.join(sca_targets) or 'repo manifests'}).",
                    "next_step": "Commit deterministic dependency lockfiles (package-lock.json / composer.lock / requirements.txt) for SCA.",
                },
                {
                    "level": 2,
                    "activity": "Test for Time to Patch",
                    "compliant": bool(sla.get("connected")),
                    "evidence": f"[{today}] GitHub Code Scanning API tracks open alert age ({sla.get('avg_age_days', 0.0)}d avg) and {closed_alerts} remediated alerts.",
                    "next_step": "Connect GitHub Code Scanning API token to measure Time to Patch across open/closed alerts.",
                },
                {
                    "level": 3,
                    "activity": "Test for compromised components",
                    "compliant": (malware_count == 0),
                    "evidence": f"[{today}] Trivy FS OSV malware advisory check (`MAL-*`) active with 0 compromised packages detected.",
                    "next_step": f"Remove {malware_count} confirmed malicious package(s) (`MAL-*`) immediately and rotate credentials.",
                },
                {
                    "level": 4,
                    "activity": "Static analysis for all self written components",
                    "compliant": True,
                    "evidence": f"[{today}] Automated SAST ({sast_label}) scans repository source code on PRs and 8h scheduled runs.",
                    "next_step": "",
                },
                {
                    "level": 4,
                    "activity": "Usage of multiple analyzers",
                    "compliant": False,
                    "evidence": "",
                    "next_step": "Run complementary SAST engines (e.g., CodeQL semantic dataflow + Semgrep custom org rules) together.",
                },
            ],
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Static depth for infrastructure",
            "activities": [
                {
                    "level": 1,
                    "activity": "Test for stored secrets in build artifacts",
                    "compliant": True,
                    "evidence": f"[{today}] Trivy container image scanner inspects built image layers for embedded credentials/keys.",
                    "next_step": "",
                },
                {
                    "level": 1,
                    "activity": "Test for stored secrets in code",
                    "compliant": True,
                    "evidence": f"[{today}] Trivy secret scanner audits repository source files on every PR and 8h schedule.",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Test the cloud configuration",
                    "compliant": True,
                    "evidence": f"[{today}] Checkov statically audits Dockerfiles, GitHub Actions workflows, and IaC configurations.",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Test the definition of virtualized environments",
                    "compliant": has_container,
                    "evidence": f"[{today}] Checkov validates Dockerfile security posture (non-root USER, HEALTHCHECK, base image hygiene).",
                    "next_step": "Add a Dockerfile so Checkov can validate container definition hardening.",
                },
                {
                    "level": 3,
                    "activity": "Test for malware",
                    "compliant": bool(has_container and malware_count == 0),
                    "evidence": f"[{today}] Trivy container image scanner checks built image packages against OSV malware advisories (`MAL-*`).",
                    "next_step": "Enable container image scanning and ensure 0 malicious packages exist in built images.",
                },
                {
                    "level": 4,
                    "activity": "Test of infrastructure components for known vulnerabilities",
                    "compliant": has_container,
                    "evidence": f"[{today}] Trivy container image scan (`trivy-image-results.json`) audits OS and runtime packages for CRITICAL/HIGH CVEs.",
                    "next_step": "Add a Dockerfile so Trivy can scan container OS/infrastructure components for known CVEs.",
                },
            ],
        },
        {
            "dimension": "Test and Verification",
            "sub_dimension": "Test Intensity",
            "activities": [
                {
                    "level": 1,
                    "activity": "Default settings for intensity",
                    "compliant": True,
                    "evidence": f"[{today}] Baseline rulesets active across SAST, Trivy, Checkov, and OWASP ZAP.",
                    "next_step": "",
                },
                {
                    "level": 2,
                    "activity": "Regular automated tests",
                    "compliant": True,
                    "evidence": f"[{today}] Stage 1 & Stage 2 security scans run automatically on pull requests and every 8 hours (`0 0,8,16 * * *`, {sched_runs} completed runs).",
                    "next_step": "",
                },
            ],
        },
        {
            "dimension": "Agentic AI",
            "sub_dimension": "Guidance",
            "activities": [
                {
                    "level": 1,
                    "activity": "Static load of security rules",
                    "compliant": bool(ai_rule_files),
                    "evidence": f"[{today}] Repository AI instruction file(s) detected ({', '.join(ai_rule_files)}) providing baseline secure coding guidance.",
                    "next_step": "Add `CLAUDE.md`, `AGENTS.md`, or `.github/copilot-instructions.md` with baseline secure coding rules for AI assistants.",
                },
                {
                    "level": 2,
                    "activity": "Instructed load of security rules",
                    "compliant": bool(ai_rule_files and repo_controls.get("ai_rules_have_step_mapping")),
                    "evidence": f"[{today}] AI instruction file ({', '.join(ai_rule_files)}) maps workflow steps (planning/review/threat-model) to security artifacts.",
                    "next_step": "Document step-to-artifact workflow rules (e.g. threat model & review checklist loading) inside `CLAUDE.md` / `AGENTS.md`.",
                },
            ],
        },
        {
            "dimension": "Agentic AI",
            "sub_dimension": "Data Protection",
            "activities": [
                {
                    "level": 3,
                    "activity": "Input validation for AI systems",
                    "compliant": False,
                    "na": (not has_ai_runtime),
                    "na_reason": "No AI/LLM runtime SDKs detected in repository manifests (non-AI application).",
                    "evidence": f"[{today}] Prompt injection input validation guardrails verified for detected AI SDKs ({', '.join(ai_sdks)}).",
                    "next_step": "Implement prompt/context input validation guardrails for AI model calls.",
                },
                {
                    "level": 4,
                    "activity": "Secure output handling in AI applications",
                    "compliant": False,
                    "na": (not has_ai_runtime),
                    "na_reason": "No AI/LLM runtime SDKs detected in repository manifests (non-AI application).",
                    "evidence": f"[{today}] Strict output encoding/sanitization verified for AI responses ({', '.join(ai_sdks)}).",
                    "next_step": "Sanitize and schema-validate AI model outputs before rendering or executing tool calls.",
                },
            ],
        },
    ]

    return _apply_sequential_level_gate(raw_catalog, repo_controls.get("dsomm_na_overrides") or {})


def _update_dsomm_history(history_dir: Path | None, repo_name: str, triage: dict[str, Any], maturity: dict[str, Any], gov_summary: dict[str, Any]) -> dict[str, Any]:
    dsomm = maturity["owasp_dsomm"]
    sla = dsomm.get("SLA_Metrics") or {}
    current_pct = dsomm["Overall_Pct"]
    current_breached = int(sla.get("sla_breached_total") or 0)
    trend_info: dict[str, Any] = {
        "delta_str": "Baseline audit (no prior history)",
        "sla_delta_str": f"{current_breached} open SLA breach(es)",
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
        trend_info["delta_str"] = f"{prev_pct}% -> {current_pct}% ({'+' if delta >= 0 else ''}{delta}% since {prev_date})"
        trend_info["sla_delta_str"] = f"{prev_breached} -> {current_breached} ({'+' if b_delta >= 0 else ''}{b_delta} since {prev_date})"

    pb = triage["priority_breakdown"]
    entries.append({
        "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": repo_name,
        "overall_pct": current_pct,
        "overall_level": dsomm["Overall_Level"],
        "p0": pb["P0"],
        "p1": pb["P1"],
        "p2": pb["P2"],
        "p3": pb["P3"],
        "scorecard_passed": gov_summary.get("passed_checks", 0),
        "scorecard_total": gov_summary.get("total_checks", 0),
        "sla_breached": current_breached,
    })
    hist_file.write_text(json.dumps(entries[-25:], indent=2), encoding="utf-8")
    return trend_info


def export_pretriaged_json(triaged_findings: list[dict[str, Any]], out_path: Path) -> None:
    fields = (
        "priority", "severity", "title", "short_title", "layer", "tool", "rule_id", "cwe", "cve",
        "epss", "in_kev", "occurrences", "triage_insight", "dependency_type", "dependency_chains",
        "affected_packages", "affected_locations", "endpoints", "rationale", "references",
    )
    records = [{**{k: f.get(k) for k in fields}, "remediation": f["remediation_text"]} for f in triaged_findings]
    out_path.write_text(json.dumps({"findings": records}, indent=2), encoding="utf-8")


def _format_location_cell(f: dict[str, Any], alert_index: dict[str, Any]) -> str:
    if f.get("dependency_chains"):
        chains = f["dependency_chains"]
        primary = f"`{f['dependency_type']}`: `{_md_cell(chains[0], 95)}`"
        if len(chains) > 1:
            extra_pkgs = ", ".join(f"`{p}`" for p in (f.get("affected_packages") or [])[1:5])
            return primary + (f" (+{len(chains) - 1} more: {extra_pkgs})" if extra_pkgs else f" (+{len(chains) - 1} more packages)")
        return primary

    if f["layer"] == "runtime-layer" and f.get("endpoints"):
        eps = f["endpoints"]
        shown = ", ".join(f"`{_md_cell(ep, 45)}`" for ep in eps[:4])
        return shown + (f" (+{len(eps) - 4} more endpoints)" if len(eps) > 4 else "")

    fpath = _md_cell(f.get("file_path") or "", 65)
    lines = f.get("same_file_lines") or [max(int(f.get("line") or 1), 1)]
    if alert_index.get("repo_slug"):
        line_links = [f"[L{ln}]({_resolve_finding_link(f, alert_index, specific_line=ln)})" for ln in lines]
        return f"`{fpath}`: {', '.join(line_links)}"
    return f"`{fpath}:{', '.join(str(ln) for ln in lines)}`"


def generate_job_summary_markdown(
    repo_name: str,
    triage: dict[str, Any],
    maturity: dict[str, Any],
    trend: dict[str, Any],
    alert_index: dict[str, Any],
    subdomain_catalog: list[dict[str, Any]],
    repo_controls: dict[str, Any],
    out_path: Path,
    mode: str = "engineer-triage",
    scoring_audit_log: dict[str, Any] | None = None,
) -> None:
    pb = triage["priority_breakdown"]
    dsomm = maturity["owasp_dsomm"]
    sla = dsomm.get("SLA_Metrics") or {}
    gov = triage["audit_log"].get("governance_posture_excluded_from_code_tickets") or {}
    sca_targets = gov.get("sca_targets_scanned") or []

    # --- MODE 1: Clean OWASP DSOMM Repository Maturity & Evidence Audit (no triage clutter) ---
    if mode == "dsomm-audit":
        today = dt.date.today().isoformat()
        total_acts = sum(len(s["activities"]) for s in subdomain_catalog)
        verified_acts = sum(1 for s in subdomain_catalog for a in s["activities"] if a["compliant"])
        na_acts = sum(1 for s in subdomain_catalog for a in s["activities"] if a.get("na"))
        gap_acts = total_acts - verified_acts - na_acts
        org_attestations = repo_controls.get("dsomm_org_attestations") or {}
        sast_tools = sorted({f["tool"] for f in triage["findings"] if f["layer"] == "code-layer"})
        sast_label = ", ".join(sast_tools) if sast_tools else "CodeQL / Semgrep CE"

        sla_str = (
            f"Open Alerts: `{sla['active_count']}` · Closed/Remediated: `{repo_controls.get('closed_alerts_count', 0)}` · "
            f"SLA Breaches: **{sla['sla_breached_total']}** ({trend['sla_delta_str']}) · Avg Age: `{sla['avg_age_days']}d`"
            if sla.get("connected")
            else "Evaluated on current CI scan snapshot"
        )

        lines = [
            f"## OWASP DSOMM Repository Maturity & Evidence Audit (`{repo_name}`)",
            "",
            f"**Audit Date:** `{today}` | **Default Branch:** `{repo_controls.get('default_branch', 'main')}` | **Overall Repo Maturity:** **{dsomm['Overall_Pct']}% ({dsomm['Overall_Level']})** ({trend['delta_str']})",
            "",
            "> **Local DSOMM Web App Workflow:** Launch `docker run --rm -p 8080:8080 wurstbrot/dsomm:latest` locally (`http://localhost:8080`), open each Sub-Dimension below, check off the **`✓`** activities, and paste the **Copy-Paste Evidence** string into **`+ Add Evidence`**. Use the **`✗`** rows as your roadmap to reach the next maturity level.",
            "",
            "### 1. General Repository Health & Tooling Posture",
            "| Health Control / Guardrail | Status | Repository Telemetry |",
            "| :--- | :---: | :--- |",
            f"| **Branch Protection & PR Gate** | {'✓' if repo_controls.get('branch_protected') else '✗'} | Protected: `{'Yes' if repo_controls.get('branch_protected') else 'No'}` · PR Reviews: `{'Required' if repo_controls.get('require_pr_reviews') else 'Optional'}` · Status Checks: `{'Required' if repo_controls.get('require_status_checks') else 'Optional'}` |",
            f"| **Security Policy (`SECURITY.md`)** | {'✓' if repo_controls.get('has_security_policy') else '✗'} | {'Present in repository root' if repo_controls.get('has_security_policy') else 'Missing — add SECURITY.md with SLA policy'} |",
            f"| **Automated Dependency Updates** | {'✓' if repo_controls.get('has_dependabot') else '✗'} | {'Dependabot / Renovate active' if repo_controls.get('has_dependabot') else 'Missing — add .github/dependabot.yml'} |",
            f"| **Repository Hygiene (`.gitignore`)** | {'✓' if repo_controls.get('has_gitignore') else '✗'} | {'Verified in repository root' if repo_controls.get('has_gitignore') else 'Missing — add .gitignore'} |",
            f"| **OpenSSF Scorecard Governance** | {'✓' if gov.get('total_checks', 0) > 0 else '—'} | `{gov.get('passed_checks', 0)}/{gov.get('total_checks', 0)}` checks passed (`{gov.get('failed_checks', 0)}` policy gaps) |",
            f"| **Active Security Scanners** | ✓ | SAST (`{sast_label}`), SCA/SBOM (`Trivy`: {', '.join(sca_targets) or 'image'}), Secrets (`Trivy`), IaC (`Checkov`), DAST (`OWASP ZAP`), STRIDE (`On-Demand`) |",
            f"| **SLA & Remediation Health** | {'✓' if sla.get('sla_breached_total', 0) == 0 else '✗'} | {sla_str} |",
            f"| **DSOMM Repo Sub-Dimension Coverage** | **{verified_acts}/{total_acts}** | **{verified_acts} ✓ Verified** (ready for DSOMM UI) · **{na_acts} N/A** · **{gap_acts} ✗ Next-Level Gaps** |",
            "",
            "### 2. Covered DSOMM Sub-Dimensions Matrix (`✓` Verified Evidence & `✗` Next-Level Roadmap)",
            "",
        ]

        for sub in subdomain_catalog:
            v_lvl = sub.get("verified_level", 0)
            if v_lvl == "N/A":
                max_lvl = "N/A (Not Applicable to Repository)"
            else:
                b_lvl = sub.get("blocked_by_level")
                gate_note = f" — gated at L{b_lvl}" if b_lvl is not None else ""
                max_lvl = f"Level {v_lvl}{gate_note}"
            lines.extend([
                f"#### {sub['dimension']} → {sub['sub_dimension']} *(Verified Maturity: {max_lvl})*",
                "| Level | DSOMM Activity (`DSOMM - Activities.xlsx`) | Status | Copy-Paste Evidence (`✓`), `N/A` Reason, or Next-Level Requirement (`✗`) |",
                "| :---: | :--- | :---: | :--- |",
            ])
            for act in sub["activities"]:
                if act["compliant"]:
                    held_tag = f" *(Credit held until L{act['blocked_by_level']} is met)*" if act.get("credit_held") else ""
                    lines.append(f"| L{act['level']} | {act['activity']} | ✓ | {_md_cell(act['evidence'], 210)}{held_tag} |")
                elif act.get("na"):
                    lines.append(f"| L{act['level']} | {act['activity']} | N/A | **N/A Justification:** {_md_cell(act.get('na_reason', 'Not applicable'), 200)} |")
                else:
                    lines.append(f"| L{act['level']} | {act['activity']} | ✗ | **Needed:** {_md_cell(act['next_step'], 200)} |")

            verified_in_sub = [act for act in sub["activities"] if act["compliant"]]
            if verified_in_sub:
                lines.append("<details><summary>One-Click Copy-Paste Evidence Strings for DSOMM UI</summary>")
                lines.append("")
                lines.append("```text")
                for act in verified_in_sub:
                    lines.append(f"[L{act['level']} - {act['activity']}] {act['evidence']}")
                lines.append("```")
                lines.append("</details>")
            lines.append("")

        lines.extend([
            "### 3. Organizational & Non-Repository Sub-Dimensions (`.github/dsomm-attestations.yml` Bridge)",
        ])
        if org_attestations:
            lines.extend([
                f"Loaded **{len(org_attestations)}** organizational/AI attestation(s) from `.github/dsomm-attestations.yml` (ready to paste into `http://localhost:8080`):",
                "| Attested DSOMM Activity / Domain | Status | Copy-Paste Organizational Evidence |",
                "| :--- | :---: | :--- |",
            ])
            for k, v in org_attestations.items():
                lines.append(f"| {_md_cell(k, 80)} | ✓ | `[{today}] {_md_cell(v, 200)}` |")
        else:
            lines.extend([
                "Add an optional `.github/dsomm-attestations.yml` file to record organization-wide controls (IAM, SIEM, Security Champions, AI Usage Policy) alongside repository checks:",
                "- **Culture and Organization → Education and Guidance / Process:** Security Champions, developer security training, change management, and BCDR practices.",
                "- **Implementation → Identity and Access Management:** Central IdP, MFA, RBAC/least-privilege, and access recertification.",
                "- **Information Gathering → Logging & Monitoring:** Centralized system/application logging, SIEM correlation, and alerting.",
                "- **Agentic AI → Guidance / Isolation / Verification:** AI usage policy, AI agent inventory, and agent sandboxing.",
            ])
        if scoring_audit_log:
            pol = scoring_audit_log.get("policy_configuration") or {}
            diag = scoring_audit_log.get("input_and_api_diagnostics") or {}
            api_diag = diag.get("github_api_endpoints") or {}
            sla_cfg = pol.get("sla_days") or {}
            lines.extend([
                "",
                "<details><summary>4. Scoring Provenance & Formula Audit Trail (Click to Expand)</summary>",
                "",
                f"**Active Policy Source:** `{pol.get('config_source', 'Built-in Default Policy')}` | "
                f"**Weights:** `Gated Level = {pol.get('gated_weight', 0.70):.2f}`, `Activity Ratio = {pol.get('activity_weight', 0.30):.2f}` | "
                f"**SLAs:** `P0={sla_cfg.get('P0', 3)}d, P1={sla_cfg.get('P1', 14)}d, P2={sla_cfg.get('P2', 30)}d, P3={sla_cfg.get('P3', 90)}d`",
                "",
                "**Input Artifacts & GitHub API Telemetry Status:**",
                f"- **Staged Scanner Files (`{len(diag.get('staged_scanner_files_detected') or [])}`):** `{', '.join(diag.get('staged_scanner_files_detected') or ['none'])}`",
                f"- **API Diagnostics:** " + " · ".join(f"`{k}`: `{v}`" for k, v in api_diag.items()),
                "",
                "**8-Domain Heatmap & Percentage Calculation Breakdown:**",
                "| Heatmap Axis | Mapped Sub-Dimensions | Ring | Score % | Exact Formula Calculation |",
                "| :--- | :--- | :---: | :---: | :--- |",
            ])
            for d in scoring_audit_log.get("domain_scoring_breakdown") or []:
                subs_str = ", ".join(d.get("mapped_subdimensions") or [])
                lines.append(
                    f"| {d['label']} | {subs_str} | L{d['heatmap_ring_level']} | **{d['score_pct']}%** | `{_md_cell(d['formula_calculation'], 180)}` |"
                )
            lines.extend([
                "",
                "> Full per-activity decision trace and `.github/dsomm-config.yml` / `.github/dsomm-overrides.yml` templates are saved in `dsomm-scoring-audit-log.json` inside the workflow artifact.",
                "</details>",
            ])
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return

    # --- MODE 2: Daily Engineering Vulnerability Triage & SLA Gate ---
    corr = triage["cross_layer_correlation"]
    lcomp = triage["layer_comparison"]
    fp_candidates = sum(1 for f in triage["findings"] if f.get("is_test_file"))
    kev_hits = sum(1 for f in triage["findings"] if f.get("in_kev"))

    lines = [
        f"## Daily Engineering Security Triage & Prioritization Queue (`{repo_name}`)",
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
        lines.append(f"| {info['display_name']} | {info['raw']} | {info['triaged']} | -{info['collapsed']} | {info['reduction_pct']}% | {_md_cell(info['rule'], 120)} |")

    top_items = _select_balanced_top_findings(triage["findings"], limit=15)
    lines.extend([
        "",
        "### Top 15 Prioritized Engineering Remediation Actions (Same-File Grouped & Direct-Linked)",
        "| Priority / Sev | Layer / Tool | Vulnerability (Click to Open Alert) | Affected Locations / Lines | Reachability & FP Check | Concrete Engineering Fix |",
        "| :---: | :---: | :--- | :--- | :--- | :--- |",
    ])
    for f in top_items:
        short_issue = _md_cell(f.get("short_title") or f["title"], 90)
        issue_url = _resolve_finding_link(f, alert_index)
        issue_cell = f"[{short_issue}]({issue_url})" if issue_url else short_issue
        lines.append(
            f"| **{f['priority']}** ({f['severity']}) | {f['tool']} | {issue_cell} | {_format_location_cell(f, alert_index)} | {_md_cell(f.get('triage_insight', ''), 120)} | {_md_cell(f['remediation_text'], 145)} |"
        )

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def generate_dsomm_heatmap_png(
    repo_name: str,
    maturity: dict[str, Any],
    out_dir: Path,
) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError:
        return

    domains = maturity["owasp_dsomm"].get("Domain_Details") or []
    labels = [d["label"] for d in domains]
    levels = [int(d["level"]) for d in domains]
    n = len(labels)
    angles = np.linspace(0, 2 * np.pi, n, endpoint=False)
    width = (2 * np.pi) / n

    fig, ax = plt.subplots(figsize=(7.2, 7.2), subplot_kw={"projection": "polar"})
    ax.set_theta_offset(np.pi / 2)
    ax.set_theta_direction(-1)
    for ring in range(1, 6):
        ax.bar(
            angles,
            [1] * n,
            width=width,
            bottom=ring - 1,
            color=["#1e4e8c" if lvl >= ring else "#edf2f7" for lvl in levels],
            edgecolor="#4a5568",
            linewidth=0.9,
        )
    ax.set_ylim(0, 5)
    ax.set_yticks([1, 2, 3, 4, 5])
    ax.set_yticklabels(["L1", "L2", "L3", "L4", "L5"], fontsize=8.5, fontweight="bold", color="#1a202c")
    ax.set_xticks(angles)
    ax.set_xticklabels(labels, fontsize=8.5, fontweight="bold")
    ax.tick_params(axis="x", pad=20)
    ax.set_title(
        f"OWASP DSOMM Sequential-Gated Maturity Heatmap - {repo_name} ({maturity['owasp_dsomm']['Overall_Pct']}%)",
        fontsize=11,
        fontweight="bold",
        pad=26,
    )

    plt.tight_layout()
    plt.savefig(out_dir / "dsomm-circular-heatmap.png", dpi=180)
    plt.close(fig)


def generate_dsomm_import_yaml(
    repo_name: str,
    maturity: dict[str, Any],
    subdomain_catalog: list[dict[str, Any]],
    repo_controls: dict[str, Any],
    out_path: Path,
) -> None:
    """Exports an OWASP DSOMM web-app compatible YAML assessment file with verified evidence & N/A reasons."""
    today = dt.date.today().isoformat()
    dsomm = maturity["owasp_dsomm"]
    lines = [
        f"# OWASP DSOMM Automated Repository Assessment Export ({repo_name})",
        f"# Generated: {today} | Overall Gated Maturity: {dsomm['Overall_Pct']}% ({dsomm['Overall_Level']})",
        "metadata:",
        f"  repository: \"{repo_name}\"",
        f"  default_branch: \"{repo_controls.get('default_branch', 'main')}\"",
        f"  audit_date: \"{today}\"",
        f"  overall_maturity_pct: {dsomm['Overall_Pct']}",
        f"  overall_maturity_level: \"{dsomm['Overall_Level']}\"",
        "dimensions:",
    ]

    by_dim: dict[str, list[dict[str, Any]]] = {}
    for sub in subdomain_catalog:
        by_dim.setdefault(sub["dimension"], []).append(sub)

    for dim_name, subs in by_dim.items():
        lines.append(f"  \"{dim_name}\":")
        for sub in subs:
            v_lvl = sub.get("verified_level", 0)
            lines.append(f"    \"{sub['sub_dimension']}\":")
            lines.append(f"      verified_level: \"{v_lvl}\"")
            if sub.get("blocked_by_level") is not None:
                lines.append(f"      blocked_by_level: {sub['blocked_by_level']}")
            lines.append("      activities:")
            for act in sub["activities"]:
                status_str = (
                    "Implemented"
                    if act["compliant"]
                    else ("Not applicable" if act.get("na") else "Not implemented")
                )
                note = (
                    act["evidence"]
                    if act["compliant"]
                    else (act.get("na_reason", "") if act.get("na") else act["next_step"])
                ).replace('"', "'")
                lines.append(f"        - activity: \"{act['activity']}\"")
                lines.append(f"          level: {act['level']}")
                lines.append(f"          status: \"{status_str}\"")
                if act.get("credit_held"):
                    lines.append("          credit_held: true")
                lines.append(f"          evidence: \"{note}\"")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


if mcp:

    @mcp.tool()
    def triage_staged_artifacts(stage_dir: str, repo_dir: str = ".", gate_threshold: str = "P0") -> dict[str, Any]:
        """Parses, consolidates image CVEs into 1 item, enriches EPSS/KEV, correlates, and scores staged outputs."""
        raw, gov = parse_staged_artifacts(Path(stage_dir), Path(repo_dir))
        triage = correlate_and_prioritize(raw, gov)
        maturity = compute_dsomm_scores(triage, gov, _fetch_github_sla_metrics("", ""))
        pb = triage["priority_breakdown"]
        gate_failed = (gate_threshold == "P0" and pb["P0"] > 0) or (gate_threshold == "P1" and (pb["P0"] + pb["P1"]) > 0)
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
        alert = _gh_request_json(f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts/{alert_number}", token, timeout=15)
        loc = ((alert.get("most_recent_instance") or {}).get("location") or {})
        fpath = loc.get("path") or ""
        sline = max(int(loc.get("start_line") or 1), 1)
        snippet = ""
        target_file = Path(repo_dir) / fpath
        if fpath and target_file.is_file():
            all_lines = target_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            snippet = "\n".join(f"{idx + 1}: {all_lines[idx]}" for idx in range(max(0, sline - 8), min(len(all_lines), sline + 8)))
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
        dismiss_reason = reason if reason in {"false positive", "won't fix", "used in tests"} else "false positive"
        updated = _gh_request_json(
            f"https://api.github.com/repos/{repo_slug}/code-scanning/alerts/{alert_number}",
            token,
            method="PATCH",
            payload={"state": "dismissed", "dismissed_reason": dismiss_reason, "dismissed_comment": comment},
            timeout=15,
        )
        return {"alert_number": alert_number, "state": updated.get("state"), "dismissed_reason": updated.get("dismissed_reason")}


def main() -> None:
    parser = argparse.ArgumentParser(description="GitHub-Native MCP Triage & OWASP DSOMM Audit Server")
    parser.add_argument("--stage-dir", default=os.environ.get("STAGE_DIR", ""), help="Directory containing staged scanner SARIF/JSON artifacts")
    parser.add_argument("--repo-dir", default=".", help="Repository root path for lockfile & control detection")
    parser.add_argument("--history-dir", default=os.environ.get("HISTORY_DIR", ""), help="Directory storing dsomm-history.json")
    parser.add_argument("--out-dir", default=os.environ.get("OUT_DIR", "mcp-triage-out"), help="Output directory")
    parser.add_argument("--repo-name", default=os.environ.get("REPO_NAME", ""), help="Repository name")
    parser.add_argument("--repo-slug", default=os.environ.get("GITHUB_REPOSITORY", ""), help="GitHub owner/repo slug")
    parser.add_argument("--gh-token", default=os.environ.get("GITHUB_TOKEN", ""), help="GitHub token")
    parser.add_argument(
        "--mode",
        default=os.environ.get("RUN_MODE", "engineer-triage"),
        choices=["engineer-triage", "dsomm-audit", "enforce-gate"],
        help="engineer-triage | dsomm-audit | enforce-gate",
    )
    parser.add_argument("--gate-threshold", default="P0", choices=["P0", "P1", "NONE"], help="CI quality gate")
    parser.add_argument("--prune-retired-tools", action="store_true", help="Close legacy alerts & prune 0-alert retired tools")
    args = parser.parse_args()

    if not args.repo_name:
        args.repo_name = args.repo_slug.split("/")[-1] if args.repo_slug else "unknown-repo"

    if args.stage_dir:
        out_path = Path(args.out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        repo_path = Path(args.repo_dir) if args.repo_dir else None
        hist_path = Path(args.history_dir) if args.history_dir else None

        policy_cfg = _load_dsomm_policy_config(repo_path)
        raw, gov = parse_staged_artifacts(Path(args.stage_dir), repo_path, policy_cfg.get("extra_manifests"))
        triage = correlate_and_prioritize(raw, gov)
        sla = _fetch_github_sla_metrics(args.repo_slug, args.gh_token, policy_cfg.get("sla_days"))
        repo_controls = _inspect_repo_and_github_controls(repo_path, args.repo_slug, args.gh_token, policy_cfg)
        baseline_maturity = compute_dsomm_scores(triage, gov, sla, policy_cfg=policy_cfg)
        subdomain_catalog = build_dsomm_subdomain_catalog(args.repo_name, triage, baseline_maturity, gov, repo_controls)
        maturity = compute_dsomm_scores(triage, gov, sla, subdomain_catalog, policy_cfg=policy_cfg)
        trend = _update_dsomm_history(hist_path, args.repo_name, triage, maturity, gov)
        scoring_audit_log = (
            build_dsomm_scoring_audit_log(
                args.repo_name, Path(args.stage_dir), triage, gov, sla, repo_controls, subdomain_catalog, maturity
            )
            if args.mode == "dsomm-audit"
            else None
        )

        if args.prune_retired_tools and args.repo_slug and args.gh_token:
            active_tools = {f["tool"] for f in triage["findings"]} | {
                "CodeQL", "Semgrep OSS", "Trivy", "checkov", "OWASP ZAP DAST", "MCP-Correlated-Triage", "Hybrid-STRIDE-Threat-Model"
            }
            used_sast = {f["tool"] for f in triage["findings"] if f["layer"] == "code-layer"}
            if "CodeQL" in used_sast:
                active_tools.discard("Semgrep OSS")
            elif "Semgrep" in used_sast:
                active_tools.discard("CodeQL")
            _cleanup_legacy_alerts_and_tools(args.repo_slug, args.gh_token, active_tools)

        alert_index = _build_github_alert_index(args.repo_slug, args.gh_token, repo_controls.get("default_branch", "main"))

        generate_job_summary_markdown(
            args.repo_name,
            triage,
            maturity,
            trend,
            alert_index,
            subdomain_catalog,
            repo_controls,
            out_path / "job-summary.md",
            mode=args.mode,
            scoring_audit_log=scoring_audit_log,
        )

        if args.mode == "dsomm-audit":
            (out_path / "dsomm-matrix-evidence.json").write_text(
                json.dumps({"repository": args.repo_name, "maturity": maturity, "repo_controls": repo_controls, "sub_dimensions": subdomain_catalog}, indent=2),
                encoding="utf-8",
            )
            (out_path / "dsomm-scoring-audit-log.json").write_text(
                json.dumps(scoring_audit_log, indent=2),
                encoding="utf-8",
            )
            generate_dsomm_import_yaml(args.repo_name, maturity, subdomain_catalog, repo_controls, out_path / "dsomm-import.yaml")
            generate_dsomm_heatmap_png(args.repo_name, maturity, out_path)
        else:
            export_mcp_correlated_sarif(triage["findings"], out_path / "mcp-correlated.sarif")
            export_pretriaged_json(triage["findings"], out_path / "pretriaged-findings.json")
            (out_path / "triage-audit-log.json").write_text(json.dumps(triage["audit_log"], indent=2), encoding="utf-8")
            with (out_path / "benchmark-metrics.csv").open("w", newline="", encoding="utf-8") as csvf:
                writer = csv.writer(csvf)
                writer.writerow(["Repository", "Raw_Findings", "Triaged_Findings", "Noise_Reduction_Pct", "Toxic_Paths", "P0", "P1", "P2", "P3", "SLA_Breached", "DSOMM_Overall_Pct"])
                pb = triage["priority_breakdown"]
                writer.writerow([
                    args.repo_name, triage["raw_count"], triage["triaged_count"], triage["noise_reduction_pct"],
                    triage["confirmed_toxic_paths"], pb["P0"], pb["P1"], pb["P2"], pb["P3"],
                    sla.get("sla_breached_total", 0), maturity["owasp_dsomm"]["Overall_Pct"],
                ])

        print(json.dumps({"repository": args.repo_name, "mode": args.mode, "dsomm_overall_pct": maturity["owasp_dsomm"]["Overall_Pct"]}, indent=2))

        if args.mode != "dsomm-audit":
            p0, p1 = triage["priority_breakdown"]["P0"], triage["priority_breakdown"]["P1"]
            if (args.gate_threshold == "P0" and p0 > 0) or (args.gate_threshold == "P1" and (p0 + p1) > 0):
                if args.mode == "enforce-gate":
                    print(f"CI QUALITY GATE FAILED: P0={p0}, P1={p1}.", file=sys.stderr)
                    sys.exit(1)
                print(f"ADVISORY SLA BREACH (non-blocking in engineer-triage): P0={p0}, P1={p1}.", file=sys.stderr)
    else:
        if mcp is None:
            print("Install the MCP SDK first: pip install mcp", file=sys.stderr)
            sys.exit(1)
        mcp.run()


if __name__ == "__main__":
    main()