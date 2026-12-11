from __future__ import annotations

import json
import re
from typing import Any


# Canonical high-value packages per ecosystem for Damerau-Levenshtein typosquat checks.
CANONICAL_PACKAGES: dict[str, tuple[str, ...]] = {
    "npm": (
        "react", "react-dom", "next", "express", "lodash", "axios", "typescript",
        "webpack", "vite", "eslint", "prettier", "zod", "chalk", "commander",
        "dotenv", "jsonwebtoken", "bcrypt", "mongoose", "prisma", "tailwindcss",
        "yargs", "minimist", "semver", "moment", "dayjs", "uuid", "ws", "got",
        "node-fetch", "cheerio", "puppeteer", "playwright", "sequelize", "knex",
    ),
    "pypi": (
        "requests", "urllib3", "fastapi", "uvicorn", "pydantic", "django", "flask",
        "numpy", "pandas", "scipy", "scikit-learn", "torch", "transformers",
        "httpx", "aiohttp", "cryptography", "pyjwt", "pyyaml", "pillow", "boto3",
        "sqlalchemy", "celery", "redis", "pytest", "click", "rich", "colorama",
        "jinja2", "markupsafe", "certifi", "setuptools", "wheel", "pip", "openai",
    ),
    "cargo": (
        "serde", "serde_json", "tokio", "reqwest", "axum", "actix-web", "clap",
        "anyhow", "thiserror", "tracing", "hyper", "rand", "regex", "chrono",
        "uuid", "sqlx", "diesel", "rayon", "futures", "bytes", "tonic", "prost",
        "openssl", "rustls", "ring", "sha2", "base64", "toml", "log", "env_logger",
    ),
}

LIFECYCLE_SCRIPT_KEYS = {
    "preinstall",
    "install",
    "postinstall",
    "preuninstall",
    "uninstall",
    "postuninstall",
    "preprepare",
    "prepare",
    "postprepare",
    "prepublish",
    "prepublishonly",
}

DANGEROUS_HOOK_PATTERNS: list[tuple[str, str, str, str]] = [
    (
        "remote_shell_pipe",
        "critical",
        r"(?:curl|wget|fetch|iwr|invoke-webrequest)\b[^|\n]{0,200}\|\s*(?:sh|bash|zsh|dash|python|python3|node|perl|pwsh|powershell)\b",
        "Downloads remote content and pipes directly into a shell or interpreter.",
    ),
    (
        "shell_subshell_exec",
        "critical",
        r"\b(?:bash|sh|zsh)\s+-c\b.*(?:http://|https://|base64|/dev/tcp|nc\s|ncat|mkfifo)",
        "Spawns a subshell referencing network transfer, reverse-shell primitives, or encoded payloads.",
    ),
    (
        "obfuscated_eval",
        "critical",
        r"(?:base64\s+(?:-d|--decode)|Buffer\.from\([^)]+,\s*['\"]base64['\"]\)|atob\(|eval\s*\(|new\s+Function\s*\(|exec\s*\(\s*(?:compile|base64|bytes\.fromhex))",
        "Uses dynamic eval/exec or base64 decoding inside a lifecycle or build script.",
    ),
    (
        "secret_exfiltration",
        "critical",
        r"(?:AWS_SECRET|AWS_ACCESS_KEY|NPM_TOKEN|GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|~/.ssh|\.ssh/id_|/etc/passwd|\.npmrc|\.aws/credentials|process\.env\b.*(?:http|fetch|curl|dns))",
        "References sensitive credentials, SSH keys, or environment secrets inside build/install scripts.",
    ),
    (
        "raw_ip_endpoint",
        "high",
        r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?",
        "Connects directly to a hardcoded IPv4 address instead of a named domain.",
    ),
    (
        "inline_interpreter_network",
        "high",
        r"\b(?:node\s+-e|python3?\s+-c)\b.*(?:http|https|child_process|subprocess|os\.system|socket|urllib|fetch)",
        "Executes inline interpreter code with process-spawning or network primitives.",
    ),
]

PYTHON_SETUP_PATTERNS: list[tuple[str, str, str, str]] = [
    (
        "setup_cmdclass_hook",
        "high",
        r"\bcmdclass\s*=\s*\{[^}]*(?:install|develop|egg_info|build_py)",
        "Overrides setuptools install/develop cmdclass to execute arbitrary Python during pip install.",
    ),
    (
        "setup_subprocess_exec",
        "high",
        r"\b(?:os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_output|check_call))\s*\(",
        "Executes external OS commands from setup.py or build hooks.",
    ),
    (
        "setup_encoded_exec",
        "critical",
        r"\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex)",
        "Decodes and executes obfuscated bytecode/payload during package installation.",
    ),
]

CARGO_BUILD_PATTERNS: list[tuple[str, str, str, str]] = [
    (
        "build_rs_command_exec",
        "high",
        r"Command::new\s*\(\s*\"(?:sh|bash|cmd|powershell|curl|wget|python|python3)\"",
        "Cargo build.rs invokes shell or network download tools at compile time.",
    ),
    (
        "build_rs_network",
        "high",
        r"(?:TcpStream::connect|reqwest::|ureq::|http://\d{1,3}\.)",
        "Cargo build.rs initiates outbound network connections during compilation.",
    ),
]


def _damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 3
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def run_static_audit_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Pure static manifest/script analyzer (same logic shipped to the Firecracker sandbox)."""
    ecosystem = str(payload.get("ecosystem") or "npm").lower()
    scripts = payload.get("scripts") if isinstance(payload.get("scripts"), dict) else {}
    dependencies = payload.get("dependencies") if isinstance(payload.get("dependencies"), list) else []
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    extra_files = payload.get("extra_files") if isinstance(payload.get("extra_files"), dict) else {}

    findings: list[dict[str, Any]] = []
    seen_ids: set[tuple[str, str, str]] = set()

    def add_finding(
        *,
        rule: str,
        severity: str,
        package: str | None,
        location: str,
        evidence: str,
        message: str,
        remediation: str,
    ) -> None:
        key = (rule, package or "", location)
        if key in seen_ids:
            return
        seen_ids.add(key)
        findings.append(
            {
                "rule": rule,
                "severity": severity,
                "package": package,
                "location": location,
                "evidence": evidence[:240],
                "message": message,
                "remediation": remediation,
            }
        )

    # 1. npm lifecycle hooks & script inspection
    for script_name, script_cmd in scripts.items():
        s_lower = script_name.strip().lower()
        cmd = str(script_cmd)
        matched_danger = False
        for rule_id, sev, pattern, desc in DANGEROUS_HOOK_PATTERNS:
            if re.search(pattern, cmd, re.IGNORECASE):
                matched_danger = True
                add_finding(
                    rule=rule_id,
                    severity=sev,
                    package=None,
                    location=f"scripts.{script_name}",
                    evidence=cmd,
                    message=f"Script '{script_name}': {desc}",
                    remediation="Remove network/shell execution from package scripts; audit with npm install --ignore-scripts.",
                )
        if s_lower in LIFECYCLE_SCRIPT_KEYS and not matched_danger:
            add_finding(
                rule="lifecycle_install_hook",
                severity="medium",
                package=None,
                location=f"scripts.{script_name}",
                evidence=cmd,
                message=f"Lifecycle hook '{script_name}' executes automatically during package installation.",
                remediation="Verify hook necessity and run CI installs with --ignore-scripts where possible.",
            )

    # 2. PyPI custom index URLs (dependency confusion)
    extra_indexes = metadata.get("extra_index_urls") or []
    for idx_url in extra_indexes:
        add_finding(
            rule="extra_index_dependency_confusion",
            severity="high",
            package=None,
            location="requirements.txt:--extra-index-url",
            evidence=str(idx_url),
            message="Uses --extra-index-url, exposing installs to public PyPI dependency confusion if internal package names collide.",
            remediation="Replace --extra-index-url with a single private proxy --index-url or pin hashes (--require-hashes).",
        )

    # 3. Cargo build.rs / proc-macro flags
    if ecosystem == "cargo":
        build_script = metadata.get("build_script")
        if build_script and str(build_script).lower() not in {"false", "none"}:
            add_finding(
                rule="cargo_build_script_hook",
                severity="medium",
                package=None,
                location="Cargo.toml:[package].build",
                evidence=f'build = "{build_script}"',
                message="Declares a Cargo build script that executes arbitrary Rust code on the host during cargo build.",
                remediation="Inspect build.rs for network/shell calls and build inside an egress-denied sandbox.",
            )
        if metadata.get("proc_macro"):
            add_finding(
                rule="cargo_proc_macro",
                severity="low",
                package=None,
                location="Cargo.toml:[lib].proc-macro",
                evidence="proc-macro = true",
                message="Crate exports procedural macros that execute arbitrary code at compile time.",
                remediation="Pin exact crate versions in Cargo.lock and audit macro source before upgrading.",
            )

    # 4. Extra files (setup.py, build.rs)
    for fname, content in extra_files.items():
        if not isinstance(content, str) or not content.strip():
            continue
        fl = fname.lower()
        if fl.endswith("setup.py"):
            for rule_id, sev, pattern, desc in PYTHON_SETUP_PATTERNS:
                m = re.search(pattern, content, re.IGNORECASE | re.DOTALL)
                if m:
                    add_finding(
                        rule=rule_id,
                        severity=sev,
                        package=None,
                        location=fname,
                        evidence=m.group(0),
                        message=desc,
                        remediation="Migrate to declarative PEP 621 pyproject.toml and remove imperative setup.py install hooks.",
                    )
        elif fl.endswith("build.rs"):
            for rule_id, sev, pattern, desc in CARGO_BUILD_PATTERNS:
                m = re.search(pattern, content, re.IGNORECASE)
                if m:
                    add_finding(
                        rule=rule_id,
                        severity=sev,
                        package=None,
                        location=fname,
                        evidence=m.group(0),
                        message=desc,
                        remediation="Remove compile-time shell/network operations from build.rs.",
                    )

    # 5. Per-dependency static checks (typosquatting, insecure HTTP, wildcards, direct git URLs)
    canonicals = CANONICAL_PACKAGES.get(ecosystem, ())
    unpinned_count = 0
    for dep in dependencies:
        if not isinstance(dep, dict):
            continue
        name = str(dep.get("name") or "").strip()
        spec = str(dep.get("spec") or "").strip()
        pinned = bool(dep.get("pinned"))
        dep_flags = dep.get("flags") if isinstance(dep.get("flags"), list) else []
        if not pinned:
            unpinned_count += 1

        if "insecure_http_source" in dep_flags or spec.startswith("http://"):
            add_finding(
                rule="insecure_http_dependency",
                severity="high",
                package=name,
                location=f"dependency:{name}",
                evidence=f"{name} -> {spec}",
                message=f"Dependency '{name}' fetches source over unencrypted HTTP, allowing MITM tampering.",
                remediation="Switch to an HTTPS registry version pinned with a cryptographic hash or lockfile.",
            )
        elif "unpinned_wildcard" in dep_flags or spec in {"*", "latest"}:
            add_finding(
                rule="unpinned_wildcard_spec",
                severity="medium",
                package=name,
                location=f"dependency:{name}",
                evidence=f"{name} -> {spec or '*'}",
                message=f"Dependency '{name}' uses an unbounded wildcard spec, pulling unvetted upstream releases.",
                remediation="Pin an exact audited version and commit the ecosystem lockfile.",
            )
        elif "direct_git_or_url_spec" in dep_flags and not re.search(r"#[0-9a-f]{40}\b", spec):
            add_finding(
                rule="unpinned_git_reference",
                severity="medium",
                package=name,
                location=f"dependency:{name}",
                evidence=f"{name} -> {spec}",
                message=f"Dependency '{name}' points to a mutable git/URL reference without a 40-char commit SHA.",
                remediation="Pin the dependency to an immutable 40-character git commit hash or published registry version.",
            )

        # Typosquat check (skip scoped @org/pkg prefixes for distance against unscoped names)
        base_name = name.lower().replace("_", "-")
        if "/" not in base_name and len(base_name) >= 4 and base_name not in canonicals:
            for target in canonicals:
                if abs(len(base_name) - len(target)) > 1:
                    continue
                dist = _damerau_levenshtein(base_name, target)
                if dist == 1:
                    add_finding(
                        rule="typosquat_candidate",
                        severity="high",
                        package=name,
                        location=f"dependency:{name}",
                        evidence=f"{name} (edit distance 1 from '{target}')",
                        message=f"Package '{name}' is 1 edit away from popular {ecosystem} package '{target}' (potential typosquat).",
                        remediation=f"Confirm whether '{target}' was intended; verify publisher identity before installing.",
                    )
                    break

    total_deps = len(dependencies)
    unpinned_ratio = round(unpinned_count / total_deps, 3) if total_deps else 0.0
    if total_deps >= 3 and unpinned_ratio >= 0.75:
        add_finding(
            rule="weak_version_pinning",
            severity="low",
            package=None,
            location="manifest:pinning",
            evidence=f"{unpinned_count}/{total_deps} dependencies unpinned ({int(unpinned_ratio * 100)}%)",
            message="Most direct dependencies use floating ranges instead of exact pinned versions.",
            remediation="Enforce lockfile-frozen installs (npm ci / pip --require-hashes / cargo --locked).",
        )

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f["severity"], 0), f["rule"], f["package"] or ""))

    return {
        "engine": "sentinel-static-inspector-v1",
        "ecosystem": ecosystem,
        "findings_count": len(findings),
        "unpinned_count": unpinned_count,
        "total_dependencies": total_deps,
        "unpinned_ratio": unpinned_ratio,
        "findings": findings,
    }


def build_sandbox_inspector_script() -> str:
    """Self-contained zero-dependency Python 3 inspector uploaded into the egress:deny Firecracker sandbox."""
    canonicals_json = json.dumps(CANONICAL_PACKAGES)
    lifecycle_json = json.dumps(sorted(LIFECYCLE_SCRIPT_KEYS))
    danger_json = json.dumps(DANGEROUS_HOOK_PATTERNS)
    py_setup_json = json.dumps(PYTHON_SETUP_PATTERNS)
    cargo_json = json.dumps(CARGO_BUILD_PATTERNS)

    return f'''#!/usr/bin/env python3
"""Isolated static supply-chain inspector (runs inside egress:deny Firecracker sandbox)."""
import json
import os
import platform
import re
import socket
import sys
import time

CANONICAL_PACKAGES = {canonicals_json}
LIFECYCLE_SCRIPT_KEYS = set({lifecycle_json})
DANGEROUS_HOOK_PATTERNS = {danger_json}
PYTHON_SETUP_PATTERNS = {py_setup_json}
CARGO_BUILD_PATTERNS = {cargo_json}


def damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    if abs(la - lb) > 2:
        return 3
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def main() -> int:
    started = time.perf_counter()
    if len(sys.argv) < 2:
        print(json.dumps({{"error": "missing payload path"}}))
        return 2
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        payload = json.load(fh)

    ecosystem = str(payload.get("ecosystem") or "npm").lower()
    scripts = payload.get("scripts") if isinstance(payload.get("scripts"), dict) else {{}}
    dependencies = payload.get("dependencies") if isinstance(payload.get("dependencies"), list) else []
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {{}}
    extra_files = payload.get("extra_files") if isinstance(payload.get("extra_files"), dict) else {{}}

    findings = []
    seen = set()

    def add_finding(rule, severity, package, location, evidence, message, remediation):
        key = (rule, package or "", location)
        if key in seen:
            return
        seen.add(key)
        findings.append({{
            "rule": rule,
            "severity": severity,
            "package": package,
            "location": location,
            "evidence": str(evidence)[:240],
            "message": message,
            "remediation": remediation,
        }})

    for script_name, script_cmd in scripts.items():
        s_lower = str(script_name).strip().lower()
        cmd = str(script_cmd)
        matched = False
        for rule_id, sev, pattern, desc in DANGEROUS_HOOK_PATTERNS:
            if re.search(pattern, cmd, re.IGNORECASE):
                matched = True
                add_finding(
                    rule_id,
                    sev,
                    None,
                    f"scripts.{{script_name}}",
                    cmd,
                    f"Script '{{script_name}}': {{desc}}",
                    "Remove network/shell execution from package scripts; audit with npm install --ignore-scripts.",
                )
        if s_lower in LIFECYCLE_SCRIPT_KEYS and not matched:
            add_finding(
                "lifecycle_install_hook",
                "medium",
                None,
                f"scripts.{{script_name}}",
                cmd,
                f"Lifecycle hook '{{script_name}}' executes automatically during package installation.",
                "Verify hook necessity and run CI installs with --ignore-scripts where possible.",
            )

    for idx_url in metadata.get("extra_index_urls") or []:
        add_finding(
            "extra_index_dependency_confusion",
            "high",
            None,
            "requirements.txt:--extra-index-url",
            str(idx_url),
            "Uses --extra-index-url, exposing installs to public PyPI dependency confusion if internal package names collide.",
            "Replace --extra-index-url with a single private proxy --index-url or pin hashes (--require-hashes).",
        )

    if ecosystem == "cargo":
        build_script = metadata.get("build_script")
        if build_script and str(build_script).lower() not in {{"false", "none"}}:
            add_finding(
                "cargo_build_script_hook",
                "medium",
                None,
                "Cargo.toml:[package].build",
                f'build = "{{build_script}}"',
                "Declares a Cargo build script that executes arbitrary Rust code on the host during cargo build.",
                "Inspect build.rs for network/shell calls and build inside an egress-denied sandbox.",
            )
        if metadata.get("proc_macro"):
            add_finding(
                "cargo_proc_macro",
                "low",
                None,
                "Cargo.toml:[lib].proc-macro",
                "proc-macro = true",
                "Crate exports procedural macros that execute arbitrary code at compile time.",
                "Pin exact crate versions in Cargo.lock and audit macro source before upgrading.",
            )

    for fname, content in extra_files.items():
        if not isinstance(content, str) or not content.strip():
            continue
        fl = fname.lower()
        if fl.endswith("setup.py"):
            for rule_id, sev, pattern, desc in PYTHON_SETUP_PATTERNS:
                m = re.search(pattern, content, re.IGNORECASE | re.DOTALL)
                if m:
                    add_finding(
                        rule_id,
                        sev,
                        None,
                        fname,
                        m.group(0),
                        desc,
                        "Migrate to declarative PEP 621 pyproject.toml and remove imperative setup.py install hooks.",
                    )
        elif fl.endswith("build.rs"):
            for rule_id, sev, pattern, desc in CARGO_BUILD_PATTERNS:
                m = re.search(pattern, content, re.IGNORECASE)
                if m:
                    add_finding(
                        rule_id,
                        sev,
                        None,
                        fname,
                        m.group(0),
                        desc,
                        "Remove compile-time shell/network operations from build.rs.",
                    )

    canonicals = CANONICAL_PACKAGES.get(ecosystem, [])
    unpinned_count = 0
    for dep in dependencies:
        if not isinstance(dep, dict):
            continue
        name = str(dep.get("name") or "").strip()
        spec = str(dep.get("spec") or "").strip()
        pinned = bool(dep.get("pinned"))
        dep_flags = dep.get("flags") if isinstance(dep.get("flags"), list) else []
        if not pinned:
            unpinned_count += 1

        if "insecure_http_source" in dep_flags or spec.startswith("http://"):
            add_finding(
                "insecure_http_dependency",
                "high",
                name,
                f"dependency:{{name}}",
                f"{{name}} -> {{spec}}",
                f"Dependency '{{name}}' fetches source over unencrypted HTTP, allowing MITM tampering.",
                "Switch to an HTTPS registry version pinned with a cryptographic hash or lockfile.",
            )
        elif "unpinned_wildcard" in dep_flags or spec in {{"*", "latest"}}:
            add_finding(
                "unpinned_wildcard_spec",
                "medium",
                name,
                f"dependency:{{name}}",
                f"{{name}} -> {{spec or '*'}}",
                f"Dependency '{{name}}' uses an unbounded wildcard spec, pulling unvetted upstream releases.",
                "Pin an exact audited version and commit the ecosystem lockfile.",
            )
        elif "direct_git_or_url_spec" in dep_flags and not re.search(r"#[0-9a-f]{{40}}\\b", spec):
            add_finding(
                "unpinned_git_reference",
                "medium",
                name,
                f"dependency:{{name}}",
                f"{{name}} -> {{spec}}",
                f"Dependency '{{name}}' points to a mutable git/URL reference without a 40-char commit SHA.",
                "Pin the dependency to an immutable 40-character git commit hash or published registry version.",
            )

        base_name = name.lower().replace("_", "-")
        if "/" not in base_name and len(base_name) >= 4 and base_name not in canonicals:
            for target in canonicals:
                if abs(len(base_name) - len(target)) > 1:
                    continue
                if damerau_levenshtein(base_name, target) == 1:
                    add_finding(
                        "typosquat_candidate",
                        "high",
                        name,
                        f"dependency:{{name}}",
                        f"{{name}} (edit distance 1 from '{{target}}')",
                        f"Package '{{name}}' is 1 edit away from popular {{ecosystem}} package '{{target}}' (potential typosquat).",
                        f"Confirm whether '{{target}}' was intended; verify publisher identity before installing.",
                    )
                    break

    total_deps = len(dependencies)
    unpinned_ratio = round(unpinned_count / total_deps, 3) if total_deps else 0.0
    if total_deps >= 3 and unpinned_ratio >= 0.75:
        add_finding(
            "weak_version_pinning",
            "low",
            None,
            "manifest:pinning",
            f"{{unpinned_count}}/{{total_deps}} dependencies unpinned ({{int(unpinned_ratio * 100)}}%)",
            "Most direct dependencies use floating ranges instead of exact pinned versions.",
            "Enforce lockfile-frozen installs (npm ci / pip --require-hashes / cargo --locked).",
        )

    sev_rank = {{"critical": 4, "high": 3, "medium": 2, "low": 1}}
    findings.sort(key=lambda f: (-sev_rank.get(f["severity"], 0), f["rule"], f["package"] or ""))

    out = {{
        "engine": "sentinel-static-inspector-v1",
        "ecosystem": ecosystem,
        "findings_count": len(findings),
        "unpinned_count": unpinned_count,
        "total_dependencies": total_deps,
        "unpinned_ratio": unpinned_ratio,
        "findings": findings,
        "isolation": {{
            "hostname": socket.gethostname(),
            "platform": platform.platform(),
            "uid": os.getuid() if hasattr(os, "getuid") else -1,
            "has_b3iq_env_secret": bool(os.environ.get("B3IQ_API_KEY")),
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }},
    }}
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''
