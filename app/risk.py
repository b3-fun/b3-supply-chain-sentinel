from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from app.parsers import ParsedManifest, parse_manifest
from app.sandbox_audit import run_static_audit_payload


STRONG_COPYLEFT_TOKENS = ("AGPL", "SSPL")
COPYLEFT_TOKENS = ("GPL",)
WEAK_COPYLEFT_TOKENS = ("LGPL", "EPL", "CDDL")
UNKNOWN_LICENSE_TOKENS = ("UNKNOWN", "NOASSERTION", "NONE", "NON-STANDARD")

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "clean": 0}


def cvss_to_severity(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "clean"


def classify_licenses(licenses: list[str]) -> tuple[list[str], float]:
    """Return (license_flags, risk_points) for SPDX license identifiers."""
    if not licenses:
        return [], 0.0
    flags: list[str] = []
    penalty = 0.0
    for lic in licenses:
        upper = str(lic).upper().strip()
        if not upper:
            continue
        if any(tok in upper for tok in STRONG_COPYLEFT_TOKENS):
            if "license:strong_copyleft" not in flags:
                flags.append("license:strong_copyleft")
            penalty = max(penalty, 18.0)
        elif any(tok in upper for tok in COPYLEFT_TOKENS) and not any(
            tok in upper for tok in WEAK_COPYLEFT_TOKENS
        ):
            if "license:copyleft_gpl" not in flags:
                flags.append("license:copyleft_gpl")
            penalty = max(penalty, 12.0)
        elif any(tok in upper for tok in UNKNOWN_LICENSE_TOKENS):
            if "license:unknown" not in flags:
                flags.append("license:unknown")
            penalty = max(penalty, 6.0)
    return flags, penalty


def score_package(
    *,
    advisories: list[dict[str, Any]],
    scorecard_score: float | None = None,
    is_deprecated: bool = False,
    licenses: list[str] | None = None,
    pinned: bool = True,
    flags: list[str] | None = None,
    sandbox_findings: list[dict[str, Any]] | None = None,
) -> tuple[float, str, list[str]]:
    """Deterministic 0-100 risk score and severity tier for a single dependency."""
    out_flags = list(dict.fromkeys(flags or []))
    score = 0.0
    max_cvss = 0.0
    has_critical_finding = False
    has_high_finding = False
    has_medium_finding = False

    if advisories:
        scores = [
            float(a["cvss3_score"])
            for a in advisories
            if isinstance(a, dict) and a.get("cvss3_score") is not None
        ]
        max_cvss = max(scores) if scores else 6.5
        advisory_base = min(92.0, round(max_cvss * 9.2, 1))
        extra_adv = min(6.0, max(0, len(advisories) - 1) * 2.0)
        score += advisory_base + extra_adv
        out_flags.append(f"advisories:{len(advisories)}")

    if is_deprecated:
        score = max(score + 12.0, 45.0)
        if "deprecated" not in out_flags:
            out_flags.append("deprecated")

    if scorecard_score is not None:
        if scorecard_score < 3.0:
            score += 18.0
            out_flags.append("scorecard:critical_low")
        elif scorecard_score < 4.5:
            score += 12.0
            out_flags.append("scorecard:low")
        elif scorecard_score < 6.0:
            score += 6.0
            out_flags.append("scorecard:moderate")

    lic_flags, lic_penalty = classify_licenses(licenses or [])
    for lf in lic_flags:
        if lf not in out_flags:
            out_flags.append(lf)
    score += lic_penalty

    if "insecure_http_source" in out_flags:
        score = max(score + 20.0, 65.0)
        has_high_finding = True
    elif "unpinned_wildcard" in out_flags:
        score += 14.0
        has_medium_finding = True
    elif "direct_git_or_url_spec" in out_flags:
        score += 12.0
    elif not pinned:
        score += 6.0

    findings = sandbox_findings or []
    for f in findings:
        sev = str(f.get("severity") or "").lower()
        if sev == "critical":
            has_critical_finding = True
            score = max(score, 92.0)
        elif sev == "high":
            has_high_finding = True
            score = max(score, 75.0)
        elif sev == "medium":
            has_medium_finding = True
            score = max(score, 42.0)
        elif sev == "low":
            score = max(score, 15.0)
    if len(findings) > 1:
        score += min(8.0, (len(findings) - 1) * 4.0)

    risk_score = min(100.0, round(score, 1))
    if risk_score >= 85.0 or max_cvss >= 9.0 or has_critical_finding:
        severity = "critical"
    elif risk_score >= 65.0 or max_cvss >= 7.0 or has_high_finding:
        severity = "high"
    elif risk_score >= 35.0 or max_cvss >= 4.0 or has_medium_finding:
        severity = "medium"
    elif risk_score > 0.0:
        severity = "low"
    else:
        severity = "clean"

    return risk_score, severity, list(dict.fromkeys(out_flags))


def score_static_findings(audit_result: dict[str, Any]) -> tuple[float, str]:
    """Compute overall risk score and severity tier for manifest-level static sandbox findings."""
    findings = audit_result.get("findings") or []
    if not findings:
        return 0.0, "clean"

    rank = {"critical": 92.0, "high": 75.0, "medium": 42.0, "low": 15.0}
    sevs = [str(f.get("severity") or "low").lower() for f in findings]
    base = max(rank.get(s, 15.0) for s in sevs)
    bonus = min(8.0, max(0, len(findings) - 1) * 3.0)
    # Keep single critical/high/medium crisp when alone, cap at 100
    score = min(100.0, round(base + (0.0 if len(findings) == 1 else bonus), 1))
    if "critical" in sevs or score >= 85.0:
        tier = "critical"
    elif "high" in sevs or score >= 65.0:
        tier = "high"
    elif "medium" in sevs or score >= 35.0:
        tier = "medium"
    else:
        tier = "low"
    return score, tier


def summarize_scan(
    packages: list[dict[str, Any]],
    sandbox_audit: dict[str, Any] | None = None,
) -> dict[str, Any]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "clean": 0}
    direct_count = 0
    transitive_count = 0
    unique_advisories: set[str] = set()
    scorecards: list[float] = []
    outdated_count = 0
    deprecated_count = 0
    license_flag_count = 0
    max_pkg_risk = 0.0

    for pkg in packages:
        sev = str(pkg.get("severity") or "clean")
        if sev in counts:
            counts[sev] += 1
        if pkg.get("relation") == "INDIRECT":
            transitive_count += 1
        else:
            direct_count += 1
        for adv in pkg.get("advisories") or []:
            adv_id = adv.get("id") if isinstance(adv, dict) else str(adv)
            if adv_id:
                unique_advisories.add(adv_id)
        sc = pkg.get("scorecard_score")
        if isinstance(sc, (int, float)):
            scorecards.append(float(sc))
        if (
            pkg.get("resolved_version")
            and pkg.get("latest_version")
            and pkg["resolved_version"] != pkg["latest_version"]
        ):
            outdated_count += 1
        if pkg.get("is_deprecated"):
            deprecated_count += 1
        if any(str(f).startswith("license:") for f in (pkg.get("flags") or [])):
            license_flag_count += 1
        max_pkg_risk = max(max_pkg_risk, float(pkg.get("risk_score") or 0.0))

    sandbox_risk = 0.0
    sandbox_sev = "clean"
    sandbox_findings_count = 0
    if isinstance(sandbox_audit, dict) and sandbox_audit.get("findings"):
        sandbox_risk, sandbox_sev = score_static_findings(sandbox_audit)
        sandbox_findings_count = len(sandbox_audit.get("findings") or [])

    # Overall scan risk reflects the worst exposure plus breadth of critical/high issues
    base_risk = max(max_pkg_risk, sandbox_risk)
    breadth_boost = min(
        10.0,
        max(0, counts["critical"] - 1) * 4.0
        + counts["high"] * 1.5
        + counts["medium"] * 0.5,
    )
    overall_risk = min(100.0, round(base_risk + (breadth_boost if base_risk > 0 else 0.0), 1))

    if counts["critical"] > 0 or sandbox_sev == "critical" or overall_risk >= 85.0:
        overall_sev = "critical"
    elif counts["high"] > 0 or sandbox_sev == "high" or overall_risk >= 65.0:
        overall_sev = "high"
    elif counts["medium"] > 0 or sandbox_sev == "medium" or overall_risk >= 35.0:
        overall_sev = "medium"
    elif counts["low"] > 0 or sandbox_sev == "low" or overall_risk > 0.0:
        overall_sev = "low"
    else:
        overall_sev = "clean"

    avg_scorecard = round(sum(scorecards) / len(scorecards), 2) if scorecards else None

    return {
        "risk_score": overall_risk,
        "severity": overall_sev,
        "avg_scorecard": avg_scorecard,
        "total_packages": len(packages),
        "direct_count": direct_count,
        "transitive_count": transitive_count,
        "advisory_count": len(unique_advisories),
        "outdated_count": outdated_count,
        "deprecated_count": deprecated_count,
        "license_flag_count": license_flag_count,
        "sandbox_findings_count": sandbox_findings_count,
        "counts": counts,
    }


def make_purl(ecosystem: str, name: str, version: str | None) -> str:
    eco = ecosystem.lower()
    encoded_name = quote(name, safe="/@")
    if eco == "npm" and name.startswith("@") and "/" in name:
        scope, pkg = name.split("/", 1)
        encoded_name = f"{quote(scope, safe='')}/{quote(pkg, safe='')}"
    if version:
        return f"pkg:{eco}/{encoded_name}@{quote(version, safe='')}"
    return f"pkg:{eco}/{encoded_name}"


def build_cyclonedx_sbom(
    *,
    scan_id: str,
    target_name: str,
    ecosystem: str,
    packages: list[dict[str, Any]],
    repo_url: str | None = None,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 compliant JSON SBOM with vulnerabilities and OpenSSF properties."""
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    root_ref = f"pkg:{ecosystem}/{quote(target_name, safe='')}@scanned"

    components: list[dict[str, Any]] = []
    direct_refs: list[str] = []
    vuln_map: dict[str, dict[str, Any]] = {}

    for pkg in packages:
        ver = pkg.get("resolved_version") or pkg.get("latest_version") or "unknown"
        purl = make_purl(pkg.get("ecosystem") or ecosystem, pkg["name"], ver if ver != "unknown" else None)
        bom_ref = f"{purl}#{pkg.get('relation', 'DIRECT').lower()}"
        if pkg.get("relation") != "INDIRECT":
            direct_refs.append(bom_ref)

        licenses_arr = [
            {"license": {"id": lic}}
            for lic in (pkg.get("licenses") or [])
            if isinstance(lic, str) and lic.strip()
        ]
        props = [
            {"name": "b3iq:relation", "value": str(pkg.get("relation") or "DIRECT")},
            {"name": "b3iq:risk_score", "value": str(pkg.get("risk_score") or 0.0)},
            {"name": "b3iq:severity", "value": str(pkg.get("severity") or "clean")},
        ]
        if pkg.get("latest_version"):
            props.append({"name": "b3iq:latest_version", "value": str(pkg["latest_version"])})
        if pkg.get("scorecard_score") is not None:
            props.append({"name": "openssf:scorecard", "value": str(pkg["scorecard_score"])})
        if pkg.get("is_deprecated"):
            props.append({"name": "b3iq:deprecated", "value": "true"})

        comp: dict[str, Any] = {
            "type": "library",
            "bom-ref": bom_ref,
            "name": pkg["name"],
            "version": ver,
            "purl": purl,
            "properties": props,
        }
        if licenses_arr:
            comp["licenses"] = licenses_arr
        if pkg.get("source_repo") or pkg.get("homepage"):
            refs = []
            if pkg.get("source_repo"):
                refs.append({"type": "vcs", "url": pkg["source_repo"]})
            if pkg.get("homepage"):
                refs.append({"type": "website", "url": pkg["homepage"]})
            comp["externalReferences"] = refs
        components.append(comp)

        for adv in pkg.get("advisories") or []:
            if not isinstance(adv, dict) or not adv.get("id"):
                continue
            adv_id = adv["id"]
            if adv_id not in vuln_map:
                ratings = []
                if adv.get("cvss3_score") is not None:
                    ratings.append(
                        {
                            "score": adv["cvss3_score"],
                            "severity": cvss_to_severity(float(adv["cvss3_score"])),
                            "method": "CVSSv31",
                            "vector": adv.get("cvss3_vector") or "",
                        }
                    )
                vuln_map[adv_id] = {
                    "id": adv_id,
                    "source": {"name": "OSV / deps.dev", "url": adv.get("url") or ""},
                    "description": adv.get("title") or "",
                    "ratings": ratings,
                    "advisories": [{"url": adv["url"]}] if adv.get("url") else [],
                    "affects": [],
                }
            vuln_map[adv_id]["affects"].append({"ref": bom_ref})

    metadata: dict[str, Any] = {
        "timestamp": now,
        "tools": [
            {
                "vendor": "B3IQ",
                "name": "b3-supply-chain-sentinel",
                "version": "1.0.0",
            }
        ],
        "component": {
            "type": "application",
            "bom-ref": root_ref,
            "name": target_name,
        },
        "properties": [{"name": "b3iq:scan_id", "value": scan_id}],
    }
    if repo_url:
        metadata["component"]["externalReferences"] = [{"type": "vcs", "url": repo_url}]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'b3iq:sentinel:{scan_id}')}",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": direct_refs}],
        "vulnerabilities": list(vuln_map.values()),
    }


def compute_sbom_diff(
    previous_packages: list[dict[str, Any]],
    current_packages: list[dict[str, Any]],
    *,
    previous_scan_id: str | None = None,
    previous_risk_score: float | None = None,
    current_risk_score: float | None = None,
) -> dict[str, Any]:
    """Compare two SBOM snapshots and surface added, removed, changed versions, and CVE deltas."""
    def _index(pkgs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for p in pkgs:
            name = str(p.get("name") or "")
            if not name:
                continue
            ver = p.get("resolved_version") or p.get("version") or ""
            advs = []
            for a in p.get("advisories") or []:
                advs.append(a["id"] if isinstance(a, dict) and a.get("id") else str(a))
            out[name] = {"name": name, "version": str(ver), "advisories": sorted(set(advs))}
        return out

    prev_map = _index(previous_packages)
    curr_map = _index(current_packages)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    version_changed: list[dict[str, Any]] = []

    prev_advs: set[str] = set()
    curr_advs: set[str] = set()
    for p in prev_map.values():
        prev_advs.update(p["advisories"])
    for p in curr_map.values():
        curr_advs.update(p["advisories"])

    for name, curr in sorted(curr_map.items()):
        if name not in prev_map:
            added.append({"name": name, "version": curr["version"]})
        elif prev_map[name]["version"] != curr["version"]:
            version_changed.append(
                {
                    "name": name,
                    "from": prev_map[name]["version"],
                    "to": curr["version"],
                }
            )
    for name, prev in sorted(prev_map.items()):
        if name not in curr_map:
            removed.append({"name": name, "version": prev["version"]})

    new_advisories = sorted(curr_advs - prev_advs)
    resolved_advisories = sorted(prev_advs - curr_advs)
    risk_delta = (
        round(float(current_risk_score) - float(previous_risk_score), 1)
        if previous_risk_score is not None and current_risk_score is not None
        else None
    )

    return {
        "previous_scan_id": previous_scan_id,
        "added": added,
        "removed": removed,
        "version_changed": version_changed,
        "new_advisories": new_advisories,
        "resolved_advisories": resolved_advisories,
        "risk_delta": risk_delta,
    }


def generate_upgrade_diff(manifest: ParsedManifest, packages: list[dict[str, Any]]) -> str:
    """Produce a copyable unified manifest upgrade diff for direct packages needing updates."""
    pkg_lookup = {
        p["name"].lower(): p
        for p in packages
        if p.get("relation") != "INDIRECT"
    }
    diff_lines = [
        f"--- a/{manifest.filename}",
        f"+++ b/{manifest.filename}",
    ]
    changes = 0
    for dep in manifest.dependencies:
        info = pkg_lookup.get(dep.name.lower())
        if not info:
            continue
        latest = info.get("latest_version")
        current = info.get("resolved_version") or dep.requested_version
        needs_upgrade = bool(
            latest
            and (
                (current and current != latest and (info.get("advisories") or info.get("is_deprecated") or info.get("risk_score", 0) >= 35))
                or (not dep.pinned and info.get("risk_score", 0) >= 35)
            )
        )
        if not needs_upgrade:
            continue
        changes += 1
        if manifest.ecosystem == "npm":
            old_line = f'    "{dep.name}": "{dep.spec}",'
            new_line = f'    "{dep.name}": "{latest}",'
        elif manifest.ecosystem == "cargo":
            old_line = f'{dep.name} = "{dep.spec}"'
            new_line = f'{dep.name} = "={latest}"'
        elif manifest.filename.endswith(".toml"):
            old_line = f'    "{dep.name}{dep.spec}",'
            new_line = f'    "{dep.name}=={latest}",'
        else:
            old_line = dep.source_line or f"{dep.name}{dep.spec}"
            new_line = f"{dep.name}=={latest}"

        reason_bits = []
        if info.get("advisories"):
            reason_bits.append(f"{len(info['advisories'])} advisory(ies)")
        if info.get("is_deprecated"):
            reason_bits.append("deprecated")
        if not dep.pinned:
            reason_bits.append("pin exact")
        comment = f" # {', '.join(reason_bits)}" if reason_bits else ""
        diff_lines.append(f"-{old_line}")
        diff_lines.append(f"+{new_line}{comment}")

    if changes == 0:
        return f"# No mandatory version upgrades flagged in {manifest.filename}."
    return "\n".join(diff_lines)


def render_markdown_report(scan: dict[str, Any]) -> str:
    """Render a crisp, standalone Markdown security audit report for export."""
    counts = scan.get("counts") or {}
    lines = [
        f"# Supply Chain Sentinel Audit: `{scan.get('target_name')}`",
        "",
        f"- **Scan ID:** `{scan.get('id')}`",
        f"- **Ecosystem:** `{scan.get('ecosystem')}` (`{scan.get('manifest_filename') or 'manifest'}`)",
        f"- **Overall Risk Score:** **{scan.get('risk_score')}/100** (`{str(scan.get('severity')).upper()}`)",
        f"- **Average OpenSSF Scorecard:** `{scan.get('avg_scorecard') if scan.get('avg_scorecard') is not None else 'N/A'}` / 10",
        f"- **Packages Audited:** {scan.get('total_packages')} ({scan.get('direct_count')} direct, {scan.get('transitive_count')} transitive)",
        f"- **Advisories Found:** {scan.get('advisory_count')} (Critical: {counts.get('critical', 0)}, High: {counts.get('high', 0)}, Medium: {counts.get('medium', 0)}, Low: {counts.get('low', 0)}, Clean: {counts.get('clean', 0)})",
    ]
    if scan.get("repo_url"):
        lines.append(f"- **Repository:** {scan['repo_url']}")
    lines.append("")

    if scan.get("executive_report"):
        lines.extend(["## Executive Summary & Remediation Plan", "", scan["executive_report"], ""])

    if scan.get("upgrade_diff"):
        lines.extend(["## Recommended Manifest Upgrade Diff", "", "```diff", scan["upgrade_diff"], "```", ""])

    lines.extend(
        [
            "## Dependency Risk Matrix",
            "",
            "| Package | Relation | Version | Latest | Advisories | Scorecard | License | Severity | Risk |",
            "|---|---|---|---|---:|---:|---|---|---:|",
        ]
    )
    for pkg in scan.get("packages") or []:
        adv_count = len(pkg.get("advisories") or [])
        sc = f"{pkg['scorecard_score']:.1f}" if isinstance(pkg.get("scorecard_score"), (int, float)) else "-"
        lics = ", ".join(pkg.get("licenses") or []) or "-"
        lines.append(
            f"| `{pkg['name']}` | {pkg.get('relation', 'DIRECT')} | `{pkg.get('resolved_version') or pkg.get('spec') or '-'}` | "
            f"`{pkg.get('latest_version') or '-'}` | {adv_count} | {sc} | {lics} | {str(pkg.get('severity', 'clean')).upper()} | {pkg.get('risk_score', 0):.1f} |"
        )
    lines.append("")

    sandbox_audit = scan.get("sandbox_audit")
    if isinstance(sandbox_audit, dict) and sandbox_audit.get("findings"):
        lines.extend(
            [
                "## Isolated Firecracker Sandbox Static Findings",
                "",
                f"- **Sandbox ID:** `{sandbox_audit.get('sandbox_id') or 'n/a'}` (`egress: deny`, zero secrets, deleted: `{sandbox_audit.get('deleted')}`)",
                "",
            ]
        )
        for f in sandbox_audit["findings"]:
            lines.append(
                f"- **[{str(f.get('severity')).upper()}] `{f.get('rule')}`** (`{f.get('location')}`): {f.get('message')} — *Remediation:* {f.get('remediation')}"
            )
        lines.append("")

    return "\n".join(lines)


def evaluate_case(payload: dict[str, Any]) -> dict[str, Any]:
    """Deterministic evaluator for POST /api/eval and b3iq.yaml sbom-triage evals."""
    # Support both direct case input and wrapped {"input": {...}} envelopes from eval drivers
    case = payload.get("input") if isinstance(payload.get("input"), dict) else payload
    task = str(case.get("task") or "package_risk").strip().lower()

    if task == "package_risk":
        risk_score, severity, flags = score_package(
            advisories=case.get("advisories") or [],
            scorecard_score=case.get("scorecard_score"),
            is_deprecated=bool(case.get("is_deprecated")),
            licenses=case.get("licenses") or [],
            pinned=bool(case.get("pinned", True)),
            flags=case.get("flags") or [],
            sandbox_findings=case.get("sandbox_findings") or [],
        )
        return {"task": task, "risk_score": risk_score, "severity": severity, "flags": flags}

    if task == "static_audit":
        parsed = parse_manifest(
            str(case.get("manifest_text") or ""),
            ecosystem=str(case.get("ecosystem") or "auto"),
        )
        audit = run_static_audit_payload(
            {
                "ecosystem": parsed.ecosystem,
                "scripts": parsed.scripts,
                "dependencies": [
                    {
                        "name": d.name,
                        "spec": d.spec,
                        "pinned": d.pinned,
                        "flags": d.flags,
                    }
                    for d in parsed.dependencies
                ],
                "metadata": parsed.metadata,
                "extra_files": case.get("extra_files") or {},
            }
        )
        risk_score, severity = score_static_findings(audit)
        return {
            "task": task,
            "ecosystem": parsed.ecosystem,
            "risk_score": risk_score,
            "severity": severity,
            "findings_count": audit["findings_count"],
            "rules": [f["rule"] for f in audit["findings"]],
        }

    if task == "parse_manifest":
        parsed = parse_manifest(
            str(case.get("manifest_text") or ""),
            ecosystem=str(case.get("ecosystem") or "auto"),
        )
        unpinned = sum(1 for d in parsed.dependencies if not d.pinned)
        risk_score = min(100.0, round(unpinned * 10.0, 1))
        severity = "clean" if risk_score == 0 else ("low" if risk_score < 35 else "medium")
        return {
            "task": task,
            "ecosystem": parsed.ecosystem,
            "filename": parsed.filename,
            "dependency_count": len(parsed.dependencies),
            "unpinned_count": unpinned,
            "risk_score": risk_score,
            "severity": severity,
        }

    if task == "sbom_diff":
        prev = case.get("previous") if isinstance(case.get("previous"), dict) else {}
        curr = case.get("current") if isinstance(case.get("current"), dict) else {}
        diff = compute_sbom_diff(prev.get("packages") or [], curr.get("packages") or [])
        new_adv = len(diff["new_advisories"])
        if new_adv > 0:
            risk_score = min(100.0, round(60.0 + new_adv * 12.0, 1))
            severity = "high" if risk_score < 85.0 else "critical"
        elif diff["version_changed"] or diff["added"]:
            risk_score = 15.0
            severity = "low"
        else:
            risk_score = 0.0
            severity = "clean"
        return {
            "task": task,
            "risk_score": risk_score,
            "severity": severity,
            "diff": diff,
        }

    raise ValueError(f"Unsupported eval task: {task}")
