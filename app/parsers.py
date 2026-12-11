from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


SEMVER_RE = re.compile(r"v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)")
PEP508_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?\s*(?:@\s*(\S+)|([<>=!~].*?))?\s*$"
)
GITHUB_REPO_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})(?:/(?:tree|blob)/([^/\s]+)(?:/(.*))?)?/?$"
)


class ManifestParseError(ValueError):
    """Raised when an input manifest or repository URL cannot be parsed."""


@dataclass
class ParsedDependency:
    name: str
    ecosystem: str
    spec: str
    requested_version: str | None
    section: str = "dependencies"
    pinned: bool = False
    flags: list[str] = field(default_factory=list)
    source_line: str = ""


@dataclass
class ParsedManifest:
    ecosystem: str
    filename: str
    target_name: str
    dependencies: list[ParsedDependency]
    scripts: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    raw_text: str = ""
    extra_files: dict[str, str] = field(default_factory=dict)


@dataclass
class GitHubRepoTarget:
    owner: str
    repo: str
    branch: str | None = None
    subpath: str | None = None

    @property
    def project_id(self) -> str:
        return f"github.com/{self.owner}/{self.repo}"

    @property
    def canonical_url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"


def parse_github_url(url: str) -> GitHubRepoTarget:
    cleaned = url.strip()
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    match = GITHUB_REPO_RE.match(cleaned)
    if not match:
        raise ManifestParseError(
            "Invalid GitHub repository URL. Expected https://github.com/<owner>/<repo>."
        )
    owner, repo, branch, subpath = match.groups()
    if ".." in owner or ".." in repo:
        raise ManifestParseError("Repository owner/name contains invalid path segments.")
    if branch and (".." in branch or any(ch in branch for ch in ("?", "#", "\\"))):
        raise ManifestParseError("Repository branch contains invalid characters.")
    if subpath and (".." in subpath or subpath.startswith("/")):
        raise ManifestParseError("Repository subpath contains invalid path traversal.")
    return GitHubRepoTarget(
        owner=owner,
        repo=repo,
        branch=branch,
        subpath=subpath.strip("/") if subpath else None,
    )


def _extract_version(spec: str) -> str | None:
    cleaned = spec.strip()
    if not cleaned or cleaned in {"*", "latest", "next", "canary"}:
        return None
    if cleaned.startswith(("git+", "http://", "https://", "file:", "link:", "workspace:")):
        return None
    # For compound constraints like ">=1.2.3,<2.0.0", inspect the lower/exact bound first
    parts = [p.strip() for p in re.split(r"[,|\s]+", cleaned) if p.strip()]
    for part in parts:
        m = SEMVER_RE.search(part)
        if m:
            ver = m.group(1)
            # Normalize 2-segment npm/cargo/pypi versions gently while preserving exact text
            return ver
    return None


def _is_exact_npm_pin(spec: str) -> bool:
    s = spec.strip()
    return bool(re.fullmatch(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", s))


def _is_exact_cargo_pin(spec: str) -> bool:
    s = spec.strip()
    return bool(re.fullmatch(r"=\s*\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", s))


def _is_exact_pypi_pin(spec: str) -> bool:
    s = spec.strip()
    return bool(re.match(r"^(?:==|===)\s*[0-9A-Za-z._+-]+$", s))


def detect_ecosystem(manifest_text: str, ecosystem_hint: str = "auto", filename: str | None = None) -> tuple[str, str]:
    """Return (ecosystem, filename) from explicit hint, filename, or manifest content."""
    hint = (ecosystem_hint or "auto").strip().lower()
    fname = (filename or "").strip().lower()

    if fname.endswith("package.json"):
        return "npm", "package.json"
    if fname.endswith("cargo.toml"):
        return "cargo", "Cargo.toml"
    if fname.endswith("pyproject.toml"):
        return "pypi", "pyproject.toml"
    if fname.endswith("requirements.txt") or "requirements" in fname:
        return "pypi", filename or "requirements.txt"

    stripped = manifest_text.lstrip()
    if stripped.startswith("{"):
        return ("npm" if hint in {"auto", "npm"} else hint), "package.json"

    # Try TOML detection for pyproject.toml vs Cargo.toml
    looks_toml = any(
        marker in manifest_text
        for marker in ("[package]", "[dependencies]", "[project]", "[tool.poetry]", "[build-system]")
    )
    if looks_toml:
        if "[package]" in manifest_text or "[workspace.dependencies]" in manifest_text or hint == "cargo":
            return "cargo", "Cargo.toml"
        if "[project]" in manifest_text or "[tool.poetry]" in manifest_text or "[build-system]" in manifest_text:
            return "pypi", "pyproject.toml"

    if hint == "npm":
        return "npm", "package.json"
    if hint == "cargo":
        return "cargo", "Cargo.toml"
    if hint == "pypi":
        return "pypi", "pyproject.toml" if looks_toml else "requirements.txt"
    return "pypi", "requirements.txt"


def parse_package_json(manifest_text: str, filename: str = "package.json") -> ParsedManifest:
    try:
        data = json.loads(manifest_text)
    except json.JSONDecodeError as exc:
        raise ManifestParseError(f"Invalid package.json JSON: {exc.msg} (line {exc.lineno})") from exc
    if not isinstance(data, dict):
        raise ManifestParseError("package.json root must be a JSON object.")

    target_name = str(data.get("name") or "npm-manifest").strip() or "npm-manifest"
    scripts_raw = data.get("scripts")
    scripts = (
        {str(k): str(v) for k, v in scripts_raw.items() if isinstance(k, str) and isinstance(v, str)}
        if isinstance(scripts_raw, dict)
        else {}
    )

    deps: list[ParsedDependency] = []
    seen: set[tuple[str, str]] = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for raw_name, raw_spec in block.items():
            name = str(raw_name).strip()
            spec = str(raw_spec).strip()
            if not name:
                continue
            key = (name, section)
            if key in seen:
                continue
            seen.add(key)

            # Support npm alias syntax: "alias": "npm:real-pkg@^1.2.3"
            actual_name = name
            effective_spec = spec
            flags: list[str] = []
            if spec.startswith("npm:"):
                alias_body = spec[4:]
                at_idx = alias_body.rfind("@")
                if at_idx > 0:
                    actual_name = alias_body[:at_idx]
                    effective_spec = alias_body[at_idx + 1 :]
                else:
                    actual_name = alias_body
                    effective_spec = "*"
                flags.append(f"npm_alias:{name}->{actual_name}")

            pinned = _is_exact_npm_pin(effective_spec)
            if effective_spec in {"*", "latest", "next"} or effective_spec.startswith((">=", ">")):
                flags.append("unpinned_wildcard")
            elif effective_spec.startswith(("http://",)):
                flags.append("insecure_http_source")
            elif effective_spec.startswith(("git+", "git://", "https://", "github:")):
                flags.append("direct_git_or_url_spec")
            elif not pinned:
                flags.append("floating_range")

            deps.append(
                ParsedDependency(
                    name=actual_name,
                    ecosystem="npm",
                    spec=spec,
                    requested_version=_extract_version(effective_spec),
                    section=section,
                    pinned=pinned,
                    flags=flags,
                    source_line=f'"{name}": "{spec}"',
                )
            )

    metadata: dict[str, Any] = {
        "version": data.get("version"),
        "license": data.get("license"),
        "private": data.get("private"),
        "has_overrides": bool(data.get("overrides") or data.get("resolutions")),
    }
    return ParsedManifest(
        ecosystem="npm",
        filename=filename,
        target_name=target_name,
        dependencies=deps,
        scripts=scripts,
        metadata=metadata,
        raw_text=manifest_text,
    )


def _parse_pep508_line(raw_line: str, section: str = "dependencies") -> ParsedDependency | None:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None
    # Strip inline comments
    if " #" in line:
        line = line.split(" #", 1)[0].strip()
    # Strip hashes
    line = re.sub(r"\s+--hash=\S+", "", line).strip()
    # Strip environment markers
    if ";" in line:
        line = line.split(";", 1)[0].strip()
    if not line or line.startswith("-"):
        return None

    match = PEP508_RE.match(line)
    if not match:
        return None
    name, _extras, url_spec, version_spec = match.groups()
    name = name.strip()
    spec = (url_spec or version_spec or "*").strip()
    flags: list[str] = []
    pinned = False
    requested_version: str | None = None

    if url_spec:
        if url_spec.startswith("http://"):
            flags.append("insecure_http_source")
        else:
            flags.append("direct_git_or_url_spec")
    elif version_spec:
        pinned = _is_exact_pypi_pin(version_spec)
        requested_version = _extract_version(version_spec)
        if not pinned:
            flags.append("floating_range")
    else:
        flags.append("unpinned_wildcard")

    return ParsedDependency(
        name=name,
        ecosystem="pypi",
        spec=spec,
        requested_version=requested_version,
        section=section,
        pinned=pinned,
        flags=flags,
        source_line=raw_line.strip(),
    )


def parse_requirements_txt(manifest_text: str, filename: str = "requirements.txt") -> ParsedManifest:
    # Join backslash-continued lines
    merged_lines: list[str] = []
    buf = ""
    for line in manifest_text.splitlines():
        if line.rstrip().endswith("\\"):
            buf += line.rstrip()[:-1] + " "
        else:
            merged_lines.append((buf + line).strip())
            buf = ""
    if buf:
        merged_lines.append(buf.strip())

    deps: list[ParsedDependency] = []
    extra_indexes: list[str] = []
    index_urls: list[str] = []
    editable_refs: list[str] = []
    seen: set[str] = set()

    for line in merged_lines:
        if not line or line.startswith("#"):
            continue
        if line.startswith(("--extra-index-url", "--find-links", "-f ")):
            parts = line.split(None, 1)
            if len(parts) == 2:
                extra_indexes.append(parts[1].strip())
            continue
        if line.startswith(("--index-url", "-i ")):
            parts = line.split(None, 1)
            if len(parts) == 2:
                index_urls.append(parts[1].strip())
            continue
        if line.startswith(("-e ", "--editable ")):
            editable_refs.append(line)
            continue
        if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ", "--")):
            continue

        parsed = _parse_pep508_line(line)
        if parsed:
            norm = parsed.name.lower().replace("_", "-")
            if norm not in seen:
                seen.add(norm)
                deps.append(parsed)

    return ParsedManifest(
        ecosystem="pypi",
        filename=filename,
        target_name="python-requirements",
        dependencies=deps,
        metadata={
            "extra_index_urls": extra_indexes,
            "index_urls": index_urls,
            "editable_refs": editable_refs,
        },
        raw_text=manifest_text,
    )


def parse_pyproject_toml(manifest_text: str, filename: str = "pyproject.toml") -> ParsedManifest:
    try:
        data = tomllib.loads(manifest_text)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestParseError(f"Invalid pyproject.toml TOML: {exc}") from exc

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    poetry = (
        data.get("tool", {}).get("poetry")
        if isinstance(data.get("tool"), dict) and isinstance(data.get("tool", {}).get("poetry"), dict)
        else {}
    )
    target_name = str(project.get("name") or poetry.get("name") or "python-project").strip()

    deps: list[ParsedDependency] = []
    seen: set[tuple[str, str]] = set()

    # PEP 621 [project].dependencies
    for raw in project.get("dependencies") or []:
        if isinstance(raw, str):
            parsed = _parse_pep508_line(raw, section="dependencies")
            if parsed and (parsed.name.lower(), "dependencies") not in seen:
                seen.add((parsed.name.lower(), "dependencies"))
                deps.append(parsed)

    # PEP 621 [project.optional-dependencies]
    opt_deps = project.get("optional-dependencies")
    if isinstance(opt_deps, dict):
        for group, items in opt_deps.items():
            if not isinstance(items, list):
                continue
            for raw in items:
                if isinstance(raw, str):
                    sec = f"optional:{group}"
                    parsed = _parse_pep508_line(raw, section=sec)
                    if parsed and (parsed.name.lower(), sec) not in seen:
                        seen.add((parsed.name.lower(), sec))
                        deps.append(parsed)

    # Poetry [tool.poetry.dependencies] & groups
    def _consume_poetry_map(mapping: Any, section: str) -> None:
        if not isinstance(mapping, dict):
            return
        for pkg_name, raw_val in mapping.items():
            if pkg_name.lower() == "python":
                continue
            flags: list[str] = []
            if isinstance(raw_val, str):
                spec = raw_val.strip()
            elif isinstance(raw_val, dict):
                if raw_val.get("git"):
                    spec = str(raw_val.get("git"))
                    flags.append("insecure_http_source" if spec.startswith("http://") else "direct_git_or_url_spec")
                elif raw_val.get("url"):
                    spec = str(raw_val.get("url"))
                    flags.append("insecure_http_source" if spec.startswith("http://") else "direct_git_or_url_spec")
                else:
                    spec = str(raw_val.get("version") or "*").strip()
            else:
                continue
            pinned = bool(re.fullmatch(r"==?\s*\d+\.\d+(?:\.\d+)?.*", spec)) or bool(
                re.fullmatch(r"\d+\.\d+\.\d+(?:[a-zA-Z0-9.-]+)?", spec)
            )
            if spec == "*":
                flags.append("unpinned_wildcard")
            elif not pinned and not flags:
                flags.append("floating_range")
            key = (pkg_name.lower(), section)
            if key not in seen:
                seen.add(key)
                deps.append(
                    ParsedDependency(
                        name=pkg_name,
                        ecosystem="pypi",
                        spec=spec,
                        requested_version=_extract_version(spec),
                        section=section,
                        pinned=pinned,
                        flags=flags,
                        source_line=f'{pkg_name} = "{spec}"',
                    )
                )

    _consume_poetry_map(poetry.get("dependencies"), "dependencies")
    poetry_groups = poetry.get("group")
    if isinstance(poetry_groups, dict):
        for gname, gcfg in poetry_groups.items():
            if isinstance(gcfg, dict):
                _consume_poetry_map(gcfg.get("dependencies"), f"group:{gname}")

    build_sys = data.get("build-system") if isinstance(data.get("build-system"), dict) else {}
    return ParsedManifest(
        ecosystem="pypi",
        filename=filename,
        target_name=target_name,
        dependencies=deps,
        metadata={
            "version": project.get("version") or poetry.get("version"),
            "build_backend": build_sys.get("build-backend"),
            "build_requires": build_sys.get("requires") or [],
            "uv_sources": (
                data.get("tool", {}).get("uv", {}).get("index")
                if isinstance(data.get("tool"), dict) and isinstance(data.get("tool", {}).get("uv"), dict)
                else None
            ),
        },
        raw_text=manifest_text,
    )


def parse_cargo_toml(manifest_text: str, filename: str = "Cargo.toml") -> ParsedManifest:
    try:
        data = tomllib.loads(manifest_text)
    except tomllib.TOMLDecodeError as exc:
        raise ManifestParseError(f"Invalid Cargo.toml TOML: {exc}") from exc

    pkg_meta = data.get("package") if isinstance(data.get("package"), dict) else {}
    lib_meta = data.get("lib") if isinstance(data.get("lib"), dict) else {}
    target_name = str(pkg_meta.get("name") or "cargo-crate").strip()

    deps: list[ParsedDependency] = []
    seen: set[tuple[str, str]] = set()

    def _consume_table(table: Any, section: str) -> None:
        if not isinstance(table, dict):
            return
        for raw_name, raw_val in table.items():
            name = raw_name
            flags: list[str] = []
            spec = "*"
            if isinstance(raw_val, str):
                spec = raw_val.strip()
            elif isinstance(raw_val, dict):
                if isinstance(raw_val.get("package"), str):
                    name = raw_val["package"].strip()
                if raw_val.get("git"):
                    spec = str(raw_val["git"]).strip()
                    flags.append("insecure_http_source" if spec.startswith("http://") else "direct_git_or_url_spec")
                elif raw_val.get("path"):
                    spec = f"path:{raw_val['path']}"
                    flags.append("local_path_dependency")
                elif raw_val.get("workspace"):
                    spec = "workspace"
                    flags.append("workspace_inherited")
                else:
                    spec = str(raw_val.get("version") or "*").strip()
            else:
                continue

            pinned = _is_exact_cargo_pin(spec)
            if spec == "*":
                flags.append("unpinned_wildcard")
            elif not pinned and not flags:
                flags.append("floating_range")

            key = (name, section)
            if key not in seen:
                seen.add(key)
                deps.append(
                    ParsedDependency(
                        name=name,
                        ecosystem="cargo",
                        spec=spec,
                        requested_version=_extract_version(spec),
                        section=section,
                        pinned=pinned,
                        flags=flags,
                        source_line=f"{raw_name} = {json.dumps(raw_val)}",
                    )
                )

    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        _consume_table(data.get(sec), sec)
    if isinstance(data.get("workspace"), dict):
        _consume_table(data["workspace"].get("dependencies"), "workspace.dependencies")
    if isinstance(data.get("target"), dict):
        for target_cfg, sub in data["target"].items():
            if isinstance(sub, dict):
                _consume_table(sub.get("dependencies"), f"target:{target_cfg}")

    return ParsedManifest(
        ecosystem="cargo",
        filename=filename,
        target_name=target_name,
        dependencies=deps,
        metadata={
            "version": pkg_meta.get("version"),
            "edition": pkg_meta.get("edition"),
            "build_script": pkg_meta.get("build"),
            "proc_macro": bool(lib_meta.get("proc-macro") or lib_meta.get("proc_macro")),
            "license": pkg_meta.get("license"),
        },
        raw_text=manifest_text,
    )


def parse_manifest(
    manifest_text: str,
    ecosystem: str = "auto",
    filename: str | None = None,
) -> ParsedManifest:
    if not manifest_text or not manifest_text.strip():
        raise ManifestParseError("Manifest text is empty.")

    eco, detected_name = detect_ecosystem(manifest_text, ecosystem, filename)
    if eco == "npm":
        parsed = parse_package_json(manifest_text, filename or detected_name)
    elif eco == "cargo":
        parsed = parse_cargo_toml(manifest_text, filename or detected_name)
    elif eco == "pypi":
        if detected_name.endswith(".toml") or any(
            m in manifest_text for m in ("[project]", "[tool.poetry]", "[build-system]")
        ):
            parsed = parse_pyproject_toml(manifest_text, filename or "pyproject.toml")
        else:
            parsed = parse_requirements_txt(manifest_text, filename or "requirements.txt")
    else:
        raise ManifestParseError(f"Unsupported ecosystem '{ecosystem}'. Use npm, pypi, cargo, or auto.")

    if not parsed.dependencies and not parsed.scripts:
        raise ManifestParseError(
            f"No dependencies found in {parsed.filename}. Check the manifest format or select the ecosystem explicitly."
        )
    return parsed


def is_safe_http_url(url: str) -> bool:
    parsed = urlparse(url)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
