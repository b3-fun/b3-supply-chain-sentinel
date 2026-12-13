"""Compare published npm metadata for an exact version and the registry default."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from app.b3iq_client import B3IQClient, B3IQError
from app.presets import DEMO_ADVISORIES, DEMO_PACKAGES, PRESETS

_NAME = r"[a-z0-9][a-z0-9_.-]*"
_NPM_NAME = re.compile(rf"(?:@{_NAME}/)?{_NAME}")
_VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def split_npm_pin(spec: str) -> tuple[str, str]:
    name, _, version = spec.strip().rpartition("@")
    if len(name) > 214 or not _NPM_NAME.fullmatch(name) or len(version) > 128 or not _VERSION.fullmatch(version):
        raise ValueError("Enter an exact npm version, such as lodash@4.17.15 or @scope/name@1.2.3.")
    return name, version


def _release(name: str, version: str, data: Any) -> dict[str, Any]:
    if (
        not isinstance(data, dict)
        or data.get("version") != version
        or data.get("name") != name
        or data.get("system", "npm") != "npm"
    ):
        raise B3IQError(502, "version_mismatch", "The registry did not confirm the requested release.", "get-version")
    ids = data.get("advisories")
    if not isinstance(ids, list) or not all(isinstance(i, str) and i.strip() for i in ids):
        ids = None
    licenses = data.get("licenses")
    return {
        "version": version,
        "advisories": sorted(set(ids)) if ids is not None else None,
        "licenses": [s for s in licenses if isinstance(s, str)] if isinstance(licenses, list) else [],
        "deprecated": data.get("is_deprecated") if isinstance(data.get("is_deprecated"), bool) else None,
    }


async def compare_npm(
    client: B3IQClient, name: str, version: str, *, demo: bool, include_titles: bool = False
) -> dict[str, Any]:
    if demo:
        metadata = DEMO_PACKAGES.get(("npm", name), {})
        fixture = next(p for p in PRESETS if p["id"] == "npm-legacy-webapp")
        pins = json.loads(fixture["manifest_text"])["dependencies"]
        if name not in pins or version not in (pins[name], metadata.get("default_version")):
            raise ValueError("No demo data for this release. Try lodash@4.17.15 or axios@0.21.1.")
    else:
        metadata = (await client.deps_get_package("npm", name, limit=1)).output

    latest = metadata.get("default_version") if isinstance(metadata, dict) else None
    if (
        not isinstance(latest, str)
        or len(latest) > 128
        or not _VERSION.fullmatch(latest)
        or metadata.get("name", name) != name
        or metadata.get("system", "npm") != "npm"
    ):
        raise B3IQError(502, "missing_version", "The registry default could not be verified.", "get-package")

    async def lookup(pin: str) -> dict[str, Any]:
        if demo:
            # Only the exact sample pins have fixture evidence. No extrapolation to other versions.
            data = {**metadata, "name": name, "version": pin}
            if pin == latest and pin != pins[name]:
                data["advisories"] = []
        else:
            data = (await client.deps_get_version("npm", name, pin)).output
        return _release(name, pin, data)

    if version == latest:
        current = candidate = await lookup(version)
    else:
        current, candidate = await asyncio.gather(lookup(version), lookup(latest))
    before, after = current["advisories"], candidate["advisories"]
    changes = None
    if before is not None and after is not None:
        changes = {
            "only_requested": sorted(set(before) - set(after)),
            "both": sorted(set(before) & set(after)),
            "only_latest": sorted(set(after) - set(before)),
        }
    # The metadata comparison remains useful even if the optional titles
    # are missing. Prioritize newly listed IDs and never resolve one twice.
    titles: dict[str, str] = {}
    if demo or include_titles:
        order = (changes["only_latest"] + changes["only_requested"] + changes["both"]
                 if changes else (before or []) + (after or []))
        ids = [aid for aid in order if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{2,127}", aid)]

        async def describe(aid: str) -> None:
            try:
                data = DEMO_ADVISORIES.get(aid) if demo else (
                    await asyncio.wait_for(client.deps_get_advisory(aid), timeout=5)
                ).output
            except (B3IQError, TimeoutError):
                return
            if not isinstance(data, dict) or data.get("id") != aid:
                return
            label = data.get("title")
            if isinstance(label, str) and label.strip() and label.strip() != aid:
                titles[aid] = label.strip()[:240]

        await asyncio.gather(*(describe(aid) for aid in ids[:4]))
    return {
        "package": name, "requested": current, "latest": candidate, "changes": changes,
        "demo_mode": demo, "advisory_titles": titles,
    }
