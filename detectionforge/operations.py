"""Local catalog, configuration diagnostics and target selection."""
from __future__ import annotations
import shutil
from pathlib import Path
from .microsoft import ForgeError, read_yaml, target_config


def resolve_target(root: Path, platform: str, explicit: str | None):
    if explicit:
        target = target_config(root, explicit)
        if target["platform"] != platform:
            raise ForgeError("Named target has a different platform")
        return explicit
    config = read_yaml(root / "forge.yml")
    profiles = config.get("targets", {})
    if not isinstance(profiles, dict):
        raise ForgeError("Targets must be a mapping")
    matches = [k for k, v in profiles.items() if isinstance(v, dict) and v.get("platform") == platform]
    if len(matches) != 1:
        raise ForgeError("Select a target explicitly with --target")
    return matches[0]


def diagnostics(root):
    config = read_yaml(root / "forge.yml")
    profiles = config.get("targets")
    if not isinstance(profiles, dict) or not profiles:
        raise ForgeError("No target profiles found")
    result = []
    for name in sorted(profiles):
        target_config(root, name)
        try:
            target_config(root, name, online=True)
            ready, detail = True, "configured"
        except ForgeError as exc:
            ready, detail = False, str(exc)
        result.append({"target": name, "platform": profiles[name]["platform"],
                       "configured": ready, "detail": detail})
    return {"azure_cli": bool(shutil.which("az")), "targets": result}
