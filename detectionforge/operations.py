"""Local catalog, configuration diagnostics and target selection."""
from __future__ import annotations
import shutil
import tempfile
import os
import yaml
from pathlib import Path
from .microsoft import ForgeError, SLUG, read_config, read_yaml, target_config, validate_target


def resolve_target(root: Path, platform: str, explicit: str | None):
    if explicit:
        target = target_config(root, explicit)
        if target["platform"] != platform:
            raise ForgeError("Named target has a different platform")
        return explicit
    config = read_config(root)
    profiles = config.get("targets", {})
    if not isinstance(profiles, dict):
        raise ForgeError("Targets must be a mapping")
    matches = [k for k, v in profiles.items() if isinstance(v, dict) and v.get("platform") == platform]
    if len(matches) > 1:
        configured = []
        for name in matches:
            try:
                target_config(root, name, online=True)
                configured.append(name)
            except ForgeError:
                pass
        if len(configured) == 1:
            return configured[0]
    if len(matches) != 1:
        raise ForgeError("Select a target explicitly with --target; available: " + (", ".join(matches) or "none"))
    return matches[0]


def diagnostics(root):
    config = read_config(root)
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

def setup_target(root: Path, platform: str, name: str, values: dict, replace=False):
    """Validate and persist only non-secret identifiers in a local override file."""
    if not SLUG.fullmatch(name):
        raise ForgeError("Use a lower-case hyphenated target name (2–64 characters)")
    profile = {"platform": platform, **values}
    validate_target(profile, name, online=True)
    profiles = read_config(root)["targets"]
    path = root / "forge.local.yml"
    local = read_yaml(path) if path.exists() else {"targets": {}}
    if name in profiles:
        if not isinstance(profiles[name], dict) or profiles[name].get("platform") != platform:
            raise ForgeError("Target exists for a different platform; choose another name")
        try:
            validate_target(profiles[name], name, online=True)
            configured = True
        except ForgeError:
            configured = False
        if (name in local["targets"] or configured) and not replace:
            raise ForgeError("Target already configured; use --replace to change its local profile")
    ignore = root / ".gitignore"
    if ignore.is_symlink():
        raise ForgeError("Refusing to modify a symlinked .gitignore")
    old = ignore.read_text(encoding="utf-8") if ignore.exists() else ""
    if "forge.local.yml" not in old.splitlines():
        ignore.write_text(old.rstrip("\n") + ("\n" if old else "") + "forge.local.yml\n", encoding="utf-8")
    local["targets"][name] = profile
    # Atomically replace the private override, without changing tracked defaults.
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=root, delete=False) as stream:
            tmp = Path(stream.name)
            yaml.safe_dump(local, stream, sort_keys=False)
        os.replace(tmp, path)
    finally:
        if tmp is not None and tmp.exists():
            tmp.unlink()
    return path
