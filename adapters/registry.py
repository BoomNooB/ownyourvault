"""Shared adapter contract, auto-discovery, and template renderer."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from typing import Any

ADAPTERS_ROOT = Path(__file__).resolve().parent
VALID_CATEGORIES = ("compute", "ingress", "source", "backup", "notify")
_PLACEHOLDER_RE = re.compile(r"\{\{([A-Z0-9_]+)\}\}")


@dataclass(frozen=True)
class AdapterSpec:
    """Validated metadata and template declarations for a single adapter."""

    id: str
    category: str
    name: str
    summary: str
    supports: tuple[str, ...]
    required_vars: tuple[str, ...]
    templates: tuple[dict[str, str], ...]
    post_checks: tuple[str, ...]
    directory: Path

    @classmethod
    def from_dir(cls, directory: Path, expected_category: str) -> "AdapterSpec":
        manifest_path = directory / "adapter.json"
        if not manifest_path.is_file():
            raise ValueError(f"Missing adapter.json in {directory}")
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        for key in ("id", "category", "name", "summary", "templates"):
            if key not in raw:
                raise ValueError(f"Adapter {manifest_path} missing required field {key!r}")
        if raw["category"] != expected_category:
            raise ValueError(
                f"Adapter {directory} category {raw['category']!r} != folder {expected_category!r}"
            )
        if raw["id"] != directory.name:
            raise ValueError(
                f"Adapter {directory} id {raw['id']!r} != directory name {directory.name!r}"
            )
        readme = directory / "README.md"
        if not readme.is_file():
            raise ValueError(f"Adapter {directory} missing README.md")
        for tmpl in raw["templates"]:
            src = directory / tmpl["source"]
            if not src.is_file():
                raise ValueError(f"Adapter {directory} missing template {src}")
        return cls(
            id=raw["id"],
            category=raw["category"],
            name=raw["name"],
            summary=raw["summary"],
            supports=tuple(raw.get("supports", ())),
            required_vars=tuple(raw.get("required_vars", ())),
            templates=tuple(raw["templates"]),
            post_checks=tuple(raw.get("post_checks", ())),
            directory=directory,
        )


def discover_adapters(root: Path = ADAPTERS_ROOT) -> dict[str, dict[str, AdapterSpec]]:
    """Discover and validate all adapters grouped by category."""
    found: dict[str, dict[str, AdapterSpec]] = {cat: {} for cat in VALID_CATEGORIES}
    for cat in VALID_CATEGORIES:
        cat_dir = root / cat
        if not cat_dir.is_dir():
            continue
        for child in sorted(cat_dir.iterdir()):
            if child.is_dir() and not child.name.startswith("."):
                spec = AdapterSpec.from_dir(child, cat)
                found[cat][spec.id] = spec
    return found


def load_adapter(category: str, adapter_id: str, root: Path = ADAPTERS_ROOT) -> AdapterSpec:
    """Load one validated adapter by category and id."""
    if category not in VALID_CATEGORIES:
        raise ValueError(f"Unsupported adapter category: {category!r}")
    all_adapters = discover_adapters(root)
    if adapter_id not in all_adapters[category]:
        available = ", ".join(sorted(all_adapters[category])) or "(none)"
        raise KeyError(
            f"Unknown {category} adapter {adapter_id!r}. Available: {available}"
        )
    return all_adapters[category][adapter_id]


def render_template(text: str, context: dict[str, str]) -> str:
    """Render {{KEY}} placeholders and fail if any placeholder stays unresolved."""

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in context:
            raise KeyError(f"Missing template variable: {key}")
        return str(context[key])

    rendered = _PLACEHOLDER_RE.sub(_replace, text)
    leftover = _PLACEHOLDER_RE.findall(rendered)
    if leftover:
        raise ValueError(f"Unresolved template placeholders: {leftover}")
    return rendered


def _write_rendered(src: Path, dest: Path, context: dict[str, str], executable: bool = False) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    content = render_template(src.read_text(encoding="utf-8"), context)
    dest.write_text(content, encoding="utf-8")
    if executable or dest.suffix == ".sh":
        os.chmod(dest, 0o755)
    return dest


def render_bundle(
    *,
    compute: str,
    ingress: str,
    backup: str | list[str] | tuple[str, ...],
    notify: str,
    domain: str,
    out_dir: Path,
    sources: tuple[str, ...] | list[str] = (),
    extra_vars: dict[str, Any] | None = None,
    root: Path = ADAPTERS_ROOT,
) -> dict[str, Any]:
    """Render a runnable deployment bundle from selected adapters into out_dir."""
    backup_ids = (backup,) if isinstance(backup, str) else tuple(backup)
    if not backup_ids:
        raise ValueError("At least one backup adapter must be specified")

    selected: list[AdapterSpec] = [
        load_adapter("compute", compute, root),
        load_adapter("ingress", ingress, root),
        *(load_adapter("backup", bid, root) for bid in backup_ids),
        load_adapter("notify", notify, root),
        *(load_adapter("source", sid, root) for sid in sources),
    ]

    context: dict[str, str] = {
        "DOMAIN": domain,
        "COMPUTE_ADAPTER": compute,
        "INGRESS_ADAPTER": ingress,
        "BACKUP_ADAPTERS": ",".join(backup_ids),
        "NOTIFY_ADAPTER": notify,
        "SOURCE_ADAPTERS": ",".join(sources) if sources else "none",
        "BACKUP_TRANSPORTS": " ".join(f"./backup_{bid}.sh" for bid in backup_ids),
        "VW_DATA_DIR": "/opt/vaultwarden/vw-data",
        "BACKUP_LOCAL_DIR": "/var/backups/vaultwarden",
        "BACKUP_RETENTION_DAYS": "30",
        "TZ": "UTC",
        "RCLONE_REMOTE": "gdrive:Vaultwarden-backups",
        "NOTIFY_EMAIL": "admin@example.com",
        "WEBHOOK_URL": "https://example.invalid/webhook",
        "VM_ID": "102",
        "VM_CORES": "2",
        "VM_MEM_MB": "2048",
        "VM_DISK_GB": "20",
        "EC2_INSTANCE_TYPE": "t4g.small",
        "AWS_REGION": "ap-southeast-1",
    }
    if extra_vars:
        for k, v in extra_vars.items():
            context[str(k)] = str(v)

    for spec in selected:
        for var in spec.required_vars:
            if not context.get(var):
                raise ValueError(f"Adapter {spec.category}/{spec.id} requires variable {var}")

    common_dir = root / "common"
    written: list[str] = []
    common_files = (
        ("docker-compose.base.yml.tmpl", "docker-compose.yml", False),
        ("env.example.tmpl", ".env.example", False),
        ("backup_runner.sh.tmpl", "scripts/backup_runner.sh", True),
    )
    for src_name, dest_rel, exe in common_files:
        p = _write_rendered(common_dir / src_name, out_dir / dest_rel, context, executable=exe)
        written.append(str(p.relative_to(out_dir)))

    for spec in selected:
        for tmpl in spec.templates:
            dest_rel = tmpl["target"]
            exe = bool(tmpl.get("executable", False))
            p = _write_rendered(
                spec.directory / tmpl["source"],
                out_dir / dest_rel,
                context,
                executable=exe,
            )
            written.append(str(p.relative_to(out_dir)))

    manifest = {
        "domain": domain,
        "compute": compute,
        "ingress": ingress,
        "backup": list(backup_ids),
        "notify": notify,
        "sources": list(sources),
        "files": written,
        "post_checks": [render_template(chk, context) for spec in selected for chk in spec.post_checks],
    }
    (out_dir / "stack.resolved.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    written.append("stack.resolved.json")
    manifest["files"] = written
    return manifest
