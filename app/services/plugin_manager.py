"""
TorLoader - Dynamic Plugin Manager & Credential Context Builder
Manages built-in universal plugins, family hoster engines, declarative community JSON
templates (app/plugins/custom/templates/*.json), and custom Python drop-ins.
"""
import importlib.util
import inspect
import json
import threading
from pathlib import Path

from flask import current_app, has_app_context

from app.extensions import db
from app.models.plugin_config import PluginConfig, UserCredential
from app.plugins.base import BasePlugin
from app.plugins.cloud_shares import CloudSharesPlugin
from app.plugins.container_links import ContainerLinksPlugin
from app.plugins.debrid_multihoster import DebridMultiHosterPlugin
from app.plugins.direct_http import DirectHttpPlugin
from app.plugins.gallery_extractor import GalleryExtractorPlugin
from app.plugins.generic_page_scraper import GenericPageScraperPlugin
from app.plugins.nextcloud_webdav import NextcloudWebDavPlugin
from app.plugins.one_click_hosters import OneClickHostersPlugin
from app.plugins.template_engine import DeclarativeTemplatePlugin
from app.plugins.template_schema import ensure_starter_templates, get_templates_dir
from app.plugins.xfilesharing_family import XFileSharingFamilyPlugin
from app.plugins.yetishare_family import YetiShareFamilyPlugin
from app.plugins.ytdlp_media import YtDlpMediaPlugin

BUILTIN_PLUGIN_CLASSES: list[type[BasePlugin]] = [
    DebridMultiHosterPlugin,
    NextcloudWebDavPlugin,
    CloudSharesPlugin,
    OneClickHostersPlugin,
    XFileSharingFamilyPlugin,
    YetiShareFamilyPlugin,
    YtDlpMediaPlugin,
    GalleryExtractorPlugin,
    ContainerLinksPlugin,
    GenericPageScraperPlugin,
    DirectHttpPlugin,
]


class PluginManager:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._plugins: dict[str, BasePlugin] = {}

    def discover_and_sync(self) -> dict:
        """Loads built-in, declarative community templates, and custom plugins and syncs PluginConfig rows."""
        loaded: dict[str, BasePlugin] = {}
        errors: list[str] = []

        for cls in BUILTIN_PLUGIN_CLASSES:
            inst = cls()
            loaded[inst.plugin_id] = inst

        # Load declarative sandboxed JSON templates (Community Hoster Templates)
        seed_starters = True
        if has_app_context():
            seed_starters = bool(current_app.config.get("SEED_STARTER_TEMPLATES", True))
        if seed_starters:
            try:
                ensure_starter_templates()
            except Exception as exc:
                errors.append(f"starter_templates: {exc}")

        tpl_dir = get_templates_dir()
        for json_file in sorted(tpl_dir.glob("*.json")):
            if json_file.name.startswith("_"):
                continue
            try:
                raw = json.loads(json_file.read_text(encoding="utf-8"))
                inst = DeclarativeTemplatePlugin(raw)
                loaded[inst.plugin_id] = inst
            except Exception as exc:
                errors.append(f"{json_file.name}: {exc}")

        custom_dir = Path(__file__).resolve().parent.parent / "plugins" / "custom"
        custom_dir.mkdir(parents=True, exist_ok=True)
        for py_file in sorted(custom_dir.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            try:
                spec = importlib.util.spec_from_file_location(f"torloader_custom_{py_file.stem}", py_file)
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    for _, obj in inspect.getmembers(mod, inspect.isclass):
                        if issubclass(obj, BasePlugin) and obj not in (BasePlugin, DeclarativeTemplatePlugin) and getattr(obj, "plugin_id", "base") != "base":
                            inst = obj()
                            loaded[inst.plugin_id] = inst
            except Exception as exc:
                errors.append(f"{py_file.name}: {exc}")

        with self._lock:
            self._plugins = loaded

        # Sync database rows
        changed = False
        for pid, plugin in loaded.items():
            row = db.session.get(PluginConfig, pid)
            if row is None:
                default_cfg = {
                    field["key"]: field.get("default")
                    for field in getattr(plugin, "config_schema", [])
                    if "key" in field
                }
                row = PluginConfig(
                    plugin_id=pid,
                    enabled=True,
                    priority=plugin.priority,
                    config_json=json.dumps(default_cfg),
                )
                db.session.add(row)
                changed = True
        if changed:
            db.session.commit()

        return {"loaded_count": len(loaded), "plugin_ids": list(loaded.keys()), "errors": errors}

    def get_template_credential_providers(self) -> list[dict]:
        """Returns credential provider entries declared by loaded Community Templates."""
        with self._lock:
            if not self._plugins:
                self.discover_and_sync()
            plugins_snapshot = list(self._plugins.values())

        out = []
        seen = set()
        for p in plugins_snapshot:
            if isinstance(p, DeclarativeTemplatePlugin):
                auth = p.manifest.get("auth") or {}
                prov_id = (auth.get("provider_id") or "").strip()
                if prov_id and prov_id not in seen:
                    seen.add(prov_id)
                    label = (auth.get("label") or "").strip() or f"{p.name} (Template Key)"
                    out.append({"id": prov_id, "name": label})
        return out

    def get_plugin(self, plugin_id: str) -> BasePlugin:
        with self._lock:
            if not self._plugins:
                self.discover_and_sync()
            return self._plugins.get(plugin_id) or self._plugins["direct_http"]

    def build_context(self, user_id: int, plugin_id: str, extra: dict | None = None) -> dict:
        row = db.session.get(PluginConfig, plugin_id)
        plugin_cfg = row.get_config() if row else {}
        shared_secrets = row.get_shared_secrets() if row else {}

        creds_map: dict[str, dict] = {}
        user_creds = UserCredential.query.filter_by(user_id=user_id, enabled=True).all()
        for uc in user_creds:
            creds_map[uc.provider] = {
                "username": uc.account_username,
                "secret": uc.get_secret(),
                "host_domain": uc.host_domain,
            }

        ctx = {
            "user_id": user_id,
            "plugin_config": plugin_cfg,
            "shared_secrets": shared_secrets,
            "credentials": creds_map,
        }
        if extra:
            ctx.update(extra)
        return ctx

    def build_url_matcher(self, user_id: int, extra_ctx: dict | None = None):
        """
        Preloads enabled plugins, PluginConfig rows, and UserCredential rows ONCE and returns
        a fast `match(url: str) -> BasePlugin` callable for batch scraping large HTML pages
        without triggering thousands of SQLite queries.
        """
        with self._lock:
            if not self._plugins:
                self.discover_and_sync()
            plugins_snapshot = list(self._plugins.values())

        cfg_rows = {r.plugin_id: r for r in PluginConfig.query.all()}
        creds_map: dict[str, dict] = {}
        for uc in UserCredential.query.filter_by(user_id=user_id, enabled=True).all():
            creds_map[uc.provider] = {
                "username": uc.account_username,
                "secret": uc.get_secret(),
                "host_domain": uc.host_domain,
            }

        prepared: list[tuple[int, BasePlugin, dict]] = []
        for p in plugins_snapshot:
            row = cfg_rows.get(p.plugin_id)
            if row and not row.enabled and p.plugin_id != "direct_http":
                continue
            prio = row.priority if row else p.priority
            ctx = {
                "user_id": user_id,
                "plugin_config": row.get_config() if row else {},
                "shared_secrets": row.get_shared_secrets() if row else {},
                "credentials": creds_map,
            }
            if extra_ctx:
                ctx.update(extra_ctx)
            prepared.append((prio, p, ctx))

        prepared.sort(key=lambda item: item[0], reverse=True)
        fallback = self.get_plugin("direct_http")

        def _match(url: str) -> BasePlugin:
            for _, plugin, ctx in prepared:
                try:
                    if plugin.can_handle(url, ctx):
                        return plugin
                except Exception:
                    continue
            return fallback

        return _match

    def match_plugin_for_url(self, url: str, user_id: int, extra_ctx: dict | None = None) -> BasePlugin:
        return self.build_url_matcher(user_id=user_id, extra_ctx=extra_ctx)(url)

    def list_plugins(self, is_admin: bool = False) -> list[dict]:
        with self._lock:
            if not self._plugins:
                self.discover_and_sync()
            plugins_snapshot = list(self._plugins.values())

        cfg_rows = {r.plugin_id: r for r in PluginConfig.query.all()}
        out = []
        for p in plugins_snapshot:
            row = cfg_rows.get(p.plugin_id)
            dep_ok, dep_note = p.is_dependency_available()
            is_builtin = any(isinstance(p, cls) for cls in BUILTIN_PLUGIN_CLASSES)
            is_template = isinstance(p, DeclarativeTemplatePlugin)
            entry = {
                "plugin_id": p.plugin_id,
                "name": p.name,
                "version": p.version,
                "category": p.category,
                "is_builtin": is_builtin,
                "is_template": is_template,
                "template_type": p.template_type if is_template else "",
                "author": p.author if is_template else ("TorLoader Core" if is_builtin else "Custom Python"),
                "enabled": row.enabled if row else True,
                "priority": row.priority if row else p.priority,
                "description": p.description,
                "supported_domains": p.supported_domains,
                "dependency_ok": dep_ok,
                "dependency_note": dep_note,
                "config_schema": p.config_schema,
                "config_values": row.get_config() if row else {},
            }
            if is_template:
                entry["template_manifest"] = p.manifest
            if is_admin:
                entry["shared_secret_schema"] = p.shared_secret_schema
                entry["shared_secrets_masked"] = row.get_masked_shared_secrets() if row else {}
            out.append(entry)

        out.sort(key=lambda item: (-item["priority"], item["name"]))
        return out


plugin_manager = PluginManager()
