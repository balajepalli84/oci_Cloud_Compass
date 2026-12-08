"""Parsing and validation of the customer's JSON rules document."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

import regex
import jsonschema

from .compartments import CompartmentTree
from .conditions import ALL_OPS, OPS_NESTED, OPS_NO_VALUE

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

with open(os.path.join(os.path.dirname(__file__), "rules.schema.json")) as _fh:
    _SCHEMA = json.load(_fh)


class ConfigError(Exception):
    def __init__(self, errors: list[str]):
        super().__init__("; ".join(errors))
        self.errors = errors


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    resource_type: str
    severity: str
    enabled: bool
    regions: tuple[str, ...]
    include_compartments: tuple[str, ...]
    exclude_compartments: tuple[str, ...]
    include_subtree: bool
    exclude_subtree: bool
    mode: str  # violation_when | compliant_when | forbidden | plugin
    condition: dict | None
    notify_topic: str
    notify_mode: str
    remediation: str
    references: tuple[str, ...]
    plugin: str | None = None
    settings: dict = field(default_factory=dict)

    def violated(self, matched: bool | None) -> bool:
        if self.mode == "plugin":
            raise RuntimeError("plugin rules produce violations through the plugin, not a condition")
        if self.mode == "forbidden":
            return True
        return bool(matched) if self.mode == "violation_when" else not matched


CHANGE_OPS = ("created", "deleted", "added", "removed", "changed")
def all_tracked() -> tuple[str, ...]:
    """Every resource type that has a collector. Change tracking covers all of them unless the rules file narrows it."""
    from . import collectors  # noqa: F401  (registers every resource type)
    from .collectors.base import REGISTRY
    return tuple(sorted(REGISTRY))


# Attributes that drift without a configuration change (derived from "now", expiring tokens...).
DEFAULT_IGNORE = ("compartment_path", "*_age_days", "active_par_count", "time_updated", "etag",
                  "last_successful_login_time")


@dataclass(frozen=True)
class Watch:
    """Decides which recorded changes raise an alert."""
    id: str
    name: str
    resource_types: tuple[str, ...]
    severity: str
    operations: tuple[str, ...]
    paths: tuple[str, ...]
    when: dict | None
    include_compartments: tuple[str, ...]
    exclude_compartments: tuple[str, ...]
    include_subtree: bool
    exclude_subtree: bool
    notify_topic: str
    description: str = ""
    enabled: bool = True
    audit_events: tuple[str, ...] = ()
    audit_event_name: str | None = None


@dataclass(frozen=True)
class Tracking:
    enabled: bool = False
    resource_types: tuple[str, ...] = ()
    regions: tuple[str, ...] = ("all",)
    include_compartments: tuple[str, ...] = ()
    exclude_compartments: tuple[str, ...] = ()
    include_subtree: bool = True
    exclude_subtree: bool = True
    ignore: tuple[str, ...] = DEFAULT_IGNORE
    use_audit: bool = True
    audit_margin_minutes: int = 10
    audit_max_pages: int = 40
    attribution_retry_hours: int = 24
    alert_all_changes: bool = False
    default_severity: str = "LOW"
    notify_topic: str = "default"
    watches: tuple[Watch, ...] = ()

    @classmethod
    def from_doc(cls, d: dict | None, default_regions: tuple[str, ...]) -> "Tracking":
        if not d or not d.get("enabled", True):
            return cls(enabled=False)
        # Everything is tracked, in every region, tenancy-wide. Older documents may still carry
        # resource_types / scope / alert_all_changes; they are ignored on purpose.
        types = tuple(all_tracked())
        sc: dict = {}
        watches = tuple(Watch(
            id=w["id"], name=w.get("name", w["id"]), description=w.get("description", ""),
            resource_types=tuple(w.get("resource_types") or types), severity=w.get("severity", "MEDIUM"),
            operations=tuple(w.get("operations") or (
                ("added", "removed", "changed") if w.get("paths") else CHANGE_OPS)), paths=tuple(w.get("paths", [])),
            when=w.get("when"),
            include_compartments=tuple(w.get("scope", {}).get("include_compartments", [])),
            exclude_compartments=tuple(w.get("scope", {}).get("exclude_compartments", [])),
            include_subtree=w.get("scope", {}).get("include_subtree", True),
            exclude_subtree=w.get("scope", {}).get("exclude_subtree", True),
            notify_topic=w.get("notify", {}).get("topic", d.get("notify", {}).get("topic", "default")),
            enabled=w.get("enabled", True), audit_events=tuple(w.get("audit_events", [])),
            audit_event_name=w.get("audit_event_name")) for w in d.get("watch", []))
        return cls(
            enabled=True, resource_types=types, regions=("all",),
            include_compartments=tuple(sc.get("include_compartments", [])),
            exclude_compartments=tuple(sc.get("exclude_compartments", [])),
            include_subtree=sc.get("include_subtree", True), exclude_subtree=sc.get("exclude_subtree", True),
            ignore=DEFAULT_IGNORE + tuple(d.get("ignore_attributes", [])),
            use_audit=d.get("use_audit", True), audit_margin_minutes=d.get("audit_margin_minutes", 10),
            audit_max_pages=d.get("audit_max_pages", 40),
            attribution_retry_hours=d.get("attribution_retry_hours", 24),
            alert_all_changes=False,
            default_severity=d.get("default_severity", "LOW"),
            notify_topic=d.get("notify", {}).get("topic", "default"), watches=watches)


def _walk(cond: dict, path: str, errors: list[str]) -> None:
    for key in ("all", "any"):
        if key in cond:
            for i, c in enumerate(cond[key]):
                _walk(c, f"{path}.{key}[{i}]", errors)
            return
    if "not" in cond:
        _walk(cond["not"], f"{path}.not", errors)
        return
    op = cond.get("op")
    if op not in ALL_OPS:
        errors.append(f"{path}: unknown operator {op!r}")
        return
    if op in OPS_NESTED:
        if "where" not in cond:
            errors.append(f"{path}: operator {op} requires 'where'")
        else:
            _walk(cond["where"], f"{path}.where", errors)
    elif op not in OPS_NO_VALUE:
        if "value" not in cond:
            errors.append(f"{path}: operator {op} requires 'value'")
        elif op in ("in", "not_in", "intersects") and not isinstance(cond["value"], list):
            errors.append(f"{path}: operator {op} requires a list value")
        elif op in ("matches", "not_matches"):
            try:
                regex.compile(cond["value"])
            except (regex.error, TypeError) as e:
                errors.append(f"{path}: invalid regex ({e})")


def _explain(e: jsonschema.ValidationError) -> str:
    if e.validator == "not":
        return "violation_when and compliant_when are mutually exclusive"
    if e.validator in ("oneOf", "anyOf") and e.context:
        inst = e.instance if isinstance(e.instance, dict) else {}
        branch = next((i for i, k in enumerate(("all", "any", "not")) if k in inst), 3)
        ctx = [c for c in e.context if list(c.schema_path)[:1] == [branch]] or e.context
        best = jsonschema.exceptions.best_match(ctx)
        if best is not None:
            path = "/".join(str(p) for p in best.absolute_path)
            return f"{path}: {_explain(best)}" if best.absolute_path != e.absolute_path else _explain(best)
    return e.message[:200]


def _rule_types(r: dict) -> list[str]:
    if r.get("resource_types"):
        return list(r["resource_types"])
    return [r["resource_type"]] if "resource_type" in r else []


def _validate_plugin_rule(r: dict, where: str, rtypes: list[str], known_types, known_plugins,
                          errors: list[str]) -> None:
    from . import plugins as _plugins
    for key in ("violation_when", "compliant_when"):
        if key in r:
            errors.append(f"{where}: '{key}' cannot be combined with 'plugin'; put the logic in the plugin")
    if known_plugins is None:
        return
    spec = known_plugins.get(r["plugin"])
    if spec is None:
        extra = f" (plugin import errors: {_plugins.load_error_text()})" if _plugins.LOAD_ERRORS else ""
        errors.append(f"{where}: unknown plugin {r['plugin']!r}{extra}")
        return
    if spec.kind == "scan":
        if rtypes:
            errors.append(f"{where}: plugin {spec.name!r} is a scan check; remove resource_type/resource_types")
    else:
        if not rtypes:
            errors.append(f"{where}: plugin {spec.name!r} needs resource_type or resource_types")
        for t in rtypes:
            if "*" not in spec.resource_types and t not in spec.resource_types:
                errors.append(f"{where}: plugin {spec.name!r} does not support resource type {t!r} "
                              f"(supports {list(spec.resource_types)})")
    if spec.settings_schema is not None:
        v = jsonschema.Draft202012Validator(spec.settings_schema)
        for e in sorted(v.iter_errors(r.get("settings", {})), key=lambda e: list(map(str, e.absolute_path))):
            loc = "/".join(str(p) for p in e.absolute_path)
            errors.append(f"{where}: settings{'/' + loc if loc else ''}: {e.message[:200]}")


_SCOPE_FILTER_KEYS = ("include_compartments", "exclude_compartments", "include_subtree", "exclude_subtree")


def drop_scope_filters(node):
    """Compartment filters are no longer supported: every rule, watch and tracking scope covers the whole tenancy.
    Old files that still carry the keys keep working; the keys are ignored."""
    if isinstance(node, dict):
        return {k: drop_scope_filters(v) for k, v in node.items()
                if not (k in _SCOPE_FILTER_KEYS)}
    if isinstance(node, list):
        return [drop_scope_filters(v) for v in node]
    return node


def validate(doc: dict, known_types: set[str] | None = None, known_plugins: dict | None = None) -> list[str]:
    doc = drop_scope_filters(doc)
    validator = jsonschema.Draft202012Validator(_SCHEMA)
    errors = [
        f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {_explain(e)}"
        for e in sorted(validator.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path)))
    ]
    if errors:
        return errors
    seen: set[str] = set()
    for i, r in enumerate(doc["rules"]):
        where = f"rules[{i}] ({r['id']})"
        if r["id"] in seen:
            errors.append(f"{where}: duplicate rule id")
        seen.add(r["id"])
        rtypes = _rule_types(r)
        if "resource_type" in r and "resource_types" in r:
            errors.append(f"{where}: use either resource_type or resource_types, not both")
        if "plugin" in r:
            _validate_plugin_rule(r, where, rtypes, known_types, known_plugins, errors)
        else:
            if not rtypes:
                errors.append(f"{where}: resource_type (or resource_types) is required")
            if "settings" in r:
                errors.append(f"{where}: 'settings' is only valid together with 'plugin'")
        if known_types is not None:
            for t in rtypes:
                if t not in known_types:
                    errors.append(f"{where}: unknown resource_type {t!r}")
        for key in ("violation_when", "compliant_when"):
            if key in r:
                _walk(r[key], f"{where}.{key}", errors)
    errors.extend(_validate_tracking(doc.get("change_tracking"), known_types))
    return errors


def _validate_tracking(ct: dict | None, known_types: set[str] | None) -> list[str]:
    if not ct:
        return []
    errors: list[str] = []
    types = list(ct.get("resource_types") or all_tracked())
    if known_types is not None:
        for t in types:
            if t not in known_types:
                errors.append(f"change_tracking.resource_types: unknown resource type {t!r}")
    seen: set[str] = set()
    for i, w in enumerate(ct.get("watch", [])):
        where = f"change_tracking.watch[{i}] ({w['id']})"
        if w["id"] in seen:
            errors.append(f"{where}: duplicate watch id")
        seen.add(w["id"])
        if w.get("audit_event_name") and not w.get("audit_events"):
            errors.append(f"{where}: audit_event_name requires audit_events")
        for t in w.get("resource_types", []):
            if t not in types:
                errors.append(f"{where}: resource type {t!r} is not in change_tracking.resource_types")
        if w.get("when"):
            _walk(w["when"], f"{where}.when", errors)
    return errors


class RuleSet:
    def __init__(self, doc: dict):
        self.doc = doc
        s = doc.get("settings", {})
        self.default_regions = tuple(s.get("regions") or ["all"])
        self.topics: dict[str, str] = dict(s.get("notification_topics") or {})
        self.min_severity = s.get("min_notification_severity", "LOW")
        self.notify_on_resolved = bool(s.get("notify_on_resolved", False))
        self.max_per_notification = int(s.get("max_findings_per_notification", 25))
        self.use_search_prune = bool(s.get("use_search_prune", True))
        self.rules: list[Rule] = [x for r in doc["rules"] for x in self._rules(r)]
        self.tracking = Tracking.from_doc(doc.get("change_tracking"), self.default_regions)
        self._scope_cache: dict[tuple, tuple[frozenset, list[str]]] = {}

    def _rules(self, r: dict) -> list[Rule]:
        """One JSON rule becomes one Rule per resource type (resource_types expands)."""
        sc = r.get("scope", {})
        plugin = r.get("plugin")
        mode = ("plugin" if plugin else "violation_when" if "violation_when" in r
                else "compliant_when" if "compliant_when" in r else "forbidden")
        n = r.get("notify", {})
        rtypes = _rule_types(r) or [f"plugin:{plugin}"]   # scan plugins have no resource type of their own
        return [Rule(
            id=r["id"], name=r.get("name", r["id"]), description=r.get("description", ""),
            resource_type=t, severity=r.get("severity", "MEDIUM"),
            enabled=r.get("enabled", True),
            regions=tuple(sc.get("regions") or self.default_regions),
            include_compartments=tuple(sc.get("include_compartments", [])),
            exclude_compartments=tuple(sc.get("exclude_compartments", [])),
            include_subtree=sc.get("include_subtree", True),
            exclude_subtree=sc.get("exclude_subtree", True),
            mode=mode, condition=r.get(mode) if mode in ("violation_when", "compliant_when") else None,
            notify_topic=n.get("topic", "default"), notify_mode=n.get("mode", "on_new"),
            remediation=r.get("remediation", ""), references=tuple(r.get("references", [])),
            plugin=plugin, settings=dict(r.get("settings", {})),
        ) for t in rtypes]

    @classmethod
    def from_dict(cls, doc: dict, known_types: set[str] | None = None,
                  known_plugins: dict | None = None) -> "RuleSet":
        errors = validate(doc, known_types, known_plugins)
        if errors:
            raise ConfigError(errors)
        return cls(drop_scope_filters(doc))

    @classmethod
    def from_json(cls, raw: bytes | str, known_types: set[str] | None = None,
                  known_plugins: dict | None = None) -> "RuleSet":
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ConfigError([f"invalid JSON: {e}"]) from e
        return cls.from_dict(doc, known_types, known_plugins)

    # ---- queries -------------------------------------------------------
    def active(self) -> list[Rule]:
        return [r for r in self.rules if r.enabled]

    def resource_types(self) -> list[str]:
        types = {r.resource_type for r in self.active()}
        if self.tracking.enabled:
            types |= set(self.tracking.resource_types)
        return sorted(types)

    # ---- change tracking ----------------------------------------------
    def tracking_enabled_for(self, resource_type: str, region: str) -> bool:
        t = self.tracking
        return (t.enabled and resource_type in t.resource_types
                and ("all" in t.regions or region in t.regions))

    def tracking_compartments(self, resource_type: str, region: str, tree: CompartmentTree) -> frozenset:
        if not self.tracking_enabled_for(resource_type, region):
            return frozenset()
        t = self.tracking
        key = ("tracking", id(tree))
        if key not in self._scope_cache:
            ids, _ = tree.resolve_scope(list(t.include_compartments), list(t.exclude_compartments),
                                        t.include_subtree, t.exclude_subtree)
            self._scope_cache[key] = (frozenset(ids), [])
        return self._scope_cache[key][0]

    def watch_scope(self, w: Watch, tree: CompartmentTree) -> frozenset | None:
        """Compartments a watch applies to; None means everywhere."""
        if not w.include_compartments and not w.exclude_compartments:
            return None
        key = ("watch", w.id, id(tree))
        if key not in self._scope_cache:
            ids, _ = tree.resolve_scope(list(w.include_compartments), list(w.exclude_compartments),
                                        w.include_subtree, w.exclude_subtree)
            self._scope_cache[key] = (frozenset(ids), [])
        return self._scope_cache[key][0]

    def topic_by_name(self, name: str, default_topic_id: str) -> str | None:
        if name.startswith("ocid1."):
            return name
        if name == "default":
            return self.topics.get("default") or default_topic_id or None
        return self.topics.get(name)

    @staticmethod
    def applies_to_region(rule: Rule, region: str) -> bool:
        return "all" in rule.regions or region in rule.regions

    def rules_for(self, resource_type: str, region: str) -> list[Rule]:
        return [r for r in self.active()
                if r.resource_type == resource_type and self.applies_to_region(r, region)]

    def scope(self, rule: Rule, tree: CompartmentTree) -> tuple[frozenset, list[str]]:
        key = (rule.id, id(tree))
        if key not in self._scope_cache:
            ids, unresolved = tree.resolve_scope(
                list(rule.include_compartments), list(rule.exclude_compartments),
                rule.include_subtree, rule.exclude_subtree)
            self._scope_cache[key] = (frozenset(ids), unresolved)
        return self._scope_cache[key]

    def needed_compartments(self, resource_type: str, region: str, tree: CompartmentTree) -> set[str]:
        out: set[str] = set()
        for r in self.rules_for(resource_type, region):
            out |= self.scope(r, tree)[0]
        out |= self.tracking_compartments(resource_type, region, tree)
        return out

    def topic_id(self, rule: Rule, default_topic_id: str) -> str | None:
        return self.topic_by_name(rule.notify_topic, default_topic_id)
