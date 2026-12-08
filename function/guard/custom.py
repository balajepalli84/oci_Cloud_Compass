"""Custom checks: customer code that runs in its OWN read-only function (FN_ROLE=custom).

How it fits together
  * The customer uploads a .py file to the custom bucket (Terraform creates it). The file uses the same
    @scan_check API as any plugin (see docs/CUSTOM_CHECKS.md) and only the OCI SDK; there is nothing to build.
  * It runs only after someone authorizes that exact file on the Admin screen. Authorizing writes an entry to
    "custom_checks" in rules.json: {name, file, sha256, ...}. The entry pins the file's SHA-256.
  * The orchestrator and workers never load the customer's code. A worker calls the custom function, which reads the
    file from the bucket, refuses it unless its SHA-256 matches the entry, runs it, and returns violations. The
    worker (which can write) turns them into findings.
  * The custom function's dynamic group and policy are read-only, and only Terraform can change them.
"""
from __future__ import annotations

import ast
import hashlib
import json
import logging
import re
import sys
import time
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, fields
from types import SimpleNamespace

from . import plugin_api
from .plugin_api import RESOURCE_CHECKS, SCAN_CHECKS, PluginContext, ScanCheckSpec, Violation

log = logging.getLogger("guard.custom")

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
FILE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,80}\.py$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_FILE_BYTES = 1024 * 1024
MAX_VIOLATIONS = 3000
CHUNK = 20                       # compartments per call to the custom function (a call is synchronous: 300 s at most)
_VIOLATION_FIELDS = {f.name for f in fields(Violation)}


def sha256_of(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


MAX_SETTINGS_BYTES = 4096


def entry_errors(c: dict) -> list[str]:
    errs = []
    if not NAME_RE.match(str(c.get("name", ""))):
        errs.append("name must be 2-41 characters: a-z, 0-9 and _, starting with a letter")
    if not FILE_RE.match(str(c.get("file", ""))):
        errs.append("file must be a plain .py file name in the custom bucket (letters, digits, _ . -)")
    if not SHA_RE.match(str(c.get("sha256", ""))):
        errs.append("sha256 must be 64 lowercase hex characters")
    if c.get("scope", "regional") not in ("regional", "tenancy"):
        errs.append("scope must be 'regional' or 'tenancy'")
    if "settings" in c:
        s = c["settings"]
        if not isinstance(s, dict):
            errs.append("settings must be a JSON object")
        else:
            try:
                if len(json.dumps(s)) > MAX_SETTINGS_BYTES:
                    errs.append(f"settings are larger than {MAX_SETTINGS_BYTES // 1024} KB")
            except (TypeError, ValueError):
                errs.append("settings must be plain JSON")
    return errs


# ------------------------------------------------------------------ the worker side: stubs and the remote call
_RUNNER: list = [None]
_CUSTOM: set[str] = set()


def set_runner(runner) -> None:
    _RUNNER[0] = runner


def sync_custom(doc: dict | None) -> list[str]:
    """Make the authorized custom checks known as scan checks (planning and validation only: no customer code is
    loaded here). Returns the problems found in the entries."""
    for n in list(_CUSTOM):
        SCAN_CHECKS.pop(n, None)
    _CUSTOM.clear()
    errors: list[str] = []
    seen: set[str] = set()
    for i, c in enumerate((doc or {}).get("custom_checks") or []):
        where = f"custom_checks/{i}"
        if not isinstance(c, dict):
            errors.append(f"{where}: must be an object")
            continue
        bad = entry_errors(c)
        if bad:
            errors += [f"{where}: {b}" for b in bad]
            continue
        name = c["name"]
        if name in seen or name in SCAN_CHECKS or name in RESOURCE_CHECKS:
            errors.append(f"{where}: the name {name!r} is already used by another check")
            continue
        seen.add(name)
        scope = c.get("scope", "regional")
        SCAN_CHECKS[name] = ScanCheckSpec(name, _stub(dict(c)), scope, bool(c.get("sharded", True)) and scope == "regional",
                                          None, str(c.get("description") or "Custom check"), custom=True)
        _CUSTOM.add(name)
    return errors


def _stub(entry: dict):
    def fn(pctx):
        if _RUNNER[0] is None:
            raise RuntimeError("custom checks are not set up on this deployment (re-apply the stack so the custom function exists)")
        return _RUNNER[0].run(entry, pctx)
    return fn


class RemoteRunner:
    """Calls the custom function (synchronously) for batches of compartments and collects what it returns."""

    def __init__(self, ctx, function_id: str, invoke_endpoint: str, region: str | None = None, chunk: int = CHUNK):
        import oci
        self.client = ctx.client(oci.functions.FunctionsInvokeClient, region, service_endpoint=invoke_endpoint,
                                 retry_strategy=oci.retry.NoneRetryStrategy(),
                                 circuit_breaker_strategy=oci.circuit_breaker.NoCircuitBreakerStrategy())
        self.function_id, self.chunk = function_id, chunk

    def _call(self, payload: dict) -> dict:
        last: Exception | None = None
        for attempt in range(4):
            try:
                resp = self.client.invoke_function(self.function_id, invoke_function_body=json.dumps(payload),
                                                   fn_invoke_type="sync")
                data = resp.data
                raw = getattr(data, "content", None)
                raw = raw if raw is not None else data.read()
                return json.loads(raw)
            except Exception as e:  # noqa: BLE001
                last = e
                if getattr(e, "status", None) not in (-1, 408, 429, 500, 502, 503, 504) or attempt == 3:
                    break
                time.sleep(2 * (attempt + 1))
        raise RuntimeError(f"custom function call failed: {type(last).__name__}: {str(last)[:300]}") from last

    def run(self, entry: dict, pctx) -> list[Violation]:
        ids = list(pctx.compartment_ids)
        scope = entry.get("scope", "regional")
        chunks = [ids[i:i + self.chunk] for i in range(0, len(ids), self.chunk)] if scope == "regional" else [ids]
        budget = 240.0 if pctx.deadline is None else max(5.0, min(240.0, pctx.deadline - time.time() - 10))

        trace = pctx.trace = getattr(pctx, "trace", [])
        fn_id = getattr(self, "function_id", "")

        def one(chunk):
            body = {"name": entry["name"], "file": entry["file"], "sha256": entry["sha256"], "scope": scope,
                    "region": pctx.region, "rule_id": pctx.rule_id,
                    "settings": {**(entry.get("settings") or {}), **(pctx.settings or {})},     # saved with the check; a rule can override
                    "compartments": chunk, "paths": {c: pctx.compartment_path(c) for c in chunk},
                    "tenancy_id": pctx.tenancy_id, "home_region": pctx.home_region, "budget_s": budget}
            rec = {"compartments": len(chunk), "function_id": fn_id, "started": time.strftime("%H:%M:%S", time.gmtime())}
            t0 = time.time()
            trace.append(rec)
            try:
                out = self._call(body)
            except Exception as e:  # noqa: BLE001
                rec.update(ok=False, stage="calling the function", error=str(e)[:500], seconds=round(time.time() - t0, 1))
                raise
            rec.update(ok=bool(out.get("ok")), seconds=round(time.time() - t0, 1), function_log=out.get("log") or [],
                       output=out.get("stdout") or "", violations=len(out.get("violations") or []))
            if not out.get("ok"):
                rec.update(stage="running your code", error=str(out.get("error") or "")[:500])
                raise RuntimeError(out.get("error") or "the custom function reported an error")
            if out.get("truncated"):
                rec.update(ok=False, stage="result too large", error=f"more than {MAX_VIOLATIONS} findings in one batch")
                raise RuntimeError(f"the check returned more than {MAX_VIOLATIONS} findings for one batch; narrow it")
            return out.get("violations") or []

        found: list[Violation] = []
        with ThreadPoolExecutor(max_workers=min(4, max(1, len(chunks)))) as ex:
            for vs in ex.map(one, chunks):
                found += [Violation(**{k: v for k, v in x.items() if k in _VIOLATION_FIELDS}) for x in vs]
        return found


# ------------------------------------------------------------------ the custom function side
_LOADED: dict[tuple[str, str, str], ScanCheckSpec] = {}


def load_check(store, name: str, file: str, sha256: str) -> ScanCheckSpec:
    """Read the file, refuse it unless it is exactly the authorized one, and return the check it defines."""
    key = (name, file, sha256)
    if key in _LOADED:
        return _LOADED[key]
    raw = store.get(file)
    if raw is None:
        raise FileNotFoundError(f"{file} is not in the custom bucket")
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"{file} is larger than {MAX_FILE_BYTES // 1024} KB")
    if sha256_of(raw) != sha256:
        raise PermissionError(f"{file} does not match the authorized SHA-256 (it changed after authorization). "
                              "Authorize the new version on the Admin screen.")
    before = (dict(SCAN_CHECKS), dict(RESOURCE_CHECKS))
    SCAN_CHECKS.pop(name, None)
    try:
        module = {"__name__": f"guard_custom.{name}", "__file__": f"custom/{file}"}
        exec(compile(raw, f"custom/{file}", "exec"), module)   # noqa: S102 - authorized by hash, read-only identity
        spec = SCAN_CHECKS.get(name)
        if spec is None:
            raise ValueError(f"{file} must define a check with @scan_check({name!r}, ...)")
    finally:
        newly = {n: s for n, s in SCAN_CHECKS.items() if n not in before[0] or s is not before[0].get(n)}
        spec = newly.get(name)
        SCAN_CHECKS.clear(); SCAN_CHECKS.update(before[0])      # the file registers itself; keep the registry as it was
        RESOURCE_CHECKS.clear(); RESOURCE_CHECKS.update(before[1])
    if spec is None:
        raise ValueError(f"{file} must define a check with @scan_check({name!r}, ...)")
    _LOADED[key] = spec
    return spec


def run_custom(ctx, store, payload: dict) -> dict:
    """The custom function's handler. Returns {"ok": True, "violations": [...]} or {"ok": False, "error": ...}; both
    carry "log" (what the function did, step by step) and "stdout" (what the code printed, first 4 KB)."""
    import contextlib
    import io
    from .plugins import run_scan_check
    steps: list[str] = []
    buf = io.StringIO()
    t0 = time.time()

    def step(msg: str) -> None:
        steps.append(f"{time.strftime('%H:%M:%S', time.gmtime())} {msg}")
        log.info("custom: %s", msg)

    def done(**kw) -> dict:
        step(f"finished in {time.time() - t0:.1f}s")
        return {**kw, "log": steps, "stdout": buf.getvalue()[:4096]}

    try:
        name, file, sha = str(payload.get("name", "")), str(payload.get("file", "")), str(payload.get("sha256", ""))
        step(f"received check {name!r} file={file} region={payload.get('region')} rule={payload.get('rule_id') or name} "
             f"compartments={len(payload.get('compartments') or [])} settings_keys={sorted((payload.get('settings') or {}))}")
        bad = entry_errors({"name": name, "file": file, "sha256": sha})
        if bad:
            step("refused: " + "; ".join(bad))
            return done(ok=False, error="; ".join(bad))
        spec = load_check(store, name, file, sha)
        step(f"loaded {file} (hash verified)")
        paths = payload.get("paths") or {}
        tree = SimpleNamespace(by_id={c: SimpleNamespace(path=p) for c, p in paths.items() if p})
        deadline = time.time() + float(payload.get("budget_s") or 240)
        pctx = PluginContext(ctx, payload["region"], tree, str(payload.get("rule_id") or name), payload.get("settings"),
                             payload.get("compartments") or [], deadline)
        with contextlib.redirect_stdout(buf):
            found = run_scan_check(spec, pctx)
        step(f"your code returned {len(found)} finding(s)")
    except Exception as e:  # noqa: BLE001 - customer code: report, never crash the function
        log.exception("custom check failed")
        step(f"failed: {type(e).__name__}: {str(e)[:300]}")
        return done(ok=False, error=f"{type(e).__name__}: {str(e)[:400]}")
    out = [{k: v for k, v in asdict(v).items()} for v in found[:MAX_VIOLATIONS]]
    return done(ok=True, violations=out, truncated=len(found) > MAX_VIOLATIONS)


# ------------------------------------------------------------------ the Admin side
def list_files(store, doc: dict | None) -> list[dict]:
    """The files in the custom bucket and whether each one is authorized (by name and exact hash)."""
    approved = {c.get("file"): c for c in (doc or {}).get("custom_checks") or [] if isinstance(c, dict)}
    out = []
    for name in sorted(n for n in store.list("") if FILE_RE.match(n))[:100]:
        raw = store.get(name)
        if raw is None:
            continue
        item = {"file": name, "size": len(raw), "sha256": sha256_of(raw), "status": "not authorized"}
        if len(raw) > MAX_FILE_BYTES:
            item["status"] = "too large"
        a = approved.get(name)
        if a:
            item["check"] = a.get("name")
            item["status"] = "authorized" if a.get("sha256") == item["sha256"] else "changed since authorized"
            item["approved_by"], item["approved_at"] = a.get("approved_by"), a.get("approved_at")
        out.append(item)
    for fname, a in approved.items():
        if fname not in {i["file"] for i in out}:
            out.append({"file": fname, "size": 0, "sha256": None, "status": "missing from the bucket", "check": a.get("name")})
    return out


# ------------------------------------------------------------------ uploads from the Admin screen
ALLOWED_IMPORTS = set(sys.stdlib_module_names) | {"oci", "guard"}
BLOCKED_IMPORTS = {"subprocess", "ctypes", "multiprocessing", "socket"}      # a guardrail, not a sandbox: the identity is the boundary
ALLOWED_POLICY_FAMILIES = {'vaults', 'vcns', 'instances', 'instance-family', 'keys', 'virtual-network-family', 'buckets', 'subnets', 'compartments'}
STATEMENT_RE = re.compile(r"^(inspect|read) ([a-z0-9-]+) in (tenancy|compartment (?:id )?[A-Za-z0-9._/-]+)$")


def versioned_name(name: str, raw: bytes, now: datetime | None = None) -> str:
    """Every upload is a new object: <check>__<UTC time>_<12 hex of the hash>.py. Nothing is ever overwritten."""
    t = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    return f"{name}__{t}_{sha256_of(raw)[:12]}.py"


def static_check(name: str, code: str, *, entry_verified=False) -> list[str]:
    """What can be checked without running the code: size, syntax, imports, and that it defines @scan_check(name)."""
    errs: list[str] = []
    raw = code.encode("utf-8", "replace")
    if not raw.strip():
        return ["the file is empty"]
    if len(raw) > MAX_FILE_BYTES:
        return [f"the file is larger than {MAX_FILE_BYTES // 1024} KB"]
    try:
        tree = ast.parse(code, filename="check.py")
    except SyntaxError as e:
        return [f"syntax error on line {e.lineno}: {e.msg}"]
    mods: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods.add(node.module.split(".")[0])
    for m in sorted(mods):
        if m in BLOCKED_IMPORTS:
            errs.append(f"import {m} is not allowed in custom checks")
        elif m not in ALLOWED_IMPORTS:
            errs.append(f"import {m}: only the OCI SDK (oci) and the Python standard library are available")
    if entry_verified:
        return errs
    found = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                if (isinstance(d, ast.Call) and getattr(d.func, "id", getattr(d.func, "attr", "")) == "scan_check"
                        and d.args and isinstance(d.args[0], ast.Constant) and d.args[0].value == name):
                    found = True
    if not found:
        errs.append(f"the file must define a function decorated with @scan_check(\"{name}\", ...)")
    return errs


def declared_scope(code: str, name: str) -> str:
    """The scope the file itself declares: @scan_check("name", scope="tenancy"). Regional when it says nothing."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return "regional"
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                if (isinstance(d, ast.Call) and getattr(d.func, "id", getattr(d.func, "attr", "")) == "scan_check"
                        and d.args and isinstance(d.args[0], ast.Constant) and d.args[0].value == name):
                    for kw in d.keywords:
                        if kw.arg == "scope" and isinstance(kw.value, ast.Constant) and kw.value.value in ("regional", "tenancy"):
                            return kw.value.value
    return "regional"


def policy_errors(policy: dict | None, root_id: str) -> list[str]:
    """The policy statements a custom check asks for. Only inspect/read are accepted, and the tool adds the principal
    condition itself, so a statement can never grant anything to anyone but the custom function."""
    if not policy or not policy.get("statements"):
        return []
    errs: list[str] = []
    comp = str(policy.get("compartment_id") or "")
    if not comp.startswith("ocid1."):
        errs.append("choose where the policy is saved (the tenancy root or a compartment)")
    for i, body in enumerate(policy["statements"]):
        m = STATEMENT_RE.match(str(body).strip())
        if not m:
            errs.append(f"statement {i + 1}: use 'read <family> in tenancy' or 'inspect <family> in compartment <name>' (only read and inspect are allowed)")
            continue
        if m.group(2) not in ALLOWED_POLICY_FAMILIES:
            errs.append(f"statement {i + 1}: {m.group(2)} cannot be granted to custom checks")
        if m.group(3) == "tenancy" and comp and comp != root_id:
            errs.append(f"statement {i + 1}: 'in tenancy' must be saved at the tenancy root, not in a compartment")
    if len(policy["statements"]) > 40:
        errs.append("at most 40 statements")
    return errs


def build_statements(bodies: list[str], function_id: str) -> list[str]:
    who = f"request.principal.type = 'fnfunc', request.principal.id = '{function_id}'"
    return [f"Allow any-user to {b.strip()} where all {{{who}}}" for b in bodies]


class PolicyManager:
    """Creates, updates and deletes the IAM policy of one custom check (named cfgguard-custom-<check>)."""

    def __init__(self, ctx, function_id: str):
        self.ctx, self.function_id = ctx, function_id

    def _client(self):
        import oci
        return self.ctx.client(oci.identity.IdentityClient, self.ctx.home_region)

    @staticmethod
    def policy_name(name: str) -> str:
        return f"cfgguard-custom-{name}"

    def _find(self, compartment_id: str, name: str):
        for p in self._client().list_policies(compartment_id, name=self.policy_name(name)).data:
            if p.name == self.policy_name(name) and p.lifecycle_state != "DELETED":
                return p
        return None

    def apply(self, name: str, compartment_id: str, bodies: list[str]) -> dict:
        import oci
        statements = build_statements(bodies, self.function_id)
        desc = f"Read-only access for the OCI Config Guard custom check {name} (managed by the Admin screen)"
        existing = self._find(compartment_id, name)
        if existing:
            self._client().update_policy(existing.id, oci.identity.models.UpdatePolicyDetails(statements=statements, description=desc))
            return {"id": existing.id, "name": existing.name, "created": False}
        p = self._client().create_policy(oci.identity.models.CreatePolicyDetails(
            compartment_id=compartment_id, name=self.policy_name(name), description=desc, statements=statements)).data
        return {"id": p.id, "name": p.name, "created": True}

    def remove(self, name: str, compartment_id: str) -> bool:
        existing = self._find(compartment_id, name)
        if existing:
            self._client().delete_policy(existing.id)
        return bool(existing)
