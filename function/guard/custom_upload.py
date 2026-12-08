"""Prepare the framework entry point before an uploaded check is hashed and reviewed."""
import ast
import inspect

from . import custom
from .plugin_api import scan_check


def prepare(name, code):
    example = (f'from guard.plugin_api import scan_check\n'
               f'@scan_check("{name}", scope="regional")\n'
               'def scan(ctx):\n    yield from check_resources(ctx)')

    def error(message):
        return code, [f"{message}\nExample using your function name:\n{example}"], None

    if len(code.encode("utf-8")) > custom.MAX_FILE_BYTES or not code.strip():
        return code, custom.static_check(name, code), None
    try:
        tree = ast.parse(code)
        compile(tree, "check.py", "exec")
    except (SyntaxError, ValueError) as exc:
        return error(f"Python syntax error on line {getattr(exc, 'lineno', '?')}: {exc}")

    imports = set()
    for item in tree.body:
        if isinstance(item, ast.ImportFrom):
            for symbol in item.names:
                local = symbol.asname or symbol.name
                if item.module == "guard.plugin_api" and symbol.name == "scan_check":
                    imports.add(local)
                if item.module == "guard" and symbol.name == "plugin_api":
                    imports.add(f"{local}.scan_check")
        elif isinstance(item, ast.Import):
            for symbol in item.names:
                if symbol.name == "guard.plugin_api":
                    imports.add(f"{symbol.asname or symbol.name}.scan_check")

    entries = []
    for node in ast.walk(tree):
        for deco in getattr(node, "decorator_list", []):
            target = deco.func if isinstance(deco, ast.Call) else deco
            spelling = ast.unparse(target)
            if spelling in imports or spelling.split(".")[-1] == "scan_check":
                entries.append((node, deco, spelling))
    if len(entries) > 1:
        return error("This file registers several checks. Upload one check per function.")
    if not entries:
        candidates = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "scan"]
        if len(candidates) != 1 or candidates[0].decorator_list or len(imports) != 1:
            return error("Compass could not identify one scan entry point. Import scan_check and decorate your top-level function.")
        node = candidates[0]
        lines = code.splitlines(keepends=True)
        lines.insert(node.lineno - 1, f'@{next(iter(imports))}("{name}")\n')
        return prepare(name, "".join(lines))
    node, deco, spelling = entries[0]
    if spelling not in imports:
        return error(f"Line {deco.lineno}: import the scan_check decorator from guard.plugin_api.")
    if node not in tree.body or not isinstance(node, ast.FunctionDef):
        return error(f"Line {node.lineno}: define the check as a synchronous, top-level Python function.")
    args = node.args
    positional = len(args.posonlyargs) + len(args.args)
    if (not (positional or args.vararg) or positional - len(args.defaults) > 1
            or any(default is None for default in args.kw_defaults)):
        return error(f"Line {node.lineno}: Compass calls this function with one positional argument, the scan context.")
    if not isinstance(deco, ast.Call):
        return error(f"Line {deco.lineno}: call the decorator with parentheses and a check name.")
    try:
        if any(k.arg is None for k in deco.keywords) or any(isinstance(a, ast.Starred) for a in deco.args):
            raise ValueError("write the decorator arguments explicitly")
        bound = inspect.signature(scan_check).bind(*deco.args, **{k.arg: k.value for k in deco.keywords})
        name_arg = bound.arguments["name"]
        if not isinstance(name_arg, ast.Constant) or not isinstance(name_arg.value, str):
            raise ValueError("put the check name in quotes")
        scope = ast.literal_eval(bound.arguments["scope"]) if "scope" in bound.arguments else "regional"
        if scope not in ("regional", "tenancy"):
            raise ValueError('use scope="regional" or scope="tenancy"')
        if "sharded" in bound.arguments and type(ast.literal_eval(bound.arguments["sharded"])) is not bool:
            raise ValueError("use sharded=True or sharded=False")
    except (TypeError, ValueError) as exc:
        return error(f"Line {deco.lineno}: invalid scan_check arguments ({exc}).")
    if name_arg.value != name:
        # AST columns are UTF-8 byte offsets, including when the source has CRLF or non-ASCII text.
        lines = code.encode("utf-8").splitlines(keepends=True)
        start = sum(map(len, lines[:name_arg.lineno - 1])) + name_arg.col_offset
        end = sum(map(len, lines[:name_arg.end_lineno - 1])) + name_arg.end_col_offset
        raw = code.encode("utf-8")
        code = (raw[:start] + repr(name).encode() + raw[end:]).decode()
    return code, custom.static_check(name, code, entry_verified=True), scope
