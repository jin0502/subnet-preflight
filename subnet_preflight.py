#!/usr/bin/env python3
"""SubnetPreflight v1: static CI gate for Bittensor subnet repos.

Stdlib AST only. No network, no chain, no wallet, no key material.
Catches launch footguns before a testnet registration is burned:
untyped synapse fields, missing blacklist/priority hooks, unbounded
rewards, unnormalized weights, timeout-less dendrite calls and
hardcoded key material patterns. Output is a deterministic,
hash-bound coded-findings JSON report.

Evidence for bounds/normalization/timeout/key-material rules comes
from AST structure (calls, comparisons, assignments), never from
keywords inside string literals, comments or docstrings. Inputs
that cannot be scanned (missing, zero Python files, non-UTF8,
unreadable, syntax error) are coded errors with exit 2, never a
vacuous pass and never a traceback.
"""
import argparse
import ast
import hashlib
import json
import math
import sys
from pathlib import Path

VERSION = "1.0.1"
SCHEMA = "subnet-preflight-report/v1"

RULES = {
    "SP001": "untyped_synapse_field",
    "SP002": "missing_blacklist_or_priority_hook",
    "SP003": "unbounded_reward",
    "SP004": "weights_not_normalized",
    "SP005": "dendrite_call_no_timeout",
    "SP006": "hardcoded_key_material",
}
ERROR_CODES = {
    "not_found": "scan target does not exist",
    "no_python_files": "scan target contains zero Python files",
    "non_utf8_input": "Python file is not valid UTF-8",
    "unreadable_file": "Python file cannot be read",
    "syntax_error": "Python file does not parse",
}
KEY_NAME_PARTS = ("hotkey", "coldkey", "mnemonic", "seed", "private_key",
                  "privatekey", "secret_key", "secretkey", "wallet_password",
                  "password", "passphrase", "api_key", "apikey",
                  "auth_token", "access_token", "secret")
PLACEHOLDER_MARKERS = ("fake", "placeholder", "example", "dummy",
                       "changeme", "change-me", "change_me", "your-",
                       "your_", "todo", "redacted", "not-a-real",
                       "not_real", "notreal", "sample", "fixture",
                       "synthetic", "test-key", "test_key", "demo-key",
                       "demo_key", "insert-", "insert_", "replace-me",
                       "replace_me", "fill-in", "fill_in", "lorem", "xxx")


def _finding(code, path, line, detail):
    return {"code": code, "rule": RULES[code], "file": path,
            "line": line, "detail": detail}


def _is_synapse(cls):
    for base in cls.bases:
        name = getattr(base, "attr", getattr(base, "id", ""))
        if name == "Synapse":
            return True
    return False


# --- AST helpers -----------------------------------------------------------

def _iter_scoped(node, stack=()):
    """Yield (node, scope_stack); stack holds Module/Function/Class nodes."""
    yield node, stack
    if isinstance(node, (ast.Module, ast.FunctionDef,
                         ast.AsyncFunctionDef, ast.ClassDef)):
        stack = stack + (node,)
    for child in ast.iter_child_nodes(node):
        yield from _iter_scoped(child, stack)


def _walk_pruned(node):
    """Walk a scope body without descending into nested scopes."""
    yield node
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef,
                              ast.ClassDef, ast.Lambda)):
            continue
        yield from _walk_pruned(child)


def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _target_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return _dotted(node)
    if isinstance(node, ast.Subscript) and \
            isinstance(node.slice, ast.Constant) and \
            isinstance(node.slice.value, str):
        return node.slice.value
    return None


def _call_leaf(node):
    if not isinstance(node, ast.Call):
        return ""
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _assignment_pairs(node):
    """(target_name, value_expr) pairs for Assign/AnnAssign/AugAssign."""
    pairs = []
    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, (ast.Tuple, ast.List)) and \
                    isinstance(node.value, (ast.Tuple, ast.List)) and \
                    len(target.elts) == len(node.value.elts):
                for elt, val in zip(target.elts, node.value.elts):
                    name = _target_name(elt)
                    if name:
                        pairs.append((name, val))
            else:
                name = _target_name(target)
                if name:
                    pairs.append((name, node.value))
                elif isinstance(target, ast.Subscript):
                    # normed[i] = w / total marks normed as built from value
                    recv = _target_name(target.value)
                    if recv:
                        pairs.append((recv, node.value))
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        name = _target_name(node.target)
        if name:
            pairs.append((name, node.value))
    return pairs


def _collect_assignments(tree):
    """List of (scope_node, node) for assignments and append/extend marks."""
    out = []
    for node, stack in _iter_scoped(tree):
        scope = stack[-1] if stack else tree
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            out.append((scope, node, stack))
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) \
                and _call_leaf(node.value) in ("append", "extend") \
                and node.value.args:
            recv = _target_name(node.value.func.value)
            if recv:
                out.append((scope, ("__append__", recv, node.value.args[0],
                                    node.lineno, node.col_offset), stack))
    return out


def _env_before(assignments, stack, lineno):
    """name -> value expr from assignments in enclosing scopes before line."""
    env = {}
    order = {id(scope): i for i, scope in enumerate(stack)}
    applicable = []
    for scope, node, assign_stack in assignments:
        line = node[3] if isinstance(node, tuple) else node.lineno
        col = node[4] if isinstance(node, tuple) else node.col_offset
        if line >= lineno:
            continue
        if id(scope) in order:
            applicable.append((order[id(scope)], line, col, scope, node))
            continue
        # self.<attr> assigned in a sibling method of an enclosing class
        # (typically __init__) resolves at call sites in other methods.
        for enclosing in assign_stack:
            if isinstance(enclosing, ast.ClassDef) \
                    and id(enclosing) in order \
                    and isinstance(node, (ast.Assign, ast.AnnAssign)) \
                    and any(name.startswith("self.")
                            for name, _ in _assignment_pairs(node)):
                applicable.append((order[id(enclosing)] + 0.5, line, col,
                                   scope, node))
                break
    for _, _, _, scope, node in sorted(applicable,
                                       key=lambda t: (t[0], t[1], t[2])):
        if isinstance(node, tuple):
            env[node[1]] = node[2]
            continue
        if isinstance(node, ast.AugAssign):
            name = _target_name(node.target)
            if name:
                prev = env.get(name)
                if prev is not None:
                    env[name] = ast.BinOp(left=prev, op=node.op,
                                          right=node.value)
                elif isinstance(node.op, ast.Div):
                    env[name] = ast.BinOp(left=ast.Name(id="__aug__"),
                                          op=node.op, right=node.value)
                else:
                    env.pop(name, None)
            continue
        for name, value in _assignment_pairs(node):
            env[name] = value
            if isinstance(scope, ast.ClassDef) and "." not in name:
                env[f"{scope.name}.{name}"] = value
                env[f"self.{name}"] = value
    return env


def _resolve(expr, env, seen=()):
    while isinstance(expr, ast.Await):
        expr = expr.value
    if isinstance(expr, (ast.Name, ast.Attribute)):
        name = _target_name(expr)
        if name and name in env and name not in seen:
            return _resolve(env[name], env, seen + (name,))
    return expr


def _numeric_value(expr, env, seen=()):
    """Float value of a literal/resolvable-constant expression, else None."""
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, bool) or \
                not isinstance(expr.value, (int, float)):
            return None
        return float(expr.value)
    if isinstance(expr, (ast.Name, ast.Attribute)):
        name = _target_name(expr)
        if name and name in env and name not in seen:
            return _numeric_value(env[name], env, seen + (name,))
        return None
    if isinstance(expr, ast.UnaryOp) and \
            isinstance(expr.op, (ast.UAdd, ast.USub)):
        val = _numeric_value(expr.operand, env, seen)
        if val is None:
            return None
        return val if isinstance(expr.op, ast.UAdd) else -val
    if isinstance(expr, ast.BinOp) and isinstance(
            expr.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv,
                      ast.Mod, ast.Pow)):
        left = _numeric_value(expr.left, env, seen)
        right = _numeric_value(expr.right, env, seen)
        if left is None or right is None:
            return None
        try:
            if isinstance(expr.op, ast.Add):
                return left + right
            if isinstance(expr.op, ast.Sub):
                return left - right
            if isinstance(expr.op, ast.Mult):
                return left * right
            if isinstance(expr.op, ast.Div):
                return left / right
            if isinstance(expr.op, ast.FloorDiv):
                return left // right
            if isinstance(expr.op, ast.Mod):
                return left % right
            return left ** right
        except (ZeroDivisionError, OverflowError):
            return None
    if isinstance(expr, ast.Call) and _call_leaf(expr) in ("float", "int") \
            and len(expr.args) == 1 and not expr.keywords:
        val = _numeric_value(expr.args[0], env, seen)
        if val is None or not math.isfinite(val):
            return None
        return float(int(val)) if _call_leaf(expr) == "int" else val
    return None


def _timeout_valid(expr, env):
    if isinstance(expr, ast.IfExp):
        return _timeout_valid(expr.body, env) and \
            _timeout_valid(expr.orelse, env)
    val = _numeric_value(expr, env)
    return val is not None and math.isfinite(val) and val > 0


# --- SP003 bounded reward ---------------------------------------------------

_CLAMP_LEAVES = ("clamp", "clamp_", "clip", "hardtanh", "sigmoid", "tanh")
_MIN_LEAVES = ("min", "minimum", "fmin")
_MAX_LEAVES = ("max", "maximum", "fmax")


def _is_clamp_call(expr, env):
    expr = _resolve(expr, env)
    if not isinstance(expr, ast.Call):
        return False
    leaf = _call_leaf(expr).lower()
    return leaf in _CLAMP_LEAVES or "clamp" in leaf or leaf.endswith("_clip")


def _compare_subject_bound(test):
    """Normalize `subject < const` / `const > subject` to (subject, op)."""
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return None
    left, op, right = test.left, test.ops[0], test.comparators[0]
    flip = {ast.Lt: ast.Gt, ast.LtE: ast.GtE, ast.Gt: ast.Lt,
            ast.GtE: ast.LtE}
    if isinstance(left, ast.Name) and isinstance(right, ast.Constant) \
            and isinstance(right.value, (int, float)) \
            and not isinstance(right.value, bool):
        return left.id, type(op)
    if isinstance(right, ast.Name) and isinstance(left, ast.Constant) \
            and isinstance(left.value, (int, float)) \
            and not isinstance(left.value, bool) \
            and type(op) in flip:
        return right.id, flip[type(op)]
    return None


def _chained_bound_subject(test):
    """Subject of `lo <= subject <= hi` (or BoolOp of both sides)."""
    if isinstance(test, ast.Compare) and len(test.ops) == 2:
        mid = test.comparators[0]
        if isinstance(mid, ast.Name) and \
                all(isinstance(o, (ast.Lt, ast.LtE, ast.Gt, ast.GtE))
                    for o in test.ops):
            return mid.id
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        sides = {}
        for part in test.values:
            got = _compare_subject_bound(part)
            if got:
                subject, op = got
                sides.setdefault(subject, set()).add(
                    "lower" if op in (ast.Gt, ast.GtE) else "upper")
        for subject, covered in sides.items():
            if covered == {"lower", "upper"}:
                return subject
    return None


def _guard_ifexp_subject(expr):
    """Subject bounded on both sides by an IfExp guard chain, else None."""
    def rec(node):
        if isinstance(node, ast.Name):
            return node.id, set()
        if not isinstance(node, ast.IfExp):
            return None
        chained = _chained_bound_subject(node.test)
        if chained:
            branches = [node.body, node.orelse]
            if all(isinstance(b, ast.Name) and b.id == chained
                   or isinstance(b, ast.Constant)
                   and isinstance(b.value, (int, float))
                   and not isinstance(b.value, bool) for b in branches):
                return chained, {"lower", "upper"}
            return None
        got = _compare_subject_bound(node.test)
        if not got:
            return None
        subject, op = got
        # Constant branch enforces one side; other branch recurses.
        for branch, when_true in ((node.body, True), (node.orelse, False)):
            other = node.orelse if when_true else node.body
            if isinstance(branch, ast.Constant) and \
                    isinstance(branch.value, (int, float)) \
                    and not isinstance(branch.value, bool):
                if op in (ast.Lt, ast.LtE):
                    side = "lower" if when_true else "upper"
                elif op in (ast.Gt, ast.GtE):
                    side = "upper" if when_true else "lower"
                else:
                    return None
                rest = rec(other)
                if rest and rest[0] == subject:
                    return subject, rest[1] | {side}
                return None
        return None
    got = rec(expr)
    if got and got[1] == {"lower", "upper"}:
        return got[0]
    return None


def _bounded_expr(expr, env, seen=()):
    if isinstance(expr, ast.Await):
        return _bounded_expr(expr.value, env, seen)
    if isinstance(expr, (ast.Name, ast.Attribute)):
        name = _target_name(expr)
        if name and name in env and name not in seen:
            return _bounded_expr(env[name], env, seen + (name,))
        leaf = (name or "").lower().rsplit(".", 1)[-1]
        return "bounded" in leaf or "clamped" in leaf or "clipped" in leaf
    if _is_clamp_call(expr, env):
        return True
    if isinstance(expr, ast.Call):
        leaf = _call_leaf(expr).lower()
        if leaf in _MIN_LEAVES + _MAX_LEAVES:
            opposite = _MAX_LEAVES if leaf in _MIN_LEAVES else _MIN_LEAVES
            for arg in expr.args:
                resolved = _resolve(arg, env)
                if isinstance(resolved, ast.Call) and \
                        _call_leaf(resolved).lower() in opposite:
                    return True
                if _bounded_expr(arg, env, seen):
                    return True
            return False
        return False
    if isinstance(expr, ast.IfExp):
        if _guard_ifexp_subject(expr):
            return True
        def branch_ok(branch):
            if isinstance(branch, ast.Constant) and \
                    isinstance(branch.value, (int, float)) \
                    and not isinstance(branch.value, bool):
                return True
            return _bounded_expr(branch, env, seen)
        return branch_ok(expr.body) and branch_ok(expr.orelse)
    if isinstance(expr, ast.BinOp):
        def const_side(side):
            val = _numeric_value(side, env)
            return val is not None and math.isfinite(val)
        return (_bounded_expr(expr.left, env, seen)
                and (const_side(expr.right)
                     or _bounded_expr(expr.right, env, seen))) or \
               (_bounded_expr(expr.right, env, seen)
                and const_side(expr.left))
    return False


def _reward_bounded(fn, assignments, stack):
    returns = [n for n in _walk_pruned(fn) if isinstance(n, ast.Return)]
    if not returns:
        return False
    # Guard-if / assert evidence, by subject name.
    guard_sides = {}
    asserted = set()
    for node in _walk_pruned(fn):
        if isinstance(node, ast.If):
            chained = _chained_bound_subject(node.test)
            if chained and any(isinstance(n, ast.Return)
                               for n in _walk_pruned(node)):
                asserted.add(chained)
            got = _compare_subject_bound(node.test)
            if got and any(isinstance(n, ast.Return)
                           and isinstance(n.value, ast.Constant)
                           and isinstance(n.value.value, (int, float))
                           and not isinstance(n.value.value, bool)
                           for stmt in node.body
                           for n in _walk_pruned(stmt)):
                subject, op = got
                side = "lower" if op in (ast.Lt, ast.LtE) else "upper"
                guard_sides.setdefault(subject, set()).add(side)
        elif isinstance(node, ast.Assert):
            chained = _chained_bound_subject(node.test)
            if chained:
                asserted.add(chained)
    guarded = {s for s, sides in guard_sides.items()
               if sides == {"lower", "upper"}} | asserted
    for ret in returns:
        if ret.value is None:
            return False
        env = _env_before(assignments, stack + (fn,), ret.lineno)
        if _bounded_expr(ret.value, env):
            continue
        if isinstance(ret.value, ast.Name) and ret.value.id in guarded:
            continue
        if isinstance(ret.value, ast.Constant) and \
                isinstance(ret.value.value, (int, float)) \
                and not isinstance(ret.value.value, bool) and guarded:
            continue
        return False
    return True


# --- SP004 normalized weights ----------------------------------------------

def _is_sum_expr(expr, env, seen=()):
    expr = _resolve(expr, env, seen)
    return isinstance(expr, ast.Call) and _call_leaf(expr).lower() == "sum"


def _normalized_expr(expr, env, seen=()):
    if isinstance(expr, ast.Await):
        return _normalized_expr(expr.value, env, seen)
    if isinstance(expr, (ast.Name, ast.Attribute)):
        name = _target_name(expr)
        if name and name in env and name not in seen:
            return _normalized_expr(env[name], env, seen + (name,))
        leaf = (name or "").lower().rsplit(".", 1)[-1]
        return "normali" in leaf or "normed" in leaf
    if isinstance(expr, ast.Call):
        leaf = _call_leaf(expr).lower()
        if "normali" in leaf or leaf in ("softmax", "l1_norm", "l2_norm"):
            return True
        if leaf in ("list", "tuple", "array", "asarray", "tensor",
                    "from_numpy") and expr.args:
            return _normalized_expr(expr.args[0], env, seen)
        return False
    if isinstance(expr, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
        return _normalized_expr(expr.elt, env, seen)
    if isinstance(expr, ast.DictComp):
        return _normalized_expr(expr.value, env, seen)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        return _is_sum_expr(expr.right, env, seen)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mult):
        return _normalized_expr(expr.left, env, seen) or \
            _normalized_expr(expr.right, env, seen)
    if isinstance(expr, ast.IfExp):
        return _normalized_expr(expr.body, env, seen) and \
            _normalized_expr(expr.orelse, env, seen)
    return False


# --- SP006 hardcoded key material -------------------------------------------

def _is_placeholder(text):
    low = text.lower()
    if any(marker in low for marker in PLACEHOLDER_MARKERS):
        return True
    if low.startswith("<") and low.endswith(">"):
        return True
    if len(set(text)) == 1:
        return True
    return False


def _string_value(expr, lookup, seen=()):
    """Hardcoded string value of expr, or None if not fully hardcoded."""
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, str):
            return expr.value
        if isinstance(expr.value, bytes):
            return expr.value.decode("latin-1")
        return None
    if isinstance(expr, (ast.Name, ast.Attribute)):
        name = _target_name(expr)
        if name and name not in seen:
            stored = lookup(name)
            if stored is not None:
                return stored
        return None
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left = _string_value(expr.left, lookup, seen)
        right = _string_value(expr.right, lookup, seen)
        if left is not None and right is not None:
            return left + right
        return None
    if isinstance(expr, ast.JoinedStr):
        parts = []
        for part in expr.values:
            if isinstance(part, ast.Constant) and \
                    isinstance(part.value, str):
                parts.append(part.value)
            elif isinstance(part, ast.FormattedValue):
                val = _string_value(part.value, lookup, seen)
                if val is None:
                    return None
                parts.append(val)
            else:
                return None
        return "".join(parts)
    if isinstance(expr, ast.Call) and _call_leaf(expr) == "str" \
            and len(expr.args) == 1:
        return _string_value(expr.args[0], lookup, seen)
    return None


def _key_like(name):
    low = (name or "").lower().rsplit(".", 1)[-1]
    return any(part in low for part in KEY_NAME_PARTS)


def _check_key_value(name, expr, line, path, lookup, findings):
    if not _key_like(name):
        return
    value = _string_value(expr, lookup)
    if value is not None:
        if len(value) >= 32 and not _is_placeholder(value):
            findings.append(_finding(
                "SP006", path, line,
                f"{name} assigned hardcoded key material "
                f"({len(value)} chars); load key material from "
                "wallet/env, never source"))
        return
    if isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
        for elt in expr.elts:
            _check_key_value(name, elt, line, path, lookup, findings)
    elif isinstance(expr, ast.Dict):
        for key, val in zip(expr.keys, expr.values):
            key_name = key.value if isinstance(key, ast.Constant) \
                and isinstance(key.value, str) else name
            _check_key_value(key_name, val, line, path, lookup, findings)
    elif isinstance(expr, ast.IfExp):
        _check_key_value(name, expr.body, line, path, lookup, findings)
        _check_key_value(name, expr.orelse, line, path, lookup, findings)
    elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        _check_key_value(name, expr.left, line, path, lookup, findings)
        _check_key_value(name, expr.right, line, path, lookup, findings)
    elif isinstance(expr, ast.JoinedStr):
        const_parts = "".join(
            part.value for part in expr.values
            if isinstance(part, ast.Constant)
            and isinstance(part.value, str))
        if len(const_parts) >= 32 and not _is_placeholder(const_parts):
            findings.append(_finding(
                "SP006", path, line,
                f"{name} assigned hardcoded key material "
                f"({len(const_parts)} chars); load key material from "
                "wallet/env, never source"))


def _sp006_findings(tree, path):
    findings = []
    string_env = {}

    def make_lookup(stack):
        scopes = [id(s) for s in stack]

        def lookup(name):
            for scope_id in reversed(scopes):
                if (scope_id, name) in string_env:
                    return string_env[(scope_id, name)]
            return None
        return lookup

    events = []
    for node, stack in _iter_scoped(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign,
                             ast.Dict, ast.Call, ast.NamedExpr)) or \
                isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            events.append((node.lineno, node.col_offset, node, stack))
    for _, _, node, stack in sorted(events, key=lambda t: (t[0], t[1])):
        lookup = make_lookup(stack)
        scope_id = id(stack[-1]) if stack else id(tree)
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for name, value in _assignment_pairs(node):
                _check_key_value(name, value, node.lineno, path,
                                 lookup, findings)
                string_env[(scope_id, name)] = _string_value(value, lookup)
        elif isinstance(node, ast.AugAssign):
            name = _target_name(node.target)
            if name:
                added = _string_value(node.value, lookup)
                prev = lookup(name)
                if added is not None and isinstance(node.op, ast.Add):
                    combined = (prev or "") + added
                    if _key_like(name) and len(combined) >= 32 \
                            and not _is_placeholder(combined):
                        findings.append(_finding(
                            "SP006", path, node.lineno,
                            f"{name} assigned hardcoded key material "
                            f"({len(combined)} chars); load key material "
                            "from wallet/env, never source"))
                    string_env[(scope_id, name)] = combined
                else:
                    string_env[(scope_id, name)] = None
        elif isinstance(node, ast.Dict):
            for key, val in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) \
                        and isinstance(key.value, str):
                    _check_key_value(key.value, val, node.lineno, path,
                                     lookup, findings)
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg:
                    _check_key_value(kw.arg, kw.value, node.lineno, path,
                                     lookup, findings)
        elif isinstance(node, ast.NamedExpr):
            name = _target_name(node.target)
            if name:
                _check_key_value(name, node.value, node.lineno, path,
                                 lookup, findings)
                string_env[(scope_id, name)] = _string_value(
                    node.value, lookup)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            positional = args.posonlyargs + args.args
            defaults = [None] * (len(positional) - len(args.defaults)) \
                + list(args.defaults)
            for arg, default in zip(positional, defaults):
                if default is not None:
                    _check_key_value(arg.arg, default, node.lineno, path,
                                     lookup, findings)
            for arg, default in zip(args.kwonlyargs, args.kw_defaults):
                if default is not None:
                    _check_key_value(arg.arg, default, node.lineno, path,
                                     lookup, findings)
    return findings


# --- main check --------------------------------------------------------------

def check_source(source, path="<synthetic>"):
    """Return sorted coded findings for one Python source string."""
    tree = ast.parse(source, filename=path)
    findings = []
    assignments = _collect_assignments(tree)
    funcs = [(n, stack) for n, stack in _iter_scoped(tree)
             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    func_names = [f.name for f, _ in funcs]

    # SP001 untyped synapse fields
    for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
        if not _is_synapse(cls):
            continue
        for stmt in cls.body:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    names = [getattr(t, "id", "?") for t in target.elts] \
                        if isinstance(target, (ast.Tuple, ast.List)) \
                        else [getattr(target, "id",
                                      getattr(target, "attr", "?"))]
                    for name in names:
                        findings.append(_finding(
                            "SP001", path, stmt.lineno,
                            f"{cls.name}.{name} has no type annotation"))

    # SP002 missing blacklist / priority hooks
    if not any(n.startswith("blacklist") for n in func_names):
        findings.append(_finding("SP002", path, 1,
                                 "no blacklist* hook defined"))
    if not any(n.startswith(("priority", "prioritize"))
               for n in func_names):
        findings.append(_finding("SP002", path, 1,
                                 "no priority*/prioritize* hook defined"))

    # SP003 unbounded rewards: AST bound evidence on the returned value
    for fn, stack in funcs:
        if "reward" in fn.name or "score" in fn.name:
            if not _reward_bounded(fn, assignments, stack):
                findings.append(_finding(
                    "SP003", path, fn.lineno,
                    f"{fn.name} returns without AST-visible bounds "
                    "(clamp/clip call, min+max calls, or comparison "
                    "guards on the returned value)"))

    # SP004 / SP005 call-site rules
    for node, stack in _iter_scoped(tree):
        if not isinstance(node, ast.Call):
            continue
        attr = getattr(node.func, "attr", "")
        receiver = _dotted(node.func.value) if attr else ""
        env = None

        if attr == "set_weights":
            env = _env_before(assignments, stack, node.lineno)
            weights_expr = None
            for kw in node.keywords:
                if kw.arg == "weights":
                    weights_expr = kw.value
                elif kw.arg is None and isinstance(kw.value, ast.Dict):
                    for key, val in zip(kw.value.keys, kw.value.values):
                        if isinstance(key, ast.Constant) \
                                and key.value == "weights":
                            weights_expr = val
            candidates = [weights_expr] if weights_expr is not None \
                else list(node.args)
            if not any(_normalized_expr(c, env) for c in candidates):
                findings.append(_finding(
                    "SP004", path, node.lineno,
                    "set_weights weights have no AST-visible normalization "
                    "(normalize/softmax call or divide-by-sum on the "
                    "weights value)"))

        is_dendrite = (
            (attr in ("forward", "query") and receiver
             and "dendrite" in receiver)
            or attr == "dendrite")
        if is_dendrite:
            if env is None:
                env = _env_before(assignments, stack, node.lineno)
            timeout_expr = None
            seen_timeout = False
            for kw in node.keywords:
                if kw.arg == "timeout":
                    timeout_expr, seen_timeout = kw.value, True
                elif kw.arg is None and isinstance(kw.value, ast.Dict):
                    for key, val in zip(kw.value.keys, kw.value.values):
                        if isinstance(key, ast.Constant) \
                                and key.value == "timeout":
                            timeout_expr, seen_timeout = val, True
            if not seen_timeout:
                findings.append(_finding(
                    "SP005", path, node.lineno,
                    f"{receiver}.{attr} call has no timeout= argument"))
            elif not _timeout_valid(timeout_expr, env):
                findings.append(_finding(
                    "SP005", path, node.lineno,
                    f"{receiver}.{attr} timeout is not a positive finite "
                    "number (literal or resolvable constant)"))

    # SP006 hardcoded key material, all assignment shapes
    findings.extend(_sp006_findings(tree, path))

    findings.sort(key=lambda f: (f["file"], f["line"], f["code"],
                                 f["detail"]))
    seen, unique = set(), []
    for f in findings:
        key = json.dumps(f, sort_keys=True)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def collect_paths(inputs):
    """(paths, errors): zero-Python-file targets are coded errors."""
    paths, errors = [], []
    for item in inputs:
        p = Path(item)
        if p.is_dir():
            found = sorted(
                q for q in p.rglob("*.py")
                if ".git" not in q.parts and "__pycache__" not in q.parts)
            if not found:
                errors.append({"path": str(item),
                               "error": "no_python_files"})
            paths.extend(found)
        elif p.is_file():
            if p.suffix == ".py":
                paths.append(p)
            else:
                errors.append({"path": str(item),
                               "error": "no_python_files"})
        else:
            errors.append({"path": str(item), "error": "not_found"})
    unique, seen = [], set()
    for p in paths:
        if str(p) not in seen:
            seen.add(str(p))
            unique.append(p)
    return unique, errors


def build_report(inputs):
    paths, errors = collect_paths(inputs)
    files, all_findings = [], []
    for path in paths:
        entry = {"path": str(path), "sha256": None, "findings": []}
        try:
            data = path.read_bytes()
        except OSError:
            errors.append({"path": str(path), "error": "unreadable_file"})
            files.append(entry)
            continue
        entry["sha256"] = hashlib.sha256(data).hexdigest()
        try:
            source = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            errors.append({"path": str(path), "error": "non_utf8_input"})
            files.append(entry)
            continue
        try:
            entry["findings"] = check_source(source, str(path))
        except SyntaxError as exc:
            errors.append({"path": str(path), "error": "syntax_error",
                           "line": exc.lineno or 0})
        except ValueError:
            errors.append({"path": str(path), "error": "syntax_error",
                           "line": 0})
        files.append(entry)
        all_findings.extend(entry["findings"])
    files.sort(key=lambda e: e["path"])
    all_findings.sort(key=lambda f: (f["file"], f["line"], f["code"],
                                     f["detail"]))
    errors.sort(key=lambda e: (e["path"], e["error"]))
    report = {
        "schema": SCHEMA,
        "tool": "subnet-preflight",
        "version": VERSION,
        "verdict": "error" if errors else
                   ("fail" if all_findings else "pass"),
        "summary": {"files": len(files),
                    "findings": len(all_findings),
                    "errors": len(errors),
                    "codes": sorted({f["code"] for f in all_findings})},
        "files": files,
        "findings": all_findings,
        "errors": errors,
    }
    canonical = json.dumps(report, sort_keys=True,
                           separators=(",", ":")).encode()
    report["report_hash"] = hashlib.sha256(canonical).hexdigest()
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="subnet-preflight",
        description="Static CI gate for Bittensor subnet repos.")
    parser.add_argument("paths", nargs="+",
                        help="Python files or directories to scan")
    parser.add_argument("--format", choices=("json", "text"),
                        default="json")
    parser.add_argument("--output", help="write report to this file")
    args = parser.parse_args(argv)
    report = build_report(args.paths)
    if args.format == "json":
        text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    else:
        lines = [f"subnet-preflight {VERSION}: {report['verdict']} "
                 f"({report['summary']['findings']} findings, "
                 f"{report['summary']['files']} files, "
                 f"{report['summary']['errors']} errors)"]
        lines += [f"{f['file']}:{f['line']} {f['code']} {f['rule']} "
                  f"- {f['detail']}" for f in report["findings"]]
        lines += [f"{e['path']} error {e['error']}"
                  for e in report["errors"]]
        lines.append(f"report_hash {report['report_hash']}")
        text = "\n".join(lines) + "\n"
    if args.output:
        try:
            Path(args.output).write_text(text)
        except OSError:
            print(json.dumps({"schema": SCHEMA, "verdict": "error",
                              "errors": [{"path": args.output,
                                          "error": "unreadable_file"}]},
                             sort_keys=True))
            return 2
    else:
        sys.stdout.write(text)
    if report["errors"]:
        return 2
    return 1 if report["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
