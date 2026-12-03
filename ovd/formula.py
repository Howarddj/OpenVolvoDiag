"""Tiny, safe arithmetic evaluator for PID/DID scaling formulas.

Variables: A, B, C, D ... = data bytes; X = whole value as unsigned big-endian
integer; S = same as signed. Functions: min, max, abs, round.
"""
from __future__ import annotations

import ast
import operator

_BIN = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
        ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
        ast.Pow: operator.pow, ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
        ast.RShift: operator.rshift, ast.LShift: operator.lshift}
_UN = {ast.USub: operator.neg, ast.UAdd: operator.pos}
_FUNCS = {"min": min, "max": max, "abs": abs, "round": round}


def _vars(data: bytes) -> dict[str, float]:
    v = {chr(ord("A") + i): b for i, b in enumerate(data[:26])}
    if data:
        v["X"] = int.from_bytes(data, "big")
        v["S"] = int.from_bytes(data, "big", signed=True)
    return v


def evaluate(expr: str, data: bytes) -> float:
    tree = ast.parse(expr, mode="eval")
    env = _vars(data)

    def ev(n):
        if isinstance(n, ast.Expression):
            return ev(n.body)
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
            return n.value
        if isinstance(n, ast.Name):
            if n.id not in env:
                raise ValueError(f"Not enough data bytes for '{n.id}'")
            return env[n.id]
        if isinstance(n, ast.BinOp) and type(n.op) in _BIN:
            return _BIN[type(n.op)](ev(n.left), ev(n.right))
        if isinstance(n, ast.UnaryOp) and type(n.op) in _UN:
            return _UN[type(n.op)](ev(n.operand))
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                and n.func.id in _FUNCS and not n.keywords):
            return _FUNCS[n.func.id](*[ev(a) for a in n.args])
        raise ValueError(f"Unsupported expression element: {ast.dump(n)}")

    return ev(tree)
