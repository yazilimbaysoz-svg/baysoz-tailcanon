"""Baysöz Labs <baysozlabs@proton.me> — bounded OTTL subset for baysoz-tailcanon."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .errors import InputError
from .model import Span

_TOKEN_RE = re.compile(
    r'\s*(?:(?P<string>"(?:[^"\\]|\\.)*")|(?P<number>-?\d+(?:\.\d+)?)|'
    r"(?P<op>==|!=|>=|<=|>|<)|(?P<lparen>\()|(?P<rparen>\))|"
    r'(?P<word>[A-Za-z_][A-Za-z0-9_.\[\]"]*))'
)
_KIND_PATHS = {"span.kind", "kind", "spanevent.kind", "status.code"}
_MAX_CONDITIONS = 100
_MAX_CONDITION_LENGTH = 1024
_MISSING = object()


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str


@dataclass(frozen=True)
class Comparison:
    """One bounded OTTL comparison."""

    lhs: str
    op: str
    rhs: Any

    def evaluate(self, span: Span, event: dict[str, Any] | None) -> bool:
        left = resolve_path(self.lhs, span, event)
        if left is _MISSING:
            return False
        right = normalize_right(self.lhs, self.rhs)
        if isinstance(left, bool) or isinstance(right, bool):
            left_bool = bool(left)
            right_bool = bool(right)
            if self.op == "==":
                return left_bool == right_bool
            if self.op == "!=":
                return left_bool != right_bool
            return False
        if isinstance(left, (int, float)) and isinstance(right, (int, float)):
            first, second = float(left), float(right)
        else:
            first, second = str(left), str(right)
        if self.op == "==":
            return first == second
        if self.op == "!=":
            return first != second
        if self.op == ">=":
            return first >= second
        if self.op == "<=":
            return first <= second
        if self.op == ">":
            return first > second
        return first < second

    def kind_names(self) -> set[str]:
        """Return span-kind literals constrained by this comparison."""
        if self.lhs not in _KIND_PATHS or not isinstance(self.rhs, str):
            return set()
        return {self.rhs.upper().removeprefix("SPAN_KIND_")}


@dataclass(frozen=True)
class BoolOp:
    """Boolean composition of bounded OTTL comparisons."""

    operator: str
    left: Any
    right: Any

    def evaluate(self, span: Span, event: dict[str, Any] | None) -> bool:
        if self.operator == "and":
            return self.left.evaluate(span, event) and self.right.evaluate(span, event)
        return self.left.evaluate(span, event) or self.right.evaluate(span, event)

    def kind_names(self) -> set[str]:
        return self.left.kind_names() | self.right.kind_names()


@dataclass(frozen=True)
class Negation:
    """Negation of a bounded OTTL expression."""

    expression: Any

    def evaluate(self, span: Span, event: dict[str, Any] | None) -> bool:
        return not self.expression.evaluate(span, event)

    def kind_names(self) -> set[str]:
        return self.expression.kind_names()


@dataclass(frozen=True)
class OTTLConditions:
    """Compiled span and span-event condition groups."""

    span: tuple[Any, ...]
    spanevent: tuple[Any, ...]
    error_mode: str

    def matches_span(self, span: Span) -> bool:
        return all(condition.evaluate(span, None) for condition in self.span)

    def matches_event(self, span: Span) -> bool:
        if not self.spanevent:
            return True
        return any(all(condition.evaluate(span, event) for condition in self.spanevent) for event in span.events)

    def kind_names(self) -> set[str]:
        names: set[str] = set()
        for expression in (*self.span, *self.spanevent):
            names |= expression.kind_names()
        return names


def normalize_right(path: str, value: Any) -> Any:
    """Normalize enum-style literals for span kind and status comparisons."""
    if path in _KIND_PATHS and isinstance(value, str):
        return value.upper().removeprefix("SPAN_KIND_").removeprefix("STATUS_CODE_")
    return value


def resolve_path(path: str, span: Span, event: dict[str, Any] | None) -> Any:
    """Resolve the supported OTTL path subset against a span and optional event."""
    attribute_match = re.fullmatch(r'(span|resource|spanevent)\.attributes\["([^"]+)"\]', path)
    if attribute_match:
        scope, key = attribute_match.groups()
        if scope == "resource":
            return span.resource_attributes.get(key, _MISSING)
        if scope == "span":
            return span.attributes.get(key, _MISSING)
        if event is None:
            return _MISSING
        attributes = event.get("attributes", {})
        return attributes.get(key, _MISSING) if isinstance(attributes, dict) else _MISSING
    if path in {"span.name", "name"}:
        return span.name
    if path in {"span.kind", "kind"}:
        return span.kind.removeprefix("SPAN_KIND_")
    if path == "status.code":
        return span.status_code.removeprefix("STATUS_CODE_")
    if path == "spanevent.name" and event is not None:
        return event.get("name", _MISSING)
    if path == "span.trace_state":
        return span.tracestate
    if path == "span.flags":
        return span.flags
    return _MISSING


def tokenize(expression: str, path: str) -> list[_Token]:
    """Tokenize a bounded OTTL condition."""
    tokens: list[_Token] = []
    position = 0
    while position < len(expression):
        match = _TOKEN_RE.match(expression, position)
        if match is None:
            raise InputError(f"{path}: unsupported OTTL syntax near {expression[position:]!r}")
        kind = match.lastgroup
        if kind is None:
            raise InputError(f"{path}: unsupported OTTL syntax")
        if kind == "op":
            token = _Token("op", match.group("op"))
        elif kind == "lparen":
            token = _Token("lparen", "(")
        elif kind == "rparen":
            token = _Token("rparen", ")")
        elif kind == "word":
            token = _Token("word", match.group("word"))
        elif kind == "number":
            token = _Token("number", match.group("number"))
        else:
            token = _Token("string", match.group("string"))
        tokens.append(token)
        position = match.end()
    return tokens


def parse_expression(expression: str, path: str) -> Any:
    """Parse the supported OTTL subset: comparisons, and, or, not, parentheses."""
    tokens = tokenize(expression, path)
    if not tokens:
        raise InputError(f"{path}: empty OTTL condition")

    class Parser:
        def __init__(self) -> None:
            self.index = 0

        def peek(self) -> _Token | None:
            if self.index >= len(tokens):
                return None
            return tokens[self.index]

        def take(self) -> _Token:
            token = self.peek()
            if token is None:
                raise InputError(f"{path}: unexpected end of OTTL condition")
            self.index += 1
            return token

        def parse_or(self) -> Any:
            node = self.parse_and()
            while self.peek() is not None and self.peek().value == "or":
                self.take()
                node = BoolOp("or", node, self.parse_and())
            return node

        def parse_and(self) -> Any:
            node = self.parse_unary()
            while self.peek() is not None and self.peek().value == "and":
                self.take()
                node = BoolOp("and", node, self.parse_unary())
            return node

        def parse_unary(self) -> Any:
            token = self.peek()
            if token is None:
                raise InputError(f"{path}: unexpected end of OTTL condition")
            if token.value == "not":
                self.take()
                return Negation(self.parse_unary())
            if token.kind == "lparen":
                self.take()
                node = self.parse_or()
                closing = self.take()
                if closing.kind != "rparen":
                    raise InputError(f"{path}: unclosed OTTL parenthesis")
                return node
            return self.parse_comparison()

        def parse_comparison(self) -> Any:
            lhs = self.take()
            operator = self.take()
            rhs = self.take()
            if lhs.kind != "word" or operator.kind != "op":
                raise InputError(f"{path}: expected OTTL comparison")
            if rhs.kind not in {"word", "number", "string"}:
                raise InputError(f"{path}: expected OTTL literal")
            return Comparison(lhs.value, operator.value, parse_literal(rhs))

    parser = Parser()
    node = parser.parse_or()
    if parser.peek() is not None:
        raise InputError(f"{path}: trailing OTTL tokens")
    return node


def parse_literal(token: _Token) -> Any:
    """Convert a tokenized literal to a Python value."""
    if token.kind == "string":
        return json.loads(token.value)
    if token.kind == "number":
        return float(token.value) if "." in token.value else int(token.value)
    if token.value == "true":
        return True
    if token.value == "false":
        return False
    return token.value


def compile_ottl(config: object, path: str) -> OTTLConditions:
    """Compile a validated subset of an ottl_condition policy block."""
    if not isinstance(config, dict):
        raise InputError(f"{path}: ottl_condition must be a mapping")
    error_mode = config.get("error_mode", "ignore")
    if error_mode not in {"ignore", "propagate"}:
        raise InputError(f"{path}.error_mode: expected ignore or propagate")
    groups: dict[str, tuple[Any, ...]] = {}
    for group_name in ("span", "spanevent"):
        raw = config.get(group_name, [])
        if raw is None:
            raw = []
        if not isinstance(raw, list):
            raise InputError(f"{path}.{group_name}: expected a list")
        if len(raw) > _MAX_CONDITIONS:
            raise InputError(f"{path}.{group_name}: exceeds {_MAX_CONDITIONS} condition safety limit")
        compiled: list[Any] = []
        for index, expression in enumerate(raw):
            expression_path = f"{path}.{group_name}[{index}]"
            if not isinstance(expression, str):
                raise InputError(f"{expression_path}: condition must be a string")
            if len(expression) > _MAX_CONDITION_LENGTH:
                raise InputError(f"{expression_path}: condition exceeds {_MAX_CONDITION_LENGTH} characters")
            compiled.append(parse_expression(expression, expression_path))
        groups[group_name] = tuple(compiled)
    if not groups["span"] and not groups["spanevent"]:
        raise InputError(f"{path}: ottl_condition requires span or spanevent conditions")
    return OTTLConditions(span=groups["span"], spanevent=groups["spanevent"], error_mode=str(error_mode))
