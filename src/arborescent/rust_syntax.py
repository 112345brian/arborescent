"""The item structure of one Rust file, without a parser dependency: modules, traits, impls, ``use`` paths and doc comments.

Only what port discovery reads. A token is classified (comments, strings, raw strings, lifetimes), brackets are matched into
trees, and the items of the file and of its inline modules are read off them. Function bodies are never entered. From a macro
only the ``mod`` declarations are read, so other items written inside a function or a macro are not seen."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

__all__ = ["Group", "Impl", "Items", "Mod", "RustSyntaxError", "Token", "Trait", "Use", "parse_items", "render"]


class RustSyntaxError(ValueError):
    """The file cannot be read through: an unterminated literal or comment, or an unmatched bracket."""


@dataclass(frozen=True)
class Token:
    kind: str  # "ident", "lifetime", "literal", "punct", "doc" (of the next item) or "inner-doc" (of the enclosing one)
    text: str
    line: int


@dataclass(frozen=True)
class Group:
    open: str  # "(", "[" or "{"
    body: tuple[Token | Group, ...]
    line: int


Tree = Token | Group


@dataclass(frozen=True)
class Trait:
    name: str
    doc: str
    has_method: bool
    test_only: bool


@dataclass(frozen=True)
class Impl:
    trait: tuple[str, ...]  # the path as written, without generic arguments; a leading "" is a leading `::`
    target: tuple[Tree, ...]  # the type after `for`
    params: tuple[tuple[str, str], ...]  # the impl's type parameters and the bounds written on each
    test_only: bool


@dataclass(frozen=True)
class Use:
    path: tuple[str, ...]
    alias: str  # "" for a glob


@dataclass(frozen=True)
class Mod:
    name: str
    items: Items | None  # None for `mod name;`, whose items are in another file
    doc: str
    path: str  # from `#[path = "..."]`
    test_only: bool


@dataclass(frozen=True)
class Items:
    traits: tuple[Trait, ...] = ()
    impls: tuple[Impl, ...] = ()
    uses: tuple[Use, ...] = ()
    mods: tuple[Mod, ...] = ()
    types: tuple[str, ...] = ()  # structs, enums, unions and type aliases
    doc: str = ""  # `//!`
    test_only: bool = False  # `#![cfg(test)]`
    macros: tuple[tuple[str, tuple[Mod, ...]], ...] = ()  # each `macro_rules!` with the modules its expansion declares
    calls: tuple[tuple[str, bool], ...] = ()  # (macro name, test only) of each invocation


_TOKEN = re.compile(
    r"""(?P<space>\s+)
    |(?P<line>//[^\n]*)
    |(?P<block>/\*)
    |(?P<raw>(?:br|cr|r)(?P<hashes>\#*)")
    |(?P<string>[bc]?"(?:\\.|[^"\\])*")
    |(?P<char>b?'(?:\\(?:u\{[0-9a-fA-F_]*\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])')
    |(?P<lifetime>'[^\W\d]\w*)
    |(?P<ident>(?:r\#)?[^\W\d]\w*)
    |(?P<number>\d\w*)
    |(?P<punct>::|->|=>|[^"'\s\w])""",
    re.VERBOSE | re.DOTALL,
)
_COMMENT_EDGE = re.compile(r"/\*|\*/")
_CLOSERS = {"(": ")", "[": "]", "{": "}"}


def _block_end(source: str, start: int, line: int) -> int:
    """Where the block comment opened at ``start`` ends; Rust's block comments nest."""
    depth = 0
    for edge in _COMMENT_EDGE.finditer(source, start):
        depth += 1 if edge.group() == "/*" else -1
        if depth == 0:
            return edge.end()
    raise RustSyntaxError(f"unterminated block comment at line {line}")


def _comment(text: str, line: int) -> Token | None:
    """The token of a comment that documents something; ``////`` and ``/***`` are ordinary comments."""
    block = text.startswith("/*")
    body = text[3:-2] if block else text[3:]
    if block:
        body = "\n".join(re.sub(r"^\s*\*(?!\S)", "", each) for each in body.split("\n"))
    if text[:3] in ("//!", "/*!"):
        return Token("inner-doc", body, line)
    plain = text.startswith(("////", "/***")) or text == "/**/"
    return Token("doc", body, line) if text[:3] in ("///", "/**") and not plain else None


def _lexeme(source: str, position: int, line: int) -> tuple[str, int]:
    """``(kind, end)`` of what starts at ``position``; block comments and raw strings are closed here, not by the pattern."""
    found = _TOKEN.match(source, position)
    if found is None:
        raise RustSyntaxError(f"unterminated string or character literal at line {line}")
    kind, end = str(found.lastgroup), found.end()
    if kind == "block":
        return kind, _block_end(source, position, line)
    if kind != "raw":
        return kind, end
    closer = '"' + found["hashes"]
    close = source.find(closer, end)
    if close < 0:
        raise RustSyntaxError(f"unterminated raw string at line {line}")
    return kind, close + len(closer)


def _token(kind: str, text: str, line: int) -> Token | None:
    """The token a lexeme makes; None for space and ordinary comments."""
    if kind in ("line", "block"):
        return _comment(text, line)
    if kind == "space":
        return None
    if kind in ("raw", "string", "char", "number"):
        return Token("literal", text, line)
    return Token(kind, text.removeprefix("r#") if kind == "ident" else text, line)


def _tokens(source: str) -> list[Token]:
    out: list[Token] = []
    position, line = 0, 1
    if source.startswith("#!") and not source.startswith("#!["):  # a shebang
        position = source.find("\n") if "\n" in source else len(source)
    while position < len(source):
        kind, end = _lexeme(source, position, line)
        text = source[position:end]
        if (token := _token(kind, text, line)) is not None:
            out.append(token)
        line += text.count("\n")
        position = end
    return out


def _trees(tokens: Sequence[Token]) -> tuple[Tree, ...]:
    stack: list[tuple[str, int, list[Tree]]] = [("", 0, [])]
    for token in tokens:
        if token.kind != "punct" or token.text not in "([{)]}":
            stack[-1][2].append(token)
        elif token.text in _CLOSERS:
            stack.append((token.text, token.line, []))
        else:
            opener, line, body = stack.pop()
            if not opener or _CLOSERS[opener] != token.text:
                raise RustSyntaxError(f"unmatched {token.text!r} at line {token.line}")
            stack[-1][2].append(Group(opener, tuple(body), line))
    if len(stack) > 1:
        raise RustSyntaxError(f"unclosed {stack[-1][0]!r} at line {stack[-1][1]}")
    return tuple(stack[0][2])


def _is(tree: Tree | None, *texts: str) -> bool:
    return isinstance(tree, Token) and tree.kind in ("ident", "punct") and tree.text in texts


def _brace(tree: Tree | None) -> bool:
    return isinstance(tree, Group) and tree.open == "{"


def render(trees: Sequence[Tree]) -> str:
    """The trees as Rust source, spaced the way it is usually written."""
    out = ""
    for tree in trees:
        if isinstance(tree, Group):
            out += tree.open + render(tree.body) + _CLOSERS[tree.open]
            continue
        text = tree.text
        if text in (",", ";", ":"):
            out += text + " "
        elif text in ("+", "=", "->"):
            out += f" {text} "
        else:
            joined = out and (out[-1].isalnum() or out[-1] in "_'") and (text[0].isalnum() or text[0] in "_'")
            out += f" {text}" if joined else text
    return out.strip()


def _literal(token: Tree) -> str:
    """The text of a string literal token."""
    if not isinstance(token, Token) or token.kind != "literal" or '"' not in token.text:
        return ""
    return token.text[token.text.index('"') + 1 : token.text.rindex('"')].replace('\\"', '"')


def _split(trees: Sequence[Tree], separator: str) -> list[list[Tree]]:
    """``trees`` split at each ``separator`` that is not inside ``<...>``; empty parts are dropped."""
    parts: list[list[Tree]] = [[]]
    depth = 0
    for tree in trees:
        depth += _is(tree, "<") - _is(tree, ">")
        if depth == 0 and _is(tree, separator):
            parts.append([])
        else:
            parts[-1].append(tree)
    return [part for part in parts if part]


def _test_only(predicate: Sequence[Tree]) -> bool:
    """Whether a ``cfg`` predicate can only hold in a test build."""
    if len(predicate) == 1:
        return _is(predicate[0], "test")
    if len(predicate) != 2 or not isinstance(predicate[1], Group):
        return False
    parts = [_test_only(part) for part in _split(predicate[1].body, ",")]
    if _is(predicate[0], "all"):
        return any(parts)
    return _is(predicate[0], "any") and bool(parts) and all(parts)


@dataclass
class _Attributes:
    """What the doc comments and attributes written before an item say about it."""

    docs: list[str]
    test_only: bool = False
    path: str = ""

    def add(self, attribute: Sequence[Tree]) -> None:
        if not attribute:
            return
        head, rest = attribute[0], attribute[1:]
        if _is(head, "test") and not rest:
            self.test_only = True
        elif _is(head, "cfg") and rest and isinstance(rest[0], Group):
            self.test_only = self.test_only or _test_only(rest[0].body)
        elif len(rest) == 2 and _is(rest[0], "="):
            if _is(head, "doc"):
                self.docs.append(_literal(rest[1]))
            elif _is(head, "path"):
                self.path = _literal(rest[1])

    @property
    def doc(self) -> str:
        return "\n".join(line.strip() for each in self.docs for line in each.split("\n"))


def _after_generics(trees: Sequence[Tree], start: int) -> int:
    """The index past the ``<...>`` that opens at ``start``, or ``start`` when none does."""
    depth = 0
    for index in range(start, len(trees)):
        depth += _is(trees[index], "<") - _is(trees[index], ">")
        if depth <= 0:
            return index + 1 if _is(trees[index], ">") else start
    return start


def _until(trees: Sequence[Tree], start: int, *texts: str) -> int:
    """The index of the next brace group or one of ``texts`` outside ``<...>``, or the end."""
    depth = 0
    for index in range(start, len(trees)):
        tree = trees[index]
        if depth <= 0 and (_brace(tree) or _is(tree, *texts)):
            return index
        depth += _is(tree, "<") - _is(tree, ">")
    return len(trees)


def _path(trees: Sequence[Tree]) -> tuple[str, ...]:
    """``a::b::C<D>`` as ("a", "b", "C"); empty when the trees are not a plain path."""
    parts: list[str] = []
    index = 0
    if trees and _is(trees[0], "::"):
        parts.append("")
        index = 1
    while index < len(trees):
        token = trees[index]
        if not isinstance(token, Token) or token.kind != "ident":
            return ()
        parts.append(token.text)
        index = _after_generics(trees, index + 1)
        if index < len(trees):
            if not _is(trees[index], "::"):
                return ()
            index += 1
    return tuple(parts)


def _params(generics: Sequence[Tree], where: Sequence[Tree]) -> tuple[tuple[str, str], ...]:
    """The type parameters of ``<...>`` with the bounds written on them there or in the ``where`` clause."""
    bounds: dict[str, list[str]] = {}
    for part in _split(generics[1:-1], ","):
        head = part[0]
        if isinstance(head, Token) and head.kind == "ident" and head.text != "const":
            written = _split(part[2:], "=")[:1] if len(part) > 2 and _is(part[1], ":") else []
            bounds[head.text] = [render(each) for each in written]
    for part in _split(where, ","):
        head = part[0]
        if isinstance(head, Token) and head.text in bounds and len(part) > 2 and _is(part[1], ":"):
            bounds[head.text].append(render(part[2:]))
    return tuple((name, " + ".join(written)) for name, written in bounds.items())


def _impl(trees: Sequence[Tree], start: int, test_only: bool) -> tuple[Impl | None, int]:
    """The ``impl`` whose keyword is just before ``start``; None for an inherent or a negative one."""
    after = _after_generics(trees, start)
    end = start
    depth, joint, where = 0, None, None
    for end in range(after, len(trees)):
        tree = trees[end]
        if depth <= 0 and _brace(tree):
            break
        if depth <= 0 and _is(tree, "for") and joint is None and not _is(trees[end + 1] if end + 1 < len(trees) else None, "<"):
            joint = end
        elif depth <= 0 and _is(tree, "where") and where is None:
            where = end
        depth += _is(tree, "<") - _is(tree, ">")
    else:
        return None, len(trees)
    if joint is None or _is(trees[after], "!"):
        return None, end + 1
    head = after
    if _is(trees[head], "for"):  # `impl for<'a> Trait<'a> for T`
        head = _after_generics(trees, head + 1)
    trait = _path(trees[head:joint])
    target = tuple(trees[joint + 1 : where if where is not None else end])
    params = _params(trees[start:after], trees[where + 1 : end] if where is not None else ())
    return (Impl(trait, target, params, test_only) if trait and target else None), end + 1


def _alias(path: list[str], after: Sequence[Tree]) -> list[Use]:
    """``path as name``; ``as _`` brings in nothing that can be named."""
    name = after[0] if after else None
    return [Use(tuple(path), name.text)] if isinstance(name, Token) and name.text != "_" and path else []


def _use(trees: Sequence[Tree], prefix: tuple[str, ...]) -> list[Use]:
    """Every name one ``use`` tree brings in."""
    path = list(prefix)
    if not path and trees and _is(trees[0], "::"):
        path.append("")
    for index, tree in enumerate(trees):
        if isinstance(tree, Group):
            return [each for part in _split(tree.body, ",") for each in _use(part, tuple(path))]
        if _is(tree, "*"):
            return [Use(tuple(path), "")]
        if _is(tree, "as"):
            return _alias(path, trees[index + 1 :])
        if not _is(tree, "::"):
            path.append(tree.text)
    if len(path) > 1 and path[-1] == "self":
        path.pop()
    return [Use(tuple(path), path[-1])] if path else []


def _has_method(body: Sequence[Tree]) -> bool:
    for index, tree in enumerate(body):
        following = body[index + 1] if index + 1 < len(body) else None
        if _is(tree, "fn") and isinstance(following, Token) and following.kind == "ident":
            return True
    return False


def _mod_of(trees: Sequence[Tree], index: int, before: _Attributes) -> Mod | None:
    """The module declared by the ``mod`` at ``index``, if that is what is there."""
    name = trees[index + 1] if index + 1 < len(trees) else None
    body = trees[index + 2] if index + 2 < len(trees) else None
    if not _is(trees[index], "mod") or not isinstance(name, Token) or name.kind != "ident" or not (_is(body, ";") or _brace(body)):
        return None
    items = _items(body.body) if isinstance(body, Group) else None
    return Mod(name.text, items, before.doc, before.path, before.test_only)


def _macro_mods(trees: Sequence[Tree], test_only: bool) -> list[Mod]:
    """Every ``mod`` written anywhere in a macro's brackets, as in ``cfg_if!``; an attribute also covers the block after it."""
    out: list[Mod] = []
    before = _Attributes([], test_only)
    index = 0
    while index < len(trees):
        tree = trees[index]
        following = trees[index + 1] if index + 1 < len(trees) else None
        step = 1
        if isinstance(tree, Token) and tree.kind == "doc":
            before.docs.append(tree.text)
        elif _is(tree, "#") and isinstance(following, Group):
            before.add(following.body)
            step = 2
        elif (mod := _mod_of(trees, index, before)) is not None:
            out.append(mod)
            before, step = _Attributes([], test_only), 3
        elif isinstance(tree, Group):
            out += _macro_mods(tree.body, before.test_only)
            if tree.open == "{":
                before = _Attributes([], test_only)
        elif _is(tree, ";"):
            before = _Attributes([], test_only)
        index += step
    return out


class _Reader:
    def __init__(self) -> None:
        self.traits: list[Trait] = []
        self.impls: list[Impl] = []
        self.uses: list[Use] = []
        self.mods: list[Mod] = []
        self.types: list[str] = []
        self.macros: list[tuple[str, tuple[Mod, ...]]] = []
        self.calls: list[tuple[str, bool]] = []
        self.inner = _Attributes([])

    def item(self, trees: Sequence[Tree], index: int, before: _Attributes) -> int | None:
        """Read the item whose keyword is at ``index`` and return where it ends; None when no item starts there."""
        word = trees[index]
        if not isinstance(word, Token) or word.kind != "ident":
            return None
        following = trees[index + 1] if index + 1 < len(trees) else None
        if word.text == "impl":
            return self._impl(trees, index, before)
        if word.text == "use":
            return self._use(trees, index, before)
        if word.text in ("static", "const") and not _is(following, "fn", "unsafe", "async", "extern", "impl", "trait"):
            return _until_semicolon(trees, index + 1) + 1
        if not isinstance(following, Token) or following.kind != "ident":
            return None
        return self._named(word.text, trees, index, following.text, before)

    def macro(self, trees: Sequence[Tree], index: int, before: _Attributes) -> int:
        """Read the macro whose ``!`` is at ``index`` and return how many trees it takes."""
        name = trees[index - 1] if index else None
        following = trees[index + 1] if index + 1 < len(trees) else None
        if isinstance(following, Token):  # `macro_rules! name { ... }`
            body = trees[index + 2] if index + 2 < len(trees) else None
            if _is(name, "macro_rules") and isinstance(body, Group):
                self.macros.append((following.text, tuple(_macro_mods(body.body, False))))
            return 3
        if isinstance(following, Group) and isinstance(name, Token):
            self.mods += _macro_mods(following.body, before.test_only)
            self.calls.append((name.text, before.test_only))
        return 2

    def _named(self, word: str, trees: Sequence[Tree], index: int, name: str, before: _Attributes) -> int | None:
        if word == "mod":
            return self._mod(trees, index, name, before)
        if word == "trait":
            return self._trait(trees, index, name, before)
        if word in ("struct", "enum", "union", "type"):
            self.types.append(name)
        elif word != "fn":
            return None
        return _until(trees, index + 2, ";") + 1

    def _impl(self, trees: Sequence[Tree], index: int, before: _Attributes) -> int:
        impl, end = _impl(trees, index + 1, before.test_only)
        if impl is not None:
            self.impls.append(impl)
        return end

    def _use(self, trees: Sequence[Tree], index: int, before: _Attributes) -> int:
        end = _until_semicolon(trees, index + 1)
        if not before.test_only:
            self.uses += _use(trees[index + 1 : end], ())
        return end + 1

    def _mod(self, trees: Sequence[Tree], index: int, name: str, before: _Attributes) -> int:
        body = trees[index + 2] if index + 2 < len(trees) else None
        items = _items(body.body) if isinstance(body, Group) and body.open == "{" else None
        self.mods.append(Mod(name, items, before.doc, before.path, before.test_only))
        return index + 3

    def _trait(self, trees: Sequence[Tree], index: int, name: str, before: _Attributes) -> int:
        end = _until(trees, index + 2, ";")
        body = trees[end] if end < len(trees) else None
        if isinstance(body, Group):  # without a body it is a trait alias
            self.traits.append(Trait(name, before.doc, _has_method(body.body), before.test_only))
        return end + 1


def _until_semicolon(trees: Sequence[Tree], start: int) -> int:
    """The index of the next ``;``; brackets are already grouped, so none inside them counts."""
    return next((index for index in range(start, len(trees)) if _is(trees[index], ";")), len(trees))


def _items(trees: Sequence[Tree]) -> Items:
    reader = _Reader()
    before = _Attributes([])
    index = 0
    while index < len(trees):
        tree = trees[index]
        following = trees[index + 1] if index + 1 < len(trees) else None
        if isinstance(tree, Token) and tree.kind in ("doc", "inner-doc"):
            (before if tree.kind == "doc" else reader.inner).docs.append(tree.text)
            index += 1
        elif _is(tree, "#") and isinstance(following, Group):
            before.add(following.body)
            index += 2
        elif _is(tree, "#") and _is(following, "!") and index + 2 < len(trees) and isinstance(group := trees[index + 2], Group):
            reader.inner.add(group.body)
            index += 3
        elif _is(tree, "!"):
            index += reader.macro(trees, index, before)
            before = _Attributes([])
        elif (end := reader.item(trees, index, before)) is not None:
            index, before = end, _Attributes([])
        else:
            if _is(tree, ";") or _brace(tree):
                before = _Attributes([])
            index += 1
    return Items(
        tuple(reader.traits), tuple(reader.impls), tuple(reader.uses), tuple(reader.mods), tuple(reader.types),
        reader.inner.doc, reader.inner.test_only, tuple(reader.macros), tuple(reader.calls),
    )


def parse_items(source: str) -> Items:
    """The items of a file, inline modules included."""
    return _items(_trees(_tokens(source)))
