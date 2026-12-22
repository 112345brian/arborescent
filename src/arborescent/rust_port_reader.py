"""The Rust reader of ports: every ``trait`` with a method in the configured crates is a port, every ``impl`` of it an
implementation, as ``port_record`` records.

A crate is read from its roots through its ``mod`` declarations, so a file nothing declares is not compiled and not read.
Names are Rust paths (``demo::time::Clock``), followed through ``use``, ``crate``, ``self``, ``super`` and the other crates
read. Of what a macro writes only its ``mod`` declarations are seen; test-only items, test doubles and integration tests are not production code."""

from __future__ import annotations

import posixpath
import tomllib
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any, cast

from .domain import PolicyError, PortBinding
from .facts import first_paragraph
from .port_record import Implementation, PortRecord, PortSet
from .rust_syntax import (
    Group,
    Impl,
    Items,
    Mod,
    RustSyntaxError,
    Token,
    Tree,
    parse_items,
    render,
)

__all__ = ["crate_roots", "rust_ports"]

ModulePath = tuple[str, ...]  # (crate name, module, ...)


@dataclass
class _Module:
    doc: str = ""
    parts: list[tuple[str, Items]] = field(default_factory=lambda: list[tuple[str, Items]]())  # (file, items); one per declaration
    children: set[str] = field(default_factory=lambda: set[str]())


def _manifest(files: Mapping[str, str], folder: str) -> dict[str, Any] | None:
    text = files.get(posixpath.join(folder, "Cargo.toml"))
    if text is None:
        return None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise PolicyError(f"{posixpath.join(folder, 'Cargo.toml')} is not valid TOML: {error}") from error


def _folder(*parts: str) -> str:
    joined = posixpath.normpath(posixpath.join(*parts))
    return "" if joined == "." else joined


def _packages(files: Mapping[str, str], folders: Sequence[str]) -> Iterator[tuple[str, dict[str, Any]]]:
    """``(folder, manifest)`` of every package the configured folders name, a workspace standing for its members."""
    seen: set[str] = set()
    manifests = sorted(_folder(posixpath.dirname(path)) for path in files if posixpath.basename(path) == "Cargo.toml")
    for configured in folders:
        folder = _folder(configured)
        manifest = _manifest(files, folder)
        if manifest is None:
            raise PolicyError(f"`ports.rust` names {configured!r}, which has no Cargo.toml the scan can see")
        workspace = cast("dict[str, Any]", manifest.get("workspace", {}))
        left_out = [_folder(folder, each) for each in workspace.get("exclude", [])]
        members = [folder] + [
            each for pattern in workspace.get("members", []) for each in manifests
            if _matches(each, _folder(folder, pattern)) and each not in left_out
        ]
        for member in members:
            found = _manifest(files, member)
            if found is not None and "package" in found and member not in seen:
                seen.add(member)
                yield member, found


def _matches(folder: str, pattern: str) -> bool:
    """A workspace member glob, where ``*`` stays inside one path segment."""
    mine, theirs = folder.split("/"), pattern.split("/")
    return len(mine) == len(theirs) and all(fnmatchcase(a, b) for a, b in zip(mine, theirs, strict=True))


def crate_roots(files: Mapping[str, str], folders: Sequence[str]) -> list[tuple[str, str]]:
    """``(crate name, root file)`` of every library, then every binary, the manifests declare or imply.

    A binary that shares its library's name is called ``<name>_bin``, so the two keep separate paths."""
    libraries: list[tuple[str, str]] = []
    binaries: list[tuple[str, str]] = []
    for folder, manifest in _packages(files, folders):
        package = str(manifest["package"].get("name", "")).replace("-", "_")
        lib = cast("dict[str, Any]", manifest.get("lib", {}))
        root = _folder(folder, str(lib.get("path", "src/lib.rs")))
        library = str(lib.get("name", package)).replace("-", "_") if root in files else ""
        if library:
            libraries.append((library, root))
        declared = {
            _folder(folder, str(entry.get("path", f"src/bin/{entry.get('name')}.rs"))): str(entry.get("name", package))
            for entry in manifest.get("bin", [])
        }
        declared.setdefault(_folder(folder, "src/main.rs"), package)
        under = _folder(folder, "src/bin") + "/"
        for path in sorted(files):
            rest = path.removeprefix(under)
            if path.startswith(under) and path.endswith(".rs") and (rest.count("/") == 0 or (rest.endswith("/main.rs") and rest.count("/") == 1)):
                declared.setdefault(path, rest.removesuffix("/main.rs").removesuffix(".rs"))
        for path, name in sorted(declared.items()):
            if path in files:
                name = name.replace("-", "_")
                binaries.append((f"{name}_bin" if name == library else name, path))
    return libraries + binaries


def _child(parent: ModulePath, name: str) -> ModulePath:
    return (*parent, name)


class _Crates:
    """Every module of the crates, and what a path written in one of them means."""

    def __init__(self, files: Mapping[str, str], folders: Sequence[str]) -> None:
        self.files = files
        self.modules: dict[ModulePath, _Module] = {}
        self.aliases: dict[ModulePath, ModulePath] = {}  # a file two crates declare is read once, under the first
        self.problems: list[tuple[str, str]] = []
        self._macros: dict[tuple[str, str], tuple[Mod, ...]] = {}  # (crate, macro name) -> the modules it declares
        self._claimed: dict[str, ModulePath] = {}
        roots = crate_roots(files, folders)
        self.names = {name for name, _ in roots}
        for name, path in roots:
            self._file((name,), path, posixpath.dirname(path), "")

    def _file(self, at: ModulePath, path: str, below: str, doc: str) -> None:
        """Read the file ``path`` as module ``at``; ``below`` is where the files of its ``mod name;`` are."""
        if path in self._claimed:
            self.aliases[at] = self._claimed[path]
            return
        self._claimed[path] = at
        try:
            items = parse_items(self.files[path])
        except RustSyntaxError as error:
            self.problems.append((path, str(error)))
            return
        if not items.test_only:
            self._add(at, path, below, items, items.doc or doc)

    def _add(self, at: ModulePath, path: str, below: str, items: Items, doc: str) -> None:
        module = self.modules.setdefault(at, _Module())  # two `cfg` variants of one module are both read
        module.doc = module.doc or doc
        module.parts.append((path, items))
        self._macros |= {(at[0], name): mods for name, mods in items.macros if mods}
        for mod in items.mods:
            self._declare(at, path, below, mod)
        for name, test_only in items.calls:  # after the modules above, one of which may define the macro
            for mod in () if test_only else self._macros.get((at[0], name), ()):
                self._declare(at, path, below, mod)

    def _declare(self, at: ModulePath, path: str, below: str, mod: Mod) -> None:
        """Read the module ``mod`` that module ``at``, in file ``path``, declares."""
        if mod.test_only:
            return
        child = _child(at, mod.name)
        self.modules[at].children.add(mod.name)
        if mod.items is not None:
            if not mod.items.test_only:
                self._add(child, path, _folder(below, mod.path or mod.name), mod.items, mod.items.doc or mod.doc)
            return
        if mod.path:
            target = _folder(posixpath.dirname(path), mod.path)
            inside = posixpath.dirname(target)
        else:
            target = _folder(below, f"{mod.name}.rs")
            inside = _folder(below, mod.name)
            if target not in self.files:
                target = _folder(below, mod.name, "mod.rs")
        if target in self.files:  # an excluded or generated file is not there to read
            self._file(child, target, inside, mod.doc)

    def is_trait(self, key: ModulePath) -> bool:
        module = self.modules.get(key[:-1])
        return module is not None and any(each.name == key[-1] for _, items in module.parts for each in items.traits if not each.test_only)

    def _member(self, at: ModulePath, name: str, seen: set[tuple[ModulePath, str]]) -> ModulePath | None:
        """What ``name`` means inside module ``at``: its own item, or one it imports."""
        at = self.aliases.get(at, at)
        module = self.modules.get(at)
        if module is None or (at, name) in seen:
            return None
        seen.add((at, name))
        if name in module.children:
            return self.aliases.get((*at, name), (*at, name))
        if any(name in items.types or any(each.name == name for each in items.traits) for _, items in module.parts):
            return (*at, name)
        return self._imported(at, module, name, seen)

    def _imported(self, at: ModulePath, module: _Module, name: str, seen: set[tuple[ModulePath, str]]) -> ModulePath | None:
        """``name`` as ``at`` gets it from elsewhere: a ``use`` that names it, a crate, then a glob."""
        uses = [use for _, items in module.parts for use in items.uses]
        for use in uses:
            if use.alias == name:
                return self.absolute(at, use.path, seen)
        if name in self.names:
            return (name,)
        for use in uses:
            if use.alias:
                continue
            source = self.absolute(at, use.path, seen)
            if source is not None and source in self.modules and (found := self._member(source, name, seen)) is not None:
                return found
        return None

    def absolute(self, at: ModulePath, path: Sequence[str], seen: set[tuple[ModulePath, str]] | None = None) -> ModulePath | None:
        """``path`` written in module ``at`` as a full path. A name from outside the crates read stays as written."""
        seen = set() if seen is None else seen
        head = path[0]
        rest: list[str] = list(path[1:])
        current: ModulePath
        if head == "":  # `::name` is a crate
            current = (rest.pop(0),) if rest else ()
        elif head in ("crate", "self"):
            current = at[:1] if head == "crate" else at
        elif head == "super":
            up = 1
            while rest and rest[0] == "super":
                up += 1
                rest.pop(0)
            current = at[: len(at) - up]
        else:
            found = self._member(at, head, seen)
            if found is None:
                return tuple(path)
            current = found
        for part in rest:
            inner = self._member(current, part, seen) if current in self.modules else None
            current = inner if inner is not None else _child(current, part)
        return current or None

    def resolve_name(self, name: str) -> str | None:
        """The trait a policy names, following re-exports."""
        parts = name.split("::")
        if len(parts) < 2 or parts[0] not in self.names:
            return None
        key = self.absolute((parts[0],), ("", *parts))
        return "::".join(key) if key is not None and self.is_trait(key) else None


def _is_token(trees: Sequence[Tree], index: int, text: str) -> bool:
    tree = trees[index] if index < len(trees) else None
    return isinstance(tree, Token) and tree.text == text


def _leading_path(trees: Sequence[Tree]) -> tuple[list[str], tuple[Tree, ...]]:
    """The ``a::b`` the trees start with, and what follows it."""
    path: list[str] = []
    index = 0
    while index < len(trees) and isinstance(token := trees[index], Token) and token.kind == "ident":
        path.append(token.text)
        index += 1
        if not (_is_token(trees, index, "::") and index + 1 < len(trees)):
            break
        index += 1
    return path, tuple(trees[index:])


def _target(crates: _Crates, at: ModulePath, impl: Impl) -> tuple[str, str, str]:
    """``(name, how, type name)`` of the implementing side of an ``impl``."""
    trees: tuple[Tree, ...] = impl.target
    bare = trees
    while bare and isinstance(bare[0], Token) and (bare[0].text in ("&", "mut", "dyn") or bare[0].kind == "lifetime"):
        bare = bare[1:]
    params = dict(impl.params)
    head = bare[0].text if len(bare) == 1 and isinstance(bare[0], Token) else ""
    if head in params:
        bound = f": {params[head]}" if params[head] else ""
        return render(trees) + bound, "blanket", head
    path, rest = _leading_path(bare)
    plain = bool(path) and (not rest or (isinstance(rest[0], Token) and rest[0].text == "<"))
    if not plain or len(trees) != len(bare):  # a reference, tuple, slice or `dyn`: named as written
        return render(trees), "impl", "" if isinstance(bare[0], Group) else path[-1] if path else ""
    full = crates.absolute(at, path)
    return "::".join(full or path) + render(rest), "impl", path[-1]


def _implementations(crates: _Crates) -> dict[ModulePath, set[Implementation]]:
    out: dict[ModulePath, set[Implementation]] = {}
    for at, module in crates.modules.items():
        for path, impl in [(path, impl) for path, items in module.parts for impl in items.impls]:
            if impl.test_only:
                continue
            trait = crates.absolute(at, impl.trait)
            if trait is None or not crates.is_trait(trait):
                continue
            name, how, type_name = _target(crates, at, impl)
            if PortBinding(name).counts(".".join(at), type_name):
                out.setdefault(trait, set()).add(Implementation(name, how, path))
    return out


def rust_ports(files: Mapping[str, str], folders: Sequence[str]) -> PortSet:
    """The ports of the crates in ``folders``; ``files`` maps each ``.rs`` and ``Cargo.toml`` path to its text."""
    if empty := [folder for folder in folders if not crate_roots(files, (folder,))]:
        raise PolicyError(f"`ports.rust` names {empty[0]!r}, where the scan sees no crate with a library or binary source file")
    crates = _Crates(files, folders)
    found = _implementations(crates)
    ports = {
        (*at, trait.name): (trait, path, module.doc)
        for at, module in crates.modules.items()
        for path, items in module.parts
        for trait in items.traits
        if trait.has_method and not trait.test_only and PortBinding("::".join(at)).counts(".".join(at), trait.name)
    }
    per_module = Counter(key[:-1] for key in ports)
    records = tuple(
        PortRecord(
            "rust", "::".join(key), "trait", path,
            first_paragraph(trait.doc) or (first_paragraph(module_doc) if per_module[key[:-1]] == 1 else ""),
            tuple(sorted(found.get(key, ()))),
        )
        for key, (trait, path, module_doc) in sorted(ports.items())
    )
    return PortSet(records, crates.resolve_name, problems=tuple(crates.problems))
