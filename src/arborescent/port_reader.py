"""The Python reader of ports: which scanned classes are ports and what implements each, as ``port_record`` records.

A Protocol is implemented by its subclasses and by every class or module that offers all it names with parameters its callers can
use; an abstract class only by its subclasses. Only names and parameter names are compared: types are the type checker's job."""

from __future__ import annotations

from collections.abc import Collection, Mapping

from .call_facts import absolute_callee
from .domain import PortBinding
from .facts import ClassMembers, MethodShape, ModuleInfo, first_paragraph
from .port_record import Implementation, PortRecord

__all__ = ["Classes", "accepts", "discovered_ports", "implementations", "record"]

ClassKey = tuple[str, str]  # (module, qualified class name)


class Classes:
    """Every scanned class and its first-party ancestry. A base that is not a scanned class (third-party, builtin) ends a line."""

    def __init__(self, modules: Mapping[str, ModuleInfo]) -> None:
        self.modules = modules
        self.shapes: dict[ClassKey, list[ClassMembers]] = {}
        for module, info in modules.items():
            for shape in info.facts.classes:
                self.shapes.setdefault((module, shape.name), []).append(shape)  # two under `if`/`else` are one class
        self._lineages: dict[ClassKey, tuple[ClassKey, ...]] = {}

    def find(self, dotted: str, seen: frozenset[str] = frozenset()) -> ClassKey | None:
        """The class a dotted name means, following re-exports."""
        parts = dotted.split(".")
        for end in range(len(parts) - 1, 0, -1):
            module, rest = ".".join(parts[:end]), parts[end:]
            info = self.modules.get(module)
            if info is None:
                continue
            if (module, ".".join(rest)) in self.shapes:
                return module, ".".join(rest)
            for name, level, source, imported in info.facts.reexports:
                if name != rest[0] or dotted in seen:
                    continue
                raw = "." * level + source + (("." if source else "") + imported if imported else "")
                target = absolute_callee(module, info.is_package, raw)
                if target is not None:
                    return self.find(".".join([target, *rest[1:]]), seen | {dotted})
        return None

    def bases(self, key: ClassKey) -> list[ClassKey]:
        module = key[0]
        info = self.modules[module]
        names = (absolute_callee(module, info.is_package, base) for shape in self.shapes[key] for base in shape.bases)
        return [found for name in names if name is not None and (found := self.find(name)) is not None]

    def lineage(self, key: ClassKey) -> tuple[ClassKey, ...]:
        """The class and every scanned ancestor, each once (an inheritance cycle ends where it started)."""
        if key not in self._lineages:
            line, pending = [key], [key]
            while pending:
                new = [base for base in self.bases(pending.pop()) if base not in line]
                line += new
                pending += new
            self._lineages[key] = tuple(line)
        return self._lineages[key]

    def members(self, keys: Collection[ClassKey]) -> set[str]:
        return {member for key in keys for shape in self.shapes[key] for member in shape.members}

    def methods(self, keys: Collection[ClassKey]) -> dict[str, list[MethodShape]]:
        """Name -> the ``def``s of the first class of ``keys`` (nearest first) that has the member; empty for a plain attribute."""
        out: dict[str, list[MethodShape]] = {}
        for key in keys:
            own: dict[str, list[MethodShape]] = {member: [] for shape in self.shapes[key] for member in shape.members}
            for shape in self.shapes[key]:
                for method in shape.methods:
                    own.setdefault(method.name, []).append(method)
            for name, shapes in own.items():
                out.setdefault(name, shapes)
        return out

    def is_protocol(self, key: ClassKey) -> bool:
        return any(shape.protocol for shape in self.shapes[key])

    def is_abstract(self, key: ClassKey) -> bool:
        return any(shape.abstract for shape in self.shapes[key])

    def wanted(self, port: ClassKey) -> dict[str, list[MethodShape]]:
        """What a class or module must offer: the members of the Protocol and of the Protocols it extends."""
        return self.methods([key for key in self.lineage(port) if self.is_protocol(key)])


def _binds(impl: MethodShape, count: int, keywords: Collection[str]) -> bool:
    """Whether a call with ``count`` positional arguments and these keyword ones is accepted."""
    if count > len(impl.positional) and not impl.var_positional:
        return False
    filled = set(impl.positional[:count])
    by_name = {*impl.positional[impl.positional_only:], *(name for name, _ in impl.keyword_only)}
    for name in keywords:
        if name in filled or (name not in by_name and not impl.var_keyword):
            return False
        filled.add(name)
    missing = [name for name in impl.positional[count:impl.required] if name not in filled]
    return not missing and all(name in filled for name, needed in impl.keyword_only if needed)


def accepts(port: MethodShape, impl: MethodShape) -> bool:
    """Whether ``impl`` takes every call ``port`` allows: with only the required arguments, with all of them, and by name."""
    if port.open or impl.open:
        return True
    if (port.var_positional and not impl.var_positional) or (port.var_keyword and not impl.var_keyword):
        return False
    needed = [name for name, required in port.keyword_only if required]
    every = [name for name, _ in port.keyword_only]
    named = port.positional[port.positional_only:]
    return (
        _binds(impl, port.required, needed)
        and _binds(impl, len(port.positional), every)
        and _binds(impl, port.positional_only, [*named, *every])
    )


def _fits(wanted: list[MethodShape], offered: list[MethodShape]) -> bool:
    """A member without a ``def`` on either side (an attribute, a property) has no parameters to compare."""
    return not wanted or not offered or any(accepts(port, impl) for port in wanted for impl in offered)


def _class_implementations(binding: PortBinding, port: ClassKey, classes: Classes, tool_modules: Collection[str]) -> list[Implementation]:
    wanted = classes.wanted(port)
    out: list[Implementation] = []
    for key in classes.shapes:
        module, name = key
        if key == port or classes.is_abstract(key) or module in tool_modules or not binding.counts(module, name):
            continue
        lineage = classes.lineage(key)
        path = classes.modules[module].path
        if port in lineage:
            out.append(Implementation(f"{module}.{name}", "subclass", path))
        elif wanted and wanted.keys() <= classes.members(lineage):
            offered = classes.methods(lineage)
            data = {member for each in lineage for shape in classes.shapes[each] for member in shape.data}
            if any(shapes and member in data and not offered.get(member, []) for member, shapes in wanted.items()):
                continue  # `commit: str` is not a `commit()`
            if all(_fits(shapes, offered.get(member, [])) for member, shapes in wanted.items()):
                out.append(Implementation(f"{module}.{name}", "class", path))
    return out


def _module_implementations(binding: PortBinding, port: ClassKey, classes: Classes, tool_modules: Collection[str]) -> list[Implementation]:
    """Modules whose top-level functions are the Protocol's methods (its attributes may be any top-level name)."""
    wanted = classes.wanted(port)
    if not any(wanted.values()):
        return []
    out: list[Implementation] = []
    for module, info in classes.modules.items():
        if module == port[0] or module in tool_modules or not binding.counts(module, ""):
            continue
        shape = info.facts.module_shape
        functions: dict[str, list[MethodShape]] = {}
        for function in shape.functions:
            functions.setdefault(function.name, []).append(function)
        names = set(shape.names)
        if all(
            any(accepts(mine, theirs) for mine in shapes for theirs in functions.get(member, [])) if shapes else member in names
            for member, shapes in wanted.items()
        ):
            out.append(Implementation(module, "module", info.path))
    return out


def implementations(binding: PortBinding, port: ClassKey, classes: Classes, tool_modules: Collection[str]) -> list[Implementation]:
    """Every production implementation of ``port``, sorted by name. ``binding`` says what is not production code."""
    found = _class_implementations(binding, port, classes, tool_modules)
    found += _module_implementations(binding, port, classes, tool_modules)
    return sorted(found)


def _is_port(key: ClassKey, classes: Classes) -> bool:
    """A Protocol with a method other than ``__call__`` (a plain function implements that, unseen), or a class declaring an
    ``@abstractmethod``. Data-only Protocols, private names and nested classes are left out."""
    name = key[1]
    if "." in name or name.startswith("_"):
        return False
    if classes.is_protocol(key):
        methods = [member for member, shapes in classes.wanted(key).items() if shapes]
        if any(member != "__call__" for member in methods):
            return True
    return any(shape.abstract_method for shape in classes.shapes[key])


def discovered_ports(classes: Classes, tool_modules: Collection[str]) -> list[ClassKey]:
    return sorted(
        key for key in classes.shapes
        if key[0] not in tool_modules and PortBinding(".".join(key)).counts(*key) and _is_port(key, classes)
    )


def record(binding: PortBinding, port: ClassKey, classes: Classes, tool_modules: Collection[str], only_port: bool) -> PortRecord:
    """``only_port``: the port's module declares no other port, so its docstring may stand in for a missing class one."""
    info = classes.modules[port[0]]
    doc = next((shape.doc for shape in classes.shapes[port] if shape.doc), "")
    if not doc and only_port:
        doc = first_paragraph(info.facts.module_doc)
    kind = "protocol" if classes.is_protocol(port) else "abstract class"
    return PortRecord("python", ".".join(port), kind, info.path, doc, tuple(implementations(binding, port, classes, tool_modules)))
