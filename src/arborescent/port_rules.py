"""Port discovery (``[tool.arborescent.ports]``): every port the code declares needs an implementation or a written reason, and
the committed list of ports must match the code. A port named by a ``port_binding`` entry is judged by that entry instead."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

from .domain import PolicyError, PortBinding, Rule, Violation
from .facts import ModuleInfo
from .port_reader import Classes, discovered_ports, record
from .port_record import PortSet, render_ports
from .rule_context import RuleContext
from .rust_port_reader import rust_ports

__all__ = ["port_discovery_findings", "port_list"]


def _python_ports(context: RuleContext, modules: Mapping[str, ModuleInfo]) -> PortSet:
    """Every discovered Python port and every declared one, a declared one keeping its own ``exclude``."""
    classes = Classes(modules)
    policies = [scope.policy for scope in context.policy.scopes] or [context.policy]
    declared = {
        key: item for local_policy in policies for item in local_policy.port_bindings
        if (key := classes.find(item.port)) is not None
    }
    keys = sorted({*discovered_ports(classes, context.tool_modules), *(key for key in declared if classes.is_abstract(key))})
    per_module = Counter(module for module, _ in keys)
    records = tuple(
        record(declared.get(key, PortBinding(".".join(key))), key, classes, context.tool_modules, per_module[key[0]] == 1)
        for key in keys
    )

    def resolve(name: str) -> str | None:
        key = classes.find(name)
        return None if key is None else ".".join(key)

    return PortSet(records, resolve, frozenset(".".join(key) for key in declared))


class _Ports:
    """Every reader's ports together."""

    def __init__(self, found: tuple[PortSet, ...]) -> None:
        self.records = {item.name: item for each in found for item in each.records}
        self.declared = frozenset[str]().union(*(each.declared for each in found))
        self.problems = tuple(problem for each in found for problem in each.problems)
        self._found = found

    def resolve(self, name: str) -> str | None:
        return next((known for each in self._found if (known := each.resolve(name)) is not None), None)


def _ports(context: RuleContext, modules: Mapping[str, ModuleInfo], rust_files: Mapping[str, str]) -> _Ports:
    folders = context.policy.ports.rust if context.policy.ports is not None else ()
    rust = (rust_ports(rust_files, folders),) if folders else ()
    return _Ports((_python_ports(context, modules), *rust))


def _allowed(context: RuleContext, ports: _Ports) -> list[tuple[str, str, str | None]]:
    setting = context.policy.ports
    return [(name, reason, ports.resolve(name)) for name, reason in (setting.allow if setting is not None else ())]


def port_list(context: RuleContext, modules: Mapping[str, ModuleInfo], rust_files: Mapping[str, str]) -> str:
    """The text of the port list. A file that cannot be read is an error: its ports would be missing from the list."""
    ports = _ports(context, modules, rust_files)
    if ports.problems:
        raise PolicyError("; ".join(f"cannot read {path}: {why}" for path, why in ports.problems))
    return _render(ports, _allowed(context, ports))


def _render(ports: _Ports, allowed: list[tuple[str, str, str | None]]) -> str:
    reasons = {name: reason for _, reason, name in allowed if name is not None and name in ports.records}
    return render_ports(tuple(ports.records.values()), reasons)


def port_discovery_findings(
    context: RuleContext, modules: Mapping[str, ModuleInfo], rust_files: Mapping[str, str], committed: str | None
) -> list[Violation]:
    """Ports with no implementation, ``ports.allow`` entries that excuse nothing, and a ``ports.list`` that is not current.

    ``modules`` must hold every scanned module; ``committed`` is the list file's text, ``None`` when it cannot be read."""
    setting = context.policy.ports
    if setting is None:
        return []
    ports = _ports(context, modules, rust_files)
    allowed = _allowed(context, ports)
    excused = {name for _, _, name in allowed}
    out = [
        Violation(Rule.PORT_BINDING, name, "discovered port has no production implementor", hint=" (implement it, or add it to `ports.allow` with a reason)")
        for name, item in ports.records.items()
        if not item.implementations and name not in ports.declared and name not in excused
    ]
    out += [
        Violation(Rule.PORT_BINDING, path, f"cannot read this file, so its ports and implementations are unknown: {why}")
        for path, why in ports.problems
    ]
    for name, _, known in allowed:
        if known in ports.declared:
            problem = "is judged by its `port_binding` entry, remove this one"
        elif known is None or known not in ports.records:
            problem = "is not a discovered port"
        elif ports.records[known].implementations:
            problem = "has a production implementor, remove the entry"
        else:
            continue
        out.append(Violation(Rule.PORT_BINDING, name, f"`ports.allow`: {name!r} {problem}"))
    if setting.list_path is not None:
        current = _render(ports, allowed)
        if committed is None or committed.replace("\r\n", "\n") != current:
            detail = "the port list is missing" if committed is None else "the port list is out of date"
            out.append(Violation(Rule.PORT_LIST_STALE, setting.list_path, detail, hint=" (run `arborescent ports`)"))
    return out
