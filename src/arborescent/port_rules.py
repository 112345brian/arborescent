"""Port discovery (``[tool.arborescent.ports]``): every port the code declares needs an implementation or a written reason, and
the committed list of ports must match the code. A port named by a ``port_binding`` entry is judged by that entry instead."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping

from .domain import PortBinding, Rule, Violation
from .facts import ModuleInfo
from .port_reader import Classes, ClassKey, discovered_ports, record
from .port_record import PortRecord, render_ports
from .rule_context import RuleContext

__all__ = ["port_discovery_findings", "port_list"]


def _bindings(context: RuleContext, classes: Classes) -> dict[ClassKey, PortBinding]:
    policies = [scope.policy for scope in context.policy.scopes] or [context.policy]
    return {
        key: item for local_policy in policies for item in local_policy.port_bindings
        if (key := classes.find(item.port)) is not None
    }


def _records(context: RuleContext, classes: Classes) -> dict[ClassKey, PortRecord]:
    """Every discovered port and every declared one, a declared one keeping its own ``exclude``."""
    declared = _bindings(context, classes)
    keys = sorted({*discovered_ports(classes, context.tool_modules), *(key for key in declared if classes.is_abstract(key))})
    per_module = Counter(module for module, _ in keys)
    return {
        key: record(declared.get(key, PortBinding(".".join(key))), key, classes, context.tool_modules, per_module[key[0]] == 1)
        for key in keys
    }


def _allowed(context: RuleContext, classes: Classes) -> list[tuple[str, str, ClassKey | None]]:
    setting = context.policy.ports
    return [(name, reason, classes.find(name)) for name, reason in (setting.allow if setting is not None else ())]


def port_list(context: RuleContext, modules: Mapping[str, ModuleInfo]) -> str:
    """The text of the port list."""
    classes = Classes(modules)
    return _render(context, classes, _records(context, classes))


def _render(context: RuleContext, classes: Classes, records: Mapping[ClassKey, PortRecord]) -> str:
    reasons = {records[key].name: reason for _, reason, key in _allowed(context, classes) if key is not None and key in records}
    return render_ports(tuple(records.values()), reasons)


def port_discovery_findings(context: RuleContext, modules: Mapping[str, ModuleInfo], committed: str | None) -> list[Violation]:
    """Ports with no implementation, ``ports.allow`` entries that excuse nothing, and a ``ports.list`` that is not current.

    ``modules`` must hold every scanned module; ``committed`` is the list file's text, ``None`` when it cannot be read."""
    setting = context.policy.ports
    if setting is None:
        return []
    classes = Classes(modules)
    records, declared = _records(context, classes), _bindings(context, classes)
    allowed = _allowed(context, classes)
    excused = {key for _, _, key in allowed}
    out = [
        Violation(Rule.PORT_BINDING, item.name, "discovered port has no production implementor", hint=" (implement it, or add it to `ports.allow` with a reason)")
        for key, item in records.items()
        if not item.implementations and key not in declared and key not in excused
    ]
    for name, _, key in allowed:
        if key in declared:
            problem = "is judged by its `port_binding` entry, remove this one"
        elif key is None or key not in records:
            problem = "is not a discovered port"
        elif records[key].implementations:
            problem = "has a production implementor, remove the entry"
        else:
            continue
        out.append(Violation(Rule.PORT_BINDING, name, f"`ports.allow`: {name!r} {problem}"))
    if setting.list_path is not None:
        current = _render(context, classes, records)
        if committed is None or committed.replace("\r\n", "\n") != current:
            detail = "the port list is missing" if committed is None else "the port list is out of date"
            out.append(Violation(Rule.PORT_LIST_STALE, setting.list_path, detail, hint=" (run `arborescent ports`)"))
    return out
