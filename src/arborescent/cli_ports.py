"""``arborescent ports``: write the list of ports and what implements them to ``ports.list``, or print it when none is set."""

from __future__ import annotations

from pathlib import Path

from .domain import Policy
from .engine import Services
from .port_rules import port_list
from .rule_context import RuleContext


def run_ports(policy: Policy, root: Path, svc: Services) -> int:
    scan = svc.scanner.scan(policy, root)
    context = RuleContext(policy, scan.arbor_index, scan.scope_by_module, frozenset(scan.dev_tool_modules))
    text = port_list(context, scan.modules, scan.rust_files)
    path = policy.ports.list_path if policy.ports is not None else None
    if path is None:
        print(text, end="")
        return 0
    target = root / path
    svc.fs.mkdir(target.parent)
    svc.fs.write_text(target, text)
    print(f"wrote {path}")
    return 0
