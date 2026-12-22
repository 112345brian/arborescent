"""``selftest``: mutation-test the policy. For each rule, inject a forbidden construct into a temp COPY of the code
and require the checks to report it; a mutation that goes unreported is a rule that does not actually bite.

Ported from the throwaway mutation script behind DeepInterview's ``tests/test_architecture.py``.
"""

from __future__ import annotations

import ast
import fnmatch
import io
import tokenize
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

from .admission_probes import admission_probes
from .construct_only_probes import (
    call_allowlist_mutations,
    companion_mutations,
    construct_only_mutations,
    construction_mutations,
)
from .domain import (
    NOISE_DIRS,
    ArchitecturePolicy,
    ArchitectureScope,
    ModuleStatePolicy,
    Mutation,
    Policy,
    PortBinding,
    PortDiscovery,
    Rule,
    in_unit,
    path_under,
)
from .engine import Services, package_checks, run_own
from .facts import ModuleInfo, SourceFacts, patched_targets, unreached_bindings
from .importable_by_probes import (
    importable_by_mutations,
    private_access_mutations,
)
from .lazy_imports import lazy_import_in_scope
from .module_forbid_probes import module_forbid_mutations
from .owned_literal_probes import owned_literal_mutations
from .package_constraint_probes import constraint_mutations
from .path_exclusion import vendor_parent
from .ports import PackageProbes
from .purity_policy import PurityPolicy
from .purity_probes import mixed_purity_mutations
from .rust_port_reader import crate_roots


class ScanView(Protocol):
    """The subset of ``scanner.ScanData`` this module plans mutations from.

    A structural type, not an import of ``scanner``: ``selftest`` is in the ``application`` ring, which may not
    import the ``adapters`` ring that ``scanner`` belongs to.
    """

    @property
    def paths(self) -> Mapping[str, str]: ...

    @property
    def rust_files(self) -> Mapping[str, str]: ...

    @property
    def known(self) -> frozenset[str]: ...

    @property
    def arbor_index(self) -> Mapping[str, tuple[str | None, str | None]]: ...

    @property
    def scope_by_module(self) -> Mapping[str, str]: ...

    @property
    def modules(self) -> Mapping[str, ModuleInfo]: ...

    @property
    def test_facts(self) -> Mapping[str, SourceFacts]: ...


__all__ = ["NO_MUTATION", "Mutation", "SelfTestReport", "selftest"]

_SKIP_COPY = (*sorted(NOISE_DIRS), "*.pyc")

_PRACTICE = "repository practice: selftest mutates source files only and runs no practices"
# Rules with no mutation, and why. A test fails when a rule is in neither this table nor ``plan``'s output.
NO_MUTATION: dict[Rule, str] = {
    Rule.MIXED_PURITY_WEAK: "informational note: a module whose only effects are `mixed_purity.weak_kinds`; covered by tests/test_purity_rings.py",
    Rule.UNGUARDED_MODULE_STATE_NOTE: "informational note outside `unguarded_module_state.rings`; covered by tests/test_unguarded_module_state.py",
    Rule.MIXED_PURITY_EXCLUDED: "informational note about files the policy excludes; the scan does not read them as modules; covered by tests/test_mixed_purity.py",
    Rule.REEXPORT_RATIO: "needs a module whose whole public surface is first-party imports, which one appended statement cannot make; covered by tests/test_reexport_ratio.py",
    Rule.FORBIDDEN_MODULE: "fires on a module name the policy forbids; selftest probes use fixed names no `forbidden_modules` pattern is written for",
    Rule.BAD_IMPORT: "a relative import above the source root is a syntax-level mistake, not a policy-dependent rule",
    Rule.GITIGNORE_SHADOW: _PRACTICE,
    Rule.SIBLING_VERSIONS: _PRACTICE,
    Rule.SECRETS_GUARD: _PRACTICE,
    Rule.DOCS_SYNC: _PRACTICE,
    Rule.TEST_REFERENCE: _PRACTICE,
    Rule.ADAPTER_EQUIVALENCE: _PRACTICE,
    Rule.ADAPTER_EQUIVALENCE_REPORT: _PRACTICE,
    Rule.NOISE_DIR_CODE: "requires a Git-tracked Python file under a noise directory; selftest works on a temporary non-Git copy",
    Rule.WEAKLY_TYPED_PORT: "needs the `require-typed-ports` trait on a ring and a Protocol with an untyped return; covered by focused rule tests",
    Rule.TACH_INVISIBLE_IMPORT: "informational and never baselined; focused tests cover it",
    Rule.EFFECT_UNLISTED_CATEGORY: "informational and never baselined; covered by tests/test_unlisted_category.py",
    Rule.ENTRYPOINT_EAGER_COMMANDS: "informational, opt-in and never baselined; covered by tests/test_eager_commands.py",
    Rule.RESULT_DISCARD: "opt-in and resolved through imports; focused tests cover each call form, the convention and ring scoping",
    Rule.PORT_SHADOW: "informational, opt-in and never baselined; covered by tests/test_port_shadow.py",
    Rule.NAME_COLLISION: "informational and never baselined; focused tests cover each kind of declaration and each exemption",
    Rule.CLASSIFY_FACTS: "informational and never baselined; a mutation cannot make a ring wrong, focused tests cover each signal",
    Rule.VENDOR_FOLDER: "tracks whole-tree fingerprints; focused tests cover file additions, edits and removals",
    Rule.WILDCARD_RING: "a policy-level rule; selftest mutations only edit copied source files",
    Rule.EFFECT_ENV: "effect-env is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_IDENTITY: "effect-identity is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_RANDOMNESS: "effect-randomness is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_SLEEP: "effect-sleep is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_THREADS: "effect-threads is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_PROCESS: "effect-process is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.DEV_TOOL_IMPORT: "needs a `dev_tools` path in the policy; covered by focused rule tests",
    Rule.DEV_TOOL_PRODUCT_IMPORT: "needs `dev_tools` and `dev_tools_may_import` in the policy; covered by focused rule tests",
    Rule.DEV_TOOL_MISPLACED: "needs a `dev_tools` path in the policy; covered by focused rule tests",
    Rule.EFFECT_NETWORK: "effect-network is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_DATABASE: "effect-database is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_FILESYSTEM: "effect-filesystem is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_DYNAMIC_IMPORT: "effect-dynamic-import is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_PATCH: "effect-patch requires a configured tests folder and project-package target; covered by focused rule tests",
    Rule.EFFECT_CONSOLE: "effect-console is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_STATE: "effect-state is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_MONOTONIC: "effect-monotonic is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_HOST: "effect-host is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_FS_QUERY: "effect-fs-query is exercised by focused rule tests; the selftest probes the clock effect family",
    Rule.EFFECT_UNSANCTIONED_IMPORT: "needs `effects.sanctioned` in the policy; covered by focused rule tests",
    Rule.FORWARDED_IMPORT: "needs a forwarding module and a `module_forbid_imports` entry; covered by focused rule tests",
    Rule.SCOPE_IMPORT: "cross-scope boundaries are mutation-tested when a project configures multiple scopes",
    Rule.SCOPE_EFFECT_LEAK: "cross-scope effect leaks are mutation-tested when a project configures multiple "
    "scopes with a declared public dependency",
    Rule.CRLF: _PRACTICE,
    Rule.UNDECLARED_IMPORTS: _PRACTICE,
    Rule.STALE_CONFIG_PATH: _PRACTICE,
    Rule.SOURCE_ROOT_DRIFT: _PRACTICE,
}


@dataclass
class SelfTestReport:
    killed: list[str]
    survived: list[str]
    skipped: list[str]

    @property
    def ok(self) -> bool:
        return not self.survived


def plan(
    policy: Policy, scan: ScanView, packages: PackageProbes | None = None,
) -> tuple[list[Mutation], list[str]]:
    """The mutations for this policy, plus the ones that cannot be built (and why).

    ``packages`` (the catalog and its facts) adds the package-assignment probes; without it there are none.
    """
    paths, known, arbor_index, owners = scan.paths, scan.known, scan.arbor_index, scan.scope_by_module
    local_policies = (
        tuple((scope.name, scope.policy, frozenset(name for name in known if owners.get(name) == scope.name)) for scope in policy.scopes)
        if policy.scopes else (("", policy, known),)
    )
    out, skipped = _per_policy_mutations(policy, scan, local_policies)
    anchor = next(iter(sorted(known)), None)
    circular_anchor = next((
        name
        for _, local_policy, local_known in local_policies
        if local_policy.forbid_circular_imports
        for name in sorted(local_known)
        if name in paths
    ), None)
    if circular_anchor is None:
        skipped.append("circular-import: disabled by policy")
    for found, local_skipped in (
        _duplicate_mutations(policy, {name: paths[name] for name in scan.modules if name in paths}),
        _port_discovery_mutations(policy, {name: paths[name] for name in scan.modules if name in paths}, scan.rust_files),
        _lazy_import_mutations(policy.lazy_import_rings, local_policies, paths, arbor_index),
    ):
        out.extend(found)
        skipped.extend(local_skipped)
    if anchor is not None:
        out.extend(_anchor_mutations(anchor, paths[anchor]))
        if _rejects_doubled_cr():
            out.append(Mutation(
                Rule.UNTOKENIZABLE_SOURCE, "a doubled carriage return Python parses but cannot tokenize", paths[anchor], "_arborescent_probe_cr = 1\r\r",
            ))
        else:
            skipped.append("untokenizable-source: this interpreter's tokenizer accepts a doubled carriage return (Python before 3.12)")
    if circular_anchor is not None:
        out.append(Mutation(
            Rule.CIRCULAR_IMPORT, "a module importing itself", paths[circular_anchor], f"import {circular_anchor}",
        ))
    import_found, import_skipped = _import_propagation_mutations(policy, scan)
    out.extend(import_found)
    skipped.extend(import_skipped)
    constraint_found, constraint_skipped = constraint_mutations(policy, paths, [(local, known) for _, local, known in local_policies], arbor_index)
    out.extend(constraint_found)
    skipped.extend(constraint_skipped)
    if policy.scopes:
        out.extend(_scope_boundary_mutations(policy, paths, known, owners))
        out.extend(_scope_effect_mutations(policy, scan))
    practice_found, practice_skipped = _practice_mutations(policy, scan, None if anchor is None else paths[anchor])
    out.extend(practice_found)
    skipped.extend(practice_skipped)
    if packages is not None:
        package_found, package_skipped = packages.mutations(policy, scan.arbor_index, scan.scope_by_module)
        out.extend(package_found)
        skipped.extend(package_skipped)
    return out, sorted(set(skipped))


def _per_policy_mutations(
    policy: Policy, scan: ScanView, local_policies: Sequence[tuple[str, ArchitecturePolicy, frozenset[str]]],
) -> tuple[list[Mutation], list[str]]:
    """The mutations of the whole policy, or of each of its scopes."""
    out: list[Mutation] = []
    skipped: list[str] = []
    for _, local_policy, local_known in local_policies:
        local_paths = {name: scan.paths[name] for name in local_known if name in scan.paths}
        for found, local_skipped in (
            _local_mutations(local_policy, policy.mixed_purity, local_paths, local_known, scan),
            _module_state_mutations(policy.module_state, local_policy, local_paths, scan.arbor_index),
        ):
            out.extend(found)
            skipped.extend(local_skipped)
    return out, skipped


def _practice_mutations(policy: Policy, scan: ScanView, host: str | None) -> tuple[list[Mutation], list[str]]:
    """The probes of the opt-in checks `run_own` runs for itself (#226, #215); ``host`` is a module file to append to."""
    unreachable, unreachable_skipped = _unreachable_patch_mutations(policy, scan)
    unresolved, unresolved_skipped = _unresolved_patch_mutations(policy, scan)
    shadow = (
        [Mutation(Rule.SHADOWED_CALLEE, "a local assigned from a call to its own name", host, _SHADOW_SNIPPET)]
        if host is not None and policy.practices.get(Rule.SHADOWED_CALLEE) else []
    )
    return [*unreachable, *unresolved, *shadow], [*unreachable_skipped, *unresolved_skipped]


_SHADOW_SNIPPET = (
    "def _arborescent_probe_shadow():\n    pass\n\n\n"
    "def _arborescent_probe_shadowing():\n    _arborescent_probe_shadow = _arborescent_probe_shadow()\n"
)


def _unresolved_patch_mutations(policy: Policy, scan: ScanView) -> tuple[list[Mutation], list[str]]:
    """A new test file that patches a name no module has (#215), in a module whose namespace its facts show to be static."""
    folder = policy.practices.get(Rule.UNRESOLVED_PATCH_TARGET)
    if not isinstance(folder, str) or not folder.strip("/"):
        return [], []
    exempt = [str(glob) for glob in policy.practices.get(f"{Rule.UNRESOLVED_PATCH_TARGET}-exempt", [])]
    for name, info in sorted(scan.modules.items(), key=lambda item: (len(item[1].facts.imports), item[0])):
        target = f"{name}._arborescent_probe_missing"
        dynamic = any(item.name == "__getattr__" for item in info.facts.top_level_defs)
        if dynamic or info.path in scan.test_facts or any("*" in imp.names for imp in info.facts.imports):
            continue
        if any(in_unit(target, glob) for glob in exempt):
            continue
        content = f"def test_probe(monkeypatch):\n    monkeypatch.setattr({target!r}, None)\n"
        new = f"{folder.strip('/')}/test_arborescent_probe_target.py"
        return [Mutation(Rule.UNRESOLVED_PATCH_TARGET, f"a new test patches {target}", new, "", new_file=True, content=content)], []
    return [], [f"{Rule.UNRESOLVED_PATCH_TARGET}: no module with a static namespace to probe"]


def _under(scan: ScanView, folder: str) -> dict[str, SourceFacts]:
    return {path: facts for path, facts in scan.test_facts.items() if path_under(path, folder.replace("\\", "/").strip("/").removeprefix("./"))}


def _unreachable_patch_mutations(policy: Policy, scan: ScanView) -> tuple[list[Mutation], list[str]]:
    """A new test file that imports a caller and patches the origin of one of its ``from X import name`` calls (#226).

    The binding must be one no real test patches, or the probe would add no new finding."""
    folder = policy.practices.get("unreachable-patch")
    if not isinstance(folder, str) or not folder.strip("/"):
        return [], []
    already = {target for targets in patched_targets(_under(scan, folder)).values() for target in targets}
    exempt = policy.practices.get("unreachable-patch-exempt", [])
    production = {name: info for name, info in scan.modules.items() if info.path not in scan.test_facts}
    for name, origin, local, _ in unreached_bindings(production, scan.known):
        if origin in already or any(in_unit(f"{name}.{local}", str(glob)) or in_unit(name, str(glob)) for glob in exempt):
            continue
        owner, _, function = origin.rpartition(".")
        content = f"import {name}\n\n\ndef test_probe(monkeypatch):\n    monkeypatch.setattr({origin!r}, None)\n"
        new = f"{folder.strip('/')}/test_arborescent_probe_patch.py"
        label = f"a new test patches {owner}.{function}, which {name} calls through its own binding"
        return [Mutation(Rule.UNREACHABLE_PATCH, label, new, "", new_file=True, content=content)], []
    return [], [f"{Rule.UNREACHABLE_PATCH}: no unpatched `from X import name` call to probe"]


def _local_mutations(
    local_policy: ArchitecturePolicy, purity: PurityPolicy, local_paths: dict[str, str], local_known: frozenset[str], scan: ScanView,
) -> tuple[list[Mutation], list[str]]:
    """The mutations for one policy (the whole policy, or one scope of it), plus the ones that cannot be built.

    ``purity`` is the root's ``mixed_purity``: whole-run configuration, so a scope's ``ArchitecturePolicy`` does not carry it."""
    arbor_index = scan.arbor_index
    out: list[Mutation] = []
    skipped: list[str] = []
    steps = [
        _ring_mutations(local_policy, ring.name, local_paths, local_known, arbor_index) for ring in local_policy.rings
    ]
    steps.append(_arbor_annotation_mutations(local_policy, local_paths, local_known, arbor_index))
    steps.append(_require_annotation_plan(local_policy, local_known, local_paths, arbor_index))
    steps.append(module_forbid_mutations(local_policy, local_paths, local_known))
    steps.append(importable_by_mutations(local_policy, local_paths, local_known))
    steps.append(private_access_mutations(local_policy, local_paths, local_known, arbor_index))
    steps.append(owned_literal_mutations(local_policy, local_paths, local_known, arbor_index))
    steps.append(construct_only_mutations(local_policy, local_paths, local_known, arbor_index))
    steps.append(call_allowlist_mutations(local_policy, local_paths, local_known, arbor_index))
    steps.append(companion_mutations(local_policy, local_paths, local_known, arbor_index))
    steps.append(construction_mutations(local_policy, local_paths, arbor_index, scan.modules))
    steps.append(mixed_purity_mutations(local_policy, purity, local_paths, arbor_index, scan.modules))
    steps.append(_seam_bypass_mutations(local_policy, local_paths, local_known, arbor_index))
    steps.append(_docs_mutations(local_policy, local_paths, local_known, arbor_index))
    steps.append(_port_binding_mutations(local_policy, scan.paths, scan.modules))
    for found, step_skipped in steps:
        out.extend(found)
        skipped.extend(step_skipped)
    out.extend(_entry_dependency_mutations(local_policy, local_paths, local_known, arbor_index))
    return out, skipped


def _seam_bypass_mutations(
    policy: ArchitecturePolicy, paths: Mapping[str, str], known: Collection[str], arbor_index: Mapping[str, tuple[str | None, str | None]],
) -> tuple[list[Mutation], list[str]]:
    """Probe ``effect-seam-bypassed`` (#233): a new function that takes a configured seam parameter and uses the real effect."""
    setting = policy.effect_seam_bypassed
    if setting is None:
        return [], []
    host = next((
        module for module in sorted(known)
        if module in paths and not paths[module].endswith("__init__.py")
        and (ring := policy.resolve_ring(arbor_index, module)) is not None and (not setting.rings or ring in setting.rings)
    ), None)
    seam = next(((name, category) for name, category in setting.parameters if category in _AT_IMPORT_SNIPPETS and name.isidentifier()), None)
    if host is None or seam is None:
        return [], [f"effect-seam-bypassed: no {'module in a checked ring' if host is None else 'seam parameter name'} to mutate"]
    imported, expression = _AT_IMPORT_SNIPPETS[seam[1]]
    append = f"{imported}\ndef _arborescent_probe_seam({seam[0]}=None):\n    return {expression}"
    return [Mutation(Rule.EFFECT_SEAM_BYPASSED, f"a function given {seam[0]!r} that uses the real {seam[1]}", paths[host], append)], []


def _duplicate_mutations(policy: Policy, paths: Mapping[str, str]) -> tuple[list[Mutation], list[str]]:
    """Probe ``duplicate-logic`` (#228): two copies of one function and, when asked for, a near copy, one branch repeated
    across functions and one decision repeated with different calls."""
    rule = policy.duplicate_logic
    if not rule.enabled:
        return [], [f"{Rule.DUPLICATE_LOGIC}: disabled by policy"]
    host = next((
        paths[name] for name in sorted(paths)
        if not paths[name].endswith("__init__.py") and vendor_parent(paths[name], NOISE_DIRS) is None
        and not any(path_under(paths[name], entry) for entry in rule.reference_paths)
    ), None)
    if host is None:
        return [], [f"{Rule.DUPLICATE_LOGIC}: no first-party module to copy a function into"]
    body = "".join(f"    v{i} = x + {i}\n" for i in range(rule.min_statements)) + "    return v0\n"
    copies = "".join(f"def _arborescent_probe_copy_{n}(x: int) -> int:\n{body}\n\n" for n in ("a", "b"))
    out = [Mutation(Rule.DUPLICATE_LOGIC, "two copies of one function", host, copies)]
    if rule.branch_skeletons:
        branches = "".join(
            f"def _arborescent_probe_branch_{n}() -> None:\n    print({n})\n    if arborescent_probe_flag():\n"
            "        arborescent_probe_then()\n    else:\n        arborescent_probe_else()\n\n\n"
            for n in range(rule.min_branch_repeats)
        )
        out.append(Mutation(Rule.DUPLICATE_LOGIC, "one branch repeated across functions", host, branches))
    if rule.near_misses:
        near = "".join(
            f"def _arborescent_probe_near_{n}(x: int) -> int:\n"
            + "".join(f"    w{i} = x * {i}\n" for i in range(rule.min_near_statements))
            + f"    return w0 - {n}00000\n\n\n"
            for n in (1, 2)
        )
        out.append(Mutation(Rule.DUPLICATE_LOGIC, "two functions one literal apart", host, near))
    if rule.branch_conditions:
        decisions = "".join(
            f"def _arborescent_probe_decision_{n}() -> object:\n    if arborescent_probe_mode():\n"
            f"        return arborescent_probe_here_{n}()\n    return arborescent_probe_there_{n}()\n\n\n"
            for n in range(rule.min_branch_repeats)
        )
        out.append(Mutation(Rule.DUPLICATE_LOGIC, "one decision repeated with different calls", host, decisions))
    return out, []


def _rust_port_mutations(setting: PortDiscovery, rust_files: Mapping[str, str]) -> list[Mutation]:
    """A new trait nobody implements, appended to a crate root: a new file would not be part of the crate."""
    roots = crate_roots(rust_files, setting.rust) if setting.rust else []
    if not roots:
        return []
    root = roots[0][1]
    content = "pub trait ArborescentProbeUnimplemented {\n    fn arborescent_probe_unimplemented(&self);\n}"
    probe = [Mutation(Rule.PORT_BINDING, "a new trait that nothing implements", root, content)]
    if setting.list_path is not None:
        probe.append(Mutation(Rule.PORT_LIST_STALE, "a new trait the list does not mention", root, content))
    return probe


def _port_discovery_mutations(
    policy: Policy, paths: Mapping[str, str], rust_files: Mapping[str, str]
) -> tuple[list[Mutation], list[str]]:
    """Probe ``[ports]``: a new Protocol nobody implements, which also leaves the committed list out of date."""
    setting = policy.ports
    if setting is None:
        return [], []
    rust = _rust_port_mutations(setting, rust_files)
    host = next((name for name in sorted(paths) if PortBinding(name).counts(name, "") and not paths[name].endswith("__init__.py")), None)
    if host is None:
        return rust, [] if rust else [f"{Rule.PORT_BINDING}: no production module to put an unimplemented port beside"]
    directory = paths[host].rpartition("/")[0]
    new = (directory + "/" if directory else "") + "arborescent_probe_unimplemented.py"
    content = (
        "from typing import Protocol\n\n\nclass ArborescentProbeUnimplemented(Protocol):\n"
        "    def arborescent_probe_unimplemented(self) -> None: ...\n"
    )
    probe = [Mutation(Rule.PORT_BINDING, "a new port that nothing implements", new, "", new_file=True, content=content)]
    if setting.list_path is not None:
        probe.append(Mutation(Rule.PORT_LIST_STALE, "a new port the list does not mention", new, "", new_file=True, content=content))
    return probe + rust, []


def _module_state_mutations(
    setting: ModuleStatePolicy | None, policy: ArchitecturePolicy, paths: Mapping[str, str],
    arbor_index: Mapping[str, tuple[str | None, str | None]],
) -> tuple[list[Mutation], list[str]]:
    """Probe ``unguarded-module-state`` (#232), when it is on: a new dict written without a lock in a ring where that fails."""
    if setting is None:
        return [], []
    host = next((
        name for name in sorted(paths)
        if not paths[name].endswith("__init__.py")
        and (ring := policy.resolve_ring(arbor_index, name)) is not None and setting.fails_in(ring)
        and not setting.allowing(name, "_arborescent_probe_state")
    ), None)
    if host is None:
        return [], [f"{Rule.UNGUARDED_MODULE_STATE}: no module in a checked ring that `allow` does not cover"]
    probe = "_arborescent_probe_state = {}\n\n\ndef _arborescent_probe_unguarded():\n    _arborescent_probe_state['k'] = 1"
    return [Mutation(Rule.UNGUARDED_MODULE_STATE, f"an unlocked write to module state in {host}", paths[host], probe)], []


def _docs_mutations(
    policy: ArchitecturePolicy, paths: dict[str, str], known: Collection[str], arbor_index: Mapping[str, tuple[str | None, str | None]],
) -> tuple[list[Mutation], list[str]]:
    """Probe the documentation rules (#110) with an added module: one with no docstring, one whose docstring names another ring."""
    docs = policy.docs
    out: list[Mutation] = []
    skipped: list[str] = []
    if not (docs.module_docstring or docs.module_names_ring):
        return out, skipped
    hosts = sorted(
        module for module in known
        if module in paths and not paths[module].endswith("__init__.py") and policy.resolve_ring(arbor_index, module) is not None
    )
    host = next((module for module in hosts if docs.applies_to(module.rpartition(".")[0] + ".arborescent_probe_docs")), None)
    if host is None:
        reason = "no classified module outside `docs.exclude` to place a probe beside"
        return out, [f"{rule}: {reason}" for rule in (Rule.MISSING_MODULE_DOCSTRING, Rule.DOCSTRING_RING_MISMATCH)]
    directory = paths[host].rpartition("/")[0]
    new = (directory + "/" if directory else "") + "arborescent_probe_docs.py"
    ring = policy.resolve_ring(arbor_index, host)
    if docs.module_docstring:
        out.append(Mutation(Rule.MISSING_MODULE_DOCSTRING, "a new module with no docstring", new, "", new_file=True))
    if not docs.module_names_ring:
        return out, skipped
    other = next((rule.name for rule in policy.rings if rule.name != ring), None)
    if other is None:
        return out, [*skipped, f"{Rule.DOCSTRING_RING_MISMATCH}: policy has only one ring, nothing else to name"]
    content = f'"""A probe module that says it lives in the {other} ring."""\n__arbor__ = {{"ring": {ring!r}}}\n'
    out.append(Mutation(Rule.DOCSTRING_RING_MISMATCH, f"a new {ring} module whose docstring names the {other} ring", new, "", new_file=True, content=content))
    return out, skipped


def _port_binding_mutations(
    policy: ArchitecturePolicy, paths: Mapping[str, str], modules: Mapping[str, ModuleInfo],
) -> tuple[list[Mutation], list[str]]:
    """Probe ``port_binding`` (#219): a new module beside the port holding more subclasses of it than ``max`` allows."""
    out: list[Mutation] = []
    skipped: list[str] = []
    for index, item in enumerate(policy.port_bindings):
        name = item.port.rpartition(".")[2]
        path = paths.get(item.port_module)
        probe = f"arborescent_probe_port_{index}"
        package = item.port_module if path is not None and path.endswith("__init__.py") else item.port_module.rpartition(".")[0]
        module = f"{package}.{probe}" if package else probe
        classes = [f"ArborescentProbeImpl{number}" for number in range(item.max_implementors + 1)]
        info = modules.get(item.port_module)
        defined = info is not None and (
            any(shape.name == name for shape in info.facts.classes) or any(bound == name for bound, *_ in info.facts.reexports)
        )
        if path is None or not defined or not item.counts(module, classes[0]):
            reason = "the port does not exist" if path is None or not defined else "a probe beside it would not count as production code"
            skipped.append(f"port_binding {item.port}: {reason}")
            continue
        directory = path.rpartition("/")[0]
        content = f"from {item.port_module} import {name}\n" + "".join(f"\n\nclass {each}({name}):\n    pass\n" for each in classes)
        out.append(Mutation(
            Rule.PORT_BINDING, f"port_binding {item.port}: {len(classes)} more implementors",
            (directory + "/" if directory else "") + f"{probe}.py", "", new_file=True, content=content,
        ))
    return out, skipped


def _entry_dependency_mutations(
    local_policy: ArchitecturePolicy, local_paths: dict[str, str], local_known: frozenset[str], arbor_index: Mapping[str, tuple[str | None, str | None]],
) -> list[Mutation]:
    if not local_policy.entry_scripts:
        return []
    entry_host = next((
        name for name in sorted(local_known)
        if local_policy.resolve_ring(arbor_index, name) is not None and name not in local_policy.entry_scripts
    ), None)
    if entry_host is None:
        return []
    return [Mutation(
        Rule.UNDECLARED_ENTRY_DEPENDENCY,
        "a project module imports a package the scripts don't declare",
        local_paths[entry_host], "import arborescent_probe_dist",
    )]


def _scope_boundary_mutations(
    policy: Policy, paths: Mapping[str, str], known: frozenset[str], owners: Mapping[str, str],
) -> list[Mutation]:
    mutations = []
    for scope in policy.scopes:
        hosts = sorted(name for name in known if owners.get(name) == scope.name and not paths[name].endswith("__init__.py"))
        for host in hosts:
            target = next((
                name for name in sorted(known)
                if (target_scope := owners.get(name)) is not None and target_scope != scope.name
                and (
                    target_scope not in scope.depends_on
                    or not any(fnmatch.fnmatchcase(name, pattern) for pattern in policy.scope(target_scope).public)
                )
            ), None)
            if target is not None:
                mutations.append(Mutation(
                    Rule.SCOPE_IMPORT, f"{scope.name}: forbidden cross-scope import of {target}", paths[host], f"import {target}",
                ))
                break
    return mutations


def _import_propagation_mutations(policy: Policy, scan: ScanView) -> tuple[list[Mutation], list[str]]:
    """Probe ``effect-via-import``: a new import of a sibling that directly uses a forbidden effect, within one scope."""
    paths, known, arbor_index, modules, owners = scan.paths, scan.known, scan.arbor_index, scan.modules, scan.scope_by_module
    local_policies = (
        tuple((scope.name, scope.policy, frozenset(name for name in known if owners.get(name) == scope.name)) for scope in policy.scopes)
        if policy.scopes else (("", policy, known),)
    )
    out: list[Mutation] = []
    skipped: list[str] = []
    for scope_name, local_policy, local_known in local_policies:
        mutation = _one_import_propagation_mutation(local_policy, local_known, paths, arbor_index, modules)
        if mutation is None:
            skipped.append(f"effect-via-import: {scope_name or 'policy'} has no ring/import pair to mutate")
        else:
            out.append(mutation)
    return out, skipped


def _one_import_propagation_mutation(
    policy: ArchitecturePolicy, known: Collection[str], paths: Mapping[str, str],
    arbor_index: Mapping[str, tuple[str | None, str | None]], modules: Mapping[str, ModuleInfo],
) -> Mutation | None:
    for ring in policy.rings:
        forbidden = policy.forbidden_effects(ring.name)
        if not forbidden:
            continue
        hosts = sorted(
            name for name in known
            if name in paths and not paths[name].endswith("__init__.py") and policy.resolve_ring(arbor_index, name) == ring.name
        )
        for host in hosts:
            host_info = modules.get(host)
            if host_info is None:
                continue
            leak = _leaking_sibling(policy, forbidden, known, modules, (host, host_info))
            if leak is None:
                continue
            target, category = leak
            return Mutation(
                Rule.EFFECT_VIA_IMPORT,
                f"{ring.name}: new import of {target}, which uses the forbidden {category} effect",
                paths[host], f"import {target}",
            )
    return None


def _leaking_sibling(
    policy: ArchitecturePolicy, forbidden: frozenset[str], known: Collection[str], modules: Mapping[str, ModuleInfo], host: tuple[str, ModuleInfo],
) -> tuple[str, str] | None:
    """A module within reach that isn't already imported by ``host`` and directly uses a forbidden effect."""
    host_name, host_info = host
    for name in sorted(known):
        if name == host_name or name not in modules or _already_imports(host_info, name):
            continue
        for use in modules[name].facts.effect_uses:
            if use.category in forbidden and policy.counts_effect_seam(use.seam):
                return name, use.category
    return None


def _scope_effect_mutations(policy: Policy, scan: ScanView) -> list[Mutation]:
    paths, known, owners, modules = scan.paths, scan.known, scan.scope_by_module, scan.modules
    mutations: list[Mutation] = []
    for scope in policy.scopes:
        hosts = sorted(
            name for name in known
            if owners.get(name) == scope.name and not paths[name].endswith("__init__.py") and name in modules
        )
        for host in hosts:
            ring = scope.policy.resolve_ring(scan.arbor_index, host)
            if ring is None:
                continue
            forbidden = scope.policy.forbidden_effects(ring)
            if not forbidden:
                continue
            leak = _leaking_public_dependency(policy, scope, forbidden, scan, modules[host])
            if leak is None:
                continue
            target, category = leak
            mutations.append(Mutation(
                Rule.SCOPE_EFFECT_LEAK,
                f"{scope.name}: new import of {target}, a public module that uses the forbidden {category} effect",
                paths[host], f"import {target}",
            ))
            break
    return mutations


def _leaking_public_dependency(
    policy: Policy, scope: ArchitectureScope, forbidden: frozenset[str], scan: ScanView, host_info: ModuleInfo,
) -> tuple[str, str] | None:
    owners, modules = scan.scope_by_module, scan.modules
    for dependency_name in scope.depends_on:
        dependency = policy.scope(dependency_name)
        for name in sorted(scan.known):
            if owners.get(name) != dependency_name:
                continue
            if not any(fnmatch.fnmatchcase(name, pattern) for pattern in dependency.public):
                continue
            info = modules.get(name)
            if info is None or _already_imports(host_info, name):
                continue
            for use in info.facts.effect_uses:
                if use.category in forbidden and dependency.policy.counts_effect_seam(use.seam):
                    return name, use.category
    return None


def _already_imports(info: ModuleInfo, target: str) -> bool:
    return any(imp.level == 0 and imp.module == target for imp in info.facts.imports)


def _ring_mutations(
    policy: ArchitecturePolicy, name: str, paths: dict[str, str], known: frozenset[str],
    arbor_index: Mapping[str, tuple[str | None, str | None]],
) -> tuple[list[Mutation], list[str]]:
    mine = sorted(module for module in known if policy.resolve_ring(arbor_index, module) == name and not paths[module].endswith("__init__.py"))
    if not mine:
        return [], [f"ring {name}: no module to mutate"]
    host = mine[0]
    allowed = policy.allowed_rings(name)
    target = next((module for module in sorted(known) if (ring := policy.resolve_ring(arbor_index, module)) is not None and ring not in allowed), None)
    out: list[Mutation] = []
    skipped: list[str] = []
    for lazy in (False, True):
        out.extend(_import_mutations(name, paths[host], target, policy.ring(name).external, lazy))
        if target is None:
            skipped.append(f"ring {name}: allowed to import every ring, no forbidden internal import to inject")
    if not policy.preset.os_branching:
        skipped.append(f"ring {name}: the {policy.preset.name} preset does not enforce OS branching")
    elif not policy.ring(name).os_branching:
        out.append(Mutation(Rule.OS_BRANCHING, f"{name}: OS branching", paths[host], "import os\n_arborescent_probe = os.name"))
    out.extend(_effect_mutations(policy, name, paths[host]))
    out.extend(_abstraction_mutations(policy, name, paths[host]))
    return out, skipped


def _arbor_annotation_mutations(
    policy: ArchitecturePolicy, paths: dict[str, str], known: Collection[str],
    arbor_index: Mapping[str, tuple[str | None, str | None]],
) -> tuple[list[Mutation], list[str]]:
    """Probe the annotation-hardening rules: unknown keys, conditional assignment, and ring/classify disagreement."""
    out: list[Mutation] = []
    skipped: list[str] = []
    unannotated = sorted(
        module for module in known
        if module in paths and not paths[module].endswith("__init__.py")
        and arbor_index.get(module, (None, None)) == (None, None)
        and policy.ring_of(module) is not None
    )
    if not unannotated:
        skipped.append("invalid-arbor-annotation: no unannotated classified module to mutate")
        skipped.append("arbor-ring-mismatch: no unannotated classified module to mutate")
        return out, skipped
    host = unannotated[0]
    ring = policy.ring_of(host)
    out.append(Mutation(
        Rule.INVALID_ARBOR_ANNOTATION, "an __arbor__ dictionary with an unknown key",
        paths[host], f'__arbor__ = {{"ring": {ring!r}, "bogus": 1}}',
    ))
    out.append(Mutation(
        Rule.INVALID_ARBOR_ANNOTATION, "an __arbor__ assignment nested inside conditional code",
        paths[host], f'if True:\n    __arbor__ = {{"ring": {ring!r}}}',
    ))
    other_ring = next((rule.name for rule in policy.rings if rule.name != ring), None)
    if other_ring is None:
        skipped.append("arbor-ring-mismatch: policy has only one ring, nothing to disagree with")
    else:
        out.append(Mutation(
            Rule.ARBOR_RING_MISMATCH, f"an __arbor__ ring that disagrees with classify's {ring!r}",
            paths[host], f'__arbor__ = {{"ring": {other_ring!r}}}',
        ))
    return out, skipped


def _require_annotation_plan(
    policy: ArchitecturePolicy, known: Collection[str], paths: Mapping[str, str],
    arbor_index: Mapping[str, tuple[str | None, str | None]],
) -> tuple[list[Mutation], list[str]]:
    if not policy.require_arbor_annotations:
        return [], ["unannotated-module: require_arbor_annotations is disabled by policy"]
    mutation = _require_annotation_mutation(policy, known, paths, arbor_index)
    if mutation is None:
        return [], ["unannotated-module: no validly annotated module to overwrite"]
    return [mutation], []


def _require_annotation_mutation(
    policy: ArchitecturePolicy, known: Collection[str], paths: Mapping[str, str],
    arbor_index: Mapping[str, tuple[str | None, str | None]],
) -> Mutation | None:
    """Overwrite a validly annotated module's `__arbor__` with an invalid one, for `require_arbor_annotations`.

    Appending text to an existing file can only ever add an `__arbor__` assignment, never remove one — and the
    last unconditional assignment wins (`declaration_facts.py`) — so the only way to make a module *newly* lose a valid
    annotation within this append-only harness is to append a second, invalid one over a host that currently has
    a valid one. A classify-only host would already violate the rule in the baseline (nothing "new" to detect).
    """
    host = next(
        (
            name for name in sorted(known)
            if name in paths
            and (entry := arbor_index.get(name, (None, None)))[1] is None
            and entry[0] is not None
            and any(rule.name == entry[0] for rule in policy.rings)
        ),
        None,
    )
    if host is None:
        return None
    return Mutation(
        Rule.UNANNOTATED_MODULE, "a validly annotated module's __arbor__ overwritten by an invalid one",
        paths[host], '__arbor__ = {"bogus": 1}',
    )


def _import_mutations(name: str, host: str, target: str | None, external: frozenset[str], lazy: bool) -> list[Mutation]:
    how = "lazy" if lazy else "top-level"
    indent = "def _arborescent_probe() -> None:\n    " if lazy else ""
    out: list[Mutation] = []
    if target is not None:
        out.append(Mutation(Rule.INTERNAL_IMPORT, f"{name}: forbidden {how} internal import of {target}", host, f"{indent}import {target}"))
    if "*" not in external:
        out.append(Mutation(Rule.EXTERNAL_IMPORT, f"{name}: unlisted {how} external import", host, f"{indent}import arborescent_probe_pkg"))
    return out


def _rejects_doubled_cr() -> bool:
    """Whether this interpreter parses ``\\r\\r\\n`` but fails to tokenize it (the C tokenizer of 3.12+ does; 3.11 does not)."""
    probe = "x = 1\r\r\n"
    try:
        _ = ast.parse(probe)
        _ = list(tokenize.generate_tokens(io.StringIO(probe).readline))
    except tokenize.TokenError:
        return True
    except SyntaxError:
        return False
    return False


def _lazy_import_mutations(
    rings: tuple[str, ...], local_policies: Sequence[tuple[str, ArchitecturePolicy, frozenset[str]]], paths: Mapping[str, str],
    arbor_index: Mapping[str, tuple[str | None, str | None]],
) -> tuple[list[Mutation], list[str]]:
    """Probe ``lazy-import`` in a module ``[lazy_import] rings`` covers (#199): elsewhere the probe could never be reported."""
    host = next((
        paths[name] for _, local_policy, known in local_policies for name in sorted(known)
        if name in paths and lazy_import_in_scope(rings, local_policy.resolve_ring(arbor_index, name))
    ), None)
    if host is None:
        return [], [f"{Rule.LAZY_IMPORT}: no module in a ring `lazy_import.rings` covers"]
    return [Mutation(Rule.LAZY_IMPORT, "a new function-level import without a reason", host, "def _arborescent_probe_lazy() -> None:\n    import json")], []


def _anchor_mutations(anchor: str, host: str) -> list[Mutation]:
    base = host.rsplit("/", 1)[0] if "/" in host else ""
    new = (base + "/" if base else "") + "arborescent_probe_unclassified.py"
    out = [Mutation(Rule.UNCLASSIFIED, "a new module matching no pattern", new, "", new_file=True)]
    out.extend((
        Mutation(Rule.SUPPRESSION, "a new noqa suppression directive", host, "# noqa"),
        Mutation(Rule.DISCARD, "a new reasoned discard call", host, 'discard(None, reason="selftest")'),
    ))
    return out


def _effect_mutations(policy: ArchitecturePolicy, ring: str, host: str) -> list[Mutation]:
    forbidden = policy.forbidden_effects(ring)
    out: list[Mutation] = []
    if "clock" in forbidden:
        out.append(Mutation(
            Rule.EFFECT_CLOCK,
            f"{ring}: ambient clock use",
            host,
            "import time\n_arborescent_probe = time.time()",
        ))
    if "global" in forbidden:
        out.append(Mutation(
            Rule.EFFECT_GLOBAL,
            f"{ring}: a function rebinds a module global",
            host,
            "_arborescent_probe_value = None\n\n\ndef _arborescent_probe_global() -> None:\n    "
            "global _arborescent_probe_value\n    _arborescent_probe_value = 1",
        ))
    return out + _at_import_mutations(policy, ring, host)


# category -> (import line, an expression that runs an effect of it), for the `effect-at-import` probe
_AT_IMPORT_SNIPPETS: Mapping[str, tuple[str, str]] = {
    "clock": ("import time", "time.time()"),
    "console": ("", "print()"),
    "database": ("import sqlite3", "sqlite3.connect(':memory:')"),
    "dynamic-import": ("import importlib", "importlib.import_module('json')"),
    "env": ("import os", "os.getenv('ARBORESCENT_PROBE')"),
    "filesystem": ("", "open('arborescent_probe')"),
    "fs-query": ("import os", "os.getcwd()"),
    "host": ("import os", "os.getpid()"),
    "identity": ("import uuid", "uuid.uuid4()"),
    "monotonic": ("import time", "time.monotonic()"),
    "network": ("import urllib.request", "urllib.request.urlopen('http://localhost')"),
    "process": ("import subprocess", "subprocess.run(['true'])"),
    "randomness": ("import random", "random.random()"),
    "sleep": ("import time", "time.sleep(0)"),
    "state": ("import threading", "threading.Lock()"),
    "threads": ("import threading", "threading.Thread()"),
}


def _at_import_mutations(policy: ArchitecturePolicy, ring: str, host: str) -> list[Mutation]:
    """Probe ``effect-at-import`` through its one-hop path: a new function no module has, called at import."""
    category = next(iter(sorted(policy.ring(ring).forbid_at_import & _AT_IMPORT_SNIPPETS.keys())), None)
    if category is None:
        return []  # nothing listed, or only `global`/`patch`, which an import-time call cannot stand for
    imported, expression = _AT_IMPORT_SNIPPETS[category]
    append = f"{imported}\ndef _arborescent_probe_load():\n    return {expression}\n\n\n_arborescent_probe_loaded = _arborescent_probe_load()"
    return [Mutation(Rule.EFFECT_AT_IMPORT, f"{ring}: {category} effect through an import-time call", host, append)]


def _abstraction_mutations(policy: ArchitecturePolicy, ring: str, host: str) -> list[Mutation]:
    if not policy.ring(ring).require_abstract:
        return []
    return [
        Mutation(
            Rule.NON_ABSTRACT_PORT,
            f"{ring}: concrete class in a ring that requires abstract members",
            host,
            "class ArborescentProbeConcrete:\n    def probe(self) -> None:\n        pass",
        )
    ]


def selftest(policy: Policy, root: Path, services: Services) -> SelfTestReport:
    services = replace(services, scanner=services.scanner.uncached())  # mutated copies must not touch the real cache
    _, scan = run_own(policy, root, services, practices=False)
    checks = package_checks(policy, services)
    probes = None if checks is None else checks.probes(policy, root, services.fs, scan, services.scanner)
    mutations, skipped = plan(policy, scan, probes)
    fs = services.fs
    with fs.temporary_directory("arborescent-selftest-") as tmp:
        work = tmp / "copy"
        fs.copy_tree(root, work, ignore=_SKIP_COPY, skip_checkouts=True)
        baseline = frozenset(v.key for v in run_own(policy, work, services, practices=False)[0])
        if services.parallel is None:
            killed, survived = _run_mutations_sequential(policy, work, services, baseline, mutations)
        else:
            jobs = [(policy, root, services, baseline, m) for m in mutations]
            killed, survived = _collect(mutations, services.parallel.map(_mutate_and_check, jobs))
    admitted, admission_survived, admission_skipped = admission_probes(policy, scan.arbor_index, scan.scope_by_module, scan.known)
    return SelfTestReport(killed + admitted, survived + admission_survived, skipped + admission_skipped)


def _collect(mutations: list[Mutation], killed_flags: list[bool]) -> tuple[list[str], list[str]]:
    killed: list[str] = []
    survived: list[str] = []
    for m, was_killed in zip(mutations, killed_flags, strict=True):
        (killed if was_killed else survived).append(f"[{m.rule}] {m.label}")
    return killed, survived


def _run_mutations_sequential(
    policy: Policy, work: Path, services: Services, baseline: frozenset[str], mutations: list[Mutation],
) -> tuple[list[str], list[str]]:
    """One shared mutated copy, mutated and reverted in place: cheapest when there are few mutations to run."""
    fs = services.fs
    killed: list[str] = []
    survived: list[str] = []
    for m in mutations:
        target = work / m.file
        original = fs.read_bytes(target) if fs.exists(target) and not m.new_file else None
        if m.new_file:
            fs.write_text(target, m.content)
        else:
            fs.write_bytes(target, (original or b"") + b"\n" + m.append.encode() + b"\n")
        try:
            after = {v.key for v in run_own(policy, work, services, practices=False)[0] if v.rule == m.rule}
        finally:
            if m.new_file:
                fs.remove_file(target)
            else:
                fs.write_bytes(target, original or b"")
        (killed if after - baseline else survived).append(f"[{m.rule}] {m.label}")
    return killed, survived


def _mutate_and_check(policy: Policy, root: Path, services: Services, baseline: frozenset[str], mutation: Mutation) -> bool:
    """Runs in a worker process: copy ``root``, apply one mutation, check, and report whether it was killed."""
    fs = services.fs
    with fs.temporary_directory("arborescent-selftest-mutation-") as tmp:
        work = tmp / "copy"
        fs.copy_tree(root, work, ignore=_SKIP_COPY, skip_checkouts=True)
        target = work / mutation.file
        if mutation.new_file:
            fs.write_text(target, mutation.content)
        else:
            original = fs.read_bytes(target) if fs.exists(target) else b""
            fs.write_bytes(target, original + b"\n" + mutation.append.encode() + b"\n")
        after = {v.key for v in run_own(policy, work, services, practices=False)[0] if v.rule == mutation.rule}
    return bool(after - baseline)
