"""Locate and load the policy: ``arborescent.toml`` (top-level keys) or ``[tool.arborescent]`` in ``pyproject.toml``."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, cast

from .architecture_policy import architecture_of
from .coupling_policy import (
    DEFAULT_BASELINE,
    DEFAULT_HUB_FAN_IN,
    CouplingPolicy,
    EagerCommands,
    LazyMount,
)
from .domain import (
    ArchitectureScope,
    CallAllowance,
    ChildArbor,
    CompanionCall,
    ConstructionSite,
    DocsPolicy,
    DuplicatePolicy,
    NameCollisionPolicy,
    OwnedLiteral,
    Policy,
    PolicyError,
    PortBinding,
    PortDiscovery,
    PrivateAccess,
    ResultDiscard,
    RingRule,
    SeamBypass,
)
from .effects_policy import (
    DEFAULT_PROVIDER_RINGS,
    EffectsPolicy,
    ModuleStatePolicy,
    StateAllow,
)
from .package_constraints import (
    ConstraintError,
    PackageConstraints,
    parse_package_constraints,
)
from .ports import FileSystem
from .presets import (
    AT_IMPORT_TRAITS,
    CATEGORY_TRAITS,
    DEFAULT_PRESET,
    DEFAULT_TAINT_SEEDS,
    EFFECT_CATEGORIES,
    EFFECT_TRAITS,
    INJECTABLE_EFFECTS,
    IO_MODULES,
    PERMITS_EFFECTS,
    PERMITS_OS_BRANCHING,
    PRESETS,
    REQUIRE_ABSTRACT,
    REQUIRE_TYPED_PORTS,
    TAINT_SEED_CATEGORIES,
    TRAITS,
    Preset,
)
from .purity_policy import (
    DEFAULT_KINDS,
    DEFAULT_MIN_BODY_LINES,
    DEFAULT_MIN_PURE_UNITS,
    KNOWN_KINDS,
    PurityAllow,
    PurityPolicy,
)
from .ratchet_config import ratchet_specs

_LITERAL_NAME = re.compile(r"[A-Za-z_][\w.\-]{0,79}")  # mirrors the scanner: only identifier-like strings are recorded

_DOTTED_NAME = re.compile(r"[A-Za-z_]\w*(\.[A-Za-z_]\w*)+")  # a module path and a name: `construct_only` targets
_RUST_PATH = re.compile(r"[A-Za-z_]\w*(::[A-Za-z_]\w*)+")  # a crate, its modules and a name: a Rust port in `ports.allow`
_CALL_PATTERN = re.compile(r"[A-Za-z_]\w*(\.(?!\d)[\w*]+)+")  # a dotted callee, `*` allowed after the first part: `call_allowlist`
_METHOD_PATTERN = re.compile(r"\*\.(?!\d)\w+")  # `*.record`: any receiver's method, `companion` only

__all__ = ["find_child_policy", "find_policy", "load_policy", "policy_from_mapping"]


def find_policy(fs: FileSystem, start: Path) -> Path:
    for folder in (start, *start.parents):
        for name in ("arborescent.toml", "pyproject.toml"):
            candidate = folder / name
            if fs.is_file(candidate) and (
                name == "arborescent.toml" or "arborescent" in tomllib.loads(fs.read_text(candidate)).get("tool", {})
            ):
                return candidate
    raise PolicyError(f"no arborescent.toml or [tool.arborescent] found from {start}")


def load_policy(fs: FileSystem, path: Path) -> tuple[Policy, Path]:
    """The parsed policy and the repository root (the folder holding the policy file)."""
    data = tomllib.loads(fs.read_text(path))
    raw = data if path.name == "arborescent.toml" else data.get("tool", {}).get("arborescent")
    if raw is None:
        raise PolicyError(f"{path} has no [tool.arborescent] table")
    derived = _with_derived_roots(fs, path.parent, _with_derived_classify(fs, path.parent, raw))
    return policy_from_mapping(derived), path.parent


_ROOT_KEYS = ("vendor_roots", "library_roots")


def _with_derived_roots(fs: FileSystem, root: Path, raw: Mapping[str, Any]) -> Mapping[str, Any]:
    """Expand `vendor_roots` / `library_roots` into `sources` and `source_roots`.

    Every child folder `X` of a declared root is one package tree: `<root>/X/src` when that exists, else `<root>/X`.
    Explicit `sources` / `source_roots` entries stay first; derived ones are appended without duplicates.
    """
    declared = [key for key in _ROOT_KEYS if key in raw]
    if not declared:
        return raw
    if "scopes" in raw:
        raise PolicyError(f"`{declared[0]}` cannot be combined with `scopes`; list each scope's source roots instead")
    derived: list[str] = []
    for key in declared:
        for folder in _string_list(raw, key):
            base = root / folder
            if not fs.is_dir(base):
                raise PolicyError(f"`{key}` entry {folder!r} is not a directory")
            for child in fs.glob(base, "*"):
                if not fs.is_dir(child) or child.name.startswith((".", "_")):
                    continue
                tree = child / "src" if fs.is_dir(child / "src") else child
                derived.append(tree.relative_to(root).as_posix())
    merged = {key: _with_paths(raw, key, derived) for key in ("sources", "source_roots")}
    return {**raw, **merged}


def _with_paths(raw: Mapping[str, Any], key: str, extra: list[str]) -> list[str]:
    explicit = raw.get(key, ["."])
    if not isinstance(explicit, list):
        raise PolicyError(f"`{key}` must be a list of paths")
    return list(dict.fromkeys([*explicit, *extra]))


def _with_derived_classify(fs: FileSystem, root: Path, raw: Mapping[str, Any]) -> Mapping[str, Any]:
    """Expand `classify_from` (top level and per scope) into `classify` entries read from a tach layer file."""
    scopes = raw.get("scopes")
    if isinstance(scopes, Mapping):
        raw = {**raw, "scopes": {
            name: _with_derived_classify(fs, root, scope) if isinstance(scope, Mapping) else scope
            for name, scope in scopes.items()
        }}
    if "classify_from" not in raw:
        return raw
    source = raw["classify_from"]
    if not isinstance(source, str) or not source:
        raise PolicyError("`classify_from` must be a path to a tach.toml file")
    explicit = raw.get("classify", {})
    if not isinstance(explicit, Mapping):
        raise PolicyError("`classify` must map module globs to rings")
    tach = _read_tach(fs, root / source, source)
    layers, unlayered = tach.layer_of, tach.unlayered
    derived = {pattern: ring for pattern, ring in layers.items() if pattern not in explicit}
    explicit_rings = {pattern: ring for pattern, ring in explicit.items() if isinstance(ring, str)}
    inferred = _shared_parent_rings({**layers, **explicit_rings}, unlayered)  # an explicit descendant's ring counts as one of the children's
    derived.update({package: ring for package, ring in inferred.items() if package not in explicit and package not in layers})
    kept = {k: v for k, v in raw.items() if k != "classify_from"}
    return _with_tach_rings({**kept, "classify": {**explicit, **derived}}, tach.order)


@dataclass(frozen=True)
class _TachFacts:
    layer_of: dict[str, str]  # `path` and `path.*` -> layer, for each tach module that has one
    unlayered: set[str]  # paths of tach modules without a layer
    order: list[str]  # tach's top-level `layers`, outermost first


def _read_tach(fs: FileSystem, path: Path, label: str) -> _TachFacts:
    """What `classify_from` takes from a tach.toml: each `[[modules]]` `layer` becomes `path` and `path.*` entries, mirroring tach's
    own layers; also the modules without a layer (a package holding one is not wholly classified) and the layer order."""
    try:
        data = tomllib.loads(fs.read_text(path))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise PolicyError(f"`classify_from` could not read {label}: {error}") from error
    out: dict[str, str] = {}
    unlayered: set[str] = set()
    for module in data.get("modules", []):
        module_path, layer = module.get("path"), module.get("layer")
        if not isinstance(module_path, str) or not module_path:
            continue
        if isinstance(layer, str) and layer:
            out[module_path] = layer
            out[module_path + ".*"] = layer
        else:
            unlayered.add(module_path)
    layers = data.get("layers", [])
    order = [layer for layer in layers if isinstance(layer, str) and layer] if isinstance(layers, list) else []
    return _TachFacts(out, unlayered, order)


def _with_tach_rings(raw: dict[str, Any], order: Sequence[str]) -> dict[str, Any]:
    """Without `rings`, take them from tach's `layers` (innermost first) and let each ring import every ring inside it.

    An explicit `rings` list is the author's and is left alone, so is an explicit `may_import`; a `[ring.<name>]` table that only
    sets other keys (`external`, `traits`) still gets the derived `may_import`."""
    if not order or "rings" in raw:
        return raw
    rings = list(reversed(order))
    tables = raw.get("ring", {})
    if not isinstance(tables, Mapping):
        return raw  # malformed: the policy validator reports it
    merged: dict[str, Any] = dict(tables)
    for position, name in enumerate(rings):
        table = merged.get(name, {})
        if isinstance(table, Mapping):
            merged[name] = {"may_import": rings[:position], **table}
    return {**raw, "rings": rings, "ring": merged}


def _shared_parent_rings(rings: Mapping[str, str], unlayered: Collection[str]) -> dict[str, str]:
    """A package nobody names gets the one ring all of its classified descendants share (its `__init__`).

    ``rings`` maps module patterns to rings (globs are ignored); a package with any descendant that has no ring, or with
    descendants in two rings, is left out: then the choice is the author's."""
    below: dict[str, set[str]] = {}
    for module_path, ring in rings.items():
        if "*" not in module_path:
            for package in _parent_packages(module_path):
                below.setdefault(package, set()).add(ring)
    blocked = {package for module_path in unlayered for package in _parent_packages(module_path)}
    return {package: next(iter(found)) for package, found in below.items() if len(found) == 1 and package not in blocked}


def _parent_packages(module_path: str) -> list[str]:
    parts = module_path.split(".")
    return [".".join(parts[:end]) for end in range(1, len(parts))]


def find_child_policy(fs: FileSystem, parent_root: Path, child_path: str) -> Path | None:
    """Find a direct child policy, or None so the parent keeps governing that directory."""
    child_root = parent_root / child_path
    if not fs.is_dir(child_root):
        raise PolicyError(f"child arbor {child_path!r} is not a directory")
    try:
        parent_resolved = fs.resolve(parent_root)
        child_resolved = fs.resolve(child_root)
    except OSError as exc:
        raise PolicyError(f"child arbor {child_path!r} cannot be resolved: {exc}") from exc
    if child_resolved == parent_resolved or parent_resolved not in child_resolved.parents:
        raise PolicyError(f"child arbor {child_path!r} resolves outside the parent root")
    arborescent = child_root / "arborescent.toml"
    if fs.is_file(arborescent):
        return arborescent
    pyproject = child_root / "pyproject.toml"
    if fs.is_file(pyproject):
        try:
            data = tomllib.loads(fs.read_text(pyproject))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
            raise PolicyError(f"child arbor {child_path!r} has an invalid pyproject.toml: {exc}") from exc
        if isinstance(data.get("tool"), Mapping) and "arborescent" in data["tool"]:
            return pyproject
    return None


def policy_from_mapping(raw: Mapping[str, Any]) -> Policy:
    """Translate the raw TOML table (``@group`` references, ``traits``, ``preset``, ``io_modules``, defaults) into a ``Policy``."""
    _reject_removed_keys(raw)  # first: the replacement is more use than "unknown key"
    _reject_unknown_keys("the policy root", raw, _ROOT_TABLE_KEYS)
    if "scopes" in raw:
        return _scoped_policy(raw)
    core, ring_tables = _core_policy(raw)
    preset_name, python, checkers, io_modules, disabled_tools, suggestion_threshold = _tool_options(raw)
    forbid_circular_imports = _boolean_option(raw, "forbid_circular_imports", True)
    require_arbor_annotations = _boolean_option(raw, "require_arbor_annotations", False)
    require_arbor_annotations_exclude = _string_list(raw, "require_arbor_annotations_exclude")
    raw_module_forbids = _module_forbids(raw)
    ruff_overrides = _ruff_overrides(raw.get("ruff", {}))
    customizations = _customization_labels(raw, ring_tables, suggestion_threshold, ruff_overrides, raw_module_forbids)
    minor = re.fullmatch(r"(\d+\.\d+)(?:\.\d+)*", python.strip())
    return replace(
        core,
        sources=tuple(raw.get("sources", ["."])),
        source_roots=tuple(raw.get("source_roots", ["."])),
        exclude=tuple(raw.get("exclude", [])),
        scan_vendors=_boolean_option(raw, "scan_vendors", False),
        scan_vendor_paths=_string_list(raw, "vendor_roots"),
        child_policy_mode=_child_policy_mode(raw),
        module_forbid_imports=tuple((pattern, tuple(targets)) for pattern, targets in raw_module_forbids.items()),
        importable_by=_importable_by(raw),
        owned_literals=_owned_literals(raw),
        construct_only=_construct_only(raw),
        call_allowlist=_call_allowlist(raw),
        companion=_companion(raw),
        construction=_construction(raw),
        result_discard=_result_discard(raw),
        effect_seam_bypassed=_seam_bypass(raw),
        private_access=_private_access(raw),
        port_bindings=_port_bindings(raw),
        docs=_docs(raw),
        entry_scripts=tuple(raw.get("entry_scripts", [])),
        dependencies=dict(raw.get("dependencies", {})),
        forbid_everywhere=tuple(raw.get("forbid_everywhere", [])),
        forbidden_modules=_string_list(raw, "forbidden_modules"),
        dev_tools=_repository_paths(raw, "dev_tools"),
        dev_tools_forbid=_effect_list(raw, "dev_tools_forbid", ("process",)),
        dev_tools_may_import=_string_list(raw, "dev_tools_may_import"),
        effect_defaults=_effect_defaults(raw),
        tach_external_exclude=tuple(raw.get("tach_external_exclude", [])),
        forbid_circular_imports=forbid_circular_imports,
        require_arbor_annotations=require_arbor_annotations,
        require_arbor_annotations_exclude=require_arbor_annotations_exclude,
        python=minor.group(1) if minor else python,
        type_checkers=tuple(cast("list[str]", checkers)),
        disabled_tools=disabled_tools,
        output_dir=str(raw.get("output_dir", ".")),
        baseline=str(raw.get("baseline", "arborescent-baseline.json")),
        ratchet_files=_string_list(raw, "ratchet_files"),
        suggestion_threshold=suggestion_threshold,
        class_field_threshold=_class_threshold(raw, "class_field_threshold"),
        class_method_threshold=_class_threshold(raw, "class_method_threshold"),
        ruff_overrides=ruff_overrides,
        customization_labels=customizations,
        practices=dict(raw.get("practices", {})),
        package_catalog=_package_catalog(raw),
        package_parts=_package_parts(raw),
        package_pyproject=_package_pyproject(raw),
        modularity=_modularity(raw),
        children=_child_arbors(raw),
        preset=_preset_overrides(PRESETS[preset_name], raw),
        io_modules=frozenset(io_modules),
        taint_seeds=_taint_seeds(raw),
        coupling=_coupling(raw),
        mixed_purity=_mixed_purity(raw),
        lazy_import_rings=_lazy_import_rings(raw, {rule.name for rule in core.rings}),
        duplicate_logic=_duplicate_logic(raw),
        module_state=_module_state(raw, {rule.name for rule in core.rings}),
        effects=_effects(raw),
        name_collisions=_name_collisions(raw),
        ports=_ports(raw),
        package_constraints=_package_constraints(raw),
        ratchets=ratchet_specs(raw.get("ratchet", {})),
    )


def _package_constraints(raw: Mapping[str, Any]) -> PackageConstraints:
    try:
        return parse_package_constraints(raw)
    except ConstraintError as exc:
        raise PolicyError(str(exc)) from exc


def _coupling(raw: Mapping[str, Any]) -> CouplingPolicy:
    table = raw.get("coupling", {})
    if not isinstance(table, Mapping):
        raise PolicyError("`coupling` must be a table")
    table = cast("Mapping[str, Any]", table)
    unknown = set(table) - {"entrypoints", "fan_in_max", "hub_fan_in", "baseline", "closure_max", "lazy_mounts", "eager_commands"}
    if unknown:
        raise PolicyError(f"unknown key in `coupling`: {sorted(unknown)}")
    caps = table.get("fan_in_max", {})
    hub = table.get("hub_fan_in", DEFAULT_HUB_FAN_IN)
    baseline = table.get("baseline", DEFAULT_BASELINE)
    if not isinstance(caps, Mapping) or not all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in cast("Mapping[str, Any]", caps).values()):
        raise PolicyError("`coupling.fan_in_max` must map ring names to positive integers")
    if not isinstance(hub, int) or isinstance(hub, bool) or hub < 1:
        raise PolicyError("`coupling.hub_fan_in` must be a positive integer")
    if not isinstance(baseline, str) or not baseline:
        raise PolicyError("`coupling.baseline` must be a file path")
    try:
        return CouplingPolicy(
            _string_list(table, "entrypoints"), tuple(sorted(cast("Mapping[str, int]", caps).items())), hub, baseline,
            _closure_max(table), _lazy_mounts(table), _eager_commands(table),
        )
    except ValueError as exc:
        raise PolicyError(str(exc)) from exc


def _closure_max(table: Mapping[str, Any]) -> tuple[tuple[str, int], ...]:
    caps = table.get("closure_max", {})
    if not isinstance(caps, Mapping) or not all(
        isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in cast("Mapping[str, Any]", caps).values()
    ):
        raise PolicyError("`coupling.closure_max` must map entrypoint modules to positive integers")
    return tuple(sorted(cast("Mapping[str, int]", caps).items()))


def _lazy_mounts(table: Mapping[str, Any]) -> tuple[LazyMount, ...]:
    mounts = table.get("lazy_mounts", {})
    if not isinstance(mounts, Mapping):
        raise PolicyError("`coupling.lazy_mounts` must be a table of command name -> \"module:attr\"")
    return tuple(_lazy_mount(name, target) for name, target in sorted(cast("Mapping[str, object]", mounts).items()))


def _lazy_mount(name: str, target: object) -> LazyMount:
    module, separator, attr = target.partition(":") if isinstance(target, str) else ("", "", "")
    if not name.strip() or not separator or not all(part.isidentifier() for part in (*module.split("."), *attr.split("."))):
        raise PolicyError(f"`coupling.lazy_mounts` {name!r} must be \"module:attr\", not {target!r}")
    return LazyMount(name, module, attr)


def _eager_commands(raw: Mapping[str, Any]) -> EagerCommands | None:
    if "eager_commands" not in raw:
        return None
    table = raw["eager_commands"]
    if not isinstance(table, Mapping):
        raise PolicyError("`coupling.eager_commands` must be a table")
    table = cast("Mapping[str, Any]", table)
    unknown = set(table) - {"decorators", "min_imports", "min_share", "min_commands"}
    if unknown:
        raise PolicyError(f"unknown key in `coupling.eager_commands`: {sorted(unknown)}")
    defaults = EagerCommands()
    decorators = _string_list(table, "decorators") if "decorators" in table else defaults.decorators
    if not decorators or not all(name.strip() for name in decorators):
        raise PolicyError("`coupling.eager_commands.decorators` must name at least one decorator")
    share = table.get("min_share", defaults.min_share)
    if not isinstance(share, int | float) or isinstance(share, bool) or not 0 < share <= 1:
        raise PolicyError("`coupling.eager_commands.min_share` must be a number above 0 and at most 1")
    return EagerCommands(
        decorators,
        _count(table, "min_imports", defaults.min_imports),
        float(share),
        _count(table, "min_commands", defaults.min_commands),
    )


def _count(table: Mapping[str, Any], key: str, default: int) -> int:
    value = table.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise PolicyError(f"`coupling.eager_commands.{key}` must be a positive integer")
    return value


def _positive_int(table: Mapping[str, Any], key: str, default: int) -> int:
    value = table.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise PolicyError(f"`mixed_purity.{key}` must be a positive integer")
    return value


def _purity_kinds(table: Mapping[str, Any]) -> tuple[str, ...]:
    if "kinds" not in table:
        return DEFAULT_KINDS
    kinds = _string_list(table, "kinds")
    unknown = set(kinds) - KNOWN_KINDS
    if unknown:
        raise PolicyError(f"unknown effect kind in `mixed_purity.kinds`: {sorted(unknown)}; known: {sorted(KNOWN_KINDS)}")
    return kinds


def _purity_rings(table: Mapping[str, Any], raw: Mapping[str, Any]) -> tuple[str, ...]:
    rings = _string_list(table, "rings")
    declared = raw.get("rings")
    if isinstance(declared, list) and (unknown := set(rings) - set(cast("list[str]", declared))):
        raise PolicyError(f"unknown ring in `mixed_purity.rings`: {sorted(unknown)}; declared: {sorted(cast('list[str]', declared))}")
    return rings


def _purity_weak_kinds(table: Mapping[str, Any]) -> tuple[str, ...]:
    weak = _string_list(table, "weak_kinds")
    unknown = set(weak) - KNOWN_KINDS
    if unknown:
        raise PolicyError(f"unknown effect kind in `mixed_purity.weak_kinds`: {sorted(unknown)}; known: {sorted(KNOWN_KINDS)}")
    return weak


def _purity_allow(table: Mapping[str, Any]) -> tuple[PurityAllow, ...]:
    entries = table.get("allow", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in cast("list[object]", entries)):
        raise PolicyError("`mixed_purity.allow` must be an array of tables: [[tool.arborescent.mixed_purity.allow]]")
    out: list[PurityAllow] = []
    for entry in cast("list[Mapping[str, Any]]", entries):
        module, reason = entry.get("module"), entry.get("reason")
        if not isinstance(module, str) or not module.strip():
            raise PolicyError("`mixed_purity.allow` needs a `module`: a dotted module name, prefix or glob")
        if not isinstance(reason, str) or not reason.strip():
            raise PolicyError(f"`mixed_purity.allow` {module!r} needs a written `reason`; an exemption without one is not allowed")
        out.append(PurityAllow(module, reason.strip()))
    return tuple(out)


def _mixed_purity(raw: Mapping[str, Any]) -> PurityPolicy:
    table = raw.get("mixed_purity", {})
    if not isinstance(table, Mapping):
        raise PolicyError("`mixed_purity` must be a table")
    table = cast("Mapping[str, Any]", table)
    unknown = set(table) - {"enabled", "report_excluded", "min_pure_units", "min_body_lines", "kinds", "ambient", "allow", "exclude_rings", "rings", "skip_unrestricted_rings", "weak_kinds"}
    if unknown:
        raise PolicyError(f"unknown key in `mixed_purity`: {sorted(unknown)}")
    return PurityPolicy(
        _boolean_option(table, "enabled", True),
        _boolean_option(table, "report_excluded", True),
        _positive_int(table, "min_pure_units", DEFAULT_MIN_PURE_UNITS),
        _positive_int(table, "min_body_lines", DEFAULT_MIN_BODY_LINES),
        _purity_kinds(table),
        _string_list(table, "ambient"),
        _purity_allow(table),
        _string_list(table, "exclude_rings"),
        _purity_rings(table, raw),
        _boolean_option(table, "skip_unrestricted_rings", False),
        _purity_weak_kinds(table),
    )


def _lazy_import_rings(raw: Mapping[str, Any], known: Collection[str]) -> tuple[str, ...]:
    """``[lazy_import] rings``: the rings whose function-level imports are findings. Absent means every ring.

    An unknown ring name is an error, not a silent no-op: a typo would otherwise switch the rule off for that ring."""
    table = raw.get("lazy_import", {})
    if not isinstance(table, Mapping):
        raise PolicyError("`lazy_import` must be a table")
    table = cast("Mapping[str, Any]", table)
    unknown_keys = set(table) - {"rings"}
    if unknown_keys:
        raise PolicyError(f"unknown key in `lazy_import`: {sorted(unknown_keys)}")
    if "rings" not in table:
        return ()
    rings = _string_list(table, "rings")
    if not rings:
        raise PolicyError("`lazy_import.rings` must name at least one ring; omit it to cover every ring")
    unknown = sorted(set(rings) - set(known))
    if unknown:
        raise PolicyError(f"unknown ring in `lazy_import.rings`: {unknown}; known: {sorted(known)}")
    return rings


def _name_collisions(raw: Mapping[str, Any]) -> NameCollisionPolicy | None:
    if "name_collisions" not in raw:
        return None
    table = raw["name_collisions"]
    if not isinstance(table, Mapping):
        raise PolicyError("`name_collisions` must be a table: [tool.arborescent.name_collisions]")
    table = cast("Mapping[str, Any]", table)
    unknown = set(table) - {"min_length", "words", "allow"}
    if unknown:
        raise PolicyError(f"unknown key in `name_collisions`: {sorted(unknown)}")
    min_length, words = table.get("min_length", NameCollisionPolicy.min_length), table.get("words", [])
    if not isinstance(min_length, int) or isinstance(min_length, bool) or min_length < 1:
        raise PolicyError("`name_collisions.min_length` must be a positive integer")
    if not isinstance(words, list) or not all(isinstance(word, str) and word for word in cast("list[object]", words)):
        raise PolicyError("`name_collisions.words` must be a list of non-empty strings")
    return NameCollisionPolicy(min_length, tuple(cast("list[str]", words)), _allowed_names(table))


def _allowed_names(table: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    entries = table.get("allow", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in cast("list[object]", entries)):
        raise PolicyError("`name_collisions.allow` must be an array of tables: [[tool.arborescent.name_collisions.allow]]")
    out: list[tuple[str, str]] = []
    for entry in cast("list[Mapping[str, Any]]", entries):
        name, reason = entry.get("name"), entry.get("reason")
        if set(entry) - {"name", "reason"} or not isinstance(name, str) or not name.strip():
            raise PolicyError("`name_collisions.allow` takes a `name` and a `reason`")
        if not isinstance(reason, str) or not reason.strip():
            raise PolicyError(f"`name_collisions.allow` {name!r} needs a written `reason`; an exemption without one is not allowed")
        out.append((name, reason.strip()))
    return tuple(out)


def _duplicate_logic(raw: Mapping[str, Any]) -> DuplicatePolicy:
    """Opt-in: absent means off; a present table is on unless it says ``enabled = false``."""
    if "duplicate_logic" not in raw:
        return DuplicatePolicy()
    table = raw["duplicate_logic"]
    if not isinstance(table, Mapping):
        raise PolicyError("`duplicate_logic` must be a table")
    table = cast("Mapping[str, Any]", table)
    unknown = set(table) - {
        "enabled", "min_statements", "reference_paths", "branch_skeletons", "min_branch_repeats", "near_misses",
        "min_near_statements", "branch_conditions",
    }
    if unknown:
        raise PolicyError(f"unknown key in `duplicate_logic`: {sorted(unknown)}")
    defaults = DuplicatePolicy()
    keys = ("min_statements", "min_branch_repeats", "min_near_statements")
    numbers = [table.get(key, getattr(defaults, key)) for key in keys]
    if not all(type(number) is int for number in numbers):
        raise PolicyError("`duplicate_logic.min_statements`, `min_branch_repeats` and `min_near_statements` must be integers")
    return DuplicatePolicy(
        _boolean_option(table, "enabled", True), numbers[0], _repository_paths(table, "reference_paths"),
        _boolean_option(table, "branch_skeletons", False), numbers[1], _boolean_option(table, "near_misses", False), numbers[2],
        _boolean_option(table, "branch_conditions", False),
    )


def _module_state(raw: Mapping[str, Any], known: Collection[str]) -> ModuleStatePolicy | None:
    """``[unguarded_module_state]`` (#232): absent means off. A typo in a ring or key is an error, not a silent no-op."""
    if "unguarded_module_state" not in raw:
        return None
    table = raw["unguarded_module_state"]
    if not isinstance(table, Mapping):
        raise PolicyError("`unguarded_module_state` must be a table")
    table = cast("Mapping[str, Any]", table)
    unknown_keys = set(table) - {"rings", "locks", "guard_decorators", "allow"}
    if unknown_keys:
        raise PolicyError(f"unknown key in `unguarded_module_state`: {sorted(unknown_keys)}")
    rings = _string_list(table, "rings")
    if "rings" in table and not rings:
        raise PolicyError("`unguarded_module_state.rings` must name at least one ring; omit it to cover every ring")
    unknown = sorted(set(rings) - set(known))
    if unknown:
        raise PolicyError(f"unknown ring in `unguarded_module_state.rings`: {unknown}; known: {sorted(known)}")
    return ModuleStatePolicy(rings, _string_list(table, "locks"), _string_list(table, "guard_decorators"), _state_allow(table))


def _state_allow(table: Mapping[str, Any]) -> tuple[StateAllow, ...]:
    entries = table.get("allow", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in cast("list[object]", entries)):
        raise PolicyError("`unguarded_module_state.allow` must be an array of tables: [[tool.arborescent.unguarded_module_state.allow]]")
    out: list[StateAllow] = []
    for entry in cast("list[Mapping[str, Any]]", entries):
        values = [entry.get(key) for key in ("module", "name", "reason")]
        if set(entry) != {"module", "name", "reason"} or not all(isinstance(v, str) and v.strip() for v in values):
            raise PolicyError("each `unguarded_module_state.allow` entry needs a `module`, a `name` and a written `reason`, and nothing else")
        module, name, reason = (str(v).strip() for v in values)
        out.append(StateAllow(module, name, reason))
    return tuple(out)
def _effects(raw: Mapping[str, Any]) -> EffectsPolicy:
    table = raw.get("effects", {})
    if not isinstance(table, Mapping):
        raise PolicyError("`effects` must be a table")
    table = cast("Mapping[str, Any]", table)
    unknown = set(table) - {"sanctioned", "rings"}
    if unknown:
        raise PolicyError(f"unknown key in `effects`: {sorted(unknown)}")
    rings = _string_list(table, "rings") if "rings" in table else DEFAULT_PROVIDER_RINGS
    if not rings:
        raise PolicyError("`effects.rings` must name at least one ring")
    return EffectsPolicy(_string_list(table, "sanctioned"), rings, "sanctioned" in table)


def _taint_seeds(raw: Mapping[str, Any]) -> tuple[str, ...]:
    if "taint_seeds" not in raw:
        return DEFAULT_TAINT_SEEDS
    categories = _string_list(raw, "taint_seeds")
    unknown = set(categories) - TAINT_SEED_CATEGORIES
    if unknown:
        raise PolicyError(f"unknown effect category in `taint_seeds`: {sorted(unknown)}")
    return categories


_SCOPED_ROOT_GLOBALS = frozenset({
    "python", "type_checkers", "disabled_tools", "output_dir", "baseline", "ratchet_files", "suggestion_threshold", "class_field_threshold",
    "class_method_threshold", "children",
    "scan_vendors",
    "child_policy_mode",
    "ruff", "practices", "exclude", "package_catalog", "package_parts", "package_pyproject",
    "modularity", "dev_tools", "dev_tools_forbid", "dev_tools_may_import", "taint_seeds", "coupling", "mixed_purity", "duplicate_logic",
    "package", "effects", "ratchet", "name_collisions", "ports",
})
_LEGACY_ARCHITECTURE_KEYS = frozenset({
    "sources", "source_roots", "rings", "classify", "ring", "preset", "git_hook", "io_modules", "groups",
    "module_forbid_imports", "importable_by", "owned_literal", "docs", "construct_only", "call_allowlist", "companion", "construction", "result_discard", "port_binding", "private_access", "effect_seam_bypassed", "entry_scripts", "dependencies", "forbid_everywhere", "forbid_circular_imports",
    "forbidden_modules", "tach_external_exclude", "require_arbor_annotations", "require_arbor_annotations_exclude",
    "effect_defaults",
})
_SCOPE_ARCHITECTURE_KEYS = _LEGACY_ARCHITECTURE_KEYS - {"sources"}
# Every key the policy root or a `[scopes.<name>]` table may hold. Any other is an error: a misspelt one would enforce less.
# `load_policy` expands `classify_from`, `vendor_roots` and `library_roots`.
_ROOT_TABLE_KEYS = _LEGACY_ARCHITECTURE_KEYS | _SCOPED_ROOT_GLOBALS | {
    "scopes", "lazy_import", "unguarded_module_state", "classify_from", "vendor_roots", "library_roots",
}
_SCOPE_TABLE_KEYS = _SCOPE_ARCHITECTURE_KEYS | {"sources", "source_roots", "public", "depends_on", "classify_from"}


def _scope_from_raw(name: object, raw_scope: object, raw: Mapping[str, Any]) -> tuple[ArchitectureScope, Policy]:
    """One entry of ``scopes``: validate its shape and build its policy from the root globals plus its own keys.

    The scope keeps only the `ArchitecturePolicy` part; the full parse is returned beside it because the root takes its
    whole-run settings (and the scopes' `customization_labels`) from it."""
    if not isinstance(name, str) or not name:
        raise PolicyError("scope names must be non-empty strings")
    if not isinstance(raw_scope, Mapping):
        raise PolicyError(f"scope {name!r} must be a table")
    _reject_unknown_keys(f"[scopes.{name}]", raw_scope, _SCOPE_TABLE_KEYS, elsewhere=_ROOT_TABLE_KEYS)
    missing = {"sources", "source_roots", "rings"} - raw_scope.keys()
    if missing:
        raise PolicyError(f"scope {name!r} requires {sorted(missing)}")
    public = _scope_strings(raw_scope, "public")
    depends_on = _scope_strings(raw_scope, "depends_on")
    child_raw = {
        key: value for key, value in raw.items() if key in _SCOPED_ROOT_GLOBALS and key != "children"
    }
    child_raw.update({key: value for key, value in raw_scope.items() if key in _SCOPE_ARCHITECTURE_KEYS})
    child_raw["sources"] = raw_scope["sources"]
    child_raw["source_roots"] = raw_scope["source_roots"]
    policy = policy_from_mapping(child_raw)
    for key, value in (("sources", raw_scope["sources"]), ("source_roots", raw_scope["source_roots"])):
        if not isinstance(value, list) or not all(isinstance(path, str) and path for path in value):
            raise PolicyError(f"scope {name!r} `{key}` must be a list of non-empty paths")
    return ArchitectureScope(name, architecture_of(policy), public, depends_on), policy


def _scoped_policy(raw: Mapping[str, Any]) -> Policy:
    legacy = _LEGACY_ARCHITECTURE_KEYS & raw.keys()
    if legacy:
        raise PolicyError(f"root-level architecture keys cannot be combined with `scopes`: {sorted(legacy)}")
    raw_scopes = raw.get("scopes")
    if not isinstance(raw_scopes, Mapping) or not raw_scopes:
        raise PolicyError("`scopes` must map non-empty scope names to tables")
    parsed = [_scope_from_raw(name, raw_scope, raw) for name, raw_scope in raw_scopes.items()]
    scopes = [scope for scope, _ in parsed]

    first = parsed[0][1]
    return replace(
        first,
        coupling=_coupling(raw),
        package_constraints=_package_constraints(raw),
        lazy_import_rings=_lazy_import_rings(raw, {ring.name for scope in scopes for ring in scope.policy.rings}),
        module_state=_module_state(raw, {ring.name for scope in scopes for ring in scope.policy.rings}),
        rings=(),
        classify=(),
        sources=tuple(path for scope in scopes for path in scope.policy.sources),
        source_roots=tuple(path for scope in scopes for path in scope.policy.source_roots),
        module_forbid_imports=(),
        entry_scripts=tuple(script for scope in scopes for script in scope.policy.entry_scripts),
        dependencies={},
        forbid_everywhere=(),
        forbidden_modules=(),
        tach_external_exclude=(),
        require_arbor_annotations=False,
        require_arbor_annotations_exclude=(),
        customization_labels=tuple(sorted({
            label for _, full in parsed for label in full.customization_labels
        })),
        children=_child_arbors(raw),
        scan_vendors=_boolean_option(raw, "scan_vendors", False),
        child_policy_mode=_child_policy_mode(raw),
        scopes=tuple(scopes),
    )


def _scope_strings(raw: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise PolicyError(f"scope `{key}` must be a list of non-empty strings")
    if len(value) != len(set(value)):
        raise PolicyError(f"scope `{key}` must not contain duplicates")
    return tuple(cast("list[str]", value))


def _child_arbors(raw: Mapping[str, Any]) -> tuple[ChildArbor, ...]:
    value = raw.get("children", [])
    if not isinstance(value, list) or not all(isinstance(path, str) and path for path in value):
        raise PolicyError("`children` must be a list of non-empty relative package paths")
    return tuple(ChildArbor(path) for path in value)


def _child_policy_mode(raw: Mapping[str, Any]) -> str:
    value = raw.get("child_policy_mode", "certify")
    if not isinstance(value, str) or value not in {"certify", "parent"}:
        raise PolicyError("`child_policy_mode` must be 'certify' or 'parent'")
    return value


def _core_policy(raw: Mapping[str, Any]) -> tuple[Policy, Mapping[str, Mapping[str, Any]]]:
    groups_value = raw.get("groups", {})
    if not isinstance(groups_value, Mapping):
        raise PolicyError("`groups` must map names to lists of packages")
    groups = cast(Mapping[str, Sequence[str]], groups_value)

    def expand(items: Sequence[str]) -> frozenset[str]:
        out: set[str] = set()
        for item in items:
            if item.startswith("@"):
                if item[1:] not in groups:
                    raise PolicyError(f"unknown group {item!r}")
                out.update(groups[item[1:]])
            else:
                out.add(item)
        return frozenset(out)

    names = list(raw.get("rings", []))  # distinct and non-empty: checked by Policy
    ring_tables = _ring_tables(raw, names)
    ring_rules = [_ring_from_mapping(name, ring_tables.get(name, {}), expand) for name in names]
    rings = tuple(ring_rules)
    classify = tuple((str(k), str(v)) for k, v in raw.get("classify", {}).items())
    # The ring invariants (onion rule, classify targets) are checked by Policy itself, before the options below.
    return Policy(rings=rings, classify=classify), ring_tables


# Every key `_ring_from_mapping` and its helpers read. Any other is an error: a misspelt `traits` would enforce less.
_RING_KEYS = ("may_import", "external", "traits", "max_reexport_ratio")

# What `traits` replaced (#222). They still fail by name, with the line to write instead (`_reject_removed_keys`).
_REMOVED_FLAG_KEYS = {"require_abstract": REQUIRE_ABSTRACT, "require_typed_ports": REQUIRE_TYPED_PORTS, "os_branching": PERMITS_OS_BRANCHING}
_REMOVED_RING_KEYS = ("forbid", "forbid_at_import", *_REMOVED_FLAG_KEYS)


def _reject_removed_keys(raw: Mapping[str, Any]) -> None:
    """One error naming every removed key of the flat policy and of each scope, with the ``traits`` line that means the same."""
    lines = _removed_in(raw, "")
    scopes: object = raw.get("scopes")
    if isinstance(scopes, Mapping):
        for name, scope in cast("Mapping[object, object]", scopes).items():
            if isinstance(scope, Mapping):
                lines += _removed_in(cast("Mapping[str, Any]", scope), f"scopes.{name}.")
    if lines:
        heading = "ring `traits` replaced these keys; make these changes (docs/configuration.md, 'Traits'):"
        raise PolicyError("\n  ".join([heading, *lines]))


def _removed_in(raw: Mapping[str, Any], prefix: str) -> list[str]:
    """The changes one table of architecture settings (the root or a scope) needs."""
    value: object = raw.get("ring", {})
    tables = cast("Mapping[object, object]", value) if isinstance(value, Mapping) else {}
    has_middle = "middle_forbid" in list(raw)  # not `in raw`: a removed key is not one a reader asks for
    if not has_middle and not any(
        isinstance(table, Mapping) and any(key in _REMOVED_RING_KEYS for key in cast("Mapping[object, object]", table))
        for table in tables.values()
    ):
        return []
    declared: object = raw.get("rings", [])
    rings = [str(name) for name in cast("list[object]", declared)] if isinstance(declared, list) else []
    groups_value: object = raw.get("groups", {})
    groups = cast("Mapping[str, object]", groups_value) if isinstance(groups_value, Mapping) else {}
    out = [f"delete `middle_forbid` from {f'[{prefix[:-1]}]' if prefix else 'the policy root'}"] if has_middle else []
    for name in dict.fromkeys([*rings, *(str(key) for key in tables)]):
        found: object = tables.get(name, {})
        table = cast("Mapping[str, Any]", found) if isinstance(found, Mapping) else {}
        removed = [key for key in _REMOVED_RING_KEYS if key in table]
        # `middle_forbid` was the effect default of every ring but the innermost and outermost that wrote no `forbid`.
        inherits = has_middle and name in rings[1:-1] and "forbid" not in table and not _has_effect_trait(table)
        if not removed and not inherits:
            continue
        sources = {key: table[key] for key in removed}
        if inherits:
            sources["forbid"] = raw.get("middle_forbid")
        traits, unconverted = _replacement_traits(table.get("traits", []), sources, groups)
        change = f"remove {', '.join(f'`{key}`' for key in removed)} and set" if removed else "add"
        listed = ", ".join(f'"{trait}"' for trait in traits)
        note = f"  # by hand, no trait for: {', '.join(unconverted)}" if unconverted else ""
        out.append(f"[{prefix}ring.{name}] {change}: traits = [{listed}]{note}")
    return out


def _has_effect_trait(table: Mapping[str, Any]) -> bool:
    value: object = table.get("traits", [])
    return isinstance(value, list) and any(isinstance(item, str) and item in EFFECT_TRAITS for item in cast("list[object]", value))


def _replacement_traits(existing: object, sources: Mapping[str, object], groups: Mapping[str, object]) -> tuple[list[str], list[str]]:
    """The ``traits`` list that means what a ring's removed keys (``sources``) meant, and the entries no trait stands for."""
    unconverted: list[str] = []
    traits = [str(item) for item in cast("list[object]", existing)] if isinstance(existing, list) else []
    if "forbid" in sources:
        names = _category_traits("forbid", sources["forbid"], groups, unconverted)
        traits += names or ([] if unconverted else [PERMITS_EFFECTS])  # an empty list allowed every effect
    if "forbid_at_import" in sources:
        traits += [f"{trait}-at-import" for trait in _category_traits("forbid_at_import", sources["forbid_at_import"], groups, unconverted)]
    traits += [trait for key, trait in _REMOVED_FLAG_KEYS.items() if sources.get(key)]
    if any(trait in EFFECT_TRAITS and trait != PERMITS_EFFECTS for trait in traits):
        traits = [trait for trait in traits if trait != PERMITS_EFFECTS]
    return list(dict.fromkeys(traits)), unconverted


def _category_traits(key: str, value: object, groups: Mapping[str, object], unconverted: list[str]) -> list[str]:
    """A removed category list as single-category traits, ``@group`` references written out in the group's own order."""
    if not isinstance(value, list):
        unconverted.append(f"`{key}` (not a list)")
        return []
    out: list[str] = []
    for item in cast("list[object]", value):
        group: object = groups.get(item[1:]) if isinstance(item, str) and item.startswith("@") else None
        for member in cast("list[object]", group) if isinstance(group, list) else [item]:
            if isinstance(member, str) and member in CATEGORY_TRAITS:
                out.append(CATEGORY_TRAITS[member])
            else:
                unconverted.append(repr(member))
    return out


def _ring_traits(table: Mapping[str, Any], ring: str) -> frozenset[str]:
    """A ring's ``traits``: built-in names only (no ``@group``), and ``permits-effects`` alone among the call-time effect traits."""
    value: object = table.get("traits", [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in cast("list[object]", value)):
        raise PolicyError(f"`traits` in [ring.{ring}] must be a list of non-empty trait names")
    names = cast("list[str]", value)
    for name in names:
        if name.startswith("@"):
            raise PolicyError(f"`traits` in [ring.{ring}] holds {name!r}: traits are built in and a group cannot define one; list the trait names")
        if name not in TRAITS:
            raise PolicyError(f"unknown trait in [ring.{ring}].traits: {name!r}{_closest_trait(name)}; see docs/configuration.md, 'Traits'")
    traits = frozenset(names)
    if PERMITS_EFFECTS in traits and (others := sorted((traits & EFFECT_TRAITS.keys()) - {PERMITS_EFFECTS})):
        raise PolicyError(f"[ring.{ring}].traits: `{PERMITS_EFFECTS}` allows every effect, so it cannot be combined with {', '.join(others)}")
    return traits


def _closest_trait(name: str) -> str:
    if name in CATEGORY_TRAITS:  # a category written where its trait belongs
        return f" (did you mean {CATEGORY_TRAITS[name]!r}?)"
    spelled = name.lower().replace("_", "-")
    distance, closest = min((_edit_distance(spelled, trait), trait) for trait in TRAITS)
    return f" (did you mean {closest!r}?)" if distance <= 2 else ""


def _ring_tables(raw: Mapping[str, Any], names: Sequence[str]) -> Mapping[str, Mapping[str, Any]]:
    """The ``[ring.<name>]`` tables, checked for shape: each names a declared ring, is a table and holds only ring keys."""
    value: object = raw.get("ring", {})
    if not isinstance(value, Mapping):
        raise PolicyError("`ring` must hold one table per ring: [ring.<name>]")
    tables = cast("Mapping[str, object]", value)
    for unknown in sorted(set(tables) - set(names), key=repr):  # sorted: the error must not depend on PYTHONHASHSEED
        raise PolicyError(f"[ring.{unknown}] is not in `rings`")
    for name, table in tables.items():
        if not isinstance(table, Mapping):
            raise PolicyError(f"[ring.{name}] must be a table")
        _reject_unknown_ring_keys(name, cast("Mapping[object, object]", table))
    return cast("Mapping[str, Mapping[str, Any]]", tables)


def _reject_unknown_ring_keys(name: str, table: Mapping[object, object]) -> None:
    _reject_unknown_keys(f"[ring.{name}]", table, _RING_KEYS)


def _reject_unknown_keys(where: str, table: Collection[object], known: Collection[str], elsewhere: Collection[str] = ()) -> None:
    """Refuse every key of ``table`` outside ``known``. One that is in ``elsewhere`` is a root setting written in a scope."""
    unknown = sorted((key for key in table if key not in known), key=repr)
    if not unknown:
        return
    described = ", ".join(
        f"{key!r}{' (a root setting: set it outside `scopes`)' if key in elsewhere else _closest_key(str(key), known)}"
        for key in unknown
    )
    listed = known if isinstance(known, tuple) else sorted(known)
    raise PolicyError(f"unknown key in {where}: {described}; known keys: {', '.join(listed)}")


def _closest_key(key: str, known: Collection[str]) -> str:
    """A "did you mean" for a near miss: at most two characters, or a third of the known key, may differ."""
    spelled = key.lower().replace("-", "_")
    distance, closest = min((_edit_distance(spelled, candidate), candidate) for candidate in known)
    return f" (did you mean {closest!r}?)" if distance <= max(2, len(closest) // 3) else ""


def _edit_distance(left: str, right: str) -> int:
    """Levenshtein distance; `difflib` is not among this ring's allowed imports."""
    row = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        previous, row[0] = row[0], i
        for j, b in enumerate(right, 1):
            previous, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, previous + (a != b))
    return row[-1]


def _tool_options(raw: Mapping[str, Any]) -> tuple[str, str, object, list[str], tuple[str, ...], int]:
    preset_name = raw.get("preset", DEFAULT_PRESET)
    if not isinstance(preset_name, str) or preset_name not in PRESETS:
        raise PolicyError(f"preset {preset_name!r} is unknown; choose one of {sorted(PRESETS)}")
    python = str(raw.get("python", "3.11"))  # an unquoted TOML 3.12 is a float; str() reads it back (3.10 -> "3.1": unsupported)
    checkers: object = raw.get("type_checkers", ["ty"])
    if not isinstance(checkers, list) or not checkers or not all(isinstance(c, str) and c for c in cast("list[object]", checkers)):
        raise PolicyError("`type_checkers` must be a non-empty list of type checker names")
    disabled_tools = _disabled_tools(raw)
    io_modules: object = raw["io_modules"] if "io_modules" in raw else sorted(IO_MODULES)
    if not isinstance(io_modules, list) or not all(isinstance(m, str) and m for m in cast("list[object]", io_modules)):
        raise PolicyError("`io_modules` must be a list of non-empty module names")
    suggestion_threshold = _suggestion_threshold(raw)
    return preset_name, python, checkers, cast("list[str]", io_modules), disabled_tools, suggestion_threshold


def _validate_effect_categories(categories: Collection[str], label: str) -> None:
    unknown = set(categories) - EFFECT_CATEGORIES
    if unknown:
        raise PolicyError(f"unknown effect category in {label}: {sorted(unknown)}")


def _preset_overrides(preset: Preset, raw: Mapping[str, Any]) -> Preset:
    """The preset, with ``git_hook`` replaced when the policy sets it explicitly, so it can be chosen independently of the
    preset name."""
    if "git_hook" not in raw:
        return preset
    return replace(preset, git_hook=_boolean_option(raw, "git_hook", preset.git_hook))


def _boolean_option(raw: Mapping[str, Any], key: str, default: bool) -> bool:
    value = raw.get(key, default)
    if not isinstance(value, bool):
        raise PolicyError(f"`{key}` must be a boolean")
    return value


def _string_list(raw: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in cast("list[object]", value)):
        raise PolicyError(f"`{key}` must be a list of non-empty strings")
    return tuple(cast("list[str]", value))


def _effect_defaults(raw: Mapping[str, Any]) -> str:
    value = raw.get("effect_defaults", "injection")
    if value not in ("injection", "typed", "count"):
        raise PolicyError("`effect_defaults` must be \"injection\", \"typed\" or \"count\"")
    return str(value)


def _effect_list(raw: Mapping[str, Any], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    if key not in raw:
        return default
    categories = _string_list(raw, key)
    _validate_effect_categories(categories, f"`{key}`")
    return categories


def _repository_paths(raw: Mapping[str, Any], key: str) -> tuple[str, ...]:
    """``key`` entries as canonical repository-relative paths: `./tools/` becomes `tools`; `.`, `..` and absolute paths are refused."""
    out: list[str] = []
    for entry in _string_list(raw, key):
        parts = [part for part in entry.replace("\\", "/").split("/") if part not in ("", ".")]
        if ".." in parts or not parts or entry.startswith(("/", "\\")) or (len(entry) > 1 and entry[1] == ":"):
            raise PolicyError(f"`{key}` entry {entry!r} must be a folder or file below the repository root (no `.`, `..` or absolute path)")
        out.append("/".join(parts))
    return tuple(out)


def _importable_by(raw: Mapping[str, Any]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    table = raw.get("importable_by", {})
    if not isinstance(table, Mapping) or any(
        not isinstance(pattern, str) or not pattern or not isinstance(importers, list) or not importers
        or not all(isinstance(glob, str) and glob for glob in importers)
        for pattern, importers in table.items()
    ):
        raise PolicyError("`importable_by` must map module globs to non-empty lists of importer module globs")
    checked = cast("Mapping[str, list[str]]", table)
    return tuple((pattern, tuple(importers)) for pattern, importers in checked.items())


def _docs(raw: Mapping[str, Any]) -> DocsPolicy:
    table = raw.get("docs", {})
    if not isinstance(table, Mapping):
        raise PolicyError("`docs` must be a table: [tool.arborescent.docs]")
    unknown = set(table) - {"module_docstring", "module_names_ring", "exclude"}
    if unknown:
        raise PolicyError(f"unknown `[tool.arborescent.docs]` setting(s): {sorted(unknown)}")
    try:
        return DocsPolicy(
            _boolean_option(table, "module_docstring", False), _boolean_option(table, "module_names_ring", False), _string_list(table, "exclude"),
        )
    except PolicyError as exc:
        raise PolicyError(f"[tool.arborescent.docs]: {exc}") from exc


def _owned_literals(raw: Mapping[str, Any]) -> tuple[OwnedLiteral, ...]:
    entries = raw.get("owned_literal", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in entries):
        raise PolicyError("`owned_literal` must be an array of tables: [[tool.arborescent.owned_literal]]")
    return tuple(_owned_literal(cast("Mapping[str, Any]", entry)) for entry in entries)


def _owned_literal(entry: Mapping[str, Any]) -> OwnedLiteral:
    literal, reason = entry.get("literal"), entry.get("reason", "")
    names = {key: entry.get(key, []) for key in ("modules", "rings")}
    if not isinstance(literal, str) or not _LITERAL_NAME.fullmatch(literal):
        raise PolicyError("`owned_literal` needs a `literal` that is identifier-like (letters, digits, `_`, `.`, `-`; at most 80)")
    if not isinstance(reason, str) or any(
        not isinstance(value, list) or not all(isinstance(item, str) and item for item in value) for value in names.values()
    ):
        raise PolicyError(f"`owned_literal` {literal!r}: `modules` and `rings` are lists of non-empty strings, `reason` a string")
    if not names["modules"] and not names["rings"]:
        raise PolicyError(f"`owned_literal` {literal!r} needs `modules` or `rings`, or it restricts nothing")
    return OwnedLiteral(literal, tuple(names["modules"]), tuple(names["rings"]), reason)


def _construct_only(raw: Mapping[str, Any]) -> tuple[ConstructionSite, ...]:
    entries = raw.get("construct_only", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in entries):
        raise PolicyError("`construct_only` must be an array of tables: [[tool.arborescent.construct_only]]")
    sites: list[ConstructionSite] = []
    for entry in cast("list[Mapping[str, Any]]", entries):
        target, reason = entry.get("target"), entry.get("reason", "")
        names = {key: entry.get(key, []) for key in ("modules", "rings")}
        if not isinstance(target, str) or not _DOTTED_NAME.fullmatch(target):
            raise PolicyError("`construct_only` needs a `target` that is the dotted name of a class or factory, e.g. \"app.queries.UnfilteredQueries\"")
        if not isinstance(reason, str) or any(
            not isinstance(value, list) or not all(isinstance(item, str) and item for item in value) for value in names.values()
        ):
            raise PolicyError(f"`construct_only` {target!r}: `modules` and `rings` are lists of non-empty strings, `reason` a string")
        if not names["modules"] and not names["rings"]:
            raise PolicyError(f"`construct_only` {target!r} needs `modules` or `rings`, or it restricts nothing")
        sites.append(ConstructionSite(target, tuple(names["modules"]), tuple(names["rings"]), reason))
    return tuple(sites)


def _call_allowlist(raw: Mapping[str, Any]) -> tuple[CallAllowance, ...]:
    entries = raw.get("call_allowlist", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in cast("list[object]", entries)):
        raise PolicyError("`call_allowlist` must be an array of tables: [[tool.arborescent.call_allowlist]]")
    return tuple(_call_allowance(entry) for entry in cast("list[Mapping[str, Any]]", entries))


def _call_allowance(entry: Mapping[str, Any]) -> CallAllowance:
    unknown = set(entry) - {"calls", "and_calls", "modules", "rings", "reason"}
    if unknown:  # a mistyped `and_calls` would otherwise turn an idiom into a ban on each call alone
        raise PolicyError(f"unknown key in `call_allowlist`: {sorted(unknown)}")
    calls = _call_targets(entry, "calls")
    and_calls = _call_targets(entry, "and_calls") if "and_calls" in entry else ()
    reason = entry.get("reason", "")
    names = {key: entry.get(key, []) for key in ("modules", "rings")}
    if not isinstance(reason, str) or any(
        not isinstance(value, list) or not all(isinstance(item, str) and item for item in cast("list[object]", value))
        for value in names.values()
    ):
        raise PolicyError(f"`call_allowlist` {list(calls)}: `modules` and `rings` are lists of non-empty strings, `reason` a string")
    if not names["modules"] and not names["rings"]:
        raise PolicyError(f"`call_allowlist` {list(calls)} needs `modules` or `rings`, or it sanctions nobody")
    return CallAllowance(calls, and_calls, tuple(names["modules"]), tuple(names["rings"]), reason)


def _call_targets(entry: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = entry.get(key)
    if not isinstance(value, list) or not value or not all(
        isinstance(item, str) and _CALL_PATTERN.fullmatch(item) for item in cast("list[object]", value)
    ):
        raise PolicyError(f"`call_allowlist` needs `{key}`: a non-empty list of dotted call targets, such as os.replace or subprocess.*")
    return tuple(cast("list[str]", value))


def _companion(raw: Mapping[str, Any]) -> tuple[CompanionCall, ...]:
    entries = raw.get("companion", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in cast("list[object]", entries)):
        raise PolicyError("`companion` must be an array of tables: [[tool.arborescent.companion]]")
    return tuple(_companion_call(entry) for entry in cast("list[Mapping[str, Any]]", entries))


def _companion_call(entry: Mapping[str, Any]) -> CompanionCall:
    unknown = set(entry) - {"when_calls", "must_also_call", "modules", "rings", "reason"}
    if unknown:
        raise PolicyError(f"unknown key in `companion`: {sorted(unknown)}")
    when, must = _companion_targets(entry, "when_calls"), _companion_targets(entry, "must_also_call")
    reason = entry.get("reason", "")
    names = {key: entry.get(key, []) for key in ("modules", "rings")}
    if not isinstance(reason, str) or any(
        not isinstance(value, list) or not all(isinstance(item, str) and item for item in cast("list[object]", value))
        for value in names.values()
    ):
        raise PolicyError(f"`companion` {list(when)}: `modules` and `rings` are lists of non-empty strings, `reason` a string")
    return CompanionCall(when, must, tuple(names["modules"]), tuple(names["rings"]), reason)


def _companion_targets(entry: Mapping[str, Any], key: str) -> tuple[str, ...]:
    value = entry.get(key)
    items: list[object] = cast("list[object]", value) if isinstance(value, list) else [value]
    names = [item for item in items if isinstance(item, str) and (_CALL_PATTERN.fullmatch(item) or _METHOD_PATTERN.fullmatch(item))]
    if not names or len(names) != len(items):
        raise PolicyError(f"`companion` needs `{key}`: a dotted call target or `*.method`, or a non-empty list of them")
    return tuple(names)


_CONSTRUCTION_LISTS = ("forbid_kwargs", "require_kwargs", "only_from")


def _construction(raw: Mapping[str, Any]) -> tuple[ConstructionSite, ...]:
    entries = raw.get("construction", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in cast("list[object]", entries)):
        raise PolicyError("`construction` must be an array of tables: [[tool.arborescent.construction]]")
    return tuple(_construction_entry(entry) for entry in cast("list[Mapping[str, Any]]", entries))


def _construction_entry(entry: Mapping[str, Any]) -> ConstructionSite:
    target, reason = entry.get("type"), entry.get("reason", "")
    if not isinstance(target, str) or not _DOTTED_NAME.fullmatch(target):
        raise PolicyError("`construction` needs a `type` that is the dotted name of a class, e.g. \"app.models.Progress\"")
    unknown = set(entry) - {"type", "reason", *_CONSTRUCTION_LISTS}
    if unknown or not isinstance(reason, str):
        raise PolicyError(f"`construction` {target!r} takes {list(_CONSTRUCTION_LISTS)} and a string `reason`; unknown: {sorted(unknown)}")
    forbid, require, only_from = (_construction_names(entry, target, key) for key in _CONSTRUCTION_LISTS)
    if not (forbid or require or only_from):
        raise PolicyError(f"`construction` {target!r} needs one of {list(_CONSTRUCTION_LISTS)}, or it restricts nothing")
    if set(forbid) & set(require):
        raise PolicyError(f"`construction` {target!r} both forbids and requires {sorted(set(forbid) & set(require))}")
    return ConstructionSite(target, only_from, reason=reason, forbid_kwargs=forbid, require_kwargs=require)


def _construction_names(entry: Mapping[str, Any], target: str, key: str) -> tuple[str, ...]:
    """One list of an entry: absent is empty, but a written list must say something (``only_from = []`` would read as nobody)."""
    if key not in entry:
        return ()
    value: object = entry[key]
    names = cast("list[object]", value) if isinstance(value, list) else []
    valid = [n for n in names if isinstance(n, str) and (n.strip() != "" if key == "only_from" else n.isidentifier())]
    if not names or len(valid) != len(names):
        kind = "module globs" if key == "only_from" else "parameter names"
        raise PolicyError(f"`construction` {target!r}: `{key}` is a non-empty list of {kind}")
    return tuple(valid)


def _port_bindings(raw: Mapping[str, Any]) -> tuple[PortBinding, ...]:
    entries = raw.get("port_binding", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in cast("list[object]", entries)):
        raise PolicyError("`port_binding` must be an array of tables: [[tool.arborescent.port_binding]]")
    bindings = tuple(_port_binding(entry) for entry in cast("list[Mapping[str, Any]]", entries))
    if len({item.port for item in bindings}) != len(bindings):
        raise PolicyError("`port_binding` must not list a port twice")
    return bindings


def _port_binding(entry: Mapping[str, Any]) -> PortBinding:
    unknown = set(entry) - {"port", "max", "exclude", "reason", "shadow", "shadow_allow"}
    if unknown:
        raise PolicyError(f"unknown key in `port_binding`: {sorted(unknown)}")
    port, limit, reason = entry.get("port"), entry.get("max", 1), entry.get("reason", "")
    exclude = entry.get("exclude", [])
    if not isinstance(port, str) or not _DOTTED_NAME.fullmatch(port):
        raise PolicyError("`port_binding` needs a `port` that is the dotted name of a Protocol or abstract class, e.g. \"app.ports.Clock\"")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise PolicyError(f"`port_binding` {port!r}: `max` must be a positive integer")
    if not isinstance(reason, str) or not isinstance(exclude, list) or not all(
        isinstance(item, str) and item for item in cast("list[object]", exclude)
    ):
        raise PolicyError(f"`port_binding` {port!r}: `exclude` is a list of non-empty strings, `reason` a string")
    return PortBinding(port, limit, tuple(cast("list[str]", exclude)), reason, *_port_shadow(entry, port, limit))


def _port_shadow(entry: Mapping[str, Any], port: str, limit: int) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """``shadow`` and ``shadow_allow`` of one ``port_binding`` entry (#219)."""
    values: list[tuple[str, ...]] = []
    for key in ("shadow", "shadow_allow"):
        value = entry.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in cast("list[object]", value)):
            raise PolicyError(f"`port_binding` {port!r}: `{key}` is a list of non-empty strings")
        values.append(tuple(cast("list[str]", value)))
    shadow, allow = values
    # module state and test patches are not a resource an adapter owns
    owned = EFFECT_CATEGORIES - {"cache", "global", "patch", "registry", "state"}
    if unknown := sorted(set(shadow) - owned):
        raise PolicyError(f"`port_binding` {port!r}: unknown category in `shadow`: {unknown}; known: {sorted(owned)}")
    if shadow and limit != 1:
        raise PolicyError(f"`port_binding` {port!r}: `shadow` needs a single implementation, so `max` must be 1")
    if allow and not shadow:
        raise PolicyError(f"`port_binding` {port!r}: `shadow_allow` does nothing without `shadow`")
    return shadow, allow


def _ports(raw: Mapping[str, Any]) -> PortDiscovery | None:
    if "ports" not in raw:
        return None
    table = raw["ports"]
    if not isinstance(table, Mapping):
        raise PolicyError("`ports` must be a table: [tool.arborescent.ports]")
    table = cast("Mapping[str, Any]", table)
    if unknown := set(table) - {"list", "allow", "rust"}:
        raise PolicyError(f"unknown key in `ports`: {sorted(unknown)}")
    path = table.get("list")
    if path is not None and (not _inside_repository(path) or path.endswith(("/", "\\"))):
        raise PolicyError("`ports.list` must be a file path inside the repository, e.g. \"docs/ports.md\"")
    rust = table.get("rust", [])
    if not isinstance(rust, list) or not all(_inside_repository(each) for each in cast("list[object]", rust)):
        raise PolicyError("`ports.rust` must be a list of folders inside the repository that hold a Cargo.toml, e.g. [\".\"]")
    folders = tuple(dict.fromkeys(each.replace("\\", "/") for each in cast("list[str]", rust)))
    return PortDiscovery(path, _port_allowances(table), folders)


def _inside_repository(path: object) -> bool:
    return (
        isinstance(path, str) and bool(path.strip()) and "\0" not in path and not path.startswith(("/", "\\")) and ":" not in path
        and ".." not in path.replace("\\", "/").split("/")
    )


def _port_allowances(table: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    entries = table.get("allow", [])
    if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in cast("list[object]", entries)):
        raise PolicyError("`ports.allow` must be an array of tables: [[tool.arborescent.ports.allow]]")
    out: list[tuple[str, str]] = []
    for entry in cast("list[Mapping[str, Any]]", entries):
        port, reason = entry.get("port"), entry.get("reason")
        if set(entry) - {"port", "reason"} or not isinstance(port, str) or not (_DOTTED_NAME.fullmatch(port) or _RUST_PATH.fullmatch(port)):
            raise PolicyError("`ports.allow` takes a `port` (the dotted name of a Protocol or abstract class, or a Rust trait path) and a `reason`")
        if not isinstance(reason, str) or not reason.strip():
            raise PolicyError(f"`ports.allow` {port!r} needs a written `reason`; an exemption without one is not allowed")
        out.append((port, " ".join(reason.split())))
    if len({port for port, _ in out}) != len(out):
        raise PolicyError("`ports.allow` must not list a port twice")
    return tuple(out)


def _result_discard(raw: Mapping[str, Any]) -> ResultDiscard | None:
    if "result_discard" not in raw:
        return None
    if not isinstance(raw["result_discard"], Mapping):
        raise PolicyError("`result_discard` must be a table: [tool.arborescent.result_discard]")
    entry = cast("Mapping[str, Any]", raw["result_discard"])
    unknown = set(entry) - {"functions", "rings", "convention"}
    convention = entry.get("convention", True)
    lists = {key: entry.get(key, []) for key in ("functions", "rings")}
    if unknown or not isinstance(convention, bool) or any(
        not isinstance(value, list) or not all(isinstance(item, str) and item for item in cast("list[Any]", value))
        for value in lists.values()
    ):
        raise PolicyError("`result_discard` takes `functions` and `rings` (lists of non-empty strings) and `convention` (a boolean)")
    return ResultDiscard(tuple(cast("list[str]", lists["functions"])), tuple(cast("list[str]", lists["rings"])), convention)


def _seam_bypass(raw: Mapping[str, Any]) -> SeamBypass | None:
    if "effect_seam_bypassed" not in raw:
        return None
    value: object = raw["effect_seam_bypassed"]
    if not isinstance(value, Mapping) or set(cast("Mapping[str, Any]", value)) - {"rings", "parameters", "annotations"}:
        raise PolicyError("`effect_seam_bypassed` must be a table with only `rings`, `parameters` and `annotations`")
    entry = cast("Mapping[str, Any]", value)
    rings: object = entry.get("rings", [])
    if not isinstance(rings, list) or not all(isinstance(item, str) and item for item in cast("list[object]", rings)):
        raise PolicyError("`effect_seam_bypassed.rings` must be a list of non-empty ring names")
    default = SeamBypass()
    return SeamBypass(
        _seam_table(entry, "parameters", default.parameters), _seam_table(entry, "annotations", default.annotations),
        tuple(cast("list[str]", rings)),
    )


def _seam_table(entry: Mapping[str, Any], key: str, default: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    """``name = "category"`` pairs; a table that is given replaces the default one."""
    if key not in entry:
        return default
    value: object = entry[key]
    if not isinstance(value, Mapping) or not all(
        isinstance(name, str) and name and isinstance(category, str) and category in INJECTABLE_EFFECTS
        for name, category in cast("Mapping[object, object]", value).items()
    ):
        raise PolicyError(f"`effect_seam_bypassed.{key}` must map names to one of {sorted(INJECTABLE_EFFECTS)}")
    return tuple(sorted(cast("Mapping[str, str]", value).items()))


def _private_access(raw: Mapping[str, Any]) -> PrivateAccess | None:
    if "private_access" not in raw:
        return None
    if not isinstance(raw["private_access"], Mapping):
        raise PolicyError("`private_access` must be a table: [tool.arborescent.private_access]")
    entry = cast("Mapping[str, Any]", raw["private_access"])
    if set(entry) - {"rings", "exempt", "allow"} or any(
        not isinstance(value, list) or not all(isinstance(item, str) and item for item in cast("list[Any]", value))
        for value in entry.values()
    ):
        raise PolicyError("`private_access` takes `rings`, `exempt` and `allow`, each a list of non-empty strings")
    return PrivateAccess(**{key: tuple(cast("list[str]", value)) for key, value in entry.items()})


def _module_forbids(raw: Mapping[str, Any]) -> Mapping[str, list[str]]:
    raw_module_forbids = raw.get("module_forbid_imports", {})
    if not isinstance(raw_module_forbids, Mapping) or any(
        not isinstance(pattern, str) or not pattern or not isinstance(targets, list)
        or not all(isinstance(target, str) and target for target in targets)
        for pattern, targets in raw_module_forbids.items()
    ):
        raise PolicyError("`module_forbid_imports` must map module globs to lists of internal module names")
    return cast("Mapping[str, list[str]]", raw_module_forbids)


def _customization_labels(
    raw: Mapping[str, Any], ring_tables: Mapping[str, Mapping[str, Any]], suggestion_threshold: int,
    ruff_overrides: Mapping[str, Any], raw_module_forbids: Mapping[str, list[str]],
) -> tuple[str, ...]:
    customizations: list[str] = []
    if ruff_overrides:
        customizations.append("ruff")
    if any(_has_effect_trait(table) for table in ring_tables.values()):
        customizations.append("effect traits")
    classes_changed = any(raw.get(key, 20) != 20 for key in ("class_field_threshold", "class_method_threshold"))
    if suggestion_threshold != 300 or classes_changed or any(key.startswith("max-") for key in ruff_overrides):
        customizations.append("thresholds")
    if raw.get("preset", DEFAULT_PRESET) != DEFAULT_PRESET:
        customizations.append("preset")
    if "git_hook" in raw:
        customizations.append("git hook")
    if "exclude" in raw and raw.get("exclude"):
        customizations.append("exclude")
    if raw_module_forbids:
        customizations.append("module import restrictions")
    customizations.extend(_flag_labels(raw))
    return tuple(customizations)


def _flag_labels(raw: Mapping[str, Any]) -> list[str]:
    """Customization labels driven by a single boolean (or boolean-like) top-level key each."""
    labels: list[str] = []
    if raw.get("children") or raw.get("child_policy_mode", "certify") != "certify":
        labels.append("nested arbors")
    if raw.get("scan_vendors", False):
        labels.append("vendor scanning")
    if not raw.get("forbid_circular_imports", True):
        labels.append("circular imports")
    if raw.get("require_arbor_annotations", False):
        labels.append("annotations required")
    return labels


def _disabled_tools(raw: Mapping[str, Any]) -> tuple[str, ...]:
    value = raw.get("disabled_tools", [])
    if not isinstance(value, list) or not all(isinstance(tool, str) and tool for tool in cast("list[object]", value)):
        raise PolicyError("`disabled_tools` must be a list of non-empty tool names")
    return tuple(cast("list[str]", value))


def _ruff_overrides(raw: object) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise PolicyError("`ruff` must be a table of generated Ruff overrides")
    allowed = {"extend-select", "ignore", "per-file-ignores", "max-complexity", "max-args", "max-branches", "max-returns", "max-statements"}
    unknown = set(raw) - allowed
    if unknown:
        raise PolicyError(f"unknown `[tool.arborescent.ruff]` setting(s): {sorted(unknown)}")
    for key in ("extend-select", "ignore"):
        value = raw.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise PolicyError(f"`{key}` in `[tool.arborescent.ruff]` must be a list of non-empty rule names")
    per_file = raw.get("per-file-ignores", {})
    if not isinstance(per_file, Mapping) or any(
        not isinstance(pattern, str) or not pattern or not isinstance(codes, list)
        or not all(isinstance(code, str) and code for code in codes)
        for pattern, codes in per_file.items()
    ):
        raise PolicyError("`per-file-ignores` in `[tool.arborescent.ruff]` must map file globs to rule lists")
    for key in ("max-complexity", "max-args", "max-branches", "max-returns", "max-statements"):
        if key in raw and (not isinstance(raw[key], int) or isinstance(raw[key], bool) or raw[key] < 1):
            raise PolicyError(f"`{key}` in `[tool.arborescent.ruff]` must be a positive integer")
    return dict(raw)


def _ring_from_mapping(
    name: str,
    table: Mapping[str, Any],
    expand: Callable[[Sequence[str]], frozenset[str]],
) -> RingRule:
    """One ring table, its ``traits`` compiled into the fields the rules read."""
    traits = _ring_traits(table, name)
    effects = [EFFECT_TRAITS[trait] for trait in traits if trait in EFFECT_TRAITS]
    at_import = [AT_IMPORT_TRAITS[trait] for trait in traits if trait in AT_IMPORT_TRAITS]
    return RingRule(
        name,
        expand(table.get("may_import", [])),
        expand(table.get("external", [])),
        PERMITS_OS_BRANCHING in traits,
        frozenset[str]().union(*effects) if effects else None,  # no effect trait: the positional default stands
        REQUIRE_ABSTRACT in traits,
        REQUIRE_TYPED_PORTS in traits,
        _reexport_ratio(table, name),
        frozenset[str]().union(*at_import),
    )


def _reexport_ratio(table: Mapping[str, Any], ring: str) -> float | None:
    value = table.get("max_reexport_ratio")
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 1:
        raise PolicyError(f"`max_reexport_ratio` in [ring.{ring}] must be a number from 0 to 1")
    return float(value)


def _suggestion_threshold(raw: Mapping[str, Any]) -> int:
    value = raw.get("suggestion_threshold", 300)
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise PolicyError("`suggestion_threshold` must be a positive integer")
    return value


def _class_threshold(raw: Mapping[str, Any], key: str) -> int:
    value = raw.get(key, 20)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise PolicyError(f"`{key}` must be a positive integer, or 0 to switch it off")
    return value


def _package_catalog(raw: Mapping[str, Any]) -> str | None:
    value = raw.get("package_catalog")
    if value is not None and not isinstance(value, str):
        raise PolicyError("`package_catalog` must be a relative path to a packages.toml file")
    return value


def _package_parts(raw: Mapping[str, Any]) -> tuple[str, ...]:
    value: object = raw.get("package_parts", [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise PolicyError("`package_parts` must be a list of relative paths to extracted part trees")
    return tuple(item for item in value if isinstance(item, str))

def _package_pyproject(raw: Mapping[str, Any]) -> bool:
    value = raw.get("package_pyproject", False)
    if not isinstance(value, bool):
        raise PolicyError("`package_pyproject` must be a boolean")
    return value


def _modularity(raw: Mapping[str, Any]) -> str:
    value = raw.get("modularity", "ready")
    if not isinstance(value, str):
        raise PolicyError("`modularity` must be \"ready\" or \"report\"")
    return value
