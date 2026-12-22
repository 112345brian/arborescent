# Changelog

0.x: a minor release may break the public surface, a patch release may not.

## Unreleased

- `ports.rust` (opt-in) reads Rust crates too: every `trait` with a method is a port and every `impl` of it an
  implementation, in the same list and under the same findings as Python's. No new dependency.
- `[tool.arborescent.ports]` (opt-in) finds ports instead of needing each declared: a discovered port with no production
  implementation fails unless `ports.allow` gives a reason. `arborescent ports` writes a list of every port, its
  docstring and its implementations, and the new rule `port-list-stale` fails when the committed list is out of date.
- **`port_binding` counts differently.** A module whose top-level functions are a Protocol's methods now implements it, and
  a structural match must take the calls the port allows (parameter names and counts), not only share member names. A
  field annotated as plain data no longer stands for a method. An existing entry can change result; `exclude` removes a
  match you do not want.
- Development only: the test suite runs in parallel (`pytest-xdist`, added to the `dev` extra; reinstall it in an existing
  environment, or `pytest` rejects `-n`). The package still has no runtime dependencies.

## 0.10.0 — 2026-11-27

- `check`, `selftest` and every other command that runs the checks raise the garbage collector's threshold to 50,000
  while they run and restore the previous one afterwards, also after an error: on macOS a cold run of this repository took
  about 16% less time on Python 3.11 and 7% less on 3.14, with at most 1 MB more peak memory. A library caller passes
  `run_scope=arborescent.adapters.raised_gc_threshold` to `Services` for the same; without it the collector is untouched.
- The save watcher in `tools/` is now Python only: its Rust crate, `--worker` flag and advisory `effect-via-call` output
  (`call_paths`, `unresolved_calls`, `incomplete`) are gone. Run `python -m tools.incremental_analysis --policy ...`.

### Upgrading from 0.9

**Breaking.** Ring `traits` replace `forbid`, `forbid_at_import`, `require_abstract`, `require_typed_ports`,
`os_branching` and the root or scope key `middle_forbid` (#222, #223). A policy that uses any of them no longer loads; the
error names every one, in every scope, with the `traits` line that means the same. Apply those lines, delete the old keys
and run `check`: findings and baseline keys do not change.

- `forbid = ["clock", "state"]` becomes `traits = ["no-clock", "no-sync-primitives"]` (every other category is
  `no-<category>`); `forbid = []` becomes `traits = ["permits-effects"]`, **not** `traits = []`, which keeps the default.
- `forbid_at_import = ["env"]` becomes `"no-env-at-import"`.
- `require_abstract`, `require_typed_ports` and `os_branching = true` become `"require-abstract"`,
  `"require-typed-ports"` and `"permits-os-branching"`.
- `middle_forbid` goes to each ring except the innermost and outermost that had no `forbid`.
- `@group` references are written out: a group cannot appear in `traits`.
- Also check scripts and templates that write ring tables, and every child, scoped and shipped policy.
- Require `arborescent>=0.10.0` wherever a converted policy runs: 0.9 and earlier silently ignore `traits`, so the check
  passes while enforcing less.
- Unchanged: `max_reexport_ratio`, `preset`, `forbid_effects`, `dev_tools_forbid`, `taint_seeds`, `port_binding.shadow`.

Details in `docs/configuration.md`, "Traits".

### Added
- Ring `traits`, a built-in catalog a project cannot extend (#223, #224, #225): `no-<category>` for every effect category
  (`no-sync-primitives` for `state`), `no-<category>-at-import`, `no-effects-at-import`, `no-module-state` (`global`,
  `registry`, `cache`), `no-effects` (every category, growing with releases), `permits-effects`, `require-abstract`,
  `require-typed-ports` and `permits-os-branching`.
- `effect-unlisted-category`, an informational note (never fails, never baselined, whole-repository runs only): "N modules
  in restricted rings use X; no ring forbids it" for `console`, `network`, `global`, `registry`, `cache`, `state`,
  `monotonic`, `host` and `fs-query`. No category became default-on. Naming its trait in any ring ends the note; note
  that a ring's effect traits replace its default (#194).
- The `entrypoint-eager-commands` note now names `arborescent coupling startup --measure` for the time cost (#215).

### Changed
- Messages name traits: the `--require-profile` "weakens positional effect defaults" failure lists missing traits, and the
  `effect-unlisted-category` hint says which trait to add. The `package-constraint-placement` detail still says
  "tighten the ring's `forbid`" because it is part of the baseline key; its rendered line adds what that is now.
- The "customised rules" label `forbid` is now `effect traits`.

### Fixed
- **An unknown key at the policy root or in a `[scopes.<name>]` table now fails to load.** It was silently ignored, so a
  typo such as `rign` or `excludes` passed while doing nothing. The error suggests the closest known key, in flat, scoped,
  child and shipped policies. A root setting written inside a scope (`python`, `exclude`, `lazy_import`, ...) was ignored
  too and is now an error that says to move it out. Remove or correct the key.
- **`--require-profile` can now fail where it passed.** The "weakens positional effect defaults" check compared a ring's
  list with itself, so it fired only for a list without `dynamic-import`. It now holds the innermost ring of each
  scope to its default: its effect traits must forbid everything it would forbid without any (14 categories). The failure
  names the missing traits; add them to that ring's `traits`, or remove its effect traits. Every other ring may be
  loosened (an adapters ring has to allow effects), so a middle ring that lacks `dynamic-import` no longer fails.
  `check` without `--require-profile` is unchanged.
- With several `[ring.<name>]` tables that name no ring, which one the error named changed with `PYTHONHASHSEED`. It is
  now always the first by name.
- The order of `effect-via-import` findings (and the `must_be_pure` reach form of `package-constraint-facts`) changed
  from run to run with `PYTHONHASHSEED` when several effect categories reached a module. Reports are now the same on every
  run. Only the order varied: the chains, root causes and baselines were already stable, so no baseline changes.
- Other walkers now skip folders while walking instead of listing them first, and leave nested checkouts (clones, linked
  worktrees such as `.claude/worktrees/*`, submodules) alone: the package asset listing, the test-reference and
  adapter-equivalence tests folder, the scan of a project that is not a git repository, the `selftest` project copy, the
  migration rewriter (which could rewrite files of another checkout) and the temporary copy Windows tach runs on.
  `duplicate_logic.reference_paths` skips environments while walking but still reads a submodule below a reference path,
  and the tach copy keeps a nested checkout that a `source_roots` entry other than `.` reaches. Files inside a nested
  checkout are no longer reported as `package-unowned-asset`; a catalog entry that owns files inside one now matches
  nothing.
- The isolated copy that `--require-profile` runs the tach canaries in still copied nested checkouts, including every
  `.claude/worktrees/*`. It now leaves them out, and copies one only when a `source_roots` entry names it or a folder
  inside it.
- With `"."` among the `source_roots`, `--require-profile` reported "could not create Tach profile canaries" for any
  project with a folder such as `.github` at its root: the isolated copy tried to copy it twice.
- `check` still stopped with `RecursionError` (or `MemoryError`) on Python 3.12 and later on a very long `a / "b" / ...`
  path expression or method chain, `X | Y | ...` or `X[0][0]...` annotation, `not not ...` test or `elif` ladder at module
  or class level, on a string annotation too deep for the parser, and on chains of about a thousand modules that import,
  re-export or forward to one another. A source file that the parser itself cannot take is still an error.
- **Coupling closure baselines may grow.** The closure of an entrypoint did not count parent packages, so with
  `app/__init__.py` importing `app.heavy`, `app.cli` was reported as 1 module while importing it loads 3, and a
  `closure_max` budget passed. Closure sizes, `closure_max`, the ratchet, `startup` blame and lazy-mount costs,
  `coupling cost` and the `entrypoint-eager-commands` hoisting cost now count parent packages and what they import. After
  upgrading, `coupling check` can fail with no code change: record the new sizes with
  `arborescent coupling baseline --allow-growth --reason ...` and review any `closure_max`. Fan-in is unchanged, and
  `startup` no longer offers to cut an import whose removal would leave the module loaded as a parent package (#216).
- `coupling startup --measure` left modules loaded by `importlib.import_module` out of the loaded project module count.
  It now counts `sys.modules` after the import; those modules still have no per-module time. An import that ends the
  process before the list is written (`os._exit(0)`) is now a failed measurement (#216).
- `urllib.request.Request` is no longer a `network` use: it only builds an object. `urlopen` and every other
  `urllib.request` call still count. Fewer findings; stale baseline entries can be deleted.
- An unknown key in a `[ring.<name>]` table was silently ignored, so a typo such as `forbidd` passed while enforcing
  less. It is now a policy error that suggests the closest known key, in flat, scoped, child and shipped policies, and a
  `ring` or ring entry that is not a table is a policy error rather than a traceback. A config that carries a stray ring
  key now fails to load until the key is removed or corrected.
- The docs and this repository's policy comment said Arborescent's application ring allows only `threads`; its list
  also leaves `database`, `network`, `filesystem`, `console` and `global` open. `docs/configuration.md` said
  `must_be_pure` forbids every category; it forbids the 14 defaults except `patch`. Behaviour is unchanged.
- `docs/configuration.md` said the innermost ring, and middle rings under `strict`, forbid every effect category. They
  forbid 14 of the 20: not `state`, `monotonic`, `host`, `fs-query`, `registry` or `cache`. Behaviour is unchanged.
- With a nested `output_dir`, `generate` wrote a `tach.toml` there whose source roots tach never read, so running it
  checked nothing and passed. `tach.toml` is now written at the project root (never over an existing one, and not while
  `tach` is disabled or configured in `pyproject.toml`), and `check` notes a generated nested one so it can be deleted.
- The import-time ban accepted `global`, `registry` and `cache` but could never report them. They now fire for a call made
  at import into a function that rebinds a global, writes a registry or cache, or is itself `functools.cache`d (one hop, as
  for every other category). A ring that already lists one can gain `effect-at-import` findings.
- On macOS and Linux tach passed without reading a `source_roots` entry spelled like `./a/b`, `a//b/c`, `a/c/../b` or
  `./libs/*/src`. The `tach` and `tach-external` engines now fail instead of running, and name the spelling to write (from
  `tach.toml`, else `[tool.tach]` in `pyproject.toml`). Spellings tach does read (`./src`, `src/`) are left alone, and
  generated `tach.toml` files no longer carry `./` or doubled separators. Windows keeps normalising a temporary copy.
- A cold run is faster: the fact passes share one cached tree traversal, module discovery is no longer quadratic in the
  number of files, and `scan.json` is written without padding. Findings are unchanged.
- The taint pass no longer stops `check` with `RecursionError` on a very long `elif` ladder inside a function, or on a very
  long chain of calls.
- Generated code with a very long expression, attribute chain or `elif` ladder no longer stops `check` with
  `RecursionError` while its facts are extracted.
- The `crlf` practice no longer walks the whole folder tree before filtering it, which took tens of seconds in a
  repository with virtual environments or many linked worktrees below it. Noise folders are not entered, and neither is a
  nested checkout (a clone, linked worktree or submodule), so its scripts are no longer reported by the parent project.
- A memoised pure function is no longer a `memo` effect in `mixed-purity`: `functools.lru_cache`/`cache`/`cached_property` do not
  count (a written module-level cache still does). Fewer findings; stale baseline entries can be deleted (#195).
- `selftest` no longer reports the `mixed-purity` mutations as surviving when the host module's ring is excluded by `exclude_rings`.
- `arborescent baseline --adopt lazy-import` was refused as an unknown family; it now adopts the `lazy-import` findings once.
- `lazy-import` accepts a `# deferred: <reason>` comment on any line of the import statement, not only its first, so a
  formatter that wraps `from x import y  # deferred: ...` no longer turns a recorded decision back into a finding
  (#213). A baseline that holds such an import now has a stale entry; delete it with `arborescent baseline`.
- On Windows the `tach` and `tach-external` engines, and the tach probes of `--require-profile`, no longer report false
  unused dependencies for forward-slash `source_roots` such as `libs/a/src` (#214). tach 0.35.x reads no files under such
  a root, so when `tach.toml` has one it now runs on a temporary copy of the project (Python files and the config tach
  reads) whose `source_roots` use backslashes; the project is not written to. Files tach now reads can surface real
  findings it was skipping. A copy that cannot be made fails the engine. A `[tool.tach]` table in `pyproject.toml` is
  not rewritten.
- A tach profile probe that timed out or did not start is no longer counted as tach rejecting the forbidden import.
- `check` no longer crashes with `SyntaxError` on a source file that starts with a UTF-8 byte order mark.

### Added
- The scan cache layout changed (format version 30), so the first run after upgrading re-parses every file.
- A finding can name a **root cause** beside its identity key. `lazy-import` (the imported module), `effect-via-import` (the
  last edge of the taint path) and `effect-unsanctioned-import` (the unlisted module) do. `check` prints
  `N violation(s) / M root cause(s)` and per-rule cause counts when findings share causes, `check --by-root-cause` lists each cause once with its fan-out, and
  `baseline [--adopt FAMILY] --by-root-cause` records one shrink-only entry per cause (a new member of a recorded cause is
  growth). `check --by-root-cause` prints a fix per cause (inject a port at the edge, or list the module under
  `effects.sanctioned`, to clear N findings). Baselines without the new `root_causes` section behave as before (#201, #198).
- `[lazy_import] rings = [...]` limits `lazy-import` to some rings (default: every ring, so nothing changes until it is set). An
  unknown or empty ring list is a config error. Closes #199.
- `check` folds `lazy-import` findings to one line per module (`total/deferred` plus the unjustified imports) and, while none is
  baselined, prints `lazy-import: N new, 0 baselined; run 'arborescent baseline --adopt lazy-import' to start a ratchet`.
- Categories `registry` (a function writes a module-level `dict`/`list`/`set`) and `cache` (`functools.cache`/`lru_cache`, or a write to
  a cache- or memo-named module container), both reported as `effect-state` (refs #194). They are detected in every module but are in
  no default, no taint seed and no `must_be_pure`, and `coupling` and `discover --suggest` ignore them, so check and taint
  output and baselines are unchanged until a ring names `no-registry` or `no-cache` (or a package lists them in `forbid_effects`).
  `mixed-purity` is unchanged. The category docs now list every detected category. Containers count wherever they are written from: the module's own, one
  imported from another scanned module (re-exports followed), a class-attribute container (through `cls`, the class name or a
  `self` that never rebinds it) and an alias of any of these. `global` slot loaders stay in the existing `global` category.
- `arborescent purity --path PATH...` and `--module MODULE...` list only the mixed modules in a subset (a diff's changed files,
  say); importer counts and ordering still come from the whole scan (#217).
- `check` prints a report-only `SUGGEST` line for a class with more than `class_field_threshold` fields or
  `class_method_threshold` methods (both default 20, `0` switches one off). It never fails a check and is never baselined (#220).
- `[coupling.eager_commands]` reports `entrypoint-eager-commands` (informational) for a module whose function-level imports
  mostly sit inside Typer, Click or argparse command bodies, with the structural fix and the number of project modules
  hoisting them would load. `lazy-import` keys are unchanged; the failing ones in those bodies print as one line per module (#215).
- `[coupling.closure_max]` caps an entrypoint's module-level import closure and `[coupling.lazy_mounts]` declares command
  modules that no entrypoint may load at import time; `arborescent coupling check` fails on either, naming the imports or the
  chain. `arborescent coupling startup` reports closure, budget, heaviest imports and what each mount adds (#216). Static
  unless `--measure` is given (below).
- `arborescent coupling startup --measure` (opt-in, #216) imports each entrypoint under `python -X importtime` and reports
  the time, the project modules loaded and the third-party imports over `--threshold-ms` (default 50) on the startup path,
  with the commands that use each. It runs the project's import-time code; `check` and `coupling check` never do. No
  `argv` probes, time budgets or cold-start measurement.
- `practices.shadowed-callee = true` (opt-in, #215): reports `rows = rows(...)` in a function where `rows` is an import or
  a module-level definition, which raises `UnboundLocalError`.
- `practices.unresolved-patch-target = "<tests folder>"` (opt-in, #215): reports each test whose `mock.patch` or
  `monkeypatch.setattr` target names something its first-party module no longer has.
- `entrypoint-eager-commands` now finds argparse handlers (and call-registered commands) that another module registers.
- `effect-at-import` (#230), opt-in per ring with `no-<category>-at-import` traits: an effect that runs while a module is imported
  (module-level statement, class body, parameter default, decorator) fails, including one call into a first-party function
  (`X = load_thing()` where `load_thing` reads a file).
- `effect-seam-bypassed` (#233), opt-in with `[tool.arborescent.effect_seam_bypassed]`: a function or class given an
  injected clock, environment or generator (by parameter name, annotation or effect-function default) that also uses the
  real one. Falling back to the real effect only when nothing was injected is not reported.
- `[[call_allowlist]]` (#229): name the modules and rings that may make a specific call (`os.replace`, `subprocess.*`,
  `app.queries.build`); every other call is `call-outside-allowlist`. With `and_calls` it is an idiom: a function making both
  (a temporary file *and* `os.replace`) is `hand-rolled-idiom`, while either call alone stays legitimate. Off until declared,
  covered by `selftest` and the baseline. Resolution is syntactic, plus `pathlib`: a file method on a value the module shows to
  be a `Path` (`Path(tmp).replace(dest)`, `tmp_path.rename(dest)` with `tmp_path: Path`) is the target
  `pathlib.Path.<method>`, never confused with `str.replace`. A re-bound or passed-on function, `getattr`, `*` imports,
  re-exports and values of unknown type are not seen (see *Configuration reference*).
- `[[companion]]` (#231): a function that calls an action (`when_calls`) must also call its record (`must_also_call`), itself or
  in a function it calls (one hop), on every path that finishes normally, else `missing-companion-call`. Paths run through
  `if`, early `return`, `try`, `match` and loops, on stated assumptions that favour silence (leaving by an exception needs no
  record, a loop runs at least once). `*.name` names a method on any receiver, `modules`/`rings` scope it, and
  `# companion-exempt: <reason>` exempts a function. Off until declared.
- `[[tool.arborescent.construction]]` (#234): `forbid_kwargs`, `require_kwargs` and `only_from` for a class, checked at call sites
  resolved through imports, aliases and re-exports, including positional arguments that land on a field and `dataclasses.replace` on
  a value whose type the module states. New rules `construction-forbidden-argument` and `construction-missing-argument`; `only_from`
  reports `construction-outside-site`. Off unless declared, with a `selftest` probe per restriction; the blind spots are listed in
  docs/configuration.md.
- A dataclass field marked `field(metadata={"arbor": "derived"})` may not be supplied by any caller, with no policy entry. A
  repository that already uses that exact metadata starts getting findings.
- `[tool.arborescent.private_access]` (opt-in, #218): `private-cross-module-access` reports a module that imports or reaches
  another module's leading-underscore name, or a private submodule of a package it is not in. Test modules are exempt by default.
- `practices.unreachable-patch = "<tests folder>"` (opt-in, #226): reports a test that patches `X.name` (`monkeypatch.setattr`,
  `mock.patch`, `patch.object`) while a module it imports calls that function through its own `from X import name` binding,
  which the patch never reaches.
- `[[port_binding]]` (#219): opt-in rule `port-binding` for a declared Protocol or abstract class with no production
  implementor, or more than `max` (default 1). Implementors are subclasses and, for a Protocol, classes that define all of its
  member names; test doubles are not counted.
- `port_binding.shadow` (#219): opt-in observation `port-shadow` (a `NOTE`, never failing) for code that uses a listed
  effect category, such as `monotonic` or `process`, outside the port's one implementation; `shadow_allow` exempts.
- `[name_collisions]` (#221): opt-in observation `name-collision` (a `NOTE`, never failing) for a class field or local that
  reuses the name of a type from another module while its annotation or literal value shows it is something else. For
  declared `words`, annotated parameters and function names (`_in_scope`) are read too. `str` values are not noted: they
  refer to the thing by name.
- `duplicate-logic` (#228), opt-in through `[tool.arborescent.duplicate_logic]`: reports functions whose bodies are the same
  once local names, docstrings, comments and annotations are erased (literals and called names kept), within and across
  modules; first-party copies of functions under `reference_paths` such as `vendor/`; and, with `branch_skeletons`, the same
  two-way branch repeated across functions. One baseline entry per function, so the ratchet only shrinks. `selftest` probes it
  when enabled. See *Duplicate logic* in the configuration reference.
- `duplicate-logic` near matching (#228), both opt-in: `near_misses` reports bodies of `min_near_statements` (default 8) or
  more that differ in one literal or one extra statement; `branch_conditions` reports functions that branch on the same
  argument-free call and pick different functions on each side.
- Opt-in rule `unguarded-module-state` (`[unguarded_module_state]`): a function writes module-level mutable state (a
  `dict`/`list`/`set` or a `global` name) outside a `with <module lock>:` block. `rings` limits where it fails (a note elsewhere);
  `locks`, `guard_decorators` and reasoned `allow` entries cover what the scan cannot see; adopt with
  `baseline --adopt unguarded-module-state`. Blind spots are listed in docs/configuration.md (#232).

## 0.9.0 — 2026-11-12

### Fixed
- `mixed-purity` no longer lists effectful functions as pure (#200). A method call on a module-level `Path` constant
  (`REGISTRY = Path(...)` then `REGISTRY.read_text()` inside a function) is filesystem use, for the `effect-filesystem` rule as
  well; a call to a function of another scanned module is followed one hop, so a caller of `save_text_atomic` (or of a
  `@contextmanager` that takes a lock) is effectful whatever ring the wrapper is in, including through a function-level
  import; and `fcntl.flock`/`fcntl.lockf`/`msvcrt.locking` are filesystem. Expect a few more `effect-filesystem` findings
  and some functions moving from "pure" to "effectful" in `mixed-purity` hints (a module can newly become mixed).
- `effect-unsanctioned-import` only fires when the imported `effects.rings` module has measured effects of its own. A pure module
  (which `admit` steers into the innermost ring) is importable by anyone, so `effects.sanctioned` means exactly "a designated seam
  that does raw effects". What a pure module imports still reaches its importers through `effect-via-import` (#202).

### Added
- `arborescent purity --explain MODULE` prints, per definition, the call that made it effectful or `no effect found`.

## 0.8.0 — 2026-11-11

Effect detection is more precise and more complete, and a project can now say which modules are its sanctioned seams. Found by an
adversarial review of the effect heuristics against a ~1500-module project, in which 98% of the 1536 `effect-via-import` findings
were not actionable (a read-only port every importer inherited, `importlib.util.find_spec`, a module-level `threading.Lock()`, a
seeded `random.Random(seed)`, type annotations). Closes #189, #190, #191, #192, #193 and #196; addresses #194 and #195 in part.

### Upgrading from 0.7

- **Fewer findings** from the narrower definitions below, **more** from the extended `Path` detection. A repository with a baseline
  sees stale entries (delete them with `arborescent baseline`) and possibly new `effect-filesystem` findings for `p.read_text()` where
  `p` is a path variable; a `forbid` list is otherwise unchanged. `must_be_pure` still means every pre-0.8.0 category.
- `threading.Lock`/`RLock`/`Semaphore`/`Event`/`Condition`/`local` moved from `threads` to the new `state` category. A ring that
  forbids `threads` no longer fails on a lock; add `state` to its `forbid` to keep failing on it. `mixed-purity` still counts a lock
  (as `state`, which is in its default kinds).
- Nothing else is on by default. The new categories are in no default `forbid`, and the `[effects]` and `mixed_purity.exclude_rings`
  keys are off until set.

### Changed
- `dynamic-import` is only run-time module loading: `importlib.import_module`, `__import__`, `importlib.reload`,
  `importlib.util.spec_from_file_location`/`spec_from_loader`/`module_from_spec` and `*.exec_module`. `importlib.resources`,
  `importlib.metadata` and `importlib.util.find_spec` import nothing and no longer count (#189).
- `random.Random(<seed>)` is deterministic and no longer `randomness`; `Random()`, `Random(None)`, `SystemRandom`, the module-level
  functions and `secrets.*` still are, and `os.urandom` now is (#191).
- A reference inside a type annotation (parameter, return, variable) is never an effect use (#190, #191).
- A `lambda` parameter default whose body is a call (`clock=lambda: datetime.now(UTC)`) is an injection seam like a bare
  `now=datetime.now`; arguments passed into that call still count (#196).
- `time.time_ns` is `clock`.

### Added
- Categories `state` (synchronisation primitives, #190), `monotonic` (`time.monotonic`, `perf_counter`, `process_time`, ...),
  `host` (`sys.argv`/`stdin`, `locale`, `platform`, `os.getpid`/`cpu_count`, `socket.gethostname`, ...) and `fs-query`
  (`exists`/`is_file`/`is_dir`/`resolve` on a path, `os.path.*` queries, `os.getcwd`, `Path.cwd`/`home`, `shutil.which`) with rules
  `effect-state`, `effect-monotonic`, `effect-host` and `effect-fs-query` (#193, #194). They are valid in every `forbid` list, `forbid_effects`,
  `dev_tools_forbid` and `mixed_purity.kinds`, and in no default.
- `Path` method calls on a name bound to a path (a `Path` annotation, `Path(...)`, `a / b`, `p.parent`, `p.resolve()`) are
  `filesystem` / `fs-query`, resolved per function so a `str` named `path` elsewhere is not mistaken for one (#193).
- `[effects] sanctioned = [...]` (#192): a sanctioned seam module's own direct uses stop propagating through `effect-via-import`.
  It ships with its guard, `effect-unsanctioned-import`: once the table is present, a ring that forbids effects may import a
  module of an `effects.rings` ring (default `["effects"]`) only if it is listed. See *Effect categories and the `[effects]` table*.
- `[mixed_purity] exclude_rings = [...]` skips rings meant to be effectful (also in `arborescent purity`); `kinds` already
  restricted what counts and now accepts the new kinds (#195).
- `exclude` entries starting with `/` are anchored to the repository root (`/client` hides the top-level `client/`, not
  `src/pkg/client/`). Bare entries keep matching at any depth, as before, and the `excluded folders` listing now flags a folder hidden
  only by a bare name below the root (#196).

### Fixed
- The taint pass no longer reads and writes its cache file itself; the caller passes a `TaintCacheStore` (a `Protocol`), which the
  new `Path` detection showed was a filesystem use inside the domain ring.

## 0.7.1 — 2026-11-11

0.7.0 was tagged and released on GitHub but never uploaded to PyPI: its publish run failed the Windows 3.13 warm-scan speed test
(490 ms against a 478 ms budget), so the build and upload were skipped. 0.7.1 is 0.7.0 plus the fix below; upgrade straight from
0.6 and read *Upgrading from 0.6* under 0.7.0.

### Fixed
- Package assignment finds the owners of a path in an index of the catalog's paths instead of testing every catalog entry for every
  file. That scan was files times entries, grew with every module added in 0.7.0 and was about three quarters of a warm run: the warm
  scan of this repository drops from about 190 ms to about 80 ms. Results are unchanged.

## 0.7.1 — 2026-11-11

0.7.0 was tagged and released on GitHub but not published to PyPI: a test job (Windows, Python 3.13) exceeded the warm-scan time
budget by about 3%, and a failing test job stops the publish workflow before it builds. 0.7.1 is the same code plus the fix below, so
installing it gives everything listed under 0.7.0.

### Fixed
- Assigning files to packages no longer compares every file with every path in `packages.toml`. `owners_of` answers from an index of the
  owned paths, so the cost grows with how deep a path is, not with the size of the catalog. On this repository the warm scan went from
  about 190 ms to about 78 ms; package assignment had been about three quarters of it.

## 0.7.0 — 2026-11-11

### Upgrading from 0.6

- New rules are on by default and fail `check` on a repository that has not adopted them: `mixed-purity`, `lazy-import` (or justify an
  import with `# deferred: <reason>`) and `untokenizable-source`. Adopt them by recording the current findings with
  `arborescent baseline` (a repository that already has a baseline needs `--allow-growth --reason TEXT --approved-by WHO`), or switch
  `mixed-purity` off with `[tool.arborescent.mixed_purity] enabled = false`. `arborescent purity --top 20` ranks the mixed modules by how
  many modules import them. Everything else new is opt-in.
- `baseline --allow-growth` now needs `--approved-by WHO` as well as `--reason`, and `check --growth-against` rejects growth entries
  without an approver.
- `arborescent annotate` no longer writes a ring on its own; new modules go through `arborescent admit`.
- The first run after upgrading re-parses every file (the scan cache layout changed), and `purity`'s text output changed.

### Added
- `arborescent purity --top N` (#183): list only the N mixed modules with the largest blast radius. The listing is now
  grouped by ring with per-ring counts, and ties rank the module with more pure units first (previously more effectful
  definitions), then by name. `--top 0` or a negative value is a usage error. Presentation only: `check` findings,
  baseline keys and exit codes are unchanged, and the text layout of `purity` changed (ring headings, no `[ring]` suffix).
- `mixed-purity` (#173): a module with at least two substantial pure top-level definitions (4+ body lines) next to an
  effectful one, or an import-time effect, is reported in every ring. It reuses the existing effect facts, attributes
  them to definitions, and adds the kinds `logging`, `memo`, `state` and (configured) `ambient`; none of them feed the
  `effect-*` rules. Configured under `[tool.arborescent.mixed_purity]` (`enabled`, `min_pure_units`, `min_body_lines`,
  `kinds`, `ambient`, and an `allow` list that needs a `reason` per entry and fails on a stale entry). Findings carry no
  counts in their baseline key. Files under `exclude` are assessed too and reported as informational `mixed-purity-excluded`
  notes. New `arborescent purity [--json]` ranks mixed modules by importer count, and `selftest` gains three probes.
  The rule is on by default; `enabled = false` or a baseline adopts it. The fact cache layout grew (`scan.json` v21), so
  the first run after upgrading re-parses every file.
- Opt-in pytest plugin `arborescent.pytest_io_block` (`-p arborescent.pytest_io_block`, extra `arborescent[pytest]`): tests
  selected by the `arbor_io_free` globs (or `--arbor-io-block`) run with file, network, process, sqlite, clock, random and
  environment access raising `IOBlockedError`. No new runtime dependency (#105).
- `[package.constraints]` (`must_be_pure`, `forbid_effects`) in a package's own policy file: schema and validation. Unknown keys,
  unknown effect names and non-boolean `must_be_pure` are policy errors; absent means no change (#164).
- Enforcement of `[package.constraints]` (#165): `package-constraint-facts` (a module uses a forbidden effect, or under
  `must_be_pure` imports something impure or reaches an effect through a first-party import) and `package-constraint-placement`
  (the ring a module sits in permits what the package forbids), per module and scope; test, docs and tooling paths are exempt.
  Blocking under `modularity = "report"` too. `selftest` probes both when constraints are declared.
- `arborescent admit MODULE --ring R [--reason TEXT] [--yes]` (#161): strict function-level admission of a module into a
  ring (function-local, `TYPE_CHECKING` and literal dynamic imports all count; a non-literal dynamic import is refused
  unless a reason is recorded; a tighter ring that fits is refused unless a reason is recorded). New `__arbor__` key
  `ring_reason` (a tool older than the release containing it reports `invalid-arbor-annotation` on a file that uses it).
- `arborescent check --admitted-against REF` (#163): a module new since the merge base with `REF` (`git diff -M
  --diff-filter=A`, renames are not new) fails unless it has an explicit `__arbor__` ring and `admit`'s strict test still
  passes at HEAD (`admission-refused`), or a tighter ring fits and no `ring_reason` is recorded
  (`admission-looser-than-needed`). An unreadable ref or a shallow clone fails; existing modules are untouched. The same flag
  is forwarded to child arbors.
- Baseline growth entries now carry `approved-by`: `baseline --allow-growth` requires `--approved-by WHO` (adoption
  records itself), and `check --growth-against` fails an entry without a non-blank `reason` and `approved-by`.
- `ratchet_files`: numeric ratchet JSON files (`{"values": {...}, "growth": [...]}`) checked by `--growth-against`; an
  added or raised value needs an attributed growth entry appended since the ref (#139).
- `arborescent check --rule FAMILY` (repeatable) runs and exits on one rule family, and `check` prints a
  `by rule: … N (M new)` line splitting findings by rule with how many the baseline does not cover (#137). Selecting by
  ring and a `type_checking` option for `internal-import` are not part of this change.
- `forwarded-import`: a module forbidden by `module_forbid_imports` from importing C can no longer satisfy the rule by
  importing a pass-through wrapper of C; the wrapper import is reported against the importer (#138).
- `weakly-typed-port`: a ring with `require_typed_ports = true` flags `typing.Protocol` methods whose return type is
  missing, `Any`, `object`, a bare `dict`/`list`/`tuple`/`set` or `Mapping[str, Any]` (#140).
- `arborescent coupling` (#148): `report` lists fan-in per module (direct, module-level and transitive), the import closure
  of each declared entrypoint (module-level imports only; function-level and `TYPE_CHECKING` imports counted separately) and
  ambient-hub candidates; `cost` shows how many modules a new port, service and adapter add to each closure; `check` and
  `baseline` ratchet hub fan-in and closure sizes in `arborescent-coupling.json`. Configured under
  `[tool.arborescent.coupling]`.
- `lazy-import`: each function-level import without a `# deferred: <reason>` comment (on the line or alone above it) is
  a ratcheted finding, and `check` prints function-level import counts by module. A repository with such imports must
  record them with `baseline` or justify them (#149).
- `arborescent cycles` reports import cycles with edge kinds (import-time, function-level, type-checking), an
  approximate minimum set of edges to cut, the function-level imports that only break a cycle, and the lowest-ring
  module that could own a `Protocol` to invert the edge (#149).
- Named ratchets: `[tool.arborescent.ratchet.<name>]` counts per module by rule id, regex, call name (`ast_call`) or an
  external `command` that prints `module count` lines, in one baseline format (`arborescent-ratchets.json`). `check`
  fails a count above its baseline or below it (stale), `arborescent ratchet` records and lowers them and refuses a rise
  without `--allow-growth --reason --approved-by`, and `check --growth-against REF` requires an attributed growth entry
  for every added or raised count (#147).
- `adapter-equivalence` practice: declare groups of modules that implement one port; fails when no single test function
  calls into every member. `adapter-equivalence-report` makes the missing-test finding information; invalid groups always
  fail. Built on `function_references`; default-argument parity (direction 2) is not implemented (#113).
- `test-reference` practice (information): reports public functions of I/O-free rings that no function under the tests
  folder imports and calls, resolved through aliases and package re-exports. `test-reference-exempt` skips names. The
  per-function call facts it reads (`SourceFacts.function_calls`) are reusable by an adapter-equivalence check (#104).
- `[tool.arborescent.docs]`: `module_docstring = true` reports a module with no docstring (`missing-module-docstring`) and
  `module_names_ring = true` reports one whose docstring does not name the ring the policy enforces for it
  (`docstring-ring-mismatch`); `exclude` takes module globs. Both join the baseline ratchet and are mutation-tested by `selftest`.
  The scan cache is rebuilt once (#110). Not done: docstrings on public classes, functions and methods, which Ruff's `D1xx` rules cover.
- `reexport-ratio` (#136): a ring option `max_reexport_ratio` (0 to 1, unset means off) reports a module whose public surface (a static
  `__all__`, else its public top-level bindings; at least 5 names) is mostly first-party imports. Such a pass-through module clears an
  `internal-import` edge without changing the dependency.
- `result-discard` (#141), opt-in under `[tool.arborescent.result_discard]`: a call used as a whole statement that drops the value of a
  result-bearing function (a listed function, or by convention one returning a `*Result`/`*Outcome`) is reported; `_ = f()` is a deliberate
  discard and is not.
- `construct_only` (#85), opt-in `[[tool.arborescent.construct_only]]`: only the listed modules and rings may call a class or factory; any
  other caller is reported as `construction-outside-site`, and an owner glob or target module that no longer exists is reported too.
- `arborescent baseline report [FILE ...] [--json]` (#146): a read-only view of baseline files that clusters entries by rule, family and
  target, flags concentration and shows the burn-down; it changes no file and no gate.

### Changed
- `arborescent annotate` no longer writes a ring by itself (#162): migrating `classify` matches needs `--legacy --against REF`,
  modules added since `REF` are refused and routed to `arborescent admit`, an unreadable `REF` fails with exit 1, and the
  output says the annotation records policy, not a validated placement. The `unannotated-module` message names both routes.
- Growth entries recorded before this release have no `approved-by`, so they fail `--growth-against` only while they
  are newer than the ref.

### Fixed
- The opt-in `arborescent.pytest_io_block` plugin removes its patches when the blocked test ends. Before, `datetime.datetime`,
  `os.environ`, `time` and `random` stayed replaced for the rest of the session, which broke pickling a real `datetime` in later tests.
- A fact-cache record that does not fit the current layout reads as a cache miss instead of aborting the run with an `IndexError`
  (the version number is bumped by hand, so two branches can write different layouts under the same one).
- `mixed-purity` sees functions defined inside a module-level `if`/`try`/`with` (an `except ImportError` fallback) as definitions of
  the module; logging inside one used to be reported as logging at import time. A name defined twice counts once.
- `check --growth-against` reads the baseline and `ratchet_files` at the ref relative to the policy root, so it works when that
  root is below the repository root.
- A source file that `ast` accepts but `tokenize` rejects (for example a doubled carriage return, `\r\r\n`) no longer aborts
  the run with `tokenize.TokenError` (#181). The file keeps every `ast` fact and gets no comment facts (suppressions and
  `# deferred:` reasons are unknowable), and a new `untokenizable-source` violation names it, so it is visible and can be
  baselined. Newlines are not normalised first, so line numbers still match `ast`. The fact cache layout grew (`scan.json`
  v24), so the first run after upgrading re-parses every file.
- The `STALE baseline entry` hint now points at `arborescent baseline --prune`, which works while other violations are unbaselined (#135).

## 0.6.0 — 2026-11-07

### Added
- `reexport-ratio` (opt-in per ring via `max_reexport_ratio`): flags a module whose public surface is mostly first-party
  imports, so relocating an import into a pass-through module no longer clears `internal-import` edges for free (#136).
  The transitive form (`A -> B -> C` through a pass-through) is left to #138.
- `arborescent baseline --prune` removes stale baseline entries without recording anything new, so it works while the
  tree has unrelated new violations; the growth log is untouched (#131).
- `network` effect category (`effect-network`): `forbid = ["network"]` now catches `urllib.request`, `http.client`,
  `http.server`, `socket` and `requests`/`httpx` verb calls, independent of preset (#129).
- `strict` no longer requires allow-listing `__future__`, `typing`, `dataclasses`, `collections`, `enum` or `abc`;
  every other stdlib and third-party import is still allow-listed (#128).
- `package-never-depended-on` (information): flags a package that depends on nothing and that no other package declares
  or imports (#130).
- `result_discard` and the `result-discard` rule: a call statement that drops the value of a result-bearing function (listed, or
  annotated `-> *Result` / `-> *Outcome`) is reported; `_ = f()` is a deliberate discard; per-ring scoping; dynamic calls are out
  of scope (#141).
- A ring-mismatched `internal-import` now ends with the whole closure a move would drag along (the project modules to
  move too, and the externals to allow), instead of one edge per run. The baseline key is unchanged (#133).
- `arborescent discover --suggest` prints, per module with no ring, the innermost ring its imports and effects already
  satisfy and the facts behind it (project imports, externals, effect calls). Rings looser than a module's facts need
  are already reported by `classify-facts` (#132). Splitting a module that mixes pure functions and an effect wrapper is
  not covered.

## 0.5.1 — 2026-11-06

### Changed
- `selftest`'s mutation loop (54 full, cold, uncached checks of this package's own 72 modules) now runs across a
  process pool instead of sequentially, cutting `test_arborescent_probes_its_own_package_rules` from ~76s to ~13s
  locally. The pool sits behind a new `Parallel` port (`ProcessPoolParallel`), since the application ring forbids
  the process effect directly; `Services.parallel` defaults to `None`, so every other `selftest` caller keeps the
  original sequential, same-process behavior (several rely on `monkeypatch` to simulate a removed rule, which only
  works in-process). Only the CLI's `selftest` command and this package's own self-test opt in.

## 0.5.0 — 2026-11-06

### Fixed
- `_dev_tool_findings` checked `dev_tools_forbid` effects against the root policy instead of the tool module's own scope,
  so a scope-level `effect_defaults` override was silently ignored there; `selftest`'s scope-effect-leak mutation probe
  had the same bug the other way around, checking the importing scope's `effect_defaults` instead of the scope that
  owns the leaking module. `check --list-dev-tools` also returned before validating a core-mode flag conflict, instead
  of after.
- `from pkg import submodule` is now an import of `pkg.submodule` only, not also of the package's `__init__`; the package edge
  remains when any imported name is not a submodule (or is `*`). Both spellings of one import now agree (#109).
  This includes the relative `from . import sibling, Hints`, which now also depends on the package (it reads `Hints` off its
  `__init__`) where it used to resolve to the sibling alone. Package splitting (`resolve_runtime_targets`) still carries
  `pkg/__init__` with every importer of a submodule, since importing it runs that file.
- `classify_from` now classifies a package that tach never names as a module (only its submodules) with the one ring all its
  classified descendants share, so its `__init__.py` is no longer `unclassified`; when the descendants disagree it stays
  unclassified, and an explicit `classify` entry or a tach module for the package still wins (#107). A package that holds a tach
  module without a `layer`, or an explicitly classified descendant in another ring, is not inferred either.
- The strict preset's pre-push hook runs the project's `.venv` interpreter when there is one, and when the interpreter it finds
  has no `arborescent` installed it prints a warning and lets the push through instead of failing every push with "No module
  named arborescent". An installed but broken `arborescent`, and every real `check` failure, still block the push.

### Changed
- The `strict` preset now generates tighter Ruff function limits: complexity 8 (Ruff: 10), branches 10 (12), statements 40 (50),
  returns 6 and args 5 stated explicitly, and selects `PLR0911` (too many returns). `standard` and `relaxed` are unchanged.
  A new `max-returns` key joins the `[tool.arborescent.ruff]` overrides, and several pylint limits now share one `[lint.pylint]`
  table (each used to open its own, which is invalid TOML). An existing `ruff.toml` is not overwritten: delete it and run
  `arborescent generate` to adopt the limits. Arborescent's own 30 functions over them are recorded in the baseline to be
  worked down.
- `packages migrate` now rewrites `from <old> import <module>` (also with `as`, several names, `from app import core` for a
  renamed `app.core`, and `from <old> import *`) instead of refusing it: a small LibCST transformer in the adapter rewrites the
  statement before `RenameCommand` runs, keeping every name bound to the same module under the same name (#71). It still
  refuses, with the statements listed and nothing modified, a `from <old> import a, b` that mixes a renamed module with a name
  that is not one from a renamed package, `import <new> as x` for a module renamed to a top-level name (LibCST's rename corrupts
  it), and files that do not parse. `docs/migration-driver.md`.
- Effect rules no longer count a bare parameter default that names an effect (`clock_now=datetime.now`, `new_id=uuid.uuid4`,
  `environ=os.environ`) as a use: it is the injection seam the message asks for. Calls, module-level aliases and a default
  wrapped in a lambda still count. Applies to `clock`, `env`, `identity`, `randomness`, `sleep`, `threads` and `process`; the
  `effect_defaults` (`injection` default, `typed` to require a `Callable`/`Mapping` annotation, `count` for the old behavior) controls it. The scan cache is rebuilt once.

### Added
- Three new effect categories and rules, closing a gap where I/O reaching an inner ring through an otherwise-allowed
  helper import went undetected (#103): `console` (`print`, `input`, `sys.stdout.write`, `sys.stderr.write`;
  `effect-console`), `global` (a function that declares `global x` and then assigns `x`; a read-only `global` is not a
  use; `effect-global`), and `effect-via-import` — a module that imports another module (same scope, not an
  `if TYPE_CHECKING` import) that itself uses, or itself imports something that uses, an effect this module's ring
  forbids, naming the import chain. Clock reads through `time.gmtime`, `time.localtime` and `time.strftime` are now
  also detected. Propagation is module-granularity (a mixed helper taints every importer) and stops at calls on an
  object of unknown type; see docs/configuration.md for the documented limits.
- Function-level call-graph taint (#98), the sharper complement to `effect-via-import`'s module granularity: a
  whole-repository pass resolves, for every function and method, the names it calls (`self.method()`, a same-function
  `x = C(); x.method()` constructor pattern, import aliases, and names re-exported through a package's `__init__.py`),
  then marks a function tainted when it calls an I/O primitive directly or calls another tainted function, iterated to
  a fixed point. The seed list is `taint_seeds` (default: every `effect-*` category except `patch` and `global`, plus a
  `network` primitive list `effect-*` does not cover: `urllib.request`, `http.client`, `http.server`, `socket`). Feeds
  `classify-facts`' "could sit in an inner ring" and "program and library" notes with the specific tainted function
  instead of just the module; informational only, never baselined, skipped under `--changed`. Documented limits (no
  type inference, no `getattr`/decorators/callbacks, no inheritance, module-level only, same-function-only constructor
  tracking, no lazy imports) are in docs/configuration.md.
- `git_hook = true` / `git_hook = false` in `[tool.arborescent]` chooses the `pre-push` hook independently of the preset:
  `true` makes `generate` and `check` install it under any preset, `false` makes them remove an Arborescent-managed one
  (a hook Arborescent did not write is still never touched, in either direction). Previously only the `strict` preset
  installed it, and switching away from `strict` left a stale hook behind. Settable per scope, like `middle_forbid`.
  `ARBORESCENT_SKIP_HOOK=1 git push` skips the hook for one push only, leaving other hooks and the `git_hook` setting
  alone; `git push --no-verify` remains git's own way to skip every hook.
- `construct_only`: `[[tool.arborescent.construct_only]] target = "app.queries.UnfilteredQueries", rings = [...], modules = [...], reason = "..."`
  lets only those modules and rings call a class or factory (the construction-site half of a wiring rule); the new
  `construction-outside-site` rule names the module, ring and line, reports an owner glob or target module that does not exist, and is
  mutation-tested by `selftest`. Re-exported names, `partial(X)` and argument provenance are not followed. The scan cache is rebuilt once (#85).
- `owned_literal`: `[[tool.arborescent.owned_literal]] literal = "APP_CONFIG", modules = [...], rings = [...], reason = "..."` lets only
  those modules (and rings) spell an identifier-like string, such as an environment variable name; the new `literal-outside-owner` rule
  names the module, ring and line, reports an owner glob that matches no module, and is mutation-tested by `selftest`. The scan cache is
  rebuilt once (#112). Not done: putting the variable name into `effect-env` messages.
- A package whose modules still sit beside other packages' modules (a flat layout before a move into a workspace) can be declared:
  `root` may be the target folder when every owned path sets `destination`; the root-coverage error now says so (#114).
- `[[assets]] package = "@root"` gives repository-level files (LICENSE, CI, lock file) to the workspace instead of a package, so they are
  not `package-unowned-asset` and are never extracted. The catalog file is no longer an asset itself (#115).
- `importable_by`: the inverse of `module_forbid_imports`. `"paths" = ["container", "ingest.*"]` lets only those modules import `paths`
  (and its submodules); a module not listed is unrestricted, a stale key or glob is reported, and the new `restricted-import`
  rule is mutation-tested by `selftest` (#111).
- `classify_from` also derives `rings` (innermost first) from the tach.toml's `layers`, and a default `may_import` of every inner ring for
  each, when the policy has no `rings`; explicit `[ring.<name>]` settings still win and an explicit `rings` list is left alone
  (#106).
- The `strict` preset (the default) installs a `pre-push` git hook when you run `generate` or `check`. It runs `arborescent check
  --require-tools --require-profile`, so a push that would fail CI is blocked locally. A `pre-push` hook Arborescent did not write is
  left alone with a warning; `standard` and `relaxed` install nothing. `FileSystem` gained `make_executable`.
- `check --engines core` (same as `--no-tools`) is the documented core mode for a pre-commit hook or a plain test run: only
  Arborescent's own checks run, every skipped engine is listed as `SKIPPED`, and combining it with `--require-tools`,
  `--require-profile` or `--install-tools` exits 2 instead of passing silently. It starts no engine, but still uses git (file list,
  `practices`, `--changed`, `--growth-against`) and checks child policies in a nested core-mode run (#100).
- `dev_tools` policy key and the `dev-tool-import` and `dev-tool-misplaced` rules: folders of developer tooling need no ring,
  may import product code, and are skipped by the ring, external-import and effect rules (unresolvable imports, forbidden
  module names and import cycles are still checked), but product code importing them
  fails. `__arbor__ = {"role": "dev_tool"}` is accepted only below a `dev_tools` path. Tooling keeps its suppression and
  discard inventory and gets its own heading in the report. Tooling is also checked for raw process use (`dev_tools_forbid`, default `["process"]`) and can be limited to chosen product modules (`dev_tools_may_import`, rule `dev-tool-product-import`); `check --list-dev-tools` shows what is covered. The scan cache is rebuilt once (#99).
- `database` and `filesystem` effect categories with `effect-database` and `effect-filesystem` rules, forbiddable per ring with
  `forbid` / `middle_forbid` like the others. Direct references only (`open`, `os`/`glob`
  file calls, `shutil` copy/move/remove, `tempfile` file creators, `Path(...).read_text()` and similar). The innermost ring (and
  `strict` middle rings) forbid them by default like every other category, so an inner-ring module that calls `open(`,
  `shutil` or `sqlite3` is now reported; set `forbid` on the ring to allow it. The scan cache is rebuilt once (#92).
- Test pinning #93: with `classify_from`, a module missing from tach.toml's layers is reported as `unclassified` (it was never
  exempt); no new rule was needed.
- `classify-facts` (information, never baselined, not part of `--require-modularity`): checks a module's `[classify]` ring against
  its facts with three signals: it passes every rule of a more inner ring, it is a class-free leaf that only wires peers to
  inner-ring code, or it has a `__main__` guard and is also imported. It uses imports, effect uses, top-level definitions and a
  new `__main__` guard fact, never names; the scan cache is rebuilt once. Limits are in `docs/configuration.md` (#90).
- `forbidden_modules` policy key (root or per scope) and the `forbidden-module` rule: `check` fails when a first-party module whose
  dotted name matches a `classify`-style glob exists, for a generic package that moved to a pinned dependency and must not
  come back. It never looks at imports, so it does not overlap `forbid_everywhere`, and it fires even for a module that is
  classified or `unclassified` (#78).
- `package-file-relative-path` (information): a module that moves in a migration and reads `__file__` may now resolve a `.env`,
  data folder or sibling-script path from the wrong place. It is exported as a gap and listed by `packages migrate` under
  "review before --yes"; it never blocks. The scan cache is rebuilt once (#83).
- After `check` and `baseline`, one line sizes the baselined `internal-import` entries as importing modules and distinct
  targets, so a shrink-only import cap can be read in modules and not only baseline entries (#75).

## 0.4.0 — 2026-11-01

`packages migrate` and `packages extract` are experimental in this release: they have run on a synthetic monorepo, on
Arborescent itself and, since the first draft, against real repositories (which produced several fixes below), and their
arguments may still change.

### Added
- `middle_forbid = [...]` (top level or per scope) replaces the preset's default of effect categories that middle rings may not
  use, so a `relaxed` policy can enforce effects without the I/O allow-lists `standard` and `strict` also require. A ring's own
  `forbid` still wins (#86).
- Practice `stale-config-path`: a glob or `.py` path in a configured file (a Makefile, CI yaml, pyproject) that matches nothing
  after a move, so a suite silently ran zero tests; also a hatch `packages` entry that does not exist (#89).
- Practice `source-root-drift`: a `sources` entry below no `source_roots` entry, and drift between the policy and the copies in
  `tach.toml` `source_roots`, hatch `sources`/`packages` and pytest `pythonpath` (#91).
- Migration export gap `package-module-rename-mismatch` (error): a module's `target_module` is not the import name its target
  path gives, so imports would break in the new repository. A declared rename that does not match the move is the same gap (#77).
- `tach-invisible-import` (information): a module that imports by a run-time name (`importlib.import_module`, `__import__`) creates
  an edge `tach check` cannot follow, so its pass said nothing about it. It is now listed per module as a `NOTE`, and
  `check --require-visible` fails on each one (`VISIBILITY FAIL`) for repositories that want tach's verdict to be complete (#59).
- `vendored = true` on a package: a read-only copy of code maintained elsewhere. It is exempt from the release-policy gap and
  from derived `pyproject.toml` files, may not combine with a release, history or `unmanaged` policy, and the migration
  export gains a required boolean `vendored` per package (schema v1 updated; `policy` is `null` for such a package) (#59).
- `vendor_roots` and `library_roots`: declare a folder such as `vendor` or `libs` once and every child package becomes a
  source root (`sources`, `source_roots`, and so the generated tach and import-linter files). A `vendor_roots` folder is
  scanned despite its vendor-convention name, and the `[vendor-folder]` failure now names `vendor_roots` and `scan_vendors` (#59).
- Three package rules found by mutation-testing Arborescent's own boundaries: `package-dependency-cycle` (error: packages
  that list each other in `depends_on`; a catalog edit like this used to be certified by `--require-modularity`, because
  `check` only parsed the catalog and the cycle search ran only in `packages validate`, which now shares it),
  `package-unused-dependency` (information: a declared dependency no module imports) and `package-owns-everything`
  (information: one package owns every module; never fails, since size says nothing about quality; #73). `selftest` probes the first two.
- `modularity = "ready" | "report"` and `check --require-modularity`: strict modularity is now separate from strict linting.
  `package_catalog` no longer requires the `strict` preset (a `standard` or `relaxed` repository can be modularity-ready).
  `report` shows package gaps as notes instead of failing; `--require-modularity` fails without a catalog, in `report`
  mode, under `--changed`, or while an error-severity package gap is open (`MODULARITY FAIL`, `CERTIFIED modularity ready`).
  `--require-profile` stays lint and tool-version certification only. Behavior change: a policy that was rejected for
  `package_catalog` with a non-strict preset is now accepted.
- `packages migrate` takes its target directory from `--target` or from a git-ignored local config (`[targets]` in `.arborescent/local.toml`, found through `ARBORESCENT_LOCAL_CONFIG`, a `.env`, or that default) and prints which source supplied it. Where a repository is checked out is machine-specific, so the config is read by this command only and never reaches the catalog, the export, derived files or contracts; `home.repository` stays the committed remote identity.

- `arborescent packages migrate PACKAGE_ID --target DIR`: the migration driver (#67). It supplies a dedicated migration
  library with one package's migration arguments through a port and does not migrate itself. The library is git
  filter-repo (optional extra `arborescent[filterrepo]`); a missing one prints a `SETUP` line with the install command.
  A dry run (default) prints the exact arguments; `--yes` supplies them. It refuses, with no override, while the package
  has an open error gap, an undeclared first-party dependency, or private modules that other packages still import, and
  does nothing for a workspace member. Module renames are reported as not applied (filter-repo does not rewrite
  imports), unless a second port rewrites them: a LibCST adapter (`arborescent[libcst]`) applies the module-name map to the new
  repository only, one `RenameCommand` per module, as an uncommitted change. It refuses (exit 1, statements listed, nothing
  touched) when a `from <old> import <module>` statement is present, because LibCST's output could then still parse while
  naming an unbound name, and fails loudly on any import still naming an old module. The annotation layer cannot import the driver: `module_forbid_imports` in Arborescent's own policy, now
  probed by `selftest` for every configured pattern. `docs/migration-driver.md`.
- Opt-in `package_catalog = "packages.toml"` (any preset): every first-party module and asset must belong to
  exactly one package. New rule ids `package-unassigned-module`, `package-multiply-assigned-module`,
  `package-unowned-asset`, `package-multiply-assigned-asset` and `package-undeclared-dependency` fail the check;
  `package-spans-rings` is information (a `NOTE` line, never failing, never baselined). Assets are claimed by package
  `paths` or ordered `[[assets]]` globs, first match wins. `selftest` probes each rule when the key is set (#52).
- `arborescent packages export`: one read-only, versioned JSON export of the migration arguments of every package
  (identity and `home`, owned modules and assets with target paths and target module names, public surface and bypassing
  modules, declared dependencies, open annotation gaps as named entries) with a published JSON Schema
  (`docs/schemas/migration-export-v1.schema.json`, `arborescent packages schema`). New optional catalog keys: `home`,
  `public`, `externals`, `module_renames`. `release`/`pin`/`history` (#56) and `pyproject` (#60) are reserved slots. No
  tool-specific emitter ships; `docs/migration-export.md` has a `git filter-repo` recipe and the comparison with
  blinkered's `blinkered.toml` (#54).

- Annotation preservation across a split: a package may declare `public` module globs, and the opt-in
  `package_parts` lists extracted part trees (#27) to compare with the catalog. New rule ids
  `package-semantics-drift`, `package-membership-drift`, `package-ring-drift`, `package-public-symbol-dropped` and
  `package-private-import` (the last also runs on the origin without parts). No graph comparison and no test runs;
  `selftest` probes each rule (#55).
- With `package_catalog` set, `arborescent generate` compiles the package assignment into import-linter (one `forbidden`
  contract per package for undeclared packages and for modules outside a declared package's `public` list, and one for
  third-party names its rings do not list) and into tach's per-module `depends_on`, so the engines' own violation output
  is a package's cut list. Tach switches to explicit `depends_on` when the catalog is set (#53).

- Per-package release, pin and history policy in `packages.toml`: `release.pin` (`tag` or `sha`), `release.merge`
  (`merge-commit` only), `release.tag_before_branch_delete`, `history` (`preserve` or `fresh`) and an explicit
  `unmanaged = true`. Values are validated and unknown `release` keys rejected. New rule
  `package-release-policy-missing` names a package with neither a policy nor the marker (workspace members are exempt
  and cannot declare one); `selftest` probes it. The policy fills the `policy` slot of the migration export and the gap
  appears in its `gaps`. Any unknown key on a `[[packages]]` entry is now rejected. Data and checks only: nothing is
  released, pinned or rewritten (#56).
- Opt-in `package_pyproject = true` (needs `package_catalog`): `arborescent generate` creates each missing package
  `pyproject.toml` with the fields the annotations determine (dependencies from the rings' `external` allow-lists through
  the `dependencies` mapping, plus `depends_on`; `[tool.uv.sources]` per sibling; the root `[tool.uv.workspace]
  members`; `source_roots` and `root_packages` tables) and a minimal template; an existing file is never rewritten.
  New information rule `package-pyproject-drift` (a `NOTE`, never failing, never baselined) names a derived field that
  disagrees with the annotations. `selftest` probes it. Where a sibling comes from is its `[packages.home]` (#54), and
  `packages export` fills each package's `pyproject` object with the same derived fields (still `object | null`, no
  schema version bump). A source is `{ workspace = true }` only between two workspace members; otherwise a git source
  (with `subdirectory` for a workspace member), and a git value that is not a URL gets no entry and is reported, never guessed (#60).
- `arborescent packages export`: one read-only, versioned JSON export of the migration arguments of every package
  (identity and `home`, owned modules and assets with target paths and target module names, public surface and bypassing
  modules, declared dependencies, open annotation gaps as named entries) with a published JSON Schema
  (`docs/schemas/migration-export-v1.schema.json`, `arborescent packages schema`). New optional catalog keys: `home`,
  `public`, `externals`, `module_renames`. `release`/`pin`/`history` (#56) and `pyproject` (#60) are reserved slots. No
  tool-specific emitter ships; `docs/migration-export.md` has a `git filter-repo` recipe and the comparison with
  blinkered's `blinkered.toml` (#54).
- Acceptance test for the migration annotations (`tests/test_split_acceptance.py`, fixture `tests/split_fixture.py`): a
  synthetic four-package monorepo (one own-repository package, one workspace member, one package spanning three rings,
  one with an assets folder, one deliberate blocking edge) is split with `git filter-repo` driven only by the JSON export;
  the cut list is the generated import-linter and tach output, and the parts are checked with the preservation rules. It
  skips with a reason where `git filter-repo`, import-linter or tach is not installed; Arborescent does not migrate (#57).

### Changed
- The `external-import` detail now names the first-party module a bare sibling import resembles and says it only resolves when the
  file runs as a script. The rule id is unchanged (#88).
- `packages extract` is a wrapper: it runs the `migrate` pipeline (a migration library such as git filter-repo, then the import
  rewriter) and writes `.arborescent-package.toml` afterwards. It takes `--output` as another name for `--target`, is a dry run
  unless `--yes`, and needs `package_catalog` in the policy. Arborescent no longer copies files itself: `PackageCatalog.extract`,
  the symlink and generated-output handling, `package_copy` and the extraction-time module-identity comparison are removed, and
  `--with-dependencies` is refused (a dependency is a separate package). A path move that changes an import name without a
  declared `module_renames` entry is therefore no longer caught at extraction; nothing checks it yet.
- `check` now runs import-linter with the generated `arborescent-importlinter.toml` (it was written and drift-checked but never
  read, so a hand-written copy of the contracts had to be kept beside it). The file is used only when it carries the
  generated header and the project has no import-linter configuration of its own; a project's own config always wins and
  `generate` still never changes an existing file. Arborescent's own hand-written contract is removed: the generated ones
  (10 here, including the package contract) are a strict superset of it. New optional port extension `RootAwareEngine`.

- `packages.py` is split into cohesive `package_*` modules; behaviour and the `arborescent.packages` names are unchanged,
  and `packages extract` is untouched (#50).

### Fixed

- With tach disabled, the minimum profile now also requires import-linter to have contracts configured: the project's own
  config, or the generated `arborescent-importlinter.toml`.
- Scope-path normalization no longer caches every scanned file path.

## 0.3.0 — 2026-10-31

### Added

- `classify_from = "tach.toml"` (top level or per scope) derives `classify` from tach layers; explicit entries win.
- tach is optional for the minimum profile: `disabled_tools = ["tach"]` passes when import-linter stays enabled and
  installed. `check` warns (advisory) when tach is enabled over several distinct `source_roots`, where tach cannot
  enforce cross-root edges, and the minimum profile then skips tach's layer canary if import-linter is enabled (#41).
- Module-level `__arbor__ = {"ring": "domain"}` annotations take precedence over `classify` globs. Malformed
  annotations and unknown rings report `invalid-arbor-annotation` while falling back to `classify` for enforcement;
  modules without a fallback ring also report `unclassified`.
- `disabled_tools = ["arbor-annotations"]` ignores annotations and their validation findings, uses `classify` alone,
  and prevents minimum-profile certification. `__arbor__` remains a module-level declaration; `package` and
  `prepackage` declarations do not establish scope ownership.
- Named architecture scopes let one root policy govern independently structured libraries and application cores.
  Each scope has its own sources, roots, rings, classifications and public import patterns; cross-scope imports require
  an explicit dependency and a public target. Shared repository code has one source owner, and single-scope policies
  keep their existing meaning.
- `require_arbor_annotations`: an opt-in, per-scope policy flag that turns an unannotated, classify-only module into
  a hard failure (`unannotated-module`) instead of the silent, permanent `classify` fallback. `require_arbor_annotations_exclude`
  exempts module-name globs (vendored or read-only code) without needing a separate scope. `classify` itself is
  unchanged and stays the default, indefinitely supported path; `arborescent annotate` remains the migration tool.

### Fixed

- Generated `tach.toml` now writes `[external] exclude` from `tach_external_exclude` (lazily-imported optional
  extras tach can't see from base dependencies) in both the single-scope and multi-scope generators; the multi-scope
  path previously always wrote an empty exclude list.
- The `unclassified` finding now hints `pkg*` when a `classify` glob names only a parent package (`classify` matches
  whole module names, so `pkg` does not cover `pkg.sub`).
- Scope-path normalization is memoized, removing redundant work in multi-scope scans.

## 0.2.0 — 2026-10-26

### Changed

- Renamed the distribution, CLI, Python import package, policy table, generated baseline and configuration files, and GitHub repository from ArchLint to Arborescent.
- Windows install hints now use valid PowerShell quoting, including interpreter paths with spaces.

## 0.1.0 — 2026-10-26

### Changed

- Fixes after merging the cleanup branches: `python = "3.12.1"` is read as `3.12`; `type_checkers` must be a
  non-empty list of names (an empty list used to crash `generate`); `archlint bench` reports a bad policy as exit 2
  like every other command, applies `--checkers` to the policy and validates them before timing; `Services.engines` has
  no default any more (a forgotten list used to skip import-linter and tach silently); `ports.TypeChecker` extends
  `Engine`; the scanner, practices and selftest share `domain.NOISE_DIRS`; the in-memory file system sorts glob results
  like the real one.
- The config file's shape no longer lives in the domain: `Policy.from_mapping` is now `config.policy_from_mapping`
  (`@group` expansion, `preset`, `io_modules`, defaults). `Policy` checks its own invariants on construction (distinct
  rings, onion rule, `classify` naming known rings), so a hand-built policy cannot be inconsistent. Messages and
  `PolicyError` are unchanged.
- Rule ids live in one place, `archlint.domain.Rule` (a `StrEnum`; the string values, and so baseline keys, are
  unchanged). `selftest.NO_MUTATION` records why a rule has no mutation. `engine.write_generated` now writes the
  generated files (`cli` only prints), and `rules.check_modules` is split into one function per rule. The unused
  `rules.RULES` tuple is gone.

### Added

- `FileSystem` port (`ports`), `LocalFileSystem` (`adapters`) and `FakeFileSystem` (`testing`). Baseline, config, the
  practices, drift, selftest and bench no longer touch the disk themselves; `Services` gains a required `fs` field and
  the functions take it as their first argument. The `application` ring's external list drops `shutil` and `tempfile`
  (`pathlib` stays for `Path` values only; JSON and timing go through `FileSystem.read_json`/`write_json` and a new `Clock` port, `Services.clock`), and a test fails if application code bypasses the port.
- Engine hardening: import-linter and tach are `Engine` adapters (`archlint.engines`) behind a new port, so `run_check`
  no longer hardcodes their commands; an unknown type checker (policy, `--type-checker`, `bench`) is a `PolicyError`
  (exit 2) instead of a traceback; `run_check` always shuts its worker pool down, even if the scan raises.
- Stdlib detection follows the policy's `python` (`3.11` to `3.14`) instead of the interpreter running ArchLint, from a
  data table in the new `archlint.stdlib` (domain ring; refresh steps in `docs/stdlib-table.md`). An unsupported
  `python` is now a policy error. `facts.STDLIB` is gone; use `Policy.stdlib`.
- Documentation: `docs/configuration.md` (every key, rule and practice) and `docs/architecture.md` (ArchLint's rings
  and module table, kept in sync with the policy by `docs-sync`, which is now enabled for this repository).
- Presets: `preset = "strict" | "standard" | "relaxed"` in `[tool.archlint]` (default `strict`, identical to the
  behaviour before presets). They set how much of the external-import allow-list applies (all imports / third-party plus
  I/O stdlib / third-party only) and whether OS branching is limited. Layering and classification are never relaxed.
  `io_modules = [...]` replaces the stdlib set treated as I/O. The I/O set moved from `generate` into the new
  `archlint.presets` (domain ring).
- One `[tool.archlint]` policy (rings, glob classification, per-ring internal and external allow-lists, OS-branching
  rings, entry-script dependencies, practices and circular-import enforcement) used by ArchLint's native checks.
  `archlint generate` optionally scaffolds import-linter, Tach, Ruff and type-checker presets without overwriting
  existing files. `check` reports preset drift as informational, runs the selected tools in parallel, runs one-pass AST
  checks and applies the shrink-only baseline (`archlint baseline`). `selftest` mutation-tests the rules; `bench` times
  every engine.
- Ruff integration as a first-class engine using project-owned Ruff configuration, optional preset generation and
  minimum-profile canaries. Profile v1 pins Ruff and Tach versions and verifies that required Ruff rules are effective.
- Optional ArchLint minimum-profile certification. Certification requires the minimum native architecture policy and
  verified Ruff and Tach checks; users can keep a project consistent with a weaker custom policy without receiving
  certification. `forbid_circular_imports` defaults to true and is required by the minimum profile.
- Effect facts and per-ring effect rules for ambient clock, environment, identities, randomness, sleeping, threads,
  processes, dynamic imports and test patching. Alias-aware AST findings remain scoped to the ring policy.
- Strict first-party coverage and a `discover` command for unclassified files, noise-directory checks, fingerprinted
  vendor-folder exclusions, ratcheted wildcard-ring findings and shrink-only baselines with explicit adoption or
  reasoned growth logs.
- Report-only logical-line size suggestions, plus inventories that ratchet suppression directives and reasoned
  `discard()` calls.
- `install-tools` and `check --install-tools` for explicit missing-checker setup, including interpreter-aware installs,
  version-constrained requirements and Poetry's `archlint` development dependency group.
  Repository practices: gitignore-shadow, sibling-versions, secrets-guard, docs-sync, crlf, undeclared-imports.
- Measured on Windows (cold/warm seconds; small = 13 modules, medium = 314, large = 1344; type errors are inflated
  because the copies have no virtualenv): ArchLint own checks 0.02/0.01, 0.80/0.10, 2.69/0.35; import-linter
  0.4/0.3, 0.4/0.4, 0.6/0.6; tach 0.5/0.5, 0.7/0.7, 1.1/1.1; pyright 2.5/2.1, 12.2/11.6, 36.9/36.2; basedpyright
  1.4/1.3, 10.8/10.9, 35.7/35.9; ty 0.12/0.14, 0.25/0.22, 0.78/0.68; pyrefly 0.31/0.29, 0.53/0.51, 0.90/0.80; whole
  `check` (parallel, pyright) 2.0/2.1, 11.4/11.3, 36.2/36.4. The type checker dominates; ty and pyrefly are 15-50x
  faster.

### Fixed

- The generated pyright config no longer sets `reportImportCycles` (measured 100x slowdown).
