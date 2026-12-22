"""``[tool.arborescent.ports]``: ports are found, not declared; each needs an implementation or a reason; the list stays current."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from arborescent_helpers import MINI, mini_policy, services, write_files

from arborescent.adapters import FsScanner
from arborescent.cli_ports import run_ports
from arborescent.config import policy_from_mapping
from arborescent.domain import PolicyError, Rule, Violation
from arborescent.engine import run_own
from arborescent.facts import MethodShape, extract
from arborescent.port_reader import accepts
from arborescent.selftest import plan, selftest

HEADER = "from __future__ import annotations\n\nfrom typing import Protocol\n\n\n"
PORTS = HEADER + 'class Clock(Protocol):\n    """Tells the time.\n\n    More words.\n    """\n\n    def now(self, zone: str) -> float: ...\n'
REAL = "class SystemClock:\n    def now(self, zone: str) -> float:\n        return 0.0\n"
LIST = "docs/ports.md"


def files(port: str = PORTS, **modules: str) -> dict[str, str]:
    return {"app/ports.py": port, **{f"app/{name}.py": body for name, body in modules.items()}}


def policy(ports: dict[str, Any] | None = None, **more: Any) -> Any:
    return mini_policy(ports={} if ports is None else ports, **more)


def run(root: Path, ports: dict[str, Any] | None = None, only: frozenset[str] | None = None, **more: Any) -> list[Violation]:
    found, _ = run_own(policy(ports, **more), root, services(), only, practices=False)
    return [v for v in found if v.rule in (Rule.PORT_BINDING, Rule.PORT_LIST_STALE)]


def details(found: list[Violation]) -> list[tuple[str, str]]:
    return [(v.subject, v.detail) for v in found]


def write_list(root: Path, ports: dict[str, Any] | None = None, **more: Any) -> str:
    assert run_ports(policy(ports if ports is not None else {"list": LIST}, **more), root, services()) == 0
    return (root / LIST).read_text(encoding="utf-8")


NOBODY = [("app.ports.Clock", "discovered port has no production implementor")]


def test_a_port_needs_no_declaration(repo: Path) -> None:
    write_files(repo, files(adapters="VALUE = 1\n"))
    assert details(run(repo)) == NOBODY
    write_files(repo, files(adapters=REAL))
    assert run(repo) == []


def test_without_the_table_nothing_is_discovered(repo: Path) -> None:
    write_files(repo, files(adapters="VALUE = 1\n"))
    found, _ = run_own(mini_policy(), repo, services(), practices=False)
    assert not [v for v in found if v.rule == Rule.PORT_BINDING]


def test_several_implementations_do_not_fail_discovery(repo: Path) -> None:
    write_files(repo, files(adapters=REAL, main=REAL.replace("SystemClock", "Other")))
    assert run(repo) == []


@pytest.mark.parametrize(
    "body",
    [
        # a module whose functions are the methods
        "def now(zone: str) -> float:\n    return 0.0\n",
        "class A:\n    def now(self, zone, tz=None):\n        return 0.0\n",
        "class A:\n    def now(self, *args, **kwargs):\n        return 0.0\n",
        "class A:\n    @staticmethod\n    def now(zone):\n        return 0.0\n",
        # a decorator may change the signature, so it is not judged
        "import functools\n\n\nclass A:\n    @functools.lru_cache\n    def now(self):\n        return 0.0\n",
        "class A:\n    def __init__(self):\n        self.now = lambda zone: 0.0\n",
        "from typing import Callable\n\n\nclass A:\n    now: Callable[[str], float]\n",
    ],
)
def test_what_implements_a_protocol(repo: Path, body: str) -> None:
    write_files(repo, files(adapters=body))
    assert run(repo) == []


@pytest.mark.parametrize(
    "body",
    [
        "class A:\n    def now(self):\n        return 0.0\n",  # the port passes a zone
        "class A:\n    def now(self, where):\n        return 0.0\n",  # not callable by the port's name
        "class A:\n    def now(self, zone, other):\n        return 0.0\n",  # needs more than the port gives
        "def now() -> float:\n    return 0.0\n",
        "from app.main import now\n",  # an import is not an implementation
        "now = None\n",
        "class A:\n    now: str\n",  # plain data cannot be called
        "class A:\n    now: dict[str, int] | None = None\n",
        "from typing import Optional\n\n\nclass A:\n    now: Optional[str] = None\n",
    ],
)
def test_what_does_not_implement_it(repo: Path, body: str) -> None:
    write_files(repo, files(adapters=body))
    assert details(run(repo)) == NOBODY


@pytest.mark.parametrize(
    ("port", "call", "fits"),
    [
        ("(self, a, b=1)", "(self, a, b)", False),
        ("(self, a, b=1)", "(self, a, b=2, c=3)", True),
        ("(self, a, /)", "(self, x)", True),
        ("(self, *, a)", "(self, a)", True),
        ("(self, *, a)", "(self, **kw)", True),
        ("(self, *, a=1)", "(self)", False),
        ("(self, *args)", "(self, a=1)", False),
        ("(self, a)", "(self, *args)", False),
        ("(self)", "(self, *, a)", False),
    ],
)
def test_signature_compatibility(port: str, call: str, fits: bool) -> None:
    def shape(parameters: str) -> MethodShape:
        return extract(f"class A:\n    def f{parameters}: ...\n").classes[0].methods[0]

    assert accepts(shape(port), shape(call)) is fits


@pytest.mark.parametrize(
    "port",
    [
        "class Row(Protocol):\n    name: str\n",  # data only
        "class Row(Protocol):\n    @property\n    def name(self) -> str: ...\n",
        "class _Private(Protocol):\n    def go(self) -> None: ...\n",
        "class Callback(Protocol):\n    def __call__(self) -> None: ...\n",  # a plain function implements it
        "class Plain:\n    def go(self) -> None: ...\n",
    ],
)
def test_what_is_not_discovered(repo: Path, port: str) -> None:
    write_files(repo, files(HEADER + port))
    assert run(repo) == []


def test_a_class_with_an_abstract_method_is_a_port_that_only_subclasses_implement(repo: Path) -> None:
    port = "import abc\n\n\nclass Store(abc.ABC):\n    @abc.abstractmethod\n    def save(self) -> None: ...\n"
    write_files(repo, files(port, adapters="def save() -> None: ...\n\n\nclass A:\n    def save(self) -> None: ...\n"))
    assert details(run(repo)) == [("app.ports.Store", "discovered port has no production implementor")]
    write_files(repo, files(port, adapters="from app.ports import Store\n\n\nclass A(Store):\n    def save(self) -> None: ...\n"))
    assert run(repo) == []


def test_ports_in_test_modules_are_left_out(repo: Path) -> None:
    write_files(repo, {"app/fakes.py": PORTS, "app/testing.py": PORTS})
    assert run(repo) == []


def test_an_allowance_excuses_and_goes_stale(repo: Path) -> None:
    allow = {"allow": [{"port": "app.ports.Clock", "reason": "bound by the host application"}]}
    write_files(repo, files(adapters="VALUE = 1\n"))
    assert run(repo, allow) == []
    write_files(repo, files(adapters=REAL))
    assert [d for _, d in details(run(repo, allow))] == ["`ports.allow`: 'app.ports.Clock' has a production implementor, remove the entry"]
    gone = {"allow": [{"port": "app.ports.Gone", "reason": "x"}]}
    assert [d for _, d in details(run(repo, gone))] == ["`ports.allow`: 'app.ports.Gone' is not a discovered port"]


def test_a_port_binding_entry_judges_its_port_alone(repo: Path) -> None:
    write_files(repo, files(adapters="VALUE = 1\n"))
    binding = [{"port": "app.ports.Clock"}]
    assert [d for _, d in details(run(repo, port_binding=binding))] == ["declared port has no production implementor"]
    both = run(repo, {"allow": [{"port": "app.ports.Clock", "reason": "x"}]}, port_binding=binding)
    assert "`ports.allow`: 'app.ports.Clock' is judged by its `port_binding` entry, remove this one" in [v.detail for v in both]


def test_the_list_names_each_port_its_doc_and_what_implements_it(repo: Path) -> None:
    extra = '\n\nclass Store(Protocol):\n    def save(self) -> None: ...\n'
    write_files(repo, files(PORTS + extra, adapters=REAL, main="def now(zone):\n    return 0.0\n"))
    text = write_list(repo, {"list": LIST, "allow": [{"port": "app.ports.Store", "reason": "later"}]})
    assert "## `app.ports.Clock`\n\nTells the time.\n\n- `app.adapters.SystemClock` (class)\n- `app.main` (module)\n" in text
    assert "## `app.ports.Store`\n\n(no docstring)\n\n- no production implementation: later\n" in text
    assert "More words" not in text and str(repo) not in text


def test_the_module_docstring_stands_in_only_for_a_modules_only_port(repo: Path) -> None:
    lone = '"""Where time comes from."""\n\n' + PORTS.split("class Clock")[0].replace("from __future__ import annotations\n\n", "") + "class Clock(Protocol):\n    def now(self) -> float: ...\n"
    write_files(repo, files(lone))
    assert "Where time comes from." in write_list(repo)
    write_files(repo, files(lone + "\n\nclass Store(Protocol):\n    def save(self) -> None: ...\n"))
    assert "Where time comes from." not in write_list(repo)


def test_a_missing_or_old_list_fails_until_written(repo: Path) -> None:
    write_files(repo, files(adapters=REAL))
    setting = {"list": LIST}
    assert details(run(repo, setting)) == [(LIST, "the port list is missing")]
    write_list(repo)
    assert run(repo, setting) == []
    (repo / LIST).write_bytes((repo / LIST).read_bytes().replace(b"\n", b"\r\n"))
    assert run(repo, setting) == []
    write_files(repo, files(adapters=REAL, main=REAL.replace("SystemClock", "Other")))
    assert details(run(repo, setting)) == [(LIST, "the port list is out of date")]
    assert run(repo, setting, only=frozenset({"app/main.py"})) == []


def test_printing_without_a_configured_list(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write_files(repo, files(adapters=REAL))
    assert run_ports(mini_policy(), repo, services()) == 0
    assert "`app.adapters.SystemClock` (class)" in capsys.readouterr().out


@pytest.mark.parametrize(
    "table",
    [
        [],
        {"lists": "a.md"},
        {"list": ""},
        {"list": "/etc/ports.md"},
        {"list": "../ports.md"},
        {"list": "C:\\ports.md"},
        {"list": "a\x00b"},
        {"list": "docs/"},
        {"allow": {}},
        {"allow": [{"port": "app.ports.Clock"}]},
        {"allow": [{"port": "app.ports.Clock", "reason": "  "}]},
        {"allow": [{"port": "Clock", "reason": "x"}]},
        {"allow": [{"port": "app.ports.Clock", "reason": "x"}] * 2},
    ],
)
def test_a_malformed_table_is_rejected(table: Any) -> None:
    with pytest.raises(PolicyError, match="ports"):
        policy_from_mapping({**MINI, "ports": table})


def test_the_setting_applies_with_scopes(repo: Path) -> None:
    write_files(repo, {"libs/a/src/alpha/__init__.py": "", "libs/a/src/alpha/ports.py": PORTS})
    scoped = policy_from_mapping({"ports": {}, "scopes": {
        "a": {"sources": ["libs/a/src/alpha"], "source_roots": ["libs/a/src"], "rings": ["core"], "classify": {"alpha*": "core"}},
    }})
    found, _ = run_own(scoped, repo, services(), practices=False)
    assert [v.subject for v in found if v.rule == Rule.PORT_BINDING] == ["alpha.ports.Clock"]


def test_facts_survive_the_scan_cache(repo: Path, tmp_path: Path) -> None:
    write_files(repo, files(adapters=REAL))
    svc = services(cache=tmp_path / "cache")
    first = run_own(policy(), repo, svc, practices=False)[1]
    second = run_own(policy(), repo, svc, practices=False)[1]
    assert second.parsed == 0
    assert second.modules["app.ports"].facts.classes == first.modules["app.ports"].facts.classes
    assert second.modules["app.adapters"].facts.module_shape == first.modules["app.adapters"].facts.module_shape


def test_selftest_proves_both_rules_bite(repo: Path) -> None:
    write_files(repo, files(adapters=REAL))
    write_list(repo)
    declared = policy({"list": LIST})
    mutations, _ = plan(declared, FsScanner().scan(declared, repo))
    assert {m.rule for m in mutations} >= {Rule.PORT_BINDING, Rule.PORT_LIST_STALE}
    report = selftest(declared, repo, services())
    assert not any("port-" in item for item in report.survived)
