"""``ports.rust``: traits of the configured crates are ports, ``impl`` blocks implement them, the list and findings are shared."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from arborescent_helpers import mini_policy, services, write_files

from arborescent.cli_ports import run_ports
from arborescent.config import policy_from_mapping
from arborescent.domain import PolicyError, Rule
from arborescent.engine import run_own
from arborescent.rust_port_reader import rust_ports
from arborescent.rust_syntax import RustSyntaxError, parse_items
from arborescent.selftest import selftest

MANIFEST = '[package]\nname = "demo-app"\nversion = "0.1.0"\n'
CLOCK = "pub trait Clock {\n    fn now(&self) -> u64;\n}\n"
REAL = "use crate::Clock;\n\npub struct SystemClock;\n\nimpl Clock for SystemClock {\n    fn now(&self) -> u64 { 0 }\n}\n"
LIST = "docs/ports.md"


def crate(lib: str, **more: str) -> dict[str, str]:
    return {"Cargo.toml": MANIFEST, "src/lib.rs": lib, **{f"src/{name}.rs": body for name, body in more.items()}}


def ports(files: dict[str, str], folders: tuple[str, ...] = (".",)) -> dict[str, list[str]]:
    found = rust_ports(files, folders)
    assert found.problems == ()
    return {record.name: [each.name for each in record.implementations] for record in found.records}


@pytest.mark.parametrize(
    "lib",
    [
        CLOCK + "struct A;\nimpl Clock for A { fn now(&self) -> u64 { 0 } }",
        CLOCK + "struct A;\nunsafe impl self::Clock for self::A {}",
        CLOCK + "struct A;\nimpl ::demo_app::Clock for A {}",
        CLOCK + "struct A;\nmod m { use super::{Clock as C, A}; impl C for A {} }",
        CLOCK + "struct A;\nmod m { use super::*; impl Clock for A {} }",
        CLOCK + "struct A;\nmod m { use crate as root; impl root::Clock for super::A {} }",
        CLOCK + "struct A;\nmod m { pub mod n { pub use crate::Clock; } use n::Clock; impl Clock for crate::A {} }",
        "pub mod t { " + CLOCK + " }\npub use t::Clock;\nstruct A;\nimpl Clock for A {}",
    ],
)
def test_an_impl_reaches_its_trait_however_the_path_is_written(lib: str) -> None:
    ((name, found),) = ports(crate(lib)).items()
    assert name.endswith("::Clock") and [each.rpartition("::")[2] for each in found] == ["A"]


@pytest.mark.parametrize(
    "extra",
    [
        "",
        "struct A;\nimpl other::Clock for A {}",
        "struct A;\nimpl std::fmt::Display for A {}",
        "struct A;\nimpl !Clock for A {}",
        "struct A;\n#[cfg(test)]\nimpl Clock for A {}",
        "struct A;\n#[cfg(all(test, unix))]\nmod m { impl crate::Clock for crate::A {} }",
        "struct FakeClock;\nimpl Clock for FakeClock {}",
        "struct A;\nmod fakes { impl crate::Clock for crate::A {} }",
        "// impl Clock for A {}\n/* /* nested */ impl Clock for B {} */",
        'const A: &str = "impl Clock for A {}";\nconst B: &str = r#"quote " impl Clock for B {}"#;',
        "macro_rules! m { ($t:ty) => { impl Clock for $t {} }; }\nm!(u8);",
        "fn f() { struct A; impl Clock for A {} }",
    ],
)
def test_what_does_not_implement_a_trait(extra: str) -> None:
    assert ports(crate(CLOCK + extra)) == {"demo_app::Clock": []}


def test_cfg_that_can_hold_outside_tests_counts() -> None:
    lib = CLOCK + '#[cfg(any(test, feature = "x"))]\nstruct A;\n#[cfg(not(test))]\nimpl Clock for A {}'
    assert ports(crate(lib)) == {"demo_app::Clock": ["demo_app::A"]}


def test_implementing_types_keep_their_arguments_and_blankets_their_bounds() -> None:
    lib = CLOCK + (
        "use std::fs::File;\nstruct W<T>(T);\n"
        "impl Clock for W<u8> {}\nimpl<'a> Clock for &'a File {}\nimpl<T: Copy + Send> Clock for T where T: Sync {}\n"
        "impl Clock for Vec<(u8, [u8; 4])> {}\nimpl<const N: usize> Clock for [u8; N] {}"
    )
    (found,) = rust_ports(crate(lib), (".",)).records
    assert {(each.name, each.how) for each in found.implementations} == {
        ("demo_app::W<u8>", "impl"), ("&'a File", "impl"), ("T: Copy + Send + Sync", "blanket"),
        ("Vec<(u8, [u8; 4])>", "impl"), ("[u8; N]", "impl"),
    }


def test_what_is_not_a_port() -> None:
    lib = "trait Marker {}\ntrait Data { type Item; const N: u8; }\n#[cfg(test)]\ntrait T { fn f(); }\nfn f() { trait L { fn f(); } }"
    assert ports(crate(lib)) == {}
    assert ports(crate("pub(crate) trait P { fn f() {} }")) == {"demo_app::P": []}


def test_modules_are_followed_from_the_roots() -> None:
    files = crate(
        "mod a;\nmod b;\n#[path = \"elsewhere.rs\"]\nmod c;\nmod d { mod e; }\n#[cfg(test)]\nmod t;",
        a="mod inner;\n" + CLOCK, elsewhere=CLOCK, t=CLOCK, unused=CLOCK,
    )
    files |= {"src/a/inner.rs": CLOCK, "src/b/mod.rs": CLOCK, "src/d/e.rs": CLOCK}
    assert sorted(ports(files)) == [f"demo_app::{name}::Clock" for name in ("a", "a::inner", "b", "c", "d::e")]


@pytest.mark.parametrize(
    "lib",
    [
        "cfg_if::cfg_if! {\n if #[cfg(unix)] { mod a; } else { mod b; }\n}",
        "cfg_io! {\n /// Docs.\n pub(crate) mod a;\n #[cfg(unix)]\n pub mod b;\n}",
        "macro_rules! root { () => { pub mod a; pub mod b; } }\nroot!();",
        "mod def;\nroot!();",
        "cfg_x! { mod a; mod b; }",
    ],
)
def test_modules_a_macro_declares_are_read(lib: str) -> None:
    files = crate(lib, a=CLOCK, b=CLOCK, **{"def": "macro_rules! root { () => { mod a; mod b; }; }"})
    assert sorted(ports(files)) == ["demo_app::a::Clock", "demo_app::b::Clock"]


def test_a_macro_keeps_test_only_modules_out_and_templates_unread() -> None:
    lib = (
        "cfg_if! { if #[cfg(test)] { mod a; } }\n#[cfg(test)]\ncfg_x! { mod b; }\n"
        "macro_rules! never { () => { mod c; } }\nmacro_rules! m { ($n:ident) => { mod $n; } }\n"
        "macro_rules! t { () => { mod d; } }\n#[cfg(test)]\nt!();"
    )
    assert ports(crate(lib, a=CLOCK, b=CLOCK, c=CLOCK, d=CLOCK)) == {}


def test_two_declarations_of_one_module_are_both_read() -> None:
    lib = CLOCK + (
        'cfg_if! { if #[cfg(unix)] { #[path = "unix.rs"] mod imp; } else { #[path = "other.rs"] mod imp; } }'
    )
    each = "pub struct {0};\nimpl crate::Clock for {0} {{}}"
    found = ports(crate(lib, unix=each.format("Unix"), other=each.format("Other")))
    assert found == {"demo_app::Clock": ["demo_app::imp::Other", "demo_app::imp::Unix"]}


def test_a_workspace_stands_for_its_members_and_crates_see_each_other() -> None:
    files = {
        "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\nexclude = ["crates/old"]\n',
        "crates/core/Cargo.toml": '[package]\nname = "core-api"\n',
        "crates/core/src/lib.rs": CLOCK,
        "crates/app/Cargo.toml": '[package]\nname = "app"\n',
        "crates/app/src/main.rs": "use core_api::Clock;\nstruct A;\nimpl Clock for A {}\nfn main() {}",
        "crates/old/Cargo.toml": '[package]\nname = "old"\n',
        "crates/old/src/lib.rs": CLOCK,
    }
    assert ports(files) == {"core_api::Clock": ["app::A"]}


def test_a_binary_beside_its_library_shares_the_modules_it_redeclares() -> None:
    files = crate("pub mod clock;", clock=CLOCK)
    files["src/main.rs"] = "mod clock;\nstruct A;\nimpl clock::Clock for A {}\nfn main() {}"
    assert ports(files) == {"demo_app::clock::Clock": ["demo_app_bin::A"]}


def test_descriptions_come_from_doc_comments() -> None:
    lib = (
        "mod a;\nmod b;\nmod c;\n",
        "/// Tells the time.\n///\n/// More.\n#[derive(Debug)]\n" + CLOCK,
        "//! The only port here.\n" + CLOCK,
        "/** Block\n * doc. */\n" + CLOCK + "#[doc = \"Attribute.\"]\ntrait Other { fn f(); }",
    )
    found = rust_ports(crate(lib[0], a=lib[1], b=lib[2], c=lib[3]), (".",))
    assert {record.name.removeprefix("demo_app::"): record.doc for record in found.records} == {
        "a::Clock": "Tells the time.", "b::Clock": "The only port here.", "c::Clock": "Block doc.", "c::Other": "Attribute.",
    }


@pytest.mark.parametrize("source", ['const A: &str = "open;', "/* open", 'r#"open"', "fn f() { ", "}", "( ]"])
def test_a_file_that_cannot_be_read_through_is_reported(source: str) -> None:
    with pytest.raises(RustSyntaxError):
        parse_items(source)
    assert [path for path, _ in rust_ports(crate(source), (".",)).problems] == ["src/lib.rs"]


def test_lexing_the_awkward_literals() -> None:
    parse_items("#!/usr/bin/env run\n" + r"""fn f<'a>(x: &'a u8) { let _ = ('{', '\'', '\u{7d}', b'}', br"}", c"}", '_', r#type); }""")


def test_a_folder_without_a_manifest_is_a_policy_error() -> None:
    with pytest.raises(PolicyError, match=r"no Cargo\.toml"):
        rust_ports(crate(CLOCK), ("tools",))
    with pytest.raises(PolicyError, match="not valid TOML"):
        rust_ports({"Cargo.toml": "["}, (".",))


@pytest.mark.parametrize("files", [{"Cargo.toml": MANIFEST}, {"Cargo.toml": "[workspace]\nmembers = [\"gone/*\"]\n"}])
def test_a_folder_with_nothing_to_read_is_a_policy_error(files: dict[str, str]) -> None:
    with pytest.raises(PolicyError, match="no crate"):
        rust_ports(files, (".",))


def rust_policy(**more: Any) -> Any:
    return mini_policy(ports={"rust": ["."], **more})


def run(root: Path, **more: Any) -> list[tuple[str, str]]:
    found, _ = run_own(rust_policy(**more), root, services(), practices=False)
    return [(v.subject, v.detail) for v in found if v.rule in (Rule.PORT_BINDING, Rule.PORT_LIST_STALE)]


NOBODY = [("demo_app::Clock", "discovered port has no production implementor")]


def test_check_finds_rust_ports_and_takes_allowances(repo: Path) -> None:
    write_files(repo, crate(CLOCK))
    assert run(repo) == NOBODY
    assert run(repo, allow=[{"port": "demo_app::Clock", "reason": "the host implements it"}]) == []
    write_files(repo, crate("mod real;\n" + CLOCK, real=REAL))
    assert run(repo) == []
    stale = run(repo, allow=[{"port": "demo_app::Clock", "reason": "old"}, {"port": "demo_app::Gone", "reason": "old"}])
    assert [subject for subject, _ in stale] == ["demo_app::Clock", "demo_app::Gone"]


def test_check_reports_an_unreadable_file_and_the_list_is_not_written(repo: Path) -> None:
    write_files(repo, crate("mod bad;\n", bad="fn f() {"))
    ((subject, detail),) = run(repo)
    assert subject == "src/bad.rs" and "unclosed" in detail
    with pytest.raises(PolicyError, match=r"src/bad\.rs"):
        run_ports(rust_policy(list=LIST), repo, services())
    assert not (repo / LIST).exists()


def test_excluded_rust_files_are_not_read(repo: Path) -> None:
    write_files(repo, crate("mod generated;\n" + CLOCK, generated="trait G { fn g(); }"))
    found, _ = run_own(mini_policy(ports={"rust": ["."]}, exclude=["src/generated.rs"]), repo, services(), practices=False)
    assert [v.subject for v in found if v.rule == Rule.PORT_BINDING] == ["demo_app::Clock"]


def test_the_list_holds_both_languages(repo: Path) -> None:
    write_files(repo, crate("mod real;\n/// Tells the time.\n" + CLOCK, real=REAL))
    write_files(repo, {"app/ports.py": "from typing import Protocol\n\n\nclass Store(Protocol):\n    def get(self) -> int: ...\n"})
    assert (Path(LIST).as_posix(), "the port list is missing") in run(repo, list=LIST)
    assert run_ports(rust_policy(list=LIST), repo, services()) == 0
    text = (repo / LIST).read_text(encoding="utf-8")
    assert "## `app.ports.Store`" in text
    assert "## `demo_app::Clock`\n\nTells the time.\n\n- `demo_app::real::SystemClock` (impl)\n" in text
    assert [subject for subject, _ in run(repo, list=LIST)] == ["app.ports.Store"]


def test_selftest_proves_both_rules_bite_on_rust(repo: Path) -> None:
    write_files(repo, crate("mod real;\n" + CLOCK, real=REAL))
    assert run_ports(rust_policy(list=LIST), repo, services()) == 0
    report = selftest(rust_policy(list=LIST), repo, services())
    assert {name for name in report.killed if "trait" in name} == {
        "[port-binding] a new trait that nothing implements", "[port-list-stale] a new trait the list does not mention",
    }
    assert not [name for name in report.survived if "port" in name]


@pytest.mark.parametrize("rust", ["src", [1], [""], ["../x"], ["/x"], ["a\0"]])
def test_a_malformed_rust_setting_is_rejected(rust: Any) -> None:
    with pytest.raises(PolicyError, match=r"ports\.rust"):
        policy_from_mapping({"rings": ["domain"], "ports": {"rust": rust}})
