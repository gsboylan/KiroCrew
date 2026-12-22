"""An agent spec can name the program file that its shell grants vouch for.

An entry of the spec's own shell patterns that is exactly an absolute path names a
file. A program whose real path is named skips the shadow refusal and the pin. Every
other check of :mod:`kiro_crew.name_grant` still runs. The check refuses the file after
its bytes change.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from test_name_grant import _program, world  # noqa: F401

from kiro_crew import name_grant, name_grant_lookup, name_grant_named, platform_compat
from kiro_crew.acp import kas_permissions
from kiro_crew.acp.types import AcpEvent
from kiro_crew.platform import allowed_commands
from kiro_crew.providers.base import EVENT_PERMISSION_REQUEST

pytestmark = pytest.mark.skipif(
    platform_compat.IS_WINDOWS,
    reason="resolution fixtures rely on the POSIX execute bit and a ':'-joined PATH",
)

#: The longest entry that :func:`allowed_commands.named_program_path` reads.
_LONGEST_ENTRY = "/" + "a" * (allowed_commands.MAX_PATTERN_LENGTH - 1)

#: The owner predicate as the module defines it, read before ``_any_owner`` replaces it.
_DEFINED_TRUSTED_OWNER = name_grant_lookup._trusted_owner


@pytest.fixture(autouse=True)
def _clear_records():
    """Each test starts with no pins and no named-file records."""
    name_grant._PINS.clear()
    name_grant_named._NAMED.clear()
    yield
    name_grant._PINS.clear()
    name_grant_named._NAMED.clear()


@pytest.fixture(autouse=True)
def _any_owner(monkeypatch):
    """Accept every owner, so no verdict depends on who owns the temporary
    directory's ancestors on the host. The owner test sets its own rule."""
    monkeypatch.setattr(name_grant_lookup, "_trusted_owner", lambda uid: True)


@pytest.fixture
def tree(world):  # noqa: F811
    """``(system_dir, user_dir)`` of the hermetic search path that ``world`` builds."""
    return world


def _keg(tree, name: str, version: str) -> tuple[str, str]:
    """A Homebrew-style keg file linked from the first search-path directory.

    Returns ``(link, real)``, the link on the search path and the real file under
    ``Cellar/<name>/<version>/bin``.
    """
    _system_dir, user_dir = tree
    real = _program(user_dir.parent / "Cellar" / name / version / "bin", name)
    link = user_dir / name
    link.symlink_to(real)
    return str(link), real


def _script(directory: Path, name: str, interpreter: str) -> str:
    """An executable script *directory*/*name* whose shebang line names *interpreter*."""
    directory.mkdir(parents=True, exist_ok=True)
    script = directory / name
    script.write_text(f"#!{interpreter}\nprint({name!r})\n")
    script.chmod(0o700)
    return str(script)


def _event(command: str, **fields) -> AcpEvent:
    return AcpEvent(
        kind=EVENT_PERMISSION_REQUEST,
        request_id="rq1",
        title=command,
        is_shell=True,
        raw_tool_params={"command": command},
        options=[{"id": "approve"}],
        **fields,
    )


def _code(command: str, named: frozenset[str] = frozenset()) -> str | None:
    refusal = name_grant.name_grant_refusal(command, named=named)
    return None if refusal is None else refusal.code


def _detail(command: str, named: frozenset[str]) -> str:
    refusal = name_grant.name_grant_refusal(command, named=named)
    assert refusal is not None
    return refusal.detail


class TestIdentification:
    """A named real path identifies the file that the name resolves to."""

    def test_a_named_shadowing_copy_passes(self, tree):
        system_dir, _user_dir = tree
        _program(system_dir, "git")
        _link, real = _keg(tree, "git", "2.47.1")
        assert _code("git status") == name_grant.SHADOWED
        assert _code("git status", frozenset({real})) is None
        assert not name_grant._PINS

    def test_a_named_file_the_system_lacks_needs_no_pin(self, tree):
        _link, real = _keg(tree, "gh", "2.103.3")
        assert _code("gh pr view") == name_grant.UNWITNESSED
        assert _code("gh pr view", frozenset({real})) is None
        assert not name_grant._PINS

    def test_naming_the_link_identifies_nothing(self, tree):
        system_dir, _user_dir = tree
        _program(system_dir, "git")
        link, _real = _keg(tree, "git", "2.47.1")
        assert _code("git status", frozenset({link})) == name_grant.SHADOWED

    def test_an_upgrade_that_moves_the_file_needs_approval_again(self, tree):
        system_dir, user_dir = tree
        _program(system_dir, "git")
        link, real = _keg(tree, "git", "2.47.1")
        named = frozenset({real})
        assert _code("git status", named) is None
        upgraded = _program(user_dir.parent / "Cellar" / "git" / "2.48.0" / "bin", "git")
        os.unlink(link)
        os.symlink(upgraded, link)
        assert _code("git status", named) == name_grant.SHADOWED

    def test_a_spelled_path_to_a_named_file_needs_no_pin(self, tree):
        link, real = _keg(tree, "gh", "2.103.3")
        assert _code(f"{link} pr view") == name_grant.UNWITNESSED
        assert _code(f"{link} pr view", frozenset({real})) is None

    def test_a_versioned_file_name_answers_to_its_program(self, tree):
        system_dir, user_dir = tree
        _program(system_dir, "python3")
        real = _program(user_dir.parent / "Cellar" / "python" / "3.15.2" / "bin", "python3.15")
        (user_dir / "python3").symlink_to(real)
        assert _code("python3 --version", frozenset({real})) is None


class TestIdentityRecord:
    """The first identification records the file. Changed bytes refuse."""

    def test_changed_bytes_refuse_until_a_person_approves(self, tree):
        _link, real = _keg(tree, "gh", "2.103.3")
        named = frozenset({real})
        assert _code("gh pr view", named) is None
        Path(real).write_bytes(b"\x7fELF\x02\x01\x01\x00 other bytes\n")
        assert _code("gh pr view", named) == name_grant.IDENTITY_CHANGED
        name_grant.pin_human_approval("gh pr view", spec_patterns=("gh .*", real))
        assert _code("gh pr view", named) is None

    def test_an_approval_the_spec_does_not_grant_records_nothing(self, tree):
        _link, real = _keg(tree, "gh", "2.103.3")
        name_grant.pin_human_approval("gh pr view")
        name_grant.pin_human_approval("gh pr view", spec_patterns=("gh status.*", real))
        assert not name_grant_named._NAMED

    def test_an_approval_witnesses_the_interpreter_of_a_named_shadowing_script(self, tree):
        system_dir, user_dir = tree
        _program(system_dir, "pip3")
        keg_bin = user_dir.parent / "Cellar" / "python" / "3.15.2" / "bin"
        interpreter = _program(keg_bin, "python3.15")
        script = _script(keg_bin, "pip3", interpreter)
        (user_dir / "pip3").symlink_to(script)
        named = frozenset({script})
        assert _code("pip3 list", named) == name_grant.UNWITNESSED
        name_grant.pin_human_approval("pip3 list", spec_patterns=("pip3 .*", script))
        assert _code("pip3 list", named) is None

    def test_an_approval_pins_a_named_file_where_it_pins_an_unnamed_one(self, tree):
        system_dir, _user_dir = tree
        _program(system_dir, "git")
        _git_link, git = _keg(tree, "git", "2.47.1")
        gh_link, gh = _keg(tree, "gh", "2.103.3")
        patterns = ("git .*", "gh .*", f"{gh_link} .*", git, gh)
        for command in ("git status", "gh pr view", f"{gh_link} pr view"):
            name_grant.pin_human_approval(command, spec_patterns=patterns)
        assert _code("gh pr view") is None
        assert _code(f"{gh_link} pr view") is None
        assert _code("git status") == name_grant.SHADOWED
        assert len(name_grant._PINS) == 2
        assert sorted(name_grant_named._NAMED) == sorted({git, gh})

    def test_an_approval_pins_a_named_root_owned_version(self, tree, monkeypatch):
        system_dir, _user_dir = tree
        _program(system_dir, "python3.9")
        (system_dir / "python3").symlink_to("python3.9")
        real = _program(system_dir, "python3.12")
        local_dir = system_dir.parent / "local" / "bin"
        local_dir.mkdir(parents=True)
        link = local_dir / "python3"
        link.symlink_to(real)
        monkeypatch.setattr(
            name_grant,
            "_agent_search_path",
            lambda: os.pathsep.join([str(local_dir), str(system_dir)]),
        )
        monkeypatch.setattr(platform_compat, "_is_root_owned_path", lambda path: path == str(link))
        assert _code("python3 --version", frozenset({real})) is None
        assert _code("python3 --version") == name_grant.UNWITNESSED
        name_grant.pin_human_approval("python3 --version", spec_patterns=("python3 .*", real))
        assert _code("python3 --version") is None

    def test_a_full_table_takes_no_record_and_drops_none(self, tree, monkeypatch):
        _gh_link, gh = _keg(tree, "gh", "2.103.3")
        _jq_link, jq = _keg(tree, "jq", "1.7.1")
        monkeypatch.setattr(name_grant_named, "_NAMED_LIMIT", 1)
        named = frozenset({gh, jq})
        assert _code("gh pr view", named) is None
        assert _code("jq .", named) == name_grant.UNWITNESSED
        assert _detail("jq .", named).endswith(
            f"; the agent spec names {jq}, but the table of named files is full"
        )
        jq_identity = name_grant_lookup._identity(jq)
        refused = name_grant_named._named_record_refusal("jq", jq, False, jq_identity)
        assert refused is not None and refused.code == name_grant.UNWITNESSED
        Path(gh).write_bytes(b"\x7fELF\x02\x01\x01\x00 other bytes\n")
        assert _code("gh pr view", named) == name_grant.IDENTITY_CHANGED
        assert list(name_grant_named._NAMED) == [gh]

    def test_a_file_the_check_cannot_read_is_uninspectable(self, tree):
        if os.geteuid() == 0:
            pytest.skip("root reads a file whatever its mode")
        _link, real = _keg(tree, "gh", "2.103.3")
        Path(real).chmod(0o100)
        try:
            assert _code("gh pr view", frozenset({real})) == name_grant.UNINSPECTABLE
        finally:
            Path(real).chmod(0o700)


class TestChecksThatStillRun:
    """A named file meets every check other than the shadow refusal and the pin."""

    def test_a_named_path_in_an_agent_tree_is_refused(self, tree, monkeypatch):
        system_dir, user_dir = tree
        _program(system_dir, "git")
        project = user_dir.parent / "project"
        real = _program(project / "tools", "git")
        (user_dir / "git").symlink_to(real)
        monkeypatch.setattr(name_grant, "_agent_writable_roots", lambda: (str(project),))
        assert _code("git status", frozenset({real})) == name_grant.AGENT_TREE

    def test_a_named_file_found_through_a_venv_is_refused(self, tree, monkeypatch):
        system_dir, user_dir = tree
        _program(system_dir, "git")
        _link, real = _keg(tree, "git", "2.47.1")
        venv_bin = user_dir.parent / "project" / ".venv" / "bin"
        venv_bin.mkdir(parents=True)
        (venv_bin / "git").symlink_to(real)
        monkeypatch.setattr(
            name_grant,
            "_agent_search_path",
            lambda: os.pathsep.join([str(venv_bin), str(user_dir), str(system_dir)]),
        )
        assert _code("git status", frozenset({real})) == name_grant.AGENT_TREE

    def test_a_named_dispatcher_is_refused(self, tree):
        _link, real = _keg(tree, "env", "9.5")
        assert _code("env FOO=1 true", frozenset({real})) == name_grant.DISPATCHER

    def test_a_named_file_of_another_program_is_refused(self, tree):
        system_dir, user_dir = tree
        _program(system_dir, "grep")
        rg = _program(user_dir.parent / "Cellar" / "ripgrep" / "14.1.1" / "bin", "rg")
        (user_dir / "grep").symlink_to(rg)
        assert _code("grep -r x .", frozenset({rg})) == name_grant.SHADOWED
        assert _detail("grep -r x .", frozenset({rg})).endswith(
            "but its file name is neither grep nor grep with a version number"
        )
        _link, real = _keg(tree, "git", "2.47.1")
        (user_dir / "mygit").symlink_to(real)
        assert _code("mygit status", frozenset({real})) == name_grant.UNWITNESSED

    def test_a_named_script_needs_its_interpreter_identified(self, tree):
        _system_dir, user_dir = tree
        cellar = user_dir.parent / "Cellar"
        interpreter = _program(cellar / "python" / "3.15.2" / "bin", "python3.15")
        script = _script(cellar / "awscli" / "2.22.0" / "bin", "aws", interpreter)
        (user_dir / "aws").symlink_to(script)
        assert _code("aws s3 ls", frozenset({script})) == name_grant.UNWITNESSED
        assert _code("aws s3 ls", frozenset({script, interpreter})) is None

    def test_a_store_path_is_never_named(self, tree, monkeypatch):
        system_dir, user_dir = tree
        _program(system_dir, "git")
        store = user_dir.parent / "nix" / "store"
        real = _program(store / "abcd-git-2.47.1" / "bin", "git")
        (user_dir / "git").symlink_to(real)
        monkeypatch.setattr(name_grant_lookup, "_NIX_STORE_ROOT", str(store))
        assert _code("git status", frozenset({real})) == name_grant.SHADOWED
        assert _detail("git status", frozenset({real})).endswith(
            f"but a named path identifies no file under {store}"
        )

    def test_another_owner_or_an_open_directory_is_refused(self, tree, monkeypatch):
        _link, real = _keg(tree, "gh", "2.103.3")
        named = frozenset({real})
        monkeypatch.setattr(name_grant_lookup, "_trusted_owner", lambda uid: uid != os.geteuid())
        assert _code("gh pr view", named) == name_grant.UNWITNESSED
        assert _detail("gh pr view", named).endswith(
            f"but {real} belongs to another account (uid {os.geteuid()})"
        )
        monkeypatch.setattr(name_grant_lookup, "_trusted_owner", lambda uid: True)
        keg_bin = Path(real).parent
        try:
            keg_bin.chmod(0o777)
            assert _code("gh pr view", named) == name_grant.UNWITNESSED
            assert _detail("gh pr view", named).endswith(
                f"but every account can write {keg_bin} (mode 0777)"
            )
            keg_bin.chmod(0o1777)
            assert _code("gh pr view", named) is None
        finally:
            keg_bin.chmod(0o755)

    def test_the_owner_rule_trusts_only_root_and_the_gateway_account(self):
        assert _DEFINED_TRUSTED_OWNER(0)
        assert _DEFINED_TRUSTED_OWNER(os.geteuid())
        assert not _DEFINED_TRUSTED_OWNER(os.geteuid() + 1)

    def test_a_directory_the_check_cannot_read_names_nothing(self, tree, monkeypatch):
        _link, real = _keg(tree, "gh", "2.103.3")
        keg_bin = os.path.dirname(real)
        lstat = os.lstat

        def unreadable_keg_bin(path, *args, **kwargs):
            if path == keg_bin:
                raise PermissionError(path)
            return lstat(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", unreadable_keg_bin)
        assert name_grant_lookup._owner_flaw(real) == f"{keg_bin} cannot be read"
        assert not name_grant_lookup._named_file("gh", real, frozenset({real}))

    def test_the_windows_model_names_nothing(self, tree, monkeypatch):
        _link, real = _keg(tree, "gh", "2.103.3")
        monkeypatch.setattr(platform_compat, "IS_WINDOWS", True)
        assert not name_grant_lookup._named_file("gh", real, frozenset({real}))
        flaw = name_grant_lookup._named_flaw("gh", real)
        assert flaw == "a named path identifies no file on Windows"


class TestSpecPatterns:
    """Named paths count only for a command that the spec's own patterns grant."""

    def test_the_request_patterns_identify_a_granted_command(self, tree):
        system_dir, _user_dir = tree
        _program(system_dir, "git")
        _link, real = _keg(tree, "git", "2.47.1")
        entry = real.replace(".", "\\.")
        granted = _event("git status -s", spec_granted_commands=("git status.*", entry))
        assert asyncio.run(name_grant.refusal_for_event(granted)) is None
        ungranted = _event("git push", spec_granted_commands=("git status.*", entry))
        refusal = asyncio.run(name_grant.refusal_for_event(ungranted))
        assert refusal is not None and refusal.code == name_grant.SHADOWED

    def test_the_denied_grant_record_carries_patterns_too(self, tree):
        system_dir, _user_dir = tree
        _program(system_dir, "git")
        _link, real = _keg(tree, "git", "2.47.1")
        grant = SimpleNamespace(commands=("git status.*", real))
        event = _event("git status", spec_denied_grant=grant)
        assert name_grant.spec_patterns_for(event) == ("git status.*", real)
        assert asyncio.run(name_grant.refusal_for_event(event)) is None

    def test_spec_patterns_for_never_raises(self):
        class Unreadable:
            @property
            def spec_granted_commands(self):
                raise RuntimeError("unreadable")

        assert name_grant.spec_patterns_for(SimpleNamespace()) == ()
        assert name_grant.spec_patterns_for(Unreadable()) == ()
        mixed = SimpleNamespace(spec_granted_commands=("git status.*", 3, ""))
        assert name_grant.spec_patterns_for(mixed) == ("git status.*",)
        unordered = SimpleNamespace(spec_granted_commands={"git status.*"})
        assert name_grant.spec_patterns_for(unordered) == ()

    def test_a_spec_that_names_no_path_skips_the_match(self, monkeypatch):
        def boom(*_args):
            raise RuntimeError("boom")

        monkeypatch.setattr(allowed_commands, "chain_matches_all", boom)
        assert allowed_commands.granted_named_paths(("git status.*",), "git status") == set()

    def test_a_failing_pattern_read_costs_one_prompt(self, monkeypatch):
        def boom(*_args):
            raise RuntimeError("boom")

        monkeypatch.setattr(allowed_commands, "chain_matches_all", boom)
        refusal = asyncio.run(
            name_grant.refusal_for_command_off_loop(
                "git status", spec_patterns=("git status", "/usr/bin/git")
            )
        )
        assert refusal is not None and refusal.code == name_grant.UNINSPECTABLE

    def test_the_dashboard_rung_passes_the_request_patterns(self, monkeypatch):
        from kiro_crew.dashboard import chat_runner

        stub = AsyncMock(return_value=None)
        monkeypatch.setattr(chat_runner, "_name_grant_refusal_off_loop", stub)
        event = _event("git status", spec_granted_commands=("git status.*",))
        assert asyncio.run(chat_runner._name_grant_refusal_for(event)) is None
        stub.assert_awaited_once_with(
            "git status", shell_loads_no_profile=False, spec_patterns=("git status.*",)
        )


class TestEntryReader:
    """Only an entry that is exactly an absolute path names a file."""

    @pytest.mark.parametrize(
        ("entry", "path"),
        [
            ("/opt/homebrew/Cellar/git/2.47.1/bin/git", "/opt/homebrew/Cellar/git/2.47.1/bin/git"),
            (
                "/opt/homebrew/Cellar/git/2\\.47\\.1/bin/git",
                "/opt/homebrew/Cellar/git/2.47.1/bin/git",
            ),
            ("^/usr/bin/git$", "/usr/bin/git"),
            ("\\A/usr/bin/git\\z", "/usr/bin/git"),
            ("/opt/homebrew/Cellar/git/2\\.47\\.1/bin/git .*", None),
            ("/opt/homebrew/Cellar/git/.*/bin/git", None),
            ("/opt/homebrew/Cellar/git/[0-9]+/bin/git", None),
            ("/opt/tools/bin/git status", None),
            ("git status.*", None),
            ("bin/git", None),
            ("/opt/\\d/git", None),
            ("", None),
            (_LONGEST_ENTRY, _LONGEST_ENTRY),
            (_LONGEST_ENTRY + "a", None),
        ],
    )
    def test_named_program_path(self, entry, path):
        assert allowed_commands.named_program_path(entry) == path

    def test_an_exact_path_permissions_glob_names_its_path(self):
        pattern = kas_permissions._shell_glob_pattern("/opt/homebrew/Cellar/git/2.47.1/bin/git")
        assert pattern == "/opt/homebrew/Cellar/git/2\\.47\\.1/bin/git"
        path = allowed_commands.named_program_path(pattern)
        assert path == "/opt/homebrew/Cellar/git/2.47.1/bin/git"
