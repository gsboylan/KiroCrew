---
title: An agent spec identifies a program file by naming its exact path
status: draft
author: gsboylan
created: 2026-12-21
last-audited: 2026-12-21
audited-at: dbefa6d2eb
doc-pr: null
implementation-prs: []
tracking-issues: [35551]
supersedes: []
superseded-by: []
---

# RFC: An agent spec identifies a program file by naming its exact path

**Status:** draft. Nothing is built and this document changes no code. Every
code citation was checked on main at `dbefa6d2eb` (2026-12-21). It answers
[#35551](https://github.com/kirodotdev/KiroCrew/issues/35551) (`tier:T3`,
parked). On that issue a maintainer kept the check's behavior and asked for a
design through this process before any change to how a grant is checked.
Acceptance is requested from a maintainer.

## Summary

The name-grant check (`src/kiro_crew/name_grant.py`) decides whether a grant
written for a program name may approve a shell command without asking. An agent
spec's `allowedCommands` entry `git status.*` is such a grant. The check refuses
the grant when the name resolves to a copy other than the system one
(`shadows_system_program`). It also refuses it when the name resolves to a
non-system file that no person has approved since the gateway started
(`no_approval_identified_this_file`). On a host with Homebrew, the agent's shell
finds Homebrew's `git` and `openssl` first, so a grant for them never takes
effect. A grant for `gh` takes effect only after a person approves a `gh`
command, and again after each gateway restart. An agent with nobody to answer
its approval cards cannot run these commands.

This RFC lets the agent spec name the file. An `allowedCommands` entry that is
exactly an absolute path names that file. When the spec's own patterns grant
a command and a program in it resolves to a file whose real path (the path
with every symbolic link resolved) the spec names, the check treats that file
as identified. Neither refusal applies to it and every other check runs as on
main. The check records the file's identity when it first identifies it and
refuses the file if its bytes change later. A name that resolves to any other
file gets the verdict it gets on main. Homebrew installs each version in its
own directory, so after an upgrade the command needs approval again until the
author updates the entry. A request whose spec names no file gets the same
verdict as on main.

**Decision asked of the maintainer:** accept section 3 with the defaults in
section 8, so that PR 1 can start.

## 1. Motivation

### Current state on main

- `name_grant._program_refusal` resolves a bare name with `shutil.which`
  against the `PATH` the agent's shell gets (`env.augmented_path`). When
  `platform_compat.trusted_system_bin` finds a program of that name in
  `_TRUSTED_SYSTEM_BIN_DIRS` (`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, and
  `/run/current-system/sw/bin`) and the name resolves to another file, the check
  refuses with `SHADOWED` (`shadows_system_program`). No approval clears it. The
  one exception is a root-owned link to another version of the same program,
  such as `/usr/local/bin/python3` to `/usr/bin/python3.12`, which goes on to
  the pin described next.
- Any other non-system file needs a *witness*, which is a person's approval of a
  command that runs it. The approval records the file's identity (its content
  digest, inode, and change time) as a pin in `name_grant._PINS`, keyed by the
  name and the directory the name was found in (`name_grant._pin_refusal`). A
  later grant passes while the same file answers to the name. With no pin the
  check refuses with `UNWITNESSED` (`no_approval_identified_this_file`). After
  the pinned file changes it refuses with `IDENTITY_CHANGED`. `_PINS` is
  an in-memory table of at most 512 entries, so a gateway restart empties it.
  Only a person's answer on the dashboard's approval card
  (`src/kiro_crew/dashboard/chat_turn/permission_prompt.py`) or in an agent
  channel (`src/kiro_crew/channel.py`) records a pin.
- `env._EXTRA_PATH_DIRS` includes the Homebrew and Linuxbrew directories
  `/opt/homebrew/bin`, `/usr/local/bin`, `/home/linuxbrew/.linuxbrew/bin`, and
  `~/.linuxbrew/bin`. `env.augmented_path` puts them ahead of `/usr/bin`, even
  when the inherited `PATH` lists `/usr/bin` first. The agent's shell therefore
  finds Homebrew's copy of a tool before the system one, whatever order the
  person's own terminal uses.
- On KAS, the request carries the spec's patterns as
  `AcpEvent.spec_granted_commands`, or as `AcpEvent.spec_denied_grant.commands`
  when the spec also sets shell denies, such as `deniedCommands`. The gate's
  `spec-builtin-grant` row (`hook_runtime.gate_tiers._tier_spec_builtin_grant`)
  approves a shell call whose command matches them. The gate's verdict names the
  row that decided it (`ToolHookResult.tier`, set by `HookManager.judge`). Every
  name-based approval then passes the name-grant check
  (`name_grant.refusal_for_command_off_loop`). A refusal sends the call to the
  person's approval card, or to the surface's refusal when nobody can answer.

### The problem

The issue reports the refusals on macOS with Homebrew at `/opt/homebrew`. The
same refusals occur on Linux with Linuxbrew. The following table lists the
verdicts that `name_grant.name_grant_refusal` gave on a Linux host at
`dbefa6d2eb`:

| Command | Found on `PATH` | Verdict |
|---|---|---|
| `git --version` | `/home/linuxbrew/.linuxbrew/bin/git` | `shadows_system_program` |
| `openssl version` | `/home/linuxbrew/.linuxbrew/bin/openssl` | `shadows_system_program` |
| `curl --version` | `/home/linuxbrew/.linuxbrew/bin/curl` | `shadows_system_program` |
| `gh --version` | `/home/linuxbrew/.linuxbrew/bin/gh` | `no_approval_identified_this_file` |
| `/home/linuxbrew/.linuxbrew/Cellar/git/2.56.0_2/bin/git --version` | Spelled as a path | `no_approval_identified_this_file` |
| `/usr/bin/git --version` | Spelled as a path | No refusal |

On that host `/home/linuxbrew/.linuxbrew/bin/git` links to
`../Cellar/git/2.56.0_2/bin/git`. Homebrew installs each package version into
its own directory under `Cellar` and links its files into the prefix, as
[Homebrew's home page](https://brew.sh/) describes.

A refused grant leaves the command to the person's approval card. With nobody
to answer the card, as for a Bot that runs on its own, the command does not run.
[A comment on the issue](https://github.com/kirodotdev/KiroCrew/issues/35551#issuecomment-7929144548)
lists the options on main. Each one costs the person something else:

- Unlink the tool with `brew unlink`, which also changes every terminal.
- Spell `/usr/bin/git` in every grant and every command, which gives up the
  features of Homebrew's newer version.
- Run the agent in an approval mode that approves every tool call, which drops
  every per-command grant.

## 2. Goals and non-goals

The goals are the following:

- **G1.** A spec author can make an `allowedCommands` grant take effect for a
  non-system copy of a program, such as Homebrew's, with no person's approval
  and across gateway restarts.
- **G2.** The grant covers only the file the author named, and only while that
  file keeps the bytes it had when the check first identified it after the
  gateway started. A file at any other path, including the next version when an
  upgrade moves the file, gets the verdict it gets on main.
- **G3.** A request whose spec names no file gets the same verdict as on main.
  Every other refusal of the check still applies to a named file. Every grant
  other than the spec's own patterns gets the verdict it gets on main.

The design covers both refusals on purpose. An unattended agent meets both of
them. Homebrew's `git` shadows the system copy. `gh` has no system copy, so it
needs a pin again after every restart (the issue's second ask).

The non-goals are the following:

- A pin for a shadowing file in a package-manager prefix, pins kept across
  restarts, and a setting for more trusted directories. These are the issue's
  three asks. Section 7 compares them with this design.
- A `/nix/store` copy.
  [#16878](https://github.com/kirodotdev/KiroCrew/pull/16878) keeps a store
  copy that shadows a system program refused with no pin. Naming a store path
  changes nothing.
- A program whose real file has another name, such as Homebrew's `npm` (its
  real file is `npm-cli.js`). It keeps the verdict it gets on main.
- Windows, where the check models the PowerShell lookup. Its verdicts stay as on
  main.
- A call site that passes the check only a command: the agent channel's
  trusted-command rung (`src/kiro_crew/channel.py`), the KAS workflow router
  (`kas_workflows.router_gate._names_granted`), and the dashboard's
  trusted-pattern and trust-reads rungs. The kiro-cli harness, which
  [rfc-kiro-crew-drops-kiro-cli.md](rfc-kiro-crew-drops-kiro-cli.md) removes,
  carries no spec patterns. Their verdicts stay as on main.
- A verdict that binds the command when it runs. The shell resolves the name
  again at that point, a limit the module states and this design keeps.

## 3. Design

### 3.1 Which entries name a file

An entry names a file when the whole entry, read as text, is an absolute path.
The check reads the spec's patterns from the request
(`AcpEvent.spec_granted_commands`, or `AcpEvent.spec_denied_grant.commands`).
They hold the spec's usable `allowedCommands` entries and the `match` globs of a
`shell` allow in its `permissions` block, as
`acp.kas_permissions.crew_answered_commands` builds them. The check reads an
entry as text by the following rules:

- A leading `^` or `\A` and a trailing `$` or `\z` come off the entry, as the
  entry reader (`platform.allowed_commands._read_text`) takes them off.
- A backslash before an ASCII punctuation character is dropped, so `\.` reads
  as `.`. A `.` with no backslash reads as itself.
- An entry that holds a space, or any other regex syntax (`*`, `+`, `?`, a
  group, a class, a counted repeat, `|`, `$`, or another escape), names no file.
  A wildcard over the version directory therefore names nothing. Neither does an
  entry that grants arguments, such as
  `/opt/homebrew/Cellar/git/2\.47\.1/bin/git .*`.

The following fragment grants `git status` and `git log` and names Homebrew's
`git` 2.47.1:

```json
{
  "toolsSettings": {
    "shell": {
      "allowedCommands": [
        "git status.*",
        "git log.*",
        "/opt/homebrew/Cellar/git/2\\.47\\.1/bin/git"
      ]
    }
  }
}
```

The JSON string `2\\.47\\.1` is the regex `2\.47\.1`, in which each dot matches
only a dot. An entry with plain dots names the same file, but as a grant each of
its dots matches any character. As a grant, the third entry matches only a
command that runs the file with no arguments. That grant is the cost of naming
a file in `allowedCommands` (question 3).

### 3.2 When a named file is identified

The check finds each program's file as on main. A bare name resolves through
`shutil.which`, a program spelled as an absolute path is that path, and a
script's interpreter comes from the script's first line. A program's name is
the last component of the word that names it, such as `git` for `git`, `mygit`
for `/home/dana/bin/mygit`, and `python3` for the first line
`#!/opt/homebrew/bin/python3`. A file is identified when all of the following
hold:

- Its real path (`os.path.realpath`) equals a named path, compared as exact
  strings. On POSIX the module compares names case-sensitively
  (`name_grant_lookup._model_normcase`).
- Its file name is the program's name, or that name followed by a version
  number (`python3` resolving to `python3.15`), the test that `_program_refusal`
  applies to a root-owned link. This rule keeps a named file from answering to
  the name of another program, such as `grep` resolving to `rg`. The read-only
  allowlist and the argument policies judge a program by the name as written.
- The file and every directory above it belong to root or to the account the
  gateway runs as. None of them is writable by every account (the other-write
  permission bit), except a directory with the sticky bit, such as `/tmp`. On
  the measured host, Linuxbrew's prefix passes, including its group-writable
  `Cellar` directory.
- The check can read the file's identity (`name_grant_lookup._identity`). A
  file it cannot read refuses with `UNINSPECTABLE`, as an unreadable file does
  at a pin on main.
- The real path is not under `/nix/store`.
- The host is not Windows.

A file that fails any of these gets the verdict it gets on main. When that
verdict is `SHADOWED` or a pin's refusal, its detail adds the condition that the
file failed (section 3.4).

An identified file skips the `SHADOWED` refusal and the pin, so it needs no
person's approval. The check records the file's identity the first time it
identifies the file after the gateway starts, in a table of its own apart from
`_PINS`, keyed by the real path. A later check that finds other bytes there
refuses with `IDENTITY_CHANGED`. A person's approval of a command that the
spec's patterns grant records the file again, as it re-pins a pinned file. The
record can only refuse a file, so recording at the first identification admits
nothing the spec does not name. The table never drops a record, because a
dropped record would let changed bytes pass as a first identification. After
the table holds 512 records, the check judges a file without a record as though
no path named it.

Every other check still runs, in the order it runs on main:

- The expansion and dispatcher checks run on the name as written.
- The agent-tree check (`AGENT_TREE`) runs on the path found and on the real
  path. It also refuses a project-local tool directory
  (`PROJECT_LOCAL_SEGMENTS`).
- The dispatcher check runs on the resolved file (`_dispatcher_target_refusal`).
- The interpreter chain runs (`_interpreter_refusal`). A named script's
  interpreter is a file of its own. It passes when it is a system file, a pinned
  file, or a named file. Otherwise it gets its own verdict on main (`SHADOWED`
  when it shadows a system program, else `UNWITNESSED`).

The checks on the whole command line (`environment_refusal`, the
`_UNENUMERABLE` constructs, and the tokenizer's refusals) are unchanged.

The comparison uses the real path because a `PATH` entry is often a link that a
package manager repoints. Homebrew links `/opt/homebrew/bin/git` to
`../Cellar/git/2.47.1/bin/git`. An upgrade installs the new version in a
directory of its own and links the prefix to it. After `brew upgrade git`, the
name resolves to `/opt/homebrew/Cellar/git/2.48.0/bin/git`. No entry names that
file, so the command needs approval again (`shadows_system_program`). For an
agent with nobody at its cards, the command does not run until the author
updates the entry. PR 2 names such a stale entry in the session-start notice
(section 6).

### 3.3 Where the check reads the named files

A named file counts only for a command that the spec's own patterns grant. The
check matches the patterns itself, with the match that the gate's
`spec-builtin-grant` row makes (`platform.allowed_commands.chain_matches_all`,
through `hook_runtime.gate_tiers._command_matches_any`). A command that only
another grant approves gains no named file.

`name_grant.spec_patterns_for` reads the patterns off the request in the same
duck-typed way the module reads `is_shell` and `shell_command`, and it never
raises. `name_grant.refusal_for_event` passes them to
`refusal_for_command_off_loop`, which matches them and reads the named files
inside its guard, so a malformed field costs one prompt and never wedges a turn.
Every surface that calls `refusal_for_event` therefore reads the patterns with
no change of its own, including the permission ladder of subagents and the task
runner (`tool_permission._admitted`) and the permission step of cron and
auto-nudge turns (`llm_helpers_parts.tool_approval._resolve_permission`). The
dashboard's hook auto-approve rung calls `refusal_for_command_off_loop` through
its own seam (`src/kiro_crew/dashboard/chat_turn/tool_approval.py`), and PR 1
passes the patterns there too.

The two places that record a person's approval also pass the patterns, to
`name_grant.pin_human_approval`. They are the dashboard's approval card
(`src/kiro_crew/dashboard/chat_turn/permission_prompt.py`) and the agent channel
(`src/kiro_crew/channel.py`). The approval's walk then takes the path that the
check takes, so it records a named file again and pins a named script's
interpreter. Without the patterns, the walk stops at a named script that shadows
a system program, such as Homebrew's `pip3`, and the interpreter stays
unpinned. The walk also pins a named file wherever it pins a file that no path
names, so a rung that passes no patterns honours the approval as it does on
main.

The check matches the patterns instead of reading which gate row approved the
call. Several surfaces hold only a verdict string at that point, such as the
chat channels' driver (`src/kiro_crew/messaging/driver.py`). The gate can
decline the spec's own grant for a reason of its own while another grant
approves the call. The reasons include a governance ceiling, an operator
`confirm_tools` pattern, a redirect floor, and
`platform.spec_parent_gate.withhold_undecided`. The named file then still
identifies the program for that other grant, which approved the command anyway.
Question 2 in section 8 offers the other readings.

The patterns are set only on a KAS session's own requests and on the sub-agent
requests that the gate judges by the session agent's grants
(`acp.session_handle_permissions._stamp_parent_grants`). Such a sub-agent
request therefore carries the session agent's named files. A sub-agent whose
own rules withhold that shell grant gets no patterns
(`acp.kas_engine_child_grants`), so it gets no named files either.

The reading of an entry, and the match that limits a named path to the commands
that its patterns grant (`allowed_commands.granted_named_paths`), belong beside
the rest of the entry syntax, in `src/kiro_crew/platform/allowed_commands.py`.
The comparison belongs in `src/kiro_crew/name_grant_lookup.py`, where the module
spec (`docs/system-specs/modules/messaging.md`) puts new lookup work. The
identity record, the reader of a request's patterns, and the refusal detail of a
named file belong in a new owner module, `src/kiro_crew/name_grant_named.py`.
`name_grant.py` would otherwise pass the 1,600 lines at which `AGENTS.md` asks
for a split.

### 3.4 What the author sees

An author must name the real path that the agent's shell finds. The `SHADOWED`
refusal detail already names it, as in the following example:

```text
git resolves to /opt/homebrew/Cellar/git/2.47.1/bin/git, which shadows the system program at /usr/bin/git
```

The `UNWITNESSED` and `IDENTITY_CHANGED` details name the path found on `PATH`.
For a Homebrew link, that path is not the one to name, so PR 1 adds the real
path to both details. When an entry names the real path and the file fails a
condition of section 3.2, a `SHADOWED` or pin refusal's detail adds the
condition, as in the following example:

```text
gh at /opt/homebrew/bin/gh (real path /opt/homebrew/Cellar/gh/2.103.3/bin/gh) is not a system program and no approval has identified this file, so a grant naming it cannot be honoured yet; the agent spec names /opt/homebrew/Cellar/gh/2.103.3/bin/gh, but every account can write /opt/homebrew/Cellar/gh/2.103.3/bin (mode 0777)
```

A person reads the detail in the dashboard's decline notice or on an approval
card. An unattended run records only the refusal code (`name_grant.log_decline`
writes the code, never the detail), so the author of a Bot learns of a stale
entry from the notice that PR 2 adds. In a terminal whose `PATH` finds the same
copy, the following command prints the real path that the check compares:

```bash
python3 -c 'import os, shutil; print(os.path.realpath(shutil.which("git")))'
```

The user doc that describes `allowedCommands`
(`src/kiro_crew/docs/agent-spec-fields.md`) gains the rule and this command.

## 4. Security considerations

A name-based grant is a statement about a program and the shell chooses the
file. The following table lists the cases that the module's docstring and
#16878 name, with the verdict on main and with this design:

| Case | On main | With this design |
|---|---|---|
| A file planted where it wins the lookup (`~/.local/bin/git`) | `SHADOWED` | Same (not named) |
| A link repointed at another file | `SHADOWED`, or a pin mismatch | Same (not named) |
| A named path in the project checkout, or found through `.venv/bin` | `AGENT_TREE` | Same (checked first) |
| A named file under a directory another account owns or every account can write | `SHADOWED` or `UNWITNESSED` | Same (not identified) |
| A named file that runs what its arguments name (`env`, a shell) | `DISPATCHER` | Same |
| A named file of another program (`grep` resolving to `rg`) | `SHADOWED` | Same (file name differs) |
| A version manager's shim (`python3` resolving to `mise`) | `SHADOWED` | Same (file name differs) |
| A named script whose interpreter is not identified | The interpreter's verdict | Same |
| A `/nix/store` copy | `SHADOWED`, never pinned | Same (never named) |
| The named file rewritten while the gateway runs | `SHADOWED`, or a pin's digest | `IDENTITY_CHANGED` |
| The named file rewritten before the check first sees it | `SHADOWED`, or pinned at the next approval | Not caught |

The last row is the case this design gives up. Homebrew's files belong to the
person, so a process that runs as that person can replace a named file before
the check first identifies it after a gateway start. The record then holds the
new bytes. On the measured host, none of the 442 files under `Cellar/*/bin` has
a write bit, so a redirect alone cannot rewrite one. A grant that can replace or
unprotect a file (for example `mv .*` or `chmod .*`), or a write `allowedPaths`
grant that covers the prefix, can do it with no prompt. The redirect floor of a
granted command (`platform.redirect_floor.redirects_clear`) refuses only
sensitive and write-protected paths. No Homebrew path is among them. On main the
same window exists for a pinned file. After a restart, a person approves a
command card, which shows the command and not the bytes. To close the window, a
person can list the prefix in `agent.sandbox_readonly_paths`, which the OS
sandbox enforces for a sandboxed agent. Question 1 asks whether to keep the
record across restarts as well.

Identification covers the one file that the name resolves to. A program also
loads files from its prefix that neither a pin nor a named path covers, such as
git's `libexec/git-core` helpers. Like the system-file rule on main,
identification also ignores where the lookup found the name. A link that the
agent plants earlier on `PATH` toward the named file is identified. A program
that reads files beside the path it started from (Python's `pyvenv.cfg`) then
sees the planted location. Main accepts the same for a link toward a system file
(`name_grant_lookup._is_trusted_system_file` compares real paths only).

A pin is process-wide. A person's approval in one chat lets the file pass for
the grants of every agent until the gateway restarts. A named file counts only
for a command that the patterns naming it grant, on the requests that carry
them. The spec file records the decision.

## 5. Backward compatibility

- A spec with no entry that is exactly an absolute path gets the same verdicts
  as on main.
- An existing entry that is exactly the path of a file starts to name it. The
  commands that the spec's patterns grant then stop needing a person's approval
  after each gateway start. For a system file, naming skips only the pin of the
  root-owned exception, such as `/usr/bin/python3.12` behind
  `/usr/local/bin/python3`.
- An entry that names a file also grants the command that runs the file with no
  arguments, as every entry grants what it matches.
- The identity record lives in memory and adds no config key, file format, or
  stored state. An older build reads the entry only as a grant. Reverting PR 1
  restores every verdict on main.

## 6. Plan

Two PRs follow after a maintainer accepts this document. PR 1 is blocked on
questions 1 to 4. PR 2 needs PR 1.

**PR 1, the check.** PR 1 holds the entry reader, the patterns passed from
`refusal_for_event`, the dashboard's hook rung, and the two places that record
an approval, the conditions in section 3.2, the identity record, the real path
in the `UNWITNESSED` and `IDENTITY_CHANGED` details, and the failed condition in
the detail of a named file. It rewrites the parts of the `name_grant.py` module
docstring and of the `_program_refusal` and `_pin_refusal` comments that call a
shadow a hard refusal and a person's approval the only witness. It updates the
name-grant paragraph in `docs/system-specs/modules/messaging.md` and the user
doc. Its description carries `Part of #35551`. The maintainer decides whether
the issue closes. Its exit criteria are the following tests, in
`test/test_name_grant_named_path.py` (`test/test_name_grant.py` is close to the
line cap) unless another file is named:

1. A bare name whose real path is named passes, both where the system
   directories carry the name (`SHADOWED` on main) and where they do not
   (`UNWITNESSED` on main). Both still pass after `_PINS` is emptied, as after a
   restart.
2. An entry that is the path found on `PATH` (the link) identifies nothing.
   Neither does an entry with arguments or a wildcard.
3. After the link is repointed at another version's file, the name refuses with
   `SHADOWED` again.
4. A named file whose bytes change after its first identification refuses with
   `IDENTITY_CHANGED`. A person's approval of a command that the patterns grant
   records it again and pins it wherever an approval pins it on main. An
   approval of any other command records nothing.
   After the table holds `_NAMED_LIMIT` records, it keeps every record, and a
   named file without one gets its verdict on main.
5. A named path inside an agent-writable root, or found through a project-local
   directory, refuses with `AGENT_TREE`.
6. A named dispatcher refuses with `DISPATCHER`.
7. A named file whose name is neither the program's name nor that name with a
   version number refuses with its verdict on main. A bare `grep` resolving to a
   named `rg` refuses with `SHADOWED`. A link `/home/dana/bin/mygit` to a named
   `git` refuses with `UNWITNESSED`.
8. A named file that another account owns, or under a directory that every
   account can write, refuses with its verdict on main.
9. A named file that the check cannot read refuses with `UNINSPECTABLE`. A
   named path under `/nix/store` keeps the refusal of
   `test_nix_store_shadow_is_hard_refused_and_names_the_store_path`.
10. A named script whose interpreter is not identified refuses with the
    interpreter's verdict on main and passes once the interpreter's real path
    is named too. It also passes after a person approves a command that the
    patterns grant, including a named script that shadows a system program.
11. A command that the spec's patterns do not grant, and a request with no
    patterns, get the verdict on main in every existing name-grant test and in
    `test/test_tool_permission.py`.
12. `refusal_for_event`, the dashboard's hook rung, the dashboard's approval
    card, and the agent channel pass the request's patterns
    (`test/test_name_grant_surfaces.py` for the existing call shape). A pattern
    read that fails costs one prompt and raises nothing.
13. A sub-agent request whose shell grant `acp.kas_engine_child_grants`
    withholds gets no named files. A request whose patterns sit in
    `spec_denied_grant.commands` gets them.
14. Escaped and plain dots name the same path. An exact-path `permissions` glob
    names its path in the form that `acp.kas_permissions._shell_glob_pattern`
    writes (`2\.47\.1`). An entry with a space, other regex syntax, or a
    relative path names nothing.
15. The `UNWITNESSED` and `IDENTITY_CHANGED` details name the real path. The
    `SHADOWED` or pin detail of a named file that fails a condition of section
    3.2 names the condition, or that the table of records is full.
16. Under the Windows model, named files change no verdict
    (`test/test_name_grant_windows.py`). The facade test passes with the new
    owner module in its list of owners (`test/test_name_grant_facade.py`).
17. On a real machine with Homebrew, `git status` under a spec with the fragment
    in section 3.1 needs approval with `shadows_system_program` before PR 1.
    After PR 1 the command runs with no prompt, also after a gateway restart.
    The PR's `## Real-machine verification` section records the runs.

**PR 2, the stale-entry notice.** PR 2 names each named path that does not
exist, is not a regular file, or fails the owner and write-bit condition of
section 3.2. It names them in the session-start notice and in `kirocrew doctor`,
the two places where `acp.kas_unread_commands` names an entry that Kiro Crew
cannot read. Its exit criterion is a test that a named path an upgrade removed
appears in both. Its description carries `Part of #35551`.

## 7. Alternatives considered

The following table compares the issue's three asks and five other options with
this design:

| Option | Why this design does not take it |
|---|---|
| A. A pin for a shadowing file in a package-manager prefix the person owns (ask 1) | It still needs a person's approval for each program after each upgrade and each gateway restart, which an agent with nobody at its cards never gets. |
| B. Pins kept across gateway restarts (ask 2) | It still needs that first approval. A pin is process-wide, so a stored pin carries one chat's approval to every agent while the file stays the same. |
| C. A setting for more trusted directories (ask 3) | It trusts every file in a directory, for every agent on the install, with no witness. |
| D. Naming the `PATH` entry, such as `/opt/homebrew/bin/git` | Homebrew relinks the prefix to the new version on every upgrade, so the grant follows an upgrade with no prompt. |
| E. A separate spec key that lists program paths | It reads more plainly, grants nothing by itself, and leaves the meaning of existing entries alone. It adds a key and a second list to keep in step with the grants (question 3). |
| F. `/usr/bin/git` spelled in every grant and command, the interim answer in the maintainer's reply | It gives up the newer version's features. Every prompt and skill must also spell the path. |
| G. A content digest in the entry | It is exact and needs no record, but the author must compute a digest and update it after every rebuild. |
| H. The path alone, with no identity record | A grant that can replace the file (`mv .*`) then lets the agent run other bytes under the named path within one session. |

## 8. Open questions, with proposed defaults

Each question can be answered yes to accept its default.

1. **Record lifetime.** Keep each named file's identity record in memory for the
   life of the gateway (proposed), rather than also on disk across restarts? A
   record on disk closes the window in section 4. It also adds stored state,
   which a person must be able to clear after a legitimate change.
2. **Scope.** Let a named file count only for a command that the spec's own
   patterns grant (proposed)? The wider reading lets it count for every
   name-based grant on the request, such as `hooks.auto_approve_tools`, the
   read-only allowlist, or a session trust pattern. The narrower reading counts
   it only when the gate's `spec-builtin-grant` row approved the call
   (`ToolHookResult.tier`), which the surfaces that hold only a verdict string
   cannot read.
3. **Form.** Name the file with an `allowedCommands` entry that is exactly its
   path (proposed, as the comment on the issue describes), rather than with a
   separate spec key?
4. **Files that shadow nothing.** Let a named file stand in for the pin as well
   (proposed), as for `gh`, rather than only for a copy that shadows a system
   program, which is the case the comment on the issue describes?
