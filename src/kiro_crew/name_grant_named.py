"""The patterns an agent spec grants on a request, and the record of each file they name.

The reader of a request's own shell patterns (:func:`spec_patterns_for`), the table that
records the identity of each file a named path identified (:data:`_NAMED`), and the detail
that says why a named path identified no file (:func:`_with_named_flaw`).

An owner module of :mod:`kiro_crew.name_grant`, the one import path: callers, tests and
documents reach every name here as ``kiro_crew.name_grant.<name>``. It imports
:mod:`kiro_crew.name_grant_refusals` and :mod:`kiro_crew.name_grant_lookup`, and nothing
here reads a name the tests patch through the facade (``test/test_name_grant_facade.py``
holds it to that). New named-path work goes here.
"""

from __future__ import annotations

import threading

from kiro_crew.name_grant_lookup import _model_normcase, _named_flaw
from kiro_crew.name_grant_refusals import IDENTITY_CHANGED, UNINSPECTABLE, UNWITNESSED, Refusal

#: ``real path -> identity`` for each file that a named path identified. The first
#: identification after the gateway starts records the file. A person's approval of
#: a command that the spec's patterns grant records it again. A later check that
#: finds other bytes at the path refuses. The table never drops a record. After it
#: holds :data:`_NAMED_LIMIT` records, it takes no new one (:func:`_named_has_room`).
_NAMED: dict[str, tuple] = {}
_NAMED_LIMIT = 512

#: Guards :data:`_NAMED`. Checks run on worker threads, so each read, compare, and
#: update of an entry is one critical section.
_NAMED_LOCK = threading.Lock()


def spec_patterns_for(event: object) -> tuple[str, ...]:
    """The agent spec's own shell patterns that *event* carries, or an empty tuple.

    ``spec_granted_commands`` holds them. ``spec_denied_grant.commands`` holds them
    instead when the spec also sets shell denies. A field holds patterns only when it is a
    tuple or a list. An empty string is not a pattern. Duck-typed, as
    ``name_grant.shell_command_for_event`` is. It never raises. The callers read it before
    they reach the guard of ``name_grant.refusal_for_command_off_loop``.
    """
    try:
        grant = getattr(event, "spec_denied_grant", None)
        fields = (getattr(event, "spec_granted_commands", None), getattr(grant, "commands", None))
    except Exception:
        return ()
    lists = (field for field in fields if isinstance(field, (tuple, list)))
    return tuple(p for patterns in lists for p in patterns if isinstance(p, str) and p)


def _named_has_room(real: str) -> bool:
    """Whether :data:`_NAMED` holds a record of *real* or has room for a new one.

    When it is false, the check judges the file as though no path named it.
    """
    with _NAMED_LOCK:
        return _model_normcase(real) in _NAMED or len(_NAMED) < _NAMED_LIMIT


def _named_record_refusal(
    name: str, real: str, witness: bool, identity: tuple | None
) -> Refusal | None:
    """Compare a named file with the identity recorded when the check first identified it.

    *identity* is the file's identity now (``name_grant_lookup._identity``), or ``None``
    when the check cannot read the file. The first identification after the gateway
    starts records the file. A person's approval (*witness*) records it again, so a file
    changed on purpose passes after one approval. The record can only refuse. The named
    path decides that the file is identified. The record detects a later change of its
    bytes. A full table refuses a file without a record.
    """
    if identity is None:
        return Refusal(UNINSPECTABLE, f"{name} could not be inspected")
    key = _model_normcase(real)
    with _NAMED_LOCK:
        recorded = _NAMED.get(key)
        if recorded is None and len(_NAMED) >= _NAMED_LIMIT:
            return Refusal(
                UNWITNESSED,
                f"{name} at {real} has no recorded identity and the table of named files "
                "is full, so a grant naming it cannot be honoured yet",
            )
        if recorded is None or witness:
            _NAMED[key] = identity
            return None
        if recorded != identity:
            return Refusal(
                IDENTITY_CHANGED,
                f"{name} at {real} is not the file the check first identified at that "
                "path, so the agent spec's named path no longer identifies it",
            )
    return None


def _with_named_flaw(refusal: Refusal, name: str, real: str, named: frozenset[str]) -> Refusal:
    """Adds to *refusal* the reason that the agent spec's path *real* identifies no file.

    The refusal keeps the code that the file gets when no path names it. Its detail adds
    the rule that the file failed, or that the table of named files is full.
    """
    if real not in named:
        return refusal
    flaw = _named_flaw(name, real) or "the table of named files is full"
    detail = f"{refusal.detail}; the agent spec names {real}, but {flaw}"
    return Refusal(refusal.code, detail, refusal.dedupe_key)
