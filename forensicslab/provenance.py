"""Provenance recorded in every command's JSON output.

A later report cites the tool, the version, the command line, the clocks,
the host, and the input paths. Those facts live in one helper so a new
command can record them without copying the timestamp rules.

JSON used to be a bare list of rows, or a match object with ``Matches``.
The wrapped document keeps those row lists under ``Rows`` or ``Matches``
and adds a ``Provenance`` object. Readers that only understand the old
shape are updated in this repository. The report command still accepts
the old shape so an earlier JSON file can be cited.
"""

from __future__ import annotations

import platform
import shlex
import sys
from datetime import datetime, timezone
from typing import Mapping, Sequence

from forensicslab import __version__


def start_clock() -> datetime:
    """Return the current local time, with its UTC offset attached."""

    return datetime.now().astimezone()


def build_provenance(
    tool: str,
    argv: Sequence[str] | None,
    inputs: Sequence[str],
    started: datetime,
    ended: datetime | None = None,
) -> dict[str, object]:
    """Build the provenance block written into a JSON report."""

    finished = ended or start_clock()
    command = _command_line(argv)
    return {
        "Tool": tool,
        "Version": __version__,
        "CommandLine": command,
        "StartedUtc": _utc(started),
        "StartedLocal": started.isoformat(timespec="seconds"),
        "EndedUtc": _utc(finished),
        "EndedLocal": finished.isoformat(timespec="seconds"),
        "HostOS": platform.platform(),
        "Inputs": list(inputs),
    }


def portable_provenance(provenance: Mapping[str, object]) -> dict[str, object]:
    """Escape provenance strings the same way row values are escaped.

    An input path can contain bytes that are not UTF-8. JSON cannot store
    those bytes unless they are written as backslash escapes.
    """

    from forensicslab.output import portable_text

    cleaned: dict[str, object] = {}
    for key, value in provenance.items():
        if isinstance(value, list):
            cleaned[key] = [portable_text(item) for item in value]
        else:
            cleaned[key] = portable_text(value)
    return cleaned


def wrap_rows(rows: Sequence[Mapping[str, object]], provenance: Mapping[str, object]) -> dict[str, object]:
    """Wrap a row list with its provenance block."""

    return {"Provenance": dict(provenance), "Rows": list(rows)}


def wrap_match(
    matches: Sequence[Mapping[str, object]],
    skipped: int,
    provenance: Mapping[str, object],
) -> dict[str, object]:
    """Wrap match results. ``SkippedLines`` stays beside ``Matches``."""

    return {
        "Provenance": dict(provenance),
        "SkippedLines": skipped,
        "Matches": list(matches),
    }


def _command_line(argv: Sequence[str] | None) -> str:
    parts = list(sys.argv[1:] if argv is None else argv)
    quoted = " ".join(shlex.quote(part) for part in parts)
    return f"forensicslab {quoted}".strip()


def _utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
