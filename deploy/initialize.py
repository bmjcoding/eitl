"""Operator-only initialization from a reviewed profile and completed conformance.

The image contains no target or initializer. This creates no approvals, people,
models, credentials or development authority. Use the existing authenticated
Register commands for the three-person founding ceremony and qualification.
"""

import argparse
import json
import os
from contextlib import closing
from pathlib import Path

from eitl import golden
from eitl.conformance import ConformanceReport, FIXTURE_VERSION, KIT_VERSION, PHASES, SOURCE_VARIANTS
from eitl.evidence import EvidenceGate, record
from eitl.plugin import PROTOCOL_VERSION
from eitl.register import Register
from eitl.runtime.backup import exclusive
from eitl.runtime.config import checked_file
from eitl.schema import Profile
from eitl.service_client import bounded_file, json_value
from eitl.web.auth import ReplayStore, WebIdentities
from eitl.web.config import load


def complete_report(document, profile):
    """Validate the completed report vocabulary of the pinned kit, not RPC names."""
    if not isinstance(document, dict) or set(document) != set(ConformanceReport.__dataclass_fields__):
        raise ValueError("complete conformance fields required")
    if any(not isinstance(document[k], str) for k in ("kit_version", "protocol_version", "fixture_version", "note")):
        raise ValueError("invalid conformance text")
    if any(not isinstance(document[k], list) or any(not isinstance(x, str) for x in document[k])
           for k in ("paths_covered", "failures", "untested")):
        raise ValueError("invalid conformance phases or findings")
    ref = document["profile"]
    if (not isinstance(ref, dict) or set(ref) != {"name", "version"}
            or not isinstance(ref["name"], str) or type(ref["version"]) is not int
            or not isinstance(document["cleanup"], dict)
            or document["source_variants"] != {k: "read" if k == "regular" else "refused" for k in SOURCE_VARIANTS}):
        raise ValueError("invalid conformance results")
    report = ConformanceReport(**document)
    if (not report.passed or report.kit_version != KIT_VERSION
            or report.protocol_version != PROTOCOL_VERSION or report.fixture_version != FIXTURE_VERSION
            or report.profile != profile.ref or report.untested
            or len(report.paths_covered) != len(PHASES) or set(report.paths_covered) != PHASES):
        raise ValueError("complete matching conformance required")
    return report


def initialize(directory, web_file, profile_file, report_file, golden_file):
    config = load(web_file, read=checked_file)
    if config.development or config.seals is None or any(p.proxy is None for p in config.providers.values()):
        raise ValueError("deployed identity and private seal configuration required")
    profile_doc = json_value(bounded_file(profile_file, 65536))
    if set(profile_doc) - {
        "name",
        "version",
        "scope_dimensions",
        "patch_allowlist",
        "invariants",
        "evaluation",
        "triage",
        "access",
        "engineering_allowlist",
    }:
        raise ValueError("unknown profile fields")
    profile = Profile.from_document(profile_doc)
    report_doc = json_value(bounded_file(report_file, 65536))
    report = complete_report(report_doc, profile)
    membership = golden.membership(json_value(bounded_file(golden_file, 65536)))
    from eitl.canonical import digest

    golden_record = record(
        "golden", {"profile": profile.name, "digest": digest(membership), "membership": membership}
    )
    directory = Path(directory).absolute()
    directory.mkdir(mode=0o700)  # existing state is never initialized or migrated
    try:
        with (
            exclusive(directory),
            closing(
                Register(
                    directory / "register.sqlite3",
                    identities=WebIdentities(config),
                    gates=EvidenceGate(),
                    seals=config.seals,
                    signing=None,
                )
            ) as register,
        ):
            register.add_profile(profile, report)
            register.ledger.put_records([golden_record])
        with closing(ReplayStore(str(directory / "register.sqlite3") + ".web-logout.sqlite3")):
            pass
        for p in directory.iterdir():
            p.chmod(0o600)
    except BaseException:
        # Keep failed output for operator inspection; never turn it into a fresh
        # ledger over existing effects by automatically deleting/reinitializing it.
        raise
    return {
        "profile": profile.ref,
        "membership_id": golden_record["id"],
        "approvals_created": 0,
        "next": "three distinct freshly authenticated founding signatures, including the lead",
    }


def main():
    parser = argparse.ArgumentParser()
    for name in ("directory", "web-file", "profile-file", "report-file", "golden-file"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    print(
        json.dumps(
            initialize(args.directory, args.web_file, args.profile_file, args.report_file, args.golden_file)
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("initialization refused") from None
