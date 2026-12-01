# Expert-in-the-Loop (EITL)

EITL is an architecture in which domain experts review AI agent runs and validate changes before
release. This repository contains its reference implementation.

## Language

**Target**

The agent under evaluation. Its plugin provides access to cases, the answer key, and source files.

**Profile**

The versioned rules for a target's case scope, patch permissions, evaluation, and access.

**Session**

One expert's record of work on one field of one case in one run.

**Ruling**

An expert-authored change with a statement, scope, and patch. Proposal requires evidence, and
validation requires a different expert.

**Approval subject**

The exact ruling version, base, patch, and evidence to which an approval applies.

**Golden membership**

The governed set of evaluation cases at a release base, including cases marked stale.
Evaluation uses the non-stale members and the triggering case.

**Evidence gate**

The decision about whether a change's recorded evaluation meets the requirements for a lifecycle
transition.

**Tripwire**

A limit on how much the share of a graded outcome can shift. A trip requires the expert lead's
clearance for validation, release, and merge.

**Register**

The authoritative record of rulings, approvals, lifecycle transitions, and effect receipts.

**Release candidate**

The weekly set of included changes. Its exact head needs a passing full golden run and the
expert lead's review before merge.
