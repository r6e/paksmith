# Architecture decision records

An architecture decision record (ADR) records a significant design
decision, or a set of related ones: the context that forced it, what was
decided, its consequences and the alternatives considered.
ARCHITECTURE.md describes the design as it stands; the ADRs here record
why it took that shape.

Files are named `NNNN-kebab-title.md`, numbered in order from `0001`.

Each ADR opens with its title and metadata (status, date, tracking issue,
decider), then has these sections: Context, Decision, Consequences and
Alternatives considered. When the decision needs them, a Threat model
follows Decision, and Open questions, Verification and References follow
Alternatives considered.

An ADR's status is Proposed, Accepted, Rejected, Superseded by NNNN or
Partly superseded by NNNN. An accepted ADR may be amended in place, with
a dated note beside the decision or open question it settles, to record
a decision it deferred or the answer to one of its open questions.
Changing a decision it states needs a new ADR, which names the decisions
it replaces.

| ADR | Title | Status |
|-----|-------|--------|
| [0001](0001-oodle-runtime-loading.md) | Load a user-supplied Oodle library at runtime | Accepted |
