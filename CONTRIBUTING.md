# Contributing

Start by [picking up an issue] or [suggesting a feature]. Read the
[development conventions] before making changes.

[picking up an issue]: #picking-up-an-issue
[suggesting a feature]: #larger-changes
[development conventions]: docs/developing/conventions.md

## Getting Help

See [SUPPORT.md](SUPPORT.md) for help choosing a channel or
[browse the issue templates].

- Questions: [Discussions] or [#praxis on CNCF Slack]
- Bugs: [Bug Report template]
- Security vulnerabilities: [Private reporting], never a public issue

[browse the issue templates]:
https://github.com/praxis-proxy/praxis/issues/new/choose
[Discussions]: https://github.com/praxis-proxy/praxis/discussions
[#praxis on CNCF Slack]: https://cloud-native.slack.com/archives/C0BK0RSP5RC
[Bug Report template]: https://github.com/praxis-proxy/praxis/issues/new?template=bug-report.yml
[Private reporting]: https://github.com/praxis-proxy/praxis/security/advisories/new

## Picking Up an Issue

1. Browse [unassigned, accepted issues]. Check the latest maintainer comments
   and project status against the [triage policy]. Wait for any outstanding
   triage, discussion or proposal decision before implementing a change.
2. Look for assignees, offers to help and [open PRs], including drafts.
   Coordinate with anyone already working on the issue.
3. Describe the part you plan to tackle in a comment. Once the issue has both
   a milestone and a project, assign yourself if you can or ask a maintainer
   to assign you. If either is missing, ask a maintainer to add it first.

[unassigned, accepted issues]:
https://github.com/praxis-proxy/praxis/issues?q=is%3Aopen+is%3Aissue+label%3Atriage%2Faccepted+no%3Aassignee
[triage policy]: docs/developing/project-management.md#triage
[open PRs]: https://github.com/praxis-proxy/praxis/pulls

## Larger Changes

Start with an [Enhancement issue] describing what you need and why. For
changes spanning several PRs, new architectural patterns or public interface
changes, maintainers may add `triage/needs-proposal`. In that case, follow
the [proposal process] and wait for approval before implementing the feature.

[Enhancement issue]:
https://github.com/praxis-proxy/praxis/issues/new?template=enhancement.yml
[proposal process]:
https://github.com/praxis-proxy/enhancements/blob/main/docs/process.md

## Getting Started

1. Fork the repository and clone your fork.
2. Install pre-commit hooks with `make setup-hooks`.
3. Build and test with `make build && make test`.
4. Before pushing, run the relevant checks from the [getting started guide],
   which also lists the requirements. `make all` runs the workspace build.
5. [Link your draft PR] to the issue so others can see the work in progress.

[getting started guide]: docs/developing/getting-started.md
[Link your draft PR]:
docs/developing/project-management.md#pull-request-metadata

## Pull Request Gates

Follow the [PR conventions] from the first commit. Some CI checks wait until
the PR is ready for review.

- At most 500 added lines of production code (tests, docs, examples excluded)
- A cryptographic signature (GPG or SSH) and a `Signed-off-by` trailer on
  every commit (`git commit -S -s`)
- Human authorship: commits authored or signed-off by tools are rejected
- Conventional commit subjects (`type(scope): summary`, ≤72 chars)

[PR conventions]: docs/developing/conventions.md#pull-request-conventions

## Pull Request Review

Automatic [PR assignment] is paused.

[PR assignment]: docs/developing/project-management.md#pull-request-assignees
