# Project Management

## Triage

Wait for maintainers to accept the issue before starting implementation.
Follow any pending request for discussion or a proposal even if the issue
also has `triage/accepted`. If the labels conflict or a maintainer withdrew
acceptance, ask on the issue before starting.

| Label | Next step |
| --- | --- |
| `triage/needs-triage` | Wait for a maintainer to assess the issue. |
| `triage/needs-discussion` | Resolve the open questions on the issue. |
| `triage/needs-proposal` | Get the [proposal] approved first. |
| `triage/declined` | The change is not going ahead. |
| `triage/accepted` | Check the schedule and [who is working on it]. |

The [issue triage workflow] can add `triage/accepted` when a milestone is set.
Removing the milestone can leave that label in place.

Assignment has a separate check. When someone is assigned, the workflow
checks that the issue **has a milestone and is on a project board**.
If either is still missing after a few minutes, the bot removes all assignees
and comments on the issue. Ask a maintainer to add the missing milestone or
project before trying again.

[proposal]:
https://github.com/praxis-proxy/enhancements/blob/main/docs/process.md
[who is working on it]: ../../CONTRIBUTING.md#picking-up-an-issue
[issue triage workflow]: ../../.github/workflows/issue-triage.yaml

## Milestones

A milestone is a body of work toward a shared goal, such as a release, a
feature area, or a hardening pass, and sets what ships together. Every issue
and pull request should belong to one.

## Priority

Every issue should have a priority, set in the built-in Priority issue field
(not with labels). Work in priority order:

| Priority | Description |
| --- | --- |
| Urgent | Must be worked on immediately before anything else |
| High | Needs to be worked on immediately, defer to urgents |
| Medium | Resolve after high and urgent |
| Low | Resolve after all other priority levels |

## Size

Every issue should have a size, a rough effort estimate set in the built-in
Size issue field:

| Size | Rough Estimate |
| --- | --- |
| Large | 1 week or more |
| Medium | Roughly 3 days |
| Small | Roughly 1 day |
| Tiny | Less than a day |

## Project Boards

GitHub project boards track issues across milestones through their
lifecycle (backlog, in progress, in review, done). Stand-ups and status
checks run from the boards.

## Pull Request Assignees

Automatic assignment is paused. Existing assignees stay in place, and you can
still add or remove assignees by hand.

## Pull Request Metadata

Include the issue number in the [PR description] when you open a draft.
Use `Closes #123` if merging the PR into `main` should close the issue.
Use `Refs #123` for partial work or a related issue that should stay open.

Linking an issue does not copy its labels, milestone, project membership or
priority to the PR. Ask a maintainer to add missing labels or a milestone.

[PR description]: ../../.github/PULL_REQUEST_TEMPLATE.md
