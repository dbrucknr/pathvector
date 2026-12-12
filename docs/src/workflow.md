# Maintainer workflow

How a change gets from an idea to `main`. The rules themselves live in
[AGENTS.md](https://github.com/dbrucknr/ironbgp/blob/main/AGENTS.md) and
[CONTRIBUTING.md](https://github.com/dbrucknr/ironbgp/blob/main/CONTRIBUTING.md);
this page is the sequence of commands.

## 1. Branch from current `main`

```sh
git fetch origin
git switch -c <topic> origin/main
```

Working on several things at once? Give each its own worktree, created beside
the repository rather than inside it:

```sh
git worktree add -b <topic> ../ironbgp-<topic> origin/main
```

Each worktree has its own `target/` (a cold first build) and its own
`lint-linux` volume, but they share the Docker daemon, so use a
[uniquely tagged set of e2e images](commands/e2e.md#against-images-of-your-own).

## 2. Make the change, with its evidence

- Protocol behaviour: fetch and quote the RFC clause, check for amending RFCs,
  and derive test expectations from the text
  ([AGENTS.md](https://github.com/dbrucknr/ironbgp/blob/main/AGENTS.md#rfc-governed-behavior-implementation-and-testing-discipline)).
- Show that important checks fail when the behaviour is broken on purpose
  ([ENGINEERING_PRINCIPLES.md](https://github.com/dbrucknr/ironbgp/blob/main/ENGINEERING_PRINCIPLES.md)).
- A durable design decision gets an ADR in `DECISIONS.md`; a change to what is
  claimed about deployment goes in `PRODUCTION_READINESS.md`.
- Commit subjects are imperative with a prefix: `fix:`, `feat:`, `chore:`,
  `docs:`, `test:`, `refactor:`.
- Run `just ci` (and `just e2e` when peers would see the change).

## 3. Add a changelog fragment

Never edit `CHANGELOG.md` in a pull request. Add one file,
`changelog.d/YYYY-MM-DD-<slug>.md`, whose first line is the `## ` heading of
the entry, with the issue number or topic in the slug so two branches cannot
collide. Format: [changelog.d/README.md](https://github.com/dbrucknr/ironbgp/blob/main/changelog.d/README.md).

## 4. Push and open the pull request

Push over HTTPS with the GitHub CLI as the credential helper. This ignores any
other configured helper, so it works the same on every machine where
`gh auth login` has been run:

```sh
git -c credential.helper= -c credential.helper='!gh auth git-credential' \
  push https://github.com/dbrucknr/ironbgp.git HEAD:<topic>
gh pr create --base main --head <topic> --title '<prefix>: <summary>' --body-file <body.md>
```

The body says what changed and why, which issues it closes, and anything left
for later (ideas that are not defects go here or in `TODO.md`, not in new
issues).

## 5. Ask for a Codex review

Post the evidence (commands run and their results) as a comment ending with
`@codex review`:

```sh
gh pr comment <pr> --body-file <evidence.md>
```

Codex reviews the head commit it is asked about. It answers either with a
comment naming the reviewed commit and saying it found no major issues, or
with a review and inline comments on that commit. To check from the command
line:

```sh
head=$(gh pr view <pr> --json headRefOid -q .headRefOid)
# Inline findings on the current head:
gh api repos/dbrucknr/ironbgp/pulls/<pr>/comments \
  -q "[.[] | select(.user.login | test(\"codex\")) | select(.original_commit_id == \"$head\")] | length"
# Verdict comments:
gh api repos/dbrucknr/ironbgp/issues/<pr>/comments \
  -q '.[] | select(.user.login | test("codex")) | .body'
```

Fix what is real, reply to what is not, push, and ask again with a new
`@codex review` comment: a verdict on an older commit does not cover the new
head.

## 6. Sync with `main` before merging

`main` does not require branches to be up to date, and every push re-runs CI,
so do not sync for its own sake while the pull request is under review. Do
sync before merging: a branch green against an older `main` can still break
`main`. The branch is current when `main` is an ancestor of it:

```sh
git fetch origin
git merge-base --is-ancestor origin/main origin/<topic> && echo current
```

If not, merge `main` in (a merge, not a rebase, so review comments keep their
commits) and push. On a conflict in `CHANGELOG.md`, move the branch's entry
into a `changelog.d/` fragment.

```sh
git switch <topic>
git merge --no-edit -m "Merge main ($(git rev-parse --short origin/main)) into <topic>" origin/main
git -c credential.helper= -c credential.helper='!gh auth git-credential' \
  push https://github.com/dbrucknr/ironbgp.git HEAD:<topic>
```

## 7. Wait for CI on that exact commit

```sh
head=$(git rev-parse origin/<topic>)       # after a fetch
id=$(gh run list --branch <topic> --workflow ci.yml --json databaseId,headSha \
  -q ".[] | select(.headSha == \"$head\") | .databaseId" | head -1)
gh run watch "$id"
gh run view "$id" --json jobs \
  -q '.jobs[] | select(.conclusion != "success" and .conclusion != "skipped") | .name + ": " + .conclusion'
```

Pull requests run Test, Lint, MSRV, Docs, Book, End-to-end and Coverage
(Codecov's statuses are reported, not required). Fuzz runs only on `main` and
on manual runs; to run it on a branch before merging:
`gh workflow run ci.yml --ref <topic>`.

## 8. Merge with a merge commit, pinned to the tested head

Fetch again and merge only if `main` has not moved and the head is still the
commit CI passed. If either changed, go back to step 6.

```sh
gh pr merge <pr> --merge --match-head-commit "$head"
```

`--merge` keeps the branch's commits (no squash or rebase);
`--match-head-commit` makes GitHub refuse the merge if someone pushed after the
run you checked.

## 9. Tidy up

When a pull request closes an issue, also close or update the issues it makes
obsolete. Remove the worktree (`git worktree remove ../ironbgp-<topic>`) and
any uniquely tagged images (`docker rmi <tag>`).

## Issues: when to open one

Follow [AGENTS.md, When to open an issue](https://github.com/dbrucknr/ironbgp/blob/main/AGENTS.md#when-to-open-an-issue):
fix small in-scope findings in the current pull request, comment on an
existing issue if one covers it (search first with
`gh issue list --search '<words>' --state all`), and open a new issue only for
the categories listed there.
