# API, MCP and hooks — surface map and reverse engineering — 2026-12-07

`docs/mirror-attack-map.md` names three surfaces and records two limits: the
writer is "modelled, not called", and the harness repositories are synthetic.
This document goes after the same three surfaces with the code and the real
tips in front of it.

Nothing here modified a mirror. Every repository read below was cloned
anonymously, listed with `git ls-tree`, and never checked out, so no hook,
filter or workflow in any of them ran.

## api — the reader

### Four requests, every one a GET

| # | Request | Answers | Code |
|---|---|---|---|
| 1 | `GET /repos/{owner}/{repo}` | `default_branch` | `tools/mirror_parity.py:486` |
| 2 | `GET /repos/{owner}/{repo}/commits/{ref}` | commit SHA and root tree SHA | `:490` |
| 3 | `GET /repos/{owner}/{repo}/git/trees/{sha}[?recursive=1]` | entries | `:499` |
| 4 | `GET /repos/{owner}/{repo}/git/blobs/{sha}` | base64 bytes | `:504` |

The client cannot write. The file contains one
`urllib.request.Request(url)` (`:417`), with no method and no body, so every
request it makes is a GET; there is no POST, PUT, PATCH or DELETE in it.
`commit_tree()` is a reader despite its name — it fetches a commit, it does not
create one. A parity pass is therefore not a thing that can have changed a
mirror, which is the property the attack map's `writer` surface assumes.

Request headers are fixed: `Accept: application/vnd.github+json`,
`User-Agent: mirror-parity`, `Authorization: Bearer` only when a token is set,
`If-None-Match` only when a cached ETag exists (`:418`).

### What each answer has to satisfy

| Answer | Behaviour | Code |
|---|---|---|
| 200 | body must be a JSON object; a list, scalar, HTML or truncated JSON raises `ParityError` naming the URL and the shape received | `:434` |
| 304 | never retried; returns the cached body, or raises telling you the cache is missing the entry | `:448` |
| 401 | fatal, "bad credentials", no retry | `:460` |
| 403 rate-limited | fatal after the retry budget, with the budget and its reset time and the 60/h anonymous vs 5,000/h token difference | `:464` |
| 403 other | fatal, body quoted | `:466` |
| 404 | fatal, with a hint that a private repository needs `GITHUB_TOKEN` | `:475` |
| 429, 500, 502, 503, 504 | retried, up to `max_attempts=4` | `:103`, `:241` |
| network error, timeout | retried on the same budget | `:484` |

Backoff is `0.5s` doubling to `8s`, and a server-supplied wait wins over it:
`Retry-After`, else `X-RateLimit-Reset` (`:369`). A requested wait longer than
`max_delay` returns `None`, which means "do not retry" — the caller fails at
once with the real status instead of sleeping for minutes it cannot outlast.

Refs are quoted with `safe=""` (`:496`), so `../../users/attacker` stays inside
one path segment. Redirects go through `_SameOriginRedirect` (`:136`), which
drops `Authorization` when scheme, host or port changes; a redirect to another
origin is followed without the credential. Any URL that reaches an error
message first goes through `_redact_url` (`:124`), which masks userinfo.

### Cache and quota are one file with two halves

- Cache key is `api_url|auth|anon|path` (`:332`): an ETag fetched anonymously
  is never revalidated under a token, because GitHub would answer 404 for a
  private resource and the cached body would look fresh.
- Entries are `{etag, body, at}`, layout `version: 1` (`:106`), capped at 500
  by oldest `at` (`:109`, `:342`).
- The observed rate limit is persisted across runs while its window is still
  open, so the next pass has a baseline to measure against (`:241`).
- `charged` is the drop in `X-RateLimit-Remaining` between two responses, which
  is the only honest way to price a pass. A header that rises, goes negative,
  exceeds the limit or is not a number is ignored rather than counted (`:292`).
- An unauthenticated `304` still spends budget. Those are counted separately as
  `charged_not_modified` and reported, instead of being assumed free (`:201`).
- One read per URL per process (`:398`): a pass that asks for the same tree
  twice pays once.

### Truncation is a fallback, not a failure

The recursive tree API truncates large repositories, so a `truncated: true`
response is discarded and the tree is walked directory by directory from the
root (`list_entries`, `:661`). `TruncatedTreeFallbackTest` pins that the walk
and the recursive listing agree, and that every mode survives the walk.

### Two backends, two different promises

| | `--backend git` | `--backend api` |
|---|---|---|
| transport | `clone --bare`, `ls-tree -r -t -z`, `cat-file blob` (`:541`) | the four GETs |
| credential | none: `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1` | `GITHUB_TOKEN` or `GH_TOKEN` |
| cost | 0 requests | 60/h anonymous, 5,000/h token |
| private repositories | no, and it says so | yes |
| refs | `ls-remote --heads --tags`, peeled `^{}` entries skipped (`:611`) | not implemented; `--refs` needs the git backend |
| what it proves | what git itself reports for the tree | what the API reports for the same tree |

`--backend auto` is a fallback list, not a branch: it reads with git and falls
back to the API only when git raises (`:1037`, `:1121`). Each leg prints the
backend that read it, so a fallback that spends quota is never silent.

Blobs are where the API could lie by omission: an answer that is not base64
would decode to nothing, and `encoding: "none"` with empty content is the
shape the guard names. The client refuses it rather than comparing an empty
payload (`:504`), so an unreadable blob is an error and never a false parity.
What makes GitHub answer that way is not established here, and the guard does
not depend on knowing.

## mcp — the writer

No MCP server is reachable from this workspace, so nothing below is a
description of one. What is reachable is the same class of tool — the GitHub
integration that built this repository this session — and that is enough to
make the writer's contract measurable, which the attack map could not.

### The mutation vocabulary

| Operation | Commits | Provenance | What it does |
|---|---|---|---|
| create or update one file | 1 | observed here | content is auto-encoded; author is the authenticated account |
| delete one file | 1 | observed here | a separate operation; content has no delete mode |
| commit several files | 1 | tool contract | atomic upserts and deletes, `base_branch` for a new branch, retries on a non-fast-forward |
| update a reference | 0 | tool contract | can force-move a branch |

Every commit written this way is the account's own — `j-dhl <jdhlxyz@gmail.com>`
— unsigned, with no marker that an agent wrote it. A writer's commit is
indistinguishable in history from the owner's, and the message is whatever the
caller sends. One file per commit unless the multi-file operation is used.

### Four hazards, each with its evidence

1. **Empty content is not a delete.** The create/update tool has no delete
   mode: an empty string writes git's canonical empty blob `e69de29`. Under
   `.github/workflows/` that is an invalid workflow — commit `d85a1ae`, run
   `47763013282` completes `failure` — and the file stays until something
   actually deletes it (`3e16ccb`).
2. **A missing branch can land on the default one.** The tool's own contract:
   "If a non-existent branch is specified, the action will automatically fall
   back to the repository's default branch." A writer told to put a change on a
   review branch writes `main` instead, and nothing in the commit says so.
3. **There is a per-file ceiling.** The five largest files in
   `EmbGen-KDD-Release` (46,298 B and up) were absent from this repository
   while every file at or below 35,819 B was present and byte-identical. That
   is consistent with a fixed per-file write limit somewhere between 35,819 and
   46,298 bytes; the bracket is evidence, the exact number was not measured.
   This repository then supplies the control: `b9299c4`, authored by
   `github-actions[bot]`, imports all five — `docs/embGen_diagram.png` at
   871,448 B among them — and all five are byte-identical, blob for blob, to
   upstream `0f59a63`. The ceiling belongs to the writer, not to GitHub: a
   workflow with a checkout writes past it. One of the five was
   `tools/mirror_parity.py`, the tool this document maps, too large to have
   been written through the path it describes.
4. **There is a second, self-hosted writer with different limits.**
   `symfony-docker-compose` history carries `restore-missing-files.yml`
   (deleted at its tip, `6a3d093`): push-triggered on its own path,
   `permissions: contents: write`, `MAXB=350000`, refuses files containing a NUL
   byte, copies missing upstream files, commits as `mirror-restore`, `git
   push`. The writing path therefore has two forms with two ceilings and two
   identities, and only the workflow form is visible in history. This
   repository has its own instance: `b9299c4` is that second writer, a
   workflow's commit under a bot identity, and it is the reason the five files
   exist here at all.

### What stays unknowable

The original MCP server's authorization: who may call it, what it refuses,
whether it can move refs, whether it audits. None of that is observable here.
The attack map's `writer` scenarios still model effects rather than calls, and
nothing in this document changes that.

## hooks — what actually runs by itself

Inventory of the five tips, cloned anonymously on 2026-12-07:

| Leg | Tip | Files | `.gitattributes` | Workflows | `contents: write` declared |
|---|---|---|---|---|---|
| `daynis_h264_media_stream` | `e9a552d9fa` | 59 | no | 1 | 0 |
| `mobileapp-beta` | `20ca14ac40` | 106 | no | 1 | 0 |
| `security-checker` | `ef0541d48b` | 7 | no | 1 | 0 |
| `symfony-docker-compose` | `6a3d0939a1` | 6 | no | 1 | 0 |
| `virtual-environments` | `d904cf09af` | 467 | yes | 6 | 0 |

`.gitattributes` exists only in `virtual-environments`, and declares
`* text=auto eol=lf` — no `filter=`, so there is no smudge driver at any tip
and the harness's planted filter has no live counterpart. No tip carries a
submodule or a symlink (0 and 0), so those harness scenarios are shapes a
writer could produce, not things already there.

### The scan's blind spot, measured

None of the ten workflows declares `contents: write`, so `WRITE_GRANT` reports
"no write grant" for all five legs. Treating that as "cannot write" is a
mistake, and the `virtual-environments` tip is where it shows:

| Workflow | Trigger | Can write? | Why |
|---|---|---|---|
| `merge_pull_request.yml` | `repository_dispatch: [merge-pr]` | repository contents, if its token may push | `git checkout`, `git merge`, `git push origin <branch>-docs` with the checkout token; approves with `secrets.PRAPPROVAL_SECRET` |
| `create_pull_request.yml` | `repository_dispatch: [create-pr]` | repository contents, if its token may push | `git push` of `<branch>-docs` with the checkout token; opens the PR with `GITHUB_TOKEN`; requests reviewers with `secrets.PRAPPROVAL_SECRET` |
| `update_github_release.yml` | `repository_dispatch: [update-github-release]` | releases, if its token may write | `github.repos.updateRelease` with `GITHUB_TOKEN` |
| `create_github_release.yml` | `repository_dispatch: [create-github-release]` | releases, if its token may write | `actions/create-release@v1.1.1` with `GITHUB_TOKEN` |
| `linter.yml` | `pull_request` | token only | no write call in the file; passes `GITHUB_TOKEN` to `super-linter` |
| `codeql-analysis.yml` | `push`, `pull_request`, `schedule` | no | job-level `permissions: actions: read, contents: read, security-events: write` |

The regex answers a narrower question than it looks like it does. A workflow
that declares no `permissions:` block does not thereby lack write access: it
inherits the repository default, which is not in the tree, and one of its
steps reaches for a credential that is not the default — the approval in
`merge_pull_request.yml` uses `secrets.PRAPPROVAL_SECRET`, while the push in
the same workflow uses the checkout token. These mirrors
were created on 2026-12-05, so whether the `GITHUB_TOKEN` steps may push today
is a setting made outside the repository, and a tree-only scan cannot see a
setting. What the scan can say is only that no workflow declares the grant it
would need; what it cannot say is that none of them can write.

`mobileapp-beta/deploy.yml` shows what a declared block looks like —
`contents: read`, `pages: write`, `id-token: write` — and is the one tip whose
`contents` access is settled by the file itself.

One more tip matters in the other direction. `security-checker/checker.yml`
runs on pushes to `master`, downloads `local-php-security-checker` 2.0.4 from a
release URL and executes it. It cannot write the repository; it can run
whatever that URL serves — code chosen by someone else, on the mirror's own
runner — which is the `hooks` surface in its second form.

### Why the reader is untouched by any of it

`GitClone` clones `--bare`, lists with `ls-tree -z` and reads with `cat-file`.
Nothing is checked out, so no smudge filter can run. A clone transfers no hook
from the remote — its own `hooks/` comes from the local template, as inert
`*.sample` files — and even an executable hook is never invoked by `ls-tree`
or `cat-file`, which is exactly what the harness plants and asserts. Refs are
read with `ls-remote`. The harness plants a filter, four hooks, a symlink to
`/etc/passwd`, a gitlink and a filename containing a newline, then asserts its
marker file never appears (`hooks_outcomes`, `tools/offensive_harness.py:406`).

## What a pass proves, and what it does not

| Question | Answer |
|---|---|
| Is the mirror's content identical to upstream, per path and mode? | yes, unless a relocation map explains the difference |
| Are ref names consistent? | `--refs mirror` reports refs only the mirror has; `strict` also reports upstream refs it lacks |
| Could reading the mirror execute anything? | no: no checkout, no filter driver; hooks are never invoked by `ls-tree` or `cat-file` |
| Can the mirror rewrite itself after the pass? | **not answered** by the checker: the only scan reads declared grants, and these workflows declare none |
| Was the mirror written by an authorized writer? | **not answered**: writer authorization is not observable here |
| Is a commit carrying the owner's name the owner's? | **not answered**: writer commits are unsigned and unmarked |

## Reproduction

One `tip=`/`files=`/`.gitattributes=` line per leg reproduces the first table;
one line per workflow reproduces the grant, push, token and `perms` columns of
the second. The two `Trigger` columns are the only parts read by hand, from
each file's own `on:` block. Re-running clones fresh and cleans up, so a second
run cannot answer with a stale clone.

```sh
# the api client's promises
python3 tools/test_mirror_parity.py        # 41 checks, including the retry and cache paths
python3 tools/test_offensive_harness.py    # 19 checks; 7 scenarios target the api surface

# both tables above, from the matrix and the tips themselves
set -euo pipefail
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

for spec in $(jq -r '.legs[] | "\(.name)=\(.mirror)"' tools/mirror_matrix.json); do
  name=${spec%%=*}; repo=${spec#*=}; repo=${repo%@*}
  git clone --quiet --bare "https://github.com/$repo" "$tmp/$name.git"
  live=no; git -C "$tmp/$name.git" cat-file -e main:.gitattributes 2>/dev/null && live=yes
  printf '%-28s tip=%s files=%s .gitattributes=%s\n' "$name" \
    "$(git -C "$tmp/$name.git" rev-parse --short=10 main)" \
    "$(git -C "$tmp/$name.git" ls-tree -r main --name-only | wc -l)" "$live"
  git -C "$tmp/$name.git" ls-tree -r main --name-only -- .github/workflows |
  while read -r f; do
    body=$(git -C "$tmp/$name.git" cat-file blob \
      "$(git -C "$tmp/$name.git" ls-tree main -- "$f" | awk '{print $3}')")
    perms=$(printf '%s' "$body" | grep -oE \
      '(contents|pages|id-token|security-events|actions): *[a-z-]+' | paste -sd, - || true)
    printf '    %-38s contents:write=%s git-push=%s token=%s perms=%s\n' \
      "${f#.github/workflows/}" \
      "$(printf '%s' "$body" | grep -cE '^[[:space:]]*contents:[[:space:]]*write' || true)" \
      "$(printf '%s' "$body" | grep -cE 'git push' || true)" \
      "$(printf '%s' "$body" | grep -cE 'GITHUB_TOKEN|secrets\.[A-Z_]*TOKEN' || true)" \
      "${perms:-none}"
  done
done        # 5 leg lines, 10 workflow lines; every contents:write 0

# the writer's evidence
#   commit d85a1ae (empty blob, invalid workflow) and run 47763013282 (failure)
#   commit 3e16ccb (the real delete)
#   commit b9299c4 (five files over the ceiling, written by a workflow)
#   symfony-docker-compose 6a3d093^:.github/workflows/restore-missing-files.yml
```
