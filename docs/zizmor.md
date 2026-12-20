# zizmor

[zizmor](https://docs.zizmor.sh) reads your workflow files and finds security problems before they run.

## What it catches

- Actions not pinned to a commit SHA
- Template injection: `${{ github.event.pull_request.title }}` and similar pasted straight into a `run:` step
- Tokens with more permissions than the job needs
- `persist-credentials` left on, so the token stays on disk for later steps
- Risky triggers like `pull_request_target` and `workflow_run`
- Cache poisoning in release workflows
- Actions with known vulnerabilities, and commits that only exist in a fork (impostor commits)

Full list: https://docs.zizmor.sh/audits/

## How the templates run it

```yaml
- uses: zizmorcore/zizmor-action@1b4550e929643b8b26a62303c6bd64814271a4f1 # v0.9.2
  with:
    advanced-security: false
```

`advanced-security: false` makes zizmor fail the job when it finds something. With it on, zizmor only uploads results to code scanning and the job passes.

Every other job waits on it, so a bad workflow change never gets to install or build.

## Run it yourself

```sh
pipx install zizmor
zizmor .
```

Add `--persona pedantic` for the strict checks. This repo's own CI runs pedantic on every template.

## Fixing a finding

Fix the workflow. Most fixes are small:

| Finding | Fix |
|---|---|
| `unpinned-uses` | Pin to the full SHA, add `# vX.Y.Z` after it |
| `template-injection` | Move the value to `env:` and use `"$VAR"` in the script |
| `excessive-permissions` | `permissions: {}` at the top, add per job |
| `artipacked` | `persist-credentials: false` on checkout |

Template injection fix:

```yaml
# bad
- run: echo "${{ github.event.pull_request.title }}"

# good
- env:
    TITLE: ${{ github.event.pull_request.title }}
  run: echo "$TITLE"
```

## Ignoring a finding

Only when you're sure it's a false positive. Add a comment on the line:

```yaml
- uses: some/action@abc123 # zizmor: ignore[unpinned-uses]
```

Or list it in `zizmor.yml` at the repo root. Write down why in the PR.
