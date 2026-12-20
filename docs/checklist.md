# Checklist

The templates protect the build. These settings protect the repo around it. Names are from GitHub's settings pages and can move.

## Org settings (Settings > Actions > General)

- [ ] Allow only actions you've approved, or GitHub-owned plus a short allow list
- [ ] Require actions to be pinned to a full-length commit SHA, if your plan has it
- [ ] Default `GITHUB_TOKEN` permissions set to read only
- [ ] Don't let Actions create or approve pull requests
- [ ] Require approval for workflow runs from outside contributors

## Repo settings

- [ ] Branch protection or a ruleset on your default branch
- [ ] Required status checks: the zizmor, OSV-Scanner (PR) and build checks. Their exact names show up in the list after the first run.
- [ ] Require a pull request before merging, at least one review
- [ ] Dependency graph on (needed by dependency review)
- [ ] Secret scanning and push protection on
- [ ] Dependabot alerts on

## CODEOWNERS

Make workflow changes need a security review:

```
/.github/ @your-org/security
```

Then turn on "Require review from Code Owners" in branch protection.

## In your workflows

- [ ] No `pull_request_target` unless you know exactly why. Never check out PR code in it.
- [ ] No secrets in jobs that run untrusted code
- [ ] `permissions: {}` at the top, add per job
- [ ] `persist-credentials: false` on every checkout
- [ ] Every action pinned to a SHA
- [ ] `set -euo pipefail` in every multi-line run step
- [ ] Nothing downloaded and run with `curl | bash`

## Runners

- [ ] Prefer GitHub-hosted runners. Self-hosted runners keep state between jobs.
- [ ] If self-hosted, make them ephemeral: one job, then destroy.
- [ ] Never attach a self-hosted runner to a public repo.

## When something gets through

1. Treat every runner that installed it as compromised.
2. Rotate every secret those jobs could reach, from a clean machine.
3. Check `Actions` logs for what ran and when.
4. Remove the package, regenerate the lockfile, add the ID to your notes.
