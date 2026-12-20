# OSV-Scanner

The templates use Google's OSV-Scanner reusable workflows the way Google documents them:

- Docs: https://google.github.io/osv-scanner/github-action/
- Overview: https://osv.dev/#use-the-github-workflows
- Source: https://github.com/google/osv-scanner-action (Apache-2.0)

## The two jobs

| Job | Runs on | Fails when |
|---|---|---|
| `osv-scan` | push to main, weekly schedule | any known vulnerability in your lockfiles |
| `osv-scan-pr` | pull requests, merge queue | the PR adds a new vulnerability |

The weekly run is Monday 12:30 UTC, same as Google's example.

Results go to Security > Code scanning.

## Pinned by SHA

Google's examples pin to the `v2.8.0` tag. The templates pin to the commit that tag points at:

```yaml
uses: google/osv-scanner-action/.github/workflows/osv-scanner-reusable.yml@a2b667c3c1f146327c5e3ec33cc24173895ae77e # v2.8.0
```

A tag can be moved. A commit SHA can't.

## Permissions

Only the two scan jobs get more than `contents: read`. They get what Google's docs list:

- `actions: read` for the SARIF upload
- `security-events: write` to upload results
- `contents: read` to read the repo

## How it gates the build

The `build` job has `needs: [zizmor, osv-scan, osv-scan-pr]`. It runs only if zizmor passed and whichever scan ran for that event passed. A failed or cancelled check means no install.

The scheduled run scans but doesn't build.

## Changing the scan

Pass `with:` to either scan job. Inputs Google supports:

- `scan-args`: arguments for the scanner, one per line. Don't set `--format` or `--output`.
- `fail-on-vuln`: set `false` to report without failing
- `upload-sarif`: set `false` if you don't have code scanning (private repo without GitHub Advanced Security)
- `results-file-name`, `matrix-property`, `download-artifact`

Example, scan one lockfile only:

```yaml
    with:
      scan-args: |-
        --lockfile=./package-lock.json
```

## Ignoring a finding

Add an `osv-scanner.toml` next to the lockfile. Give every ignore a reason and an expiry date, so it gets looked at again:

```toml
[[IgnoredVulns]]
id = "GHSA-xxxx-xxxx-xxxx"
ignoreUntil = 2027-03-01
reason = "Not reachable. Only used in tests."
```

Never ignore a `MAL-` ID. Remove the package.

## Why the gate is still there

OSV-Scanner runs as its own job. The build job then checks out the code again and installs. `osv-gate.py` runs inside the build job, right before install, on the exact lockfile that's about to be used, and only blocks on malware. Two checks, two places, cheap.
