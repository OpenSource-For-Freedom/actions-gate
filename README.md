# actions-gate

Open source actions gate using OSV and zizmor. 
## Stop blaming cost for why you can't protect your supply chain.

Copy-paste GitHub Actions templates that check your workflows, scan your dependencies, and stop a build before a known malicious package gets installed.

No paid tools. No API keys.

## What runs on every build

1. **zizmor** audits your workflow files. Any finding fails the run.
2. **OSV-Scanner** scans your lockfiles using Google's reusable workflows, set up the way [their docs](https://google.github.io/osv-scanner/github-action/) describe. Full scan on push and weekly, PR scan on pull requests.
3. **osv-gate** checks the lockfile one more time, right before install. Any known malicious package (`MAL-` ID) stops the build.
4. **Install** runs only after all three pass, with install scripts turned off where the package manager allows it.

Every template also has:

- Every action pinned to a full commit SHA
- `permissions: {}` at the top, only what each job needs
- `persist-credentials: false` on checkout
- `set -euo pipefail` in every run step
- Concurrency limits

## Quick start

1. Copy `.github/scripts/osv-gate.py` into the same path in your repo.
2. Copy the template for your stack into `.github/workflows/`:

| Stack | Template | Lockfile |
|---|---|---|
| Node (npm) | `templates/node.yml` | `package-lock.json` |
| Python (pip) | `templates/python.yml` | `requirements.txt` (pinned, with hashes) |
| Go | `templates/go.yml` | `go.sum` |

3. Change `main` in the template if your default branch has another name.
4. Private repo without GitHub Advanced Security? Uncomment `upload-sarif: false` on the two OSV-Scanner jobs.
5. Recommended:
   - `templates/dependency-review.yml` into `.github/workflows/`
   - `templates/dependabot.yml` to `.github/dependabot.yml`
   - The settings in the [checklist](docs/checklist.md)

Push and watch the run.

## Try the gate locally

```sh
python3 .github/scripts/osv-gate.py package-lock.json
```

Exit `0` is clean, `1` is malicious package found, `2` means the check couldn't run. Both `1` and `2` stop the build.

## See it block

Actions tab > **demo-block** > **Run workflow**.

It runs the Node build steps against a lockfile with a known malicious npm package. The run fails at "Block known malicious packages" with the package name and `MAL-` ID in the log. setup-node and `npm ci` never run.

That red run is the gate working.

## Docs

- [OSV-Scanner](docs/osv-scanner.md): how the Google workflows are wired in
- [osv-gate](docs/osv-gate.md): the pre-install malware check and what it won't catch
- [zizmor](docs/zizmor.md): what it checks and how to handle findings
- [Pinning](docs/pinning.md): why SHAs, and how to keep them current
- [Checklist](docs/checklist.md): repo and org settings that go with the templates

## This repo checks itself

`ci.yml` runs zizmor on the workflows and every template, runs OSV-Scanner, unit tests the gate, and runs it weekly against the live OSV API with real malicious packages to prove it still blocks them.

## Credits

This repo wires together free tools other people built and maintain:

- [OSV.dev](https://osv.dev) and [OSV-Scanner](https://github.com/google/osv-scanner) by Google, Apache-2.0. The scan jobs call the [OSV-Scanner GitHub Action](https://github.com/google/osv-scanner-action) reusable workflows as documented at [osv.dev](https://osv.dev/#use-the-github-workflows).
- [OpenSSF malicious-packages](https://github.com/ossf/malicious-packages), the source of the `MAL-` entries in OSV.
- [zizmor](https://github.com/zizmorcore/zizmor) and [zizmor-action](https://github.com/zizmorcore/zizmor-action) for workflow auditing.
- GitHub's [dependency-review-action](https://github.com/actions/dependency-review-action).

None of these projects endorse this repo.

## License

MIT
