# osv-gate

`.github/scripts/osv-gate.py` checks a lockfile against OSV.dev before you install anything.

## Why before install

npm runs `preinstall` and `postinstall` scripts from packages you install. Python runs `setup.py` for source packages. If a package is malicious, the damage happens during install, on your runner, with access to whatever secrets the job has.

Scanning after install is too late. The gate reads the lockfile, which is just text, and stops the job before the package manager touches the registry.

## What it checks

OSV.dev includes the [OpenSSF malicious packages](https://github.com/ossf/malicious-packages) feed. Those entries have IDs that start with `MAL-`.

- Any `MAL-` hit stops the build.
- Regular vulnerabilities (CVE, GHSA, GO-) are printed but don't stop the build. Patch those the normal way, or add `dependency-review.yml` to block them on pull requests.

## Supported files

| File | Ecosystem | Notes |
|---|---|---|
| `package-lock.json` | npm | lockfileVersion 2 or 3 (npm 7 and up) |
| `requirements*.txt` | PyPI | Every package pinned with `==` |
| `go.sum` | Go | |

You can pass more than one file:

```sh
python3 .github/scripts/osv-gate.py package-lock.json api/requirements.txt
```

Not supported yet: `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `Cargo.lock`. The script fails on any file it doesn't know, so it won't pass by accident.

## Fails closed

The build stops (exit `2`) if:

- The lockfile is missing or in a format it can't read
- A requirements file has a package that isn't pinned with `==`
- OSV can't be reached after 3 tries
- OSV sends back a response that doesn't match the request

A gate that passes when it can't check is not a gate.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No known malicious packages |
| 1 | Malicious package found |
| 2 | Check could not run |

## Requirements

Python 3.9 or newer, standard library only. GitHub's Ubuntu runners already have it. The job needs outbound HTTPS to `api.osv.dev`.

## What it won't catch

- A malicious package nobody has reported yet. That's why the templates also turn off install scripts (`npm ci --ignore-scripts`, `pip --only-binary`).
- A package that is already installed on a self-hosted runner from an earlier job. Use ephemeral runners.
- Anything not in the lockfile. If your build runs `npx something` or `pip install something` later, that isn't checked. Add it to the lockfile.

## When a build is blocked

1. Remove the package from your dependencies and regenerate the lockfile.
2. If any machine already installed it, treat that machine as compromised. Rotate every secret it could reach, from a different machine.
3. Check how it got in. Typo in a name, a dependency of a dependency, or a hijacked release.

## Install scripts some packages need

`npm ci --ignore-scripts` skips every dependency's install script. A few packages need theirs (esbuild, sharp, some native modules). Allow only those, after the install:

```yaml
- run: npm ci --ignore-scripts
- run: npm rebuild esbuild
```

## Python with hashes

`templates/python.yml` installs with `--require-hashes`, so every line in `requirements.txt` needs a hash. Generate it with pip-tools:

```sh
pip-compile --generate-hashes requirements.in
```

`--only-binary ":all:"` means pip only installs wheels, so no `setup.py` runs. If a package has no wheel for your platform the install fails. Build that wheel yourself, or drop the flag for that one package and know why.

## Tests

```sh
python3 -m unittest discover -s tests -v   # offline, fake OSV server
bash tests/live.sh                          # real OSV API
```

The live test uses packages that OSV lists as malicious. The fixture files are named so GitHub's dependency graph ignores them. Nothing in them is ever installed.
