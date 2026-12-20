# Pinning

## Why a SHA and not a tag

`uses: actions/checkout@v7` points at a tag. Whoever controls that repo can move the tag to new code, and your next run pulls it with no change on your side. That's how the tj-actions/changed-files compromise in March 2025 spread.

A full commit SHA can't be moved. The comment keeps it readable:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

Reusable workflows get pinned the same way:

```yaml
uses: google/osv-scanner-action/.github/workflows/osv-scanner-reusable.yml@a2b667c3c1f146327c5e3ec33cc24173895ae77e # v2.8.0
```

## Find the SHA for a release

```sh
git ls-remote https://github.com/actions/checkout refs/tags/v7.0.1 'refs/tags/v7.0.1^{}'
```

If two lines come back, use the one ending in `^{}`. That's the commit. One line means the tag already points at the commit.

Check the SHA is on the real repo, not a fork. zizmor's `impostor-commit` audit does this for you.

## Keep pins current

Dependabot updates SHA pins and the version comment together. `templates/dependabot.yml` has this:

```yaml
- package-ecosystem: github-actions
  directory: /
  schedule:
    interval: weekly
  cooldown:
    default-days: 7
```

`cooldown` waits 7 days after a release before suggesting it. Most hijacked releases get caught and pulled within days. You don't want to be first.

## Pins in this repo

| Action | Version | SHA |
|---|---|---|
| actions/checkout | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| actions/setup-node | v7.2.0 | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` |
| actions/setup-python | v7.1.0 | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` |
| actions/setup-go | v7.1.0 | `d8cbb8045d7f43706b9177cceb36c1f91a6644d5` |
| actions/dependency-review-action | v5.0.1 | `bbc44d14a204704ccc493733616cd1e93a0321ec` |
| zizmorcore/zizmor-action | v0.9.2 | `1b4550e929643b8b26a62303c6bd64814271a4f1` |
| google/osv-scanner-action | v2.8.0 | `a2b667c3c1f146327c5e3ec33cc24173895ae77e` |

`tests/test_pins.py` fails if any template uses a different SHA than `ci.yml`. When Dependabot bumps `ci.yml`, update the templates and this table in the same PR.
