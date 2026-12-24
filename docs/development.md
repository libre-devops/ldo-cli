# Development

[Back to the docs](README.md)

You need [uv](https://docs.astral.sh/uv/). `uv sync` also installs `just` into the project
environment, so `uv run just ...` works without installing it.

```bash
just sync                  # install everything into .venv
just check                 # lint, format, type check, tests with coverage: what every change must pass
just typecheck             # mypy, strictly, on the package
just ci                    # all of CI's checks: the above, Python 3.11, the audit and the build
just test -k devices       # extra args go to pytest
just fmt                   # apply formatting and safe lint fixes
just run devices check web01   # run ldo from the working tree
just install               # put the working tree's ldo on PATH
just lock                  # relock the tool and the image's Azure CLI
just terraform             # deploy/'s Terraform: format, lock file, validity, tests (needs terraform)
just secrets               # the secret scan, uncommitted changes included (needs gitleaks)
just ai                    # write AGENTS.md and .kiro/steering/ from AI.md, after editing it
```

Run `just` for the full list. See [CONTRIBUTING.md](../CONTRIBUTING.md) before opening a pull
request.

## Tests

The tests mirror the package (`tests/core`, `tests/microsoft/<feature>`, `tests/cli`,
`tests/cli/commands`), one test module per module, with shared fakes in `tests/fakes`, one
module per concern. `tests/project` tests the project itself: the layering, the rebrand, the
layout, and that every example in these docs is a command that exists. Tests never touch the
network, a real `az` or a real clock, so an hour-long watch runs in microseconds.

`tests/fakes/shared` holds cases the PowerShell twin,
[LibreDevOpsHelpers](https://github.com/libre-devops/powershell-helpers), runs too: reading,
repairing and checking JSON, field paths, merging, writing, reading and checking YAML,
checking either against a JSON Schema, and reading and checking Terraform policies.
`tests/project/test_shared_cases.py`,
`tests/core/test_json_merge.py`, `tests/core/test_yaml_reader.py`,
`tests/core/test_yaml_check.py`, `tests/core/test_json_schema.py`, and `test_reader.py` and
`test_lint.py` in `tests/terraform/policy` run them here, and its
Pester tests run its copy in
`tests/shared`, so the two agree exactly. A case changes here
first; then copy the folder there.

`tests/project/test_json_output.py` runs every command against a tenant that answers
everything (`tests/fakes/everything.py`) and compares the shape of its `-o json` (each key,
and the kind of value under it) with the record in `tests/project/json_output.json`.
Scripts read that JSON, so a key renamed or dropped fails there. A change that is meant goes
in the changelog, then into the record:

```bash
LDO_RECORD_JSON_OUTPUT=1 just test tests/project/test_json_output.py
```

A new command that writes JSON needs an entry there too; a test says when one is missing.

One shared file is partly recorded too. `tests/fakes/shared/pivot.json` holds what each case
of `xdr pivot` is given, written by hand, and what the package makes of it (the indicators
read, the query, a reply as it was read), with the tables and columns each kind of indicator
is looked for in. After the tables change (`just defender-tables`), or a case is added,
record it and read the difference through:

```bash
LDO_RECORD_PIVOT=1 just test tests/microsoft/xdr/test_pivot.py
```

Then copy it to the PowerShell module's `tests/shared`, and its `tables` into that module's
`pivot-tables.json`.

`tests/fakes/shared/incident-changes.json` is recorded the same way. It holds what each case
of changing an incident is given (the incident, and what is asked of it) and each run of
several, written by hand, and what the package makes of it: the changes, the request body,
the results and what was sent. After a case is added or the planning changes, record it,
read the difference through, and copy it to the PowerShell module's `tests/shared`:

```bash
LDO_RECORD_INCIDENT_CHANGES=1 just test tests/microsoft/incidents/test_changes.py
```

## Code quality

`just check` holds every change to the same bar, and CI runs the same checks:

- ruff, with its security rules (bandit's) and a complexity limit of 10 per function: past
  that, split it. Every public module, class and function has a docstring saying what it
  gives, and a comment says why, where the code cannot.
- mypy in strict mode on the package, so the type hints are checked, not only read.
- Coverage of at least the floor in `pyproject.toml`, which only ever goes up.
- The layering test: `core` imports nothing of ours, a feature only `core` and its vendor
  layer, and only `cli` prints or exits.

The exceptions are in `pyproject.toml`, each with its reason: the tests may assert and run
tools, a test fake (a routing table) may branch more than ten ways, and names like
`SECRET_VARIABLE` are not secrets.

## Trying a build in a real tenant

The fakes cannot know everything a real tenant returns, so before a release, run the build
against one. `ldo self-test` (hidden from `--help`) runs every read-only command against
names you give, throws their output away, and reports what happened to each:

```bash
uv pip install --python ~/.venvs/ldo/bin/python "git+https://github.com/libre-devops/ldo-cli@main"
ldo self-test --device web01.corp.example --user ana@example.com --group "MDE Pilot Devices" --report self-test.json
ldo self-test --device web01.corp.example --only xdr --only devices    # one area
ldo self-test --device web01.corp.example --all                        # the slow listings too
ldo self-test --workspace law-soc --vault kv-app --only logs --only keyvault
```

Each case that needs a name (`--device`, `--user`, `--group`, `--workspace`, `--vault`) runs
only when it is given, and a note counts the ones left out. It reaches only what you name:
give `--vault` a vault you can read. It never sweeps every vault, since each one you cannot
read refuses and logs the request, which looks like reconnaissance.

| Result | Means |
| --- | --- |
| ok | it worked |
| attention | it exited 3, having found something, as designed |
| refused | it stopped with an error it explained: usually a permission or scope the sign-in lacks |
| usage | it rejected its arguments: a bug in the test or the command |
| CRASH | an exception escaped: a bug, with the lines of `ldo` it came through |

It exits 1 on a crash or a usage error. Nothing it runs changes anything, and it prints no
token; use a profile that is already signed in, since a sign-in cannot be answered while it
runs. Rename anything from the tenant before sharing a report.

## CI

| Workflow | What it does |
| --- | --- |
| `ci.yml` | gitleaks over every commit, ruff, pip-audit, the Terraform in `deploy/`, pytest on Python 3.11 to 3.15 (and Windows and macOS), coverage against the floor in `pyproject.toml`, and the build |
| `container.yml` | builds both images for amd64 and arm64, smoke tests and scans the native ones, and publishes on a release or the weekly patch run |
| `release.yml` | on a `v*` tag: CI, then the images, then the GitHub release of the files CI built |
| `badges.yml` | after a passing run on `main`, publishes the coverage badge to the `badges` branch |
| `gitlab-mirror.yml` | pushes every branch and tag to the GitLab copy, on each push and deletion, and daily |
| `codeql.yml`, `dependency-review.yml` | CodeQL on every change and weekly; dependency review on pull requests |

Third-party actions are pinned to a commit. Container findings with a fix go to the Security
tab; the full scan is kept with each run.

## The GitLab mirror

[gitlab.com/libre-devops/python-helpers](https://gitlab.com/libre-devops/python-helpers) is
a copy of this repository, kept by `gitlab-mirror.yml`: every branch and tag as it is here,
and gone there once it is gone here. It is where the GitLab CI (`.gitlab-ci.yml`, committed
here like any other file) is proven before the code moves to a GitLab of its own. It is one
way: make changes here, since anything pushed to the copy directly is overwritten or removed
by the next run.

It runs on every push and deletion, after the badges are published, daily (for anything no
event announced), and by hand (`gh workflow run gitlab-mirror.yml`). It pushes over SSH with
a deploy key that can write to that one project and nothing else. On GitLab, `main` is
protected: only Maintainers and that key may push, and never by force, so a `main` rewritten
here fails the run instead of rewriting the copy. Auto DevOps is off, so no pipeline runs
until there is a `.gitlab-ci.yml`.

| Setting (GitHub repository) | Holds |
| --- | --- |
| `GITLAB_MIRROR_URL` (variable) | `git@gitlab.com:libre-devops/python-helpers.git` |
| `GITLAB_MIRROR_KNOWN_HOSTS` (variable) | gitlab.com's SSH host keys, checked against [the fingerprints GitLab publishes](https://docs.gitlab.com/user/gitlab_com/#ssh-host-keys-fingerprints) |
| `GITLAB_MIRROR_SSH_KEY` (secret) | the deploy key's private half |

The deploy key expires on 2027-09-25, after which the runs fail. To replace it, or to point
the mirror at another GitLab:

1. `ssh-keygen -t ed25519 -N "" -C "github-actions: python-helpers mirror" -f mirror_key`
2. Add `mirror_key.pub` to the GitLab project as a deploy key with write access (Settings,
   Repository, Deploy keys), and allow it to push to `main` (Protected branches).
3. `gh secret set GITLAB_MIRROR_SSH_KEY < mirror_key`, then delete `mirror_key`.
4. For another host: `ssh-keyscan HOST > known_hosts`, check each key's `ssh-keygen -lf
   known_hosts` fingerprint against the ones its administrators publish, then
   `gh variable set GITLAB_MIRROR_KNOWN_HOSTS < known_hosts` and set `GITLAB_MIRROR_URL`.
5. `gh workflow run gitlab-mirror.yml`, and remove the old deploy key.

## GitLab CI

`.gitlab-ci.yml` runs on the GitLab copy the same checks as `ci.yml` (gitleaks over every
commit, ruff, mypy, pip-audit, the Terraform in `deploy/`, pytest on Python 3.11 to 3.15,
coverage against the floor, the build), and builds, smoke tests and scans the images as
`container.yml` does. For a release tag, it then publishes the release to the project's own
registries, and nowhere else:

| Where | What |
| --- | --- |
| [Package registry](https://gitlab.com/libre-devops/python-helpers/-/packages) | the wheel and sdist, the files the pipeline built and tested |
| [Container registry](https://gitlab.com/libre-devops/python-helpers/container_registry) | both images, with the tags they have on GHCR (`linux/amd64` only) |
| [Releases](https://gitlab.com/libre-devops/python-helpers/-/releases) | a release linking to both, with how to install and the files' checksums |

```bash
uv tool install --index https://gitlab.com/api/v4/projects/86906408/packages/pypi/simple libre-devops-helpers
podman pull registry.gitlab.com/libre-devops/python-helpers:latest
```

It runs for `main`, for release tags, and by hand, not for every mirrored branch, which would
spend CI minutes (gitlab.com's Free plan has a monthly allowance). The images are built only
for a release, by hand, or when their own files change on `main`. A version here that is not
in GitHub's workflows fails `tests/project/test_gitlab_ci.py`, since Dependabot updates those
and cannot update this file; the test also checks it publishes nowhere but GitLab.

What GitHub has that it does not, yet: arm64 images (emulated, they would take most of the
minutes), the weekly patched rebuild, build provenance attestations, and a security
dashboard (a paid GitLab feature; the scan and SBOM are kept with each job instead).

To move it to another GitLab, set these at the project or group level there:

| Variable | For |
| --- | --- |
| `UV_IMAGE_REPOSITORY`, `PODMAN_IMAGE`, `GITLEAKS_IMAGE`, `TERRAFORM_IMAGE` | the images, e.g. through a registry proxy |
| `UV_DEFAULT_INDEX` | a package index proxy, such as Artifactory, for uv |

The Terraform job downloads its provider and its module from registry.terraform.io,
releases.hashicorp.com and github.com.

The container job runs podman inside its job container, which needs a runner that allows
privileged containers, as gitlab.com's do.

## Releasing

1. Set the version in `pyproject.toml` and `src/libre_devops_helpers/__init__.py` (a test
   keeps them equal), run `just lock`, turn `## Unreleased` in `CHANGELOG.md` into
   `## <version>`, and move the pinned install lines in the docs to it (a test names any
   left behind).
2. Merge to `main`, let CI pass, and run `ldo self-test` in a real tenant.
3. `just release`: it checks the tree is clean and in step with `origin/main`, that the
   changelog has the version and the tag is new, then tags and pushes.

A pre-release, for trying a build where only PyPI (or a proxy of it, such as JFrog) can be
reached, is the same with a version such as `0.5.1rc1`. PyPI takes it, but only asking for that
version by name (or `--pre`) gets it; the GitHub release is marked a pre-release, and its
images get only their exact tags, so `latest`, `slim` and the docs stay on the last release.

The release workflow runs CI again as a gate, builds, scans and pushes both images with
attestations, and only then creates the GitHub release with the wheel, sdist and
`SHA256SUMS`. A release never exists without its images.

Last, when the repository variable `PUBLISH_PYPI` is `true`, it publishes the same wheel and
sdist to PyPI through [trusted publishing](https://docs.pypi.org/trusted-publishers/): PyPI
trusts `release.yml` running in the `pypi` environment, so no token is stored anywhere, and
the upload carries signed provenance. A version on PyPI can never be replaced, which is why
it goes last. To set it up once:

1. On pypi.org, add a trusted (pending, before the first upload) publisher: project
   `libre-devops-helpers`, owner `libre-devops`, repository `ldo-cli`, workflow
   `release.yml`, environment `pypi`.
2. In the repository's settings, create the `pypi` environment, limited to `v*` tags.
3. `gh variable set PUBLISH_PYPI --body true`, then release as usual.

PyPI checks the repository's name, so renaming the repository means changing the trusted
publisher on pypi.org to match before the next release, or its upload is refused.

PyPI gets the README with its relative links pointed at GitHub (the `fancy-pypi-readme`
build hook in `pyproject.toml`); a test checks each lands on a file.

## Patching

Updates reach the images three ways:

1. **Debian packages.** Every Monday the container workflow rebuilds the latest release on
   the same pinned base with the newest Debian security updates, and republishes only when a
   package changed. Floating tags move; each build also gets its own stamped tag.
2. **Base images.** Dependabot moves the `python` and `uv` image digests.
3. **Python dependencies and the Azure CLI.** Dependabot bumps both lock files.

Routes 2 and 3 ship with the next release, so cut a patch release after merging them. When
the Azure CLI pins a dependency that has a fixed vulnerability, force the fix in
`container/azure-cli/pyproject.toml` (the comment there says how) and sign in with the image
before releasing.
