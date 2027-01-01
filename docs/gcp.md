# Google Cloud

[Back to the docs](README.md)

`ldo gcp` reads Google Cloud as whoever gcloud is signed in as. It keeps no sign-in of its
own and reads no key file: it asks gcloud for the access token it already holds, and calls
Google directly with it. Nothing here changes a project.

```bash
ldo gcp whoami                          # the account gcloud is signed in as, and its project
ldo gcp whoami -p audit                 # the same, for the gcloud configuration called audit
ldo gcp whoami --project my-project-123 # with another project's details
ldo gcp whoami -o json                  # for a script
ldo gcp projects                        # every project the account can read
```

## Signing in

Sign gcloud in the way you already do, and `ldo` uses that:

```bash
gcloud auth login                       # in a browser
gcloud config set project my-project-123
```

`ldo` then runs `gcloud auth print-access-token` when a command needs a token, and keeps it
only in memory, for a few minutes. It is never written to disk, logged or shown.

This is secretless by design. There is no way to give `ldo` a service account's key file,
and there will not be one: a key is a password that never expires, and Google's own advice
is not to make them.

### In a pipeline

A pipeline signs in with workload identity federation: it swaps the short-lived OIDC token
its platform gives it for a Google one, with no secret stored anywhere. `ldo` takes the
result in either of two ways.

With gcloud installed, nothing more is needed: once the federation's credentials are set
for gcloud, `ldo` asks it for a token as it does on your own machine. Without gcloud, put the
access token in `GOOGLE_OAUTH_ACCESS_TOKEN`, the variable Terraform's provider reads too
(`CLOUDSDK_AUTH_ACCESS_TOKEN`, gcloud's own, is read after it), and name the project:

```yaml
permissions:
  id-token: write # lets the job ask GitHub for its OIDC token
  contents: read

steps:
  - id: auth
    uses: google-github-actions/auth@v3
    with:
      workload_identity_provider: ${{ secrets.GCP_WORKLOAD_IDENTITY_PROVIDER }}
      service_account: ${{ secrets.GCP_SERVICE_ACCOUNT }}
      token_format: access_token
  - run: ldo gcp whoami
    env:
      GOOGLE_OAUTH_ACCESS_TOKEN: ${{ steps.auth.outputs.access_token }}
      GOOGLE_CLOUD_PROJECT: ${{ secrets.GCP_PROJECT_ID }}
```

None of the three is a credential. They are read from secrets so that GitHub hides them in
the run's log, which anyone can read in a public repository. `whoami` and `projects` print
more than they cover: each project's number, and the number of the organisation or folder it
is in. In GitHub Actions (`GITHUB_ACTIONS` is `true`) `ldo` asks the runner to hide those as
well, with `::add-mask::`, before it prints them, so the log shows `***` in their place for
the rest of the job.

A script still reads the real numbers with `-o json`, `csv` or `tsv`: the request goes to
stderr, and stdout stays data. For a table it goes to stdout as well, ahead of the table,
where the runner is sure to read it first. Two things follow from a number being hidden.
GitHub will not pass it from one job to another as an output, and it is hidden wherever
else the job prints those digits.

A token in the environment is used when no profile is named. Name one with `-p` and gcloud
is asked, whatever the environment holds.

## Profiles and projects

A profile is one of gcloud's own configurations, by its name there
(`gcloud config configurations list`): `-p audit`, or `LDO_GCP_PROFILE`. Without either it is
the one gcloud has active. There is no section for Google Cloud in `ldo`'s config file,
since gcloud's configurations already say who you are and where you work.

The project is the first of these that is set: `--project`, `CLOUDSDK_CORE_PROJECT`,
`GOOGLE_CLOUD_PROJECT`, `GOOGLE_PROJECT`, and then the configuration's own. Give it by its
id (`my-project-123`) or its number.

## whoami

Asks Google who the token is for, and reads the project. It shows that the sign-in still
works, and where you are before you run anything else.

| Field | What it is |
| --- | --- |
| `profile` | the gcloud configuration, or null for the active one |
| `account` | the account's email address; null when the token does not carry one, as a service account's does not unless it was asked for |
| `kind` | `user` or `service-account`, read from the address; null without one |
| `subject` | the account's own id at Google, which every token carries |
| `project_id`, `project_number`, `project_name` | the project, by the name people give it, the number Google does, and its display name |
| `parent` | the organisation or folder the project is in, such as `organizations/123456789012`; null for a project with neither |
| `state` | `ACTIVE`, or `DELETE_REQUESTED` for a project waiting to be deleted |

With no project set anywhere, it still says who you are, notes that there is no project,
and leaves the project's fields empty.

Any account may ask who it is. The project's details need `resourcemanager.projects.get`
on that project, which the Viewer and Browser roles hold.

## projects

```bash
ldo gcp projects                 # every project the account can read
ldo gcp projects -o json         # with labels as an object, and when each was made
ldo gcp projects --sort name
```

Lists every project the account has `resourcemanager.projects.get` on, in whichever
organisation or folder, with its number, display name, parent, state and labels. A project
waiting to be deleted is listed too, and its state says so.

## When it goes wrong

- **`'gcloud' is not on PATH`**: install the
  [Google Cloud CLI](https://cloud.google.com/sdk/docs/install), or set
  `GOOGLE_OAUTH_ACCESS_TOKEN` in a pipeline.
- **`gcloud is not signed in`**: run `gcloud auth login`. A sign-in an organisation makes
  you repeat every so often fails the same way.
- **`gcloud has no configuration called ...`**: `gcloud config configurations list` shows
  the ones it has.
- **`HTTP 403 PERMISSION_DENIED`**: Google answers this both for a project the account may
  not read and for one that does not exist, so check the name first, then the account's
  roles on it.
- **`HTTP 401 UNAUTHENTICATED`**: the token was refused. `ldo` asks gcloud for a new one
  once and tries again; if that fails too, sign in again.
- **Behind a proxy that inspects TLS**: `ldo` passes its proxy and its CA bundle to gcloud
  (as `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`, unless that is already set), so both follow
  [the same settings](network.md).
