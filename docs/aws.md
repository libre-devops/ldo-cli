# AWS

[Back to the docs](README.md)

`ldo aws` reads AWS as whoever the AWS CLI is signed in as. It keeps no sign-in of its own:
it asks the AWS CLI for the credentials it already holds, signs each request with them, and
calls AWS directly. Nothing here changes an account.

```bash
ldo aws whoami                          # the account and identity the AWS CLI is signed in as
ldo aws whoami -p audit                 # the same, for the AWS CLI profile called audit
ldo aws whoami --region eu-west-2       # asked of that region
ldo aws whoami -o json                  # for a script
ldo aws regions                         # the regions the account may use
ldo aws resources                       # what is tagged in the profile's region
ldo aws resources --all-regions         # and in every region the account may use
ldo aws resources -t s3 --tag environment=dev
ldo aws roles                           # the account's IAM roles, and who each trusts
ldo aws oidc                            # who may sign in through its OIDC providers
```

## Signing in

Sign the AWS CLI in the way you already do, and `ldo` uses that:

```bash
aws login                       # the console's sign-in, in a browser
aws sso login --profile audit   # IAM Identity Center, for a profile set up with aws configure sso
```

Whatever the AWS CLI can sign in with works: `aws login`, IAM Identity Center, a profile that
assumes a role, a credential process, or access keys. `ldo` runs `aws configure
export-credentials` to read them, keeps them in memory for the one command, and never writes,
prints or logs them. When the AWS CLI's sign-in has run out, the command says so and how to
sign in again: it does not open a browser itself.

A pipeline that has no AWS CLI sets the usual variables instead, and `ldo` signs with those:

```bash
export AWS_ACCESS_KEY_ID="..." AWS_SECRET_ACCESS_KEY="..." AWS_SESSION_TOKEN="..."
export AWS_REGION="eu-west-2"
```

## Profiles and regions

There is no `[aws]` section in `ldo`'s config file. A profile is one of the AWS CLI's own, by
the name it has there (`aws configure list-profiles` lists them), and `-p` picks one, or
`LDO_AWS_PROFILE`. Without either it is the one the AWS CLI would pick itself: `AWS_PROFILE`,
else `default`.

Credentials are chosen as the AWS CLI chooses them. A profile named with `-p` is used. With
none named, an access key in the environment wins, and otherwise it is the AWS CLI's default
sign-in.

The region is the first of these that is set: `--region`, `AWS_REGION`,
`AWS_DEFAULT_REGION`, the profile's own `region`, and then `us-east-1`.

## whoami

`ldo aws whoami` asks AWS who the credentials belong to, so it also shows that the sign-in
still works. Any identity may ask: it needs no permission, and no policy can refuse it.

| Field | What it holds |
| --- | --- |
| `account_id` | the account's twelve-digit number |
| `partition` | `aws`, `aws-cn` (China) or `aws-us-gov` (GovCloud) |
| `kind` | `root`, `user`, `assumed-role` or `federated-user` |
| `name` | the user, or the role a session is of; empty for the root user |
| `session` | a role session's own name, which for IAM Identity Center is the person's |
| `root` | true for the account's root user |
| `arn`, `user_id` | the identity as AWS writes it |

Signed in as the account's root user, it warns on stderr. No policy can limit the root user,
so AWS's advice is to use it to make an administrator and then sign in as that.

## regions

```bash
ldo aws regions            # the regions the account may use now
ldo aws regions --all      # and those it has not turned on
```

The older regions are on for every account (`ENABLED_BY_DEFAULT`). The newer ones are off
until the account opts in, which takes a while each way: `ENABLING`, then `ENABLED`, and
`DISABLING`, then `DISABLED`. As JSON each has its `region`, its `status` and `enabled`,
which is true for the two it can be used in.

It needs `account:ListRegions`. The account API has one address for all of standard AWS
(in `us-east-1`) and one for China, so `--region` only says which of those to ask. GovCloud
has no account API, and says so.

## resources

```bash
ldo aws resources                               # the profile's region
ldo aws resources --region eu-west-2            # another
ldo aws resources --all-regions                 # every region the account may use
ldo aws resources -t ec2:instance -t s3         # only instances and buckets
ldo aws resources --tag environment=dev         # only those tagged environment=dev
ldo aws resources --tag owner                   # only those with an owner tag, whatever it says
```

This lists what AWS's tagging API knows, and that is worth knowing before trusting an
empty list:

- A resource is listed once it has been tagged, and stays listed if its tags are later
  removed. One that never had a tag is not there. What Terraform deploys with the
  provider's `default_tags` always is.
- Only the services that support the tagging API are covered: nearly all, but not every
  resource type of each.
- Resources of the services with no region (IAM, CloudFront, Route 53) are listed in
  `us-east-1`, so `--all-regions` shows them and a sweep of one other region does not.

`--type` takes a service (`s3`) or one of its resource types (`ec2:instance`), and
`--tag` a `KEY=VALUE`, or a `KEY` for any value. Give either more than once: a resource
must be of one of the types, and have every tag named. The same tag given twice takes
either value.

The type and name are read from each ARN (`function` and its name, for a Lambda function).
A bucket's ARN is its name alone, so it has no type. As JSON each resource has `region`,
`service`, `type`, `name`, `account_id`, `arn`, and `tags` as an object.

It needs `tag:GetResources`, and `account:ListRegions` for `--all-regions`, which asks the
regions eight at a time. A region that refuses (an organisation's policy can deny whole
regions) ends the sweep, and the error names it.

## roles

```bash
ldo aws roles                      # every role, and who may assume it
ldo aws roles --path /deploy/      # only the roles under a path
ldo aws roles -o json              # with each trust policy's statements whole
```

A role is assumed by whoever its trust policy lets in: an AWS service, an account, a user
or another role, or an identity provider. `TRUSTED BY` names each of them once, as the
policy does (`anyone` for a star), and says no more than that: what the policy asks of them
(its conditions), and what a statement of it denies, are only in the JSON. It warns of a
role whose policy allows with `NotPrincipal` or `NotAction`, which the table cannot show.

As JSON each role has `name`, `path`, `arn`, `id`, `description`, `created`,
`max_session_seconds`, `service_linked` (true for a role an AWS service made for itself, under
`/aws-service-role/`), `trusted_by`, and `trust`, the policy's statements. Each statement has
its `effect`, `principals` (a `kind` and a `value` each), `actions`, `conditions` (an
`operator`, a `key` and its `values`) and `negated`, which is true for one written with
`NotPrincipal` or `NotAction`: everyone, or everything, but what it names.

It needs `iam:ListRoles`. IAM has one address for all of standard AWS, so `--region` only
says which partition to ask.

## oidc

```bash
ldo aws oidc                       # each OIDC provider, the roles that trust it, and whom they take
ldo aws oidc -o json               # with every condition, as written
```

A pipeline with no stored key signs in through an OIDC provider: GitHub Actions, GitLab or
Terraform Cloud hands the job a token, and a role whose trust policy names the provider
takes it. What keeps that to the jobs meant is the policy's condition on the token's
subject, which for GitHub names the repository and the branch or environment
(`repo:ORG/REPO:ref:refs/heads/main`). `ldo aws oidc` reads every role's trust policy and
lists each way in:

| State | What it means |
| --- | --- |
| `limited` | the role names the subjects it takes |
| `open` | the role names no subject, or takes one like a lone star (`StringLike` and `*`): it takes every identity the provider signs in, which for a public provider is anyone's |
| `unused` | a provider no role trusts |
| `missing` | a role trusts a provider the account has not got, so nothing can come in that way until it has |

It warns on stderr of each `open` one, and still exits 0: it lists, and the judgement is
yours. `SUBJECT` and `AUDIENCE` are what the policy says the token's `sub` and `aud` may be,
read from the conditions that name a value (`StringEquals`, `StringLike` and
`StringEqualsIgnoreCase`). With no audience of its own, a role takes any the provider was
registered with (`provider_audiences` in the JSON).

As JSON each has `issuer`, `provider_arn`, `provider_exists`, `provider_audiences`, `role`
and `role_arn` (null for an unused provider), `state`, `open`, `subjects`, `audiences` and
`conditions`. `open` is about the trust policy alone, so it can be true of a `missing` one.

What it does not weigh, so read the JSON before relying on it:

- Only statements that allow are read. One that denies can take some of it back.
- A subject with a wildcard in it is `limited` however much the wildcard takes in:
  `repo:ORG/*` is every repository of the organisation.
- A condition on another claim than the subject is listed, not judged.
- A statement written with `NotPrincipal` or `NotAction` is not read, and it warns of each
  role that allows with one.

It needs `iam:ListRoles`, `iam:ListOpenIDConnectProviders` and
`iam:GetOpenIDConnectProvider`.

## When it goes wrong

- **`'aws' is not on PATH`**: install the
  [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), or
  set the access key variables above.
- **`the AWS CLI is not signed in`**: its sign-in has run out. Run `aws login`, or
  `aws sso login --profile NAME`.
- **`The config profile (NAME) could not be found`**: the AWS CLI has no profile of that name.
- **`HTTP 403 SignatureDoesNotMatch` or `RequestExpired`**: AWS refuses a request signed more
  than five minutes from its own time. Check the machine's clock.
- **`HTTP 403 InvalidClientTokenId`**: AWS does not know the access key. It was deleted, or the
  region is in another partition (China, GovCloud) than the account.

Behind a proxy, or one that inspects TLS, `ldo` and the AWS CLI it runs both follow
[the network settings](network.md).
