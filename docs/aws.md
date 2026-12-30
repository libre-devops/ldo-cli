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
