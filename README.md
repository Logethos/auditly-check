# Auditly check

A pull-request guard for infrastructure code, from [Auditly](https://logethos.com/products/auditly/) by Logethos.
It flags, before they merge, eight of the most common settings Auditly's checks would flag in your live accounts:

| Rule | Severity | What it catches |
|---|---|---|
| IAC-S3-PUBLIC | critical | S3 buckets with a public ACL, or a public access block with any setting turned off |
| IAC-SG-OPEN | high | Security group ingress from `0.0.0.0/0` or `::/0` to SSH, RDP, database or other admin ports (or all ports) |
| IAC-RDS-PUBLIC | critical | RDS instances with `publicly_accessible = true` |
| IAC-RDS-UNENCRYPTED | high | RDS instances and Aurora clusters without storage encryption |
| IAC-EBS-UNENCRYPTED | medium | EBS volumes without encryption |
| IAC-GCS-PUBLIC | critical | Cloud Storage buckets granted to `allUsers` or `allAuthenticatedUsers` |
| IAC-GCP-FW-OPEN | high | GCP firewall rules open to `0.0.0.0/0` on admin ports |
| IAC-SQL-PUBLIC | critical | Cloud SQL instances with an authorized network of `0.0.0.0/0` |

## Use it

```yaml
name: Auditly check
on: pull_request
permissions:
  contents: read
  pull-requests: write   # for the comment
jobs:
  auditly:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: logethos/auditly-check@v1   # better: pin the full commit SHA (see "Run it safely")
        with:
          paths: infra
          fail-on: high
          api-key: ${{ secrets.AUDITLY_CI_KEY }}   # optional
```

With a Terraform plan (most accurate, because variables and modules are resolved):

```yaml
      - run: terraform init && terraform plan -out plan.out && terraform show -json plan.out > plan.json
      - uses: logethos/auditly-check@v1
        with:
          terraform-plan: plan.json
```

## Run it safely

- **Pin it to a commit**, not a tag, so the code that runs in your CI can't change under you:
  `uses: logethos/auditly-check@<full commit SHA>  # v1.0.2`. Tags can be moved; a SHA can't.
- **Keep `permissions` minimal**: `contents: read`, plus `pull-requests: write` only if you want the
  comment. Never give the job secrets it doesn't need.
- **Don't run `terraform plan` on pull requests from forks or people you don't trust.** `terraform
  plan` runs code from the pull request (providers, `external` data sources, modules) with your cloud
  credentials. For outside contributions, scan the `.tf` files only (the default), which reads them
  as text and runs nothing.
- The scan never follows symbolic links and, on a GitHub runner, never reads outside the checkout, so a
  pull request can't point it at a file elsewhere on the runner. File and resource names from the
  repository are escaped in the comment, and the action only ever edits the comment it wrote itself.

## What it reads, and what it doesn't

- **`.tf` files:** resource blocks and their literal values. A value from a variable, local, function
  or module can't be known without Terraform, so it is never guessed and never raises a finding. Use
  the plan JSON for those.
- **Terraform plan JSON** (`terraform show -json`): every resource being created or changed.
- **CloudFormation:** JSON templates, and YAML templates when PyYAML is installed on the runner
  (`pip install pyyaml`). A template it can't read is listed under "Not scanned", never skipped silently.
- It runs entirely in your CI with the Python standard library. Your code is never sent to Auditly. Without `api-key`, nothing leaves your CI except the pull-request comment; with it, only the findings listed below are sent.

## Sending results to Auditly

With `api-key` (an Auditly API key with the `ci` scope, made in Auditly → Settings → API), the
action sends **only the findings** (rule, severity, file, line, resource name, message) plus the
repository, pull request, commit and workflow-run link. Auditly keeps each scan as
change-management evidence (CC8.1) and lists it in your evidence pack. No file content is sent.

## Licence

MIT. Issues and questions: support@logethos.com.
