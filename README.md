<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <img src="docs/logo.png" alt="k8s-remediate-nis2 logo" width="200">
  </picture>
</p>

# k8s-remediate-nis2

**Turn a failed Prowler or kube-bench report into reviewable Kyverno and Terraform fixes, mapped to NIS2 Article 21.**

[![CI](https://github.com/sv222/k8s-remediate-nis2/actions/workflows/ci.yml/badge.svg)](https://github.com/sv222/k8s-remediate-nis2/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`k8s-remediate-nis2` is a small Go command line tool. It reads the JSON report of
Prowler (AWS and Kubernetes) or kube-bench (Kubernetes). For each failed check it
writes a Kyverno policy or a Terraform file, a `mapping.md` table and an optional
`evidence.md` report. It does not scan anything itself.

## The problem

Scanners list hundreds of failed checks. Engineers still write each fix by hand.
They also write the audit evidence by hand: which check failed, which article it
relates to and what changed. This tool automates the repeatable part. A person
still reviews every result.

## 30-second demo

The input is the test reports in this repo. They are derived from real Prowler 5.45
(OCSF) and kube-bench 0.16 (JSON) output. The output below is from a real run.

```sh
k8s-remediate-nis2 remediate \
  --prowler cmd/testdata/prowler_ocsf.json \
  --kube-bench cmd/testdata/kube_bench.json \
  --out out --export-evidence
```

```text
failed findings: 32, files written: 18 (nothing is applied), output: out
```

```text
out/
  kyverno/     block_hostnet.yaml  block_hostpath.yaml  block_hostpid.yaml
               block_hostport.yaml  block_privileged.yaml  require_nonroot.yaml
               require_seccomp.yaml  restrict_capabilities.yaml
  terraform/   s3_public_access_block__acme-public-logs.tf
               s3_encryption_kms__acme-backup-dump.tf
               sg_restrict_ssh__sg-a899c3f6063affe1f.tf
               ... 10 files in total, with shared variables_*.tf and versions.tf
  mapping.md
  evidence.md
  manifest.json
```

One generated file, `terraform/s3_public_access_block__acme-public-logs.tf`:

```hcl
# Remediation for: S3 bucket without Block Public Access; S3 bucket publicly accessible
# Articles: NIS2 Art.21(2)(i), NIS2 Art.21(2)(g), DORA Art.9, DORA RTS 2024/1774 Art.21, NIS2 CIR 2024/2690 Annex 11.1, ISO27001:2022 A.8.3
# WARNING: Block Public Access removes all public access to acme-public-logs. Buckets that are public on purpose
# (static websites, public downloads) and CloudFront distributions that read the bucket without Origin Access Control
# stop serving content to the public. Check who reads the bucket first: aws s3api get-bucket-policy-status --bucket acme-public-logs
resource "aws_s3_bucket_public_access_block" "remediation_acme-public-logs" {
  bucket = "acme-public-logs"

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

Some rows of `mapping.md` (the Articles and Note columns are left out here). `code generated`
and `follow-up required` mean a file was written, not that the finding is fixed:

```text
| Scanner    | Check                               | Resource         | Generated                                             | Status             |
|------------|-------------------------------------|------------------|-------------------------------------------------------|--------------------|
| prowler    | s3_bucket_public_access             | acme-public-logs | terraform/s3_public_access_block__acme-public-logs.tf | code generated     |
| prowler    | eks_cluster_not_publicly_accessible | acme-eks         |                                                       | guidance only      |
| kube-bench | 5.2.2                               | cluster          | kyverno/block_privileged.yaml                         | follow-up required |
| kube-bench | 1.2.5                               | cluster          |                                                       | no mapping         |
```

The top of `evidence.md`. It says that nothing was applied. It also lists the SHA-256 of
each input file (of the file as it is on disk) and of each generated file, the mapping
version, the AWS account and the open items per row.

```text
Records read: 143 | Failed findings (FAIL): 23 | Manual WARN treated as gap: 9 | Passed: 66 | Manual or not assessed: 45 | Other status: 0 | Suppressed (muted): 0 | Duplicate records ignored: 0
Status of the 32 rows below: code generated: 6 | follow-up required: 12 | guidance only: 2 | no mapping: 12 | skipped: 0
```

## Notice and disclaimer

> Technical Remediation & Evidence Assistant for NIS2/DORA. This tool does not certify compliance; risk acceptance remains with the client's management.

> **Important:** The NIS2, DORA and ISO 27001 mappings in this project have NOT
> been reviewed by legal or compliance experts. Do not use them as legal or
> audit advice. DORA Art.9 applies only to financial entities.
>
> References to Delegated Regulation (EU) 2024/1774 (DORA RTS) and Implementing
> Regulation (EU) 2024/2690 were checked against the EUR-Lex text for the article
> or annex title only. Whether a rule applies to your entity was not assessed:
> 2024/1774 is for financial entities, and 2024/2690 is only for DNS, TLD,
> cloud, data centre, CDN, managed service, managed security service, marketplace,
> search engine, social network and trust service providers. The ISO 27001:2022
> controls are loose matches, not an audit result.
>
> **Nothing is applied by this tool.** It writes files. Status `code generated`
> does not mean a finding is fixed.

## Quickstart

Install with Go 1.26 or later, or build from source:

```sh
go install github.com/sv222/k8s-remediate-nis2/cmd/k8s-remediate-nis2@latest

git clone https://github.com/sv222/k8s-remediate-nis2.git
cd k8s-remediate-nis2 && make build && ./bin/k8s-remediate-nis2 --version
```

```sh
prowler aws -M json-ocsf                    # 1. scan AWS
prowler kubernetes -M json-ocsf             # 1. scan Kubernetes
kube-bench run --json > bench.json          # 1. or scan Kubernetes with kube-bench
k8s-remediate-nis2 remediate --prowler prowler.ocsf.json --kube-bench bench.json \
  --out remediation/ --export-evidence      # 2. generate fixes
kubectl apply -f remediation/kyverno/       # 4. apply policies (Audit mode)
terraform plan                              # 5. plan, then apply what you understand
```

Step 3 is yours: read `remediation/mapping.md` and every generated file.

The Kyverno files are `ValidatingPolicy` objects (`policies.kyverno.io/v1`). They need Kyverno 1.17 or later in the cluster.
Kyverno 1.16 and older do not serve that API version. To remove the policies again, run `kubectl delete -f remediation/kyverno/`.

Flags: `--prowler FILE`, `--input-format auto|ocsf|json|asff` (default `auto`), `--kube-bench FILE`,
`--out DIR` (default `./remediation`), `--format text|sarif|markdown` (default `text`), `--kyverno-mode audit|deny`
(default `audit`), `--skip-namespaces LIST` (default `kube-system,kube-public,kube-node-lease,kyverno`),
`--export-evidence`, `--force`. Use at least one scanner flag. The output directory
must be empty. `--force` allows a non-empty directory and removes only the files listed
in its `manifest.json` from the previous run, so old `.tf` files cannot be applied by
accident. Exit code `0` means success, also when some findings have no mapping. Exit
code `2` means an error.

`--format sarif` prints SARIF 2.1.0 to stdout and the summary line to stderr. Each row of
`mapping.md` is one result. Its location is the first generated file, or the input report when
nothing was generated. Use a relative `--out` and input path, so code scanning can link the files:

```sh
k8s-remediate-nis2 remediate --prowler prowler.ocsf.json --out remediation --format sarif > nis2.sarif
```

Upload `nis2.sarif` with `github/codeql-action/upload-sarif`. Severity `critical` and `high` become
`error`, `medium` becomes `warning`, the rest `note`. kube-bench findings are `medium`.

`--format markdown` prints a reviewable change summary to stdout and the same summary line to
stderr. Findings are grouped by check id and title; every remediation target file is listed
with a one-line description of its resource, with the row status. The output depends only on
the reports and the mapping, so two runs of the same input are byte-identical. It is meant for
review notes and pull requests:

```sh
k8s-remediate-nis2 remediate --prowler prowler.ocsf.json --out remediation --format markdown > summary.md
```

Check ids, resource ids and file names are shown as code spans with a strict character set,
and other text is escaped, so a crafted finding cannot add links or images to the summary.

A Prowler report must hold one AWS account. A report with several accounts is refused:
run the tool once per account. Muted (suppressed) Prowler findings are not remediated.
They are counted and listed in `evidence.md`.

Records of Prowler providers other than AWS and Kubernetes (azure, gcp, m365, github)
are skipped with one line on stderr, `provider X is not supported yet`, so a mixed
report still works. A report with only unsupported providers is an error.

### Safety rules

- Kyverno policies start in `Audit` mode. Read the policy reports first, then change
  `validationActions` to `Deny`, or run the tool again with `--kyverno-mode deny`, which
  writes `Deny` into every generated policy: new pods that break them are refused.
  The four newer policies (capabilities, hostPort, seccomp, read-only root
  filesystem) break real workloads more often than the older ones, so read the
  Audit reports before you enforce them. Capabilities and seccomp are Pod Security
  Standards Restricted controls and hostPort is a Baseline control. A read-only root
  filesystem is a hardening control from the CIS benchmark, not a Pod Security
  Standards control.
- The Kyverno policies skip `kube-system`, `kube-public`, `kube-node-lease` and
  `kyverno`. Namespaces of a CNI, ingress controller, storage driver or certificate
  manager often run privileged or host network pods: name them with
  `--skip-namespaces` (the list replaces the default, so keep the default names you
  still want; an empty value skips nothing).
- In Deny mode a policy checks a pod when it is created and when an update changes
  `spec`. An update that leaves the spec alone passes: a label, a finalizer, the
  tracking finalizer of a Job, the scale of a Deployment. A workload that already
  breaks a rule keeps running and its Job can finish, but a change to its pod spec is
  refused, and so is `kubectl debug` on a pod that breaks a rule. The same rules apply
  to the pod template of a Deployment, StatefulSet, DaemonSet, Job, CronJob,
  ReplicationController and ReplicaSet. Kyverno's default resource filters skip
  ReplicaSet objects, so a ReplicaSet is checked only after you remove
  `[ReplicaSet,*,*]` and `[ReplicaSet/?*,*,*]` from `resourceFilters` in the
  `kyverno` ConfigMap. The pods of a ReplicaSet are always checked, so a bad pod is
  refused either way. Tested on a live cluster: kind with Kubernetes 1.33 and
  Kyverno 1.19.1.
- Review all Terraform before `terraform apply`. Risky files start with a `WARNING`.
  `s3_secure_transport` replaces the whole bucket policy and denies plain HTTP: put the
  current policy into `var.s3_existing_bucket_policies` first. `s3_acl_prohibited`
  disables all ACLs of a bucket.
- The security group templates only add one narrow rule, and only for SSH (22) or
  RDP (3389), because those checks name the port. The rule file has a CIDR map per
  security group ID (`ssh_allowed_cidr`, `rdp_allowed_cidr`), so one group never gets a
  port that was flagged on another group. You revoke the open rule yourself: the finding
  stays open until you do. Checks that do not name a port are guidance only.
- `iam_password_policy` replaces the whole account password policy. Copy settings you
  keep, such as `max_password_age`, into the file first. Existing passwords are not checked
  until users change them.
- `cloudtrail_multi_region` creates a new trail. If a trail already logs management events,
  the new one is a paid second copy: turn on multi-region for the existing trail instead.
- Seven policy files also hold a second policy, `<name>-ephemeral`, for
  `pods/ephemeralcontainers` (for `kubectl debug`). It is separate because Kyverno applies
  a policy to Deployments and other pod controllers only when the policy matches `pods` and
  nothing else. On a live cluster (Kyverno 1.19.1) `kubectl debug --profile=sysadmin`
  and `--profile=general` are refused and a hardened ephemeral container is admitted.
- SSE-KMS breaks S3 and ELB log delivery to a bucket. List log target buckets in
  `kms_excluded_buckets`. Keys are per region (`kms_key_arns`).
- Some checks are guidance only on purpose. EKS endpoint settings are not in your
  Terraform state, and a wrong change cuts off `kubectl`. MFA needs the person who holds
  the device, and EKS secrets encryption cannot be turned off again. Network ACLs are
  stateless and cover whole subnets, so a wrong rule drops traffic at once. For these, `mapping.md`
  gives exact steps, not code.
- Resource IDs are validated before they reach a template. Bad IDs are listed as
  `skipped`. In the reports, IDs are shown as code spans with a strict character set, so a
  crafted ID cannot add links or images.

### Supported input

- Prowler `json-ocsf` (`prowler -M json-ocsf`), `json-asff` (`prowler -M json-asff`) and the
  legacy `json` of Prowler 3. The format is detected per record. `--input-format` makes a
  mismatch an error. ASFF has only the resource ARN, so the resource name is taken from the
  ARN (`arn:aws:s3:::bucket` becomes `bucket`, `.../vpc/vpc-1` becomes `vpc-1`, account-wide
  ARNs become the account ID). ASFF `WARNING` (muted in Prowler) and `Workflow.Status`
  `SUPPRESSED` count as suppressed. Findings of other Security Hub products are refused.
- Prowler Kubernetes (`prowler kubernetes -M json-ocsf`). The provider of each OCSF record
  comes from the provider field Prowler writes, so AWS and Kubernetes records mix in one
  report. Kubernetes findings get the resource id `namespace/kind/name` (cluster scoped
  findings use the cluster name). Muted Kubernetes findings are not remediated. Check ids
  come from the Prowler source at the version pinned in `scripts/e2e-kubernetes.sh`
  (`PROWLER_VERSION`, 5.51.0 today); other Prowler versions may use other ids.
- kube-bench JSON. IDs are mapped for the CIS, EKS, AKS, GKE, ACK, k3s, RKE, RKE2,
  OpenShift, MicroK8s and TKGI benchmarks listed in `mapping/mappings.yaml`. The kubelet,
  RBAC and Pod Security Standard entries are mapped for the managed benchmarks (`eks-*`,
  `aks-*`, `gke-*`) only. The pod control entries (NET_RAW, added and assigned
  capabilities, host ports, seccomp) are mapped for every benchmark that lists the control
  in the kube-bench 0.16.0 config. No kube-bench 0.16.0 benchmark has a read-only root
  filesystem control.
- Report files may start with a UTF-8 or UTF-16 byte order mark. Windows PowerShell 5 writes
  UTF-16 when you redirect with `>`, for example `kube-bench run --json > bench.json`.
- In `cis-1.12`, kube-bench reports the pod security controls as manual `WARN`, never
  `FAIL`. The tool treats a manual `WARN` of a mapped control as a gap. It also reads the
  `(Manual)` ending of the control text, because `type` can be empty.

## Supported checks

Generated from `mapping/mappings.yaml`. NIS2 letters are Article 21(2) points:
(b) incident handling, (c) business continuity, (e) acquisition, development and
maintenance, including vulnerability handling, (g) basic cyber hygiene,
(h) cryptography and encryption, (i) access control and asset management,
(j) multi-factor authentication. These are short
summaries, not legal text. DORA references are in `mapping.md`.

| Scanner | Check | What the fix does | NIS2 | ISO 27001:2022 | Type |
|---|---|---|---|---|---|
| prowler | `s3_account_level_public_access_blocks` | Account-wide S3 Block Public Access, one file per account. Buckets that are public on purpose need their own block to opt out | (i), (g) | A.8.3 | template |
| prowler | `s3_bucket_level_public_access_block`, `s3_bucket_public_access`, `s3_bucket_public_list_acl`, `s3_bucket_public_write_acl`, `s3_bucket_policy_public_write_access` | Turns on all four S3 Block Public Access settings | (i), (g) | A.8.3 | template |
| prowler | `s3_bucket_default_encryption` (deprecated in current Prowler) | Default SSE-S3 (AES256) encryption | (h) | A.8.24 | template |
| prowler | `s3_bucket_kms_encryption` | Default SSE-KMS encryption with a key per region (`var.kms_key_arns`). Replaces the SSE-S3 file for the same bucket | (h) | A.8.24 | template |
| prowler | `s3_bucket_secure_transport_policy` | Bucket policy that denies plain HTTP | (h) | A.8.24, A.8.20 | template |
| prowler | `s3_bucket_server_access_logging_enabled` | Server access logs to `var.access_log_bucket` | (b) | A.8.15, A.8.16 | template |
| prowler | `s3_bucket_acl_prohibited` | `BucketOwnerEnforced`, which disables ACLs | (i), (g) | A.5.15, A.8.3 | template |
| prowler | `ec2_ebs_default_encryption` | Default EBS encryption, one file per region | (h) | A.8.24 | template |
| prowler | `ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22`, `..._to_tcp_port_3389` | Adds one narrow ingress rule for port 22 or 3389 with a CIDR per group. The open rule stays | (i), (g) | A.8.20 | template |
| prowler | `ec2_securitygroup_allow_ingress_from_internet_to_any_port`, `..._to_all_ports`, `..._to_high_risk_tcp_ports` | Steps to replace the open rule. No code, because the port is unknown | (i), (g) | A.8.20 | guidance |
| prowler | `eks_cluster_not_publicly_accessible`, `eks_cluster_private_nodes_enabled` | Steps to limit the public endpoint and enable the private one | (i), (g) | A.8.20 | guidance |
| prowler | `ec2_networkacl_allow_ingress_any_port`, `..._tcp_port_22`, `..._tcp_port_3389` | Steps to narrow the open entry | (i), (g) | A.8.20, A.8.22 | guidance |
| prowler | `ec2_securitygroup_default_restrict_traffic` | Steps to move users off the default security group and remove its rules | (i), (g) | A.8.20, A.8.22 | guidance |
| prowler | `iam_password_policy_minimum_length_14`, `iam_password_policy_lowercase`, `iam_password_policy_uppercase`, `iam_password_policy_number`, `iam_password_policy_symbol`, `iam_password_policy_reuse_24` | Account password policy: 14 characters, all character types, no reuse of the last 24. One file per account | (i), (g) | A.5.17 | template |
| prowler | `iam_root_mfa_enabled`, `iam_user_mfa_enabled_console_access` | Steps to add MFA, or to remove an unused console password | (j), (i) | A.8.5 | guidance |
| prowler | `iam_no_root_access_key` | Steps to find what uses the root keys, then delete them | (i), (g) | A.8.2 | guidance |
| prowler | `cloudtrail_multi_region_enabled` | One multi-region trail with log file validation to `var.cloudtrail_bucket` | (b) | A.8.15, A.8.16 | template |
| prowler | `cloudtrail_log_file_validation_enabled` | Steps to turn on log file validation for the trail | (b) | A.8.15 | guidance |
| prowler | `cloudtrail_kms_encryption_enabled` | Steps to encrypt the trail logs with a KMS key | (h) | A.8.24 | guidance |
| prowler | `vpc_flow_logs_enabled` | Flow logs of all traffic of the VPC to `var.flow_log_bucket_arn` | (b) | A.8.15, A.8.16 | template |
| prowler | `eks_control_plane_logging_all_types_enabled` | Steps to turn on all five control plane log types | (b) | A.8.15, A.8.16 | guidance |
| prowler | `eks_cluster_kms_cmk_encryption_in_secrets_enabled` | Steps to encrypt Kubernetes secrets with a KMS key. This cannot be undone | (h) | A.8.24 | guidance |
| prowler | `rds_instance_storage_encrypted` | Steps to move to an encrypted copy of the instance | (h) | A.8.24 | guidance |
| prowler | `kms_cmk_rotation_enabled` | Steps to turn on automatic key rotation | (h) | A.8.24 | guidance |
| prowler | `guardduty_is_enabled` | GuardDuty detector, one file per region | (b) | A.8.15, A.8.16 | template |
| prowler | `config_recorder_all_regions_enabled` | AWS Config recorder, delivery channel and status to `var.config_bucket`, one file per region | (b) | A.8.15, A.8.9 | template |
| prowler | `ec2_ebs_snapshot_account_block_public_access` | EBS snapshot block public access (`block-all-sharing`), one file per region | (i), (g) | A.8.3 | template |
| prowler | `ec2_ebs_public_snapshot`, `rds_snapshots_public_access` | Steps to make the snapshot private | (i), (g) | A.8.3 | guidance |
| prowler | `ec2_ebs_snapshots_encrypted` | Steps to copy the snapshot with encryption | (h) | A.8.24 | guidance |
| prowler | `rds_instance_no_public_access` | Steps to turn off public access and close the database port | (i), (g) | A.8.20 | guidance |
| prowler | `rds_instance_backup_enabled` | Steps to turn on automated backups | (c) | A.8.13 | guidance |
| prowler | `awslambda_function_url_public`, `awslambda_function_not_publicly_accessible` | Steps to require IAM auth on the function URL and to remove public policy statements | (i), (g) | A.5.15 | guidance |
| prowler | `awslambda_function_using_supported_runtimes` | Steps to move the function to a supported runtime | (e) | A.8.8 | guidance |
| prowler (kubernetes) | `core_minimize_privileged_containers` | Kyverno `nis2-block-privileged`, one policy for every failing pod of the check | (i), (g) | A.8.9 | template |
| prowler (kubernetes) | `core_minimize_hostPID_containers` | Kyverno `nis2-block-hostpid` | (i), (g) | A.8.9 | template |
| prowler (kubernetes) | `core_minimize_hostIPC_containers` | Kyverno `nis2-block-hostipc` | (i), (g) | A.8.9 | template |
| prowler (kubernetes) | `core_minimize_hostNetwork_containers` | Kyverno `nis2-block-hostnetwork` | (i), (g) | A.8.22 | template |
| prowler (kubernetes) | `core_minimize_hostpath_volume_mounts` | Kyverno `nis2-block-hostpath` | (i), (g) | A.8.9 | template |
| prowler (kubernetes) | `core_minimize_root_containers_admission` | Kyverno `nis2-require-run-as-non-root` | (i), (g) | A.8.9 | template |
| prowler (kubernetes) | `core_minimize_allowPrivilegeEscalation_containers` | Kyverno `nis2-block-privilege-escalation`. It rejects `true`, not an unset field | (i), (g) | A.8.9 | template |
| prowler (kubernetes) | `kubelet_disable_anonymous_auth`, `kubelet_authorization_mode`, `kubelet_client_ca_file_set`, `kubelet_disable_read_only_port` | Same steps as the kube-bench kubelet entries below | (i), (g) | A.8.5, A.5.15, A.8.9 | guidance |
| prowler (kubernetes) | `rbac_cluster_admin_usage`, `rbac_minimize_wildcard_use_roles` | Same steps as the kube-bench RBAC entries below | (i) | A.8.2, A.5.15, A.5.18 | guidance |
| prowler (kubernetes) | API server, etcd, controller manager and scheduler settings (24 checks, for example `apiserver_anonymous_requests`, `apiserver_encryption_provider_config_set`, `etcd_client_cert_auth`) | Steps to set the flag on the static pod manifest, the kubeadm configuration or the provider setting | (b), (h), (i), (g) | A.8.5, A.8.9, A.8.15, A.8.24 | guidance |
| prowler (kubernetes) | `core_minimize_containers_added_capabilities` | Kyverno `nis2-restrict-capabilities`: every container, init container and ephemeral container drops `ALL` and may add back only `NET_BIND_SERVICE`. Covers `NET_RAW` | (i), (g) | A.8.9 | template |
| prowler (kubernetes) | `core_minimize_admission_hostport_containers` | Kyverno `nis2-block-hostport` | (i), (g) | A.8.22 | template |
| prowler (kubernetes) | `core_seccomp_profile_docker_default` | Kyverno `nis2-require-seccomp`: pod level or every container sets `RuntimeDefault` or `Localhost` | (i), (g) | A.8.9 | template |
| prowler (kubernetes) | `core_readonly_root_filesystem_enabled` | Kyverno `nis2-require-readonly-rootfs` | (i), (g) | A.8.9 | template |
| prowler (kubernetes) | `rbac_minimize_secret_access`, `rbac_minimize_pod_creation_access`, `rbac_minimize_service_account_token_creation` | Steps to narrow the roles and bindings | (i) | A.8.2, A.5.15 | guidance |
| kube-bench | privileged containers (5.2.2; 5.2.1 and 4.2.1 in other benchmarks) | Kyverno `nis2-block-privileged` | (i), (g) | A.8.9 | template |
| kube-bench | host network (5.2.5; 5.2.4 and 4.2.4) | Kyverno `nis2-block-hostnetwork` | (i), (g) | A.8.22 | template |
| kube-bench | root containers (5.2.7; 5.2.6 and 4.2.6) | Kyverno `nis2-require-run-as-non-root` | (i), (g) | A.8.9 | template |
| kube-bench | hostPath volumes (5.2.12; 5.2.11 in cis-1.12) | Kyverno `nis2-block-hostpath` | (i), (g) | A.8.9 | template |
| kube-bench | host PID (5.2.3; 5.2.2 and 4.2.2) | Kyverno `nis2-block-hostpid` | (i), (g) | A.8.9 | template |
| kube-bench | host IPC (5.2.4; 5.2.3 and 4.2.3) | Kyverno `nis2-block-hostipc` | (i), (g) | A.8.9 | template |
| kube-bench | `allowPrivilegeEscalation` (5.2.6; 5.2.5 and 4.2.5) | Kyverno `nis2-block-privilege-escalation`. It rejects `true`, not an unset field | (i), (g) | A.8.9 | template |
| kube-bench (EKS, AKS, GKE) | kubelet anonymous auth, authorization mode, client CA, read-only port (3.2.1 to 3.2.4) | Steps per provider: node template, nodeadm or node image upgrade | (i), (g) | A.8.5, A.5.15, A.8.9 | guidance |
| kube-bench (EKS, AKS, GKE) | cluster-admin, wildcards, default service accounts, service account tokens (4.1.1, 4.1.3, 4.1.5, 4.1.6; 4.1.4 and 4.1.5 in GKE 1.6+) | `kubectl` and `jq` commands to find and narrow them | (i) | A.8.2, A.5.15, A.5.18 | guidance |
| kube-bench | added and assigned capabilities and NET_RAW (5.2.7 to 5.2.10 in cis-1.7 to 1.10 and 1.23, 1.24; 5.2.8 and 5.2.9 in cis-1.11 and cis-1.12; 4.2.7 to 4.2.9 in aks-1.0, eks-1.0.1, eks-1.1.0, eks-1.2.0, gke-1.2.0; 5.2.7 to 5.2.9 in gke-1.0, ack-1.0, rh and tkgi) | Kyverno `nis2-restrict-capabilities` | (i), (g) | A.8.9 | template |
| kube-bench | host ports (5.2.12 in cis-1.12, 5.2.13 in the other cis, k3s, rke and rke2 benchmarks) | Kyverno `nis2-block-hostport` | (i), (g) | A.8.22 | template |
| kube-bench | seccomp profile (5.6.2 in cis-1.11, cis-1.12 and ack-1.0; 5.7.2 in the other cis, k3s, rke, rke2, rh and tkgi benchmarks; 4.6.2 in the GKE benchmarks) | Kyverno `nis2-require-seccomp` | (i), (g) | A.8.9 | template |
| kube-bench (GKE 1.6+) | Pod Security Standard Baseline (4.2.1) | Steps to label namespaces with `pod-security.kubernetes.io/enforce=baseline` after a dry run | (i), (g) | A.8.9 | guidance |

The `regional` option applies to `ec2_ebs_default_encryption`. This setting exists per
AWS region, so the template gets the region of the finding and the file name includes it.

## How it works

```mermaid
flowchart LR
  A[Prowler or kube-bench JSON] --> B[Parse: FAIL and manual WARN]
  B --> C[Map check to mappings.yaml]
  C --> D[Render templates]
  D --> E[out/kyverno]
  D --> F[out/terraform]
  C --> G[out/mapping.md]
  C --> H[out/evidence.md]
```

- **It does not widen access.** Templates only tighten settings, with one exception: the IAM password policy template replaces the whole account policy, so it can weaken a stricter existing length, `max_password_age` or `hard_expiry`. Each security group
  rule has a fixed port and a CIDR chosen for that group. The CIDR variables reject
  `0.0.0.0/0` and wide public ranges, and tests check that no generated `.tf` contains an
  internet-wide CIDR.
- **Guidance instead of unsafe automation.** If a change could lock out users or edit a
  resource Terraform does not own, the tool writes steps, not code.
- **The mapping is data.** Checks, articles and templates live in
  `mapping/mappings.yaml`. Templates are embedded in the binary.

## How it was tested

`make e2e` (`scripts/e2e.sh`, needs Docker) tests the AWS fixes against the Floci AWS
emulator. It creates bad resources for 34 Prowler checks and runs real Prowler 5.45. It
runs `remediate`, then Terraform 1.16.5 `validate`, `plan` and `apply`. Then it does the
follow-up steps from the guidance text and runs Prowler again. It fails if a covered check
still reports `FAIL`.

| Prowler scan | FAIL | PASS |
|---|---|---|
| Before | 73 | 59 |
| After `terraform apply` (47 resources added) | 22 | 112 |
| After the guidance follow-up steps | 2 | 134 |

The 22 failures after `apply` are open security group rules, network ACL entries, the
default security groups, EKS settings, the existing trail, the KMS key and the RDS instance.
The tool leaves these to you on purpose. The follow-up steps run the commands of the guidance
text: for example the RDS instance moves to an encrypted copy of a snapshot. The 2 failures
left are `cloudtrail_kms_encryption_enabled`: the emulator does not store the KMS key of a
trail, so this check stays `FAIL` and the test expects that. The e2e script also checks that
the SSH group got only port 22 and the RDP group only port 3389, and that the password
policy, the multi-region trail and the flow logs of every VPC have the values of the
templates. It does not model log delivery: the emulator accepts SSE-KMS on the log target
bucket, which real AWS does not. The check
`ec2_securitygroup_allow_ingress_from_internet_to_any_port` cannot be created in the
emulator, so it was not tested. The emulator has no `UpdateClusterConfig` and no
`AssociateEncryptionConfig`, so the EKS step recreated the mock cluster with the target
endpoint, logging and secrets encryption settings. `iam_root_mfa_enabled`,
`iam_no_root_access_key` and `iam_user_mfa_enabled_console_access` cannot be seeded: the
emulator has no root credentials and writes `TRUE`/`FALSE` in the credential report, which
Prowler compares in lower case. The emulator runs with `FLOCI_SERVICES_RDS_MOCK=true`, so the
RDS instance has no real database engine.

- **kube-bench:** a real kube-bench 0.16.0 run on Kubernetes 1.37 (kind) gave 63 PASS,
  12 FAIL and 56 WARN with the default service account. Controls 5.2.2, 5.2.3, 5.2.5 and 5.2.7
  are manual `WARN` checks, and the tool handles them. kube-bench chose `cis-1.12` itself.
- **Managed kube-bench:** `cmd/testdata/kube_bench_{eks,aks,gke}.json` are the JSON of kube-bench
  0.16.0 run with `--benchmark eks-1.8.0`, `aks-1.8` and `gke-1.9.0` outside a cluster. The
  statuses of the automated checks were set by hand, because that run had no kubelet or
  `kubectl`. Golden tests cover them. The IDs of all mapped controls are checked against the
  kube-bench 0.16.0 config (`mapping/testdata/kube_bench_0.16.0_ids.tsv`).
- **Prowler ASFF:** `cmd/testdata/prowler_asff.json` is `prowler_ocsf.json` converted with the
  field rules of Prowler 5.45 (`prowler/lib/outputs/asff/asff.py`). A test checks that both give
  the same output. `internal/prowler/testdata/asff.json` is real Prowler 5.45 ASFF output.
- **Prowler Kubernetes:** `cmd/testdata/prowler_kubernetes.json` comes from a real
  `prowler kubernetes -M json-ocsf` run of Prowler 5.51.0 on a kind cluster with pods that
  break the pod security rules. It was trimmed and scrubbed of cluster names and addresses.
  The mapped check ids are checked against the check list of that Prowler version
  (`mapping/testdata/prowler_5.51.0_kubernetes_checks.txt`). Two runs of the same Kubernetes
  input give byte-identical output.
- **Prowler Kubernetes end to end:** `make e2e-kubernetes` (`scripts/e2e-kubernetes.sh`) runs
  on a machine with docker and kind. It creates a kind cluster, installs Kyverno, deploys pods
  that break the pod security rules, scans with Prowler, runs the tool, applies the generated
  policies in Audit mode, waits until the Kyverno policy reports list every bad pod, runs the
  tool again with `--kyverno-mode deny`, applies those policies and checks that a new bad pod
  for the privileged and the four newer policies is refused and a pod that follows all
  eleven rules is admitted. It then checks, with Kyverno 1.19.1 on Kubernetes 1.33, that a
  pod that already broke a rule can still be labelled and lose a finalizer, that a Job
  whose pod already broke a rule completes, that every policy refuses a bad Pod,
  Deployment, StatefulSet, DaemonSet, Job, CronJob and ReplicationController and admits a
  good one, that ReplicaSets are skipped by the default Kyverno resource filters and
  refused without them, and that `kubectl debug` is refused or admitted as the
  `-ephemeral` policies say. It is not part of CI: the Prowler install and the scan are
  too slow for a hosted runner.
- **kube-bench quickstart end to end:** `make e2e-kubebench` (`scripts/e2e-kubebench.sh`) runs on a
  machine with docker, kind and kubectl. It runs kube-bench 0.16.0 with `--json` as a Job on a
  kind cluster with Kyverno 1.19.1, runs the quickstart on the Job log, applies the policies in
  Audit mode (a privileged pod is admitted), runs the tool again with `--kyverno-mode deny --force`
  on the same directory, applies them (the pod is refused, the same pod in `kube-system` is
  admitted), then runs `kubectl delete -f remediation/kyverno/` and checks that the pod is admitted
  again. It is not part of CI.
- **SARIF:** the output of the demo reports validates against the SARIF 2.1.0 JSON schema. An
  upload to GitHub code scanning was not tested.
- **Kyverno:** `make policy-test` runs the eleven policies through the Kyverno 1.19.1 CLI
  against good and bad pods, and checks that each one fails a bad Deployment and a bad
  CronJob. The CLI does not model updates, so the update rules are checked on a real
  cluster by `make e2e-kubernetes`.
- **Unit and property tests:** `make test` compares output with golden files in
  `cmd/testdata/golden`. Property tests check that no generated `.tf` contains an
  internet-wide CIDR for random resource IDs, that file names stay inside the output
  directory and are unique on case-insensitive file systems, and that report tables keep
  their shape with hostile input.
- **Fuzz tests:** native Go fuzz targets cover the Prowler and kube-bench parsers, resource
  ID sanitizing, the template renderer and Markdown escaping. `make fuzz` runs each for
  `FUZZTIME` (20s by default). A normal `go test` runs only the seed corpora.
- **Terraform check:** `make tf-check` runs `terraform fmt -check` and `validate` (1.16.5,
  AWS provider 6.67.0) on the generated code of the test reports and of a random-ID corpus.
- **CI:** build, vet, test with the race detector, gofmt, `go mod tidy`, staticcheck,
  govulncheck, the Kyverno policy test and the Terraform check.
- **SARIF check:** a workflow runs the tool on the OCSF demo report with `--format sarif` and
  checks that the file parses as SARIF 2.1.0 with the expected results. It does not upload the
  demo findings anywhere.
- **CodeQL:** a workflow scans the Go code with CodeQL on every push and pull request, and
  once a week.

Not verified:

- The three IAM credential report checks against the emulator, and the CloudTrail KMS step.
- Real AWS accounts. A green emulator run does not prove that AWS accepts every change.
- Kyverno versions other than 1.19.1 on a live cluster.
- Prowler Kubernetes versions other than 5.51.0. Check ids come from that version.
- kube-bench output from a real EKS, AKS or GKE cluster. The guidance for these providers was not
  run against them.
- Other kube-bench benchmark versions end to end. IDs are checked against kube-bench 0.16.0 only.
- Review of the mappings by legal or compliance experts.

## Verify a release

Every release since v0.3.0 has `checksums.txt`, a keyless cosign bundle `checksums.txt.sigstore.json`,
and an SBOM (SPDX JSON) `<archive>.sbom.json` per archive. The release workflow (`.github/workflows/release.yml`)
builds the files on a GitHub-hosted runner and signs `checksums.txt` with the identity of that workflow.
Releases v0.1.0 and v0.2.0 have no signature or SBOM.

```sh
VERSION=0.8.1
ARCHIVE=k8s-remediate-nis2_${VERSION}_linux_amd64.tar.gz
BASE=https://github.com/sv222/k8s-remediate-nis2/releases/download/v${VERSION}
curl -fsSLO "$BASE/$ARCHIVE" -O "$BASE/checksums.txt" -O "$BASE/checksums.txt.sigstore.json" -O "$BASE/$ARCHIVE.sbom.json"

cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/sv222/k8s-remediate-nis2/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

sha256sum --ignore-missing -c checksums.txt
```

`cosign` prints `Verified OK` when the signature, the workflow identity and the tag match.
`sha256sum` prints `OK` for the archive. The archive hash is a line of the signed `checksums.txt`,
so a matching hash means the archive is the one the workflow built.

Check that the SBOM is valid JSON and list its packages:

```sh
jq -r '.spdxVersion, (.packages | length)' "$ARCHIVE.sbom.json"
jq -r '.packages[].name' "$ARCHIVE.sbom.json" | sort | head
```

On macOS use `shasum -a 256 -c checksums.txt --ignore-missing`. For the Windows archive use the `.zip` name.

## Limitations and roadmap

- The mapping set covers 51 Prowler AWS checks, 44 Prowler Kubernetes checks and 21
  kube-bench controls. Many other failed checks still show `no mapping`.
- The tool does not scan and does not remove existing rules.
- Terraform files are snippets per resource. You merge them into your own code and state.
- Roadmap: review of the mappings by compliance experts, more Prowler checks (for example
  more encryption at rest), the Azure and GCP Prowler providers, kube-bench runs on real
  EKS, AKS and GKE clusters.

## Contributing

To add a mapping: add a template under `templates/`, add an entry to
`mapping/mappings.yaml` (`scanner`, `provider` for the non-AWS Prowler providers,
`check_id` or `benchmark_ids`, `title`, `articles`, and `templates` or `guidance`), add
a test input and golden files in `cmd/testdata`,
then run `make test` (and `make e2e` for AWS templates).

If you work in compliance, audit or law, please review the article references. Open an
issue or a pull request for any reference that is wrong or too broad. See
`CONTRIBUTING.md`. Report security problems through GitHub private vulnerability
reporting. See `SECURITY.md`.

## License

Apache-2.0. See `LICENSE`.
