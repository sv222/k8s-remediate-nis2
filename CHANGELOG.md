# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.1] - 2026-12-12

### Added

- `scripts/e2e-kubebench.sh` (`make e2e-kubebench`) tests the quickstart with a real kube-bench
  Job on a kind cluster: Audit apply, the `--kyverno-mode deny --force` upgrade, and the
  `kubectl delete` removal.
- A test builds the binary and runs the exit codes, the default `./remediation` directory and
  the `--force` upgrade.

### Changed

- The README Quickstart states the Kyverno 1.17 requirement and how to remove the policies.
- `scripts/e2e-kubernetes.sh` passes `KUBECONFIG` to Prowler, which ignores the variable.

## [0.8.0] - 2026-12-12

### Added

- Four Kyverno policies for pod controls that the tool covered as guidance only:
  `nis2-restrict-capabilities` (drop `ALL`, add back only `NET_BIND_SERVICE`, which covers
  `NET_RAW`), `nis2-block-hostport`, `nis2-require-seccomp` (`RuntimeDefault` or
  `Localhost`, container values override the pod value) and `nis2-require-readonly-rootfs`.
  Capabilities and seccomp are Pod Security Standards Restricted controls, hostPort is a
  Baseline control and a read-only root filesystem is a CIS hardening control, not a Pod
  Security Standards control. They cover pods and `pods/ephemeralcontainers`, skip the
  system namespaces and start in Audit mode. The Prowler Kubernetes checks and the
  kube-bench controls for these controls now generate the policies; the guidance text
  stays in the generated file as a comment. No kube-bench 0.16.0 benchmark has a read-only
  root filesystem control, so that policy maps from Prowler only.
- `--kyverno-mode audit|deny` (default `audit`). `deny` writes
  `validationActions: [Deny]` into every generated Kyverno policy, says so in the header
  comment, notes the mode in the markdown summary, the SARIF output and the evidence
  report, and prints one warning on stderr. Output in the default mode is unchanged.
- `scripts/e2e-kubernetes.sh` deploys a bad pod for every new policy and a good pod that
  passes all eleven policies, generates the deny step with `--kyverno-mode deny` instead
  of a hand edit, and checks that a new bad pod for the privileged and each new policy is
  refused. It also checks, on Kubernetes 1.33 with Kyverno 1.19.1, that Deny mode does not
  block label, finalizer and Job updates of pods that already break a rule, that every
  policy refuses a bad Pod, Deployment, StatefulSet, DaemonSet, Job, CronJob and
  ReplicationController, and that `kubectl debug` is checked.
- `--skip-namespaces LIST` sets the namespaces that the generated Kyverno policies skip.
  The default is the list used before: `kube-system,kube-public,kube-node-lease,kyverno`.
- Report files with a UTF-8 or UTF-16 byte order mark are read. Before, they failed with
  `unsupported Prowler layout` or `invalid kube-bench JSON`.

### Fixed

- Policies that also matched `pods/ephemeralcontainers` did not apply to Deployments,
  CronJobs and other pod controllers, because that rule turns off Kyverno autogen. In 0.7.0
  this affected `nis2-block-privileged`, `nis2-block-privilege-escalation` and
  `nis2-require-run-as-non-root`. The `kubectl debug` rule now lives in a second policy,
  `<name>-ephemeral`, in the same file. `make policy-test` checks a bad Deployment and a bad
  CronJob against every policy.
- In Deny mode, the pod policies blocked every update of a pod that already broke a rule:
  a label, a finalizer, and the tracking finalizer of a Job, so such a Job never
  completed. The policies now check a pod on create and on an update that changes
  `spec`, and the same for the pod template of a controller. This affects 0.7.0 too.
- ReplicationController objects were admitted with any violation. The policies now list
  the pod controllers for Kyverno autogen: Deployment, StatefulSet, DaemonSet, Job, CronJob,
  ReplicationController and ReplicaSet. Kyverno's default resource filters skip ReplicaSet
  objects; remove `[ReplicaSet,*,*]` and `[ReplicaSet/?*,*,*]` from the `kyverno`
  ConfigMap to check them. Pods are checked either way.
- The header of a generated policy lists at most 20 affected resources and the number of
  the rest. `mapping.md` has the full list.

### Changed

- The `SARIF check` workflow (was `Code scanning`) still builds the tool and checks that the SARIF output of the
  demo report is valid SARIF 2.1.0, but it no longer uploads it to GitHub code scanning. The
  demo report holds made-up findings, which showed up as alerts of this repository. A new
  `CodeQL` workflow scans the Go code.
- The release workflow uses the matching section of this file as the release notes.
- The demo output in the README is the output of a real run, and a test compares them.

## [0.7.0] - 2026-11-21

### Added

- Prowler Kubernetes input: `k8s-remediate-nis2` now reads the `json-ocsf` output of
  `prowler kubernetes`. The provider of each OCSF record is detected from the provider
  field Prowler writes, so AWS and Kubernetes records mix in one report. Records of other
  providers (azure, gcp, m365, github) are skipped with one line on stderr,
  `provider X is not supported yet`, so a mixed report still works. Kubernetes findings
  get the resource id `namespace/kind/name`; cluster scoped findings use the cluster name.
  Muted findings are not remediated, like on AWS.
- 44 mapping entries for Prowler Kubernetes checks. The seven pod security checks
  (`core_minimize_privileged_containers`, `core_minimize_hostPID_containers`,
  `core_minimize_hostIPC_containers`, `core_minimize_hostNetwork_containers`,
  `core_minimize_hostpath_volume_mounts`, `core_minimize_root_containers_admission` and
  `core_minimize_allowPrivilegeEscalation_containers`) generate the existing Kyverno pod
  security policies, one policy file per check, with the affected pods listed in the file
  header and the markdown summary. Kubelet, RBAC, API server, etcd, controller manager and
  scheduler checks are guidance only; the kubelet and RBAC entries reuse the text and
  articles of the matching kube-bench controls. Check ids come from the Prowler source at
  version 5.51.0.
- Mapping entries take an optional `provider` field (default `aws`). The loader rejects
  unknown providers, providers on kube-bench entries and duplicate (provider, check_id)
  pairs.
- `make e2e-kubernetes` (`scripts/e2e-kubernetes.sh`): on a machine with docker and kind
  it creates a cluster, installs Kyverno, deploys pods that break the pod security rules,
  scans with Prowler, runs the tool, applies the generated policies in Audit mode, waits
  until the Kyverno policy reports list every bad pod, switches the policies to Deny and
  checks that a new privileged pod is refused. Prowler runs in a venv pinned to
  `PROWLER_VERSION` in the script. It is not part of CI.
- A test report of a real Prowler 5.51.0 Kubernetes scan on kind
  (`cmd/testdata/prowler_kubernetes.json`), trimmed and scrubbed, with golden files, and
  a mixed AWS, Kubernetes and azure report with golden files.

## [0.6.0] - 2026-11-20

### Added

- Terraform templates for `guardduty_is_enabled` (GuardDuty detector), `config_recorder_all_regions_enabled` (AWS Config recorder, delivery channel and status, `var.config_role_arn` and `var.config_bucket`) and `ec2_ebs_snapshot_account_block_public_access` (EBS snapshot block public access). One file per region.
- Guidance-only entries for `rds_instance_no_public_access`, `rds_instance_backup_enabled`, `rds_snapshots_public_access`, `ec2_ebs_public_snapshot`, `ec2_ebs_snapshots_encrypted`, `awslambda_function_url_public`, `awslambda_function_not_publicly_accessible` and `awslambda_function_using_supported_runtimes`. These change resources that are not in your Terraform state, and a wrong change can cut off callers, so no code is generated.
- Test report `cmd/testdata/prowler_aws_services.json` with golden files.
- Mapping entries for `iam_password_policy_lowercase`, `iam_password_policy_uppercase`, `iam_password_policy_number` and `iam_password_policy_symbol`. They render the same `aws_iam_account_password_policy` file as the minimum length and reuse checks, so one run fixes all six findings of an account together.
- Terraform template for `s3_account_level_public_access_blocks` (account-wide `aws_s3_account_public_access_block`, one file per account). Buckets that are public on purpose need their own bucket block to opt out; the generated file says so.
- Test reports `cmd/testdata/prowler_iam_policy.json` and `cmd/testdata/prowler_s3_account.json` with golden files.
- A code scanning workflow that runs the tool on the OCSF demo report with `--format sarif`, checks that the file parses as SARIF 2.1.0 with the expected results, and uploads it to GitHub code scanning.
- Kyverno policy `nis2-block-hostpath` for the kube-bench HostPath volumes control (5.2.12; 5.2.11 in `cis-1.12`), mapped for every kube-bench benchmark that has this control: the CIS benchmarks from 1.7 on and their k3s, RKE and RKE2 variants. It starts in Audit mode like the other policies.
- `--format markdown` writes a reviewable change summary to stdout: findings grouped by check id and title, every remediation target file with a one-line resource description and its status. The summary line goes to stderr, the files are still written to `--out`, and two runs of the same input give byte-identical output.

### Changed

- The run-as-non-root policy is named `nis2-require-run-as-non-root` (was `nis2-require-nonroot`). The file name stays `require_nonroot.yaml`.

## [0.5.0] - 2026-11-03

### Added

- Prowler ASFF input (`prowler -M json-asff`). The format is detected, or set with `--input-format auto|ocsf|json|asff`. The resource name is taken from the ARN, so ASFF and OCSF reports of the same scan give the same files. Muted findings (ASFF `WARNING`) and findings with `Workflow.Status` `SUPPRESSED` are not remediated.
- `--format sarif` writes SARIF 2.1.0 to stdout for GitHub code scanning and other CI tools. The summary line goes to stderr. Files are still written to `--out`.
- kube-bench mappings for managed Kubernetes (`eks-*`, `aks-*` and `gke-*` benchmarks): guidance for the kubelet checks (anonymous auth, authorization mode, client CA, read-only port), for RBAC (cluster-admin, wildcards, default service accounts, service account tokens) and for the Pod Security Standard Baseline check of `gke-1.6.0` and later.
- Kyverno policies `nis2-block-hostpid`, `nis2-block-hostipc` and `nis2-block-privilege-escalation`, mapped for every kube-bench benchmark that has these controls. They start in Audit mode, like the other policies.
- Test reports `cmd/testdata/kube_bench_eks.json`, `kube_bench_aks.json` and `kube_bench_gke.json` with golden files. They are real kube-bench 0.16.0 JSON for `eks-1.8.0`, `aks-1.8` and `gke-1.9.0`, with statuses set by hand.
- The e2e test covers the 14 checks added in 0.4.0. It seeds 11 of them in the emulator, applies the Terraform, runs the guidance steps and checks that Prowler reports them fixed. `cloudtrail_kms_encryption_enabled` stays `FAIL` because the emulator does not store the KMS key of a trail. The three IAM credential report checks cannot be seeded in the emulator.

### Changed

- `cis-1.12` control 5.2.3 (host PID) is now mapped, so the kube-bench demo report has one more row and writes `block_hostpid.yaml`.

## [0.4.0] - 2026-11-03

### Added

- Terraform templates for `iam_password_policy_minimum_length_14` and `iam_password_policy_reuse_24` (one account password policy file per account, shared by both checks), `cloudtrail_multi_region_enabled` (one multi-region trail with log file validation, `var.cloudtrail_bucket`) and `vpc_flow_logs_enabled` (flow logs of all traffic to `var.flow_log_bucket_arn`, one file per VPC).
- Guidance-only entries for `iam_root_mfa_enabled`, `iam_user_mfa_enabled_console_access`, `iam_no_root_access_key`, `cloudtrail_log_file_validation_enabled`, `cloudtrail_kms_encryption_enabled`, `eks_control_plane_logging_all_types_enabled`, `eks_cluster_kms_cmk_encryption_in_secrets_enabled`, `rds_instance_storage_encrypted`, `kms_cmk_rotation_enabled` and `ec2_securitygroup_default_restrict_traffic`. These change resources that are not in your Terraform state, need a person (MFA), or cannot be undone (EKS secrets encryption), so no code is generated.
- NIS2 Art.21(2)(j) (multi-factor authentication) is used for the MFA checks.
- Test report `cmd/testdata/prowler_aws_more.json` with golden files, and the new Terraform in `make tf-check`.

### Changed

- Go 1.26 is required. cobra 1.10.2 and sigs.k8s.io/yaml 1.6.0.
- The unmapped sample in `cmd/testdata/prowler_two_buckets.json` is now `iam_root_hardware_mfa_enabled`, because `iam_root_mfa_enabled` has a mapping.

## [0.3.0] - 2026-10-14

### Security

- Security group fix: SSH and RDP have their own templates with a fixed port and a CIDR per security group ID (`ssh_allowed_cidr`, `rdp_allowed_cidr`). Before, all flagged groups shared one port and one CIDR, so a group flagged only for RDP could get SSH. Checks that do not say which port is open (`..._to_any_port`, `..._to_all_ports`, `..._to_high_risk_tcp_ports`) are now guidance only.
- Kyverno policies for privileged and root containers also match `pods/ephemeralcontainers`, so `kubectl debug` cannot add a privileged container in `Deny` mode. Not tested on a live cluster.
- Markdown reports show check, resource, region and file names as code spans with a strict character set. Other text is escaped. A crafted resource ID can no longer add links or images to `mapping.md` or `evidence.md`.
- Resource IDs that contain `0.0.0.0/0` or `::/0` are rejected.

### Changed

- Row statuses are now `code generated`, `follow-up required`, `guidance only`, `no mapping` and `skipped`. The old status `remediated` and the count `Remediated: N` are gone: they counted written files, not fixed findings. `evidence.md` says that nothing was applied and lists what stays open per row (open security group rule, Audit-mode policies, existing objects and volumes that stay unencrypted).
- The output directory must be empty. Use `--force` to replace the files of a previous run. Only files listed in the old `manifest.json` are removed.
- Input with findings of more than one AWS account is refused. Run the tool once per account.
- Muted Prowler findings (OCSF `status` `Suppressed`, `status_id` 3, or legacy `Muted`) are not remediated. They are counted and listed in `evidence.md`.
- `evidence.md` counts only `FAIL` findings as failed. PASS, MANUAL, other statuses, suppressed findings and duplicate records are reported separately. Duplicate records are ignored.
- `evidence.md` has the SHA-256 of the bytes that were parsed (not of a second read), the SHA-256 of every generated file, the mapping version and SHA-256, the account, and a UTC time with a note about its source.
- `manifest.json` lists every written file with its SHA-256, the tool version and the mapping version.
- Tool version falls back to the Go build info, so `go install` builds report the module version instead of `dev`.
- Generated Terraform gets `versions.tf` with a provider constraint (`>= 6.0, < 7.0`).
- A shared file gets the titles and articles of every check that maps to it, not only the first.
- `s3_bucket_default_encryption` and `s3_bucket_kms_encryption` on one bucket write only the KMS file. Before they wrote two conflicting resources.
- File and resource names are lower case. A name that changes (case, special characters, length) gets an 8 character hash, so names never collide on case-insensitive file systems.
- KMS template: warning about log delivery and `kms:Decrypt`, one key per region (`kms_key_arns`), and `kms_excluded_buckets` for log target buckets.
- Block Public Access template starts with a warning.
- Security group and KMS files set the `region` argument (AWS provider 6.0 or later).
- ISO 27001 `A.8.2` (privileged access rights) was replaced by `A.8.9` (configuration management) for privileged and root containers. Added references to Delegated Regulation (EU) 2024/1774 (DORA RTS) and Implementing Regulation (EU) 2024/2690. The mapping is still not reviewed by experts.

### Added

- `--force` flag.
- Native Go fuzz tests for the Prowler and kube-bench parsers, resource ID sanitizing, the template renderer and Markdown escaping. Property tests for CIDRs, file names and report shape. `make fuzz` runs them.
- `make tf-check` (`scripts/tfcheck.sh`): `terraform fmt -check` and `validate` on the generated code of the test reports and of a random-ID corpus.
- CI jobs for `staticcheck`, `govulncheck`, `make policy-test` and `make tf-check`. Dependabot for Go modules and GitHub Actions.
- Release: GitHub Actions pinned by commit SHA, pinned GoReleaser, `-trimpath`, SBOM (Syft) and keyless cosign signature of `checksums.txt`. These run only on a tag and were not run locally.

## [0.2.0] - 2026-10-14

### Added

- `make policy-test`: checks the three Kyverno templates with the Kyverno CLI against good and bad pod manifests.
- Terraform templates for `s3_bucket_secure_transport_policy` (deny plain HTTP), `s3_bucket_server_access_logging_enabled`, `s3_bucket_acl_prohibited` and `ec2_ebs_default_encryption` (one file per region). The risky templates start with a warning header.
- Guidance-only entries for `eks_cluster_private_nodes_enabled`, `ec2_networkacl_allow_ingress_any_port`, `ec2_networkacl_allow_ingress_tcp_port_22` and `ec2_networkacl_allow_ingress_tcp_port_3389`. Network ACL changes are stateless and can lock out users, so no code is generated.
- `regional` mapping option: the template gets the finding region and the file name includes it.
- `scripts/e2e.sh` and `make e2e`: Docker-based end-to-end test with the Floci AWS emulator, Prowler 5.45, Terraform and this CLI.
- `.github/workflows/e2e.yml`: manual and weekly run of the end-to-end test.

### Changed

- kube-bench test fixtures are real kube-bench 0.16.0 output (`cis-1.12`, Kubernetes 1.37, kind), with the node IP and cluster name removed.
- kube-bench benchmark IDs also cover `ack-1.0`, `cis-1.24-microk8s`, `gke-1.0`, `k3s-cis-*`, `rke-cis-*`, `rh-*` and `tkgi-1.2.53`.
- Kyverno templates use `ValidatingPolicy` (`policies.kyverno.io/v1`). Kyverno 1.19 deprecates `ClusterPolicy` and Kyverno 1.20 removes it.
- The kube-bench pod security controls are processed when they are reported as manual `WARN`.
- kube-bench benchmark IDs cover the current CIS, EKS, AKS, GKE and RKE2 benchmark versions.
- `var.allowed_cidr` rejects wide public ranges: it accepts private IPv4 ranges, or public ranges with prefix length 24 or longer.
- Prowler 5 security group checks for all ports, SSH, RDP and high-risk ports and the S3 public write checks are mapped.

### Fixed

- kube-bench manual controls whose `type` is empty were skipped. With real `cis-1.12` output this dropped privileged containers (5.2.2) and host network (5.2.5). The `(Manual)` and `(Not Scored)` text endings are now detected too.

## [0.1.0] - 2026-10-13

### Added

- `remediate` command with `--prowler`, `--kube-bench`, `--out` and `--export-evidence`.
- Parsers for Prowler `json-ocsf`, Prowler legacy `json` and kube-bench JSON.
- Seed mapping of checks to NIS2, DORA and ISO 27001 references.
- Kyverno policy templates (Audit mode) for privileged, host network and root containers.
- Terraform templates for S3 public access block, S3 encryption and security group ingress.
- `mapping.md` summary and `evidence.md` report with input SHA-256 hashes.

[Unreleased]: https://github.com/sv222/k8s-remediate-nis2/compare/v0.8.1...HEAD
[0.8.1]: https://github.com/sv222/k8s-remediate-nis2/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/sv222/k8s-remediate-nis2/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/sv222/k8s-remediate-nis2/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/sv222/k8s-remediate-nis2/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/sv222/k8s-remediate-nis2/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/sv222/k8s-remediate-nis2/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/sv222/k8s-remediate-nis2/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/sv222/k8s-remediate-nis2/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/sv222/k8s-remediate-nis2/releases/tag/v0.1.0
