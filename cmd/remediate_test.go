package cmd

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func execute(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := NewRootCmd()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs(args)
	err := root.Execute()
	return buf.String(), err
}

func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func col(line string, i int) string {
	cols := strings.Split(line, "|")
	if i >= len(cols) {
		return ""
	}
	return strings.Trim(strings.TrimSpace(cols[i]), "`")
}

func TestGolden(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"legacy_and_bench", []string{"--prowler", "testdata/prowler_legacy.json", "--kube-bench", "testdata/kube_bench.json"}},
		{"ocsf_only", []string{"--prowler", "testdata/prowler_ocsf.json"}},
		{"two_buckets", []string{"--prowler", "testdata/prowler_two_buckets.json"}},
		{"aws_gaps", []string{"--prowler", "testdata/prowler_aws_gaps.json"}},
		{"aws_more", []string{"--prowler", "testdata/prowler_aws_more.json"}},
		{"aws_services", []string{"--prowler", "testdata/prowler_aws_services.json"}},
		{"iam_policy", []string{"--prowler", "testdata/prowler_iam_policy.json"}},
		{"s3_account", []string{"--prowler", "testdata/prowler_s3_account.json"}},
		{"prowler_kubernetes", []string{"--prowler", "testdata/prowler_kubernetes.json"}},
		{"mixed_providers", []string{"--prowler", "testdata/prowler_mixed_providers.json"}},
		{"kube_bench_eks", []string{"--kube-bench", "testdata/kube_bench_eks.json"}},
		{"kube_bench_aks", []string{"--kube-bench", "testdata/kube_bench_aks.json"}},
		{"kube_bench_gke", []string{"--kube-bench", "testdata/kube_bench_gke.json"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "remediation")
			if _, err := execute(t, append([]string{"remediate", "--out", out}, c.args...)...); err != nil {
				t.Fatal(err)
			}
			got := tree(t, out)
			golden := filepath.Join("testdata", "golden", c.name)
			if os.Getenv("UPDATE_GOLDEN") != "" {
				if err := os.RemoveAll(golden); err != nil {
					t.Fatal(err)
				}
				for rel, content := range got {
					p := filepath.Join(golden, filepath.FromSlash(rel))
					if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			want := tree(t, golden)
			if strings.Join(sortedKeys(got), ",") != strings.Join(sortedKeys(want), ",") {
				t.Fatalf("file set differs\n got: %v\nwant: %v", sortedKeys(got), sortedKeys(want))
			}
			for rel, content := range want {
				if got[rel] != content {
					t.Errorf("%s differs\n--- got ---\n%s\n--- want ---\n%s", rel, got[rel], content)
				}
			}
		})
	}
}

func TestASFFAndOCSFGiveTheSameFixes(t *testing.T) {
	dir := t.TempDir()
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_ocsf.json", "--out", filepath.Join(dir, "ocsf")); err != nil {
		t.Fatal(err)
	}
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_asff.json", "--input-format", "asff", "--out", filepath.Join(dir, "asff")); err != nil {
		t.Fatal(err)
	}
	a, b := tree(t, filepath.Join(dir, "ocsf")), tree(t, filepath.Join(dir, "asff"))
	if strings.Join(sortedKeys(a), ",") != strings.Join(sortedKeys(b), ",") {
		t.Fatalf("file set differs\nocsf: %v\nasff: %v", sortedKeys(a), sortedKeys(b))
	}
	for rel, content := range a {
		if b[rel] != content {
			t.Errorf("%s differs between OCSF and ASFF input", rel)
		}
	}
}

func TestSARIFGoesToStdoutAndSummaryToStderr(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	root := NewRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"remediate", "--prowler", "testdata/prowler_ocsf.json", "--kube-bench", "testdata/kube_bench.json", "--out", out, "--format", "sarif"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stderr.String(), "failed findings: 32,") {
		t.Errorf("stderr = %q", stderr.String())
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &log); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) != 32 {
		t.Fatalf("unexpected SARIF: %+v", log)
	}
	rules := map[string]bool{}
	for _, r := range log.Runs[0].Results {
		rules[r.RuleID] = true
	}
	if !rules["prowler/s3_bucket_public_access"] || !rules["kube-bench/5.2.2"] || !rules["kube-bench/5.2.11"] {
		t.Errorf("rules = %v", rules)
	}
	if _, err := os.Stat(filepath.Join(out, "mapping.md")); err != nil {
		t.Error("files must still be written with --format sarif")
	}
}

func TestMarkdownGoesToStdoutAndSummaryToStderr(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	root := NewRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"remediate", "--prowler", "testdata/prowler_ocsf.json", "--kube-bench", "testdata/kube_bench.json", "--out", out, "--format", "markdown"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stderr.String(), "failed findings: 32,") {
		t.Errorf("stderr = %q", stderr.String())
	}
	s := stdout.String()
	for _, want := range []string{
		"# Remediation summary\n",
		"## `prowler/s3_bucket_public_access` — ",
		"## `kube-bench/5.2.2` — ",
		"`terraform/s3_public_access_block__acme-customer-exports.tf` — `acme-customer-exports`",
		"`kyverno/block_privileged.yaml` — ",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("markdown stdout lacks %q:\n%s", want, s)
		}
	}
	for _, bad := range []string{"```", "![x]", "\"runs\""} {
		if strings.Contains(s, bad) {
			t.Errorf("markdown stdout keeps %q:\n%s", bad, s)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "mapping.md")); err != nil {
		t.Error("files must still be written with --format markdown")
	}
}

func TestMarkdownGolden(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"legacy_and_bench", []string{"--prowler", "testdata/prowler_ocsf.json", "--kube-bench", "testdata/kube_bench.json"}},
		{"two_buckets", []string{"--prowler", "testdata/prowler_two_buckets.json"}},
		{"prowler_kubernetes", []string{"--prowler", "testdata/prowler_kubernetes.json"}},
		{"mixed_providers", []string{"--prowler", "testdata/prowler_mixed_providers.json"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "remediation")
			root := NewRootCmd()
			var stdout, stderr bytes.Buffer
			root.SetOut(&stdout)
			root.SetErr(&stderr)
			root.SetArgs(append([]string{"remediate", "--out", out, "--format", "markdown"}, c.args...))
			if err := root.Execute(); err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join("testdata", "golden_markdown", c.name+".md")
			if os.Getenv("UPDATE_GOLDEN") != "" {
				if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, stdout.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if stdout.String() != string(want) {
				t.Errorf("markdown stdout differs\n--- got ---\n%s\n--- want ---\n%s", stdout.String(), want)
			}
		})
	}
}

func TestTwoFailingBucketsKeepSeparateFiles(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_two_buckets.json", "--out", out); err != nil {
		t.Fatal(err)
	}
	files := tree(t, out)
	one := files["terraform/s3_public_access_block__bucket-one.tf"]
	two := files["terraform/s3_public_access_block__bucket-two.tf"]
	if !strings.Contains(one, `bucket = "bucket-one"`) {
		t.Errorf("bucket-one file wrong or missing:\n%s", one)
	}
	if !strings.Contains(two, `bucket = "bucket-two"`) {
		t.Errorf("bucket-two file wrong or missing:\n%s", two)
	}
	mapping := files["mapping.md"]
	for rel := range files {
		if strings.HasPrefix(rel, "terraform/") && rel != "terraform/versions.tf" && !strings.Contains(mapping, rel) {
			t.Errorf("%s is not listed in mapping.md", rel)
		}
	}
	for _, line := range strings.Split(mapping, "\n") {
		if !strings.Contains(line, "| code generated |") {
			continue
		}
		for _, f := range strings.Split(col(line, 5), ", ") {
			f = strings.Trim(f, "`")
			if _, ok := files[f]; !ok {
				t.Errorf("mapping.md points to missing file %q", f)
			}
		}
	}
	if strings.Count(mapping, "| code generated |") != 3 {
		t.Errorf("want 3 code generated rows:\n%s", mapping)
	}
}

func TestInvalidResourceIDIsSkippedNeverInjected(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_two_buckets.json", "--out", out, "--export-evidence"); err != nil {
		t.Fatal(err)
	}
	files := tree(t, out)
	for rel, content := range files {
		if strings.HasSuffix(rel, ".tf") && strings.Contains(content, "aws_iam_user") {
			t.Errorf("%s contains injected resource", rel)
		}
	}
	for _, name := range []string{"mapping.md", "evidence.md"} {
		if !strings.Contains(files[name], "| skipped |") || !strings.Contains(files[name], "invalid resource id") {
			t.Errorf("%s lacks the skipped row", name)
		}
	}
}

func TestUnmappedAndGuidanceRowsListed(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_two_buckets.json", "--out", out, "--export-evidence"); err != nil {
		t.Fatal(err)
	}
	files := tree(t, out)
	for _, name := range []string{"mapping.md", "evidence.md"} {
		if !strings.Contains(files[name], "iam_root_hardware_mfa_enabled") || !strings.Contains(files[name], "no mapping") {
			t.Errorf("%s lacks the unmapped FAIL row", name)
		}
		if !strings.Contains(files[name], "eks_cluster_not_publicly_accessible") || !strings.Contains(files[name], "guidance only") {
			t.Errorf("%s lacks the guidance row", name)
		}
	}
}

func TestKyvernoPoliciesAreClusterWideAndDeduped(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--kube-bench", "testdata/kube_bench.json", "--out", out); err != nil {
		t.Fatal(err)
	}
	files := tree(t, out)
	var policies []string
	for rel := range files {
		if strings.HasPrefix(rel, "kyverno/") {
			policies = append(policies, rel)
		}
	}
	sort.Strings(policies)
	want := "kyverno/block_hostnet.yaml,kyverno/block_hostpath.yaml,kyverno/block_hostpid.yaml,kyverno/block_hostport.yaml,kyverno/block_privileged.yaml,kyverno/require_nonroot.yaml,kyverno/require_seccomp.yaml,kyverno/restrict_capabilities.yaml"
	if strings.Join(policies, ",") != want {
		t.Errorf("policies = %v", policies)
	}
	mappingMD := files["mapping.md"]
	hasEtcd := false
	for _, line := range strings.Split(mappingMD, "\n") {
		if strings.Contains(line, "| `1.1.12` |") {
			hasEtcd = true
			if !strings.Contains(line, "| no mapping |") {
				t.Errorf("etcd check must stay unmapped: %s", line)
			}
		}
	}
	if !hasEtcd {
		t.Error("failed etcd check is not listed")
	}
	for _, id := range []string{"5.2.2", "5.2.3", "5.2.5", "5.2.7", "5.2.8", "5.2.9", "5.2.11", "5.2.12", "5.6.2"} {
		if !strings.Contains(mappingMD, "| `"+id+"` |") || !strings.Contains(mappingMD, "manual (WARN)") {
			t.Errorf("manual WARN control %s is not remediated or not marked", id)
		}
	}
	for _, id := range []string{"5.2.1", "5.2.4", "5.2.6", "5.2.10"} {
		if strings.Contains(mappingMD, "| `"+id+"` |") {
			t.Errorf("passed or unmapped manual WARN control %s must not be listed", id)
		}
	}
}

func TestProwlerKubernetesFixes(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_kubernetes.json", "--out", out); err != nil {
		t.Fatal(err)
	}
	files := tree(t, out)
	var policies []string
	for rel := range files {
		if strings.HasPrefix(rel, "kyverno/") {
			policies = append(policies, rel)
		}
	}
	sort.Strings(policies)
	want := "kyverno/block_hostipc.yaml,kyverno/block_hostnet.yaml,kyverno/block_hostpath.yaml,kyverno/block_hostpid.yaml,kyverno/block_privilege_escalation.yaml,kyverno/block_privileged.yaml,kyverno/require_nonroot.yaml,kyverno/require_readonly_rootfs.yaml,kyverno/require_seccomp.yaml,kyverno/restrict_capabilities.yaml"
	if strings.Join(policies, ",") != want {
		t.Errorf("policies = %v", policies)
	}
	header := files["kyverno/block_privileged.yaml"]
	for _, res := range []string{"nis2demo/bad-privileged", "kube-system/kube-proxy-kgdcn"} {
		if !strings.Contains(header, res) {
			t.Errorf("policy header lacks %s:\n%s", res, header)
		}
	}
	if strings.Contains(header, "/Pod/") {
		t.Errorf("policy header keeps the kind:\n%s", header)
	}
	mappingMD := files["mapping.md"]
	guidance := 0
	noMapping := 0
	for _, line := range strings.Split(mappingMD, "\n") {
		if strings.Contains(line, "| guidance only |") {
			guidance++
		}
		if strings.Contains(line, "| no mapping |") {
			noMapping++
		}
	}
	if guidance != 12 {
		t.Errorf("mapping.md lists %d guidance rows, want 12", guidance)
	}
	if noMapping < 2 {
		t.Errorf("mapping.md lists only %d no mapping rows", noMapping)
	}
}

func TestMixedProvidersSkipAzureWithNotice(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	output, err := execute(t, "remediate", "--prowler", "testdata/prowler_mixed_providers.json", "--out", out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "provider azure is not supported yet") {
		t.Errorf("stderr does not report the unsupported provider:\n%s", output)
	}
	if strings.Count(output, "is not supported yet") != 1 {
		t.Errorf("the notice is not reported exactly once:\n%s", output)
	}
	files := tree(t, out)
	if files["kyverno/block_privileged.yaml"] == "" || files["kyverno/block_hostnet.yaml"] == "" {
		t.Errorf("kubernetes policies missing: %v", sortedKeys(files))
	}
	if files["terraform/s3_public_access_block__acme-public-logs.tf"] == "" || files["terraform/ebs_default_encryption__000000000000_us-east-1.tf"] == "" {
		t.Errorf("aws files missing: %v", sortedKeys(files))
	}
	for rel, content := range files {
		if strings.Contains(content, "storage_container_public_access") || strings.Contains(content, "nis2storageaccount") {
			t.Errorf("%s mentions the skipped azure finding:\n%s", rel, content)
		}
	}
}

func TestKubernetesRunsAreByteIdentical(t *testing.T) {
	first := filepath.Join(t.TempDir(), "one")
	second := filepath.Join(t.TempDir(), "two")
	for _, out := range []string{first, second} {
		if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_kubernetes.json", "--out", out); err != nil {
			t.Fatal(err)
		}
	}
	got := tree(t, first)
	want := tree(t, second)
	if strings.Join(sortedKeys(got), ",") != strings.Join(sortedKeys(want), ",") {
		t.Fatalf("file sets differ: %v vs %v", sortedKeys(got), sortedKeys(want))
	}
	for rel, content := range want {
		if got[rel] != content {
			t.Errorf("%s differs between two runs of the same input", rel)
		}
	}
}

func TestRunAsNonRootPolicyName(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--kube-bench", "testdata/kube_bench.json", "--out", out); err != nil {
		t.Fatal(err)
	}
	policy := tree(t, out)["kyverno/require_nonroot.yaml"]
	if !strings.Contains(policy, "name: nis2-require-run-as-non-root") {
		t.Errorf("policy name is not nis2-require-run-as-non-root:\n%s", policy)
	}
}

func TestNothingGeneratedIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "p.json")
	data := `[{"CheckID":"iam_root_mfa_enabled","Status":"FAIL","ResourceId":"root"},{"CheckID":"x","Status":"PASS","ResourceId":"y"}]`
	if err := os.WriteFile(in, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if _, err := execute(t, "remediate", "--prowler", in, "--out", out, "--export-evidence"); err != nil {
		t.Fatalf("unmapped findings must not fail the run: %v", err)
	}
	files := tree(t, out)
	if !strings.Contains(files["mapping.md"], "iam_root_mfa_enabled") || files["evidence.md"] == "" {
		t.Errorf("reports missing: %v", sortedKeys(files))
	}
}

func TestErrorsAreReturned(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"Findings":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"no inputs":        {"remediate", "--out", dir},
		"missing file":     {"remediate", "--prowler", filepath.Join(dir, "none.json"), "--out", dir},
		"unsupported json": {"remediate", "--prowler", bad, "--out", dir},
		"bad kube-bench":   {"remediate", "--kube-bench", bad, "--out", dir},
		"unknown flag":     {"remediate", "--nope"},
		"bad format":       {"remediate", "--prowler", "testdata/prowler_ocsf.json", "--input-format", "csv", "--out", dir},
		"bad output":       {"remediate", "--prowler", "testdata/prowler_ocsf.json", "--format", "html", "--out", dir},
		"bad kyverno mode": {"remediate", "--prowler", "testdata/prowler_ocsf.json", "--kyverno-mode", "block", "--out", dir},
		"format mismatch":  {"remediate", "--prowler", "testdata/prowler_ocsf.json", "--input-format", "asff", "--out", dir},
	}
	for name, args := range cases {
		if _, err := execute(t, args...); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestVersionFlag(t *testing.T) {
	out, err := execute(t, "--version")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "k8s-remediate-nis2 dev" {
		t.Errorf("version output = %q", out)
	}
}

func TestEvidenceHasHashAndDisclaimer(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_ocsf.json", "--out", out, "--export-evidence"); err != nil {
		t.Fatal(err)
	}
	ev := tree(t, out)["evidence.md"]
	for _, want := range []string{"SHA-256", "does not certify compliance", "testdata/prowler_ocsf.json"} {
		if !strings.Contains(ev, want) {
			t.Errorf("evidence.md lacks %q", want)
		}
	}
}

func TestAWSGapsStatuses(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_aws_gaps.json", "--out", out); err != nil {
		t.Fatal(err)
	}
	files := tree(t, out)
	want := map[string]string{
		"ec2_ebs_default_encryption":                 "follow-up required",
		"s3_bucket_acl_prohibited":                   "code generated",
		"s3_bucket_secure_transport_policy":          "code generated",
		"s3_bucket_server_access_logging_enabled":    "code generated",
		"eks_cluster_private_nodes_enabled":          "guidance only",
		"ec2_networkacl_allow_ingress_any_port":      "guidance only",
		"ec2_networkacl_allow_ingress_tcp_port_22":   "guidance only",
		"ec2_networkacl_allow_ingress_tcp_port_3389": "guidance only",
	}
	got := map[string]string{}
	for _, line := range strings.Split(files["mapping.md"], "\n") {
		if col(line, 1) == "prowler" {
			got[col(line, 2)] = col(line, 6)
		}
	}
	for check, status := range want {
		if got[check] != status {
			t.Errorf("%s: status = %q, want %q", check, got[check], status)
		}
	}
	if _, ok := files["terraform/ebs_default_encryption__000000000000_us-east-1.tf"]; !ok {
		t.Errorf("regional EBS file missing: %v", sortedKeys(files))
	}
	if strings.Count(files["mapping.md"], "s3_bucket_secure_transport_policy") != 2 {
		t.Errorf("the PASS record must not appear in mapping.md:\n%s", files["mapping.md"])
	}
}

func TestAWSMoreStatuses(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_aws_more.json", "--out", out); err != nil {
		t.Fatal(err)
	}
	files := tree(t, out)
	want := map[string]string{
		"iam_password_policy_minimum_length_14":             "follow-up required",
		"iam_password_policy_reuse_24":                      "follow-up required",
		"iam_root_mfa_enabled":                              "guidance only",
		"iam_user_mfa_enabled_console_access":               "guidance only",
		"iam_no_root_access_key":                            "guidance only",
		"cloudtrail_multi_region_enabled":                   "code generated",
		"cloudtrail_log_file_validation_enabled":            "guidance only",
		"cloudtrail_kms_encryption_enabled":                 "guidance only",
		"eks_control_plane_logging_all_types_enabled":       "guidance only",
		"eks_cluster_kms_cmk_encryption_in_secrets_enabled": "guidance only",
		"rds_instance_storage_encrypted":                    "guidance only",
		"kms_cmk_rotation_enabled":                          "guidance only",
		"vpc_flow_logs_enabled":                             "code generated",
		"ec2_securitygroup_default_restrict_traffic":        "guidance only",
	}
	got := map[string]string{}
	for _, line := range strings.Split(files["mapping.md"], "\n") {
		if col(line, 1) == "prowler" {
			got[col(line, 2)] = col(line, 6)
		}
	}
	for check, status := range want {
		if got[check] != status {
			t.Errorf("%s: status = %q, want %q", check, got[check], status)
		}
	}
	for _, f := range []string{
		"terraform/iam_password_policy__000000000000.tf",
		"terraform/cloudtrail_multi_region.tf",
		"terraform/variables_cloudtrail.tf",
		"terraform/vpc_flow_logs__vpc-0a1b2c3d4e5f60718.tf",
		"terraform/variables_flow_log.tf",
	} {
		if _, ok := files[f]; !ok {
			t.Errorf("%s missing: %v", f, sortedKeys(files))
		}
	}
	policy := files["terraform/iam_password_policy__000000000000.tf"]
	if strings.Count(policy, "resource \"aws_iam_account_password_policy\"") != 1 || !strings.Contains(policy, "shorter than 14") || !strings.Contains(policy, "reuse") {
		t.Errorf("both password checks must share one policy file:\n%s", policy)
	}
	if strings.Contains(files["mapping.md"], "vpc-0f0e0d0c0b0a09080") {
		t.Errorf("the PASS record must not appear in mapping.md")
	}
}

func TestAWSServicesStatuses(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_aws_services.json", "--out", out); err != nil {
		t.Fatal(err)
	}
	files := tree(t, out)
	want := map[string]string{
		"guardduty_is_enabled":                         "follow-up required",
		"config_recorder_all_regions_enabled":          "follow-up required",
		"rds_instance_no_public_access":                "guidance only",
		"rds_instance_backup_enabled":                  "guidance only",
		"rds_snapshots_public_access":                  "guidance only",
		"ec2_ebs_snapshot_account_block_public_access": "follow-up required",
		"ec2_ebs_public_snapshot":                      "guidance only",
		"ec2_ebs_snapshots_encrypted":                  "guidance only",
		"awslambda_function_url_public":                "guidance only",
		"awslambda_function_not_publicly_accessible":   "guidance only",
		"awslambda_function_using_supported_runtimes":  "guidance only",
	}
	got := map[string]string{}
	for _, line := range strings.Split(files["mapping.md"], "\n") {
		if col(line, 1) == "prowler" {
			got[col(line, 2)] = col(line, 6)
		}
	}
	for check, status := range want {
		if got[check] != status {
			t.Errorf("%s: status = %q, want %q", check, got[check], status)
		}
	}
	for _, f := range []string{
		"terraform/guardduty_detector__000000000000_us-east-1.tf",
		"terraform/guardduty_detector__000000000000_eu-west-1.tf",
		"terraform/config_recorder__000000000000_us-east-1.tf",
		"terraform/variables_config.tf",
		"terraform/ebs_snapshot_block_public_access__000000000000_us-east-1.tf",
		"terraform/ebs_snapshot_block_public_access__000000000000_eu-west-1.tf",
	} {
		if _, ok := files[f]; !ok {
			t.Errorf("%s missing: %v", f, sortedKeys(files))
		}
	}
	if strings.Contains(files["mapping.md"], "eu-central-1") || strings.Contains(files["mapping.md"], "3ac1f2d4e5b6a7980c1d2e3f4a5b6c7d") {
		t.Errorf("the PASS records must not appear in mapping.md")
	}
}

func TestGoldenDeny(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"legacy_and_bench", []string{"--prowler", "testdata/prowler_legacy.json", "--kube-bench", "testdata/kube_bench.json"}},
		{"prowler_kubernetes", []string{"--prowler", "testdata/prowler_kubernetes.json"}},
		{"kube_bench_gke", []string{"--kube-bench", "testdata/kube_bench_gke.json"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "remediation")
			if _, err := execute(t, append([]string{"remediate", "--out", out, "--kyverno-mode", "deny"}, c.args...)...); err != nil {
				t.Fatal(err)
			}
			got := tree(t, out)
			golden := filepath.Join("testdata", "golden_deny", c.name)
			if os.Getenv("UPDATE_GOLDEN") != "" {
				if err := os.RemoveAll(golden); err != nil {
					t.Fatal(err)
				}
				for rel, content := range got {
					p := filepath.Join(golden, filepath.FromSlash(rel))
					if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				return
			}
			want := tree(t, golden)
			if strings.Join(sortedKeys(got), ",") != strings.Join(sortedKeys(want), ",") {
				t.Fatalf("file set differs\n got: %v\nwant: %v", sortedKeys(got), sortedKeys(want))
			}
			for rel, content := range want {
				if got[rel] != content {
					t.Errorf("%s differs\n--- got ---\n%s\n--- want ---\n%s", rel, got[rel], content)
				}
			}
		})
	}
}

func TestDenyModeWarnsAndWritesDenyPolicies(t *testing.T) {
	out := filepath.Join(t.TempDir(), "remediation")
	root := NewRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"remediate", "--prowler", "testdata/prowler_kubernetes.json", "--out", out, "--kyverno-mode", "deny"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	warning := "policies are generated in Deny mode: new pods that break them are refused"
	if strings.Count(stderr.String(), warning) != 1 {
		t.Errorf("stderr does not hold the Deny warning once:\n%s", stderr.String())
	}
	files := tree(t, out)
	for _, rel := range []string{"kyverno/restrict_capabilities.yaml", "kyverno/require_seccomp.yaml", "kyverno/require_readonly_rootfs.yaml"} {
		pol := files[rel]
		if !strings.Contains(pol, "validationActions: [Deny]") || strings.Contains(pol, "validationActions: [Audit]") {
			t.Errorf("%s keeps Audit actions:\n%s", rel, pol)
		}
		if !strings.Contains(pol, "Starts in Deny mode. New pods that break the policy are refused.") {
			t.Errorf("%s keeps the Audit header comment:\n%s", rel, pol)
		}
	}
	if _, ok := files["terraform/versions.tf"]; ok {
		t.Error("a kubernetes only run must not write terraform files")
	}
}

func TestDenyModeShowsInMarkdownSarifAndEvidence(t *testing.T) {
	dir := t.TempDir()
	root := NewRootCmd()
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"remediate", "--prowler", "testdata/prowler_kubernetes.json", "--out", filepath.Join(dir, "md"), "--format", "markdown", "--kyverno-mode", "deny"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "> Kyverno policies are generated in Deny mode: new pods that break them are refused.") {
		t.Errorf("markdown lacks the Deny note:\n%s", stdout.String())
	}
	root = NewRootCmd()
	stdout.Reset()
	stderr.Reset()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"remediate", "--prowler", "testdata/prowler_kubernetes.json", "--out", filepath.Join(dir, "sarif"), "--format", "sarif", "--kyverno-mode", "deny"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Properties map[string]string `json:"properties"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &log); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	if len(log.Runs) != 1 || log.Runs[0].Tool.Driver.Properties["kyvernoMode"] != "deny" {
		t.Errorf("SARIF does not show the Deny mode: %+v", log)
	}
	root = NewRootCmd()
	stdout.Reset()
	stderr.Reset()
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs([]string{"remediate", "--prowler", "testdata/prowler_kubernetes.json", "--out", filepath.Join(dir, "ev"), "--export-evidence", "--kyverno-mode", "deny"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tree(t, filepath.Join(dir, "ev"))["evidence.md"], "Kyverno policies are generated in Deny mode: new pods that break them are refused.") {
		t.Error("evidence.md lacks the Deny note")
	}
}

func TestDenyRunsAreByteIdentical(t *testing.T) {
	first := filepath.Join(t.TempDir(), "one")
	second := filepath.Join(t.TempDir(), "two")
	for _, out := range []string{first, second} {
		if _, err := execute(t, "remediate", "--prowler", "testdata/prowler_kubernetes.json", "--out", out, "--kyverno-mode", "deny"); err != nil {
			t.Fatal(err)
		}
	}
	got := tree(t, first)
	want := tree(t, second)
	if strings.Join(sortedKeys(got), ",") != strings.Join(sortedKeys(want), ",") {
		t.Fatalf("file sets differ: %v vs %v", sortedKeys(got), sortedKeys(want))
	}
	for rel, content := range want {
		if got[rel] != content {
			t.Errorf("%s differs between two Deny runs of the same input", rel)
		}
	}
}
