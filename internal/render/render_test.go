package render

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/sv222/k8s-remediate-nis2/internal/finding"
	"github.com/sv222/k8s-remediate-nis2/mapping"
)

func s3Entry() mapping.Entry {
	return mapping.Entry{
		Scanner: "prowler", CheckID: "s3_bucket_level_public_access_block",
		Title:     "S3 bucket without Block Public Access",
		Articles:  []string{"NIS2 Art.21(2)(i)"},
		Templates: []string{"terraform/s3_public_access_block.tf"},
	}
}

func TestRenderTerraformInterpolates(t *testing.T) {
	f := finding.Finding{Scanner: "prowler", CheckID: "s3_bucket_level_public_access_block", ResourceID: "company-frontend-assets"}
	files, err := Render(s3Entry(), f)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].RelPath != "terraform/s3_public_access_block__company-frontend-assets.tf" {
		t.Fatalf("files = %+v", files)
	}
	if !strings.Contains(files[0].Content, `"remediation_company-frontend-assets"`) {
		t.Errorf("sanitized resource id missing:\n%s", files[0].Content)
	}
	if !strings.Contains(files[0].Content, `bucket = "company-frontend-assets"`) {
		t.Errorf("resource id missing:\n%s", files[0].Content)
	}
}

func TestRenderS3ARNBecomesBucketName(t *testing.T) {
	for _, id := range []string{"arn:aws:s3:::company-frontend-assets", "arn:aws:s3:::company-frontend-assets/some/key"} {
		files, err := Render(s3Entry(), finding.Finding{ResourceID: id})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(files[0].Content, `bucket = "company-frontend-assets"`) {
			t.Errorf("%s: bucket not extracted:\n%s", id, files[0].Content)
		}
		if strings.Contains(files[0].Content, "arn:") {
			t.Errorf("%s: arn leaked into output", id)
		}
	}
}

func TestRenderEmptyResourceUsesPlaceholder(t *testing.T) {
	files, err := Render(s3Entry(), finding.Finding{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files[0].Content, `bucket = "<RESOURCE_IDENTIFIER>"`) {
		t.Errorf("placeholder missing:\n%s", files[0].Content)
	}
	if files[0].RelPath != "terraform/s3_public_access_block__unknown_e3b0c442.tf" {
		t.Errorf("path = %s", files[0].RelPath)
	}
}

func TestRenderRejectsInjectedResourceID(t *testing.T) {
	bad := []string{
		"b\"\n}\nresource \"aws_iam_user\" \"x\" {",
		"bucket name",
		"a${var.x}",
		"x\ny",
		"a;b",
		"a%b",
		"a<b>",
		"arn:aws:s3:::ok\n# injected",
		strings.Repeat("a", maxResourceIDLen+1),
	}
	for _, id := range bad {
		files, err := Render(s3Entry(), finding.Finding{ResourceID: id})
		if !errors.Is(err, ErrInvalidResourceID) {
			t.Errorf("id %q: err = %v, want ErrInvalidResourceID", id, err)
		}
		if files != nil {
			t.Errorf("id %q: files rendered despite invalid id", id)
		}
	}
}

func TestRenderAcceptsRealIdentifiers(t *testing.T) {
	good := []string{
		"company-frontend-assets", "my.bucket.name", "sg-0a1b2c3d4e5f60718",
		"arn:aws:ec2:eu-central-1:123456789012:security-group/sg-0a1b2c3d4e5f60718",
		"manufacturer-api:7", "user@example.com+tag=1,2",
	}
	for _, id := range good {
		if err := ValidateResourceID(id); err != nil {
			t.Errorf("id %q: %v", id, err)
		}
	}
}

func TestSanitizeIsUniqueForLossyNames(t *testing.T) {
	if got := SanitizeResourceID("sg-0abc"); got != "sg-0abc" {
		t.Errorf("clean id changed: %q", got)
	}
	a, b := SanitizeResourceID("a.b"), SanitizeResourceID("a_b")
	if a == b {
		t.Errorf("collision: %q == %q", a, b)
	}
	if !strings.HasPrefix(a, "a_b_") {
		t.Errorf("lossy name %q lacks hash suffix", a)
	}
	if SanitizeResourceID("a.b") != a {
		t.Error("sanitize is not deterministic")
	}
	if got := SanitizeResourceID(""); got != "unknown_e3b0c442" {
		t.Errorf("fallback got %q", got)
	}
	long := SanitizeResourceID(strings.Repeat("a", 200))
	if len(long) > maxNameLen+9 {
		t.Errorf("long name not truncated: %d", len(long))
	}
}

func TestTwoResourcesGetDistinctFiles(t *testing.T) {
	set := NewSet()
	for _, id := range []string{"bucket-one", "bucket-two"} {
		files, err := Render(s3Entry(), finding.Finding{ResourceID: id})
		if err != nil {
			t.Fatal(err)
		}
		set.Add(files)
	}
	got := setFiles(t, set)
	if len(got) != 3 {
		t.Fatalf("files = %d, want 2 buckets and versions.tf", len(got))
	}
	if got[0].RelPath == got[1].RelPath {
		t.Error("distinct buckets share a path")
	}
	if got[2].RelPath != "terraform/versions.tf" || !strings.Contains(got[2].Content, `version = ">= 6.0, < 7.0"`) {
		t.Errorf("versions.tf missing or unpinned: %+v", got[2])
	}
}

func setFiles(t *testing.T, s *Set) []RenderedFile {
	t.Helper()
	files, err := s.Files()
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestSetMergesTitlesAndArticlesOfSharedFile(t *testing.T) {
	a := s3Entry()
	b := s3Entry()
	b.Title = "S3 bucket publicly accessible"
	b.Articles = []string{"NIS2 Art.21(2)(i)", "DORA Art.9"}
	set := NewSet()
	for _, e := range []mapping.Entry{a, b, a} {
		files, err := Render(e, finding.Finding{ResourceID: "bucket-one"})
		if err != nil {
			t.Fatal(err)
		}
		set.Add(files)
	}
	var content string
	for _, f := range setFiles(t, set) {
		if strings.HasPrefix(f.RelPath, "terraform/s3_public_access_block__") {
			content = f.Content
		}
	}
	for _, want := range []string{"S3 bucket without Block Public Access; S3 bucket publicly accessible", "DORA Art.9"} {
		if !strings.Contains(content, want) {
			t.Errorf("merged header lacks %q:\n%s", want, content)
		}
	}
	if strings.Count(content, "NIS2 Art.21(2)(i)") != 1 {
		t.Errorf("article repeated:\n%s", content)
	}
}

func TestNamesDifferingOnlyByCaseStayDistinct(t *testing.T) {
	seen := map[string]string{}
	for _, id := range []string{"Bucket", "bucket", "BUCKET", "bUcket", "sg-ABC", "sg-abc", "a.b", "a_b", "A.B"} {
		p := strings.ToLower(ResourcePath("terraform/x.tf", id))
		if other, ok := seen[p]; ok {
			t.Errorf("%q and %q collide on a case-insensitive file system: %s", id, other, p)
		}
		seen[p] = id
	}
	if got := SanitizeResourceID("bucket"); got != "bucket" {
		t.Errorf("clean lower-case id changed: %q", got)
	}
}

func TestSharedTemplatesRenderOnce(t *testing.T) {
	e := mapping.Entry{Title: "x", Articles: []string{"a"}, SharedTemplates: []string{"kyverno/require_nonroot.yaml"}}
	set := NewSet()
	for _, id := range []string{"cluster", "cluster"} {
		files, err := Render(e, finding.Finding{ResourceID: id})
		if err != nil {
			t.Fatal(err)
		}
		set.Add(files)
	}
	if got := setFiles(t, set); len(got) != 1 || got[0].RelPath != "kyverno/require_nonroot.yaml" {
		t.Fatalf("files = %+v", got)
	}
}

func TestKubernetesPolicyHeaderListsResources(t *testing.T) {
	e := mapping.Entry{
		Scanner: "prowler", Provider: "kubernetes",
		Title:           "Privileged containers may be admitted",
		Articles:        []string{"NIS2 Art.21(2)(i)"},
		SharedTemplates: []string{"kyverno/block_privileged.yaml"},
	}
	set := NewSet()
	for _, id := range []string{"nis2demo/Pod/bad-privileged", "kube-system/Pod/kube-proxy-kgdcn", "nis2demo/Pod/bad-privileged"} {
		files, err := Render(e, finding.Finding{ResourceID: id})
		if err != nil {
			t.Fatal(err)
		}
		set.Add(files)
	}
	files := setFiles(t, set)
	if len(files) != 1 {
		t.Fatalf("files = %+v, want one policy", files)
	}
	want := "# Generated for: kube-system/kube-proxy-kgdcn, nis2demo/bad-privileged"
	if !strings.Contains(files[0].Content, want) {
		t.Errorf("header lacks %q:\n%s", want, files[0].Content)
	}
	if strings.Contains(files[0].Content, "Pod/") {
		t.Errorf("kind leaked into the header:\n%s", files[0].Content)
	}
}

func TestKubernetesHeaderAbsentForAWSAndKubeBench(t *testing.T) {
	aws := mapping.Entry{Scanner: "prowler", Title: "x", Articles: []string{"a"}, SharedTemplates: []string{"kyverno/require_nonroot.yaml"}}
	files, err := Render(aws, finding.Finding{ResourceID: "bucket"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(files[0].Content, "Generated for") {
		t.Errorf("AWS shared file got a resource header:\n%s", files[0].Content)
	}
	bench := mapping.Entry{Scanner: "kube-bench", Title: "x", Articles: []string{"a"}, SharedTemplates: []string{"kyverno/require_nonroot.yaml"}}
	files, err = Render(bench, finding.Finding{ResourceID: "cluster"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(files[0].Content, "Generated for") {
		t.Errorf("kube-bench shared file got a resource header:\n%s", files[0].Content)
	}
}

func TestDisplayResourceID(t *testing.T) {
	cases := map[string]string{
		"nis2demo/Pod/bad-privileged":          "nis2demo/bad-privileged",
		"kube-system/ConfigMap/kubelet-config": "kube-system/kubelet-config",
		"kind-demo":                            "kind-demo",
		"cluster":                              "cluster",
		"":                                     "",
		"b\"\n}\nresource \"x\" \"y\" {":       "b????resource??x???y???",
		"a/b\nc/d/e":                           "a/d/e",
		"a\xffb":                               "a?b",
	}
	for in, want := range cases {
		if got := displayResourceID(in); got != want {
			t.Errorf("displayResourceID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSecurityGroupRulesUseFixedPortAndPerGroupCIDR(t *testing.T) {
	cases := []struct {
		check, tpl, port, variable string
	}{
		{"ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22", "terraform/sg_restrict_ssh__", "22", "ssh_allowed_cidr"},
		{"ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_3389", "terraform/sg_restrict_rdp__", "3389", "rdp_allowed_cidr"},
	}
	for _, c := range cases {
		files, err := Render(entryFor(t, c.check), finding.Finding{ResourceID: "sg-0a1b2c3d4e5f60718", Region: "eu-west-1"})
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 2 {
			t.Fatalf("%s: files = %d, want rule and variables", c.check, len(files))
		}
		rule := files[0].Content
		if !strings.HasPrefix(files[0].RelPath, c.tpl) {
			t.Errorf("%s: path = %s", c.check, files[0].RelPath)
		}
		for _, w := range []string{
			`security_group_id = "sg-0a1b2c3d4e5f60718"`,
			`cidr_ipv4         = var.` + c.variable + `["sg-0a1b2c3d4e5f60718"]`,
			"from_port         = " + c.port,
			"to_port           = " + c.port,
			`region            = "eu-west-1"`,
			"NOT FIXED BY THIS FILE",
		} {
			if !strings.Contains(rule, w) {
				t.Errorf("%s: rule lacks %q:\n%s", c.check, w, rule)
			}
		}
		if strings.Contains(rule, "var.allowed_port") || strings.Contains(rule, "var.allowed_cidr") {
			t.Errorf("%s: shared variables are back:\n%s", c.check, rule)
		}
		for _, f := range files {
			if strings.Contains(f.Content, "0.0.0.0/0") || strings.Contains(f.Content, "::/0") {
				t.Errorf("%s contains an internet-wide CIDR", f.RelPath)
			}
		}
	}
}

func TestSecurityGroupChecksWithoutKnownPortGenerateNothing(t *testing.T) {
	for _, check := range []string{
		"ec2_securitygroup_allow_ingress_from_internet_to_any_port",
		"ec2_securitygroup_allow_ingress_from_internet_to_all_ports",
		"ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports",
	} {
		e := entryFor(t, check)
		files, err := Render(e, finding.Finding{ResourceID: "sg-0a1b2c3d4e5f60718", Region: "us-east-1"})
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 0 || e.Guidance == "" {
			t.Errorf("%s: files = %d, guidance empty = %v", check, len(files), e.Guidance == "")
		}
	}
}

func TestTwoSecurityGroupChecksOnOneGroupKeepBothPorts(t *testing.T) {
	set := NewSet()
	for _, check := range []string{
		"ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
		"ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_3389",
	} {
		files, err := Render(entryFor(t, check), finding.Finding{ResourceID: "sg-0a1b2c3d4e5f60718", Region: "us-east-1"})
		if err != nil {
			t.Fatal(err)
		}
		set.Add(files)
	}
	var ports []string
	for _, f := range setFiles(t, set) {
		if strings.HasPrefix(f.RelPath, "terraform/sg_restrict_") {
			ports = append(ports, f.RelPath)
		}
	}
	if len(ports) != 2 {
		t.Errorf("rule files = %v, want one per port", ports)
	}
}

func TestSecurityGroupCIDRValidationMatchesAllowedRanges(t *testing.T) {
	for _, name := range []string{"ssh", "rdp"} {
		raw, err := mapping.TemplatesFS.ReadFile("templates/terraform/variables_sg_" + name + ".tf")
		if err != nil {
			t.Fatal(err)
		}
		var res []*regexp.Regexp
		for _, m := range regexp.MustCompile(`can\(regex\("([^"]+)", c\)\)`).FindAllStringSubmatch(string(raw), -1) {
			res = append(res, regexp.MustCompile(m[1]))
		}
		if len(res) != 5 {
			t.Fatalf("%s: found %d ranges, want 5", name, len(res))
		}
		accepts := func(c string) bool {
			p, err := netip.ParsePrefix(c)
			if err != nil || !p.Addr().Is4() {
				return false
			}
			for _, re := range res {
				if re.MatchString(c) {
					return true
				}
			}
			return false
		}
		for _, bad := range []string{"0.0.0.0/0", "0.0.0.0/1", "10.0.0.0/7", "1.2.3.0/23", "8.8.0.0/16", "::/0", "172.15.0.0/16", "100.63.0.0/16", "11.0.0.0/8", "1.1.1.1/0", "", "x"} {
			if accepts(bad) {
				t.Errorf("%s: %q accepted", name, bad)
			}
		}
		for _, good := range []string{"10.0.0.0/8", "10.1.2.3/32", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "203.0.113.0/24", "203.0.113.7/32"} {
			if !accepts(good) {
				t.Errorf("%s: %q rejected", name, good)
			}
		}
	}
}

func TestEveryMappedTemplateRenders(t *testing.T) {
	entries, err := mapping.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		files, err := Render(e, finding.Finding{ResourceID: "example-id", Region: "us-east-1"})
		if err != nil {
			t.Errorf("%s: %v", e.Title, err)
			continue
		}
		for _, f := range files {
			if strings.HasPrefix(f.RelPath, "kyverno/") {
				names := map[string]bool{}
				for _, part := range strings.Split(f.Content, "\n---\n") {
					var doc map[string]any
					if err := yaml.Unmarshal([]byte(part), &doc); err != nil {
						t.Errorf("%s: invalid YAML: %v", f.RelPath, err)
						continue
					}
					if doc["apiVersion"] != "policies.kyverno.io/v1" || doc["kind"] != "ValidatingPolicy" {
						t.Errorf("%s: apiVersion = %v, kind = %v", f.RelPath, doc["apiVersion"], doc["kind"])
					}
					spec := doc["spec"].(map[string]any)
					if actions, _ := spec["validationActions"].([]any); len(actions) != 1 || actions[0] != "Audit" {
						t.Errorf("%s: validationActions = %v, want [Audit]", f.RelPath, spec["validationActions"])
					}
					var resources []string
					for _, rule := range spec["matchConstraints"].(map[string]any)["resourceRules"].([]any) {
						for _, r := range rule.(map[string]any)["resources"].([]any) {
							resources = append(resources, r.(string))
						}
					}
					if slices.Contains(resources, "pods") && len(resources) != 1 {
						t.Errorf("%s: a policy that matches pods must match nothing else, or Kyverno skips Deployments and other controllers: %v", f.RelPath, resources)
					}
					for _, ns := range []string{"kube-system", "kube-public", "kube-node-lease", "kyverno"} {
						if !strings.Contains(part, ns) {
							t.Errorf("%s: namespace %s not excluded", f.RelPath, ns)
						}
					}
					name := doc["metadata"].(map[string]any)["name"].(string)
					if names[name] {
						t.Errorf("%s: policy name %s used twice", f.RelPath, name)
					}
					names[name] = true
					if strings.Contains(name, "example") || strings.Contains(name, "cluster") {
						t.Errorf("%s: policy name depends on a resource: %v", f.RelPath, name)
					}
				}
			}
			if strings.Contains(f.Content, "ARN_PLACEHOLDER") {
				t.Errorf("%s: placeholder ARN left in output", f.RelPath)
			}
		}
	}
}

func TestAllTemplatesParseAndExecute(t *testing.T) {
	err := fs.WalkDir(mapping.TemplatesFS, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel := strings.TrimPrefix(p, "templates/")
		if strings.HasPrefix(rel, "kyverno/") {
			if _, err := execute(rel, sharedData{Resources: []string{"ns/pod"}}, Options{Mode: ModeAudit}); err != nil {
				t.Errorf("%s: %v", p, err)
			}
			if _, err := execute(rel, sharedData{}, Options{Mode: ModeAudit}); err != nil {
				t.Errorf("%s: %v", p, err)
			}
			return nil
		}
		if _, err := execute(rel, resourceData{ResourceID: "x", SanitizedResourceID: "x", Title: "t", Articles: []string{"a"}}, Options{Mode: ModeAudit}); err != nil {
			t.Errorf("%s: %v", p, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func entryFor(t *testing.T, check string) mapping.Entry {
	t.Helper()
	e, ok, err := mapping.For(finding.Finding{Scanner: "prowler", CheckID: check})
	if err != nil || !ok {
		t.Fatalf("%s: no mapping (ok=%v err=%v)", check, ok, err)
	}
	return e
}

func TestRegionalTemplateNeedsRegion(t *testing.T) {
	e := entryFor(t, "ec2_ebs_default_encryption")
	for _, region := range []string{"", "us east 1", "us-east-1\"}", "x"} {
		_, err := Render(e, finding.Finding{ResourceID: "000000000000", Region: region})
		if !errors.Is(err, ErrInvalidResourceID) {
			t.Errorf("region %q: err = %v, want ErrInvalidResourceID", region, err)
		}
	}
}

func TestRegionalTemplateGetsOneFilePerRegion(t *testing.T) {
	e := entryFor(t, "ec2_ebs_default_encryption")
	seen := map[string]bool{}
	for _, region := range []string{"us-east-1", "eu-west-1", "us-gov-west-1"} {
		files, err := Render(e, finding.Finding{ResourceID: "000000000000", Region: region})
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 1 || seen[files[0].RelPath] {
			t.Fatalf("region %s: files = %+v", region, files)
		}
		seen[files[0].RelPath] = true
		if !strings.Contains(files[0].Content, `region = "`+region+`"`) {
			t.Errorf("region %s missing:\n%s", region, files[0].Content)
		}
		if !strings.Contains(files[0].RelPath, "000000000000_"+region) {
			t.Errorf("path lacks region: %s", files[0].RelPath)
		}
	}
}

func TestRiskyTemplatesCarryLoudWarnings(t *testing.T) {
	cases := map[string][]string{
		"s3_bucket_secure_transport_policy":            {"WARNING", "plain HTTP", "REPLACES the whole bucket policy", "s3_existing_bucket_policies"},
		"s3_bucket_acl_prohibited":                     {"WARNING", "disables all ACLs"},
		"s3_bucket_level_public_access_block":          {"WARNING", "on purpose", "Origin Access Control"},
		"s3_bucket_kms_encryption":                     {"WARNING", "log", "kms:Decrypt", "regional", "kms_excluded_buckets"},
		"iam_password_policy_minimum_length_14":        {"WARNING", "REPLACES the whole password policy", "max_password_age"},
		"cloudtrail_multi_region_enabled":              {"WARNING", "second copy", "cloudtrail.amazonaws.com"},
		"ec2_ebs_snapshot_account_block_public_access": {"WARNING", "blocks all public sharing", "us-east-1"},
	}
	for check, wants := range cases {
		files, err := Render(entryFor(t, check), finding.Finding{ResourceID: "example-bucket", Region: "us-east-1"})
		if err != nil {
			t.Fatal(err)
		}
		head := strings.SplitN(files[0].Content, "\nresource ", 2)[0]
		head = strings.SplitN(head, "\ndata ", 2)[0]
		for _, w := range wants {
			if !strings.Contains(head, w) {
				t.Errorf("%s: header lacks %q:\n%s", check, w, head)
			}
		}
	}
}

func TestNoTemplateWidensAccess(t *testing.T) {
	entries, err := mapping.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		files, err := Render(e, finding.Finding{ResourceID: "example-id", Region: "us-east-1"})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if !strings.HasPrefix(f.RelPath, "terraform/") {
				continue
			}
			for _, bad := range []string{"0.0.0.0/0", "::/0", `"Allow"`, "public-read", `effect  = "Allow"`, `effect = "Allow"`} {
				if strings.Contains(f.Content, bad) {
					t.Errorf("%s contains %q", f.RelPath, bad)
				}
			}
		}
	}
}

func TestSecureTransportOnlyDenies(t *testing.T) {
	files, err := Render(entryFor(t, "s3_bucket_secure_transport_policy"), finding.Finding{ResourceID: "example-bucket"})
	if err != nil {
		t.Fatal(err)
	}
	c := files[0].Content
	for _, w := range []string{`effect  = "Deny"`, `variable = "aws:SecureTransport"`, `values   = ["false"]`, `arn:${data.aws_partition.current.partition}:s3:::example-bucket/*`} {
		if !strings.Contains(c, w) {
			t.Errorf("missing %q:\n%s", w, c)
		}
	}
	if strings.Count(c, "statement {") != 1 {
		t.Errorf("want exactly one statement:\n%s", c)
	}
}

func TestNetworkACLAndEKSAreGuidanceOnly(t *testing.T) {
	for _, check := range []string{
		"ec2_networkacl_allow_ingress_any_port",
		"ec2_networkacl_allow_ingress_tcp_port_22",
		"ec2_networkacl_allow_ingress_tcp_port_3389",
		"eks_cluster_private_nodes_enabled",
		"ec2_securitygroup_allow_ingress_from_internet_to_any_port",
		"ec2_securitygroup_allow_ingress_from_internet_to_all_ports",
		"ec2_securitygroup_allow_ingress_from_internet_to_high_risk_tcp_ports",
	} {
		e := entryFor(t, check)
		if len(e.Templates) != 0 || len(e.SharedTemplates) != 0 || e.Guidance == "" {
			t.Errorf("%s: must be guidance only: %+v", check, e)
		}
	}
}

func TestIdentityLoggingAndEncryptionGapsAreGuidanceOnly(t *testing.T) {
	for _, check := range []string{
		"iam_root_mfa_enabled",
		"iam_user_mfa_enabled_console_access",
		"iam_no_root_access_key",
		"cloudtrail_log_file_validation_enabled",
		"cloudtrail_kms_encryption_enabled",
		"eks_control_plane_logging_all_types_enabled",
		"eks_cluster_kms_cmk_encryption_in_secrets_enabled",
		"rds_instance_storage_encrypted",
		"kms_cmk_rotation_enabled",
		"ec2_securitygroup_default_restrict_traffic",
	} {
		e := entryFor(t, check)
		if len(e.Templates) != 0 || len(e.SharedTemplates) != 0 || e.Guidance == "" {
			t.Errorf("%s: must be guidance only: %+v", check, e)
		}
	}
}

func TestPasswordPolicyChecksShareOneFile(t *testing.T) {
	set := NewSet()
	for _, check := range []string{"iam_password_policy_minimum_length_14", "iam_password_policy_reuse_24"} {
		files, err := Render(entryFor(t, check), finding.Finding{ResourceID: "000000000000", Region: "us-east-1"})
		if err != nil {
			t.Fatal(err)
		}
		set.Add(files)
	}
	files := setFiles(t, set)
	var policy []RenderedFile
	for _, f := range files {
		if strings.HasPrefix(f.RelPath, "terraform/iam_password_policy") {
			policy = append(policy, f)
		}
	}
	if len(policy) != 1 {
		t.Fatalf("policy files = %d, want 1", len(policy))
	}
	for _, w := range []string{"minimum_password_length        = 14", "password_reuse_prevention      = 24", "shorter than 14", "reuse of the last 24"} {
		if !strings.Contains(policy[0].Content, w) {
			t.Errorf("missing %q:\n%s", w, policy[0].Content)
		}
	}
}

func TestCloudTrailIsOneSharedFile(t *testing.T) {
	set := NewSet()
	for _, region := range []string{"us-east-1", "eu-west-1"} {
		files, err := Render(entryFor(t, "cloudtrail_multi_region_enabled"), finding.Finding{ResourceID: "000000000000", Region: region})
		if err != nil {
			t.Fatal(err)
		}
		set.Add(files)
	}
	var trails int
	for _, f := range setFiles(t, set) {
		if f.RelPath == "terraform/cloudtrail_multi_region.tf" {
			trails++
			for _, w := range []string{"is_multi_region_trail         = true", "enable_log_file_validation    = true", "var.cloudtrail_bucket"} {
				if !strings.Contains(f.Content, w) {
					t.Errorf("missing %q:\n%s", w, f.Content)
				}
			}
		}
	}
	if trails != 1 {
		t.Errorf("trail files = %d, want 1", trails)
	}
}

func TestFlowLogNeedsRegionAndUsesTheVPC(t *testing.T) {
	e := entryFor(t, "vpc_flow_logs_enabled")
	if _, err := Render(e, finding.Finding{ResourceID: "vpc-0a1b2c3d4e5f60718"}); !errors.Is(err, ErrInvalidResourceID) {
		t.Errorf("missing region: err = %v, want ErrInvalidResourceID", err)
	}
	files, err := Render(e, finding.Finding{ResourceID: "vpc-0a1b2c3d4e5f60718", Region: "eu-west-1"})
	if err != nil {
		t.Fatal(err)
	}
	c := files[0].Content
	for _, w := range []string{`region               = "eu-west-1"`, `vpc_id               = "vpc-0a1b2c3d4e5f60718"`, `traffic_type         = "ALL"`, "var.flow_log_bucket_arn"} {
		if !strings.Contains(c, w) {
			t.Errorf("missing %q:\n%s", w, c)
		}
	}
}

func TestServiceGapsAreGuidanceOnly(t *testing.T) {
	for _, check := range []string{
		"rds_instance_no_public_access",
		"rds_instance_backup_enabled",
		"rds_snapshots_public_access",
		"ec2_ebs_public_snapshot",
		"ec2_ebs_snapshots_encrypted",
		"awslambda_function_url_public",
		"awslambda_function_not_publicly_accessible",
		"awslambda_function_using_supported_runtimes",
	} {
		e := entryFor(t, check)
		if len(e.Templates) != 0 || len(e.SharedTemplates) != 0 || e.Guidance == "" {
			t.Errorf("%s: must be guidance only: %+v", check, e)
		}
	}
}

func TestRegionalServiceTemplatesGetOneFilePerRegion(t *testing.T) {
	for check, want := range map[string]string{
		"guardduty_is_enabled":                         `resource "aws_guardduty_detector"`,
		"config_recorder_all_regions_enabled":          `resource "aws_config_configuration_recorder_status"`,
		"ec2_ebs_snapshot_account_block_public_access": `state  = "block-all-sharing"`,
	} {
		e := entryFor(t, check)
		if _, err := Render(e, finding.Finding{ResourceID: "000000000000"}); !errors.Is(err, ErrInvalidResourceID) {
			t.Errorf("%s: missing region: err = %v, want ErrInvalidResourceID", check, err)
		}
		set := NewSet()
		for _, region := range []string{"us-east-1", "eu-west-1"} {
			files, err := Render(e, finding.Finding{ResourceID: "000000000000", Region: region})
			if err != nil {
				t.Fatal(err)
			}
			set.Add(files)
			if c := files[0].Content; !strings.Contains(c, `region = "`+region+`"`) && !strings.Contains(c, `region   = "`+region+`"`) && !strings.Contains(c, `region     = "`+region+`"`) {
				t.Errorf("%s: no region %s:\n%s", check, region, c)
			} else if !strings.Contains(c, want) {
				t.Errorf("%s: missing %q:\n%s", check, want, c)
			}
		}
		var n int
		for _, f := range setFiles(t, set) {
			if strings.HasPrefix(f.RelPath, "terraform/") && !strings.HasPrefix(f.RelPath, "terraform/variables_") && f.RelPath != "terraform/versions.tf" {
				n++
			}
		}
		if n != 2 {
			t.Errorf("%s: files = %d, want 2", check, n)
		}
	}
}

func TestDenyModeRewritesOnlyKyvernoPolicies(t *testing.T) {
	e := mapping.Entry{
		Scanner: "prowler", Provider: "kubernetes", Title: "x", Articles: []string{"a"},
		SharedTemplates: []string{"kyverno/block_hostnet.yaml", "terraform/variables_flow_log.tf"},
	}
	files, err := RenderMode(e, finding.Finding{ResourceID: "ns/pod-1"}, ModeDeny)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasPrefix(f.RelPath, "kyverno/") {
			if !strings.Contains(f.Content, "validationActions: [Deny]") || strings.Contains(f.Content, "Starts in Audit mode") {
				t.Errorf("%s not switched to Deny:\n%s", f.RelPath, f.Content)
			}
			continue
		}
		if strings.Contains(f.Content, "validationActions: [Deny]") {
			t.Errorf("%s must not change in Deny mode:\n%s", f.RelPath, f.Content)
		}
	}
	audit, err := Render(e, finding.Finding{ResourceID: "ns/pod-1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasPrefix(f.RelPath, "kyverno/") {
			continue
		}
		for _, a := range audit {
			if a.RelPath == f.RelPath && a.Content != f.Content {
				t.Errorf("%s differs between audit and deny", f.RelPath)
			}
		}
	}
}

func kyvernoPolicies(t *testing.T) map[string][]map[string]any {
	t.Helper()
	out := map[string][]map[string]any{}
	err := fs.WalkDir(mapping.TemplatesFS, "templates/kyverno", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := mapping.TemplatesFS.ReadFile(p)
		if err != nil {
			return err
		}
		for _, part := range strings.Split(string(raw), "\n---\n") {
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(part), &doc); err != nil {
				return err
			}
			out[p] = append(out[p], doc)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func policyResources(spec map[string]any) []string {
	var resources []string
	for _, rule := range spec["matchConstraints"].(map[string]any)["resourceRules"].([]any) {
		for _, r := range rule.(map[string]any)["resources"].([]any) {
			resources = append(resources, r.(string))
		}
	}
	return resources
}

func TestPodPoliciesCheckOnlyCreateAndSpecChange(t *testing.T) {
	wantControllers := []string{"deployments", "daemonsets", "statefulsets", "replicasets", "replicationcontrollers", "jobs", "cronjobs"}
	const wantExpr = "request.operation == 'CREATE' || object.spec != oldObject.spec"
	checked := 0
	for p, docs := range kyvernoPolicies(t) {
		for _, doc := range docs {
			spec := doc["spec"].(map[string]any)
			name := doc["metadata"].(map[string]any)["name"].(string)
			resources := policyResources(spec)
			if slices.Contains(resources, "pods/ephemeralcontainers") {
				if _, ok := spec["autogen"]; ok {
					t.Errorf("%s %s: the kubectl debug policy must not set autogen", p, name)
				}
				continue
			}
			checked++
			found := false
			for _, c := range spec["matchConditions"].([]any) {
				if c.(map[string]any)["expression"] == wantExpr {
					found = true
				}
			}
			if !found {
				t.Errorf("%s %s: no matchCondition %q, so Deny blocks label and finalizer updates of existing pods", p, name, wantExpr)
			}
			autogen, _ := spec["autogen"].(map[string]any)
			var got []string
			if pc, ok := autogen["podControllers"].(map[string]any); ok {
				for _, c := range pc["controllers"].([]any) {
					got = append(got, c.(string))
				}
			}
			if !slices.Equal(got, wantControllers) {
				t.Errorf("%s %s: autogen controllers = %v, want %v", p, name, got, wantControllers)
			}
		}
	}
	if checked != 11 {
		t.Errorf("checked %d pod policies, want 11", checked)
	}
}

func TestPSSCategoryLabels(t *testing.T) {
	docs := kyvernoPolicies(t)
	cat := func(p string) string {
		return docs[p][0]["metadata"].(map[string]any)["annotations"].(map[string]any)["policies.kyverno.io/category"].(string)
	}
	if got := cat("templates/kyverno/block_hostport.yaml"); got != "Pod Security Standards (Baseline)" {
		t.Errorf("hostPort category = %q, want Baseline", got)
	}
	if got := cat("templates/kyverno/require_readonly_rootfs.yaml"); strings.Contains(got, "Pod Security Standards (") {
		t.Errorf("read-only root filesystem is not a Pod Security Standards control: %q", got)
	}
}

func sharedEntry() mapping.Entry {
	return mapping.Entry{
		Scanner: "prowler", Provider: "kubernetes", Title: "x", Articles: []string{"a"},
		SharedTemplates: []string{"kyverno/block_privileged.yaml"},
	}
}

func TestSkipNamespacesDefaultAndCustom(t *testing.T) {
	def, err := Render(sharedEntry(), finding.Finding{ResourceID: "ns/Pod/p"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(def[0].Content, "in ['kube-system', 'kube-public', 'kube-node-lease', 'kyverno']") {
		t.Errorf("default skip list changed:\n%s", def[0].Content)
	}
	set := NewSet()
	opts := Options{Mode: ModeAudit, SkipNamespaces: []string{"kube-system", "cert-manager", "ingress-nginx"}}
	for _, id := range []string{"ns/Pod/p", "ns/Pod/q"} {
		files, err := RenderWith(sharedEntry(), finding.Finding{ResourceID: id}, opts)
		if err != nil {
			t.Fatal(err)
		}
		set.Add(files)
	}
	got := setFiles(t, set)[0].Content
	if strings.Count(got, "in ['kube-system', 'cert-manager', 'ingress-nginx']") != 2 {
		t.Errorf("custom skip list not in both policies:\n%s", got)
	}
	if strings.Contains(got, "kube-node-lease") {
		t.Errorf("default list left behind:\n%s", got)
	}
}

func TestSkipNamespacesEmptyListSkipsNothing(t *testing.T) {
	files, err := RenderWith(sharedEntry(), finding.Finding{ResourceID: "ns/Pod/p"}, Options{Mode: ModeAudit, SkipNamespaces: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(files[0].Content, "!(object.metadata.namespace in [])") {
		t.Errorf("empty skip list not rendered:\n%s", files[0].Content)
	}
}

func TestSkipNamespacesRejectsBadNames(t *testing.T) {
	for _, bad := range []string{"", "Bad", "a b", "a'] || true || ['b", "-x", "x-", "a/b", strings.Repeat("a", 64)} {
		if err := ValidateNamespaces([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{"kube-system", "a", "a1-b2", strings.Repeat("a", 63)} {
		if err := ValidateNamespaces([]string{good}); err != nil {
			t.Errorf("%q rejected: %v", good, err)
		}
	}
}

func TestPolicyHeaderIsCapped(t *testing.T) {
	set := NewSet()
	for i := 0; i < 50; i++ {
		files, err := Render(sharedEntry(), finding.Finding{ResourceID: fmt.Sprintf("ns/Pod/pod-%03d", i)})
		if err != nil {
			t.Fatal(err)
		}
		set.Add(files)
	}
	content := setFiles(t, set)[0].Content
	var header string
	for _, l := range strings.Split(content, "\n") {
		if strings.HasPrefix(l, "# Generated for: ") {
			header = l
		}
	}
	if header == "" {
		t.Fatalf("no header:\n%s", content)
	}
	if !strings.HasSuffix(header, ", and 30 more (see mapping.md)") {
		t.Errorf("header = %q", header)
	}
	if strings.Count(header, "ns/pod-") != 20 {
		t.Errorf("header lists %d names, want 20: %q", strings.Count(header, "ns/pod-"), header)
	}
	if len(header) > 1000 {
		t.Errorf("header is %d bytes", len(header))
	}
}
