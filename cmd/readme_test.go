package cmd

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestReadmeDemoMatchesARealRun(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(readme), "\r\n", "\n")
	out := filepath.Join(t.TempDir(), "out")
	msg, err := execute(t, "remediate", "--prowler", "testdata/prowler_ocsf.json", "--kube-bench", "testdata/kube_bench.json", "--out", out, "--export-evidence")
	if err != nil {
		t.Fatal(err)
	}
	summary := strings.TrimSpace(strings.Replace(msg, out, "out", 1))
	if !strings.Contains(text, "```text\n"+summary+"\n```") {
		t.Errorf("README demo summary line is not %q", summary)
	}
	files := tree(t, out)
	var kyverno []string
	terraform := 0
	for rel := range files {
		switch {
		case strings.HasPrefix(rel, "kyverno/"):
			kyverno = append(kyverno, strings.TrimPrefix(rel, "kyverno/"))
		case strings.HasPrefix(rel, "terraform/"):
			terraform++
		}
	}
	block := text[strings.Index(text, "\nout/\n"):]
	block = block[:strings.Index(block, "```")]
	for _, k := range kyverno {
		if !strings.Contains(block, k) {
			t.Errorf("README demo tree lacks kyverno/%s", k)
		}
	}
	if got := strings.Count(block, ".yaml"); got != len(kyverno) {
		t.Errorf("README demo tree lists %d kyverno files, the run writes %d", got, len(kyverno))
	}
	if !strings.Contains(block, "... "+strconv.Itoa(terraform)+" files in total") {
		t.Errorf("README demo tree does not say %d terraform files in total", terraform)
	}
	var recordLine, statusLine string
	for _, l := range strings.Split(files["evidence.md"], "\n") {
		switch {
		case strings.HasPrefix(l, "Records read:"):
			recordLine = l
		case strings.HasPrefix(l, "Status of the "):
			statusLine = l
		}
	}
	if recordLine == "" || statusLine == "" {
		t.Fatalf("evidence.md lacks the two count lines:\n%s", files["evidence.md"])
	}
	for _, l := range []string{recordLine, statusLine} {
		if !strings.Contains(text, "\n"+l+"\n") {
			t.Errorf("README lacks the evidence line %q", l)
		}
	}
}

func TestReadmeStatesTheKyvernoRequirement(t *testing.T) {
	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(readme)
	quick := text[strings.Index(text, "## Quickstart"):]
	quick = quick[:strings.Index(quick, "### Safety rules")]
	if !strings.Contains(quick, "Kyverno 1.17 or later") {
		t.Error("the Quickstart does not say that the policies need Kyverno 1.17 or later")
	}
	if !strings.Contains(quick, "remediation/kyverno/") || !strings.Contains(quick, "kubectl delete -f") {
		t.Error("the Quickstart does not say how to remove the policies")
	}
}
