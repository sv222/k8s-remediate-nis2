package cmd

import (
	"path/filepath"
	"strings"
	"testing"
)

const defaultSkip = "in ['kube-system', 'kube-public', 'kube-node-lease', 'kyverno']"

func TestSkipNamespacesFlag(t *testing.T) {
	run := func(args ...string) (string, map[string]string, error) {
		out := filepath.Join(t.TempDir(), "remediation")
		msg, err := execute(t, append([]string{"remediate", "--prowler", "testdata/prowler_kubernetes.json", "--out", out}, args...)...)
		if err != nil {
			return msg, nil, err
		}
		return msg, tree(t, out), nil
	}
	_, def, err := run()
	if err != nil {
		t.Fatal(err)
	}
	for rel, content := range def {
		if strings.HasPrefix(rel, "kyverno/") && !strings.Contains(content, defaultSkip) {
			t.Errorf("%s: default skip list missing", rel)
		}
	}
	_, files, err := run("--skip-namespaces", "kube-system,cert-manager")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for rel, content := range files {
		if !strings.HasPrefix(rel, "kyverno/") {
			continue
		}
		n++
		if !strings.Contains(content, "in ['kube-system', 'cert-manager']") || strings.Contains(content, "kube-node-lease") {
			t.Errorf("%s: custom skip list not applied", rel)
		}
	}
	if n == 0 {
		t.Fatal("no kyverno files")
	}
	_, files, err = run("--skip-namespaces", "")
	if err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		if strings.HasPrefix(rel, "kyverno/") && !strings.Contains(content, "!(object.metadata.namespace in [])") {
			t.Errorf("%s: empty skip list not applied", rel)
		}
	}
	for _, bad := range []string{"Kube-System", "a b", "a'],['b"} {
		if msg, err := execute(t, "remediate", "--prowler", "testdata/prowler_kubernetes.json", "--out", filepath.Join(t.TempDir(), "o"), "--skip-namespaces", bad); err == nil {
			t.Errorf("%q accepted: %s", bad, msg)
		}
	}
}
