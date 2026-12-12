package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildBinary(t *testing.T) string {
	t.Helper()
	name := "k8s-remediate-nis2"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(t.TempDir(), name)
	build := exec.Command("go", "build", "-trimpath", "-ldflags", "-X github.com/sv222/k8s-remediate-nis2/internal/version.Version=v9.9.9", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func runIn(t *testing.T, bin, dir string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return stdout.String(), stderr.String(), code
}

func TestBinaryJourneys(t *testing.T) {
	bin := buildBinary(t)
	data, err := filepath.Abs("../testdata")
	if err != nil {
		t.Fatal(err)
	}
	prowler := filepath.Join(data, "prowler_ocsf.json")
	bench := filepath.Join(data, "kube_bench.json")
	work := t.TempDir()

	stdout, _, code := runIn(t, bin, work, "--version")
	if code != 0 || strings.TrimSpace(stdout) != "k8s-remediate-nis2 v9.9.9" {
		t.Fatalf("--version: code %d, stdout %q", code, stdout)
	}

	_, stderr, code := runIn(t, bin, work, "remediate")
	if code != 2 || !strings.HasPrefix(stderr, "error: at least one of --prowler or --kube-bench is required") {
		t.Fatalf("no scanner flag: code %d, stderr %q", code, stderr)
	}

	_, stderr, code = runIn(t, bin, work, "remediate", "--prowler", filepath.Join(work, "missing.json"))
	if code != 2 || !strings.HasPrefix(stderr, "error: ") {
		t.Fatalf("missing report: code %d, stderr %q", code, stderr)
	}

	stdout, _, code = runIn(t, bin, work, "remediate", "--prowler", prowler, "--kube-bench", bench, "--export-evidence")
	if code != 0 || !strings.Contains(stdout, "failed findings: 32, files written: 18 (nothing is applied), output: ./remediation") {
		t.Fatalf("default output directory: code %d, stdout %q", code, stdout)
	}
	for _, rel := range []string{"mapping.md", "evidence.md", "manifest.json", "kyverno/block_privileged.yaml", "terraform/versions.tf"} {
		if _, err := os.Stat(filepath.Join(work, "remediation", filepath.FromSlash(rel))); err != nil {
			t.Errorf("default run lacks %s: %v", rel, err)
		}
	}

	_, stderr, code = runIn(t, bin, work, "remediate", "--prowler", prowler)
	if code != 2 || !strings.Contains(stderr, "is not empty") {
		t.Fatalf("second run without --force: code %d, stderr %q", code, stderr)
	}

	stale := filepath.Join(work, "remediation", "mine.txt")
	if err := os.WriteFile(stale, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = runIn(t, bin, work, "remediate", "--prowler", prowler, "--force", "--kyverno-mode", "deny")
	if code != 0 {
		t.Fatalf("upgrade with --force: code %d, stderr %q", code, stderr)
	}
	if !strings.Contains(stderr, "Deny mode") {
		t.Errorf("the deny run did not warn: %q", stderr)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Errorf("--force removed a file the tool did not write: %v", err)
	}
	if _, err := os.Stat(filepath.Join(work, "remediation", "kyverno")); !os.IsNotExist(err) {
		t.Errorf("--force kept the kyverno directory of the previous run: %v", err)
	}
}
