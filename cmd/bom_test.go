package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestInputWithByteOrderMarkIsAccepted(t *testing.T) {
	plain, err := os.ReadFile("testdata/kube_bench.json")
	if err != nil {
		t.Fatal(err)
	}
	utf16le := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(string(plain))) {
		utf16le = append(utf16le, byte(u), byte(u>>8))
	}
	want, err := execute(t, "remediate", "--kube-bench", "testdata/kube_bench.json", "--out", filepath.Join(t.TempDir(), "o"))
	if err != nil {
		t.Fatal(err)
	}
	wantCount := regexp.MustCompile(`failed findings: \d+, files written: \d+`).FindString(want)
	for name, data := range map[string][]byte{"utf8": append([]byte{0xEF, 0xBB, 0xBF}, plain...), "utf16": utf16le} {
		in := filepath.Join(t.TempDir(), "bench.json")
		if err := os.WriteFile(in, data, 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := execute(t, "remediate", "--kube-bench", in, "--out", filepath.Join(t.TempDir(), "o"))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !strings.Contains(got, wantCount) {
			t.Errorf("%s: %q, want %q", name, got, wantCount)
		}
	}
}
