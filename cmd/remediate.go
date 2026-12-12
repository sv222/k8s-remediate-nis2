package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sv222/k8s-remediate-nis2/internal/finding"
	"github.com/sv222/k8s-remediate-nis2/internal/kubebench"
	"github.com/sv222/k8s-remediate-nis2/internal/out"
	"github.com/sv222/k8s-remediate-nis2/internal/prowler"
	"github.com/sv222/k8s-remediate-nis2/internal/render"
	"github.com/sv222/k8s-remediate-nis2/mapping"
)

type options struct {
	prowler     string
	inputFormat string
	kubeBench   string
	outDir      string
	format      string
	kyvernoMode string
	skipNS      string
	evidence    bool
	force       bool
}

func newRemediateCmd() *cobra.Command {
	var o options
	c := &cobra.Command{
		Use:   "remediate",
		Short: "Generate remediation code from Prowler/kube-bench findings",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			return run(c.OutOrStdout(), c.ErrOrStderr(), o)
		},
	}
	c.Flags().StringVar(&o.prowler, "prowler", "", "Prowler JSON report (json-ocsf, json-asff or legacy json)")
	c.Flags().StringVar(&o.inputFormat, "input-format", "auto", "Prowler report format: "+strings.Join(prowler.Formats, ", "))
	c.Flags().StringVar(&o.kubeBench, "kube-bench", "", "kube-bench JSON report")
	c.Flags().StringVar(&o.outDir, "out", "./remediation", "output directory (must be empty unless --force is set)")
	c.Flags().StringVar(&o.format, "format", "text", "stdout format: text (a summary line), sarif (SARIF 2.1.0 for code scanning) or markdown (a change summary); for sarif and markdown the summary line goes to stderr")
	c.Flags().BoolVar(&o.evidence, "export-evidence", false, "also write evidence.md for auditors")
	c.Flags().BoolVar(&o.force, "force", false, "allow a non-empty output directory: remove the files listed in its manifest.json, then write")
	c.Flags().StringVar(&o.kyvernoMode, "kyverno-mode", "audit", "validationActions of the generated Kyverno policies: audit (default) or deny")
	c.Flags().StringVar(&o.skipNS, "skip-namespaces", strings.Join(render.DefaultSkipNamespaces, ","), "comma separated namespaces that the generated Kyverno policies skip (an empty value skips none)")
	return c
}

func skipNamespaces(list string) []string {
	out := []string{}
	for _, n := range strings.Split(list, ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

func loadFindings(o options) ([]finding.Finding, []out.Input, []prowler.UnsupportedProvider, error) {
	var findings []finding.Finding
	var inputs []out.Input
	var unsupported []prowler.UnsupportedProvider
	load := func(path string, parse func([]byte, string) ([]finding.Finding, error)) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fs, err := parse(data, path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		inputs = append(inputs, out.Input{Path: path, SHA256: hex.EncodeToString(sum[:])})
		findings = append(findings, fs...)
		return nil
	}
	if o.prowler != "" {
		data, err := os.ReadFile(o.prowler)
		if err != nil {
			return nil, nil, nil, err
		}
		fs, stats, err := prowler.ParseFormatStats(data, o.prowler, o.inputFormat)
		if err != nil {
			return nil, nil, nil, err
		}
		sum := sha256.Sum256(data)
		inputs = append(inputs, out.Input{Path: o.prowler, SHA256: hex.EncodeToString(sum[:])})
		findings = append(findings, fs...)
		unsupported = stats
	}
	if o.kubeBench != "" {
		if err := load(o.kubeBench, kubebench.Parse); err != nil {
			return nil, nil, nil, err
		}
	}
	return findings, inputs, unsupported, nil
}

func dedupe(findings []finding.Finding) ([]finding.Finding, int) {
	seen := map[string]bool{}
	var res []finding.Finding
	dups := 0
	for _, f := range findings {
		key := strings.Join([]string{f.Scanner, f.Benchmark, f.CheckID, f.AccountID, f.Region, f.ResourceID, f.Status, fmt.Sprint(f.Suppressed)}, "\x00")
		if seen[key] {
			dups++
			continue
		}
		seen[key] = true
		res = append(res, f)
	}
	return res, dups
}

func accountsOf(findings []finding.Finding) []string {
	set := map[string]bool{}
	for _, f := range findings {
		if f.AccountID != "" {
			set[f.AccountID] = true
		}
	}
	var accounts []string
	for a := range set {
		accounts = append(accounts, a)
	}
	sort.Strings(accounts)
	return accounts
}

const idNote = "The resource id has unsupported characters and is shown with ? in their place."

type candidate struct {
	f          finding.Finding
	e          mapping.Entry
	mapped     bool
	manualWarn bool
}

func groupKey(c candidate) string {
	return c.e.Group + "|" + render.NormalizeResourceID(c.f.ResourceID)
}

func run(w, errw io.Writer, o options) error {
	if o.prowler == "" && o.kubeBench == "" {
		return errors.New("at least one of --prowler or --kube-bench is required")
	}
	if !slices.Contains(prowler.Formats, o.inputFormat) {
		return fmt.Errorf("unknown --input-format %q: use one of %s", o.inputFormat, strings.Join(prowler.Formats, ", "))
	}
	if o.format != "text" && o.format != "sarif" && o.format != "markdown" {
		return fmt.Errorf("unknown --format %q: use text, sarif or markdown", o.format)
	}
	if o.kyvernoMode != "audit" && o.kyvernoMode != "deny" {
		return fmt.Errorf("unknown --kyverno-mode %q: use audit or deny", o.kyvernoMode)
	}
	skip := skipNamespaces(o.skipNS)
	if err := render.ValidateNamespaces(skip); err != nil {
		return fmt.Errorf("--skip-namespaces: %w", err)
	}
	if o.kyvernoMode == "deny" {
		if _, err := fmt.Fprintln(errw, "policies are generated in Deny mode: new pods that break them are refused"); err != nil {
			return err
		}
	}
	all, inputs, unsupported, err := loadFindings(o)
	if err != nil {
		return err
	}
	for _, u := range unsupported {
		if _, werr := fmt.Fprintf(errw, "provider %s is not supported yet\n", u.Provider); werr != nil {
			return werr
		}
	}
	records := len(all)
	findings, dups := dedupe(all)
	accounts := accountsOf(findings)
	if len(accounts) > 1 {
		return fmt.Errorf("the input has findings of %d AWS accounts (%s): the generated files do not say which account they belong to, so run the tool once per account with one report each",
			len(accounts), strings.Join(accounts, ", "))
	}
	rep := out.Report{Inputs: inputs, Accounts: accounts, KyvernoMode: o.kyvernoMode}
	rep.Stats.Records = records
	rep.Stats.Duplicates = dups

	var cands []candidate
	for _, f := range findings {
		item := out.Item{Scanner: f.Scanner, CheckID: f.CheckID, ResourceID: f.ResourceID, Status: f.Status, Region: f.Region, Account: f.AccountID}
		switch {
		case f.Suppressed:
			rep.Stats.Suppressed++
			rep.Suppressed = append(rep.Suppressed, item)
			continue
		case f.Status == "PASS":
			rep.Stats.Passed++
			continue
		case f.Status != "FAIL" && !f.IsManualWarn():
			if f.Manual || f.Status == "MANUAL" {
				rep.Stats.Manual++
				rep.Manual = append(rep.Manual, item)
			} else {
				rep.Stats.Other++
			}
			continue
		}
		e, ok, err := mapping.For(f)
		if err != nil {
			return err
		}
		if !ok && f.IsManualWarn() {
			rep.Stats.Manual++
			rep.Manual = append(rep.Manual, item)
			continue
		}
		if f.IsManualWarn() {
			rep.Stats.ManualWarn++
		} else {
			rep.Stats.Failed++
		}
		cands = append(cands, candidate{f: f, e: e, mapped: ok, manualWarn: f.IsManualWarn()})
	}

	best := map[string]candidate{}
	for _, c := range cands {
		if !c.mapped || c.e.Group == "" {
			continue
		}
		k := groupKey(c)
		if cur, ok := best[k]; !ok || c.e.Rank > cur.e.Rank {
			best[k] = c
		}
	}

	mode := render.ModeAudit
	if o.kyvernoMode == "deny" {
		mode = render.ModeDeny
	}
	set := render.NewSet()
	for _, c := range cands {
		f, e := c.f, c.e
		row := out.SummaryRow{
			Scanner: f.Scanner, CheckID: f.CheckID, Title: f.Title, Source: f.SourceFile, ResourceID: f.ResourceID,
			Severity: f.Severity, Region: f.Region, Account: f.AccountID,
		}
		if row.Title == "" {
			row.Title = f.Description
		}
		idErr := render.ValidateResourceID(f.ResourceID)
		if !c.mapped {
			row.Status = out.StatusNoMapping
			if idErr != nil {
				row.Note = idNote
			}
			rep.Rows = append(rep.Rows, row)
			continue
		}
		row.Articles = e.Articles
		row.Title = e.Title
		if e.Group != "" {
			if w := best[groupKey(c)]; w.e.Rank > e.Rank {
				row.Status = out.StatusSkipped
				row.Note = "Superseded by the stronger fix for the same resource: " + w.e.Title + ". Both would write conflicting Terraform resources."
				rep.Rows = append(rep.Rows, row)
				continue
			}
		}
		rf, err := render.RenderWith(e, f, render.Options{Mode: mode, SkipNamespaces: skip})
		if errors.Is(err, render.ErrInvalidResourceID) {
			row.Status = out.StatusSkipped
			row.Note = err.Error()
			rep.Rows = append(rep.Rows, row)
			continue
		}
		if err != nil {
			return err
		}
		set.Add(rf)
		for _, x := range rf {
			row.Files = append(row.Files, x.RelPath)
		}
		row.Status, row.Note = statusAndNote(e, len(rf) > 0, c.manualWarn)
		if idErr != nil {
			row.Note = strings.TrimSpace(row.Note + " " + idNote)
		}
		rep.Rows = append(rep.Rows, row)
	}
	files, err := set.Files()
	if err != nil {
		return err
	}
	if err := out.Write(o.outDir, o.force, files, rep, o.evidence); err != nil {
		return err
	}
	summary := fmt.Sprintf("failed findings: %d, files written: %d (nothing is applied), output: %s\n", len(rep.Rows), len(files), o.outDir)
	if o.format == "text" {
		_, err := io.WriteString(w, summary)
		return err
	}
	if o.format == "markdown" {
		if _, err := io.WriteString(errw, summary); err != nil {
			return err
		}
		_, err := w.Write(out.Markdown(rep))
		return err
	}
	data, err := out.SARIF(rep, o.outDir)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(errw, summary); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func statusAndNote(e mapping.Entry, generated, manualWarn bool) (string, string) {
	var parts []string
	if manualWarn {
		parts = append(parts, "kube-bench reports this control as manual (WARN).")
	}
	var status string
	switch {
	case !generated:
		status = out.StatusGuidanceOnly
		parts = append(parts, e.Guidance)
	case e.FollowUp != "":
		status = out.StatusFollowUp
		parts = append(parts, "Not applied. "+e.FollowUp)
	default:
		status = out.StatusCodeGenerated
		parts = append(parts, "Not applied. Apply it, then re-scan to confirm.")
	}
	if e.Caution != "" {
		parts = append(parts, "Caution: "+e.Caution)
	}
	if generated && e.Guidance != "" {
		parts = append(parts, e.Guidance)
	}
	return status, strings.TrimSpace(strings.Join(parts, " "))
}
