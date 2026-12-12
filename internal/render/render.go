package render

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"text/template"

	"github.com/sv222/k8s-remediate-nis2/internal/finding"
	"github.com/sv222/k8s-remediate-nis2/mapping"
)

const (
	maxResourceIDLen = 256
	maxNameLen       = 64
	placeholderName  = "RESOURCE_IDENTIFIER"
	versionsTemplate = "terraform/versions.tf"
)

var (
	ErrInvalidResourceID = errors.New("invalid resource id")

	resourceIDRe = regexp.MustCompile(`^[A-Za-z0-9._:/@+=,-]+$`)
	displayRe    = regexp.MustCompile(`[^A-Za-z0-9._:/@+=,-]`)
	sanitizeRe   = regexp.MustCompile(`[^A-Za-z0-9_-]`)
	regionRe     = regexp.MustCompile(`^[a-z]{2}(-[a-z0-9]+)+$`)
)

type Mode string

const (
	ModeAudit Mode = "audit"
	ModeDeny  Mode = "deny"
)

const (
	auditActionsLine = "validationActions: [Audit]"
	denyActionsLine  = "validationActions: [Deny]"
	auditCommentLine = "Starts in Audit mode. Review the policy reports, then change validationActions to Deny."
	denyCommentLine  = "Starts in Deny mode. New pods that break the policy are refused."
	skipListPrefix   = "in ["
	maxHeaderNames   = 20
	maxNamespaceLen  = 63
)

var DefaultSkipNamespaces = []string{"kube-system", "kube-public", "kube-node-lease", "kyverno"}

var (
	namespaceRe  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	defaultSkipE = skipListPrefix + quoteList(DefaultSkipNamespaces) + "]"
)

type Options struct {
	Mode           Mode
	SkipNamespaces []string
}

func quoteList(items []string) string {
	q := make([]string, len(items))
	for i, it := range items {
		q[i] = "'" + it + "'"
	}
	return strings.Join(q, ", ")
}

func ValidateNamespaces(names []string) error {
	for _, n := range names {
		if len(n) > maxNamespaceLen || !namespaceRe.MatchString(n) {
			return fmt.Errorf("invalid namespace name %q: use lower-case letters, digits and -, at most %d characters", n, maxNamespaceLen)
		}
	}
	return nil
}

type RenderedFile struct {
	RelPath string
	Content string
	tpl     string
	data    any
	opts    Options
}

type resourceData struct {
	Title               string
	Articles            []string
	ResourceID          string
	SanitizedResourceID string
	Region              string
	titles              []string
}

func ValidateResourceID(id string) error {
	if id == "" {
		return nil
	}
	if len(id) > maxResourceIDLen {
		return fmt.Errorf("%w: longer than %d characters", ErrInvalidResourceID, maxResourceIDLen)
	}
	if strings.Contains(id, "0.0.0.0/0") || strings.Contains(id, "::/0") {
		return fmt.Errorf("%w: it contains an internet-wide CIDR", ErrInvalidResourceID)
	}
	if !resourceIDRe.MatchString(id) {
		return fmt.Errorf("%w: it contains characters outside [A-Za-z0-9._:/@+=,-]", ErrInvalidResourceID)
	}
	return nil
}

func NormalizeResourceID(id string) string {
	if !strings.HasPrefix(id, "arn:") {
		return id
	}
	parts := strings.SplitN(id, ":", 6)
	if len(parts) != 6 {
		return id
	}
	switch parts[2] {
	case "s3":
		bucket, _, _ := strings.Cut(parts[5], "/")
		return bucket
	case "ec2":
		if sg, ok := strings.CutPrefix(parts[5], "security-group/"); ok {
			return sg
		}
	}
	return id
}

func SanitizeResourceID(id string) string {
	if id == "" {
		sum := sha256.Sum256(nil)
		return "unknown_" + hex.EncodeToString(sum[:])[:8]
	}
	s := strings.ToLower(sanitizeRe.ReplaceAllString(id, "_"))
	if len(s) > maxNameLen {
		s = s[:maxNameLen]
	}
	if s != id {
		sum := sha256.Sum256([]byte(id))
		s += "_" + hex.EncodeToString(sum[:])[:8]
	}
	return s
}

func ResourcePath(tpl, resourceID string) string {
	dir, file := path.Split(tpl)
	ext := path.Ext(file)
	base := strings.TrimSuffix(file, ext)
	return dir + base + "__" + SanitizeResourceID(resourceID) + ext
}

func Render(e mapping.Entry, f finding.Finding) ([]RenderedFile, error) {
	return RenderMode(e, f, ModeAudit)
}

func RenderMode(e mapping.Entry, f finding.Finding, mode Mode) ([]RenderedFile, error) {
	return RenderWith(e, f, Options{Mode: mode, SkipNamespaces: DefaultSkipNamespaces})
}

func RenderWith(e mapping.Entry, f finding.Finding, opts Options) ([]RenderedFile, error) {
	if opts.Mode == "" {
		opts.Mode = ModeAudit
	}
	if err := ValidateNamespaces(opts.SkipNamespaces); err != nil {
		return nil, err
	}
	var out []RenderedFile
	if len(e.Templates) > 0 {
		if err := ValidateResourceID(f.ResourceID); err != nil {
			return nil, err
		}
		id := NormalizeResourceID(f.ResourceID)
		data := resourceData{
			Title:      e.Title,
			Articles:   e.Articles,
			ResourceID: orPlaceholder(id),
			titles:     []string{e.Title},
		}
		if e.Regional || e.RequiresRegion {
			if !regionRe.MatchString(f.Region) {
				return nil, fmt.Errorf("%w: the region is missing or malformed", ErrInvalidResourceID)
			}
			data.Region = f.Region
			if e.Regional {
				id = id + "_" + f.Region
			}
		}
		data.SanitizedResourceID = SanitizeResourceID(id)
		for _, rel := range e.Templates {
			content, err := execute(rel, data, opts)
			if err != nil {
				return nil, err
			}
			out = append(out, RenderedFile{RelPath: ResourcePath(rel, id), Content: content, tpl: rel, data: data, opts: opts})
		}
	}
	for _, rel := range e.SharedTemplates {
		sd := sharedDataFor(e, f)
		content, err := execute(rel, sd, opts)
		if err != nil {
			return nil, err
		}
		out = append(out, RenderedFile{RelPath: rel, Content: content, tpl: rel, data: sd, opts: opts})
	}
	return out, nil
}

// sharedData carries data for shared templates, which are written once for all
// findings of an entry. Kubernetes policies list the affected resources in the
// file header; other shared templates stay empty.
type sharedData struct {
	Resources []string
}

func sharedDataFor(e mapping.Entry, f finding.Finding) sharedData {
	if e.Scanner != "prowler" || e.EffectiveProvider() != "kubernetes" || f.ResourceID == "" {
		return sharedData{}
	}
	return sharedData{Resources: []string{displayResourceID(f.ResourceID)}}
}

// displayResourceID turns namespace/kind/name into the namespace/name form
// used in file headers. Every character outside the strict resource id set
// becomes a question mark, so a crafted id cannot break the comment line or
// the YAML around it. Cluster level ids are shown as they are.
func displayResourceID(id string) string {
	parts := strings.SplitN(id, "/", 3)
	d := id
	if len(parts) == 3 {
		d = parts[0] + "/" + parts[2]
	}
	d = displayRe.ReplaceAllString(d, "?")
	if len(d) > maxResourceIDLen {
		d = d[:maxResourceIDLen]
	}
	return d
}

func execute(rel string, data any, opts Options) (string, error) {
	raw, err := mapping.TemplatesFS.ReadFile("templates/" + rel)
	if err != nil {
		return "", err
	}
	tpl, err := template.New(path.Base(rel)).Option("missingkey=error").Parse(string(raw))
	if err != nil {
		return "", fmt.Errorf("template %s: %w", rel, err)
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("template %s: %w", rel, err)
	}
	content := buf.String()
	if sd, ok := data.(sharedData); ok && len(sd.Resources) > 0 {
		content = injectHeaderLine(content, "# Generated for: "+headerNames(sd.Resources))
	}
	if strings.HasPrefix(rel, "kyverno/") {
		if opts.Mode == ModeDeny {
			content = strings.ReplaceAll(content, auditActionsLine, denyActionsLine)
			content = strings.ReplaceAll(content, auditCommentLine, denyCommentLine)
		}
		if opts.SkipNamespaces != nil {
			content = strings.ReplaceAll(content, defaultSkipE, skipListPrefix+quoteList(opts.SkipNamespaces)+"]")
		}
	}
	return content, nil
}

func headerNames(names []string) string {
	if len(names) <= maxHeaderNames {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s, and %d more (see mapping.md)", strings.Join(names[:maxHeaderNames], ", "), len(names)-maxHeaderNames)
}

// injectHeaderLine adds one header comment line after the comment block at the
// top of the file, before the first line that is not a comment. The templates
// stay plain YAML, so tools can read them without the renderer.
func injectHeaderLine(content, line string) string {
	lines := strings.Split(content, "\n")
	at := 0
	for i, l := range lines {
		if !strings.HasPrefix(l, "#") {
			at = i
			break
		}
	}
	out := make([]string, 0, len(lines)+1)
	out = append(out, lines[:at]...)
	out = append(out, line)
	out = append(out, lines[at:]...)
	return strings.Join(out, "\n")
}

func orPlaceholder(id string) string {
	if strings.TrimSpace(id) == "" {
		return "<" + placeholderName + ">"
	}
	return id
}

type Set struct {
	files map[string]*RenderedFile
	dirty map[string]bool
}

func NewSet() *Set {
	return &Set{files: map[string]*RenderedFile{}, dirty: map[string]bool{}}
}

func (s *Set) Add(files []RenderedFile) {
	for _, f := range files {
		cur, exists := s.files[f.RelPath]
		if !exists {
			c := f
			s.files[f.RelPath] = &c
			continue
		}
		a, okA := cur.data.(resourceData)
		b, okB := f.data.(resourceData)
		if !okA || !okB {
			aS, okAS := cur.data.(sharedData)
			bS, okBS := f.data.(sharedData)
			if !okAS || !okBS {
				continue
			}
			mergedS := false
			for _, r := range bS.Resources {
				if !contains(aS.Resources, r) {
					aS.Resources = append(aS.Resources, r)
					mergedS = true
				}
			}
			if mergedS {
				cur.data = aS
				s.dirty[f.RelPath] = true
			}
			continue
		}
		merged := false
		for _, t := range b.titles {
			if !contains(a.titles, t) {
				a.titles = append(a.titles, t)
				merged = true
			}
		}
		for _, art := range b.Articles {
			if !contains(a.Articles, art) {
				a.Articles = append(append([]string(nil), a.Articles...), art)
				merged = true
			}
		}
		if merged {
			a.Title = strings.Join(a.titles, "; ")
			cur.data = a
			s.dirty[f.RelPath] = true
		}
	}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Set) Files() ([]RenderedFile, error) {
	out := make([]RenderedFile, 0, len(s.files)+1)
	hasTerraform := false
	for rel, f := range s.files {
		if s.dirty[rel] {
			if sd, ok := f.data.(sharedData); ok {
				sort.Strings(sd.Resources)
				f.data = sd
			}
			content, err := execute(f.tpl, f.data, f.opts)
			if err != nil {
				return nil, err
			}
			f.Content = content
			s.dirty[rel] = false
		}
		if strings.HasPrefix(rel, "terraform/") && rel != versionsTemplate {
			hasTerraform = true
		}
		out = append(out, *f)
	}
	if hasTerraform {
		if _, exists := s.files[versionsTemplate]; !exists {
			content, err := execute(versionsTemplate, struct{}{}, Options{Mode: ModeAudit})
			if err != nil {
				return nil, err
			}
			out = append(out, RenderedFile{RelPath: versionsTemplate, Content: content, tpl: versionsTemplate, data: struct{}{}, opts: Options{Mode: ModeAudit}})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RelPath < out[j].RelPath })
	return out, nil
}
