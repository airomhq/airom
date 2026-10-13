package app

import (
	"runtime"
	"strings"
	"testing"

	"github.com/airomhq/airom/internal/writer"
)

func validConfig() *Config {
	return &Config{
		Source:  SourceFS,
		Target:  ".",
		Outputs: []OutputSpec{{Format: FormatTable}},
	}
}

func TestApplyDefaults(t *testing.T) {
	c := &Config{Source: SourceFS, Target: "."}
	c.ApplyDefaults()

	if c.Parallel != runtime.GOMAXPROCS(0) {
		t.Errorf("Parallel = %d, want GOMAXPROCS", c.Parallel)
	}
	if c.IOBudget != 256<<20 {
		t.Errorf("IOBudget = %d, want 256MiB", c.IOBudget)
	}
	if c.MaxFileSize != 1<<20 {
		t.Errorf("MaxFileSize = %d, want 1MiB", c.MaxFileSize)
	}
	if c.CDXVersion != "1.6" {
		t.Errorf("CDXVersion = %q, want 1.6", c.CDXVersion)
	}
	if c.CacheDir == "" {
		t.Error("CacheDir empty after defaults")
	}
	if len(c.Outputs) != 1 || c.Outputs[0].Format != FormatTable {
		t.Errorf("Outputs = %v, want default table", c.Outputs)
	}
	if c.ExitCode != 0 {
		t.Errorf("ExitCode = %d, want 0 with no policy", c.ExitCode)
	}
}

func TestApplyDefaultsNeverTouchesExitCode(t *testing.T) {
	// The "default 1 when a policy is active" rule is resolved by the CLI
	// (resolvePolicy), NOT here: an explicit ExitCode 0 with an active
	// policy means "evaluate and report, but never fail" and must survive.
	c := validConfig()
	c.Policy = MatchAny()
	c.ApplyDefaults()
	if c.ExitCode != 0 {
		t.Errorf("ExitCode = %d, want 0 untouched (report-only is expressible)", c.ExitCode)
	}

	c2 := validConfig()
	c2.Policy = MatchAny()
	c2.ExitCode = 3
	c2.ApplyDefaults()
	if c2.ExitCode != 3 {
		t.Errorf("ExitCode = %d, want explicit 3 preserved", c2.ExitCode)
	}
}

func TestApplyDefaultsPreservesNegativesForValidate(t *testing.T) {
	c := validConfig()
	c.Parallel = -5
	c.ApplyDefaults()
	if c.Parallel != -5 {
		t.Errorf("Parallel = %d, want -5 preserved for Validate to reject", c.Parallel)
	}
	if err := c.Validate(); err == nil {
		t.Error("Validate: want error for negative parallel, got nil")
	}
}

func TestValidate(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string // substring; "" = valid
	}{
		{"valid", func(*Config) {}, ""},
		{"bad source", func(c *Config) { c.Source = "ftp" }, "unknown source"},
		{"no target", func(c *Config) { c.Target = "" }, "no scan target"},
		{"k8s no target ok", func(c *Config) { c.Source = SourceK8s; c.Target = "" }, ""},
		{"image input no target ok", func(c *Config) { c.Source = SourceImage; c.Target = ""; c.ImageInput = "x.tar" }, ""},
		{"image ref and input", func(c *Config) { c.Source = SourceImage; c.Target = "ubuntu"; c.ImageInput = "x.tar" }, "mutually exclusive"},
		{"neg parallel", func(c *Config) { c.Parallel = -1 }, "--parallel"},
		{"neg io budget", func(c *Config) { c.IOBudget = -1 }, "--io-budget"},
		{"neg confidence", func(c *Config) { c.MinConfidence = -0.1 }, "min-confidence"},
		{"confidence >1", func(c *Config) { c.MinConfidence = 1.1 }, "min-confidence"},
		{"bad cdx", func(c *Config) { c.CDXVersion = "2.0" }, "cdx-version"},
		{"bad format", func(c *Config) { c.Outputs = []OutputSpec{{Format: "xml"}} }, "unknown output format"},
		{"two stdout", func(c *Config) {
			c.Outputs = []OutputSpec{{Format: FormatTable}, {Format: FormatJSON}}
		}, "stdout"},
		{"two with paths ok", func(c *Config) {
			c.Outputs = []OutputSpec{{Format: FormatTable}, {Format: FormatJSON, Path: "a.json"}}
		}, ""},
		{"bad exit code", func(c *Config) { c.ExitCode = 300 }, "exit-code"},
		{"cve on ok", func(c *Config) { c.CVE = true }, ""},
		// --offline no longer conflicts with the (now-default) overlay; it just
		// disables it. ApplyDefaults forces CVE off, so this is valid.
		{"offline disables cve, not an error", func(c *Config) { c.CVE = true; c.Offline = true }, ""},
		{"fail-on cve with the overlay disabled", func(c *Config) {
			p, _ := ParsePolicy("cve:high")
			c.Policy, c.CVE = p, false
		}, "overlay is disabled"},
		{"fail-on cve while offline", func(c *Config) {
			p, _ := ParsePolicy("cve")
			c.Policy, c.CVE, c.Offline = p, true, true // ApplyDefaults forces CVE off
		}, "overlay is disabled"},
		{"fail-on cve with cve on ok", func(c *Config) {
			p, _ := ParsePolicy("cve:high")
			c.Policy, c.CVE = p, true
		}, ""},
		{"fail-on eol ok by default", func(c *Config) {
			p, _ := ParsePolicy("eol:retired")
			c.Policy = p
		}, ""},
		{"fail-on eol with --no-eol", func(c *Config) {
			p, _ := ParsePolicy("eol:before:2027-01-01")
			c.Policy, c.NoEOL = p, true
		}, "lifecycle overlay is disabled"},
		// EOL needs no network, so --offline must NOT disable the gate.
		{"fail-on eol while offline ok", func(c *Config) {
			p, _ := ParsePolicy("eol")
			c.Policy, c.Offline = p, true
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.mutate(c)
			c.ApplyDefaults()
			err := c.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseFormat(t *testing.T) {
	for _, ok := range []string{"table", "JSON", " cyclonedx ", "sarif", "yaml", "vex", "spdx"} {
		if _, err := ParseFormat(ok); err != nil {
			t.Errorf("ParseFormat(%q) unexpected error: %v", ok, err)
		}
	}
	if _, err := ParseFormat("parquet"); err == nil {
		t.Error("ParseFormat(parquet): want an error for an unknown format, got nil")
	}
}

// TestEveryFormatHasAWriter enforces the sync that config.go's OutputFormat
// comment asserts but nothing previously checked: the CLI-facing enum and the
// writer registry are two lists that have to agree. A format accepted by
// ParseFormat with no registered writer fails at emit time, after the whole
// scan has run — the most expensive moment to discover a typo.
func TestEveryFormatHasAWriter(t *testing.T) {
	for _, name := range Formats() {
		f, err := ParseFormat(name)
		if err != nil {
			t.Fatalf("Formats() lists %q but ParseFormat rejects it: %v", name, err)
		}
		registryName, ok := formatNames[f]
		if !ok {
			t.Errorf("format %q has no entry in formatNames", name)
			continue
		}
		if _, err := writer.New(registryName, writer.Options{}); err != nil {
			t.Errorf("format %q maps to writer %q, which is not registered: %v", name, registryName, err)
		}
	}
}

// TestOutputExtensionWarning: `-o compliance=report.json` wrote Markdown into a
// .json and said nothing, so a pipeline that json.load()s the file failed far
// from the cause. The check is general rather than compliance-specific —
// `-o table=out.json` is the same mistake — and it warns rather than errors,
// because the combination is legal and someone may mean it.
func TestOutputExtensionWarning(t *testing.T) {
	for _, tc := range []struct {
		format OutputFormat
		path   string
		warn   bool
		note   string
	}{
		{FormatCompliance, "report.json", true, "the reported bug: Markdown in a .json"},
		{FormatTable, "out.json", true, "same mistake, different format"},
		{FormatJSON, "report.md", true, "JSON in a .md"},
		{FormatYAML, "out.json", true, "YAML in a .json"},

		{FormatCycloneDX, "bom.json", false, "CycloneDX is JSON"},
		{FormatSPDX, "bom.spdx.json", false, "SPDX is JSON"},
		{FormatVEX, "vex.json", false, "OpenVEX is JSON"},
		{FormatSARIF, "scan.sarif", false, "exact match"},
		{FormatSARIF, "scan.json", false, "SARIF is JSON: imprecise, not wrong"},
		{FormatYAML, "out.yml", false, ".yml is YAML too"},
		{FormatCompliance, "report.md", false, "exact match"},
		{FormatTable, "out.txt", false, "exact match"},
		{FormatJSON, "out.dat", false, "an unknown extension says nothing"},
		{FormatJSON, "noextension", false, "no extension says nothing"},
		{FormatJSON, "", false, "stdout has no path to contradict"},
	} {
		got := OutputExtensionWarning(OutputSpec{Format: tc.format, Path: tc.path})
		if (got != "") != tc.warn {
			t.Errorf("-o %s=%s: warned=%v, want %v (%s)\n  %s",
				tc.format, tc.path, got != "", tc.warn, tc.note, got)
		}
	}
}

// TestOutputExtensionWarningNamesTheWayOut: a warning that only says something
// is wrong costs the reader a doc lookup. The compliance case has an answer —
// the mapping is already in native JSON — so it says so.
func TestOutputExtensionWarningNamesTheWayOut(t *testing.T) {
	got := OutputExtensionWarning(OutputSpec{Format: FormatCompliance, Path: "r.json"})
	if !strings.Contains(got, "-o json") {
		t.Errorf("compliance/.json warning does not point at the JSON that carries the mapping: %q", got)
	}
}
