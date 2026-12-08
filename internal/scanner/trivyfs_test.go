package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bhanuharya/secure-development-tools/internal/config"
)

// Dependency findings must reach the canonical report in full: development
// dependencies and unfixed advisories are visible at scan time and are only
// ever hidden by an explicit report filter, so the plan states both values.
func TestTrivyFSPlanKeepsDevAndUnfixedDepsVisible(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "trivy")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SDT_TRIVY_BIN", bin)
	task, err := (&TrivyFSAdapter{}).Plan(testCtx(), config.Defaults(), "/repo")
	if err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	joined := strings.Join(task.Args, " ")
	for _, flag := range []string{"--include-dev-deps=true", "--ignore-unfixed=false", "--list-all-pkgs"} {
		if !strings.Contains(joined, flag) {
			t.Fatalf("%s missing from trivy-fs plan: %v", flag, task.Args)
		}
	}
	for _, arg := range task.Args {
		if arg == "--ignore-unfixed" || arg == "--include-dev-deps=false" {
			t.Fatalf("trivy-fs plan must not hide findings at scan time, found %q: %v", arg, task.Args)
		}
	}
}

func TestTrivyFSParsePreservesCVSSDevAndRelationship(t *testing.T) {
	raw := []byte(`{
		"SchemaVersion": 2,
		"Results": [{
			"Target": "package-lock.json",
			"Packages": [
				{"ID": "jest@29.0.0", "Name": "jest", "Version": "29.0.0", "Dev": true, "Relationship": "direct"},
				{"ID": "axios@1.6.0", "Name": "axios", "Version": "1.6.0", "Dev": true, "Relationship": "indirect"},
				{"ID": "axios@1.6.0", "Name": "axios", "Version": "1.6.0", "Dev": false, "Relationship": "direct"}
			],
			"Vulnerabilities": [
				{
					"VulnerabilityID": "CVE-2026-1001",
					"PkgID": "jest@29.0.0",
					"PkgName": "jest",
					"InstalledVersion": "29.0.0",
					"FixedVersion": "29.7.0",
					"Status": "fixed",
					"Severity": "HIGH",
					"SeveritySource": "nvd",
					"Description": "Dev test runner issue",
					"CVSS": {
						"nvd": {"V3Score": 7.5, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"},
						"ghsa": {"V3Score": 8.1, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L"}
					}
				},
				{
					"VulnerabilityID": "CVE-2026-1002",
					"PkgID": "axios@1.6.0",
					"PkgName": "axios",
					"InstalledVersion": "1.6.0",
					"FixedVersion": "1.7.0",
					"Status": "fixed",
					"Severity": "CRITICAL",
					"Description": "Prod HTTP client issue",
					"CVSS": {
						"ghsa": {"V3Score": 9.1, "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}
					}
				}
			]
		}]
	}`)
	parsed := (&TrivyFSAdapter{}).Parse("0.73.0", "/repo", raw, "", 0)
	if parsed.Health != HealthCompleted || len(parsed.Findings) != 2 {
		t.Fatalf("unexpected parse result: health=%s findings=%d", parsed.Health, len(parsed.Findings))
	}
	devF := parsed.Findings[0]
	if devF.Metadata["devDependency"] != true {
		t.Errorf("jest devDependency = %v, want true", devF.Metadata["devDependency"])
	}
	if devF.Metadata["dependencyRelationship"] != "direct" {
		t.Errorf("jest relationship = %v, want direct", devF.Metadata["dependencyRelationship"])
	}
	if devF.Metadata["cvssScore"] != 7.5 || devF.Metadata["cvssSource"] != "nvd" {
		t.Errorf("jest cvss = (%v, %v), want (7.5, nvd)", devF.Metadata["cvssScore"], devF.Metadata["cvssSource"])
	}
	if devF.Metadata["vulnStatus"] != "fixed" {
		t.Errorf("jest vulnStatus = %v, want fixed", devF.Metadata["vulnStatus"])
	}
	// axios appeared as both dev+indirect and prod+direct -> conservative merge keeps prod+direct.
	prodF := parsed.Findings[1]
	if _, isDev := prodF.Metadata["devDependency"]; isDev {
		t.Errorf("axios must not be marked devDependency when a prod entry exists: %+v", prodF.Metadata)
	}
	if prodF.Metadata["dependencyRelationship"] != "direct" {
		t.Errorf("axios relationship = %v, want direct", prodF.Metadata["dependencyRelationship"])
	}
	if prodF.Metadata["cvssScore"] != 9.1 || prodF.Metadata["cvssSource"] != "ghsa" {
		t.Errorf("axios cvss = (%v, %v), want (9.1, ghsa)", prodF.Metadata["cvssScore"], prodF.Metadata["cvssSource"])
	}
}

func TestTrivyFSPlanHonorsIgnoreFile(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "trivy")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SDT_TRIVY_BIN", bin)
	t.Setenv("SDT_TRIVY_IGNOREFILE", "/srv/trivy-ignore")
	task, err := (&TrivyFSAdapter{}).Plan(testCtx(), config.Defaults(), "/repo")
	if err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	joined := strings.Join(task.Args, " ")
	if !strings.Contains(joined, "--ignorefile /srv/trivy-ignore") {
		t.Fatalf("--ignorefile missing from trivy-fs plan: %v", task.Args)
	}
	if !strings.HasSuffix(joined, "/repo") {
		t.Fatalf("scan root must stay last, got: %v", task.Args)
	}
}
