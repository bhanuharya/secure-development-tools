package reachability

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bhanuharya/secure-development-tools/internal/finding"
)

func mustWriteReachFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func depFindingWithRule(ruleID, pkg, target string) *finding.Finding {
	return &finding.Finding{
		Category: finding.CatDepVuln,
		Rule:     finding.Rule{ID: ruleID},
		Artifact: &finding.Artifact{Package: pkg, Target: target},
	}
}

func TestYarnLockReachabilityGraph(t *testing.T) {
	dir := t.TempDir()
	mustWriteReachFile(t, filepath.Join(dir, "index.js"), `import express from 'express';
export const app = express();
`)
	mustWriteReachFile(t, filepath.Join(dir, "package.json"), `{
  "dependencies": {"express": "^4.18.0", "unused-tool": "^1.0.0"}
}`)
	mustWriteReachFile(t, filepath.Join(dir, "yarn.lock"), `# yarn lockfile v1
express@^4.18.0:
  version "4.18.2"
  dependencies:
    qs "6.11.0"

qs@6.11.0:
  version "6.11.0"

unused-tool@^1.0.0:
  version "1.0.0"
  dependencies:
    deep-unused "^2.0.0"

deep-unused@^2.0.0:
  version "2.0.1"
`)

	qs := depFindingWithRule("CVE-2026-1", "qs", "yarn.lock")
	unused := depFindingWithRule("CVE-2026-2", "deep-unused", "yarn.lock")
	Annotate(dir, []*finding.Finding{qs, unused})

	if qs.Reachability.State != Reachable || !strings.Contains(qs.Reachability.Reason, "express") {
		t.Errorf("qs = %+v, want reachable via express", qs.Reachability)
	}
	if unused.Reachability.State != Unreachable || !strings.Contains(unused.Reachability.Reason, "unused-tool") {
		t.Errorf("deep-unused = %+v, want unreachable via unused-tool", unused.Reachability)
	}
}

func TestPnpmLockReachabilityGraph(t *testing.T) {
	dir := t.TempDir()
	mustWriteReachFile(t, filepath.Join(dir, "src", "server.ts"), `import axios from 'axios';
export const client = axios.create();
`)
	mustWriteReachFile(t, filepath.Join(dir, "package.json"), `{"dependencies": {"axios": "^1.6.0", "orphan-cli": "^1.0.0"}}`)
	mustWriteReachFile(t, filepath.Join(dir, "pnpm-lock.yaml"), `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      axios:
        specifier: ^1.6.0
        version: 1.6.8
      orphan-cli:
        specifier: ^1.0.0
        version: 1.0.0

snapshots:
  axios@1.6.8:
    dependencies:
      follow-redirects: 1.15.6
  follow-redirects@1.15.6: {}
  orphan-cli@1.0.0:
    dependencies:
      minimist: 1.2.8
  minimist@1.2.8: {}
`)

	follow := depFindingWithRule("CVE-2026-3", "follow-redirects", "pnpm-lock.yaml")
	mini := depFindingWithRule("CVE-2026-4", "minimist", "pnpm-lock.yaml")
	Annotate(dir, []*finding.Finding{follow, mini})

	if follow.Reachability.State != Reachable || !strings.Contains(follow.Reachability.Reason, "axios") {
		t.Errorf("follow-redirects = %+v, want reachable via axios", follow.Reachability)
	}
	if mini.Reachability.State != Unreachable || !strings.Contains(mini.Reachability.Reason, "orphan-cli") {
		t.Errorf("minimist = %+v, want unreachable via orphan-cli", mini.Reachability)
	}
}

func TestPoetryLockReachabilityGraph(t *testing.T) {
	dir := t.TempDir()
	mustWriteReachFile(t, filepath.Join(dir, "app.py"), `import requests
def fetch():
    return requests.get("https://example.com")
`)
	mustWriteReachFile(t, filepath.Join(dir, "pyproject.toml"), `[tool.poetry.dependencies]
python = "^3.12"
requests = "^2.31.0"
click = "^8.1.0"
pycustom-weird = "^1.0.0"
`)
	mustWriteReachFile(t, filepath.Join(dir, "poetry.lock"), `[[package]]
name = "requests"
version = "2.31.0"

[package.dependencies]
urllib3 = ">=1.21.1,<3"

[[package]]
name = "urllib3"
version = "2.2.1"

[[package]]
name = "click"
version = "8.1.7"

[package.dependencies]
colorama = ">=0.4"

[[package]]
name = "colorama"
version = "0.4.6"

[[package]]
name = "pycustom-weird"
version = "1.0.0"

[package.dependencies]
inner-dep = ">=1.0"

[[package]]
name = "inner-dep"
version = "1.0.0"
`)

	urllib3 := depFindingWithRule("CVE-2026-10", "urllib3", "poetry.lock")
	colorama := depFindingWithRule("CVE-2026-11", "colorama", "poetry.lock")
	inner := depFindingWithRule("CVE-2026-12", "inner-dep", "poetry.lock")
	Annotate(dir, []*finding.Finding{urllib3, colorama, inner})

	if urllib3.Reachability.State != Reachable || !strings.Contains(urllib3.Reachability.Reason, "requests") {
		t.Errorf("urllib3 = %+v, want reachable via requests", urllib3.Reachability)
	}
	if colorama.Reachability.State != Unreachable || !strings.Contains(colorama.Reachability.Reason, "click") {
		t.Errorf("colorama = %+v, want unreachable via click", colorama.Reachability)
	}
	// inner-dep is pulled by unmapped alias-prone pycustom-weird -> must fail safe to unknown.
	if inner.Reachability.State != Unknown {
		t.Errorf("inner-dep = %+v, want unknown (alias-prone direct parent)", inner.Reachability)
	}
}

func TestOfflineGovulncheckCallGraphReachability(t *testing.T) {
	dir := t.TempDir()
	dbDir := t.TempDir()
	mustWriteReachFile(t, filepath.Join(dir, "go.mod"), `module example.com/app
go 1.24
require (
	golang.org/x/net v0.20.0 // indirect
	golang.org/x/text v0.14.0
)
`)
	mustWriteReachFile(t, filepath.Join(dir, "main.go"), `package main
import _ "golang.org/x/text/language"
func main() {}
`)

	// Fake govulncheck emitting symbol-level called finding (CVE-2026-9001) and
	// package-only imported finding (CVE-2026-9002).
	fakeBin := filepath.Join(t.TempDir(), "govulncheck")
	script := `#!/bin/sh
cat <<'EOF'
{"config":{"protocol_version":"v1.0.0"}}
{"osv":{"id":"GO-2026-0001","aliases":["CVE-2026-9001"]}}
{"osv":{"id":"GO-2026-0002","aliases":["CVE-2026-9002"]}}
{"finding":{"osv":"GO-2026-0001","trace":[{"module":"golang.org/x/net","package":"golang.org/x/net/http2","function":"Framer.ReadFrame"},{"module":"example.com/app","package":"example.com/app","function":"main"}]}}
{"finding":{"osv":"GO-2026-0002","trace":[{"module":"golang.org/x/text","package":"golang.org/x/text/language"}]}}
EOF
`
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. With local SDT_GOVULNCHECK_DB: indirect module gets symbol-level reachable,
	//    imported-but-uncalled symbol gets unreachable.
	t.Setenv("SDT_GOVULNCHECK_BIN", fakeBin)
	t.Setenv("SDT_GOVULNCHECK_DB", dbDir)
	calledF := depFindingWithRule("CVE-2026-9001", "golang.org/x/net", "go.mod")
	uncalledF := depFindingWithRule("CVE-2026-9002", "golang.org/x/text", "go.mod")
	Annotate(dir, []*finding.Finding{calledF, uncalledF})

	if calledF.Reachability.State != Reachable || !strings.Contains(calledF.Reachability.Evidence, "Framer.ReadFrame") {
		t.Errorf("called indirect CVE = %+v, want reachable with call-stack evidence", calledF.Reachability)
	}
	if uncalledF.Reachability.State != Unreachable || !strings.Contains(uncalledF.Reachability.Reason, "vulnerable symbol is never called") {
		t.Errorf("uncalled imported CVE = %+v, want unreachable (symbol not called)", uncalledF.Reachability)
	}

	// 2. Remote https:// DB must be rejected (offline-only contract) -> falls back to import check.
	t.Setenv("SDT_GOVULNCHECK_DB", "https://vuln.go.dev")
	fallbackIndirect := depFindingWithRule("CVE-2026-9001", "golang.org/x/net", "go.mod")
	fallbackDirect := depFindingWithRule("CVE-2026-9002", "golang.org/x/text", "go.mod")
	Annotate(dir, []*finding.Finding{fallbackIndirect, fallbackDirect})
	if fallbackIndirect.Reachability.State != Unknown {
		t.Errorf("remote DB must not invoke govulncheck; indirect = %+v, want unknown", fallbackIndirect.Reachability)
	}
	if fallbackDirect.Reachability.State != Reachable {
		t.Errorf("direct import fallback = %+v, want reachable", fallbackDirect.Reachability)
	}
}
