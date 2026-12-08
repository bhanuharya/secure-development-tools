package reachability

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bhanuharya/secure-development-tools/internal/finding"
)

// govulncheckTimeout bounds one offline govulncheck invocation per Go module.
const govulncheckTimeout = 2 * time.Minute

type goVulnResult struct {
	// ok is true only when govulncheck ran cleanly against a local DB and
	// produced a valid JSON stream for the module. On any failure, ok is false
	// so reachability falls back safely to import-based analysis.
	ok bool
	// called maps normalized CVE/GO vulnerability ID -> shortest call-stack evidence
	// when govulncheck proves the vulnerable symbol is actually called.
	called map[string]string
	// imported maps normalized CVE/GO ID -> package evidence when the vulnerable
	// package is imported, but the vulnerable symbol itself is NOT called.
	imported map[string]string
	// knownVulns records every CVE/GO ID present in the local vuln DB's osv
	// findings emitted for this module (module-level, package-level, or symbol-level).
	knownVulns map[string]bool
}

// runOfflineGovulncheck runs govulncheck strictly offline against a local
// vulnerability database configured via SDT_GOVULNCHECK_DB (directory path or
// file:// URL). Never makes outbound network calls: returns ok=false when
// SDT_GOVULNCHECK_DB is unset or govulncheck is unavailable.
func runOfflineGovulncheck(modDir string) *goVulnResult {
	dbRaw := strings.TrimSpace(os.Getenv("SDT_GOVULNCHECK_DB"))
	if dbRaw == "" {
		return &goVulnResult{}
	}
	var dbFlag string
	if strings.HasPrefix(dbRaw, "file://") {
		dbFlag = dbRaw
	} else {
		// Reject remote URLs (http://, https://) to enforce the offline-only contract.
		if strings.Contains(dbRaw, "://") {
			return &goVulnResult{}
		}
		absDB, err := filepath.Abs(dbRaw)
		if err != nil {
			return &goVulnResult{}
		}
		if info, err := os.Stat(absDB); err != nil || !info.IsDir() {
			return &goVulnResult{}
		}
		dbFlag = "file://" + filepath.ToSlash(absDB)
	}

	bin := strings.TrimSpace(os.Getenv("SDT_GOVULNCHECK_BIN"))
	if bin == "" {
		var err error
		bin, err = exec.LookPath("govulncheck")
		if err != nil {
			return &goVulnResult{}
		}
	} else if _, err := os.Stat(bin); err != nil {
		return &goVulnResult{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), govulncheckTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-mode=source", "-json", "-db", dbFlag, "./...")
	cmd.Dir = modDir
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		// govulncheck -json exits 0 even when vulnerabilities are found; a
		// non-zero exit indicates a build/load/DB error, so fail safe.
		return &goVulnResult{}
	}
	return parseGovulncheckJSON(stdout.Bytes())
}

// parseGovulncheckJSON decodes the concatenated JSON stream emitted by
// `govulncheck -mode=source -json`.
func parseGovulncheckJSON(raw []byte) *goVulnResult {
	res := &goVulnResult{
		called:     map[string]string{},
		imported:   map[string]string{},
		knownVulns: map[string]bool{},
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return res
	}
	aliases := map[string][]string{} // OSV GO-id -> normalized IDs (GO-id + CVE/GHSA aliases)
	type traceFrame struct {
		Module   string `json:"module"`
		Package  string `json:"package"`
		Function string `json:"function"`
		Position *struct {
			Filename string `json:"filename"`
			Line     int    `json:"line"`
		} `json:"position"`
	}
	type msg struct {
		Config *struct{} `json:"config"`
		OSV    *struct {
			ID      string   `json:"id"`
			Aliases []string `json:"aliases"`
		} `json:"osv"`
		Finding *struct {
			OSV   string       `json:"osv"`
			Trace []traceFrame `json:"trace"`
		} `json:"finding"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	decodedAny := false
	for {
		var m msg
		err := dec.Decode(&m)
		if err == io.EOF {
			break
		}
		if err != nil {
			return &goVulnResult{} // malformed JSON -> fail safe
		}
		decodedAny = true
		if m.OSV != nil && m.OSV.ID != "" {
			id := strings.ToUpper(strings.TrimSpace(m.OSV.ID))
			ids := []string{id}
			for _, a := range m.OSV.Aliases {
				if norm := strings.ToUpper(strings.TrimSpace(a)); norm != "" {
					ids = append(ids, norm)
				}
			}
			aliases[id] = ids
		}
		if m.Finding != nil && m.Finding.OSV != "" {
			osvID := strings.ToUpper(strings.TrimSpace(m.Finding.OSV))
			ids := aliases[osvID]
			if len(ids) == 0 {
				ids = []string{osvID}
			}
			hasSymbol := false
			hasPackage := false
			var evParts []string
			for _, frame := range m.Finding.Trace {
				if frame.Function != "" {
					hasSymbol = true
					sym := frame.Function
					if frame.Package != "" {
						sym = frame.Package + "." + sym
					}
					evParts = append(evParts, sym)
				} else if frame.Package != "" {
					hasPackage = true
					if len(evParts) == 0 {
						evParts = append(evParts, frame.Package)
					}
				}
			}
			ev := strings.Join(evParts, " <- ")
			for _, id := range ids {
				res.knownVulns[id] = true
				if hasSymbol {
					if _, exists := res.called[id]; !exists {
						res.called[id] = ev
					}
				} else if hasPackage {
					if _, exists := res.imported[id]; !exists {
						res.imported[id] = ev
					}
				}
			}
		}
	}
	res.ok = decodedAny
	return res
}

// resolveGoWithGovulncheck refines a Go finding's reachability using offline
// govulncheck symbol-level call-graph evidence when available for vulnID.
// Returns nil when govulncheck did not run or has no entry for vulnID.
func (inv *inventory) resolveGoWithGovulncheck(target, vulnID string) *finding.Reachability {
	id := strings.ToUpper(strings.TrimSpace(vulnID))
	if id == "" {
		return nil
	}
	modDir := filepath.Join(inv.root, filepath.Dir(filepath.FromSlash(target)))
	if inv.goVuln == nil {
		inv.goVuln = map[string]*goVulnResult{}
	}
	res, cached := inv.goVuln[modDir]
	if !cached {
		res = runOfflineGovulncheck(modDir)
		inv.goVuln[modDir] = res
	}
	if !res.ok || !res.knownVulns[id] {
		return nil
	}
	if ev, called := res.called[id]; called {
		return &finding.Reachability{
			State:    Reachable,
			Reason:   "govulncheck call-graph analysis: vulnerable symbol is called",
			Evidence: ev,
		}
	}
	if ev, imported := res.imported[id]; imported {
		return &finding.Reachability{
			State:    Unreachable,
			Reason:   "govulncheck call-graph analysis: package is imported, but vulnerable symbol is never called",
			Evidence: ev,
		}
	}
	return &finding.Reachability{
		State:  Unreachable,
		Reason: "govulncheck call-graph analysis: module is required, but vulnerable package and symbol are never called",
	}
}
