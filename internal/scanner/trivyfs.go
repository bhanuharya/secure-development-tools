package scanner

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/bhanuharya/secure-development-tools/internal/config"
	sdtctx "github.com/bhanuharya/secure-development-tools/internal/context"
	"github.com/bhanuharya/secure-development-tools/internal/finding"
	"github.com/bhanuharya/secure-development-tools/internal/report"
)

func init() { Register(&TrivyFSAdapter{}) }

// TrivyFSAdapter scans filesystem vulnerability + misconfiguration.
// Secret scanning is intentionally disabled (Gitleaks owns secrets).
type TrivyFSAdapter struct{}

func (a *TrivyFSAdapter) Identity() (string, string, []string) {
	return "trivy-fs", "trivy", []string{finding.CatDepVuln, finding.CatMisconfig}
}

func (a *TrivyFSAdapter) Validate(cfg *config.ScanConfiguration) []string { return nil }

func (a *TrivyFSAdapter) Detect(root string, languages []string) Applicability {
	return Applicability{State: "applicable", Reason: "filesystem scan always applicable"}
}

func (a *TrivyFSAdapter) Plan(ctx *sdtctx.ScanContext, cfg *config.ScanConfiguration, root string) (Task, error) {
	bin := whichBin(envOr("SDT_TRIVY_BIN", "trivy"))
	if bin == "" {
		return Task{}, fmt.Errorf("trivy executable not found")
	}
	reportPath, err := nativeReportPath(ctx.CacheRoot, "trivy-fs.json")
	if err != nil {
		return Task{}, err
	}
	sev := envOr("SDT_TRIVY_SEVERITY", "CRITICAL,HIGH,MEDIUM")
	// Full visibility at scan time: development dependencies and unfixed
	// advisories are recorded and only ever hidden by an explicit report
	// filter. The values are written out so a captured argv shows the choice.
	args := []string{"fs", "--quiet", "--format", "json",
		"--scanners", "vuln,misconfig",
		"--include-dev-deps=true", "--ignore-unfixed=false", "--list-all-pkgs",
		"--severity", sev,
		"--no-progress", "--exit-code", "0",
		"--skip-dirs", ".git,node_modules,vendor,dist,build,.venv,venv,target,__pycache__",
		"--output", reportPath, root}
	// Repository-scoped triage suppression: when the operator points
	// SDT_TRIVY_IGNOREFILE at a maintained .trivyignore (CVE ids with optional
	// expiry comments), trivy drops those findings before they reach reports.
	// Findings are only added there after a recorded triage verdict.
	if ignorefile := envOr("SDT_TRIVY_IGNOREFILE", ""); ignorefile != "" {
		args = append(args[:len(args)-1],
			"--ignorefile", ignorefile,
			args[len(args)-1])
	}
	timeout := taskTimeout(cfg.Scanners.TrivyFS.Timeout, 1200)
	return Task{Adapter: "trivy-fs", Tool: "trivy", Executable: bin, Args: args, Targets: []string{root}, TimeoutSeconds: timeout, ReportPath: reportPath}, nil
}

type trivyCVSS struct {
	V2Vector string  `json:"V2Vector"`
	V3Vector string  `json:"V3Vector"`
	V2Score  float64 `json:"V2Score"`
	V3Score  float64 `json:"V3Score"`
}

type trivyPkgInfo struct {
	dev          bool
	relationship string
}

func mergeTrivyPkg(prev trivyPkgInfo, seen bool, dev bool, rel string, indirect bool) trivyPkgInfo {
	rel = strings.ToLower(strings.TrimSpace(rel))
	if rel == "" && indirect {
		rel = "indirect"
	}
	if rel == "unknown" {
		rel = ""
	}
	if !seen {
		return trivyPkgInfo{dev: dev, relationship: rel}
	}
	// Conservative merge: if any copy of the package is production or direct,
	// never downgrade it to dev-only or indirect.
	out := trivyPkgInfo{dev: prev.dev && dev, relationship: prev.relationship}
	if trivyRelRank(rel) > trivyRelRank(out.relationship) {
		out.relationship = rel
	}
	return out
}

func trivyRelRank(rel string) int {
	switch rel {
	case "root":
		return 3
	case "direct":
		return 2
	case "indirect":
		return 1
	default:
		return 0
	}
}

func bestTrivyCVSS(cvss map[string]trivyCVSS, preferred string) (float64, string, string) {
	if len(cvss) == 0 {
		return 0, "", ""
	}
	for _, src := range []string{preferred, "nvd", "ghsa"} {
		if src == "" {
			continue
		}
		if entry, ok := cvss[src]; ok && entry.V3Score > 0 {
			return entry.V3Score, entry.V3Vector, src
		}
	}
	var bestScore float64
	var bestVec, bestSrc string
	for src, entry := range cvss {
		if entry.V3Score > bestScore || (entry.V3Score == bestScore && entry.V3Score > 0 && (bestSrc == "" || src < bestSrc)) {
			bestScore, bestVec, bestSrc = entry.V3Score, entry.V3Vector, src
		}
	}
	if bestScore > 0 {
		return bestScore, bestVec, bestSrc
	}
	for src, entry := range cvss {
		if entry.V2Score > bestScore || (entry.V2Score == bestScore && entry.V2Score > 0 && (bestSrc == "" || src < bestSrc)) {
			bestScore, bestVec, bestSrc = entry.V2Score, entry.V2Vector, src
		}
	}
	return bestScore, bestVec, bestSrc
}

func (a *TrivyFSAdapter) Parse(toolVersion string, root string, stdout []byte, stderrRedacted string, nativeExit int) ParseResult {
	if nativeExit != 0 {
		return ParseResult{Health: HealthFailed, Diagnostics: []string{fmt.Sprintf("trivy exited %d: %s", nativeExit, truncate(stderrRedacted, 300))}}
	}
	// A missing/empty native report is a failure, never a silent zero-finding pass.
	if len(stdout) == 0 {
		return ParseResult{Health: HealthMalformed, Diagnostics: []string{"trivy produced no native report (missing/empty output)"}}
	}
	var data struct {
		SchemaVersion int    `json:"SchemaVersion"`
		ArtifactName  string `json:"ArtifactName"`
		Results       []struct {
			Target   string `json:"Target"`
			Packages []struct {
				ID           string `json:"ID"`
				Name         string `json:"Name"`
				Version      string `json:"Version"`
				Dev          bool   `json:"Dev"`
				Indirect     bool   `json:"Indirect"`
				Relationship string `json:"Relationship"`
			} `json:"Packages"`
			Vulnerabilities []struct {
				VulnerabilityID  string               `json:"VulnerabilityID"`
				PkgID            string               `json:"PkgID"`
				PkgName          string               `json:"PkgName"`
				InstalledVersion string               `json:"InstalledVersion"`
				FixedVersion     string               `json:"FixedVersion"`
				Status           string               `json:"Status"`
				Severity         string               `json:"Severity"`
				SeveritySource   string               `json:"SeveritySource"`
				Description      string               `json:"Description"`
				CweIDs           []string             `json:"CweIDs"`
				References       []string             `json:"References"`
				CVSS             map[string]trivyCVSS `json:"CVSS"`
			} `json:"Vulnerabilities"`
			Misconfigurations []struct {
				ID            string `json:"ID"`
				Title         string `json:"Title"`
				Message       string `json:"Message"`
				Severity      string `json:"Severity"`
				CauseMetadata struct {
					StartLine int `json:"StartLine"`
					EndLine   int `json:"EndLine"`
				} `json:"CauseMetadata"`
			} `json:"Misconfigurations"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(stdout, &data); err != nil {
		return ParseResult{Health: HealthMalformed, Diagnostics: []string{"trivy produced unreadable JSON"}}
	}
	var out []*finding.Finding
	n := 0
	for _, target := range data.Results {
		tgt := relToRoot(root, target.Target)
		pkgByID := make(map[string]trivyPkgInfo, len(target.Packages))
		pkgByNV := make(map[string]trivyPkgInfo, len(target.Packages))
		for _, p := range target.Packages {
			if p.ID != "" {
				prev, seen := pkgByID[p.ID]
				pkgByID[p.ID] = mergeTrivyPkg(prev, seen, p.Dev, p.Relationship, p.Indirect)
			}
			if p.Name != "" {
				k := p.Name + "\x00" + p.Version
				prev, seen := pkgByNV[k]
				pkgByNV[k] = mergeTrivyPkg(prev, seen, p.Dev, p.Relationship, p.Indirect)
			}
		}
		for _, v := range target.Vulnerabilities {
			n++
			rem := fmt.Sprintf("Upgrade %s from %s", v.PkgName, v.InstalledVersion)
			if v.FixedVersion != "" {
				rem += " to " + v.FixedVersion
			}
			meta := map[string]any{}
			if score, vec, src := bestTrivyCVSS(v.CVSS, v.SeveritySource); score > 0 {
				meta["cvssScore"] = score
				if vec != "" {
					meta["cvssVector"] = vec
				}
				if src != "" {
					meta["cvssSource"] = src
				}
			}
			if st := strings.TrimSpace(v.Status); st != "" {
				meta["vulnStatus"] = st
			}
			var info trivyPkgInfo
			var hasInfo bool
			if v.PkgID != "" {
				info, hasInfo = pkgByID[v.PkgID]
			}
			if !hasInfo && v.PkgName != "" {
				info, hasInfo = pkgByNV[v.PkgName+"\x00"+v.InstalledVersion]
			}
			if hasInfo {
				if info.dev {
					meta["devDependency"] = true
				}
				if info.relationship != "" {
					meta["dependencyRelationship"] = info.relationship
				}
			}
			f := &finding.Finding{
				SchemaVersion: finding.SchemaVersion,
				ID:            fmt.Sprintf("trivy-fs:%05d", n),
				Scanner:       finding.ScannerID{Adapter: "trivy-fs", Tool: "trivy", Version: toolVersion},
				Category:      finding.CatDepVuln,
				Rule:          finding.Rule{ID: v.VulnerabilityID, CWE: v.CweIDs, References: v.References},
				Severity:      finding.MapSeverity(v.Severity),
				Confidence:    "high", // published CVE against a pinned version
				Message:       report.Redact(truncate(v.Description, 1000)),
				Artifact:      &finding.Artifact{Package: v.PkgName, InstalledVersion: v.InstalledVersion, FixedVersion: v.FixedVersion, Target: tgt},
				BaselineState: finding.StateUnknown,
				Redaction:     finding.Redaction{Applied: true},
			}
			if len(meta) > 0 {
				f.Metadata = meta
			}
			f.Remediation = &finding.Remediation{FixedVersion: v.FixedVersion, Guidance: rem}
			semCtx := v.VulnerabilityID + "\n" + v.PkgName + "@" + v.InstalledVersion + "\n" + tgt
			f.Fingerprint = finding.Fingerprint{Algorithm: finding.FingerprintVersion, Value: finding.FingerprintValue(f.Category, "trivy-fs", v.VulnerabilityID, tgt, semCtx)}
			out = append(out, f)
		}
		for _, m := range target.Misconfigurations {
			n++
			sl, el := m.CauseMetadata.StartLine, m.CauseMetadata.EndLine
			f := &finding.Finding{
				SchemaVersion: finding.SchemaVersion,
				ID:            fmt.Sprintf("trivy-fs:%05d", n),
				Scanner:       finding.ScannerID{Adapter: "trivy-fs", Tool: "trivy", Version: toolVersion},
				Category:      finding.CatMisconfig,
				Rule:          finding.Rule{ID: m.ID},
				Severity:      finding.MapSeverity(m.Severity),
				Confidence:    "medium", // check-based; context can vary
				Message:       report.Redact(truncate(m.Title, 1000)),
				BaselineState: finding.StateUnknown,
				Redaction:     finding.Redaction{Applied: true},
				Remediation:   &finding.Remediation{Guidance: truncate(m.Message, 1000)},
			}
			if tgt != "" {
				f.Location = &finding.Location{Path: tgt}
				if sl != 0 {
					f.Location.StartLine = &sl
				}
				if el != 0 {
					f.Location.EndLine = &el
				}
			}
			// B1 identity: same check can hit several spots in one target;
			// the start line separates those occurrences.
			semCtx := fingerprintCtx(m.ID+"\n"+tgt, linePtr(sl))
			f.Fingerprint = finding.Fingerprint{Algorithm: finding.FingerprintVersion, Value: finding.FingerprintValue(f.Category, "trivy-fs", m.ID, tgt, semCtx)}
			out = append(out, f)
		}
	}
	_ = strings.TrimSpace
	return ParseResult{Findings: out, Health: HealthCompleted}
}
