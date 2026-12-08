package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/bhanuharya/secure-development-tools/internal/baseline"
	"github.com/bhanuharya/secure-development-tools/internal/config"
	sdtctx "github.com/bhanuharya/secure-development-tools/internal/context"
	"github.com/bhanuharya/secure-development-tools/internal/detect"
	"github.com/bhanuharya/secure-development-tools/internal/endpoints"
	"github.com/bhanuharya/secure-development-tools/internal/execute"
	"github.com/bhanuharya/secure-development-tools/internal/finding"
	"github.com/bhanuharya/secure-development-tools/internal/plan"
	"github.com/bhanuharya/secure-development-tools/internal/policy"
	"github.com/bhanuharya/secure-development-tools/internal/reachability"
	"github.com/bhanuharya/secure-development-tools/internal/report"
	"github.com/bhanuharya/secure-development-tools/internal/scanner"
	"github.com/bhanuharya/secure-development-tools/internal/usage"
)

// stagedDeferralReason marks scanners skipped only because staged mode defers
// full-tree work to CI. Matched exactly by the required-scanner exemption.
const stagedDeferralReason = "staged mode: full-tree scanner deferred to CI"

// stagedCapable lists adapters that can meaningfully scope to staged files.
// trivy-fs needs the full tree (lockfiles, configs); trivy-image scans a
// registry artifact, not the worktree — both wait for CI.
func stagedCapable(id string) bool {
	return id == "opengrep" || id == "gitleaks"
}

// planTasksFull implements capability-based selection with visible skip reasons.
func planTasksFull(cfg *config.ScanConfiguration, profile string, ctx *sdtctx.ScanContext, root string) ([]plan.Task, []plan.Skip) {
	prof := cfg.Profiles[profile]
	facts := detect.Inspect(root)
	var tasks []plan.Task
	var skipped []plan.Skip
	for _, id := range prof.Scanners {
		if ctx.Staged && !stagedCapable(id) {
			skipped = append(skipped, plan.Skip{Adapter: id, Reason: stagedDeferralReason})
			continue
		}
		a, ok := scanner.Lookup(id)
		if !ok {
			skipped = append(skipped, plan.Skip{Adapter: id, Reason: "unknown scanner"})
			continue
		}
		if diags := a.Validate(cfg); len(diags) > 0 {
			skipped = append(skipped, plan.Skip{Adapter: id, Reason: diags[0]})
			continue
		}
		app := a.Detect(root, facts.Languages)
		if app.State != "applicable" {
			skipped = append(skipped, plan.Skip{Adapter: id, Reason: app.Reason})
			continue
		}
		var t scanner.Task
		var err error
		if pp, ok := a.(interface {
			PlanForProfile(*sdtctx.ScanContext, *config.ScanConfiguration, string, string) (scanner.Task, error)
		}); ok {
			t, err = pp.PlanForProfile(ctx, cfg, root, profile)
		} else {
			t, err = a.Plan(ctx, cfg, root)
		}
		if err != nil {
			skipped = append(skipped, plan.Skip{Adapter: id, Reason: err.Error()})
			continue
		}
		tasks = append(tasks, plan.Task{
			Adapter: t.Adapter, Tool: t.Tool, Executable: t.Executable, Args: t.Args,
			Targets: t.Targets, TimeoutSeconds: t.TimeoutSeconds, Mode: t.Mode, RuleBundle: t.RuleBundle,
			RuleChecksums: t.RuleChecksums, Excludes: t.SkippedFiles, Note: t.Note, ExecArgs: t.ExecArgs,
			ReportPath: t.ReportPath, Run: t.Run,
		})
	}
	return tasks, skipped
}

func newScanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Execute, normalize, evaluate, and report",
		RunE: func(cmd *cobra.Command, args []string) error {
			started := time.Now()
			runID := newRunID()
			code, err := runScan(cmd, runID, started)
			if err != nil {
				// Reports are finalized inside runScan even on policy failure.
				if ee, ok := err.(*ExitError); ok {
					_ = code
					return ee
				}
				return err
			}
			return nil
		},
	}
	return cmd
}

func runScan(cmd *cobra.Command, runID string, started time.Time) (int, error) {
	cfg, _, _, warns, err := effectiveConfig()
	if err != nil {
		return ExitInvalidInput, err
	}
	for _, w := range warns {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning: "+w)
	}
	prof, ok := cfg.Profiles[g.Profile]
	if !ok {
		return ExitInvalidInput, failf(ExitInvalidInput, "unknown profile %q", g.Profile)
	}
	if g.Staged {
		// The way out is the same whichever hook manager runs the check.
		if os.Getenv("SKIP_SDT") == "1" {
			fmt.Fprintln(cmd.OutOrStdout(), "sdt: SKIP_SDT=1, the staged changes were not checked (the pull request scan still runs)")
			return ExitPassed, nil
		}
		staged.files, staged.note = 0, ""
		stagedOutputDefaults(cmd)
	}
	// CLI flags win over file/env for artifact roots (PRD layer 6).
	if g.Output != "" {
		cfg.Outputs.Directory = g.Output
	}
	if g.Cache != "" {
		cfg.Runtime.CacheDirectory = g.Cache
	}
	ctx, cwarns, err := resolveContext(cfg)
	if err != nil {
		return ExitInvalidInput, err
	}
	for _, w := range cwarns {
		fmt.Fprintln(cmd.ErrOrStderr(), "warning: "+w)
	}
	if g.Image != "" {
		ctx.ImageReference = g.Image
	}
	if prof.RequireImage && ctx.ImageReference == "" {
		return ExitInvalidInput, failf(ExitInvalidInput, "profile %q requires an image reference (--image or SDT_IMAGE)", g.Profile)
	}
	root, err := ScanRoot(cfg)
	if err != nil {
		return ExitInvalidInput, err
	}
	// A staged scan reads the staged files from a directory of their own
	// (see stagedSnapshot); every other scan reads the working tree.
	scanRoot := root
	var snapshot *stagedSnapshot
	if ctx.Staged {
		nothing := ""
		if mergeInProgress(root) {
			nothing = "this commit concludes a merge; what it brings in is left to the scan in CI"
		} else {
			if snapshot, err = newStagedSnapshot(root); err != nil {
				return ExitInvalidInput, failf(ExitInvalidInput, "%v", err)
			}
			defer snapshot.Close()
			if len(snapshot.added) == 0 {
				nothing = "the commit adds no lines"
			}
		}
		if nothing != "" {
			var skipped []plan.Skip
			for _, id := range prof.Scanners {
				skipped = append(skipped, plan.Skip{Adapter: id, Reason: "staged mode: " + nothing})
			}
			p, err := plan.Build(cfg, g.Profile, ctx, nil, skipped)
			if err != nil {
				return ExitInternalError, err
			}
			staged.note = nothing
			health, recs := skippedTaskRecords(skipped)
			return finalizeOutcome(cmd, cfg, p, runID, started, nil, nil, recs, health, map[string]string{}, policy.Evaluate(cfg, nil), "passed", ExitPassed, nil)
		}
		scanRoot = snapshot.dir
		staged.files = len(snapshot.added)
		// The snapshot holds a part of the repository. A rule pack that the
		// repository carries is read from the working tree, whole.
		if own := filepath.Join(root, "rules", "opengrep-rules"); os.Getenv("SDT_RULES_PACK_DIR") == "" {
			if info, err := os.Stat(own); err == nil && info.IsDir() {
				os.Setenv("SDT_RULES_PACK_DIR", own)
			}
		}
	}
	tasks, skipped := planTasks(cfg, g.Profile, ctx, scanRoot)
	p, err := plan.Build(cfg, g.Profile, ctx, tasks, skipped)
	if err != nil {
		return ExitInternalError, err
	}

	// Changed-scan merge-base guard: a "changed" profile without a resolved
	// merge base has no defined changed set. Refuse the silent tree
	// fallback here (fail closed); staged mode carries its own index scope.
	if prof.Mode == "changed" && !ctx.Staged && ctx.MergeBase == "" {
		msg := fmt.Sprintf("profile %q mode changed requires a merge base (--base or SDT_BASE resolving to a merge-base with --head); refusing unbounded fallback", g.Profile)
		health, recs := skippedTaskRecords(skipped)
		return finalize(cmd, cfg, p, runID, started, nil, nil, recs, health, map[string]string{}, "invalid_input", ExitInvalidInput, nil, msg)
	}

	// Zero effective scanners: a scan that scans nothing must not pass.
	if len(tasks) == 0 {
		msg := fmt.Sprintf("profile %q produced zero effective scanners; refusing empty pass", g.Profile)
		health, recs := skippedTaskRecords(skipped)
		return finalize(cmd, cfg, p, runID, started, nil, nil, recs, health, map[string]string{}, "invalid_input", ExitInvalidInput, nil, msg)
	}

	// Shallow-history guard (CTX-003).
	if ctx.Shallow && (ctx.BaseRevision != "" || prof.Mode == "repository") {
		switch prof.MissingHistory {
		case "fail":
			return finalizeEmpty(cmd, cfg, p, runID, started, "inconclusive",
				"incomplete git history (shallow clone) and profile requires history")
		case "warn":
			fmt.Fprintln(cmd.ErrOrStderr(), "warning: shallow clone; history-dependent coverage reduced")
		}
	}

	// Execute within the profile timeout (fail closed: an overrun run is
	// inconclusive/execution_failed, never a silent pass).
	parallelism := prof.Parallelism
	if parallelism < 1 {
		parallelism = 3
	}
	execTasks := make([]execute.Task, 0, len(tasks))
	toolVersions := map[string]string{}
	adapters := map[string]scanner.Adapter{}
	planned := map[string]plan.Task{}
	// Asking each tool for its version takes seconds (one starts an
	// interpreter for it). The answers are only needed for the report, so
	// they are fetched while the scanners run.
	var versions sync.WaitGroup
	var versionsLock sync.Mutex
	for _, t := range tasks {
		a, _ := scanner.Lookup(t.Adapter)
		adapters[t.Adapter] = a
		versions.Add(1)
		go func(adapter, executable string) {
			defer versions.Done()
			version := scanner.ToolVersion(executable)
			versionsLock.Lock()
			toolVersions[adapter] = version
			versionsLock.Unlock()
		}(t.Adapter, t.Executable)
		if t.Note != "" {
			fmt.Fprintln(cmd.ErrOrStderr(), "sdt: "+t.Adapter+": "+t.Note)
		}
		planned[t.Adapter] = t
		args := t.Args
		if len(t.ExecArgs) > 0 {
			args = t.ExecArgs
		}
		execTasks = append(execTasks, execute.Task{
			Adapter: t.Adapter, Executable: t.Executable, Args: args,
			TimeoutSeconds: t.TimeoutSeconds, Dir: scanRoot, ReportPath: t.ReportPath,
			Run: t.Run,
		})
	}
	// A request to stop sdt (Ctrl-C, or SIGTERM from the CI server) stops the
	// scanners with it: they run in process groups of their own, so nothing
	// else would reach them.
	ectx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	if d, ok := profileTimeout(prof.Timeout); ok {
		var pcancel context.CancelFunc
		ectx, pcancel = context.WithTimeout(ectx, d)
		defer pcancel()
	}
	defer cancel()
	results := execute.RunAll(ectx, execTasks, parallelism, func(s string) string { return report.Redact(s) })
	versions.Wait()

	// Parse + normalize. Execution health is authoritative: a timeout,
	// cancellation, or exec/report error is never downgraded to completed
	// by a lenient parser. Parse output only refines a clean execution.
	var findings []*finding.Finding
	health := map[string]string{}
	taskRecords := []report.TaskRecord{}
	diagnostics := []string{}
	// Adapter artifacts (e.g. the endpoint inventory) are written by the
	// same finalization path as the built-in reports.
	var extra []extraArtifact
	n := 0
	for _, r := range results {
		a := adapters[r.Adapter]
		execHealth := string(r.Classify())
		health[r.Adapter] = execHealth
		rec := report.TaskRecord{Adapter: r.Adapter, State: execHealth, NativeExit: r.NativeExit, DurationMS: r.Duration.Milliseconds(),
			CPUMS: r.CPU.Milliseconds(), MaxRSSKB: r.MaxRSSKB,
			Note: planned[r.Adapter].Note, SkippedFiles: planned[r.Adapter].Excludes}
		if r.Err != nil {
			diagnostics = append(diagnostics, fmt.Sprintf("%s execution error: %v", r.Adapter, r.Err))
			rec.Diagnostic = truncateJoin([]string{r.Err.Error()}, 300)
		}
		if a == nil {
			if rec.Diagnostic == "" {
				rec.Diagnostic = "no adapter"
			}
			taskRecords = append(taskRecords, rec)
			continue
		}
		pr := a.Parse(toolVersions[r.Adapter], scanRoot, r.Stdout, r.StderrRedacted, r.NativeExit)
		if execHealth == string(scanner.HealthCompleted) {
			health[r.Adapter] = string(pr.Health)
			rec.State = string(pr.Health)
		} else {
			// Keep the execution verdict; still record parse diagnostics
			// and any partial findings the tool managed to emit.
			if len(pr.Diagnostics) > 0 && rec.Diagnostic == "" {
				rec.Diagnostic = truncateJoin(pr.Diagnostics, 300)
			} else if len(pr.Diagnostics) > 0 {
				rec.Diagnostic = truncateJoin([]string{rec.Diagnostic + "; " + truncateJoin(pr.Diagnostics, 200)}, 300)
			}
		}
		diagnostics = append(diagnostics, pr.Diagnostics...)
		taskRecords = append(taskRecords, rec)
		for _, f := range pr.Findings {
			n++
			f.ID = fmt.Sprintf("%s:%05d", r.Adapter, n)
			findings = append(findings, f)
		}
		for _, art := range pr.Artifacts {
			extra = append(extra, extraArtifact{name: art.Name, data: art.Data, media: art.MediaType, schema: art.Schema})
		}
		// Clean up temp report files.
		if rp := planned[r.Adapter].ReportPath; rp != "" {
			_ = os.Remove(rp)
		}
	}
	for _, s := range skipped {
		health[s.Adapter] = "skipped: " + s.Reason
		taskRecords = append(taskRecords, report.TaskRecord{Adapter: s.Adapter, State: "skipped", Diagnostic: s.Reason})
	}

	// Staged fast path: keep only the findings on lines the commit adds or
	// changes. The scanners read whole files; attribution happens here so
	// every adapter obeys the same boundary.
	if ctx.Staged {
		kept, left := onAddedLines(findings, snapshot.added)
		if left > 0 {
			diagnostics = append(diagnostics, fmt.Sprintf("staged mode: %d finding(s) on lines the commit does not change omitted (full gate runs in CI)", left))
		}
		findings = kept
	}

	// B1 dedup: collapse exact duplicate occurrences (identical fingerprint —
	// same category/rule/path/line/content identity). Tools occasionally emit
	// the same finding twice; keeping both inflates counts without adding a
	// distinct issue. First ID wins; the collapse is visible in diagnostics.
	seenFP := map[string]bool{}
	deduped := make([]*finding.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Fingerprint.Value == "" {
			deduped = append(deduped, f)
			continue
		}
		if seenFP[f.Fingerprint.Value] {
			continue
		}
		seenFP[f.Fingerprint.Value] = true
		deduped = append(deduped, f)
	}
	if dropped := len(findings) - len(deduped); dropped > 0 {
		diagnostics = append(diagnostics, fmt.Sprintf("dedup: %d exact duplicate occurrence(s) collapsed (identical fingerprint)", dropped))
	}
	findings = deduped
	if kept, dropped := collapseCrossScannerSecrets(findings); dropped > 0 {
		diagnostics = append(diagnostics, fmt.Sprintf("dedup: %d hard-coded credential finding(s) of a code rule collapsed into the secret scanner's finding on the same line", dropped))
		findings = kept
	}

	// Reachability (Bet 2): annotate dependency findings before policy.
	// Best-effort and sound by construction — see internal/reachability.
	// Runs on full and staged scans alike; staged filtering already applied.
	reachability.Annotate(root, findings)

	// Required-scanner health (POL-002).
	// In staged mode, scanners deferred to CI are exempt: they never ran, so
	// there is no health to judge — but the deferral stays visible in the
	// plan, the manifest tasks, and the diagnostics below. Every other skip
	// still fails closed.
	deferred := map[string]bool{}
	if ctx.Staged {
		for _, s := range skipped {
			if s.Reason == stagedDeferralReason {
				deferred[s.Adapter] = true
			}
		}
	}
	requiredFailed := []string{}
	for _, req := range prof.RequiredScanners {
		if deferred[req] {
			diagnostics = append(diagnostics, fmt.Sprintf("required scanner %s deferred to CI (staged mode)", req))
			continue
		}
		h, ok := health[req]
		if !ok {
			requiredFailed = append(requiredFailed, req+" (not in plan)")
			continue
		}
		if h != string(scanner.HealthCompleted) {
			requiredFailed = append(requiredFailed, req+" ("+h+")")
		}
	}
	if len(requiredFailed) > 0 {
		msg := fmt.Sprintf("required scanners unhealthy: %v", requiredFailed)
		switch cfg.Policy.BehaviorOnRequiredScannerError {
		case "fail":
			// Record execution failure but still finalize sanitized reports.
			return finalize(cmd, cfg, p, runID, started, findings, diagnostics, taskRecords, health, toolVersions, "execution_failed", ExitExecutionFailed, extra, msg)
		default:
			return finalize(cmd, cfg, p, runID, started, findings, diagnostics, taskRecords, health, toolVersions, "inconclusive", ExitInconclusive, extra, msg)
		}
	}

	// SBOM evidence (Bet 4): trivy CycloneDX inventory, generated only on
	// request via outputs.formats. Never gates: failures become diagnostics.
	// Staged mode has no trivy run, so there is nothing to inventory.
	if wantsFormat(cfg, "sbom") {
		if ctx.Staged {
			diagnostics = append(diagnostics, "sbom skipped in staged mode (trivy deferred to CI)")
		} else if sbom, derr := runTrivySBOM(ectx, tasks, root, ctx.ImageReference, health); derr != "" {
			diagnostics = append(diagnostics, derr)
		} else if len(sbom) > 0 {
			extra = append(extra, extraArtifact{name: "sbom.cdx.json", data: sbom, media: "application/vnd.cyclonedx+json", schema: "cyclonedx-1.5"})
		}
	}

	// Baseline + exceptions.
	baselinePath := cfg.Baseline.File
	if baselinePath == "" {
		baselinePath = ".secure-dev/baseline.json"
	}
	bl, err := baseline.Load(baselinePath)
	if err != nil {
		return finalize(cmd, cfg, p, runID, started, findings, diagnostics, taskRecords, health, toolVersions, "invalid_input", ExitInvalidInput, extra, err.Error())
	}
	bl.Apply(findings)
	if regs, rdiag := endpointRegressions(bl, extra); len(regs) > 0 || rdiag != "" {
		if rdiag != "" {
			diagnostics = append(diagnostics, rdiag)
		}
		findings = append(findings, regs...)
	}
	if err := applyExceptions(cfg, findings, time.Now()); err != nil {
		return finalize(cmd, cfg, p, runID, started, findings, diagnostics, taskRecords, health, toolVersions, "invalid_input", ExitInvalidInput, extra, err.Error())
	}

	// Policy sees only unsuppressed findings: validated exceptions scope
	// suppression before evaluation so an approved exception can never
	// still block, and an unapproved finding can never be silently dropped
	// from reports (suppressed items remain in artifacts with markers).
	active := unsuppressed(findings)

	// Policy.
	out := policy.Evaluate(cfg, active)
	status := out.Status
	exitCode := ExitPassed
	if status == "policy_failed" {
		exitCode = ExitPolicyFailed
	}

	return finalizeOutcome(cmd, cfg, p, runID, started, findings, diagnostics, taskRecords, health, toolVersions, out, status, exitCode, extra)
}

func applyExceptions(cfg *config.ScanConfiguration, findings []*finding.Finding, nowTime time.Time) error {
	path := cfg.Exceptions.File
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read exceptions %s: %w", path, err)
	}
	var doc struct {
		Exceptions []baseline.Exception `yaml:"exceptions"`
	}
	// Support both {exceptions: [...]} and bare list. A file that parses
	// as neither is malformed: fail closed rather than scanning as if no
	// exceptions were requested.
	var list []baseline.Exception
	if derr := yaml.Unmarshal(raw, &doc); derr == nil && len(doc.Exceptions) > 0 {
		list = doc.Exceptions
	} else {
		var bare []baseline.Exception
		if berr := yaml.Unmarshal(raw, &bare); berr != nil {
			first := ""
			if derr != nil {
				first = derr.Error()
			} else {
				first = "no exceptions list found"
			}
			return fmt.Errorf("parse exceptions %s: %s / %v", path, first, berr)
		}
		list = bare
	}
	seen := map[string]bool{}
	for _, e := range list {
		if e.ID != "" {
			if seen[e.ID] {
				return fmt.Errorf("invalid exception %q: duplicate id", e.ID)
			}
			seen[e.ID] = true
		}
		expired, verr := baseline.ValidateException(e, nowTime)
		if verr != nil {
			// Malformed exception entry: fail closed so a typo'd
			// suppression is never mistaken for "no exceptions".
			return fmt.Errorf("invalid exception %q: %w", e.ID, verr)
		}
		if expired {
			continue
		}
		for _, f := range findings {
			if e.Matches(f) {
				if f.Category == finding.CatSecret && !cfg.Exceptions.AllowSecretExceptions {
					continue // secrets need break-glass
				}
				f.Suppression = &finding.Suppression{ExceptionID: e.ID, Reason: e.Reason}
			}
		}
	}
	return nil
}

// unsuppressed returns findings without an approved suppression for policy
// evaluation. Suppressed items stay in artifacts with markers; they just
// cannot block.
func unsuppressed(findings []*finding.Finding) []*finding.Finding {
	out := make([]*finding.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Suppression == nil {
			out = append(out, f)
		}
	}
	return out
}

// finalizeOutcome writes all artifacts then returns the exit code.
// findings includes suppressed items (with markers) for audit; the policy
// outcome passed in was already evaluated over unsuppressed findings only.
func finalizeOutcome(cmd *cobra.Command, cfg *config.ScanConfiguration, p *plan.Plan, runID string, started time.Time, findings []*finding.Finding, diagnostics []string, taskRecords []report.TaskRecord, health map[string]string, toolVersions map[string]string, out policy.Outcome, status string, exitCode int, extra []extraArtifact) (int, error) {
	if err := writeArtifacts(cmd, cfg, p, runID, started, findings, diagnostics, taskRecords, health, toolVersions, out, status, exitCode, extra); err != nil {
		return ExitInternalError, &ExitError{Code: ExitInternalError, Msg: fmt.Sprintf("sdt: artifact finalization failed: %v", err)}
	}
	if g.Staged {
		fmt.Fprint(cmd.OutOrStdout(), stagedSummary(status, findings, out, health, cfg.Outputs.Directory, time.Since(started)))
		if exitCode == ExitPolicyFailed {
			// The summary above says what blocks and what to do.
			return exitCode, &ExitError{Code: exitCode}
		}
	} else {
		fmt.Fprint(cmd.OutOrStdout(), report.Summary(status, findings, out, health))
	}
	if exitCode == ExitPassed {
		return exitCode, nil
	}
	return exitCode, &ExitError{Code: exitCode, Msg: fmt.Sprintf("sdt: %s", status)}
}

func finalize(cmd *cobra.Command, cfg *config.ScanConfiguration, p *plan.Plan, runID string, started time.Time, findings []*finding.Finding, diagnostics []string, taskRecords []report.TaskRecord, health map[string]string, toolVersions map[string]string, status string, exitCode int, extra []extraArtifact, msg string) (int, error) {
	out := policy.Outcome{Status: status, Trace: []policy.TraceEntry{}}
	diagnostics = append(diagnostics, msg)
	if err := writeArtifacts(cmd, cfg, p, runID, started, findings, diagnostics, taskRecords, health, toolVersions, out, status, exitCode, extra); err != nil {
		return ExitInternalError, &ExitError{Code: ExitInternalError, Msg: fmt.Sprintf("sdt: artifact finalization failed: %v", err)}
	}
	fmt.Fprint(cmd.OutOrStdout(), report.Summary(status, findings, out, health))
	fmt.Fprintln(cmd.ErrOrStderr(), "sdt: "+msg)
	if g.Staged {
		fmt.Fprint(cmd.ErrOrStderr(), stagedCouldNotRun)
	}
	return exitCode, &ExitError{Code: exitCode, Msg: "sdt: " + status}
}

func finalizeEmpty(cmd *cobra.Command, cfg *config.ScanConfiguration, p *plan.Plan, runID string, started time.Time, status, msg string) (int, error) {
	return finalize(cmd, cfg, p, runID, started, nil, nil, nil, map[string]string{}, map[string]string{}, status, ExitInconclusive, nil, msg)
}

func writeArtifacts(cmd *cobra.Command, cfg *config.ScanConfiguration, p *plan.Plan, runID string, started time.Time, findings []*finding.Finding, diagnostics []string, taskRecords []report.TaskRecord, health map[string]string, toolVersions map[string]string, out policy.Outcome, status string, exitCode int, extra []extraArtifact) error {
	if findings == nil {
		findings = []*finding.Finding{}
	}
	outDir := cfg.Outputs.Directory
	if outDir == "" {
		outDir = "reports"
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("create output dir %s: %w", outDir, err)
	}
	if err := os.MkdirAll(cfg.Runtime.CacheDirectory, 0o755); err != nil {
		return fmt.Errorf("create cache dir %s: %w", cfg.Runtime.CacheDirectory, err)
	}

	canonical := report.CanonicalReport{
		SchemaVersion: "secure-dev/report/v1alpha1",
		RunID:         runID, PlanID: p.PlanID, Status: status,
		Findings: findings, Policy: out, GeneratedAt: report.NowUTC(),
	}
	cJSON, _ := report.MarshalRedacted(canonical)
	sarif := report.ToSARIF(findings)

	var tools []report.ToolIdentity
	for adapter, ver := range toolVersions {
		a, _ := scanner.Lookup(adapter)
		tool := adapter
		if a != nil {
			_, tool, _ = a.Identity()
		}
		tools = append(tools, report.ToolIdentity{Adapter: adapter, Tool: tool, Version: ver})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Adapter < tools[j].Adapter })

	byCat, bySev, byState := map[string]int{}, map[string]int{}, map[string]int{}
	byAction := map[string]int{"fail": len(out.Blockers), "warn": len(out.Warnings)}
	for _, f := range findings {
		byCat[f.Category]++
		bySev[f.Severity.Canonical]++
		byState[f.BaselineState]++
	}
	manifest := report.Manifest{
		SchemaVersion: "secure-dev/manifest/v1alpha1",
		RunID:         runID, PlanID: p.PlanID,
		StartedAt: started.UTC().Format("2006-01-02T15:04:05Z"), CompletedAt: report.NowUTC(),
		Status: status, ExitCode: exitCode, Profile: p.Profile, Mode: p.Mode,
		ContextDigest: p.ContextDigest, ConfigDigest: p.ConfigDigest,
		PolicyDigest: policy.Digest(cfg), PlanDigest: p.PlanDigest,
		Tools: tools, Tasks: taskRecords,
		Findings: report.FindingCounts{Total: len(findings), ByCategory: byCat, BySeverity: bySev, ByState: byState, ByAction: byAction},
		AI:       report.AIMeta{Used: false},
	}
	if cost := usage.SoFar(); cost.CPU > 0 {
		manifest.Resources = &report.Resources{CPUMS: cost.CPU.Milliseconds(), MaxRSSKB: cost.SelfMaxRSSKB,
			ScannerMaxRSSKB: cost.ChildrenMaxRSSKB}
	}
	artifacts := []struct {
		name   string
		data   []byte
		media  string
		schema string
	}{
		{"findings.json", append(cJSON, '\n'), "application/json", "secure-dev/report/v1alpha1"},
		{"findings.sarif", sarif, "application/sarif+json", "sarif-2.1.0"},
	}
	if wantsFormat(cfg, "junit") {
		blockerRules := map[string]string{}
		for _, b := range out.Blockers {
			blockerRules[b.FindingID] = b.RuleID
		}
		artifacts = append(artifacts, struct {
			name   string
			data   []byte
			media  string
			schema string
		}{"policy.junit.xml", report.ToJUnit(status, findings, blockerRules), "application/xml", "junit"})
	}
	if wantsFormat(cfg, "vex") {
		artifacts = append(artifacts, struct {
			name   string
			data   []byte
			media  string
			schema string
		}{"vex.cdx.json", report.ToVEX(status, findings, out), "application/vnd.cyclonedx+json", "cyclonedx-1.5-vex"})
	}
	for _, e := range extra {
		artifacts = append(artifacts, struct {
			name   string
			data   []byte
			media  string
			schema string
		}{e.name, e.data, e.media, e.schema})
	}
	// A reused output directory must not keep an endpoint inventory this run
	// did not produce: stale routes would be read as current evidence.
	wroteEndpoints := false
	for _, a := range artifacts {
		if a.name == "endpoints.json" {
			wroteEndpoints = true
			break
		}
	}
	if !wroteEndpoints {
		for _, staleName := range []string{"endpoints.json", "endpoints-openapi.json"} {
			if err := os.Remove(filepath.Join(outDir, staleName)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove stale %s: %w", staleName, err)
			}
		}
	}
	var recs []report.ArtifactRec
	var firstErr error
	for _, a := range artifacts {
		full := filepath.Join(outDir, a.name)
		st := "generated"
		if err := report.WriteAtomic(full, a.data, 0o644); err != nil {
			st = "failed: " + err.Error()
			if firstErr == nil {
				firstErr = fmt.Errorf("write %s: %w", a.name, err)
			}
		}
		recs = append(recs, report.ArtifactRec{Path: a.name, MediaType: a.media, Schema: a.schema, Checksum: report.Checksum(a.data), Status: st})
	}
	// Summary artifact.
	summary := report.Summary(status, findings, out, health)
	sumPath := filepath.Join(outDir, "summary.txt")
	if err := report.WriteAtomic(sumPath, []byte(summary), 0o644); err != nil {
		if firstErr == nil {
			firstErr = fmt.Errorf("write summary.txt: %w", err)
		}
		recs = append(recs, report.ArtifactRec{Path: "summary.txt", MediaType: "text/plain", Checksum: report.Checksum([]byte(summary)), Status: "failed: " + err.Error()})
	} else {
		recs = append(recs, report.ArtifactRec{Path: "summary.txt", MediaType: "text/plain", Checksum: report.Checksum([]byte(summary)), Status: "generated"})
	}
	manifest.Artifacts = recs
	mJSON, _ := json.MarshalIndent(manifest, "", "  ")
	manifestBytes := append(mJSON, '\n')
	mPath := filepath.Join(outDir, "run-manifest.json")
	if err := report.WriteAtomic(mPath, manifestBytes, 0o644); err != nil {
		if firstErr == nil {
			firstErr = fmt.Errorf("write run-manifest.json: %w", err)
		}
		return firstErr
	}
	if wantsFormat(cfg, "attestation") || os.Getenv("SDT_ATTESTATION") == "1" {
		attBytes, err := report.ToAttestation(manifest, manifestBytes, p, out)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("build run-attestation.intoto.jsonl: %w", err)
			}
		} else if err := report.WriteAtomic(filepath.Join(outDir, "run-attestation.intoto.jsonl"), attBytes, 0o644); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("write run-attestation.intoto.jsonl: %w", err)
			}
		}
	}
	_ = diagnostics
	return firstErr
}

func wantsFormat(cfg *config.ScanConfiguration, name string) bool {
	for _, f := range cfg.Outputs.Formats {
		if f == name {
			return true
		}
	}
	return false
}

func truncateJoin(ss []string, n int) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += "; "
		}
		out += s
		if len(out) > n {
			return out[:n]
		}
	}
	return out
}

// skippedTaskRecords renders capability skips as health + task records so
// fail-closed early exits still report what was (not) planned.
func skippedTaskRecords(skipped []plan.Skip) (map[string]string, []report.TaskRecord) {
	health := map[string]string{}
	var recs []report.TaskRecord
	for _, s := range skipped {
		health[s.Adapter] = "skipped: " + s.Reason
		recs = append(recs, report.TaskRecord{Adapter: s.Adapter, State: "skipped", Diagnostic: s.Reason})
	}
	return health, recs
}

// profileTimeout parses a profile timeout string ("15m", "45m", "60m").
// Empty means the caller intentionally has no profile-specific override; an
// invalid value receives a conservative enforced default as defense in depth.
func profileTimeout(s string) (time.Duration, bool) {
	if s == "" {
		return 0, false
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 45 * time.Minute, true
	}
	return d, true
}

// endpointRegressions compares the baseline's recorded route protections
// against the current scan's endpoints.json artifact. Regressions are returned
// as new high-severity findings so PR policy gates block access-control downgrades.
func endpointRegressions(bl *baseline.Baseline, extra []extraArtifact) ([]*finding.Finding, string) {
	if bl == nil || len(bl.Endpoints) == 0 {
		return nil, ""
	}
	var raw []byte
	for _, art := range extra {
		if art.name == "endpoints.json" {
			raw = art.data
			break
		}
	}
	if len(raw) == 0 {
		return nil, ""
	}
	var inv endpoints.Inventory
	if err := json.Unmarshal(raw, &inv); err != nil {
		return nil, fmt.Sprintf("endpoints regression check skipped: parse endpoints.json: %v", err)
	}
	prev := make(map[string]endpoints.RouteSnapshot, len(bl.Endpoints))
	for k, v := range bl.Endpoints {
		prev[k] = endpoints.RouteSnapshot{
			Service:    v.Service,
			Method:     v.Method,
			Path:       v.Path,
			Protection: v.Protection,
			Roles:      v.Roles,
			File:       v.File,
			Line:       v.Line,
		}
	}
	regs := endpoints.CompareProtection(prev, &inv)
	if len(regs) == 0 {
		return nil, ""
	}
	return regs, fmt.Sprintf("endpoints: %d route protection regression(s) detected against baseline", len(regs))
}
