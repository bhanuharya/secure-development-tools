# SAST report (.docx)

`tools/sdt_to_docx.py` turns one scan of one repository (a branch or a pull request) into a Word report
that developers can act on. It is stdlib-only: the layout, fonts and footer come from
`tools/templates/sast-report.docx`. No logo is shipped: put your organisation's PNG at
`tools/templates/logo.png` (git-ignored) or pass `--logo path.png`; without one the report has no picture.

```bash
SONAR_TOKEN=... python3 tools/sdt_to_docx.py \
  --sonar-url https://sonar.example.com --project-key KEY --branch release/1.0 \
  --findings out/findings.json --src-root source \
  --repository example/app --commit 2d50829cc3b8 \
  --scope-url https://bitbucket.org/example/app/branch/release/1.0 \
  --triage triage.json --coverage coverage.txt \
  --previous-state history/report-state.json --state-out out/report-state.json \
  --out "SAST Report - app.docx"
```

Either source alone works: `--sonar-url` (code findings with their review status and assignee) or
`--findings` (SDT canonical findings). With both, code comes from SonarQube and secrets, dependencies and
configuration come from SDT, which knows commits, versions and reachability; each takes the review status
SonarQube holds for it (Safe, Accepted, False positive, ...), so a decision made there shows in the report and
leaves Needs a Decision, Fix First and the Review Notes.

## What is in it

| Page | Content |
|---|---|
| Cover | Logo (when supplied), scope link, metadata (scanners, totals, coverage gaps), Executive Summary (it opens with a summary of actions and at most five Top risks lines), Findings Summary, Changes Since Previous Scan, contents (a Word TOC field with clickable entries) |
| Fix First | The open P1 and P2 code, secret and configuration findings grouped into actions (one rule, or one merged set, in one file at one priority; routes listed), most urgent first, with the impact, what to do and what set the priority (Why); then a Dependency upgrades table of the P1 and P2 upgrade actions |
| AI Change Review / AI Code Review | Reports with `--ai-change-review` only: top-5 summary of the most serious items followed by an **All items** table listing every item from the AI review of a pull request's changes (AI Change Review) or of a whole branch (AI Code Review, see Change review below), plus review completeness notes and Coverage Gaps. Not verified and outside the priorities, the gate and SonarQube. On the cover too (one row and one Executive Summary line) |
| 1. Code Security | Per rule: severity, type, status, assignee, risk, then the findings with their assessment (see layout below), then the recommendation for the findings not assessed as false positives |
| 2. Secret Leaks | Grouped by secret type and file (gitleaks and SonarQube reports of the same file collapse); still-in-code first, Firebase/Google client keys last ("restrict, don't rotate") |
| 3. Dependencies & Configuration | Upgrade actions first (see Dependency upgrade actions below), then one row per vulnerable package with all its advisories and one **Upgrade To** version (the lowest release that fixes all of them), reachability; Trivy configuration checks |
| 4. Endpoints | Present when `endpoints.json` is available: route counts per protection, **Public state-changing routes**, **Public routes** (all methods, sorted by path, capped at 60 rows with overflow in `endpoints.json`), **Sensitive routes**, **Changes since previous scan**, and a closing **All routes** table (capped at 60 rows with overflow in `out/sdt/endpoints.json` and `out/sdt/endpoints-openapi.json`) |
| Resolved in SonarQube | Findings already decided there (Safe, False positive, Accepted, Fixed): one compact row each (category, finding, where, status). Kept for the audit trail, but out of the sections above, out of the Total/Needs-a-Decision counts, and not reported as fixed in Changes Since Previous Scan. The section and its contents entry appear only when there are any. |
| How Priority Is Set | The repository's service exposure and criticality as used, and the rules (see Priority below) |
| Review Notes | Factual notes, then **Coverage**: what the scan could not cover (e.g. Dart lint skipped) and scanners that did not complete |

Every page after the cover has a header (logo when supplied, project, scope) and a footer with "Page X of Y"; table
header rows repeat on each page and rows never split. Fonts are Segoe UI / Segoe UI Semibold, headings and
table headers use navy (`#003F7E`).

### Code findings layout

* A rule with **10 findings or fewer** (`--group-threshold`): each finding gets a row, a code excerpt and its
  advisory.
* A rule with **more**: a per-file summary (hits, lines, status, advisory outcomes), then every file with every
  finding listed (line, status, assessment, evidence). Nearby lines share one excerpt, so nothing repeats and
  nothing is dropped.
* Excerpts mark flagged lines with `>` and lines the advisory cites as evidence ("at line 92") with `*`.
* The rule's **Recommendation** (how to fix) comes after its findings, once each one has been assessed, and says
  which findings it is for: those not assessed as false positives. When every finding is a likely false positive,
  it says so and gives the fix only for a finding whose check shows it is real. A finding assessed as a false
  positive is headed "Likely false positive. The rule says: ...", so the scanner's own instruction (such as
  "Revoke and change this password") is not read as the verdict.

### Links

File and line cells link to **Bitbucket at the scanned commit** with the lines highlighted
(`/src/<commit>/<path>#lines-80:92`); secrets found only in git history link to the commit they were found in.
The base is derived from `--repository` and `--commit` (or given with `--source-url`). `--link-to sonar` links
to the SonarQube finding instead.

### Secrets are never printed

Every piece of text written to the report, code excerpts included, passes through
`sdt_advisory.redact()` (private keys, AWS/Google/GitHub/Slack/Stripe/Sonar tokens, JWTs, and
`password|secret|token|api_key = "..."` assignments). A test builds a full report around a planted key and
checks it appears nowhere in the file.

## Priority

Every finding gets a priority: **P1** fix before the next deploy, **P2** fix in this release, **P3** plan the fix,
**P4** fix when the code is touched. It is shown next to the severity in every table, and each section lists its
most urgent findings first.

* **Code** findings start from their **impact class** (`tools/sdt_impact.py`): C1 direct compromise (account
  takeover, authentication bypass, credential exposure, injection) has the ceiling P1, C2 data or logic abuse
  P2, C3 defence in depth P3, C4 hygiene P4. A high-precision rule starts at the ceiling, a medium-precision rule
  one step below; a review that judged the finding real raises it one step, never past the ceiling. A finding
  no table covers starts from its severity.
* **Secrets** start from their kind, **configuration** checks from their severity.
* **Dependencies** start from their worst advisory and are **capped at P2** unless an advisory is on a local
  known-exploited list (see below) in a package the code imports; then they start at P1.

Then the priority moves one step for each fact known about the finding and the service: a test or example file,
a package no source file imports, a secret named as a signing key or password, a service only reachable from an
internal network, the service's business criticality. The rules and their guardrails are in
[ADR 0009](adr/0009-finding-priority.md) and [ADR 0010](adr/0010-impact-classes-and-upgrade-actions.md); the
report states them in How Priority Is Set.

### First page and Fix First

The Executive Summary opens with a summary of actions (code and secret actions at P1 and P2, dependency upgrade
actions by effort) and at most five **Top risks** lines: one per impact label among the open P1 and P2 actions,
most urgent first, from fixed sentences filled with counts and the main file (no AI text), and always one line
for the upgrade that fixes the most severe packages when an upgrade action is at P1 or P2.

Fix First lists **actions**, not findings: the open findings of one rule in one file at one priority are one row
("5 routes: PUT /api/users/{id}/password, ..."). Findings of two rules that report the same problem in one handler
or on one line (an unscoped object route and a credential change by request id; two rules on one `permitAll`
matcher) count once and share a row; each rule section still lists its finding with "Same handler as ..." or
"Same line as ...". Columns: Priority, Impact, Action and scope, Where, Why; the severity stays in the rule
sections. Order: priority, impact class, label, size. At most 40 rows; the rest are in the sections.

### Dependency upgrade actions

Vulnerable packages are grouped into the upgrades that fix them:

* Maven packages managed by a Spring Boot parent or BOM (`spring-boot-starter-parent`, `spring-boot-dependencies`,
  or a JHipster `jhipster-dependencies` BOM; read from the `pom.xml` under `--src-root`) are one action, "Upgrade
  JHipster (currently 7.2.0; Spring Boot 2.5.6)". The managed group list is deliberately short; anything outside
  it, and any other Maven package, is its own action.
* A lock file (npm, Yarn, pnpm, Poetry, ...) or another manifest (`go.mod`, `requirements.txt`, `build.gradle`,
  `pubspec.yaml`, ...) is one action. Java archives (`.jar`, `.war`, `.ear`) stay one action per package.
* Effort: **Migration** when a package's target major version is above its installed one, else **Drop-in**.
* An action takes its most urgent package's priority.

`--kev PATH` (or `SDT_KEV_FILE`) reads a local copy of the CISA Known Exploited Vulnerabilities catalog
(`{"vulnerabilities": [{"cveID": "CVE-..."}]}`); nothing is downloaded and a missing file is a warning. Without
it no dependency is P1. In the pipeline, set `SDT_KEV_FILE` on the agent and refresh the file on a schedule.

What the report knows about the service comes from a repository inventory, a tab-separated file kept outside this
repository because it names internal services:

```text
# columns are separated by tabs; lines starting with # are comments
repository	exposure	criticality	visibility	note
example/web-cms	internet	high		public CMS behind the CDN
batch-jobs	internal
```

* `repository`: `workspace/slug` or the slug alone, matched against `--repository`, case-insensitive.
* `exposure`: `internet`, `internal` (an internal network or VPN only), `none` (not deployed as a service) or
  `unknown`. A repository that is missing, or has no exposure, counts as reachable from the internet.
* `criticality`: `high` (money, personal data, sign-in), `normal` or `low`.
* `visibility`: `private` or `public`.

`--inventory` (or `SDT_INVENTORY`) points at the file. `--exposure`, `--criticality` and `--visibility` set the
values for one report and win over the inventory. A value outside its list is reported on stderr and ignored, and
an inventory that cannot be read is reported and the report is written without it: neither lowers a priority.

## The advisory

Every code finding carries an **Advisory** (purple heading and labels) with fixed wording:

| Assessment | Then |
|---|---|
| False positive - can be marked Safe | Evidence; Before marking Safe, confirm; Record in SonarQube |
| Real issue - fix required | Impact; Evidence; Confirm impact; Fix; Fix steps (numbered); Example (code); Verify the fix |
| Manual check required | Evidence; Check; Then; Fix steps when present |

It never changes a SonarQube status or an SDT verdict.

**Deterministic by default** (`tools/sdt_advisory.py`, no model): a fixed per-rule checklist (what to confirm,
what to fix, what to record when Safe), and a conclusion only on strong signals in the flagged line: test or
example code, a log of static text, an XML namespace URL, random values used for UI/notification ids (false
positives), or a PIN/password/token variable interpolated into a log (real issue). Same input, same report.
A generic rule-based check is printed once per rule in the grouped layout. For Vue/JS HTML-injection hotspots (`S6299`, `v-html`/`innerHTML`/`:href`) it reads the binding and calls it a false positive when the bound value is a constant, an i18n string, named as sanitised/validated (`safe*`/`validated*`), or produced by a sanitiser or validator - matched generically (`sanitize`, `DOMPurify`, `escapeHtml`, allow-list, ...) or by the helper names a project lists in `SDT_SANITISERS` (comma-separated). A bare binding to raw CMS/API data or an unguarded `:href` stays a manual check.

**Optional model review** (`tools/sdt_triage_codex.py`): when the `codex` CLI is installed and logged in, the
code findings are sent, rule by rule, to Codex (`SDT_CODEX_MODEL`, default `gpt-6-luna`) with the enclosing
function as context, followed by the lines elsewhere in the same file that use the same names (where the flagged
value is built or sanitised). When a matching finding's `metadata.evidence` cites `file:line` locations,
the prompt also includes **Evidence the scanner used**: each cited line with three lines around it,
redacted. This includes endpoint protection checks in a separate security configuration file, and works
with `--findings` alongside SonarQube. The prompt's main job is ruling out false positives against a
six-point checklist; the answer is an enforced JSON schema. Alongside verdict, confidence, `reason`
(evidence), `check` and the one-line `suggested_fix` summary, every new answer includes:

* `impact`: one sentence describing what an attacker or user can do, naming the route, value or call;
* `fix_steps`: an array of 2-5 short ordered steps naming the file and line or identifier to change;
* `fix_example`: a before/after snippet of at most 12 lines in the occurrence's language, using its
  identifiers; empty when a snippet does not help. For secrets, the before part names the file, line
  and key with `[REDACTED]` as the value, and the after part uses an environment or secret-store reference;
* `verify_fix`: the test, refused request or setting that proves the fix works.

A real issue requires impact, steps and verification; its example is optional. For a manual check, steps
describe what to do if the check confirms the issue. False positives keep the new text fields empty and
steps as `[]`. Older saved advice still renders with its original fields. Fix First and compact summaries
use the one-line fix; full advice appears beside each occurrence, including in the grouped layout.
All new text, each step and the example pass through redaction before triage and memory are written;
redaction replaces secret values in place so the example's lines, keys and surrounding code remain useful.

Guardrails:

* only code findings are sent, never secret findings, and likely secret values are redacted first;
* read-only sandbox, empty working directory, ephemeral session;
* at most six occurrences per model call, including second opinions (default six per rule);
* per-call timeout (`SDT_CODEX_TIMEOUT`, 120 s), whole-run budget (`SDT_CODEX_BUDGET`, 600 s), and a stop after
  two consecutive failed calls;
* rules are reviewed four at a time (`SDT_CODEX_PARALLEL`; `1` asks one call at a time). The report lists them
  in the same order either way;
* without Codex (or with `SDT_AI_TRIAGE=0`) the step is a no-op and the deterministic advisory is used.

A verdict is remembered per question (model, rule, file and the code shown) in `SDT_TRIAGE_MEMORY` (default
`~/.cache/sdt/triage/<project>.json`). A rescan of unchanged code repeats the earlier verdict instead of asking
again, on any branch, so the advisory is stable between reports and costs nothing when nothing changed. Edited
code, including scanner evidence code, is a new question. The prompt version is also part of the key,
so verdicts remembered before detailed guidance are requested again. `--refresh` asks everything again.

**Automatic Safe marking** (`tools/sdt_sonar_autoclose.py`, off unless `SDT_AI_AUTOCLOSE=1`): a security hotspot
is marked Safe in SonarQube without a person only when the model review says false positive with high confidence
and names the line that makes it so, a second, sceptical review of the same code agrees, SonarQube's review
priority is Low or Medium, and exactly one undecided hotspot sits on that rule, file and line. The comment on the
hotspot carries the model, the evidence and what to confirm; it can be reopened, and a person's decision is never
changed. Vulnerabilities and other issues are never closed this way. The build log lists what was marked and
counts what was left for a person, by reason.

**Change review** (`tools/sdt_review_diff.py`, off unless `SDT_AI_DIFF_REVIEW=1`, pull requests only): the
changed lines of the pull request, with a few lines around them, are read by the model for security problems
that rules do not find: a route without a permission check, a record fetched by id without an owner check, a
validation removed, a secret logged, a setting weakened. The result is `ai-change-review.md` (and `.json`) next
to the report. Every item points at a line the change added, names what data the abuse reaches (`data_exposed`:
credentials, financial, personal, internal or none) and says what to verify; it never blocks the build
and never enters SonarQube. Tests, lock files and non-code files are not sent, secret values are redacted, and
files beyond the per-review limit are named as unread rather than silently skipped.
The pull request's report (`--ai-change-review ai-change-review.json`, which `reports.sh` passes) shows the
serious part of it first in an **AI Change Review** section after Fix First (and keeps the top-5 summary on the
cover and in the Pull Request section): items at high severity, and medium ones about access control
(`bola-idor`, `bfla-authz`, `tenant-isolation`) or about credentials, financial or personal data. Items that
describe one problem (the same kind of abuse at the same place, or under titles that share most of their words,
such as a handler and the service it calls) are one summary item, the other places listed under Also at. Items in
a file the review read only in part are left out of the top-5 summary because the model did not see all of that
change. Right below the summary, an **All items** table lists every item reported by the review (including
over-cap, lower-severity, duplicate, and partial-file items) sorted by severity, data sensitivity, and access
control, with `file:line`, severity, abuse class, data exposed, description, and what to check (plus any verifier
note). Every text field from the JSON passes through the report's secret redaction before rendering. Skipped
files (`files_over_limit`), files read only in part (`files_partial`), failed model calls (`failed_calls`), and
early stops (`stopped`) are reported both in the section and in **Coverage Gaps**, so an incomplete review never
reads as "nothing found" or "None found". When a complete review finds nothing qualifying it says so, so a reader
can tell a quiet review from one that did not run (then there is no section).
A branch scan can have the same review of the whole branch (`--whole-branch`, on with `SDT_AI_BRANCH_REVIEW=1`):
every code file of the branch is sent as if it were added, highest-risk files first, and the report calls the
section **AI Code Review** (with the same top-5 summary, **All items** table, and completeness gaps). Files are
remembered as above, so a rescan of the branch sends only the files that changed. It reads only the branch's own
code: a problem that depends on a library (for example a helper that does not verify a token's signature) needs a
person or the library's own review.
A rescan reads the same: each file's review is remembered per repository (under `$SDT_STATE_DIR/ai-change-review/`,
or `SDT_DIFF_REVIEW_MEMORY`), and a file whose change, context, model and reasoning depth are the same as in an
earlier review is not sent again; its earlier items are reused word for word. A file the pull request changed since
is sent with what the last review of it in the same pull request reported, and the model is asked to keep the title
of a problem that still applies. A failed call is not remembered, so the next scan asks again; `--refresh` ignores
the memory.
`SDT_AI_DIFF_REASONING` sets the change review's reasoning depth on its own (for example `low` for a
faster, cheaper read of every pull request); unset, it uses `SDT_CODEX_REASONING` like the triage.

Once reviewers decide findings in SonarQube, the cover shows "Advisory accuracy so far: agreed with X of Y".

## Trend and coverage

* `--state-out`: writes what this report lists (`report-state.json`): one digest per finding, no code and no
  secret value. `--previous-state`: the file the previous report of the same branch wrote. The report then
  counts new, fixed and still-present findings over everything it lists, SonarQube's own findings included.
  A finding is the same one when it is the same rule on the same code line (also after the line moved), the
  same secret (file, line, commit) or the same advisory of a package in its manifest. Fixed means the
  previous report listed it and this one does not; a finding an exception now covers is not counted as
  fixed. A hotspot marked Safe is still present. A previous report that read other sources (SonarQube
  reachable then and not now) is not compared.
* `--coverage`: a text file, one gap per line, written by the pipeline (for example when `flutter pub get`
  fails and Dart lint is skipped). Scanners that did not complete are read from `run-manifest.json`.

## Measuring the effect

The state file also lists every open P1 and P2 Fix First action (its key, level, impact class and label, and
for code the digests of its findings) and the code findings SonarQube holds a decision for. The pipeline keeps
one dated copy per scan under `$SDT_HISTORY_DIR/<repository>/<branch>/states/` (400 days). Over that history:

```bash
python3 tools/sdt_fix_rate.py --history "$SDT_HISTORY_DIR" --since 2026-12-01 --out fix-rate.md
```

It writes `fix-rate.md` and `fix-rate.json`, per repository and branch and overall: how many P1 code actions
were first reported in the window and the share closed within 14 and within 30 days (closed: a later scan no
longer lists it; a share counts only actions old enough to have reached that age), the share of P1 code
findings whose last SonarQube decision is Safe, False positive or Accepted (the dismissal rate), and the median
number of Fix First code and secret rows per scan. An action keeps its key when its lines move or its priority
changes. The targets to watch are a rising fix rate and a dismissal rate under 15%; a high dismissal rate
points at a rule or class that ranks too high. States written before this change carry no actions and are
skipped.

## Related tools

| Tool | Purpose |
|---|---|
| `tools/sdt_sonar_sync.py` | Copies review decisions made in SonarQube (Safe, False positive, Accepted, ...) into the fleet store through the one review service; accepted risks get a review deadline |
| `tools/sdt_rule_precision.py` | Per-rule precision from reviewed findings, with keep / demote to Hotspot / disable recommendations |
| `tools/sdt_to_sonar.py --skip-adapter` | Leaves findings that sonar-opengrep-dart imports natively out of the generic external-issue import |
