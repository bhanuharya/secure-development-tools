# Changelog

## 2026-12-08

- Endpoints (1-hop BOLA, query/body IDs & OpenAPI drift): BOLA analysis now follows unambiguous 1-hop
  controller-to-service delegation across files (Java/Spring interfaces and `*Impl`, Go, Express/NestJS,
  Python, and Rust) and inspects query/body object-ID parameters including brokerage and account identifiers
  (`clientId`, `client_id`, `clientCode`, `acnt_no`, `acntNo`, `account_no`, `accountNo`, `accountNumber`,
  `cif`, `cif_no`, `cifNo`, `sid`, plus `req.query.orderId`, `req.body.orderId`, `@RequestParam`,
  `@RequestBody` DTO getters forwarded to 1-hop services, `ShouldBindJSON`, `web::Json`). Principal checks
  only count when they limit which object is read or changed (conditions, query or repository arguments, or
  ownership comparisons), so audit-field writes (`createdBy`, `updatedBy`, `lastModifiedBy`) and log calls do
  not hide BOLA or satisfy `requirePrincipalCheck` invariants. Owner-less reference-data entities (`category`,
  `question`, `choice`, `type`, `status`, `config`, `setting`, `lookup`, `master`) are suppressed, and routes
  under `admin`, `back-office`, `backoffice`, or `internal` prefixes protected by a role or staff gate are
  reported at low confidence. Repositories with checked-in OpenAPI 3.x or Swagger 2.0 specs match routes
  across all specs in the service (including subfolders and generated specs, excluding `.openapi-generator`
  metadata and `endpoints-openapi.json`), strip server URL, `basePath`, standard API/version (`/api/v1`), and
  shared service prefixes so gateway-relative specs match app-prefixed code routes, emit a single summary
  finding per service ("N of M routes are documented") when less than half of routes are documented, and use
  low severity for authenticated or role-protected undocumented routes (medium for public ones).
- Dependencies (offline lockfile graphs & Go call-graph reachability): reachability analysis now builds
  transitive dependency graphs for `yarn.lock` (v1 & Berry), `pnpm-lock.yaml` (v6 & v9), `npm-shrinkwrap.json`,
  and `poetry.lock`, treats Python packages launched from Dockerfile `CMD`/`ENTRYPOINT`, `Procfile`,
  `pyproject.toml` scripts, compose commands, or shell entrypoints as used roots (and keeps unreferenced
  server runners such as `uvicorn`, `gunicorn`, and `celery` and their transitive dependencies `unknown`,
  never `unreachable`), and optionally enriches Go CVEs (including indirect dependencies) to symbol-level call
  reachability via strictly offline `govulncheck` when `SDT_GOVULNCHECK_DB` points to a local database
  (`file://` or directory; `GOPROXY=off`, `GOSUMDB=off`).
- Endpoints (OpenAPI & coverage honesty): `sdt scan` now writes `endpoints-openapi.json` (OpenAPI 3.0.3)
  alongside `endpoints.json`, and Jenkins archives it for headless Burp Pro scans. Unsupported server
  frameworks across Go (Gorilla Mux, gRPC, GraphQL, go-zero), Python (Django/DRF, Tornado, aiohttp, Sanic,
  gRPC, GraphQL), JS/TS (Fastify, Koa, Hono, Next.js API, GraphQL), Java (JAX-RS, Micronaut, gRPC, GraphQL),
  Kotlin (Ktor, Spring MVC), and PHP (Laravel, Symfony) are now reported in `Inventory.Unsupported` ("Not
  read:" in the Word report) instead of silently showing zero routes.
- Dependencies (Trivy metadata): `trivy-fs` now passes `--list-all-pkgs` and preserves CVSS score/vector,
  direct/indirect relationship, and development-dependency flags. Development or test dependencies are lowered
  one priority step when reachability is unknown (not when imported by shipped code, and not on top of the
  unreachable step); the "How Priority Is Set" Dependencies text in the report is updated to match.
- AI triage (`sdt_triage_codex.py`): Codex triage now receives resolved HTTP route protection from
  `endpoints.json` and 1-hop local helper definitions referenced by the flagged code (via `--endpoints` in
  `reports.sh`), matching `sdt_review_diff.py`. When a finding misses the new memory key on the first scan
  after upgrade, `sdt_triage_codex.py` falls back to the previous key format, reuses the saved verdict, and
  migrates it to the new key so unchanged findings are not re-reviewed.
- Report (Endpoints): added a **Public routes** table (every public route across all HTTP methods including GET,
  sorted by path, with any upstream-auth note, capped at 60 rows with overflow in `endpoints.json`) and a closing
  **All routes** table (Method, Path, Protection, Roles, File:line, capped at 60 rows with overflow pointing to
  `out/sdt/endpoints.json` and `out/sdt/endpoints-openapi.json` in the build artifacts) to `4. Endpoints`, while
  keeping existing tables and wording unchanged.
- Report (AI Change Review / AI Code Review): the Word report now carries every item from `ai-change-review.json`
  in an **All items** table inside the AI Change Review (or AI Code Review) section, sorted by severity, sensitive
  data, and access control, while keeping the top-5 summary on the cover and in the Pull Request section. Skipped
  files (`files_over_limit`), partial files (`files_partial`), failed model calls (`failed_calls`), and early stops
  (`stopped`) are shown in the section and added to **Coverage Gaps** so incomplete reviews never read as "nothing
  found" or "None found". All text fields are passed through secret redaction.
- Endpoints (auth gates): added credential-scheme subjects (`basic`, `bearer`, `digest`, `apikey`) to the
  word-token gate matcher (`authSubjectWords`) alongside the two-word `api` + `key` form so middleware such as
  `VerifyBasic`, `CheckBasicAuth`, `VerifyBearer`, `ValidateApiKey`, and `RequireAPIKey` are recognised as
  authentication gates and routes behind them are not reported as public or weaker than a previous scan.
- Endpoints (`requirePrincipalCheck`): when a route invariant requires a principal or owner check and the
  handler body cannot be resolved, the invariant now fails closed ("could not check caller, owner, or tenant
  identity") instead of silently passing. Builds with `requirePrincipalCheck` invariants may now fail on
  routes whose handlers were previously skipped.
- Endpoints (actix-web & BOLA): BOLA and `requirePrincipalCheck` analysis now resolves Rust actix-web
  handlers (inline closures, attribute macros, and module-qualified functions across `src/`), matches
  SQLx/Diesel sinks, and strips single-line and multi-line logging calls (including bare Rust `info!`/`debug!`
  macros) before checking for caller identity.
- Endpoints (auth gates): the built-in gate list now matches whole identifier words and drops broad substring
  matches so non-auth middleware (`requireJSON`, `verifySchema`, `csrfToken`, `sessionMiddleware`,
  `imageProcessor`, `checkUserAgent`, `validateUserInput`, `validateAccountNumberFormat`) no longer marks
  public routes as authenticated. Use `endpoints.authGates` in `.sdt.yml` to declare custom gates.
- Endpoints (webhooks & OpenAPI): public state-changing webhook and partner callback routes without visible
  HMAC, header, or body-field (`signature_key`) signature verification are now reported as
  `scp.endpoints.webhook-without-signature-check`. `sdt endpoints --format openapi` exports discovered routes
  as an OpenAPI 3.0.3 document for headless Burp Pro scans.
- Dependencies (Python reachability): expanded PyPI-to-import aliases (~80 packages including `PyJWT`,
  `python-jose`, `pycryptodome`, and `python-dotenv`) and fail safe to `unknown` for unmapped alias-prone
  names so real CVEs are no longer hidden as `unreachable`.
- CI & JWT rules: added first-party OpenGrep rules for Jenkinsfiles (Groovy `sh` interpolation, double-quoted
  credential/secret variables including `*_PSW`, mutable `@Library` branches, `curl | sh`), Bitbucket
  Pipelines (`curl | sh`, mutable container images and pipes), and Java, Python, and JavaScript JWT validation.

## 2026-12-07

- Secrets: a new Gitleaks rule, `sdt-config-password`, reports passwords and secrets in configuration files that
  `generic-api-key` can never report: values of 6 to 11 characters (below its entropy floor) and values with
  punctuation. Longer plain values stay with `generic-api-key`, so a secret already reported keeps its identity.
  Expect new secret findings in Spring, TOML, `.env` and similar files on the next scan.
- Secrets: an example, test or documentation file is no longer ranked lower when it holds the same value as a file
  that is not one (now or in git history); Why names that file. The value is compared in memory and never stored.
- Rust: rules for JWT claims read without a signature check, JWT validation that drops the expiry, and client
  addresses taken from the first `X-Forwarded-For` entry (or actix's `realip_remote_addr()`).
- SQL in any language: a recursive query that steps a time of day by a caller's interval is reported. A whole
  number of days wraps at midnight, so the query never ends.

## 2026-12-03

- A pull request scan gives one report instead of two: the whole source branch's report, starting with a
  **Pull Request #<id>** section that lists what the pull request adds (priority, category, finding, place), its
  quality gate and its AI change review. It is named and published as the pull request's report; the pull
  request's own report stays a build artifact (`out/pull-request-only/`). `SDT_PR_ONE_REPORT=0` keeps two reports.
- Without SonarQube, a pull request's report lists only what the pull request adds, as it does with SonarQube.

## 2026-12-02

- Branch scans can have the AI review too: with `SDT_AI_BRANCH_REVIEW=1` every code file of the branch is read
  (highest-risk first, up to `SDT_AI_BRANCH_MAX_FILES`, within `SDT_AI_BRANCH_BUDGET` seconds) and the report
  gets an **AI Code Review** section with the same rules as the pull request's AI Change Review. A pull
  request's source branch report gets it too. Reviews are remembered per file, so a rescan sends only the files
  that changed.
- The pull request report has an **AI Change Review** section after Fix First (with `SDT_AI_DIFF_REVIEW=1`): the
  change review's items at high severity, and medium ones about access control or about credentials, financial or
  personal data, one item per problem, at most five, marked as not verified and kept out of the priorities, the
  gate and SonarQube. Items from files the review read only in part stay in `ai-change-review.md`. The cover and
  Executive Summary give the count. The change review now runs before the report instead of after it.
- The change review names what data each problem reaches (`data_exposed`). Its prompt changed, so each file is
  asked once more instead of being taken from the remembered reviews.

## 2026-11-27

- A pull request scan gives two reports: the pull request's changes (as before) and its whole source branch, scanned
  in the same build exactly as a branch scan of it would be (SonarQube branch analysis included), in
  `out/source-branch/`. The pull request comment and the reports repository link it next to the pull request's
  report. `SDT_PR_SOURCE_REPORT=0` turns it off; a merged pull request never gets one.
- The target branch report (`out/target-branch/`) is off by default now; `SDT_PR_BASE_REPORT=1` turns it back on.
  The target branch is still scanned for the baseline.

## 2026-11-25

- The SAST report ranks by what an attacker can do (ADR 0010). Code findings get an impact class (account
  takeover, authentication bypass, credential exposure and injection can reach P1; data exposure and logic abuse
  P2; hardening P3) instead of starting from the scanner's severity. Fix First lists actions (one rule in one file,
  with its routes) instead of single findings, and two rules flagging the same handler count once. The first page
  opens with a summary of actions and at most five Top risks lines.
- Vulnerable packages are grouped into upgrade actions (one per Spring Boot parent or BOM, JHipster BOM included,
  lock file or manifest) in their own Fix First table, and no dependency is P1 unless one of its advisories is on a
  known-exploited list: set `SDT_KEV_FILE` to a local copy of the CISA KEV catalog to allow it.
- State-changing BOLA findings and `credential-change-by-request-id` are High now, so a pull request that adds one
  fails the SDT policy (`block-new-high-sast`); the build is only blocked where the SonarQube quality gate is
  enforced.
- A pull request scan also writes a report of its target branch from the baseline scan it already ran
  (`out/target-branch/`), uploaded and linked next to the pull request's report. `SDT_PR_BASE_REPORT=0` turns it off.
- Each scan keeps a dated copy of its report state under `$SDT_HISTORY_DIR/<repo>/<branch>/states/` (400 days) for
  `tools/sdt_fix_rate.py`: P1 actions closed within 14 and 30 days, and the P1 dismissal rate.
- `SDT_CODEX_SERVICE_TIER=fast` runs the AI review on the model's faster Codex tier.

## 2026-11-18

- A pull request scan no longer calls old findings new. Two causes, both seen on merged release pull requests
  where every one of 10 "new" findings was already on the target branch:
  - A code finding below an edit moved to another line, and the line was part of its identity. A finding whose rule,
    file and flagged code are unchanged now stays existing wherever it moved; a second copy of the same code is
    still new.
  - A hard-coded password or key that both the secret scanner and a code rule report on one line is kept once, as
    the secret scanner's finding. The pull request scan reads only the new commits for secrets, so on an untouched
    line only the code rule's copy was left, and it was not in the target branch's baseline. The baseline now also
    knows the copy.

  Both made the pull request gate (`block-new-high-sast`) fail and listed the old findings as added in the report.
  Findings carry the two identities in `fingerprint.content` and `fingerprint.collapsed`; `fingerprint.value` is
  unchanged, so review decisions and remembered AI verdicts still match. A baseline file written before this change
  still works, without the two fallbacks, until it is created again.

## 2026-11-17

- A repository name typed with a trailing slash or `.git` (`web-portal/`, `web-portal.git`) is scanned as `web-portal`.
  The slash used to get through: the clone and scan ran, then SonarQube refused the project key and the report was
  written into a folder the build does not keep, so the build failed with no report. A name that is still not a slug
  (a space, `workspace/repo`) now stops the build at once, saying what to enter.
- The AI review sees the variable in a query built around a password column. Redaction read the text between the
  quotes after `PASSWORD=` in `"... PASSWORD='" + pwd + "'"` as a secret value and sent `PASSWORD='[REDACTED]'`,
  and then also removed `" + pwd + "` from every other line of the excerpt. The review saw a fixed query and
  dismissed the SQL injection; with `SDT_AI_AUTOCLOSE=1` such a finding could be marked Safe. Concatenations (`+`,
  `.`, `||`, `&`), interpolation slots (`{pwd}`, `%s`, `?`) and calls (`password = request.getParameter(...)`) now
  stay readable; literal values are still withheld. On 196 OWASP Benchmark cases (renamed so nothing marks them as
  test code), the review dismissed all 15 real SQL injections before and none of the 104 real cases after, while
  still dismissing 23% of the false alarms.

## 2026-11-16

- The AI review asks about four rules at a time instead of one after another (`SDT_CODEX_PARALLEL`, default
  4). A first scan of a large service made 15 to 19 calls of about 30 s each, so the step took about eight
  minutes and could run out of `SDT_CODEX_BUDGET` before the last rules. The report, the remembered verdicts
  and the stop after two consecutive failed calls are unchanged.
- The code scanner and the endpoint fact run use at most two cores, down from four, unless `SDT_SCAN_THREADS`
  says otherwise. Each core past the second cost more CPU than it saved time: on four services, 4 cores used 37%
  more CPU than 2 for an 11% shorter code scan. An agent that already sets `SDT_SCAN_THREADS` is unchanged.
- `out/timings.tsv` also has each scanner's CPU seconds (`cpu:opengrep`) and peak memory in MiB (`mem:opengrep`),
  from the run manifest's new `cpuMs` and `maxRssKb`. Compare those between builds: wall time grows whenever
  another build shares the agent.
- Optional clone cache: with `SDT_CLONE_CACHE` set to a folder on the agent, each repository is kept there as a
  mirror, updated at the start of every scan of it. The checkout borrows the mirror's objects and fetches only
  what is new, then copies them in so the checkout stands alone. The workspace is still wiped after each build,
  so without a cache every scan cloned the whole history of every branch again: 80 to 150 s for one large
  service on the lab. If the mirror cannot be updated, the scan clones in full as before, and a mirror unused
  for 30 days is removed. Unset (the default), nothing changes.
- The SAST report gives a rule's fix after its findings have been assessed, not before. A rule section used to
  open with the rule's recommendation (for a hard-coded password: revoke and rotate it), and a finding the review
  judged a false positive was headed by the scanner's message saying the same. The recommendation now follows the
  findings and names the ones it is for, those not assessed as false positives; a false positive is headed
  "Likely false positive. The rule says: ...".

## 2026-11-03

- The SAST report gives every finding a priority, P1 (act now) to P4 (fix when the code is touched), next to its
  severity, and lists each section most urgent first. Priority starts from the severity and moves one step per known
  fact: the review judged it real, the file is a test or an example, no source file imports the package, a secret is
  named as a signing key or password, or the service is only reachable from an internal network. Fix First is now
  the open P1 and P2 findings with a Why column, and a new section, How Priority Is Set, states the rules and the
  facts used. Service exposure and criticality come from a repository inventory (`SDT_INVENTORY`); a repository it
  does not list counts as reachable from the internet, so nothing is lowered on a guess. Secrets are never lowered
  for an internal service.

## 2026-10-20

- The deterministic advisory now settles Vue/JS HTML-injection hotspots (`S6299`: `v-html`, `innerHTML`, `:href`)
  instead of printing one generic "manual check" for the whole rule. It reads the binding and advises false
  positive when the bound value is a constant, an i18n string, named sanitised/validated (`safe*`/`validated*`),
  or produced by a sanitiser/validator - matched generically (`sanitize`, `DOMPurify`, `escapeHtml`, allow-list)
  or by the helper names a project lists in `SDT_SANITISERS`. A bare binding to raw CMS/API data, or an unguarded
  `:href`, stays a manual check (it is a real `javascript:`-URL / XSS risk until a guard is added). This covers
  every occurrence of the rule, not only the few a model review samples. Advisory only: it never changes a
  SonarQube status.

## 2026-10-20

- A finding decided in SonarQube now leaves the body of the SAST report instead of staying in its section. A
  hotspot marked Safe, or an issue marked False positive, Accepted or Fixed, moves to a new compact "Resolved in
  SonarQube" appendix (category, finding, where, status) and no longer counts toward Total Findings or Needs a
  Decision, and is not reported as fixed in Changes Since Previous Scan. The appendix keeps the audit trail. So
  once a reviewer marks a finding, the next report shows only what still needs attention. With no SonarQube
  source every finding is open, so nothing moves. (The separate suppression/exception flow, which removes a
  finding from findings.json and the Sonar import as well, is unchanged.)

## 2026-10-20

- Two secret-scanning false positives are no longer reported. A CKEditor 5 license key (an ES256 JWT naming
  `proxy-event.ckeditor.com`, shipped in the client by design) was flagged as `jwt`, including where Strapi
  stores it in a content-type `schema.json` and in the generated `types/generated/*.d.ts`; a kebab-case
  content slug (e.g. `2024-year-end-event`) was flagged as `generic-api-key`. Both are now allowlisted in the
  built-in secret defaults. The cuts are narrow: a JWT without CKEditor's marker and a mixed-case or
  high-entropy value are still reported, and dedicated token rules (AWS, Slack, GitHub, ...) are untouched.
  Takes effect with the next scan after the SDT checkout is updated (no pipeline library change).

## 2026-10-20

- Deeper AI review of code-security findings, to cut false positives a shallow read misses (e.g. a Vue `v-html`
  whose value is sanitised first). The default model is now `gpt-6.1-sol`; the code shown to the model grew
  (64 lines of surrounding code, up from 40; the enclosing function up to 200 lines; more related lines from
  elsewhere in the file), and up to 8 occurrences per rule are reviewed. `SDT_CODEX_REASONING`
  (`minimal`..`max`, default `medium`) pins the reasoning depth; `medium` keeps a single call under the
  per-call timeout (at `high`/`max` a deep call could time out and stall the review), and `inherit` uses the codex config. Remembered verdicts from
  the previous, shallower context are re-asked once. The review stays advisory: it never changes a SonarQube
  status or an SDT verdict. A deeper review is slower, so raise `SDT_CODEX_BUDGET` if the step reports it
  stopped on the time budget.

## 2026-10-19

- A decision made in SonarQube now shows in the SAST report for every kind of finding, not only for code
  hotspots. A package or configuration check marked Safe, Accepted or False positive still read Open and still
  counted under Needs a Decision; a secret or code issue marked Accepted or False positive was not read at all.
  Packages and configuration checks now have a Status column; a decided secret says "Decided in SonarQube"
  instead of asking for rotation; Fix First and the Review Notes list only what is still open. A package counts
  as decided once all its advisories are. Takes effect with the next scan after the SDT checkout is updated
  (no pipeline library change).

- "Changes Since Previous Scan" in the SAST report now counts SonarQube's own findings. It compared only SDT's
  findings (OpenGrep, Gitleaks, Trivy), so a commit that fixed ten SonarQube hotspots showed 0 fixed, and a report
  listing them showed 0 still open. Each report now writes what it lists (`report-state.json`, digests only) to
  the history directory, and the next report compares with that. Columns: New, Fixed, Still Present (New plus
  Still Present equals the findings the report lists; a hotspot marked Safe is still present). The previous scan
  is named with its commit. The first report after the update has no comparison yet; the one after it does.
  Needs the SDT checkout updated and the pipeline library cache cleared.

## 2026-10-13

- Pre-commit check on the developer's machine (in the SDT repository; nothing changes in Jenkins). `sdt scan
  --staged` existed but read the whole working tree, reported every old weakness in a touched file, named no
  file or line and left its reports in the working tree. It now reads only the staged files, reports what is
  on the lines the commit adds, and prints file, line, rule and what to do. A commit takes 3 to 4 s whatever
  the size of the repository (2.3 to 4.6 s measured). `sdt hook install` sets it up in a repository;
  `.pre-commit-hooks.yaml` serves teams that use the pre-commit framework. It checks secrets and code rules;
  dependencies and SonarQube's own analysers stay with the scan of the pull request, which remains the gate.
  `sdt` now also compiles for Windows; it has not been run there. Set-up, coverage and limits: SDT's
  `docs/local-hook.md`.

## 2026-10-08

- Rule pack wave 3 (in the SDT repository; a scan uses it once the SDT checkout is updated). The code rules
  found 11 of 34 planted weaknesses and scored 5% on OWASP Benchmark; with the added upstream folders, PHP
  rules and three rules of our own they find 33 of 34 and score 68%. Fifteen upstream rules are left out
  because they cost more scan time or noise than they found. Expect more code findings, most of all in PHP
  repositories, and a code scan up to about 1.4 times as long on repositories with much JavaScript. Until
  SonarQube is restarted and `install/sonar/setup-sonar.sh` has run again, findings of the new rules arrive as
  external issues. Details and how to measure: SDT's `docs/detection.md`.
- Every scan is about 20 seconds shorter. The code scanner loaded its rule files one by one, which took 18 s per
  scan whatever the size of the repository; SDT now hands it the same rules as one file (2.5 s, identical
  findings, checked on eight repositories). The plan in `sdt plan` still lists every rule file and shows the
  command line that runs as `execArgs`. `SDT_OPENGREP_MERGE_RULES=0` loads the files one by one again. Tool
  versions are looked up while the scanners run, and SonarQube's import is asked for every second at first.
  Needs the SDT checkout updated (`install/update-sdt.sh`).

## 2026-10-07

- A scan no longer hangs on a committed JavaScript bundle. Minified and generated files are left out of the code
  scan by their content (not only `*.min.js`), the coverage notes say how many, and `run-manifest.json` lists them.
  Findings that were reported inside such files disappear with the next scan. `SDT_SCAN_GENERATED_FILES=1` keeps
  the old behaviour.
- A scanner that reaches its time limit is stopped with all its child processes. Before, only the launcher was
  stopped: the engine kept running and the build waited for it until someone aborted it.
- The code scanner uses at most four cores: on a 14-thread machine it was as fast or faster with 4 than with all
  of them, on half the CPU. `SDT_SCAN_THREADS` and `SDT_SCAN_NICE` cap the cores and the priority of one whole
  scan, for two scans on a small agent (4 cores: two executors and `SDT_SCAN_THREADS=2`).
- `out/timings.tsv`: seconds per step of every scan (wait, clone, scanners, SonarQube, AI review, report).
- The clone may take 30 minutes (`SDT_CLONE_MINUTES`) instead of the git plugin's 10: a repository with a large
  binary in its history could not be scanned at all.
- No PDF report: a scan produces the SAST report as .docx only. `security-report.pdf` is no longer built, archived
  or committed to the reports repository, and one left there by an earlier scan is removed at the next scan.
- Java repositories scan once, not twice, while Maven Central is blocking the machine: the first scan that meets
  the block (429) notes it, and for `SDT_REGISTRY_BLOCK_MINUTES` (30) later Java scans read dependencies from the
  repository's own files straight away. The report's coverage section says so.
- Each scanner's time limit can be set in the scan configuration (`scanners.<name>.timeout`). The fleet
  configuration gives the secret scan 30 minutes, because the full history of a large repository took longer than
  the fixed 10 and its findings were lost. Needs the SDT checkout updated (`install/update-sdt.sh`).

## 2026-10-06

- On-demand scans run side by side. Scans of the same repository wait for each other (`lock`, Lockable
  Resources plugin); without the plugin they are not kept apart and the build log says so.
- Pull-request scans can comment on the Bitbucket Cloud pull request (`SDT_BITBUCKET_API_CREDENTIALS`): passed or
  failed, what the pull request adds, and the SAST report. A later scan updates the same comment.
- Reports repository (`SDT_REPORTS_REPO`): every scan commits `report.md` and the .docx to one repository that
  developers can read; the pull-request comment links it.

## 2026-09-30

- `sdtScan` / `sdtFleetScan` shared-library steps, scanner image, SonarQube profile and quality-gate setup,
  PR and nightly jobs, pre-commit secret hook.
- SAST report (.docx) per scan: code security first, grouped secrets, dependencies, Fix First, trend
  (`SDT_HISTORY_DIR`), coverage gaps, Bitbucket links at the scanned commit, redaction of every line.
- Advisory per code finding: deterministic rules by default; optional Codex review (`SDT_CODEX_*`), bounded
  by per-call timeout, run budget and a failure stop.
- Dart: `pub get` judged by exit code, `dart analyze` report handed to sonar-flutter (MANUAL mode),
  zero-length diagnostics fixed so the plugin cannot abort the upload, unresolved-import flood guard.
- `install/sonar/rotate-token.sh`, `install/jenkins/create-api-token.sh`, `scripts/regenerate-reports.sh`.
