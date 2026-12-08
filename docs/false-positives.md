# False positives

What `sdt` does to keep findings worth reading: the secret-scanning defaults,
dependency reachability, and how a developer checks or fixes a finding they
believe is wrong. For SAST rule governance see
[`rule-precision.md`](rule-precision.md).

## Which fix for which false positive

| Situation | Fix |
|---|---|
| The pattern is wrong wherever it appears (checksums, mock datasets, generated files) | Change the rule or add an allowlist, once. See the secrets sections below. |
| The rule is sound but one hit is harmless | A reviewer marks it false positive; the decision is carried into the next scan. See the next section. |
| The finding is real but will not be fixed now | The baseline: it stops blocking without being called false. |
| A rule is mostly wrong | `tools/sdt_rule_precision.py` shows it; narrow, demote or disable the rule. |

Secrets are never excepted one by one. A leaked credential is rotated; a pattern
that is not a credential is allowlisted at the rule.

## One finding: a reviewed false positive

1. A reviewer marks the finding *Safe* or *False positive* in SonarQube.
2. `tools/sdt_sonar_sync.py` copies the decision into the fleet store, with the
   reviewer and an audit record.
3. Before the next scan, export the decisions for that repository:

   ```bash
   python3 tools/sdt_fleet_exceptions.py --database "$SCP_DATABASE_URL" \
     --repository my-repo --out .secure-dev/exceptions.yaml
   ```

   Set `$SCP_DATABASE_URL` to the fleet store connection URL. Without it (and
   without `--database`), the fleet tools fall back to a local SQLite file,
   `sqlite:///./sdt-fleet.db`.

   Run it in the checkout that is about to be scanned, or write the file
   elsewhere and name it in the scan configuration (`exceptions.file`).
4. `sdt scan` applies the file. The finding stays in `findings.json` marked
   `suppression`, cannot block, and is left out of the SonarQube import, the
   fleet register (which states how many were left out) and the Word report.

Each exported exception names the reviewer, repeats their reason and expires
180 days after the review (`--expire-days`), after which the finding comes back
for a fresh look. The export skips secret findings and prints how many it left
out. A finding is matched by fingerprint: if the flagged code changes, it is a
new finding and needs a new decision.

Decisions are stored per branch, but a fingerprint is the same on every branch.
The export takes the decisions of all branches by default, so a false positive
reviewed on `release/v1.0` is not asked again on `release/v1.1`. `--branch`
limits it to the decisions made on one branch.

## Secrets: what sdt changes about Gitleaks

Every secret scan runs with the sdt defaults in
[`internal/scanner/gitleaks_default.toml`](../internal/scanner/gitleaks_default.toml),
layered on top of the Gitleaks built-in rules. The file is compiled into the
binary; its digest is recorded in the scan plan.

**Not reported**

| Pattern | Why it is not a secret |
|---|---|
| `generic-api-key` in dependency lock files (`Podfile.lock`, `pubspec.lock`, `Gemfile.lock`, `composer.lock`, `Cargo.lock`, `Package.resolved`, `packages.lock.json`, `flake.lock`, `gradle.lockfile`) | Package checksums next to a package name containing `auth`, `key` or `token`. |
| A Google API key (`AIza…`) in `google-services.json`, `GoogleService-Info.plist` or `firebase_options.dart` | Firebase client configuration. The key identifies the app and ships inside it; it cannot be kept out of the build. Restrict it in the Google Cloud console (application and API restrictions) instead. |
| A CKEditor 5 license key (an ES256 JWT naming `proxy-event.ckeditor.com`) anywhere, including a Strapi content-type `schema.json` and the generated `types/generated/*.d.ts` | A public product key that ships in the client by design, not a credential. The `jwt` match carries the base64url of `ckeditor`; a genuine JWT without that marker is still reported. |
| JHipster's published default secrets (`my-secret-token-to-change-in-production…`, `my-secret-key-which-should-be-changed-in-production…`, plain or base64) reported as `generic-api-key`, e.g. the `client_secret` in JHipster's generated Gatling tests | Public placeholders from JHipster's templates, not credentials. A Spring configuration that still uses one is reported by `scp.yaml.spring.known-default-secret`, which states the actual risk: anyone can sign tokens with a published value. |
| A kebab-case slug reported as `generic-api-key` (lowercase words joined by hyphens, e.g. a content key `2024-year-end-event`) | An identifier or slug, not a credential. Scoped to `generic-api-key`, so dedicated token rules (AWS, Slack, GitHub, …) still fire; a mixed-case or high-entropy value is still reported. |

The Firebase exception is narrow on purpose: the same key in any other file is
still reported, and any other secret in those three files is still reported.

**One finding per secret.** A code rule for hard-coded credentials (CWE-798: a
private key block, an AWS key id, a literal password in a production profile)
often matches the line the secret scanner reports. The scan keeps the secret
scanner's finding, which carries the commit history and the secret handling,
and drops the code rule's copy on that line; the run's diagnostics say how many.
A code-rule finding on a line the secret scanner does not report is kept.

**One finding per taint flow.** A taint rule reports every sink a value
reaches: an upload's file name written to disk and then deleted in two cleanup
branches is one flaw at three lines. The code scanner records where each
finding's value came from (`--dataflow-traces`); the sinks of one source are
reported once, at the first, and its message ends with the other lines ("The
same value also reaches lines 195, 201."). Its fingerprint is the one it had,
so baselines and review decisions still match it. Sinks of different sources,
and a source reached through a call into another function, stay separate.

**Added**

| Rule | Reports |
|---|---|
| `sdt-url-embedded-credentials` | A password inside a connection URL, `scheme://user:password@host`, for database, cache, queue, FTP and HTTP schemes. |
| `sdt-jdbc-url-password` | A password passed as a JDBC URL parameter, `jdbc:…?password=…`. |
| `sdt-config-password` | A password or secret set as a literal in a configuration file (`.toml`, `.yaml`, `.properties`, `.ini`, `.conf`, `.env`, `.json`): a key ending in `password`, `passwd`, `pwd`, `pass`, `passphrase`, `requirepass` or `secret`, with a value of 6 to 11 characters, or a longer one with punctuation. |

The URL rules skip placeholders (`${VAR}`, `<password>`, `{{ var }}`, `%s`), a
small set of documentation values (`password`, `changeme`, `example`, …), and
local or documentation hosts (`localhost`, `127.0.0.1`, `example.com`).

`sdt-config-password` covers what `generic-api-key` cannot. That rule needs a
value of at least 10 characters from `[A-Za-z0-9_.=-]` with an entropy above
3.5, and 3.5 takes at least 12 different characters, so a password of 6 to 11
characters, or any password with other punctuation (`!`, `@`, `#`, …), was
never reported. A longer value made only of those characters after a
`password` or `secret` key is left to `generic-api-key`, so each secret is
reported once and keeps the identity it had. The rule skips references and
placeholders (`${VAR}`, `{{ … }}`, `ENC(…)`, `vault:`, `!vault`, YAML anchors,
paths, URLs, `CLIENT_SECRET`-style variable names), documentation and default
words (`changeme`, `changeit`, `postgres`, `true`, `your-…`, …), the names of
secrets kept elsewhere (`existingSecret`, `tlsSecret`, `imagePullSecret`) and
settings named after a password feature (`reset-password`, `forgot-password`).
Code is left to the code rules. A value of 12 or more characters with low
entropy and no punctuation is still missed by both rules.

**An example file that holds a real value.** A secret in a test, example or
documentation file is ranked one step lower. The report reads each reported
value (from the checkout, or from the commit the scanner reported) and compares
it with the other places a secret was found; when an example file holds the
same value as a file that is not an example, now or in git history, it is not
lowered, and Why says which file. Only a digest made with a key that exists for
one run is kept, never the value.

## Secrets: check a finding on your machine

Run a full scan from the repository root:

```bash
sdt scan --profile full --output /tmp/sdt-reports --cache /tmp/sdt-cache
```

Each secret finding in `/tmp/sdt-reports/findings.json` has the rule id, the
file, the line and, for a finding from history, the commit. The value itself is
redacted. To iterate on one file without the rest of the pipeline, run Gitleaks
with the exact configuration the scan used:

```bash
gitleaks detect --source . --no-git --redact \
  --config /tmp/sdt-cache/native/gitleaks-config.toml
```

Then decide which case you are in:

1. **It is a real credential.** Rotate it first, then move it to the CI secret
   store or a vault. Deleting the line does not help: a full scan reads git
   history, so the finding stays until the credential is rotated and the finding
   is recorded as accepted in the baseline.
2. **It is not a credential, and the pattern is specific to your repository**
   (mock datasets, generated test vectors). Add a `.gitleaks.toml` at the
   repository root:

   ```toml
   [extend]
   useDefault = true

   [allowlist]
   description = "mock dataset, no real credentials"
   paths = ['''(?:^|/)src/mock/''']
   ```

   The sdt defaults keep running on top of it. Three things to know:
   - Start paths with `(?:^|/)`, not `^`. Paths are absolute in a current-tree
     scan and relative in a history scan.
   - Use the global `[allowlist]` shown above. An allowlist that uses
     `targetRules` in the repository file is dropped by Gitleaks 8.30 when
     another configuration extends it.
   - A file with a catch-all allowlist is not used at all. A `paths`, `regexes`
     or `stopwords` entry is a catch-all when it lets every one of a few sample
     paths or values through: `'''.*'''`, `'''(.*)'''`, `'''.'''` and an empty
     string all are. sdt checks every allowlist in the file and in a file it
     names under `[extend] path`, and also refuses `useDefault = false` without
     rules of your own. The scan then runs without the repository file, and the
     run notes say why.
3. **It is not a credential, and any repository would hit it.** Propose a
   change to the sdt defaults (next section).

An inline `gitleaks:allow` comment only silences the commit that adds it. A
full-history scan still reports the earlier commits, so prefer a path allowlist.

To replace the sdt defaults entirely, set `scanners.gitleaks.config` in the
scan configuration or the `GITLEAKS_CONFIG` environment variable.

The catch-all check tests how patterns behave on sample values, so a pattern
written to let nearly everything through still passes it. Where the authors of
a pull request should not be able to change what secret scanning reports, set
`scanners.gitleaks.trustRepoConfig: false` in the scan configuration (or
`SDT_GITLEAKS_TRUST_REPO_CONFIG=0`): sdt then ignores the repository's
`.gitleaks.toml` entirely, including its allowlists.

## Secrets: change the defaults

1. Edit `internal/scanner/gitleaks_default.toml`. Keep an allowlist as narrow as
   the evidence: name the rule (`targetRules`), the file, and where possible the
   value shape.
2. Add the case to `TestGitleaksDefaultsCutNoiseAndKeepLeaks` in
   `internal/scanner/gitleaks_config_test.go`: one file that must stop being
   reported, and next to it one that must still be reported. Build values with
   `fakeSecret`, never paste a credential-shaped literal.
3. Run the tests. They execute the real Gitleaks binary and are skipped when it
   is not installed, so check the output says `PASS`, not `SKIP`:

   ```bash
   go test ./internal/scanner -run Gitleaks -v
   ```

4. Rebuild (`go build -o sdt ./cmd/sdt`) and rescan a repository that showed the
   false positive. Compare the secret findings per rule before and after; the
   only differences should be the ones you intended.

## Dependencies: reachability

Every dependency finding carries a `reachability` state, with a reason:

| State | Meaning |
|---|---|
| `reachable` | First-party source imports the package, or imports a package that depends on it (the reason names which). |
| `unreachable` | Nothing imports it and, for a transitive dependency, nothing imports any package that pulls it in. |
| `unknown` | It cannot be decided, so it is treated as a risk. |

A transitive dependency is never imported by name, so a missing import proves
nothing about it. It is decided from the lock file's dependency graph:

- **npm / Yarn / pnpm**: `package-lock.json` (any `lockfileVersion`, plus
  `npm-shrinkwrap.json`), `yarn.lock` (v1 and Berry v2+), and `pnpm-lock.yaml`
  (v6 and v9) are parsed together with the sibling `package.json` to trace
  transitive dependencies back to first-party imports. A package also counts as
  used when a `package.json` script runs it (a framework or build tool) or when
  source or configuration names it as a string (a module, plugin or preset).
  Imports in `.vue`, `.svelte` and `.astro` files are read.
- **Go**: a direct requirement that nothing imports is `unreachable`. A module
  marked `// indirect` in `go.mod` defaults to `unknown`. When `govulncheck` is
  installed and `SDT_GOVULNCHECK_DB` points to a local vulnerability database
  directory or `file://` URL, `sdt` also runs `govulncheck -mode=source -json`
  strictly offline (`GOPROXY=off`, `GOSUMDB=off`; remote `http://`/`https://`
  URLs are rejected) to upgrade Go CVEs (including indirect dependencies) to
  symbol-level `reachable` (with call-stack evidence) or `unreachable`.
- **Python**: `poetry.lock` (paired with `pyproject.toml`) is parsed as a
  transitive dependency graph so indirect packages pulled in by an imported
  direct dependency are marked `reachable`, and unused subtrees are marked
  `unreachable`. For other Python lock files, an unimported package is
  `unreachable` only when a manifest next to the lock file declares it as a
  direct dependency (`pyproject.toml`, `setup.cfg`, `setup.py`, `Pipfile`,
  `requirements.in`); a package appearing only in `requirements.txt` stays
  `unknown`. Common PyPI-to-import aliases (`PyJWT` → `jwt`, `python-jose` →
  `jose`, `pycryptodome` → `Crypto`, `python-dotenv` → `dotenv`, `PyYAML` →
  `yaml`, etc.) are mapped explicitly, and unmapped alias-prone distribution
  names (`py*`, `python-*`, `*-client`, namespace packages) fail safe to
  `unknown` rather than being marked `unreachable`.
- Other ecosystems are `unknown`.

`trivy-fs` also preserves CVSS scores/vectors, direct vs. indirect relationship,
and Trivy's development-dependency flag (`--list-all-pkgs`). Report priority
lowers development/test dependencies by one step only when static reachability
does not show shipped code importing them.

Expect most findings to stay `reachable`: an imported framework pulls in most
of the tree. `unreachable` mainly identifies build and test tooling that no
source file imports. Such a tool still runs on developer machines and in CI, so
an unreachable finding is lower priority, not a non-issue.

Reachability does not change the verdict unless the policy asks for it: the
built-in policy fails on every new critical dependency. To block only what is
not proven unreachable and warn on the rest, opt in with these two rules (rules
in a configuration file replace the built-in ones, so keep the secret, SAST and
IaC rules you rely on):

```yaml
policy:
  defaultAction: report
  rules:
    - id: block-new-critical-dependencies
      match:
        categories: [dependency-vulnerability, image-vulnerability]
        severities: [critical]
        baselineStates: [new, unknown]
        reachable: [reachable, unknown]
      action: fail
    - id: warn-unreachable-critical-dependencies
      match:
        categories: [dependency-vulnerability, image-vulnerability]
        severities: [critical]
        baselineStates: [new, unknown]
        reachable: [unreachable]
      action: warn
```

A rule that lists only `reachable` skips `unknown` findings, so list both. Try
the rules on your own repositories first and read what becomes a warning: a
package used in a way the analysis does not see would be demoted wrongly.

To check a finding, read its `reachability.reason` and `reachability.evidence`
(the importing file) in `findings.json`. If a package is reported `unreachable`
but is used, for example loaded by name from a configuration file, that is a
bug in the analysis: report it with the lock file entry rather than working
around it.
