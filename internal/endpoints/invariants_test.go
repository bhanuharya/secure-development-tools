package endpoints_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bhanuharya/secure-development-tools/internal/config"
	"github.com/bhanuharya/secure-development-tools/internal/endpoints"
	"github.com/bhanuharya/secure-development-tools/internal/finding"
	"github.com/bhanuharya/secure-development-tools/internal/policy"
)

func TestParseInvariantsValidationFailsClosed(t *testing.T) {
	badCases := map[string]string{
		"unknown field": `
apiVersion: secure-dev/invariants/v1alpha1
kind: SecurityInvariants
bogusKey: true
`,
		"wrong apiVersion": `
apiVersion: secure-dev/invariants/v99
kind: SecurityInvariants
`,
		"duplicate id": `
apiVersion: secure-dev/invariants/v1alpha1
kind: SecurityInvariants
routeInvariants:
  - id: dup
    paths: ["/api/**"]
  - id: dup
    paths: ["/admin/**"]
`,
		"invalid minProtection": `
apiVersion: secure-dev/invariants/v1alpha1
kind: SecurityInvariants
routeInvariants:
  - id: bad-prot
    paths: ["/api/**"]
    minProtection: supersecret
`,
		"relative path": `
apiVersion: secure-dev/invariants/v1alpha1
kind: SecurityInvariants
routeInvariants:
  - id: rel-path
    paths: ["api/**"]
`,
		"bad evidence regex": `
apiVersion: secure-dev/invariants/v1alpha1
kind: SecurityInvariants
routeInvariants:
  - id: bad-re
    paths: ["/api/**"]
    requireEvidence: ["[unclosed"]
`,
	}
	for name, raw := range badCases {
		t.Run(name, func(t *testing.T) {
			if _, err := endpoints.ParseInvariants([]byte(raw), "test.yaml"); err == nil {
				t.Fatalf("expected error for %s, got nil", name)
			}
		})
	}
}

func TestAnalyzeWithRootEnforcesSecurityInvariantsAndBlocksPolicy(t *testing.T) {
	dir := t.TempDir()

	// Write .secure-dev/invariants.yaml
	mustWriteFile(t, filepath.Join(dir, endpoints.RepoInvariantsFile), `
apiVersion: secure-dev/invariants/v1alpha1
kind: SecurityInvariants
routeInvariants:
  - id: ledger-role-and-idempotency
    description: Ledger mutations require LEDGER_WRITER role, no GET, and idempotency middleware.
    paths: ["/api/v1/ledger/**"]
    forbidMethods: [GET, ANY]
    minProtection: role
    requireRoles: [LEDGER_WRITER, FINANCE_ADMIN]
    requireEvidence: ["Idempotency"]
    severity: error
    cwe: ["CWE-862", "CWE-841"]
  - id: orders-require-principal
    paths: ["/api/v1/orders/**"]
    minProtection: authenticated
    requirePrincipalCheck: true
    severity: error
    cwe: ["CWE-639"]
`)

	// Write handler file: one handler delegates without touching caller principal, one binds principal.
	mustWriteFile(t, filepath.Join(dir, "handlers.go"), `package main
func getOrderNoPrincipal(c *gin.Context) {
	c.JSON(200, service.FetchOrder(c.Param("orderId")))
}
func getOrderWithPrincipal(c *gin.Context) {
	uid := c.Get("userID")
	c.JSON(200, service.FetchOrderForUser(c.Param("orderId"), uid))
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			// Violates ledger invariant: wrong role + missing Idempotency evidence
			{
				Service: ".", Framework: "gin", Method: "POST", Path: "/api/v1/ledger/payout",
				Handler: "createPayout", File: "handlers.go", Line: 10,
				Protection: endpoints.ProtRole, Roles: []string{"SUPPORT"},
				Evidence: []string{`routes.go:4 middleware RequireRole("SUPPORT")`}, Confidence: "high",
			},
			// Satisfies ledger invariant completely
			{
				Service: ".", Framework: "gin", Method: "POST", Path: "/api/v1/ledger/transfer",
				Handler: "createTransfer", File: "handlers.go", Line: 11,
				Protection: endpoints.ProtRole, Roles: []string{"LEDGER_WRITER"},
				Evidence: []string{`routes.go:5 middleware RequireRole("LEDGER_WRITER")`, `routes.go:6 middleware IdempotencyKey`}, Confidence: "high",
			},
			// Violates orders-require-principal (opaque service call wouldn't trigger heuristic BOLA,
			// but explicit repo invariant catches missing caller principal!)
			{
				Service: ".", Framework: "gin", Method: "GET", Path: "/api/v1/orders/{orderId}",
				Handler: "getOrderNoPrincipal", File: "handlers.go", Line: 2,
				Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high",
			},
			// Satisfies orders-require-principal
			{
				Service: ".", Framework: "gin", Method: "GET", Path: "/api/v1/orders/{orderId}/receipt",
				Handler: "getOrderWithPrincipal", File: "handlers.go", Line: 5,
				Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high",
			},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	var invFindings []*finding.Finding
	for _, f := range fs {
		if f.Rule.ID == endpoints.RuleInvariantViolated {
			f.BaselineState = finding.StateNew
			invFindings = append(invFindings, f)
		}
	}
	if len(invFindings) != 2 {
		t.Fatalf("want 2 invariant findings, got %d: %+v", len(invFindings), invFindings)
	}
	if !strings.Contains(invFindings[0].Message, "orders-require-principal") {
		t.Errorf("expected orders-require-principal violation first (line 2), got: %s", invFindings[0].Message)
	}
	if !strings.Contains(invFindings[1].Message, "ledger-role-and-idempotency") || !strings.Contains(invFindings[1].Message, "Idempotency") {
		t.Errorf("expected ledger-role-and-idempotency violation citing Idempotency, got: %s", invFindings[1].Message)
	}

	// Verify invariant breaches (severity=error -> canonical high, baselineState=new) block default policy.
	out := policy.Evaluate(config.Defaults(), invFindings)
	if out.Status != "policy_failed" || len(out.Blockers) != 2 {
		t.Fatalf("expected 2 policy blockers, got status=%s blockers=%d", out.Status, len(out.Blockers))
	}
}

func TestExampleInvariantsFileParsesCleanly(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".secure-dev", "invariants.yaml.example"))
	if err != nil {
		t.Fatalf("read example invariants: %v", err)
	}
	doc, err := endpoints.ParseInvariants(raw, ".secure-dev/invariants.yaml.example")
	if err != nil {
		t.Fatalf("example invariants must validate cleanly: %v", err)
	}
	if len(doc.RouteInvariants) == 0 || len(doc.DomainInvariants) == 0 {
		t.Fatalf("example invariants should include both routeInvariants and domainInvariants")
	}
}

func TestRequirePrincipalCheckFailsClosedOnUnresolvedAndChecksActix(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, endpoints.RepoInvariantsFile), `
apiVersion: secure-dev/invariants/v1alpha1
kind: SecurityInvariants
routeInvariants:
  - id: accounts-require-principal
    paths: ["/api/accounts/**"]
    minProtection: authenticated
    requirePrincipalCheck: true
    severity: error
    cwe: ["CWE-639"]
`)
	// Go file where the handler named in the route does not exist locally (unresolved).
	mustWriteFile(t, filepath.Join(dir, "routes.go"), "package main\nfunc register() {}\n")
	// Express file where the handler is imported from another module (unresolved).
	mustWriteFile(t, filepath.Join(dir, "routes.js"), "const { getAccount } = require('./handlers');\nrouter.get('/api/accounts/:id', getAccount);\n")
	// Rust actix file with one handler missing principal, one binding Claims, and one unresolved.
	mustWriteFile(t, filepath.Join(dir, "Cargo.toml"), "[package]\nname = \"broker\"\nversion = \"0.1.0\"\n")
	mustWriteFile(t, filepath.Join(dir, "src", "routes.rs"), `use actix_web::{get, web, HttpResponse};

#[get("/api/accounts/{accountId}")]
async fn get_account_unsafe(path: web::Path<String>) -> HttpResponse {
    let _ = fetch_account(&path);
    HttpResponse::Ok().finish()
}

#[get("/api/accounts/{accountId}/safe")]
async fn get_account_safe(path: web::Path<String>, user: web::ReqData<UserClaims>) -> HttpResponse {
    let _ = fetch_account_for(&path, &user.sub);
    HttpResponse::Ok().finish()
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			// Unresolved Go handler -> must FAIL CLOSED with "could not check"
			{Service: ".", Framework: "gin", Method: "GET", Path: "/api/accounts/{id}", Handler: "missingHandler", File: "routes.go", Line: 2, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Unresolved Express imported handler -> must FAIL CLOSED with "could not check"
			{Service: ".", Framework: "express", Method: "GET", Path: "/api/accounts/{id}", Handler: "getAccount", File: "routes.js", Line: 2, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Rust actix unsafe handler -> must fail with missing principal
			{Service: ".", Framework: "actix", Method: "GET", Path: "/api/accounts/{accountId}", Handler: "get_account_unsafe", File: "src/routes.rs", Line: 3, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Rust actix safe handler -> must PASS
			{Service: ".", Framework: "actix", Method: "GET", Path: "/api/accounts/{accountId}/safe", Handler: "get_account_safe", File: "src/routes.rs", Line: 9, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Rust actix missing handler -> must FAIL CLOSED with "could not check"
			{Service: ".", Framework: "actix", Method: "DELETE", Path: "/api/accounts/{accountId}", Handler: "handlers::missing_delete", File: "src/routes.rs", Line: 1, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	byKey := map[string]*finding.Finding{}
	for _, f := range fs {
		if f.Rule.ID == endpoints.RuleInvariantViolated {
			key := f.Location.Path + ":" + f.Metadata["endpoint"].(string)
			byKey[key] = f
		}
	}
	if len(byKey) != 4 {
		t.Fatalf("want 4 invariant findings (3 unresolved + 1 unsafe actix), got %d: %+v", len(byKey), byKey)
	}
	for _, unresolvedKey := range []string{
		"routes.go:GET /api/accounts/{id}",
		"routes.js:GET /api/accounts/{id}",
		"src/routes.rs:DELETE /api/accounts/{accountId}",
	} {
		f, ok := byKey[unresolvedKey]
		if !ok {
			t.Errorf("missing fail-closed finding for %s", unresolvedKey)
			continue
		}
		if !strings.Contains(f.Message, "could not check") {
			t.Errorf("%s: expected 'could not check' in message, got: %s", unresolvedKey, f.Message)
		}
	}
	if f, ok := byKey["src/routes.rs:GET /api/accounts/{accountId}"]; !ok {
		t.Errorf("missing actix unsafe principal finding")
	} else if !strings.Contains(f.Message, "does not reference authenticated caller") {
		t.Errorf("actix unsafe message = %q", f.Message)
	}
	if _, ok := byKey["src/routes.rs:GET /api/accounts/{accountId}/safe"]; ok {
		t.Errorf("safe actix handler binding ReqData<UserClaims> must not be flagged")
	}
}
