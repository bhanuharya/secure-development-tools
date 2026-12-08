package endpoints_test

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bhanuharya/secure-development-tools/internal/config"
	"github.com/bhanuharya/secure-development-tools/internal/endpoints"
	"github.com/bhanuharya/secure-development-tools/internal/finding"
)

func TestAnalyzeWithRootBOLA_ActixWebAndLogFiltering(t *testing.T) {
	dir := t.TempDir()

	// Rust actix-web service with lifetimes, raw SQL strings, sibling module handler,
	// unused _auth: BearerAuth, and a safe peer handler.
	mustWriteFile(t, filepath.Join(dir, "svc-rust", "Cargo.toml"), "[package]\nname = \"broker\"\nversion = \"0.1.0\"\n")
	mustWriteFile(t, filepath.Join(dir, "svc-rust", "src", "main.rs"), `use actix_web::{get, web, App, HttpResponse};
use actix_web_httpauth::extractors::bearer::BearerAuth;

#[get("/api/orders/{orderId}")]
async fn get_order<'a>(path: web::Path<String>, pool: web::Data<PgPool>, _tag: &'a str) -> HttpResponse {
    let q = r#"SELECT * FROM orders WHERE id = $1"#;
    let row = sqlx::query(q).bind(path.into_inner()).fetch_one(pool.get_ref()).await;
    HttpResponse::Ok().json(row)
}

#[get("/api/positions/{positionId}")]
async fn get_position(_auth: BearerAuth, path: web::Path<String>, pool: web::Data<PgPool>) -> HttpResponse {
    let row = sqlx::query_as!(Position, "SELECT * FROM positions WHERE id = $1", path.into_inner())
        .fetch_one(pool.get_ref()).await;
    HttpResponse::Ok().json(row)
}

#[get("/api/wallets/{walletId}")]
async fn get_wallet(user: web::ReqData<UserClaims>, path: web::Path<String>, pool: web::Data<PgPool>) -> HttpResponse {
    let row = sqlx::query_as!(Wallet, "SELECT * FROM wallets WHERE id = $1 AND user_id = $2", path.into_inner(), user.sub)
        .fetch_one(pool.get_ref()).await;
    HttpResponse::Ok().json(row)
}

fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/api/accounts/{accountId}", web::delete().to(handlers::delete_account));
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-rust", "src", "handlers.rs"), `use actix_web::{web, HttpResponse};

pub async fn delete_account(path: web::Path<i64>, conn: web::Data<DbConn>) -> HttpResponse {
    let _ = diesel::delete(accounts::table.find(path.into_inner())).execute(&conn);
    HttpResponse::NoContent().finish()
}
`)

	// Express service where handler merely logs req.user.id without scoping query.
	mustWriteFile(t, filepath.Join(dir, "svc-js", "orders.js"), `router.get('/api/trades/:tradeId', async (req, res) => {
  logger.info('trade requested', { caller: req.user.id, tradeId: req.params.tradeId });
  const trade = await prisma.trade.findUnique({ where: { id: req.params.tradeId } });
  res.json(trade);
});
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: "svc-rust", Framework: "actix", Method: "GET", Path: "/api/orders/{orderId}", Handler: "get_order", File: "svc-rust/src/main.rs", Line: 4, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-rust", Framework: "actix", Method: "GET", Path: "/api/positions/{positionId}", Handler: "get_position", File: "svc-rust/src/main.rs", Line: 11, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "medium"},
			{Service: "svc-rust", Framework: "actix", Method: "GET", Path: "/api/wallets/{walletId}", Handler: "get_wallet", File: "svc-rust/src/main.rs", Line: 18, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-rust", Framework: "actix", Method: "DELETE", Path: "/api/accounts/{accountId}", Handler: "handlers::delete_account", File: "svc-rust/src/main.rs", Line: 26, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-js", Framework: "express", Method: "GET", Path: "/api/trades/{tradeId}", Handler: "inline", File: "svc-js/orders.js", Line: 1, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	got := map[string]*finding.Finding{}
	for _, f := range fs {
		if f.Rule.ID == endpoints.RuleBolaUnscopedObjectAccess {
			got[f.Metadata["endpoint"].(string)] = f
		}
	}
	want := []string{
		"GET /api/orders/{orderId}",
		"GET /api/positions/{positionId}",
		"DELETE /api/accounts/{accountId}",
		"GET /api/trades/{tradeId}",
	}
	if len(got) != len(want) {
		t.Fatalf("want %d BOLA findings, got %d: %+v", len(want), len(got), got)
	}
	for _, ep := range want {
		if _, ok := got[ep]; !ok {
			t.Errorf("missing expected BOLA finding for %s", ep)
		}
	}
	// Rust peer handler get_wallet binds ReqData<UserClaims> -> upgrades sibling confidence to high.
	if got["GET /api/orders/{orderId}"].Confidence != "high" {
		t.Errorf("actix order BOLA confidence = %q, want high", got["GET /api/orders/{orderId}"].Confidence)
	}
	// State-changing DELETE on Rust sibling handler must be high severity.
	if got["DELETE /api/accounts/{accountId}"].Severity.Canonical != finding.SevHigh {
		t.Errorf("actix DELETE BOLA severity = %q, want high", got["DELETE /api/accounts/{accountId}"].Severity.Canonical)
	}
	// Safe wallet handler must NOT be flagged.
	if _, ok := got["GET /api/wallets/{walletId}"]; ok {
		t.Errorf("safe actix handler binding UserClaims must not be flagged")
	}
}

func TestAnalyzeWithRootWebhooksWithoutSignatureCheck(t *testing.T) {
	dir := t.TempDir()

	// Express: one unsigned payment callback, one Stripe-verified webhook, one OAuth callback.
	mustWriteFile(t, filepath.Join(dir, "svc-js", "webhooks.js"), `router.post('/webhooks/payment', async (req, res) => {
  await creditDeposit(req.body.accountId, req.body.amount);
  res.sendStatus(200);
});
router.post('/webhooks/stripe', async (req, res) => {
  const sig = req.headers['stripe-signature'];
  const event = stripe.webhooks.constructEvent(req.rawBody, sig, process.env.WEBHOOK_SECRET);
  await handleEvent(event);
  res.sendStatus(200);
});
router.post('/oauth/callback', async (req, res) => {
  await finishOAuth(req.body.code);
  res.sendStatus(200);
});
`)

	// Go: one unsigned partner notify, one middleware-verified callback.
	mustWriteFile(t, filepath.Join(dir, "svc-go", "callbacks.go"), `package main
func handlePartnerNotify(c *gin.Context) {
	processSettlement(c.Request.Body)
	c.Status(200)
}
func handleVerifiedCallback(c *gin.Context) {
	processSettlement(c.Request.Body)
	c.Status(200)
}
`)

	// Rust actix-web: one unsigned callback, one ring::hmac verified callback.
	mustWriteFile(t, filepath.Join(dir, "svc-rust", "Cargo.toml"), "[package]\nname = \"cb\"\nversion = \"0.1.0\"\n")
	mustWriteFile(t, filepath.Join(dir, "svc-rust", "src", "cb.rs"), `#[post("/callbacks/broker")]
async fn broker_cb(body: web::Bytes) -> HttpResponse {
    settle(body).await;
    HttpResponse::Ok().finish()
}
#[post("/callbacks/signed")]
async fn signed_cb(req: HttpRequest, body: web::Bytes) -> HttpResponse {
    let sig = req.headers().get("X-Signature");
    let _ = ring::hmac::verify(&key, &body, sig);
    HttpResponse::Ok().finish()
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: "svc-js", Framework: "express", Method: "POST", Path: "/webhooks/payment", Handler: "inline", File: "svc-js/webhooks.js", Line: 1, Protection: endpoints.ProtPublic, Evidence: []string{"webhooks.js:1 no gate"}, Confidence: "high"},
			{Service: "svc-js", Framework: "express", Method: "POST", Path: "/webhooks/stripe", Handler: "inline", File: "svc-js/webhooks.js", Line: 5, Protection: endpoints.ProtPublic, Evidence: []string{"webhooks.js:5 no gate"}, Confidence: "high"},
			{Service: "svc-js", Framework: "express", Method: "POST", Path: "/oauth/callback", Handler: "inline", File: "svc-js/webhooks.js", Line: 11, Protection: endpoints.ProtPublic, Evidence: []string{"webhooks.js:11 no gate"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "POST", Path: "/api/notify", Handler: "handlePartnerNotify", File: "svc-go/callbacks.go", Line: 2, Protection: endpoints.ProtPublic, Evidence: []string{"callbacks.go:2 no gate"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "POST", Path: "/api/partner/callback", Handler: "handleVerifiedCallback", File: "svc-go/callbacks.go", Line: 6, Protection: endpoints.ProtPublic, Evidence: []string{"routes.go:4 middleware verifyWebhookSignature (does not match the gate list)"}, Confidence: "high"},
			{Service: "svc-rust", Framework: "actix", Method: "POST", Path: "/callbacks/broker", Handler: "broker_cb", File: "svc-rust/src/cb.rs", Line: 1, Protection: endpoints.ProtPublic, Evidence: []string{"cb.rs:1 no gate"}, Confidence: "high"},
			{Service: "svc-rust", Framework: "actix", Method: "POST", Path: "/callbacks/signed", Handler: "signed_cb", File: "svc-rust/src/cb.rs", Line: 6, Protection: endpoints.ProtPublic, Evidence: []string{"cb.rs:6 no gate"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	got := map[string]*finding.Finding{}
	for _, f := range fs {
		if f.Rule.ID == endpoints.RuleWebhookWithoutSignatureCheck {
			got[f.Metadata["endpoint"].(string)] = f
		}
	}
	want := []string{
		"POST /webhooks/payment",
		"POST /api/notify",
		"POST /callbacks/broker",
	}
	if len(got) != len(want) {
		t.Fatalf("want %d webhook findings, got %d: %+v", len(want), len(got), got)
	}
	for _, ep := range want {
		f, ok := got[ep]
		if !ok {
			t.Errorf("missing expected webhook finding for %s", ep)
			continue
		}
		if f.Confidence != "high" {
			t.Errorf("%s: want high confidence (peer webhook verifies signatures), got %q", ep, f.Confidence)
		}
		if !strings.Contains(f.Message, "Peer handler") {
			t.Errorf("%s: expected peer note in message: %s", ep, f.Message)
		}
	}
}

func TestWriteOpenAPI(t *testing.T) {
	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{
				Service: "payments", Framework: "spring-mvc", Method: "POST",
				Path: "/orders/{orderId}", ExternalPath: "/broker/api/orders/{orderId}",
				Handler: "OrderController.create", File: "OrderController.java", Line: 20,
				Protection: endpoints.ProtRole, Roles: []string{"TRADER"}, Confidence: "high",
			},
			{
				Service: ".", Framework: "actix", Method: "GET",
				Path: "/health", Handler: "health", File: "src/main.rs", Line: 10,
				Protection: endpoints.ProtPublic, Confidence: "high",
			},
			{
				Service: ".", Framework: "gin", Method: "ANY",
				Path: "/legacy/{id}", Handler: "legacy", File: "main.go", Line: 15,
				Protection: endpoints.ProtAuthenticated, Confidence: "medium",
			},
		},
	}

	var buf bytes.Buffer
	if err := endpoints.Write(&buf, inv, "openapi"); err != nil {
		t.Fatalf("Write openapi: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid OpenAPI JSON: %v\n%s", err, buf.String())
	}
	if doc["openapi"] != "3.0.3" {
		t.Fatalf("openapi version = %v, want 3.0.3", doc["openapi"])
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatalf("missing paths object")
	}
	// ExternalPath must be used when set.
	orders, ok := paths["/broker/api/orders/{orderId}"].(map[string]any)
	if !ok {
		t.Fatalf("expected external path /broker/api/orders/{orderId}, got keys: %v", paths)
	}
	postOp := orders["post"].(map[string]any)
	if postOp["x-sdt-protection"] != "role" {
		t.Errorf("x-sdt-protection = %v, want role", postOp["x-sdt-protection"])
	}
	params := postOp["parameters"].([]any)
	if len(params) != 1 || params[0].(map[string]any)["name"] != "orderId" {
		t.Errorf("unexpected parameters: %v", params)
	}
	// ANY expands to standard HTTP verbs.
	legacy := paths["/legacy/{id}"].(map[string]any)
	for _, m := range []string{"get", "post", "put", "patch", "delete"} {
		if _, ok := legacy[m]; !ok {
			t.Errorf("ANY route missing method %s", m)
		}
	}
	// Public route has explicit empty security array; protected route requires bearerAuth.
	if sec, ok := postOp["security"].([]any); !ok || len(sec) != 1 {
		t.Errorf("protected route security = %#v, want 1 bearerAuth requirement", postOp["security"])
	}
	healthGet := paths["/health"].(map[string]any)["get"].(map[string]any)
	if sec, ok := healthGet["security"].([]any); !ok || len(sec) != 0 {
		t.Errorf("public route security = %#v, want explicit empty array []", healthGet["security"])
	}
	if _, ok := doc["components"].(map[string]any)["securitySchemes"]; !ok {
		t.Errorf("expected components.securitySchemes.bearerAuth")
	}
}
