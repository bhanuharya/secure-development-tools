package endpoints_test

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bhanuharya/secure-development-tools/internal/config"
	"github.com/bhanuharya/secure-development-tools/internal/endpoints"
	"github.com/bhanuharya/secure-development-tools/internal/finding"
)

func TestAnalyzeWithRootBOLA_OneHopCrossFileDelegation(t *testing.T) {
	dir := t.TempDir()

	// 1. Spring Java: Controller -> OrderService interface -> OrderServiceImpl
	mustWriteFile(t, filepath.Join(dir, "svc-java", "pom.xml"), "<project/>")
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "OrderService.java"), `package com.example;
public interface OrderService {
    Order getOrder(String orderId);
    Order getOwnedOrder(String orderId);
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "OrderServiceImpl.java"), `package com.example;
public class OrderServiceImpl implements OrderService {
    public Order getOrder(String orderId) {
        return orderRepo.findById(orderId).orElseThrow();
    }

    public Order getOwnedOrder(String orderId) {
        String user = SecurityContextHolder.getContext().getAuthentication().getName();
        return orderRepo.findByIdAndUserId(orderId, user).orElseThrow();
    }
}
`)
	// Two unrelated classes both define ambiguousLookup to test ambiguity soundness.
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "AlphaHelper.java"), `package com.example;
public class AlphaHelper {
    public Order ambiguousLookup(String orderId) {
        return orderRepo.findById(orderId).orElseThrow();
    }
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "BetaHelper.java"), `package com.example;
public class BetaHelper {
    public Order ambiguousLookup(String orderId) {
        return orderRepo.findById(orderId).orElseThrow();
    }
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "OrderController.java"), `package com.example;
public class OrderController {
    private final OrderService orderService;

    @GetMapping("/api/orders/{orderId}")
    public Order getOrder(@PathVariable String orderId) {
        return orderService.getOrder(orderId);
    }

    @GetMapping("/api/orders/{orderId}/owned")
    public Order getOwned(@PathVariable String orderId) {
        return orderService.getOwnedOrder(orderId);
    }

    @GetMapping("/api/orders/{orderId}/ambiguous")
    public Order getAmbiguous(@PathVariable String orderId) {
        return ambiguousLookup(orderId);
    }
}
`)

	// 2. Go: handler -> OrderService method in another file
	mustWriteFile(t, filepath.Join(dir, "svc-go", "go.mod"), "module example.com/svcgo\ngo 1.22\n")
	mustWriteFile(t, filepath.Join(dir, "svc-go", "handler.go"), `package main
type Handler struct {
	svc *AccountService
}

func (h *Handler) GetAccount(c *gin.Context) {
	acc := h.svc.LoadAccount(c.Param("accountId"))
	c.JSON(200, acc)
}

func (h *Handler) GetOwnedAccount(c *gin.Context) {
	acc := h.svc.LoadOwnedAccount(c.Request.Context(), c.Param("accountId"))
	c.JSON(200, acc)
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-go", "account_service.go"), `package main
type AccountService struct{}

func (s *AccountService) LoadAccount(id string) Account {
	var acc Account
	db.First(&acc, id)
	return acc
}

func (s *AccountService) LoadOwnedAccount(ctx context.Context, id string) Account {
	uid := userFromContext(ctx)
	var acc Account
	db.Where("id = ? AND user_id = ?", id, uid).First(&acc)
	return acc
}
`)

	// 3. TypeScript / NestJS: controller -> injected service
	mustWriteFile(t, filepath.Join(dir, "svc-ts", "package.json"), `{"name":"svc-ts"}`)
	mustWriteFile(t, filepath.Join(dir, "svc-ts", "tickets.controller.ts"), `import { TicketService } from './ticket.service';
export class TicketsController {
  constructor(private readonly ticketService: TicketService) {}

  @Get('/api/tickets/:ticketId')
  async getTicket(@Param('ticketId') ticketId: string) {
    return this.ticketService.fetchTicket(ticketId);
  }
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-ts", "ticket.service.ts"), `export class TicketService {
  async fetchTicket(ticketId: string) {
    return prisma.ticket.findUnique({ where: { id: ticketId } });
  }
}
`)

	// 4. Python / FastAPI: route -> imported service module
	mustWriteFile(t, filepath.Join(dir, "svc-py", "pyproject.toml"), "[project]\nname = \"svc-py\"\n")
	mustWriteFile(t, filepath.Join(dir, "svc-py", "routes.py"), `from services import wallet_service

@router.get("/api/wallets/{wallet_id}")
def get_wallet(wallet_id: int, db = Depends(get_db)):
    return wallet_service.fetch_wallet(db, wallet_id)
`)
	mustWriteFile(t, filepath.Join(dir, "svc-py", "services", "wallet_service.py"), `def fetch_wallet(db, wallet_id: int):
    return db.query(Wallet).filter(Wallet.id == wallet_id).first()
`)

	// 5. Rust / actix-web: route -> module service function
	mustWriteFile(t, filepath.Join(dir, "svc-rs", "Cargo.toml"), "[package]\nname = \"svc-rs\"\nversion = \"0.1.0\"\n")
	mustWriteFile(t, filepath.Join(dir, "svc-rs", "src", "routes.rs"), `use actix_web::{get, web, HttpResponse};

#[get("/api/positions/{position_id}")]
async fn get_position(path: web::Path<String>, pool: web::Data<PgPool>) -> HttpResponse {
    let pos = position_service::load_position(&pool, &path).await;
    HttpResponse::Ok().json(pos)
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-rs", "src", "position_service.rs"), `pub async fn load_position(pool: &PgPool, position_id: &str) -> Position {
    sqlx::query_as!(Position, "SELECT * FROM positions WHERE id = $1", position_id)
        .fetch_one(pool)
        .await
        .unwrap()
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			// Spring
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/orders/{orderId}", Handler: "OrderController.getOrder", File: "svc-java/src/main/java/OrderController.java", Line: 5, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/orders/{orderId}/owned", Handler: "OrderController.getOwned", File: "svc-java/src/main/java/OrderController.java", Line: 10, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/orders/{orderId}/ambiguous", Handler: "OrderController.getAmbiguous", File: "svc-java/src/main/java/OrderController.java", Line: 15, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Go
			{Service: "svc-go", Framework: "gin", Method: "GET", Path: "/api/accounts/{accountId}", Handler: "GetAccount", File: "svc-go/handler.go", Line: 6, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "GET", Path: "/api/accounts/{accountId}/owned", Handler: "GetOwnedAccount", File: "svc-go/handler.go", Line: 11, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// NestJS
			{Service: "svc-ts", Framework: "nestjs", Method: "GET", Path: "/api/tickets/{ticketId}", Handler: "TicketsController.getTicket", File: "svc-ts/tickets.controller.ts", Line: 5, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// FastAPI
			{Service: "svc-py", Framework: "fastapi", Method: "GET", Path: "/api/wallets/{wallet_id}", Handler: "get_wallet", File: "svc-py/routes.py", Line: 3, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Actix
			{Service: "svc-rs", Framework: "actix", Method: "GET", Path: "/api/positions/{position_id}", Handler: "get_position", File: "svc-rs/src/routes.rs", Line: 3, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}

	got := map[string]*finding.Finding{}
	for _, f := range fs {
		if f.Rule.ID != endpoints.RuleBolaUnscopedObjectAccess {
			t.Fatalf("unexpected non-BOLA finding: %+v", f)
		}
		got[f.Metadata["endpoint"].(string)] = f
	}

	wantAccess := map[string]string{
		"GET /api/orders/{orderId}":        "orderService.getOrder -> findById",
		"GET /api/accounts/{accountId}":    "svc.LoadAccount -> db.First",
		"GET /api/tickets/{ticketId}":      "ticketService.fetchTicket -> findUnique",
		"GET /api/wallets/{wallet_id}":     "wallet_service.fetch_wallet -> db.query",
		"GET /api/positions/{position_id}": "position_service::load_position -> sqlx::query_as!",
	}
	if len(got) != len(wantAccess) {
		t.Fatalf("want %d 1-hop BOLA findings, got %d: %+v", len(wantAccess), len(got), got)
	}
	for ep, want := range wantAccess {
		f, ok := got[ep]
		if !ok {
			t.Errorf("missing expected 1-hop BOLA finding for %s", ep)
			continue
		}
		if da, _ := f.Metadata["dataAccess"].(string); da != want {
			t.Errorf("%s: dataAccess = %q, want %q", ep, da, want)
		}
	}
	// Spring and Go had a 1-hop service-bound peer -> high confidence!
	for _, ep := range []string{"GET /api/orders/{orderId}", "GET /api/accounts/{accountId}"} {
		if got[ep].Confidence != "high" {
			t.Errorf("%s: expected high confidence from service-bound peer, got %q", ep, got[ep].Confidence)
		}
	}
	// Ambiguous lookup and owned service methods must NOT be flagged.
	for _, safeEP := range []string{
		"GET /api/orders/{orderId}/owned",
		"GET /api/orders/{orderId}/ambiguous",
		"GET /api/accounts/{accountId}/owned",
	} {
		if _, bad := got[safeEP]; bad {
			t.Errorf("unexpected BOLA finding on safe/ambiguous endpoint %s", safeEP)
		}
	}
}

func TestInvariantsRequirePrincipalCheckAcceptsOneHopServiceCheck(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, endpoints.RepoInvariantsFile), `
apiVersion: secure-dev/invariants/v1alpha1
kind: SecurityInvariants
routeInvariants:
  - id: orders-require-principal
    paths: ["/api/orders/**"]
    minProtection: authenticated
    requirePrincipalCheck: true
    severity: error
    cwe: ["CWE-639"]
`)
	mustWriteFile(t, filepath.Join(dir, "OrderServiceImpl.java"), `package com.example;
public class OrderServiceImpl implements OrderService {
    public Order getOwned(String orderId) {
        String caller = SecurityContextHolder.getContext().getAuthentication().getName();
        return orderRepo.findByIdAndUserId(orderId, caller).orElseThrow();
    }
    public Order getUnscoped(String orderId) {
        return orderRepo.findById(orderId).orElseThrow();
    }
}
`)
	mustWriteFile(t, filepath.Join(dir, "OrderController.java"), `package com.example;
public class OrderController {
    private final OrderService orderService;

    @GetMapping("/api/orders/{orderId}/safe")
    public Order safe(@PathVariable String orderId) {
        return orderService.getOwned(orderId);
    }

    @GetMapping("/api/orders/{orderId}/unsafe")
    public Order unsafe(@PathVariable String orderId) {
        return orderService.getUnscoped(orderId);
    }
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: ".", Framework: "spring-mvc", Method: "GET", Path: "/api/orders/{orderId}/safe", Handler: "OrderController.safe", File: "OrderController.java", Line: 5, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: ".", Framework: "spring-mvc", Method: "GET", Path: "/api/orders/{orderId}/unsafe", Handler: "OrderController.unsafe", File: "OrderController.java", Line: 10, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	var invFindings []*finding.Finding
	for _, f := range fs {
		if f.Rule.ID == endpoints.RuleInvariantViolated {
			invFindings = append(invFindings, f)
		}
	}
	if len(invFindings) != 1 {
		t.Fatalf("want 1 invariant finding (only unsafe route), got %d: %+v", len(invFindings), invFindings)
	}
	if ep, _ := invFindings[0].Metadata["endpoint"].(string); ep != "GET /api/orders/{orderId}/unsafe" {
		t.Errorf("expected unsafe route violation, got %q", ep)
	}
}

func TestAnalyzeWithRootBOLA_QueryAndBodyObjectIDs(t *testing.T) {
	dir := t.TempDir()

	// Express: query param orderId, body param orderId, plus negative catalog symbolId and word "valid".
	mustWriteFile(t, filepath.Join(dir, "svc-js", "orders.js"), `router.get('/api/orders', async (req, res) => {
  const order = await prisma.order.findUnique({ where: { id: req.query.orderId } });
  res.json(order);
});
router.post('/api/orders/cancel', async (req, res) => {
  const { orderId } = req.body;
  await prisma.order.deleteOne({ id: orderId });
  res.json({ ok: true });
});
router.get('/api/quotes', async (req, res) => {
  const q = await prisma.quote.findUnique({ where: { symbol: req.query.symbolId, valid: req.query.valid } });
  res.json(q);
});
`)

	// Go: JSON body binding req.AccountID
	mustWriteFile(t, filepath.Join(dir, "svc-go", "routes.go"), `package main
func register(api Router) {
	api.POST("/api/accounts/close", func(c *gin.Context) {
		var req CloseAccountReq
		_ = c.ShouldBindJSON(&req)
		db.Delete(&Account{}, req.AccountID)
	})
}
`)

	// Spring: @RequestParam("invoiceId")
	mustWriteFile(t, filepath.Join(dir, "svc-java", "InvoiceController.java"), `package com.example;
public class InvoiceController {
    @GetMapping("/api/invoices")
    public Invoice getInvoice(@RequestParam("invoiceId") String invoiceId) {
        return invoiceRepo.findById(invoiceId).orElseThrow();
    }
}
`)

	// Python: request.args.get("wallet_id")
	mustWriteFile(t, filepath.Join(dir, "svc-py", "routes.py"), `@app.route("/api/wallets")
def get_wallet():
    wid = request.args.get("wallet_id")
    return db.query(Wallet).filter(Wallet.id == wid).first()
`)

	// Rust: web::Json<CancelReq> body.transfer_id
	mustWriteFile(t, filepath.Join(dir, "svc-rs", "src", "routes.rs"), `use actix_web::{post, web, HttpResponse};

#[post("/api/transfers/cancel")]
async fn cancel_transfer(body: web::Json<CancelReq>, pool: web::Data<PgPool>) -> HttpResponse {
    let _ = sqlx::query!("DELETE FROM transfers WHERE id = $1", body.transfer_id).execute(pool.get_ref()).await;
    HttpResponse::Ok().finish()
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: "svc-js", Framework: "express", Method: "GET", Path: "/api/orders", Handler: "inline", File: "svc-js/orders.js", Line: 1, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-js", Framework: "express", Method: "POST", Path: "/api/orders/cancel", Handler: "inline", File: "svc-js/orders.js", Line: 5, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-js", Framework: "express", Method: "GET", Path: "/api/quotes", Handler: "inline", File: "svc-js/orders.js", Line: 10, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "POST", Path: "/api/accounts/close", Handler: "func", File: "svc-go/routes.go", Line: 3, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/invoices", Handler: "InvoiceController.getInvoice", File: "svc-java/InvoiceController.java", Line: 3, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-py", Framework: "flask", Method: "GET", Path: "/api/wallets", Handler: "get_wallet", File: "svc-py/routes.py", Line: 1, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-rs", Framework: "actix", Method: "POST", Path: "/api/transfers/cancel", Handler: "cancel_transfer", File: "svc-rs/src/routes.rs", Line: 3, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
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

	wantParams := map[string]string{
		"GET /api/orders":            "orderId",
		"POST /api/orders/cancel":    "orderId",
		"POST /api/accounts/close":   "accountID",
		"GET /api/invoices":          "invoiceId",
		"GET /api/wallets":           "wallet_id",
		"POST /api/transfers/cancel": "transfer_id",
	}
	if len(got) != len(wantParams) {
		t.Fatalf("want %d query/body BOLA findings, got %d: %+v", len(wantParams), len(got), got)
	}
	for ep, wantParam := range wantParams {
		f, ok := got[ep]
		if !ok {
			t.Errorf("missing expected query/body BOLA finding for %s", ep)
			continue
		}
		if src, _ := f.Metadata["paramSource"].(string); src != "query/body" {
			t.Errorf("%s: paramSource = %q, want %q", ep, src, "query/body")
		}
		if !strings.Contains(f.Message, "query/body object parameter "+wantParam) {
			t.Errorf("%s: unexpected message: %s", ep, f.Message)
		}
	}
	if _, bad := got["GET /api/quotes"]; bad {
		t.Errorf("catalog/non-ID query params (symbolId, valid) must NOT trigger BOLA")
	}
}

func TestAnalyzeWithRootOpenAPIDrift(t *testing.T) {
	dir := t.TempDir()

	// Checked-in OpenAPI 3.0.3 spec under svc-orders/docs/openapi.yaml
	mustWriteFile(t, filepath.Join(dir, "svc-orders", "docs", "openapi.yaml"), `openapi: 3.0.3
info:
  title: Orders API
  version: 1.0.0
servers:
  - url: https://api.example.com/api/v1
paths:
  /orders/{id}:
    get:
      summary: Get order
    post:
      summary: Update order
  /orders:
    get:
      summary: List orders
`)
	// sdt's own generated endpoints-openapi.json in svc-nospec must be ignored.
	mustWriteFile(t, filepath.Join(dir, "svc-nospec", "endpoints-openapi.json"), `{"openapi":"3.0.3","paths":{"/other":{"get":{}}}}`)
	// A third-party partner client OpenAPI spec checked in for SDK codegen (0 overlap
	// with svc-client's own server routes) must NOT generate false-positive drift noise.
	mustWriteFile(t, filepath.Join(dir, "svc-client", "docs", "partner-bank-openapi.yaml"), `openapi: 3.0.3
info:
  title: External Partner Bank API
  version: 2.0.0
paths:
  /partner/v2/disbursements:
    post:
      summary: External disbursement
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			// Documented (matches server basePath /api/v1 + different param name {orderId} vs {id})
			{Service: "svc-orders", Framework: "gin", Method: "GET", Path: "/api/v1/orders/{orderId}", Handler: "getOrder", File: "svc-orders/routes.go", Line: 10, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Documented (direct spec path without basePath)
			{Service: "svc-orders", Framework: "gin", Method: "POST", Path: "/orders/{orderId}", Handler: "updateOrder", File: "svc-orders/routes.go", Line: 11, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Operational / docs / CORS / denied -> skipped
			{Service: "svc-orders", Framework: "gin", Method: "GET", Path: "/healthz", Handler: "health", File: "svc-orders/routes.go", Line: 12, Protection: endpoints.ProtPublic, Confidence: "high"},
			{Service: "svc-orders", Framework: "gin", Method: "GET", Path: "/metrics", Handler: "metrics", File: "svc-orders/routes.go", Line: 13, Protection: endpoints.ProtPublic, Confidence: "high"},
			{Service: "svc-orders", Framework: "gin", Method: "GET", Path: "/swagger-ui/index.html", Handler: "swagger", File: "svc-orders/routes.go", Line: 14, Protection: endpoints.ProtPublic, Confidence: "high"},
			{Service: "svc-orders", Framework: "gin", Method: "OPTIONS", Path: "/api/v1/orders", Handler: "preflight", File: "svc-orders/routes.go", Line: 15, Protection: endpoints.ProtPublic, Confidence: "high"},
			{Service: "svc-orders", Framework: "gin", Method: "DELETE", Path: "/api/v1/orders/{orderId}/blocked", Handler: "blocked", File: "svc-orders/routes.go", Line: 16, Protection: endpoints.ProtDenied, Confidence: "high"},
			// Undocumented shadow path -> FLAGGED
			{Service: "svc-orders", Framework: "gin", Method: "POST", Path: "/api/v1/orders/{orderId}/force-cancel", Handler: "forceCancel", File: "svc-orders/routes.go", Line: 20, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Path exists in spec, but DELETE method is missing -> FLAGGED
			{Service: "svc-orders", Framework: "gin", Method: "DELETE", Path: "/api/v1/orders/{orderId}", Handler: "deleteOrder", File: "svc-orders/routes.go", Line: 21, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Different service in monorepo with no hand-authored OpenAPI spec -> 0 drift findings!
			{Service: "svc-nospec", Framework: "gin", Method: "POST", Path: "/api/v1/quotes", Handler: "createQuote", File: "svc-nospec/routes.go", Line: 5, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Service with only an external partner client OpenAPI spec (0 overlap) -> 0 drift findings!
			{Service: "svc-client", Framework: "gin", Method: "GET", Path: "/api/v1/portfolio", Handler: "getPortfolio", File: "svc-client/routes.go", Line: 5, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}

	got := map[string]*finding.Finding{}
	for _, f := range fs {
		if f.Rule.ID == endpoints.RuleUndocumentedRoute {
			got[f.Metadata["endpoint"].(string)] = f
		}
	}
	wantFlagged := []string{
		"POST /api/v1/orders/{orderId}/force-cancel",
		"DELETE /api/v1/orders/{orderId}",
	}
	if len(got) != len(wantFlagged) {
		t.Fatalf("want %d OpenAPI drift findings, got %d: %+v", len(wantFlagged), len(got), got)
	}
	for _, ep := range wantFlagged {
		f, ok := got[ep]
		if !ok {
			t.Errorf("missing expected drift finding for %s", ep)
			continue
		}
		if sp, _ := f.Metadata["specFile"].(string); sp != "svc-orders/docs/openapi.yaml" {
			t.Errorf("%s: specFile = %q, want %q", ep, sp, "svc-orders/docs/openapi.yaml")
		}
		if len(f.Rule.CWE) == 0 || f.Rule.CWE[0] != "CWE-1059" {
			t.Errorf("%s: CWE = %v, want [CWE-1059]", ep, f.Rule.CWE)
		}
	}
}

func TestAnalyzeWithRootBOLA_GoSiblingRoutesToHandlerToService(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "go.mod"), "module example.com/app\ngo 1.22\n")
	// routes.go only registers the handler; the struct field `svc *LedgerService` lives in handler.go.
	mustWriteFile(t, filepath.Join(dir, "routes.go"), `package main
func register(api Router, h *Handler) {
	api.GET("/api/ledger/:entryId", h.GetEntry)
}
`)
	mustWriteFile(t, filepath.Join(dir, "handler.go"), `package main
type Handler struct {
	svc *LedgerService
}

func (h *Handler) GetEntry(c *gin.Context) {
	c.JSON(200, h.svc.GetEntry(c.Param("entryId")))
}
`)
	mustWriteFile(t, filepath.Join(dir, "ledger_service.go"), `package main
type LedgerService struct{}

func (s *LedgerService) GetEntry(id string) Entry {
	var e Entry
	db.First(&e, id)
	return e
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: ".", Framework: "gin", Method: "GET", Path: "/api/ledger/{entryId}", Handler: "h.GetEntry", File: "routes.go", Line: 3, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	if len(fs) != 1 || fs[0].Rule.ID != endpoints.RuleBolaUnscopedObjectAccess {
		t.Fatalf("want 1 BOLA finding across routes.go -> handler.go -> ledger_service.go, got: %+v", fs)
	}
	if da, _ := fs[0].Metadata["dataAccess"].(string); da != "svc.GetEntry -> db.First" {
		t.Errorf("dataAccess = %q, want %q", da, "svc.GetEntry -> db.First")
	}
}

func TestAnalyzeWithRootBOLA_AuditFieldsDoNotSilenceOneHopOrInvariants(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, endpoints.RepoInvariantsFile), `
apiVersion: secure-dev/invariants/v1alpha1
kind: SecurityInvariants
routeInvariants:
  - id: orders-require-principal
    paths: ["/api/orders/**"]
    minProtection: authenticated
    requirePrincipalCheck: true
    severity: error
    cwe: ["CWE-639"]
`)
	mustWriteFile(t, filepath.Join(dir, "svc-java", "pom.xml"), "<project/>")
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "OrderService.java"), `package com.example;
public interface OrderService {
    Order updateUnsafeAuditOnly(Long id, OrderDto dto);
    void deleteUnsafeAuditOnly(Long id);
    Order updateSafeByOwner(Long id, OrderDto dto);
    Order updateSafeWithCompare(Long id, OrderDto dto);
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "OrderServiceImpl.java"), `package com.example;
public class OrderServiceImpl implements OrderService {
    public Order updateUnsafeAuditOnly(Long id, OrderDto dto) {
        Order order = orderRepo.findById(id).orElseThrow();
        String currentUser = SecurityUtils.getCurrentUserLogin().orElse("system");
        if (currentUser != null) {
            order.setLastModifiedBy(currentUser);
            order.setUpdatedBy(currentUser);
        }
        order.setNotes(dto.getNotes());
        return orderRepo.save(order);
    }

    public void deleteUnsafeAuditOnly(Long id) {
        Order order = orderRepo.findById(id).orElseThrow();
        SecurityUtils.getCurrentUserLogin().ifPresent(order::setDeletedBy);
        orderRepo.deleteById(id);
    }

    public Order updateSafeByOwner(Long id, OrderDto dto) {
        String currentUser = SecurityUtils.getCurrentUserLogin().orElseThrow();
        Order order = orderRepo.findByIdAndOwnerId(id, currentUser).orElseThrow();
        order.setLastModifiedBy(currentUser);
        return orderRepo.save(order);
    }

    public Order updateSafeWithCompare(Long id, OrderDto dto) {
        Order order = orderRepo.findById(id).orElseThrow();
        String currentUser = SecurityUtils.getCurrentUserLogin().orElseThrow();
        if (!order.getOwnerId().equals(currentUser)) {
            throw new AccessDeniedException("forbidden");
        }
        order.setLastModifiedBy(currentUser);
        return orderRepo.save(order);
    }
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "OrderController.java"), `package com.example;
public class OrderController {
    private final OrderService orderService;

    @PutMapping("/api/orders/{orderId}/audit-only")
    public Order updateAuditOnly(@PathVariable Long orderId, @RequestBody OrderDto dto) {
        return orderService.updateUnsafeAuditOnly(orderId, dto);
    }

    @DeleteMapping("/api/orders/{orderId}/audit-only")
    public void deleteAuditOnly(@PathVariable Long orderId) {
        orderService.deleteUnsafeAuditOnly(orderId);
    }

    @PutMapping("/api/orders/{orderId}/owned-query")
    public Order updateOwnedQuery(@PathVariable Long orderId, @RequestBody OrderDto dto) {
        return orderService.updateSafeByOwner(orderId, dto);
    }

    @PutMapping("/api/orders/{orderId}/owned-compare")
    public Order updateOwnedCompare(@PathVariable Long orderId, @RequestBody OrderDto dto) {
        return orderService.updateSafeWithCompare(orderId, dto);
    }
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: "svc-java", Framework: "spring-mvc", Method: "PUT", Path: "/api/orders/{orderId}/audit-only", Handler: "OrderController.updateAuditOnly", File: "svc-java/src/main/java/OrderController.java", Line: 5, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "DELETE", Path: "/api/orders/{orderId}/audit-only", Handler: "OrderController.deleteAuditOnly", File: "svc-java/src/main/java/OrderController.java", Line: 10, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "PUT", Path: "/api/orders/{orderId}/owned-query", Handler: "OrderController.updateOwnedQuery", File: "svc-java/src/main/java/OrderController.java", Line: 15, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "PUT", Path: "/api/orders/{orderId}/owned-compare", Handler: "OrderController.updateOwnedCompare", File: "svc-java/src/main/java/OrderController.java", Line: 20, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}

	bola := map[string]*finding.Finding{}
	invs := map[string]*finding.Finding{}
	for _, f := range fs {
		ep, _ := f.Metadata["endpoint"].(string)
		switch f.Rule.ID {
		case endpoints.RuleBolaUnscopedObjectAccess:
			bola[ep] = f
		case endpoints.RuleInvariantViolated:
			invs[ep] = f
		}
	}

	for _, wantEP := range []string{
		"PUT /api/orders/{orderId}/audit-only",
		"DELETE /api/orders/{orderId}/audit-only",
	} {
		if _, ok := bola[wantEP]; !ok {
			t.Errorf("audit-only service must still trigger BOLA for %s (got %v)", wantEP, bola)
		}
		if _, ok := invs[wantEP]; !ok {
			t.Errorf("audit-only service must still violate requirePrincipalCheck for %s (got %v)", wantEP, invs)
		}
	}
	for _, safeEP := range []string{
		"PUT /api/orders/{orderId}/owned-query",
		"PUT /api/orders/{orderId}/owned-compare",
	} {
		if _, bad := bola[safeEP]; bad {
			t.Errorf("owner-scoped service must not trigger BOLA for %s", safeEP)
		}
		if _, bad := invs[safeEP]; bad {
			t.Errorf("owner-scoped service must not violate requirePrincipalCheck for %s", safeEP)
		}
	}
}

func TestAnalyzeWithRootBOLA_BrokerageAccountIdentifiers(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "svc-go", "go.mod"), "module example.com/broker\ngo 1.22\n")
	mustWriteFile(t, filepath.Join(dir, "svc-go", "routes.go"), `package main
func register(api Router) {
	api.GET("/api/holdings", func(c *gin.Context) {
		acnt := c.Query("account_no")
		var h Holding
		db.First(&h, acnt)
		c.JSON(200, h)
	})
	api.GET("/api/accounts/:acntNo", func(c *gin.Context) {
		var a Account
		db.First(&a, c.Param("acntNo"))
		c.JSON(200, a)
	})
	api.GET("/api/clients", func(c *gin.Context) {
		code := c.Query("clientCode")
		var cl Client
		db.First(&cl, code)
		c.JSON(200, cl)
	})
	api.GET("/api/client-by-id", func(c *gin.Context) {
		cid := c.Query("client_id")
		var cl Client
		db.First(&cl, cid)
		c.JSON(200, cl)
	})
	api.GET("/api/cif-lookup", func(c *gin.Context) {
		cif := c.Query("cifNo")
		var cl Client
		db.First(&cl, cif)
		c.JSON(200, cl)
	})
	api.GET("/api/sid-lookup", func(c *gin.Context) {
		sid := c.Query("sid")
		var cl Client
		db.First(&cl, sid)
		c.JSON(200, cl)
	})
	api.GET("/api/by-account-number", func(c *gin.Context) {
		num := c.Query("accountNumber")
		var a Account
		db.First(&a, num)
		c.JSON(200, a)
	})
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: "svc-go", Framework: "gin", Method: "GET", Path: "/api/holdings", Handler: "func", File: "svc-go/routes.go", Line: 3, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "GET", Path: "/api/accounts/{acntNo}", Handler: "func", File: "svc-go/routes.go", Line: 9, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "GET", Path: "/api/clients", Handler: "func", File: "svc-go/routes.go", Line: 14, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "GET", Path: "/api/client-by-id", Handler: "func", File: "svc-go/routes.go", Line: 20, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "GET", Path: "/api/cif-lookup", Handler: "func", File: "svc-go/routes.go", Line: 26, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "GET", Path: "/api/sid-lookup", Handler: "func", File: "svc-go/routes.go", Line: 32, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-go", Framework: "gin", Method: "GET", Path: "/api/by-account-number", Handler: "func", File: "svc-go/routes.go", Line: 38, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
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
	for _, rt := range inv.Routes {
		ep := rt.Method + " " + rt.Path
		if _, ok := got[ep]; !ok {
			t.Errorf("expected brokerage identifier BOLA finding for %s", ep)
		}
	}
}

func TestAnalyzeWithRootBOLA_ReferenceDataAndBackOfficeStaffRoutes(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "svc-java", "pom.xml"), "<project/>")
	// Reference-data models with NO owner-like fields.
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "RiskCategory.java"), `package com.example;
public class RiskCategory {
    private Long id;
    private String code;
    private String name;
    private String createdBy;
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "QuestionChoice.java"), `package com.example;
public class QuestionChoice {
    private Long id;
    private Long questionId;
    private String label;
    private int weight;
}
`)
	// A config-named model that DOES have an owner-like field (customerId): must stay reported!
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "AlertConfig.java"), `package com.example;
public class AlertConfig {
    private Long id;
    private Long customerId;
    private boolean enabled;
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "LookupService.java"), `package com.example;
public class LookupService {
    public RiskCategory findCategory(Long id) {
        return riskCategoryRepository.findById(id).orElseThrow();
    }
    public QuestionChoice findChoice(Long id) {
        return questionChoiceRepository.findById(id).orElseThrow();
    }
    public AlertConfig findAlertConfig(Long id) {
        return alertConfigRepository.findById(id).orElseThrow();
    }
    public Portfolio findPortfolio(Long id) {
        return portfolioRepository.findById(id).orElseThrow();
    }
    public Portfolio findOwnedPortfolio(Long id) {
        String caller = SecurityUtils.getCurrentUserLogin().orElseThrow();
        return portfolioRepository.findByIdAndOwnerId(id, caller).orElseThrow();
    }
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-java", "src", "main", "java", "AppController.java"), `package com.example;
public class AppController {
    private final LookupService lookupService;

    @GetMapping("/api/risk-categories/{id}")
    public RiskCategory getCategory(@PathVariable Long id) {
        return lookupService.findCategory(id);
    }

    @GetMapping("/api/question-choices/{choiceId}")
    public QuestionChoice getChoice(@PathVariable Long choiceId) {
        return lookupService.findChoice(choiceId);
    }

    @GetMapping("/api/alert-configs/{id}")
    public AlertConfig getAlertConfig(@PathVariable Long id) {
        return lookupService.findAlertConfig(id);
    }

    @GetMapping("/api/back-office/portfolios/{portfolioId}")
    public Portfolio getBackOfficePortfolio(@PathVariable Long portfolioId) {
        return lookupService.findPortfolio(portfolioId);
    }

    @GetMapping("/api/back-office/portfolios/{portfolioId}/unrestricted-gate")
    public Portfolio getBackOfficeGenericAuth(@PathVariable Long portfolioId) {
        return lookupService.findPortfolio(portfolioId);
    }

    @GetMapping("/api/portfolios/{portfolioId}/mine")
    public Portfolio getOwned(@PathVariable Long portfolioId) {
        return lookupService.findOwnedPortfolio(portfolioId);
    }
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/risk-categories/{id}", Handler: "AppController.getCategory", File: "svc-java/src/main/java/AppController.java", Line: 5, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/question-choices/{choiceId}", Handler: "AppController.getChoice", File: "svc-java/src/main/java/AppController.java", Line: 10, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/alert-configs/{id}", Handler: "AppController.getAlertConfig", File: "svc-java/src/main/java/AppController.java", Line: 15, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/back-office/portfolios/{portfolioId}", Handler: "AppController.getBackOfficePortfolio", File: "svc-java/src/main/java/AppController.java", Line: 20, Protection: endpoints.ProtAuthenticated, Evidence: []string{"routes.go:8 middleware EnsureTokenBackOfficeValidity on group /api/back-office"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/back-office/portfolios/{portfolioId}/unrestricted-gate", Handler: "AppController.getBackOfficeGenericAuth", File: "svc-java/src/main/java/AppController.java", Line: 25, Protection: endpoints.ProtAuthenticated, Evidence: []string{"routes.go:9 middleware VerifyToken"}, Confidence: "high"},
			{Service: "svc-java", Framework: "spring-mvc", Method: "GET", Path: "/api/portfolios/{portfolioId}/mine", Handler: "AppController.getOwned", File: "svc-java/src/main/java/AppController.java", Line: 30, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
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

	// Owner-less reference data tables must be suppressed.
	for _, refEP := range []string{
		"GET /api/risk-categories/{id}",
		"GET /api/question-choices/{choiceId}",
	} {
		if _, bad := got[refEP]; bad {
			t.Errorf("reference data without owner fields should not be reported: %s", refEP)
		}
	}
	// AlertConfig has a customerId field, so it MUST still be reported.
	if f, ok := got["GET /api/alert-configs/{id}"]; !ok || f.Confidence != "high" {
		t.Errorf("AlertConfig with customerId field must be reported at high confidence, got %+v", f)
	}
	// Back-office route behind a staff/back-office gate must have confidence lowered to low.
	if f, ok := got["GET /api/back-office/portfolios/{portfolioId}"]; !ok || f.Confidence != "low" {
		t.Errorf("back-office staff route must have low confidence, got %+v", f)
	}
	// Back-office route behind a generic token check (not staff/role) must stay high confidence.
	if f, ok := got["GET /api/back-office/portfolios/{portfolioId}/unrestricted-gate"]; !ok || f.Confidence != "high" {
		t.Errorf("back-office route with generic auth must not be lowered, got %+v", f)
	}
}

func TestAnalyzeWithRootBOLA_RegressionGuardBodyUserIdCredentialUpdates(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "svc-account", "pom.xml"), "<project/>")
	mustWriteFile(t, filepath.Join(dir, "svc-account", "src", "main", "java", "AccountCredentialService.java"), `package com.example;
public class AccountCredentialService {
    public User updatePassword(UpdatePasswordDto dto) {
        User user = userRepository.findById(dto.getUserId()).orElseThrow();
        String actor = SecurityUtils.getCurrentUserLogin().orElse("system");
        user.setPasswordHash(hasher.encode(dto.getPassword()));
        user.setLastModifiedBy(actor);
        return userRepository.save(user);
    }
}
`)
	mustWriteFile(t, filepath.Join(dir, "svc-account", "src", "main", "java", "AccountProfileController.java"), `package com.example;
public class AccountProfileController {
    private final AccountCredentialService accountCredentialService;

    @PutMapping("/api/profile/phone")
    public User updatePhone(@RequestBody UpdatePhoneDto dto) {
        User user = userRepository.findById(dto.getUserId()).orElseThrow();
        user.setPhone(dto.getPhone());
        return userRepository.save(user);
    }

    @PutMapping("/api/profile/email")
    public void resetEmail(@RequestBody UpdateEmailDto dto) {
        userRepository.deleteById(dto.getUserId());
    }

    @PutMapping("/api/profile/password")
    public User updatePassword(@RequestBody UpdatePasswordDto dto) {
        return accountCredentialService.updatePassword(dto);
    }

    @PutMapping("/api/profile/pin")
    public User updatePin(@RequestBody UpdatePinDto dto) {
        User user = userRepository.findById(dto.getUserId()).orElseThrow();
        String currentUser = SecurityUtils.getCurrentUserLogin().orElse("system");
        user.setPinHash(hasher.encode(dto.getPin()));
        user.setUpdatedBy(currentUser);
        return userRepository.save(user);
    }
}
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: "svc-account", Framework: "spring-mvc", Method: "PUT", Path: "/api/profile/phone", Handler: "AccountProfileController.updatePhone", File: "svc-account/src/main/java/AccountProfileController.java", Line: 5, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-account", Framework: "spring-mvc", Method: "PUT", Path: "/api/profile/email", Handler: "AccountProfileController.resetEmail", File: "svc-account/src/main/java/AccountProfileController.java", Line: 12, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-account", Framework: "spring-mvc", Method: "PUT", Path: "/api/profile/password", Handler: "AccountProfileController.updatePassword", File: "svc-account/src/main/java/AccountProfileController.java", Line: 17, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: "svc-account", Framework: "spring-mvc", Method: "PUT", Path: "/api/profile/pin", Handler: "AccountProfileController.updatePin", File: "svc-account/src/main/java/AccountProfileController.java", Line: 22, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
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
	wantEPs := []string{
		"PUT /api/profile/phone",
		"PUT /api/profile/email",
		"PUT /api/profile/password",
		"PUT /api/profile/pin",
	}
	if len(got) != len(wantEPs) {
		t.Fatalf("want %d body-userId credential BOLA findings, got %d: %+v", len(wantEPs), len(got), got)
	}
	for _, ep := range wantEPs {
		f := got[ep]
		if f.Severity.Canonical != finding.SevHigh {
			t.Errorf("%s: severity = %q, want high", ep, f.Severity.Canonical)
		}
		if f.Metadata["impact"] != "account-takeover" {
			t.Errorf("%s: impact = %v, want account-takeover", ep, f.Metadata["impact"])
		}
		if f.Metadata["paramSource"] != "query/body" {
			t.Errorf("%s: paramSource = %v, want query/body", ep, f.Metadata["paramSource"])
		}
		if f.Confidence == "low" {
			t.Errorf("%s: confidence must not be lowered to low", ep)
		}
	}
}

func TestAnalyzeWithRootOpenAPIDrift_TwoSpecsSubfolderAndBasePath(t *testing.T) {
	dir := t.TempDir()
	// Root spec using OpenAPI 3 with templated server URL + gateway prefix.
	mustWriteFile(t, filepath.Join(dir, "openapi.json"), `{
  "openapi": "3.0.3",
  "info": {"title": "Public API", "version": "1.0.0"},
  "servers": [{"url": "https://{env}.example.com:{port}/gateway/api/v1"}],
  "paths": {
    "/orders": {"get": {"summary": "List orders"}},
    "/orders/{id}": {"get": {"summary": "Get order"}}
  }
}`)
	// Second spec sitting in a subfolder with Swagger 2.0 basePath.
	mustWriteFile(t, filepath.Join(dir, "app", "api", "admin-spec.yaml"), `swagger: "2.0"
info:
  title: Admin API
  version: "2.0"
basePath: /api/v2
paths:
  /reports:
    get:
      summary: List reports
  /reports/{reportId}:
    post:
      summary: Rebuild report
`)
	// openapi-generator metadata must be excluded and never parsed as a spec.
	mustWriteFile(t, filepath.Join(dir, ".openapi-generator", "openapi.json"), `{"openapi":"3.0.3","paths":{"/generator-only":{"get":{}}}}`)
	mustWriteFile(t, filepath.Join(dir, ".openapi-generator-ignore"), "*.md\n")

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			// Documented in root openapi.json (matched with gateway prefix stripped to /api/v1)
			{Service: ".", Framework: "gin", Method: "GET", Path: "/api/v1/orders", Handler: "listOrders", File: "app/routes.go", Line: 10, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Documented in root openapi.json (matched with full server basePath stripped to /orders/{id})
			{Service: ".", Framework: "gin", Method: "GET", Path: "/orders/{orderId}", Handler: "getOrder", File: "app/routes.go", Line: 11, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			// Documented in subfolder app/api/admin-spec.yaml (with basePath /api/v2)
			{Service: ".", Framework: "gin", Method: "GET", Path: "/api/v2/reports", Handler: "listReports", File: "app/routes.go", Line: 12, Protection: endpoints.ProtRole, Roles: []string{"ADMIN"}, Evidence: []string{"role"}, Confidence: "high"},
			{Service: ".", Framework: "gin", Method: "POST", Path: "/api/v2/reports/{id}", Handler: "rebuildReport", File: "app/routes.go", Line: 13, Protection: endpoints.ProtRole, Roles: []string{"ADMIN"}, Evidence: []string{"role"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	for _, f := range fs {
		if f.Rule.ID == endpoints.RuleUndocumentedRoute {
			t.Fatalf("expected zero drift findings when routes are covered across both specs, got: %+v", f)
		}
	}

	// Add one undocumented role-protected route (must be low) and one undocumented public route (must be medium).
	inv.Routes = append(inv.Routes,
		endpoints.Route{Service: ".", Framework: "gin", Method: "DELETE", Path: "/api/v2/reports/{id}", Handler: "deleteReport", File: "app/routes.go", Line: 20, Protection: endpoints.ProtRole, Roles: []string{"ADMIN"}, Evidence: []string{"role"}, Confidence: "high"},
		endpoints.Route{Service: ".", Framework: "gin", Method: "GET", Path: "/api/v1/public-catalog", Handler: "publicCatalog", File: "app/routes.go", Line: 21, Protection: endpoints.ProtPublic, Confidence: "high"},
	)
	fs2, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	got := map[string]*finding.Finding{}
	for _, f := range fs2 {
		if f.Rule.ID == endpoints.RuleUndocumentedRoute {
			got[f.Metadata["endpoint"].(string)] = f
		}
	}
	if len(got) != 2 {
		t.Fatalf("want 2 drift findings, got %d: %+v", len(got), got)
	}
	if got["DELETE /api/v2/reports/{id}"].Severity.Canonical != finding.SevLow {
		t.Errorf("authenticated/role undocumented route severity = %q, want low", got["DELETE /api/v2/reports/{id}"].Severity.Canonical)
	}
	if got["GET /api/v1/public-catalog"].Severity.Canonical != finding.SevMedium {
		t.Errorf("public undocumented route severity = %q, want medium", got["GET /api/v1/public-catalog"].Severity.Canonical)
	}
}

func TestAnalyzeWithRootOpenAPIDrift_SparseSpecEmitsOneSummary(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "docs", "openapi.yaml"), `openapi: 3.0.3
info:
  title: Partial API
  version: 1.0.0
paths:
  /api/orders:
    get:
      summary: List orders
  /api/orders/{id}:
    get:
      summary: Get order
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: ".", Framework: "gin", Method: "GET", Path: "/api/orders", Handler: "list", File: "routes.go", Line: 10, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: ".", Framework: "gin", Method: "GET", Path: "/api/orders/{id}", Handler: "get", File: "routes.go", Line: 11, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: ".", Framework: "gin", Method: "POST", Path: "/api/orders", Handler: "create", File: "routes.go", Line: 12, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: ".", Framework: "gin", Method: "PUT", Path: "/api/orders/{id}", Handler: "update", File: "routes.go", Line: 13, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: ".", Framework: "gin", Method: "DELETE", Path: "/api/orders/{id}", Handler: "del", File: "routes.go", Line: 14, Protection: endpoints.ProtRole, Roles: []string{"ADMIN"}, Evidence: []string{"role"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	var drift []*finding.Finding
	for _, f := range fs {
		if f.Rule.ID == endpoints.RuleUndocumentedRoute {
			drift = append(drift, f)
		}
	}
	if len(drift) != 1 {
		t.Fatalf("sparse spec (<50%% documented) must emit exactly 1 summary finding, got %d: %+v", len(drift), drift)
	}
	if !strings.Contains(drift[0].Message, "2 of 5 routes are documented") {
		t.Errorf("summary message = %q, want '2 of 5 routes are documented'", drift[0].Message)
	}
	if drift[0].Metadata["summary"] != true {
		t.Errorf("expected metadata summary=true, got %+v", drift[0].Metadata)
	}
	if drift[0].Severity.Canonical != finding.SevLow {
		t.Errorf("all-authenticated sparse spec summary severity = %q, want low", drift[0].Severity.Canonical)
	}
}

func TestAnalyzeWithRootOpenAPIDrift_GatewayRelativeCustomerSpecMatchesAppPrefix(t *testing.T) {
	dir := t.TempDir()
	// Spec 1: internal spec written with the app's own /api/v1 prefix.
	mustWriteFile(t, filepath.Join(dir, "docs", "internal-openapi.yaml"), `openapi: 3.0.3
info:
  title: Internal API
  version: 1.0.0
paths:
  /api/v1/admin/jobs:
    get:
      summary: List jobs
`)
	// Spec 2: customer-facing spec whose paths are relative to an API gateway
	// mount (/v1/svc/core), while the service code serves /api/v1/...
	mustWriteFile(t, filepath.Join(dir, "docs", "customer-openapi.yaml"), `openapi: 3.0.3
info:
  title: Customer API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1/svc/core
paths:
  /catalog-items/list:
    get:
      summary: List catalog items
  /catalog-items/{itemId}:
    get:
      summary: Get catalog item
`)

	inv := &endpoints.Inventory{
		Schema: endpoints.Schema,
		Root:   ".",
		Routes: []endpoints.Route{
			{Service: ".", Framework: "spring-mvc", Method: "GET", Path: "/api/v1/admin/jobs", Handler: "listJobs", File: "Controller.java", Line: 10, Protection: endpoints.ProtRole, Roles: []string{"ADMIN"}, Evidence: []string{"role"}, Confidence: "high"},
			{Service: ".", Framework: "spring-mvc", Method: "GET", Path: "/api/v1/catalog-items/list", Handler: "listCatalog", File: "Controller.java", Line: 20, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
			{Service: ".", Framework: "spring-mvc", Method: "GET", Path: "/api/v1/catalog-items/{id}", Handler: "getCatalog", File: "Controller.java", Line: 30, Protection: endpoints.ProtAuthenticated, Evidence: []string{"auth"}, Confidence: "high"},
		},
	}

	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	for _, f := range fs {
		if f.Rule.ID == endpoints.RuleUndocumentedRoute {
			t.Fatalf("expected customer gateway-relative spec to match /api/v1 code routes with zero drift findings, got: %+v", f)
		}
	}

	// Verify conflicting API versions do NOT falsely match: /api/v2/admin/jobs
	// must NOT match /api/v1/admin/jobs in internal-openapi.yaml.
	inv.Routes = append(inv.Routes, endpoints.Route{
		Service: ".", Framework: "spring-mvc", Method: "GET", Path: "/api/v2/admin/jobs",
		Handler: "listJobsV2", File: "Controller.java", Line: 40,
		Protection: endpoints.ProtRole, Roles: []string{"ADMIN"}, Evidence: []string{"role"}, Confidence: "high",
	})
	fs2, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	var drift []*finding.Finding
	for _, f := range fs2 {
		if f.Rule.ID == endpoints.RuleUndocumentedRoute {
			drift = append(drift, f)
		}
	}
	if len(drift) != 1 || drift[0].Metadata["endpoint"] != "GET /api/v2/admin/jobs" {
		t.Fatalf("expected only GET /api/v2/admin/jobs to be reported as undocumented, got: %+v", drift)
	}
}

func TestAnalyzeWithRootBOLA_ScalesLinearlyOn440JavaRoutes(t *testing.T) {
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "pom.xml"), "<project/>")

	var padLines strings.Builder
	for k := 0; k < 60; k++ {
		fmt.Fprintf(&padLines, "    private String field%d;\n", k)
	}
	padding := padLines.String()

	for i := 0; i < 200; i++ {
		mustWriteFile(t, filepath.Join(dir, "src", "main", "java", "com", "example", fmt.Sprintf("Domain%03dService.java", i)), fmt.Sprintf(`package com.example;
public class Domain%03dService {
%s
    public Record%03d getById(Long id) {
        return repo%03d.findById(id).orElseThrow();
    }
    public Record%03d updateItem(Long id, UpdateDto dto) {
        Record%03d r = repo%03d.findById(id).orElseThrow();
        r.setLastModifiedBy(SecurityUtils.getCurrentUserLogin().orElse("system"));
        return repo%03d.save(r);
    }
    public Record%03d getOwned(Long id) {
        String caller = SecurityUtils.getCurrentUserLogin().orElseThrow();
        return repo%03d.findByIdAndOwnerId(id, caller).orElseThrow();
    }
}
`, i, padding, i, i, i, i, i, i, i, i))
	}

	var routes []endpoints.Route
	for c := 0; c < 44; c++ {
		var sb strings.Builder
		fmt.Fprintf(&sb, "package com.example;\npublic class Controller%02d {\n", c)
		fmt.Fprintf(&sb, "    private final Domain%03dService domain%03dService;\n", c, c)
		line := 4
		for r := 0; r < 10; r++ {
			method := "GET"
			ann := "@GetMapping"
			path := fmt.Sprintf("/api/v1/domain-%02d/items-%d/{itemId}", c, r)
			if r%3 == 1 {
				method = "PUT"
				ann = "@PutMapping"
			}
			fmt.Fprintf(&sb, "    %s(%q)\n", ann, path)
			fmt.Fprintf(&sb, "    public ResponseEntity<Object> handle%d(@PathVariable Long itemId, @RequestBody UpdateDto dto) {\n", r)
			fmt.Fprintf(&sb, "        log.info(\"handling {}\", itemId);\n")
			fmt.Fprintf(&sb, "        validator.check(dto);\n")
			fmt.Fprintf(&sb, "        helper.prepare(itemId, dto);\n")
			fmt.Fprintf(&sb, "        mapper.toRequest(dto);\n")
			switch r % 3 {
			case 1:
				fmt.Fprintf(&sb, "        return ResponseEntity.ok(domain%03dService.updateItem(itemId, dto));\n", c)
			case 2:
				fmt.Fprintf(&sb, "        return ResponseEntity.ok(domain%03dService.getOwned(itemId));\n", c)
			default:
				fmt.Fprintf(&sb, "        return ResponseEntity.ok(domain%03dService.getById(itemId));\n", c)
			}
			fmt.Fprintf(&sb, "    }\n")
			routes = append(routes, endpoints.Route{
				Service:    ".",
				Framework:  "spring-mvc",
				Method:     method,
				Path:       path,
				Handler:    fmt.Sprintf("Controller%02d.handle%d", c, r),
				File:       fmt.Sprintf("src/main/java/com/example/Controller%02d.java", c),
				Line:       line,
				Protection: endpoints.ProtAuthenticated,
				Evidence:   []string{"auth"},
				Confidence: "high",
			})
			line += 8
		}
		sb.WriteString("}\n")
		mustWriteFile(t, filepath.Join(dir, "src", "main", "java", "com", "example", fmt.Sprintf("Controller%02d.java", c)), sb.String())
	}

	inv := &endpoints.Inventory{Schema: endpoints.Schema, Root: ".", Routes: routes}
	start := time.Now()
	fs, err := endpoints.AnalyzeWithRoot(dir, inv, config.Defaults().Endpoints)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("AnalyzeWithRoot: %v", err)
	}
	if len(fs) != 308 {
		t.Fatalf("want 308 BOLA findings across 440 routes (44 * 7 unscoped), got %d", len(fs))
	}
	if elapsed > 10*time.Second {
		t.Fatalf("440-route analysis took %v (want well under 10s)", elapsed)
	}
}
