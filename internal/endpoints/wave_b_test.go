package endpoints_test

import (
	"path/filepath"
	"strings"
	"testing"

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
