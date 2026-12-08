package endpoints

import (
	"reflect"
	"testing"
)

// TestConfiguredAuthGatesReachResolvers proves endpoints.authGates is applied
// by every family that uses the gate list, not only parsed by the config.
func TestConfiguredAuthGatesReachResolvers(t *testing.T) {
	configured := newGateMatcher([]string{"checkCaller"})
	goFacts := []Fact{
		{Kind: "engine", File: "main.go", Line: 6, Metavars: map[string]string{"$R": "r"}},
		{Kind: "route", File: "main.go", Line: 8, Metavars: map[string]string{
			"$R": "r", "$VERB": "POST", "$PATH": "/orders", "$A1": "checkCaller", "$A2": "createOrder",
		}},
	}
	jsFacts := []Fact{
		{Kind: "express_import", File: "app.js", Line: 1},
		{Kind: "engine", File: "app.js", Line: 3, Metavars: map[string]string{"$R": "app"}},
		{Kind: "use", File: "app.js", Line: 4, Metavars: map[string]string{"$R": "app", "$A1": "checkCaller"}},
		jsRouteFact("app.js", 5, "app", "post", "'/orders'"),
	}
	pyFacts := []Fact{
		{Kind: "flask_app", File: "app.py", Line: 1, Metavars: map[string]string{"$R": "app"}},
		{Kind: "route", File: "app.py", Line: 5, Metavars: map[string]string{
			"$X": "app", "$PATH": "/orders", "$H": "orders", "$VERB": "POST",
		}},
		// Below the route decorator: it wraps the function before registration
		// (T24 point 1).
		{Kind: "decorator", File: "app.py", Line: 6, Metavars: map[string]string{"$H": "orders", "$DEC": "checkCaller"}},
	}
	cases := []struct {
		name string
		get  func(*gateMatcher) []Route
	}{
		{"go", func(g *gateMatcher) []Route {
			routes, _ := resolveGo(goFacts, t.TempDir(), g)
			return routes
		}},
		{"javascript", func(g *gateMatcher) []Route {
			routes, _ := resolveJS(jsFacts, t.TempDir(), g)
			return routes
		}},
		{"python", func(g *gateMatcher) []Route {
			routes, _ := resolvePython(pyFacts, t.TempDir(), g)
			return routes
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if routes := tc.get(defaultGates); len(routes) != 1 || routes[0].Protection != ProtPublic {
				t.Fatalf("without config: %+v", routes)
			}
			if routes := tc.get(configured); len(routes) != 1 || routes[0].Protection != ProtAuthenticated {
				t.Fatalf("with authGates: %+v", routes)
			}
		})
	}
}

// TestPermissionGateNamesAreRoles pins T29 point 3: a callable whose name says
// it checks permissions or roles is a role gate, even when its arguments name
// an unreadable constant.
func TestPermissionGateNamesAreRoles(t *testing.T) {
	goFacts := []Fact{
		{Kind: "engine", File: "main.go", Line: 5, Metavars: map[string]string{"$R": "app"}},
		{Kind: "route", File: "main.go", Line: 7, Metavars: map[string]string{
			"$R": "app", "$VERB": "POST", "$PATH": "/transfers",
			"$A1": "RequirePermission(config.PermissionTransfer)", "$A2": "transfer",
		}},
	}
	jsFacts := []Fact{
		{Kind: "express_import", File: "app.js", Line: 1},
		{Kind: "engine", File: "app.js", Line: 3, Metavars: map[string]string{"$R": "app"}},
		{Kind: "use", File: "app.js", Line: 4, Metavars: map[string]string{"$R": "app", "$A1": `requirePermission("payouts")`}},
		{Kind: "route", File: "app.js", Line: 5, Metavars: map[string]string{
			"$R": "app", "$METHOD": "post", "$PATH": "'/payouts'", "$A1": "payouts",
		}},
	}
	pyFacts := []Fact{
		{Kind: "flask_app", File: "app.py", Line: 1, Metavars: map[string]string{"$R": "app"}},
		{Kind: "route", File: "app.py", Line: 5, Metavars: map[string]string{
			"$X": "app", "$PATH": "/transfers", "$H": "transfers", "$VERB": "POST",
		}},
		{Kind: "decorator", File: "app.py", Line: 6, Metavars: map[string]string{"$H": "transfers", "$DEC": "RequirePermission"}},
	}
	cases := []struct {
		name  string
		get   func() []Route
		roles []string
	}{
		{"go", func() []Route { routes, _ := resolveGo(goFacts, t.TempDir(), defaultGates); return routes }, nil},
		{"javascript", func() []Route { routes, _ := resolveJS(jsFacts, t.TempDir(), defaultGates); return routes }, []string{"payouts"}},
		{"python", func() []Route { routes, _ := resolvePython(pyFacts, t.TempDir(), defaultGates); return routes }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			routes := tc.get()
			if len(routes) != 1 || routes[0].Protection != ProtRole {
				t.Fatalf("routes = %+v, want one role route", routes)
			}
			if !reflect.DeepEqual(routes[0].Roles, tc.roles) {
				t.Errorf("roles = %v, want %v", routes[0].Roles, tc.roles)
			}
		})
	}
}

func TestGateMatcherQuotesConfiguredNames(t *testing.T) {
	re := newGateMatcher([]string{"check.caller"})
	if !re.Matches("check.caller") {
		t.Fatal("literal name does not match itself")
	}
	if re.Matches("checkXcaller") {
		t.Fatal("configured gate was compiled as a regular expression")
	}
	if defaultGates.Matches("checkCaller") {
		t.Fatal("default gate list must not know checkCaller")
	}
}

func TestDefaultGatesRejectNonAuthMiddlewares(t *testing.T) {
	mustMatch := []string{
		"AuthMiddleware", "authenticate", "gin.BasicAuth", "basicauth.New", "jwtauth.Verifier",
		"HttpAuthentication::bearer", "BearerAuth", "OAuth2PasswordBearer",
		"JwtMiddleware", "jwt_required", "verifyJwt", "verifyToken", "requireToken",
		"auth.RequireToken", "auth.RequireStaffToken", "EnsureTokenValidity",
		"EnsureTokenPartnerValidity", "EnsureTokenBackOfficeValidity", "VerifyTokenPartnerScope",
		"requireAuth", "requireLogin", "login_required", "auth::require_login",
		"requireRole", "roles_required", "auth::require_role", "hasRole", "NewRoleRouter",
		"RequirePermission", "requirePermission", "AdminOnly",
		"SSOMiddleware", "requireSSO", "verify_mfa", "mfaGuard",
		"requireSession", "verifySession", "checkSession", "sessionAuth", "sessionGuard",
		"require_user", "requireActiveUser", "require_api_key", "get_current_user",
	}
	for _, name := range mustMatch {
		if !defaultGates.Matches(name) {
			t.Errorf("defaultGates.Matches(%q) = false, want true", name)
		}
	}

	mustNotMatch := []string{
		"imageProcessor", "RequestProcessor", "compressor", "preProcessor", "decompress",
		"checkUserAgent", "validateUserInput", "validateAccountNumberFormat",
		"requireUserAgent", "requireAccountNumber", "checkAccountBalance", "checkAccessLog",
		"EnsureUserContext", "EnsureUserCtx", "CurrentUserContext", "AuthRateLimit", "get_session",
		"noAuth", "skipAuth", "allowUnauthenticated", "authorMiddleware",
		"requireJSON", "requireBody", "requireHeader", "requireHttps", "requireContentType",
		"verifySchema", "verifyBody", "verifyInput", "verifyPayload", "verifyWebhook", "verifySignature",
		"csrfToken", "verifyCsrfToken", "xsrfToken", "requireCsrf",
		"sessionMiddleware", "cookieSession", "expressSession", "loadSession",
		"tokenBucket", "rateLimitToken", "pageToken", "idempotencyToken",
		"verifyCaptcha", "recaptchaMiddleware", "requestLogger", "cors.New",
	}
	for _, name := range mustNotMatch {
		if defaultGates.Matches(name) {
			t.Errorf("defaultGates.Matches(%q) = true, want false (non-auth middleware)", name)
		}
	}

	// Explicit user configuration overrides built-in non-auth exclusions.
	custom := newGateMatcher([]string{"sessionMiddleware"})
	if !custom.Matches("sessionMiddleware") {
		t.Error("explicit endpoints.authGates entry must override built-in exclusion")
	}
}

func TestDefaultGatesCredentialSchemes(t *testing.T) {
	cases := []struct {
		name string
		want bool
	}{
		// Credential-scheme gates that must match
		{"VerifyBasic", true},
		{"CheckBasicAuth", true},
		{"VerifyBearer", true},
		{"VerifyDigest", true},
		{"ValidateApiKey", true},
		{"CheckAPIKey", true},
		{"RequireAPIKey", true},
		{"ValidateApikey", true},
		{"RequireBasicMiddleware", true},
		// Non-gates that must stay unmatched
		{"VerifyEmail", false},
		{"ValidateInput", false},
		{"CheckHealth", false},
		{"VerifyCaptcha", false},
		{"ValidateBody", false},
		{"BasicLogger", false},
		{"ComputeDigest", false},
		{"ValidateBasicFields", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := defaultGates.Matches(tc.name); got != tc.want {
				t.Errorf("defaultGates.Matches(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}
