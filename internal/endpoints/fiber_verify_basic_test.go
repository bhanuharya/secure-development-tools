package endpoints_test

import (
	"path/filepath"
	"testing"

	"github.com/bhanuharya/secure-development-tools/internal/config"
	"github.com/bhanuharya/secure-development-tools/internal/endpoints"
	"github.com/bhanuharya/secure-development-tools/internal/scanner"
)

func TestFiberVerifyBasicRoutesAuthenticatedWithNoBaselineRegression(t *testing.T) {
	if scanner.OpengrepBinary() == "" {
		t.Skip("opengrep not installed")
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	t.Setenv("SDT_HOME", repoRoot)

	fixture := filepath.Join(repoRoot, "testdata", "endpoints", "fiber-verify-basic")
	inv, err := endpoints.BuildInventory(fixture, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("BuildInventory: %v", err)
	}
	if len(inv.Routes) != 2 {
		t.Fatalf("want 2 routes, got %d: %+v", len(inv.Routes), inv.Routes)
	}
	for _, rt := range inv.Routes {
		if rt.Protection != endpoints.ProtAuthenticated {
			t.Errorf("route %s %s protection = %q, want %q", rt.Method, rt.Path, rt.Protection, endpoints.ProtAuthenticated)
		}
	}

	baseline := map[string]endpoints.RouteSnapshot{
		endpoints.SnapshotKey(".", "POST", "/api/auth/token"): {
			Service:    ".",
			Method:     "POST",
			Path:       "/api/auth/token",
			Protection: string(endpoints.ProtAuthenticated),
		},
		endpoints.SnapshotKey(".", "POST", "/api/auth/revoke"): {
			Service:    ".",
			Method:     "POST",
			Path:       "/api/auth/revoke",
			Protection: string(endpoints.ProtAuthenticated),
		},
	}
	for _, rt := range inv.Routes {
		key := endpoints.SnapshotKey(rt.Service, rt.Method, rt.Path)
		if _, ok := baseline[key]; !ok {
			t.Fatalf("discovered route key %q missing from baseline", key)
		}
	}
	regressions := endpoints.CompareProtection(baseline, inv)
	if len(regressions) != 0 {
		t.Fatalf("want no weaker protection against authenticated baseline, got %d: %+v", len(regressions), regressions)
	}
}
