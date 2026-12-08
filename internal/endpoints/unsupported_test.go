package endpoints_test

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/bhanuharya/secure-development-tools/internal/config"
	"github.com/bhanuharya/secure-development-tools/internal/endpoints"
	"github.com/bhanuharya/secure-development-tools/internal/scanner"
)

func TestBuildInventoryReportsMultiLanguageUnsupportedFrameworks(t *testing.T) {
	if scanner.OpengrepBinary() == "" {
		t.Skip("opengrep not installed")
	}
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SDT_HOME", repoRoot)
	dir := t.TempDir()

	// Unsupported servers across Go, Python, JS/TS, Java, Kotlin, PHP.
	mustWriteFile(t, filepath.Join(dir, "go-svc", "server.go"), `package main
import (
	"github.com/gorilla/mux"
	"google.golang.org/grpc"
)
func main() {
	_ = mux.NewRouter()
	_ = grpc.NewServer()
}
`)
	// Client-only Go gRPC and Python aiohttp files must NOT appear as unsupported servers.
	mustWriteFile(t, filepath.Join(dir, "go-client", "client.go"), `package client
import "google.golang.org/grpc"
func dial() { _, _ = grpc.NewClient("orders:9090") }
`)
	mustWriteFile(t, filepath.Join(dir, "py-svc", "urls.py"), `from django.urls import path
urlpatterns = [path("orders/", object)]
`)
	mustWriteFile(t, filepath.Join(dir, "py-client", "http.py"), `from aiohttp import ClientSession
import grpc
def call():
    return ClientSession, grpc.insecure_channel("orders:50051")
`)
	mustWriteFile(t, filepath.Join(dir, "js-svc", "app.ts"), `import Fastify from 'fastify';
export const app = Fastify();
`)
	mustWriteFile(t, filepath.Join(dir, "java-svc", "OrderResource.java"), `import jakarta.ws.rs.Path;
@Path("/orders")
public class OrderResource {}
`)
	mustWriteFile(t, filepath.Join(dir, "kt-svc", "Routes.kt"), `import io.ktor.server.routing.routing
fun routes() {}
`)
	mustWriteFile(t, filepath.Join(dir, "php-svc", "web.php"), `<?php
use Illuminate\Support\Facades\Route;
Route::get('/orders', [OrderController::class, 'index']);
`)

	inv, err := endpoints.BuildInventory(dir, config.Defaults().Endpoints)
	if err != nil {
		t.Fatalf("BuildInventory: %v", err)
	}
	want := []string{
		"Django (Python): py-svc/urls.py",
		"Fastify (JS/TS): js-svc/app.ts",
		"Gorilla Mux (Go): go-svc/server.go",
		"JAX-RS (Java): java-svc/OrderResource.java",
		"Ktor (Kotlin): kt-svc/Routes.kt",
		"Laravel (PHP): php-svc/web.php",
		"gRPC (Go): go-svc/server.go",
	}
	if !reflect.DeepEqual(inv.Unsupported, want) {
		t.Fatalf("Unsupported =\n  %#v\nwant\n  %#v", inv.Unsupported, want)
	}
}
