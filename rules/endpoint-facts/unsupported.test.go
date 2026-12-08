//go:build ignore

// Annotated tests for Go rules in rules/endpoint-facts/unsupported.yaml.
package sample

import (
	// ruleid: fact.unsupported.go.gorilla_mux
	"github.com/gorilla/mux"
	// ruleid: fact.unsupported.go.graphql
	"github.com/99designs/gqlgen/graphql/handler"
	// ruleid: fact.unsupported.go.gozero
	"github.com/zeromicro/go-zero/rest"
	"google.golang.org/grpc"
)

func startServer() {
	_ = mux.NewRouter()
	_ = handler.NewDefaultServer(nil)
	_ = rest.MustNewServer(rest.RestConf{})
	// ruleid: fact.unsupported.go.grpc
	_ = grpc.NewServer()
}

func dialClient() {
	// ok: fact.unsupported.go.grpc
	_, _ = grpc.NewClient("dns:///orders:9090")
}
