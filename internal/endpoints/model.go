// Package endpoints builds an inventory of HTTP routes and the access-control
// protection each one effectively has (SPEC §3). Facts come from Opengrep
// rules under rules/endpoint-facts/; resolvers turn them into routes.
package endpoints

// Schema is the inventory document version.
const Schema = "sdt-endpoints/v1"

// Protection is the effective access control of a route.
type Protection string

const (
	ProtPublic        Protection = "public"
	ProtAuthenticated Protection = "authenticated"
	ProtRole          Protection = "role"
	ProtDenied        Protection = "denied"
	ProtUnknown       Protection = "unknown"
)

// Route is one registered endpoint and what protects it.
type Route struct {
	Service   string `json:"service"`   // dir of the nearest module file, relative; "." for the root
	Framework string `json:"framework"` // gin, echo, fiber, chi, nethttp, ...
	Method    string `json:"method"`    // GET POST PUT PATCH DELETE ANY
	Path      string `json:"path"`      // full path inside the application, params as {name}
	// ExternalPath is the path as served when configuration adds a prefix the code does not show
	// (Spring server.servlet.context-path, spring.mvc.servlet.path, spring.webflux.base-path).
	// Matching and finding fingerprints keep using Path.
	ExternalPath string     `json:"externalPath,omitempty"`
	Handler      string     `json:"handler"` // as written: handler.CreateOrder
	File         string     `json:"file"`
	Line         int        `json:"line"`
	Protection   Protection `json:"protection"`
	Roles        []string   `json:"roles,omitempty"` // for "role"
	// Evidence is "file:line what decided it", most important first.
	Evidence   []string `json:"evidence"`
	Confidence string   `json:"confidence"` // high | medium | low
	// UpstreamAuth names who authenticates the route before it reaches the service, when a
	// repository or scan configuration declares it. Protection stays what the service enforces.
	UpstreamAuth string `json:"upstreamAuth,omitempty"`
	// ShadowedBy names an earlier stricter single-wildcard matcher (for example
	// antMatchers("/api/admin/*").hasRole("ADMIN")) that missed this deeper path
	// because `*` only matches one segment, leaving the route with weaker access.
	ShadowedBy string `json:"shadowedBy,omitempty"`
}

// ProtectionRank orders access-control strength for regression and matcher
// comparisons. Unknown is 0 and is never compared as stronger or weaker.
func ProtectionRank(p Protection) int {
	switch p {
	case ProtPublic:
		return 1
	case ProtAuthenticated:
		return 2
	case ProtRole:
		return 3
	case ProtDenied:
		return 4
	default:
		return 0
	}
}

// Inventory is the document `sdt endpoints` writes.
type Inventory struct {
	Schema     string         `json:"schema"`
	Root       string         `json:"root"`
	Routes     []Route        `json:"routes"`
	Summary    map[string]int `json:"summary"`
	Unresolved []string       `json:"unresolved,omitempty"`
	// Unsupported names web frameworks the code uses whose routes this version does not read
	// ("axum (Rust): src/main.rs"): the routes list misses theirs.
	Unsupported []string `json:"unsupported,omitempty"`
}
