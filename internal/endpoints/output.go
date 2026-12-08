package endpoints

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/bhanuharya/secure-development-tools/internal/report"
)

// WriteJSON writes the inventory as indented JSON.
func WriteJSON(w io.Writer, inv *Inventory) error {
	raw, err := report.MarshalRedacted(sanitizeInventory(inv))
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}

// WriteCSV writes one row per route with a stable header.
func WriteCSV(w io.Writer, inv *Inventory) error {
	inv = sanitizeInventory(inv)
	cw := csv.NewWriter(w)
	defer cw.Flush()
	if err := cw.Write([]string{"service", "framework", "method", "path", "handler", "file", "line", "protection", "roles", "confidence"}); err != nil {
		return err
	}
	for _, r := range inv.Routes {
		row := []string{r.Service, r.Framework, r.Method, r.Path, r.Handler, r.File,
			strconv.Itoa(r.Line), string(r.Protection), strings.Join(r.Roles, ";"), r.Confidence}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	return cw.Error()
}

// WriteTable writes the human view: one line per route, no wrapping.
func WriteTable(w io.Writer, inv *Inventory) error {
	inv = sanitizeInventory(inv)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "SERVICE\tMETHOD\tPATH\tPROTECTION\tHANDLER\tFILE:LINE"); err != nil {
		return err
	}
	for _, r := range inv.Routes {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s:%d\n",
			r.Service, r.Method, r.Path, r.Protection, r.Handler, r.File, r.Line); err != nil {
			return err
		}
	}
	return tw.Flush()
}

// WriteOpenAPI renders the inventory as an OpenAPI 3.0.3 JSON document so it
// can be imported directly into Burp Pro or other dynamic API scanners.
func WriteOpenAPI(w io.Writer, inv *Inventory) error {
	inv = sanitizeInventory(inv)
	type oaSchema struct {
		Type string `json:"type"`
	}
	type oaParam struct {
		Name     string   `json:"name"`
		In       string   `json:"in"`
		Required bool     `json:"required"`
		Schema   oaSchema `json:"schema"`
	}
	type oaResponse struct {
		Description string `json:"description"`
	}
	type oaOperation struct {
		Summary       string                 `json:"summary,omitempty"`
		Tags          []string               `json:"tags,omitempty"`
		Parameters    []oaParam              `json:"parameters,omitempty"`
		Responses     map[string]oaResponse  `json:"responses"`
		Security      *[]map[string][]string `json:"security,omitempty"`
		XProtection   string                 `json:"x-sdt-protection"`
		XRoles        []string               `json:"x-sdt-roles,omitempty"`
		XService      string                 `json:"x-sdt-service"`
		XFramework    string                 `json:"x-sdt-framework,omitempty"`
		XHandler      string                 `json:"x-sdt-handler,omitempty"`
		XFile         string                 `json:"x-sdt-file,omitempty"`
		XLine         int                    `json:"x-sdt-line,omitempty"`
		XConfidence   string                 `json:"x-sdt-confidence,omitempty"`
		XUpstreamAuth string                 `json:"x-sdt-upstream-auth,omitempty"`
	}
	type oaSecScheme struct {
		Type   string `json:"type"`
		Scheme string `json:"scheme"`
	}
	type oaComponents struct {
		SecuritySchemes map[string]oaSecScheme `json:"securitySchemes,omitempty"`
	}
	type oaInfo struct {
		Title   string `json:"title"`
		Version string `json:"version"`
	}
	type oaDoc struct {
		OpenAPI    string                            `json:"openapi"`
		Info       oaInfo                            `json:"info"`
		Paths      map[string]map[string]oaOperation `json:"paths"`
		Components *oaComponents                     `json:"components,omitempty"`
	}

	paths := map[string]map[string]oaOperation{}
	hasAuth := false
	for _, rt := range inv.Routes {
		eff := effective(rt)
		routePath := rt.Path
		if rt.ExternalPath != "" {
			routePath = rt.ExternalPath
		}
		routePath = openAPIPath(routePath)
		var methods []string
		switch strings.ToUpper(strings.TrimSpace(rt.Method)) {
		case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
			methods = []string{strings.ToLower(strings.TrimSpace(rt.Method))}
		case "ANY", "":
			methods = []string{"get", "post", "put", "patch", "delete"}
		default:
			continue
		}
		var params []oaParam
		seenParam := map[string]bool{}
		for _, m := range pathParamRe.FindAllStringSubmatch(routePath, -1) {
			if !seenParam[m[1]] {
				seenParam[m[1]] = true
				params = append(params, oaParam{
					Name: m[1], In: "path", Required: true, Schema: oaSchema{Type: "string"},
				})
			}
		}
		var sec *[]map[string][]string
		switch eff.Protection {
		case ProtAuthenticated, ProtRole:
			hasAuth = true
			s := []map[string][]string{{"bearerAuth": {}}}
			sec = &s
		case ProtPublic:
			s := []map[string][]string{}
			sec = &s
		}
		var tags []string
		if rt.Service != "" && rt.Service != "." {
			tags = []string{rt.Service}
		}
		op := oaOperation{
			Summary:       rt.Handler,
			Tags:          tags,
			Parameters:    params,
			Responses:     map[string]oaResponse{"200": {Description: "OK"}},
			Security:      sec,
			XProtection:   string(eff.Protection),
			XRoles:        eff.Roles,
			XService:      rt.Service,
			XFramework:    rt.Framework,
			XHandler:      rt.Handler,
			XFile:         rt.File,
			XLine:         rt.Line,
			XConfidence:   rt.Confidence,
			XUpstreamAuth: rt.UpstreamAuth,
		}
		if paths[routePath] == nil {
			paths[routePath] = map[string]oaOperation{}
		}
		for _, m := range methods {
			if _, exists := paths[routePath][m]; !exists {
				paths[routePath][m] = op
			}
		}
	}

	doc := oaDoc{
		OpenAPI: "3.0.3",
		Info:    oaInfo{Title: "sdt discovered endpoints", Version: "1.0.0"},
		Paths:   paths,
	}
	if hasAuth {
		doc.Components = &oaComponents{
			SecuritySchemes: map[string]oaSecScheme{
				"bearerAuth": {Type: "http", Scheme: "bearer"},
			},
		}
	}
	raw, err := report.MarshalRedacted(doc)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}

// openAPIPath ensures a route path starts with `/` and turns Ant wildcard
// segments (`/**`, `/*`, or segments containing `*`) into valid OpenAPI path
// template parameters (`{path}`, `{segment}`), avoiding collisions with
// existing parameter names in the same path.
func openAPIPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.Contains(p, "*") {
		return p
	}
	used := map[string]bool{}
	for _, m := range pathParamRe.FindAllStringSubmatch(p, -1) {
		used[m[1]] = true
	}
	nextName := func(base string) string {
		if !used[base] {
			used[base] = true
			return base
		}
		for n := 2; ; n++ {
			cand := fmt.Sprintf("%s%d", base, n)
			if !used[cand] {
				used[cand] = true
				return cand
			}
		}
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if !strings.Contains(seg, "*") {
			continue
		}
		if seg == "**" {
			segs[i] = "{" + nextName("path") + "}"
		} else {
			segs[i] = "{" + nextName("segment") + "}"
		}
	}
	return strings.Join(segs, "/")
}

// Write renders inv in the requested format (json|csv|table|openapi).
func Write(w io.Writer, inv *Inventory, format string) error {
	switch format {
	case "json":
		return WriteJSON(w, inv)
	case "csv":
		return WriteCSV(w, inv)
	case "table":
		return WriteTable(w, inv)
	case "openapi":
		return WriteOpenAPI(w, inv)
	default:
		return fmt.Errorf("unknown format %q (want json|csv|table|openapi)", format)
	}
}
