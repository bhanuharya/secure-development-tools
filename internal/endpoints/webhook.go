package endpoints

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/bhanuharya/secure-development-tools/internal/finding"
)

// RuleWebhookWithoutSignatureCheck is emitted when a public state-changing
// webhook or partner callback route has no visible signature or HMAC check.
const RuleWebhookWithoutSignatureCheck = "scp.endpoints.webhook-without-signature-check"

// webhookPathRe matches incoming webhook, IPN, and partner callback routes.
var webhookPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:[a-z0-9_-]*webhooks?|[a-z0-9_-]*callbacks?|ipn|notify|payment[-_]?notif(?:y|ication))(?:$|/)`)

// authCallbackPathRe excludes OAuth/OIDC/SSO/SAML login callbacks, which use
// protocol-specific flows rather than webhook HMAC signatures.
var authCallbackPathRe = regexp.MustCompile(`(?i)(?:^|/)(?:oauth2?|oidc|sso|saml|auth|login|signin|sign-in)(?:/|$)`)

// webhookSignatureRe matches cryptographic signature, HMAC, or provider SDK
// webhook verification calls, headers, and middlewares in handler bodies or
// route evidence.
var webhookSignatureRe = regexp.MustCompile(
	`(?i)\b(` +
		`hmac|hmacsha\d+|createhmac|hash_?hmac|timingsafeequal|compare_digest|constanttimecompare|` +
		`constructevent|construct_event|validaterequest|validate_request|` +
		`verifywebhook\w*|verify_webhook\w*|verifysignature\w*|verify_signature\w*|` +
		`checksignature\w*|check_signature\w*|validatesignature\w*|validate_signature\w*|` +
		`verify_?hash\w*|validate_?hash\w*|check_?mac\w*|` +
		`signature_?key|secure_?hash|callback_?hash|webhook_?hash|` +
		`payload_?signature|body_?signature|request_?signature|` +
		`webhook_?secret|signing_?secret|callback_?token|callback_?secret|` +
		`svix|jwks` +
		`)\b` +
		`|(?i)(?:Mac|Signature)\.getInstance\s*\(` +
		`|(?i)MessageDigest\.isEqual\s*\(` +
		`|(?i)\b(?:ed25519|rsa|ecdsa)\.Verify\w*\s*\(` +
		`|(?i)\b(?:ring::hmac|hmac::Mac|Mac::new_from_slice)\b` +
		`|(?i)(?:x-hub-signature|stripe-signature|svix-signature|x-signature|x-signature-key|x-midtrans-signature|x-doku-signature|x-snap-signature|x-webhook-signature|x-callback-signature|x-slack-signature|x-twilio-signature|x-razorpay-signature|x-paypal-transmission-sig|x-xendit-callback-token|x-callback-token|webhook-signature|signature-256)`,
)

type webhookCandidate struct {
	route   Route
	endLine int
}

func isWebhookOrCallbackPath(path string) bool {
	if !webhookPathRe.MatchString(path) {
		return false
	}
	return !authCallbackPathRe.MatchString(path)
}

func hasWebhookSignatureCheck(rt Route, body string) bool {
	if webhookSignatureRe.MatchString(body) {
		return true
	}
	for _, ev := range rt.Evidence {
		if webhookSignatureRe.MatchString(ev) {
			return true
		}
	}
	return false
}

func analyzeWebhooks(root string, inv *Inventory) []*finding.Finding {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}

	byService := map[string][]Route{}
	var services []string
	for _, rt := range inv.Routes {
		rt = effective(rt)
		if _, ok := byService[rt.Service]; !ok {
			services = append(services, rt.Service)
		}
		byService[rt.Service] = append(byService[rt.Service], rt)
	}
	sort.Strings(services)

	var out []*finding.Finding
	for _, svc := range services {
		var candidates []webhookCandidate
		var peers []boundPeer
		for _, rt := range byService[svc] {
			if rt.Protection != ProtPublic || !isStateChanging(rt.Method) {
				continue
			}
			if !isWebhookOrCallbackPath(rt.Path) {
				continue
			}
			body, endLine, ok := extractHandlerBody(absRoot, rt)
			if !ok || strings.TrimSpace(body) == "" {
				continue // soundness: unreadable or unresolvable handler -> stay silent
			}
			if hasWebhookSignatureCheck(rt, body) {
				peers = append(peers, boundPeer{handler: rt.Handler, file: rt.File, line: rt.Line})
				continue
			}
			candidates = append(candidates, webhookCandidate{route: rt, endLine: endLine})
		}
		for _, cand := range candidates {
			out = append(out, webhookFinding(cand, peers))
		}
	}
	return out
}

func webhookFinding(cand webhookCandidate, peers []boundPeer) *finding.Finding {
	rt := cand.route
	peerNote := ""
	confidence := "medium"
	if len(peers) > 0 {
		confidence = "high"
		p := peers[0]
		name := p.handler
		if name == "" {
			name = "a peer webhook handler"
		}
		peerNote = fmt.Sprintf(" Peer handler %s (%s:%d) in this service verifies webhook signatures.", name, p.file, p.line)
	}
	msg := fmt.Sprintf("%s %s is a public webhook/callback endpoint with no visible HMAC or cryptographic signature check in its handler or middleware.%s Any unauthenticated caller on the network can forge partner or payment notifications. Verify the provider's cryptographic signature (using a constant-time comparison and replay window) before processing the payload.",
		rt.Method, rt.shownPath(), peerNote)
	f := newConventionFinding(rt, RuleWebhookWithoutSignatureCheck,
		"Public webhook/callback route lacks signature verification",
		"Verify the sender's HMAC or asymmetric signature header over the raw request body using constant-time comparison (and reject replayed timestamps) before acting on the callback.",
		[]string{"CWE-345", "CWE-347"}, "warning", msg)
	if cand.endLine > rt.Line {
		endLine := cand.endLine
		f.Location.EndLine = &endLine
	}
	f.Confidence = confidence
	return f
}
