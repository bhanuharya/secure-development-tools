// Annotated rule tests for rust/security.yaml: read by opengrep, not compiled.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{Algorithm, Validation};

fn account_from_bearer(authorization: &str) -> Option<String> {
    let token = authorization.strip_prefix("Bearer ")?;
    // ruleid: scp.rust.jwt.claims-read-without-signature-check
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice::<Claims>(&bytes).ok().map(|c| c.sub)
}

fn claims_unverified(jwt: &str) -> Claims {
    // ruleid: scp.rust.jwt.claims-read-without-signature-check
    jsonwebtoken::dangerous_insecure_decode::<Claims>(jwt).unwrap().claims
}

fn lenient_validation() -> Validation {
    let mut validation = Validation::new(Algorithm::RS256);
    // ruleid: scp.rust.jwt.claims-read-without-signature-check
    validation.insecure_disable_signature_validation();
    validation
}

fn version_from_semver(version: &str) -> Option<&str> {
    // ok: scp.rust.jwt.claims-read-without-signature-check
    version.split('.').nth(1)
}

fn validation() -> Validation {
    let mut validation = Validation::new(Algorithm::RS256);
    // ruleid: scp.rust.jwt.expiry-not-required
    validation.required_spec_claims.clear();
    // ruleid: scp.rust.jwt.expiry-not-required
    validation.validate_exp = false;
    // ruleid: scp.rust.jwt.audience-not-checked
    validation.validate_aud = false;
    // ok: scp.rust.jwt.expiry-not-required
    validation.leeway = 0;
    validation
}

// ruleid: scp.rust.http.client-ip-from-forwarded-header
pub fn client_ip(req: &HttpRequest) -> String {
    req.headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .map(str::to_owned)
        .unwrap_or_else(|| peer_ip(req))
}

// ok: scp.rust.http.client-ip-from-forwarded-header
pub fn proxy_appended_ip(req: &HttpRequest) -> String {
    req.headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .map(str::trim)
        .map(str::to_owned)
        .unwrap_or_else(|| peer_ip(req))
}

// ok: scp.rust.http.client-ip-from-forwarded-header
pub fn first_tag(tags: &str) -> Option<&str> {
    tags.split(',').next()
}

fn rate_limit_key(req: &ServiceRequest) -> String {
    // ruleid: scp.rust.http.client-ip-from-forwarded-header
    req.connection_info().realip_remote_addr().unwrap_or("unknown").to_owned()
}

fn peer_key(req: &ServiceRequest) -> String {
    // ok: scp.rust.http.client-ip-from-forwarded-header
    req.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default()
}

fn claims_unverified_v9(jwt: &str) -> Claims {
    // ruleid: scp.rust.jwt.claims-read-without-signature-check
    jsonwebtoken::dangerous::insecure_decode::<Claims>(jwt).unwrap().claims
}

fn validation_literal() -> Validation {
    // ruleid: scp.rust.jwt.audience-not-checked
    Validation { validate_aud: false, ..Validation::new(Algorithm::HS256) }
}

fn validation_with_audience() -> Validation {
    let mut validation = Validation::new(Algorithm::RS256);
    // ok: scp.rust.jwt.audience-not-checked
    validation.set_audience(&["orders-api"]);
    // ok: scp.rust.jwt.audience-not-checked
    validation.validate_aud = true;
    validation
}
