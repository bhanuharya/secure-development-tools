// Annotated tests for rules/endpoint-facts/rust.yaml. Fact rules only need syntax: names
// here are not defined anywhere.

// ruleid: fact.rs.web
use actix_web::{get, post, web, App, HttpServer, Scope};

// ruleid: fact.rs.const
const API: &str = "/api";

// ruleid: fact.rs.actix_handler
#[get("/health")]
async fn health() -> &'static str {
    "ok"
}

// ruleid: fact.rs.actix_handler, fact.rs.actix_extractor
#[post("/admin/users", wrap = "RequireRole::admin()")]
pub async fn create_user(auth: BearerAuth, body: web::Json<NewUser>) -> HttpResponse {
    todo!()
}

// ok: fact.rs.actix_extractor
async fn list_items(query: web::Query<Page>) -> HttpResponse {
    todo!()
}

// ruleid: fact.rs.actix_config_fn
pub fn routes(cfg: &mut web::ServiceConfig) {
    // ruleid: fact.rs.actix_service
    cfg.service(health);
    // ruleid: fact.rs.actix_route, fact.rs.actix_resource_to
    cfg.route("/ping", web::get().to(ping));
}

// ruleid: fact.rs.actix_config_fn
fn resources(cfg: &mut ServiceConfig) {
    // ruleid: fact.rs.actix_service
    cfg.service(
        // ruleid: fact.rs.actix_resource, fact.rs.actix_resource_route, fact.rs.actix_resource_to
        web::resource("/items/{id}").route(web::put().to(update)).to(any_item),
    );
}

fn scoped() -> Scope {
    // ruleid: fact.rs.actix_scope, fact.rs.actix_wrap
    web::scope(API).wrap(from_fn(jwt))
}

// ruleid: fact.rs.web
#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| {
        // ruleid: fact.rs.actix_app, fact.rs.actix_configure
        App::new().configure(routes)
    })
    .run()
    .await
}

// ruleid: fact.rs.test_code
#[cfg(test)]
mod tests {
    // ruleid: fact.rs.test_code, fact.rs.web
    #[actix_web::test]
    async fn it_works() {}
}
