use actix_web::{middleware::from_fn, post, web, HttpResponse};
use actix_web_httpauth::extractors::bearer::BearerAuth;

const ORDERS: &str = "/orders";

pub fn config(cfg: &mut web::ServiceConfig, state: &State) {
    cfg.service(
        web::scope("/api")
            .wrap(from_fn(auth::require_login))
            .route(ORDERS, web::post().to(create_order))
            .route("/orders/{id}", web::get().to(get_order))
            .service(web::scope("/staff").wrap(from_fn(auth::require_role)).route("/refunds", web::post().to(refund))),
    )
    .service(
        web::scope("/public")
            .route("/prices", web::get().to(prices))
            .route("/transfer", web::post().to(transfer))
            .service(web::resource("/quotes").to(quotes)),
    )
    .service(upload);
}

// Registered through .service(upload) above; the extractor authenticates it.
#[post("/upload")]
async fn upload(auth: BearerAuth, body: web::Bytes) -> HttpResponse {
    HttpResponse::Ok().finish()
}

// No .service(...) names it: listed as unknown.
#[post("/legacy/import")]
async fn legacy_import() -> HttpResponse {
    HttpResponse::Ok().finish()
}

async fn prices() -> HttpResponse {
    HttpResponse::Ok().finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{test, App};

    #[actix_web::test]
    async fn create() {
        let app = test::init_service(App::new().route("/test-only", web::post().to(create_order))).await;
    }
}
