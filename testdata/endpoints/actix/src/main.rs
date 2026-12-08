use actix_web::{get, middleware::Logger, web, App, HttpServer};
use actix_web_httpauth::middleware::HttpAuthentication;

mod routes;

#[get("/health")]
async fn health() -> &'static str {
    "ok"
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let state = routes::State::default();
    HttpServer::new(move || {
        App::new()
            .wrap(Logger::default())
            .service(health)
            .configure(|cfg| routes::config(cfg, &state))
            .service(
                web::scope("/admin")
                    .wrap(HttpAuthentication::bearer(routes::validator))
                    .service(web::resource("/users/{id:\\d+}").route(web::delete().to(routes::delete_user)))
                    .route("/reports", web::get().to(routes::reports)),
            )
    })
    .bind(("0.0.0.0", 8080))?
    .run()
    .await
}
