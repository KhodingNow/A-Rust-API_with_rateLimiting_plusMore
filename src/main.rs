
use async_trait::async_trait;

use axum::{    
    extract::{FromRequestParts, State},
    http::{request::Parts, StatusCode},
    response::IntoResponse,
    routing::get,
    Json, Router,
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::Arc};
use time::{Duration, OffsetDateTime};
use tower_governor::{
    governor::GovernorConfigBuilder,
    GovernorLayer,
    key_extractor::PeerIpKeyExtractor,
};

static SECRET: &[u8] = b"mysecretkey"; // Do NOT hardcode in production

#[derive(Debug, Serialize, Deserialize)]
struct Claims {
    sub: String,
    exp: usize,
}

#[derive(Clone)]
struct AppState {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

#[tokio::main]
async fn main() {
    let state = Arc::new(AppState {
        encoding_key: EncodingKey::from_secret(SECRET),
        decoding_key: DecodingKey::from_secret(SECRET),
    });

    // Rate limit config: 5 requests per 10 seconds
    let governor_conf = Arc::new(
        GovernorConfigBuilder::default()
            .per_second(10)
            .burst_size(5)
            .key_extractor(PeerIpKeyExtractor)
            .finish()
            .unwrap(),
    );

    // Protected routes have rate limiting + JWT check
    let protected_routes = Router::new()
        .route("/protected", get(protected_handler))
        .layer(GovernorLayer {
            config: governor_conf,
        });

    let app = Router::new()
        .route("/", get(root))
        .route("/health", get(health_check))
        .route("/login", get(login))
        .merge(protected_routes)
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 3000));
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    println!("✅ Server running at http://{}/", addr);

    axum::serve(listener, app).await.unwrap();
}

/// Root route
async fn root() -> &'static str {
    "Welcome to the Rust API with JWT authentication and rate limiting!"
}

/// Health check
async fn health_check() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "Ok"}))
}

/// Login endpoint - returns a JWT token
async fn login(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let expiration = OffsetDateTime::now_utc() + Duration::minutes(30);
    let claims = Claims {
        sub: "user123".to_string(),
        exp: expiration.unix_timestamp() as usize,
    };
    let token = encode(&Header::default(), &claims, &state.encoding_key).unwrap();
    Json(serde_json::json!({ "token": token }))
}

/// Protected endpoint - requires JWT token
async fn protected_handler(AuthBearer { claims }: AuthBearer) -> impl IntoResponse {
    Json(serde_json::json!({
        "message": "Access granted to secured resource",
        "user": claims.sub
    }))
}

/// JWT Bearer token extractor
struct AuthBearer {
    claims: Claims,
}

#[async_trait]
impl<'a, S> FromRequestParts<S> for AuthBearer
where
    S: Send + Sync,
{
    type Rejection = (StatusCode, String);

    async fn from_request_parts(parts: &'a mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let app_state = parts.extensions.get::<Arc<AppState>>()
            .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "State not found".into()))?;

        let auth_header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|hv| hv.to_str().ok())
            .ok_or((StatusCode::UNAUTHORIZED, "Missing Authorization header".into()))?;

        let token = auth_header
            .strip_prefix("Bearer ")
            .ok_or((StatusCode::UNAUTHORIZED, "Invalid token format".into()))?;

        let token_data = decode::<Claims>(
            token,
            &app_state.decoding_key,
            &Validation::default(),
        )
        .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid or expired token".into()))?;

        Ok(AuthBearer {
            claims: token_data.claims,
        })
    }
}