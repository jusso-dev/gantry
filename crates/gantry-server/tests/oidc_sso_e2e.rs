//! End-to-end OIDC Authorization Code + PKCE (`S256`) & JWKS validation tests
//! covering Entra ID and Okta configurations plus security failure modes.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State as AxumState};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_store::{hash_password, Storage};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tower::ServiceExt;

#[derive(Clone)]
struct MockIdpState {
    issuer: String,
    kid: String,
    pub_x_b64: String,
    priv_pem: String,
    next_claims: Arc<Mutex<Value>>,
    override_alg: Arc<Mutex<Option<Algorithm>>>,
    override_wrong_key: Arc<Mutex<bool>>,
    last_code_verifier: Arc<Mutex<Option<String>>>,
}

fn random_signing_key() -> SigningKey {
    let mut seed = [0u8; ed25519_dalek::SECRET_KEY_LENGTH];
    UnwrapErr(SysRng).fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

impl MockIdpState {
    fn new(issuer: String) -> Self {
        let signing = random_signing_key();
        let pub_x_b64 = URL_SAFE_NO_PAD.encode(signing.verifying_key().as_bytes());
        let priv_pem = signing
            .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
            .expect("pkcs8 pem")
            .to_string();
        Self {
            issuer,
            kid: "gantry-test-ed25519-1".to_string(),
            pub_x_b64,
            priv_pem,
            next_claims: Arc::new(Mutex::new(json!({}))),
            override_alg: Arc::new(Mutex::new(None)),
            override_wrong_key: Arc::new(Mutex::new(false)),
            last_code_verifier: Arc::new(Mutex::new(None)),
        }
    }

    fn sign_token(&self, claims: &Value) -> String {
        let alg = (*self.override_alg.lock().unwrap()).unwrap_or(Algorithm::EdDSA);
        let mut header = Header::new(alg);
        header.kid = Some(self.kid.clone());
        if alg == Algorithm::HS256 {
            let key = EncodingKey::from_secret(b"attacker-hmac-secret").expect("hs256 key");
            return jsonwebtoken::encode(&header, claims, &key).expect("hs256 encode");
        }
        let pem = if *self.override_wrong_key.lock().unwrap() {
            let other = random_signing_key();
            other
                .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
                .unwrap()
                .to_string()
        } else {
            self.priv_pem.clone()
        };
        let key = EncodingKey::from_ed_pem(pem.as_bytes()).expect("ed pem");
        jsonwebtoken::encode(&header, claims, &key).expect("eddsa encode")
    }
}

async fn start_mock_idp() -> (String, MockIdpState) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://127.0.0.1:{}", addr.port());
    let idp_state = MockIdpState::new(issuer.clone());

    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|AxumState(s): AxumState<MockIdpState>| async move {
                Json(json!({
                    "issuer": s.issuer,
                    "authorization_endpoint": format!("{}/oauth2/v2.0/authorize", s.issuer),
                    "token_endpoint": format!("{}/token", s.issuer),
                    "jwks_uri": format!("{}/jwks", s.issuer),
                }))
            }),
        )
        .route(
            "/jwks",
            get(|AxumState(s): AxumState<MockIdpState>| async move {
                Json(json!({
                    "keys": [{
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "use": "sig",
                        "alg": "EdDSA",
                        "kid": s.kid,
                        "x": s.pub_x_b64,
                    }]
                }))
            }),
        )
        .route(
            "/token",
            post(
                |AxumState(s): AxumState<MockIdpState>,
                 Form(params): Form<BTreeMap<String, String>>| async move {
                    *s.last_code_verifier.lock().unwrap() = params.get("code_verifier").cloned();
                    let claims = s.next_claims.lock().unwrap().clone();
                    let id_token = s.sign_token(&claims);
                    Json(json!({
                        "access_token": "mock-access-token",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "id_token": id_token,
                    }))
                },
            ),
        )
        .with_state(idp_state.clone());

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (issuer, idp_state)
}

async fn setup_gantry_app() -> (tempfile::TempDir, Router, String) {
    setup_gantry_app_with(false).await
}

async fn setup_gantry_app_with(require_mfa: bool) -> (tempfile::TempDir, Router, String) {
    let dir = tempdir().expect("tempdir");
    let classification = ClassificationEngine::new(au_pspf_ism_config()).expect("au pspf");
    let storage = Storage::open(dir.path(), classification).expect("storage");
    let engine = GantryEngine::new(
        storage,
        EngineConfig {
            alert_threshold: 500,
            ..EngineConfig::default()
        },
    );
    engine.bootstrap().expect("bootstrap");

    let admin = User {
        username: "admin".to_string(),
        name: "Administrator".to_string(),
        email: Some("admin@agency.gov.au".to_string()),
        classification: "TOP SECRET".to_string(),
        roles: vec!["admin".to_string(), "user".to_string()],
        is_admin: true,
        is_active: true,
        password_hash: hash_password("AdminPass!2026").unwrap(),
        api_keys: BTreeMap::new(),
        settings: gantry_models::UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    };
    engine.db().put_user(&admin).unwrap();
    let admin_session = engine
        .db()
        .create_session_with("admin", 3600, require_mfa)
        .unwrap();

    let state = AppState::new(engine, false, None, 500)
        .with_runtime_flags(false, false)
        .with_defence_auth_policy(require_mfa, false)
        .with_oidc_allow_loopback(true);
    let router = build_router(state);
    (
        dir,
        router,
        format!("gantry_session={}", admin_session.token),
    )
}

fn extract_query_param(url: &str, name: &str) -> Option<String> {
    let (_, q) = url.split_once('?')?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn extract_set_cookie(resp: &axum::response::Response, name: &str) -> Option<String> {
    for val in resp.headers().get_all(header::SET_COOKIE) {
        if let Ok(s) = val.to_str() {
            if let Some(first) = s.split(';').next() {
                if let Some((k, v)) = first.split_once('=') {
                    if k.trim() == name {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
    }
    None
}

async fn start_auth_flow(app: &Router, provider_id: &str) -> (String, String, String, String) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/auth/oidc/{provider_id}/authorize"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let binding = extract_set_cookie(&resp, "gantry_oidc_binding").expect("binding cookie");
    let body_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&body_bytes).unwrap();
    let auth_url = v["api_response"]["authorize_url"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        auth_url.contains("/oauth2/v2.0/authorize?"),
        "the address comes from the provider, not from its issuer URL: {auth_url}"
    );
    let state = v["api_response"]["state"].as_str().unwrap().to_string();
    let nonce = extract_query_param(&auth_url, "nonce").expect("nonce param");
    let challenge = extract_query_param(&auth_url, "code_challenge").expect("code_challenge");
    (state, nonce, binding, challenge)
}

#[tokio::test]
async fn oidc_entra_id_and_okta_full_pkce_flow_and_failure_modes() {
    let (issuer, idp) = start_mock_idp().await;
    let (_dir, app, admin_cookie) = setup_gantry_app().await;

    // 1. Configure Entra ID provider (uses `upn`, `roles` + `groups`, clearance & role mapping)
    let entra_cfg = json!({
        "id": "entra-id",
        "name": "Microsoft Entra ID",
        "kind": "oidc",
        "enabled": true,
        "issuer_url": issuer,
        "client_id": "gantry-entra-client",
        "redirect_uri": "http://127.0.0.1:8080/api/v4/auth/oidc/callback",
        "scopes": ["openid", "profile", "email"],
        "group_claim": "groups",
        "role_mappings": {
            "Gantry.Admins": ["admin", "user"],
            "Gantry.Analysts": ["user"]
        },
        "clearance_mappings": {
            "Clearance.Protected": "PROTECTED"
        },
        "allow_jit_provisioning": true
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/auth/sso/providers/entra-id")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(entra_cfg.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Happy path: Entra ID login with PKCE S256 verification, role & clearance mapping
    let (state, nonce, binding, challenge) = start_auth_flow(&app, "entra-id").await;
    let exp = Utc::now().timestamp() + 600;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer,
        "sub": "entra-oid-001",
        "aud": "gantry-entra-client",
        "exp": exp,
        "nonce": nonce,
        "upn": "jane.smith@agency.gov.au",
        "name": "Jane Smith",
        "roles": ["Gantry.Admins"],
        "groups": ["Clearance.Protected"]
    });

    let cb_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/auth/oidc/callback?code=code-1&state={state}"
                ))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding}"))
                .header(header::ACCEPT, "application/json")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::OK);
    let session_tok = extract_set_cookie(&cb_resp, "gantry_session").expect("session cookie");
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(cb_resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["api_response"]["username"], "jane.smith@agency.gov.au");
    assert_eq!(body["api_response"]["is_admin"], true);
    assert_eq!(body["api_response"]["classification"], "PROTECTED");

    // Verify PKCE S256 verifier sent to token endpoint matches original code_challenge
    let sent_verifier = idp
        .last_code_verifier
        .lock()
        .unwrap()
        .clone()
        .expect("code_verifier");
    let recomputed_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(sent_verifier.as_bytes()));
    assert_eq!(recomputed_challenge, challenge);

    // Verify issued session authenticates `/api/v4/user/whoami`
    let me_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/user/whoami")
                .header(header::COOKIE, format!("gantry_session={session_tok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);

    // 3. Replaying the same state must fail (single-use atomic consumption)
    let replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/auth/oidc/callback?code=code-1&state={state}"
                ))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

    // 4. Failure: unknown/bad state
    let bad_state = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v4/auth/oidc/callback?code=code-x&state=nonexistent-state")
                .header(header::COOKIE, format!("gantry_oidc_binding={binding}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_state.status(), StatusCode::UNAUTHORIZED);

    // 5. Failure: missing browser binding cookie (Login CSRF protection)
    let (state_csrf, _nonce_csrf, _binding_csrf, _) = start_auth_flow(&app, "entra-id").await;
    let no_cookie = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/auth/oidc/callback?code=c&state={state_csrf}"
                ))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_cookie.status(), StatusCode::UNAUTHORIZED);

    // 6. Failure: bad nonce in ID token
    let (state_n, _nonce_n, binding_n, _) = start_auth_flow(&app, "entra-id").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer,
        "sub": "u-nonce",
        "aud": "gantry-entra-client",
        "exp": exp,
        "nonce": "wrong-nonce-value",
        "preferred_username": "bob@agency.gov.au"
    });
    let bad_nonce = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/auth/oidc/callback?code=c&state={state_n}"))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding_n}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_nonce.status(), StatusCode::UNAUTHORIZED);

    // 7. Failure: expired ID token
    let (state_e, nonce_e, binding_e, _) = start_auth_flow(&app, "entra-id").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer,
        "sub": "u-exp",
        "aud": "gantry-entra-client",
        "exp": Utc::now().timestamp() - 3600,
        "nonce": nonce_e,
        "preferred_username": "expired@agency.gov.au"
    });
    let expired = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/auth/oidc/callback?code=c&state={state_e}"))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding_e}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);

    // 8. Failure: wrong audience
    let (state_a, nonce_a, binding_a, _) = start_auth_flow(&app, "entra-id").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer,
        "sub": "u-aud",
        "aud": "some-other-client",
        "exp": exp,
        "nonce": nonce_a,
        "preferred_username": "aud@agency.gov.au"
    });
    let wrong_aud = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/auth/oidc/callback?code=c&state={state_a}"))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding_a}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_aud.status(), StatusCode::UNAUTHORIZED);

    // 9. Failure: wrong issuer
    let (state_i, nonce_i, binding_i, _) = start_auth_flow(&app, "entra-id").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": "https://evil-idp.example",
        "sub": "u-iss",
        "aud": "gantry-entra-client",
        "exp": exp,
        "nonce": nonce_i,
        "preferred_username": "iss@agency.gov.au"
    });
    let wrong_iss = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v4/auth/oidc/callback?code=c&state={state_i}"))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding_i}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_iss.status(), StatusCode::UNAUTHORIZED);

    // 10. Failure: forged signature (signed with wrong key not in JWKS)
    let (state_sig, nonce_sig, binding_sig, _) = start_auth_flow(&app, "entra-id").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer,
        "sub": "u-sig",
        "aud": "gantry-entra-client",
        "exp": exp,
        "nonce": nonce_sig,
        "preferred_username": "sig@agency.gov.au"
    });
    *idp.override_wrong_key.lock().unwrap() = true;
    let bad_sig = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/auth/oidc/callback?code=c&state={state_sig}"
                ))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding_sig}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    *idp.override_wrong_key.lock().unwrap() = false;
    assert_eq!(bad_sig.status(), StatusCode::UNAUTHORIZED);

    // 11. Failure: algorithm confusion (HS256 rejected)
    let (state_alg, nonce_alg, binding_alg, _) = start_auth_flow(&app, "entra-id").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer,
        "sub": "u-alg",
        "aud": "gantry-entra-client",
        "exp": exp,
        "nonce": nonce_alg,
        "preferred_username": "alg@agency.gov.au"
    });
    *idp.override_alg.lock().unwrap() = Some(Algorithm::HS256);
    let bad_alg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/auth/oidc/callback?code=c&state={state_alg}"
                ))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding_alg}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    *idp.override_alg.lock().unwrap() = None;
    assert_eq!(bad_alg.status(), StatusCode::UNAUTHORIZED);

    // 12. Council C1 regression: IdP user attempting to take over local `admin` account is BLOCKED (403)
    let (state_adm, nonce_adm, binding_adm, _) = start_auth_flow(&app, "entra-id").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer,
        "sub": "attacker-sub-999",
        "aud": "gantry-entra-client",
        "exp": exp,
        "nonce": nonce_adm,
        "preferred_username": "admin",
        "upn": "admin",
        "email": "admin@agency.gov.au",
        "name": "Evil Attacker"
    });
    let takeover_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/auth/oidc/callback?code=evil-code&state={state_adm}"
                ))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding_adm}"))
                .header(header::ACCEPT, "application/json")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        takeover_resp.status(),
        StatusCode::FORBIDDEN,
        "OIDC must NEVER auto-link or take over an existing local account such as 'admin'"
    );

    // 13. Council H5 regression: client_secret_env outside GANTRY_OIDC_* namespace is rejected (400)
    let bad_env_cfg = json!({
        "id": "bad-env-idp",
        "name": "Bad Secret Env",
        "kind": "oidc",
        "enabled": true,
        "issuer_url": issuer,
        "client_id": "client-1",
        "redirect_uri": "http://127.0.0.1:8080/api/v4/auth/oidc/callback",
        "client_secret_env": "GANTRY_ADMIN_PASSWORD"
    });
    let bad_env_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/auth/sso/providers/bad-env-idp")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(bad_env_cfg.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_env_resp.status(), StatusCode::BAD_REQUEST);

    // 14. Okta config: verify allow_jit_provisioning defaults to false (403), then enable it for 302 happy path
    let okta_cfg_no_jit = json!({
        "id": "okta",
        "name": "Okta Workforce Identity",
        "kind": "oidc",
        "enabled": true,
        "issuer_url": issuer,
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "client_id": "gantry-okta-client",
        "redirect_uri": "http://127.0.0.1:8080/api/v4/auth/oidc/callback",
        "scopes": ["openid", "profile", "email", "groups"],
        "group_claim": "groups",
        "role_mappings": { "okta-analysts": ["user"] },
        "clearance_mappings": { "okta-official-sensitive": "OFFICIAL: Sensitive" }
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/auth/sso/providers/okta")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(okta_cfg_no_jit.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let (state_nojit, nonce_nojit, binding_nojit, _) = start_auth_flow(&app, "okta").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer,
        "sub": "okta-00u123",
        "aud": "gantry-okta-client",
        "exp": exp,
        "nonce": nonce_nojit,
        "preferred_username": "alex.okta@agency.gov.au",
        "email": "alex.okta@agency.gov.au",
        "name": "Alex Okta",
        "groups": ["okta-analysts", "okta-official-sensitive"]
    });
    let okta_nojit_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/auth/oidc/callback?code=okta-code&state={state_nojit}"
                ))
                .header(
                    header::COOKIE,
                    format!("gantry_oidc_binding={binding_nojit}"),
                )
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        okta_nojit_cb.status(),
        StatusCode::FORBIDDEN,
        "allow_jit_provisioning must default to false (fail closed)"
    );

    // Enable explicit JIT provisioning and verify Okta browser redirect 302 succeeds
    let mut okta_cfg = okta_cfg_no_jit;
    okta_cfg["allow_jit_provisioning"] = json!(true);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v4/auth/sso/providers/okta")
                .header(header::COOKIE, &admin_cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(okta_cfg.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let (state_ok, nonce_ok, binding_ok, _) = start_auth_flow(&app, "okta").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer,
        "sub": "okta-00u123",
        "aud": "gantry-okta-client",
        "exp": exp,
        "nonce": nonce_ok,
        "preferred_username": "alex.okta@agency.gov.au",
        "email": "alex.okta@agency.gov.au",
        "name": "Alex Okta",
        "groups": ["okta-analysts", "okta-official-sensitive"]
    });
    let okta_cb = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v4/auth/oidc/callback?code=okta-code&state={state_ok}"
                ))
                .header(header::COOKIE, format!("gantry_oidc_binding={binding_ok}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(okta_cb.status(), StatusCode::FOUND);
    assert_eq!(okta_cb.headers().get(header::LOCATION).unwrap(), "/");
    assert!(extract_set_cookie(&okta_cb, "gantry_session").is_some());
}

async fn send(app: &Router, request: Request<axum::body::Body>) -> (StatusCode, HeaderMap, Value) {
    let resp = app.clone().oneshot(request).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    )
}

fn put_json(uri: &str, cookie: &str, body: &Value) -> Request<axum::body::Body> {
    Request::builder()
        .method("PUT")
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap()
}

fn get_as_browser(uri: &str, cookie: &str) -> Request<axum::body::Body> {
    Request::builder()
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header(header::ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
        .body(axum::body::Body::empty())
        .unwrap()
}

/// The identity provider sends a browser to the callback, so a person sees whatever it returns.
#[tokio::test]
async fn a_failed_sign_in_returns_the_browser_to_the_sign_in_page() {
    let (issuer, idp) = start_mock_idp().await;
    let (_dir, app, admin) = setup_gantry_app().await;
    let provider = json!({
        "id": "agency", "name": "Agency", "issuer_url": issuer, "client_id": "gantry", "enabled": true,
        "redirect_uri": "http://127.0.0.1:8080/api/v4/auth/oidc/callback",
    });
    let (status, _, _) = send(
        &app,
        put_json("/api/v4/auth/sso/providers/agency", &admin, &provider),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, headers, _) = send(
        &app,
        get_as_browser("/api/v4/auth/oidc/callback?error=access_denied", ""),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(headers[header::LOCATION], "/?sso_error=failed");

    // The provider accepted this person, but they have no Gantry account and cannot create one.
    let (state, nonce, binding, _) = start_auth_flow(&app, "agency").await;
    *idp.next_claims.lock().unwrap() = json!({
        "iss": issuer, "sub": "stranger", "aud": "gantry", "nonce": nonce,
        "exp": Utc::now().timestamp() + 600, "preferred_username": "stranger@agency.gov.au",
    });
    let (status, headers, _) = send(
        &app,
        get_as_browser(
            &format!("/api/v4/auth/oidc/callback?code=c&state={state}"),
            &format!("gantry_oidc_binding={binding}"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(headers[header::LOCATION], "/?sso_error=no_account");
    assert!(!headers
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|c| c.to_str().unwrap().starts_with("gantry_session=")));
}

#[tokio::test]
async fn saml_and_directory_sync_cannot_be_turned_on() {
    let (issuer, _idp) = start_mock_idp().await;
    let (_dir, app, admin) = setup_gantry_app().await;

    let saml = json!({ "id": "old", "name": "Old", "kind": "saml", "issuer_url": issuer, "client_id": "x", "enabled": true });
    let (status, _, body) = send(
        &app,
        put_json("/api/v4/auth/sso/providers/old", &admin, &saml),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["api_error_message"]
        .as_str()
        .unwrap()
        .contains("OpenID Connect"));

    let mut directory = json!({ "enabled": true, "protocol": "ldaps", "host": "dc.agency.gov.au" });
    let (status, _, _) = send(&app, put_json("/api/v4/auth/directory", &admin, &directory)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    directory["enabled"] = json!(false);
    let (status, _, _) = send(&app, put_json("/api/v4/auth/directory", &admin, &directory)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn an_open_page_does_not_keep_a_session_alive() {
    let dir = tempdir().unwrap();
    let storage = Storage::open(
        dir.path(),
        ClassificationEngine::new(au_pspf_ism_config()).unwrap(),
    )
    .unwrap();
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().unwrap();
    engine
        .db()
        .seed_default_admin("AdminPass!2026", "TOP SECRET")
        .unwrap();
    let app = build_router(AppState::new(engine.clone(), false, None, 500));
    let whoami = |token: &str, header_name: Option<&'static str>| {
        let mut request = Request::builder()
            .uri("/api/v4/user/whoami")
            .header(header::COOKIE, format!("gantry_session={token}"));
        if let Some(name) = header_name {
            request = request.header(name, "1");
        }
        request.body(axum::body::Body::empty()).unwrap()
    };
    let session_left_for = |minutes: i64| {
        let session = gantry_store::Session {
            token: format!("token-{minutes}-{}", rand::random::<u64>()),
            username: "admin".to_string(),
            created_at: Utc::now() - chrono::Duration::minutes(minutes),
            expires_at: Utc::now() + chrono::Duration::hours(8),
            second_factor: false,
            password_change_due: false,
        };
        engine.db().put_session(&session).unwrap();
        session.token
    };

    let (status, _, body) = send(&app, whoami(&session_left_for(14), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_response"]["session_idle_secs"], 900);
    let (status, _, _) = send(&app, whoami(&session_left_for(16), None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Neither a timed refresh nor a live-update connection counts as somebody being there.
    for name in ["x-gantry-background", "upgrade"] {
        let token = session_left_for(14);
        let (status, _, _) = send(&app, whoami(&token, Some(name))).await;
        assert_eq!(status, StatusCode::OK);
        let session = engine.db().get_active_session(&token, 13 * 60, false);
        assert!(session.unwrap().is_none(), "{name} restarted the clock");
    }
}

async fn sign_in(
    app: &Router,
    idp: &MockIdpState,
    claims: Value,
) -> (StatusCode, HeaderMap, Value) {
    let (state, nonce, binding, _) = start_auth_flow(app, "agency").await;
    let mut all = json!({
        "iss": idp.issuer, "aud": "gantry", "nonce": nonce, "exp": Utc::now().timestamp() + 600,
    });
    all.as_object_mut()
        .unwrap()
        .extend(claims.as_object().unwrap().clone());
    *idp.next_claims.lock().unwrap() = all;
    let request = Request::builder()
        .uri(format!("/api/v4/auth/oidc/callback?code=c&state={state}"))
        .header(header::COOKIE, format!("gantry_oidc_binding={binding}"))
        .header(header::ACCEPT, "application/json")
        .body(axum::body::Body::empty())
        .unwrap();
    send(app, request).await
}

/// What an administrator taking access away does here, losing a group at the provider does too.
#[tokio::test]
async fn losing_a_group_revokes_what_was_set_up_with_it() {
    let (issuer, idp) = start_mock_idp().await;
    let (_dir, app, admin) = setup_gantry_app().await;
    let provider = json!({
        "id": "agency", "name": "Agency", "issuer_url": issuer, "client_id": "gantry",
        "enabled": true, "allow_jit_provisioning": true,
        "redirect_uri": "http://127.0.0.1:8080/api/v4/auth/oidc/callback",
        "role_mappings": { "Admins": ["admin", "user"], "Staff": ["user"] },
        "clearance_mappings": { "Cleared": "PROTECTED" },
    });
    let uri = "/api/v4/auth/sso/providers/agency";
    assert_eq!(
        send(&app, put_json(uri, &admin, &provider)).await.0,
        StatusCode::OK
    );

    let jo = |groups: Value| json!({ "sub": "jo", "preferred_username": "jo@agency.gov.au", "groups": groups });
    let cookie_of = |headers: &HeaderMap| {
        let cookies = headers.get_all(header::SET_COOKIE).iter();
        let mut cookies = cookies.filter_map(|c| c.to_str().ok()?.split(';').next());
        cookies
            .find(|c| c.starts_with("gantry_session="))
            .unwrap()
            .to_string()
    };
    let whoami = |name: header::HeaderName, value: String| {
        let request = Request::builder()
            .uri("/api/v4/user/whoami")
            .header(name, value);
        send(&app, request.body(axum::body::Body::empty()).unwrap())
    };

    let (status, headers, _) = sign_in(&app, &idp, jo(json!(["Admins", "Cleared"]))).await;
    assert_eq!(status, StatusCode::OK);
    let old_session = cookie_of(&headers);
    let request = Request::builder()
        .method("POST")
        .uri("/api/v4/auth/apikey")
        .header(header::COOKIE, &old_session)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(
            json!({ "name": "script", "acl": ["R"] }).to_string(),
        ))
        .unwrap();
    let (status, _, reply) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let key = format!(
        "Bearer {}",
        reply["api_response"]["apikey"].as_str().unwrap()
    );
    assert_eq!(
        whoami(header::AUTHORIZATION, key.clone()).await.0,
        StatusCode::OK
    );

    // Signing in again with the same groups changes nothing.
    sign_in(&app, &idp, jo(json!(["Admins", "Cleared"]))).await;
    assert_eq!(
        whoami(header::AUTHORIZATION, key.clone()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        whoami(header::COOKIE, old_session.clone()).await.0,
        StatusCode::OK
    );

    let (status, headers, body) = sign_in(&app, &idp, jo(json!(["Staff"]))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_response"]["is_admin"], false);
    assert_eq!(
        whoami(header::AUTHORIZATION, key).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        whoami(header::COOKIE, old_session).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        whoami(header::COOKIE, cookie_of(&headers)).await.0,
        StatusCode::OK
    );

    // A disabled account stays disabled.
    let uri = "/api/v4/user/jo@agency.gov.au";
    let (status, _, reply) = send(&app, {
        let mut request = put_json(uri, &admin, &json!({ "is_active": false }));
        *request.method_mut() = axum::http::Method::POST;
        request
    })
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    for _ in 0..2 {
        let (status, _, _) = sign_in(&app, &idp, jo(json!(["Admins"]))).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // Somebody else whose name comes out the same does not get the account.
    let other = json!({ "sub": "other", "preferred_username": "JO@agency.gov.au" });
    assert_eq!(sign_in(&app, &idp, other).await.0, StatusCode::FORBIDDEN);
}

/// With `GANTRY_REQUIRE_MFA`, reviewing needs a second factor in this sign-in. For single sign-on
/// that is up to the provider, because Gantry does not ask for its own code there.
#[tokio::test]
async fn reviewing_after_single_sign_on_needs_the_providers_second_factor() {
    let (issuer, idp) = start_mock_idp().await;
    let (dir, app, admin) = setup_gantry_app_with(true).await;
    let mut provider = json!({
        "id": "agency", "name": "Agency", "issuer_url": issuer, "client_id": "gantry",
        "enabled": true, "allow_jit_provisioning": true,
        "redirect_uri": "http://127.0.0.1:8080/api/v4/auth/oidc/callback",
        "role_mappings": { "Approvers": ["approver"] },
    });
    let uri = "/api/v4/auth/sso/providers/agency";
    assert_eq!(
        send(&app, put_json(uri, &admin, &provider)).await.0,
        StatusCode::OK
    );
    let jo = |amr: Value| json!({ "sub": "jo", "preferred_username": "jo", "groups": ["Approvers"], "amr": amr });
    // Reviewing a transfer that does not exist gets past the check to `404`.
    let review = async |claims: Value| {
        let (status, headers, body) = sign_in(&app, &idp, claims).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut cookies = headers.get_all(header::SET_COOKIE).iter();
        let cookie = cookies
            .find_map(|c| {
                let cookie = c.to_str().ok()?.split(';').next()?;
                cookie.starts_with("gantry_session=").then_some(cookie)
            })
            .unwrap();
        let request = |method: &str, uri: &str, body: Value| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let (_, _, mfa) = send(&app, request("GET", "/api/v4/auth/mfa/status", Value::Null)).await;
        assert_eq!(mfa["api_response"]["single_sign_on"], true);
        let body = json!({ "action": "approve", "justification": "Checked by hand" });
        let uri = "/api/v4/transfer/quarantine/none/review";
        let (status, _, reply) = send(&app, request("POST", uri, body)).await;
        let was_let_in = status == StatusCode::NOT_FOUND;
        assert!(was_let_in || status == StatusCode::FORBIDDEN, "{reply}");
        assert_eq!(mfa["api_response"]["signed_in_with_mfa"], was_let_in);
        was_let_in
    };

    assert!(!review(jo(Value::Null)).await);
    assert!(!review(jo(json!(["pwd"]))).await);
    assert!(review(jo(json!(["pwd", "mfa"]))).await);

    // A Gantry code of their own does not count, because nobody asked for it.
    let db = gantry_store::Datastore::open(dir.path().join("gantry.db")).unwrap();
    db.put_user_mfa(&gantry_store::UserMfaRecord {
        username: "jo".to_string(),
        secret_b32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
        enabled: true,
        enrolled_at: Some(Utc::now()),
        last_used_step: None,
        recovery_hashes: Vec::new(),
    })
    .unwrap();
    assert!(!review(jo(json!(["pwd"]))).await);

    // An administrator can say that the provider always asks for one.
    provider["enforces_mfa"] = json!(true);
    assert_eq!(
        send(&app, put_json(uri, &admin, &provider)).await.0,
        StatusCode::OK
    );
    assert!(review(jo(Value::Null)).await);
}
