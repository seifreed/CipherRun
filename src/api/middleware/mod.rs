// Middleware Module

pub mod auth;
pub mod auth_throttle;
pub mod cors;
pub mod metrics;
pub mod proxy;
pub mod rate_limit;
pub mod unread_body;

pub use auth::{
    AuthExtension, authenticate, check_permission, get_auth_extension, get_permission,
    require_admin, require_user,
};
pub use auth_throttle::{AuthFailureThrottle, throttle_failed_authentication};
pub use cors::cors_layer_with_origins;
pub use metrics::metrics;
pub use rate_limit::{PerKeyRateLimiter, rate_limit};
pub use unread_body::close_on_unread_body;

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::config::Permission;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;

    #[test]
    fn test_check_permission_allows_and_denies() {
        assert!(check_permission(Permission::ReadOnly, Permission::User).is_ok());
        assert!(check_permission(Permission::Admin, Permission::Admin).is_ok());
        assert!(check_permission(Permission::Admin, Permission::User).is_err());
    }

    #[test]
    fn test_get_permission_and_auth_extension_from_mod() {
        let mut req = HttpRequest::builder()
            .uri("/")
            .body(Body::empty())
            .expect("request build");

        let auth = AuthExtension {
            permission: Permission::User,
            key_id: "key-id".to_string(),
            principal_id: "principal-id".to_string(),
            tenant_id: None,
        };
        req.extensions_mut().insert(auth.clone());

        let permission = get_permission(&req).expect("permission exists");
        assert_eq!(permission, Permission::User);

        let ext = get_auth_extension(&req).expect("auth ext exists");
        assert_eq!(ext.key_id, "key-id");
    }
}
