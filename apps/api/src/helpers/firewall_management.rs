//! Interactive administrator authorization for live firewall management.

use headquarter_core::{Caller, DeviceService, DomainError, FirewallManagementAuthorization};
use headquarter_middleware::Session;
use rsauth::RsAuth;
use uuid::Uuid;

/// Bind the verified session to the authorization snapshot. Recheck both before dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagementBinding {
    pub session: Uuid,
    pub authority: FirewallManagementAuthorization,
}

pub async fn authorize(
    devices: &DeviceService,
    auth: &RsAuth,
    session: &Session,
    caller: &Caller,
    device: Uuid,
) -> Result<ManagementBinding, DomainError> {
    let (signed_in, session) = session.binding(auth).await?;
    if signed_in != *caller {
        return Err(DomainError::forbidden(
            "Your session has ended. Sign in again.",
        ));
    }
    let authority = devices
        .authorize_firewall_management(&signed_in, device)
        .await?;
    Ok(ManagementBinding { session, authority })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::extract::FromRequestParts;
    use axum::http::{Request, header::AUTHORIZATION};
    use headquarter_core::Level;
    use headquarter_core::testing::{MemoryHubKeys, device};
    use headquarter_protocol::Platform;

    use super::*;
    use crate::helpers::accounts::AuthAccounts;
    use crate::helpers::testing::{PIN, administrator, auth, services, sign_in};

    async fn session(token: &str) -> Session {
        let (mut parts, ()) = Request::builder()
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .body(())
            .unwrap()
            .into_parts();
        Session::from_request_parts(&mut parts, &()).await.unwrap()
    }

    #[tokio::test]
    async fn management_is_bound_to_the_current_interactive_session() {
        let auth = auth().await;
        let admin = administrator(&auth).await;
        let another = sign_in(&auth, "admin").await;
        let services = services();
        let devices = DeviceService::new(
            services.repository.clone(),
            Arc::new(AuthAccounts(auth.clone())),
            services.clock,
            Arc::new(MemoryHubKeys::new(PIN)),
        );
        let device = headquarter_core::Device {
            owner: Some(admin.id),
            ..device(Platform::Linux)
        };
        let id = device.id;
        services.repository.put(device);
        let caller = Caller::Account {
            id: admin.id,
            level: Level::Administrator,
        };
        let first = session(&admin.token).await;
        let second = session(&another.token).await;
        let initial = authorize(&devices, &auth, &first, &caller, id)
            .await
            .unwrap();
        let next = authorize(&devices, &auth, &second, &caller, id)
            .await
            .unwrap();
        assert_ne!(initial.session, next.session);
        assert_eq!(initial.authority, next.authority);
        assert!(
            authorize(&devices, &auth, &first, &Caller::Guest, id)
                .await
                .is_err()
        );

        let principal = auth.service().verify(&admin.token).await.unwrap();
        auth.sessions().unwrap().logout(&principal).await.unwrap();
        assert!(
            authorize(&devices, &auth, &first, &caller, id)
                .await
                .is_err()
        );
        assert_eq!(
            authorize(&devices, &auth, &second, &caller, id)
                .await
                .unwrap(),
            next
        );
    }
}
