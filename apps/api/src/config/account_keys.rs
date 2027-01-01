use rsauth::{AuthConfig, AuthMethod, ConfigError};

/// Headquarter serves the sign-in page at the configured public hub origin.
pub(crate) fn account_keys(config: &AuthConfig) -> Result<(), ConfigError> {
    let mut fields = Vec::new();
    if config.enabled(AuthMethod::Passkey) && !config.enabled(AuthMethod::Password) {
        fields.push("AUTH_METHODS");
    }
    if config
        .mfa()
        .and_then(|mfa| mfa.webauthn())
        .is_some_and(|keys| {
            !keys
                .origins()
                .iter()
                .any(|origin| origin == config.public_url())
        })
    {
        fields.push("AUTH_WEBAUTHN_ORIGINS");
    }
    if fields.is_empty() {
        Ok(())
    } else {
        Err(ConfigError::new(fields))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn setup(methods: &str, origins: &str) -> AuthConfig {
        let mut env: HashMap<String, String> = HashMap::from([
            ("AUTH_PUBLIC_URL".into(), "https://hub.example.test".into()),
            ("AUTH_METHODS".into(), methods.into()),
            ("AUTH_MFA".into(), "true".into()),
            ("AUTH_MFA_KEY".into(), rsauth::base64url::encode(&[9; 32])),
            ("AUTH_MFA_WEBAUTHN".into(), "true".into()),
            ("AUTH_WEBAUTHN_RP_ID".into(), "hub.example.test".into()),
            ("AUTH_WEBAUTHN_ORIGINS".into(), origins.into()),
        ]);
        if methods.contains("password") {
            env.insert("AUTH_OPAQUE_KEY".into(), rsauth::opaque::generate_setup());
        }
        AuthConfig::parse(&env).expect("valid RSAuth settings")
    }

    #[test]
    fn passkeys_require_the_portal_origin_and_a_password_fallback() {
        let origin = "https://hub.example.test";
        assert!(account_keys(&setup("password,passkey", origin)).is_ok());
        let wrong = setup("password,passkey", "https://other.hub.example.test");
        assert_eq!(
            account_keys(&wrong).expect_err("hub missing").fields,
            ["AUTH_WEBAUTHN_ORIGINS"]
        );
        let no_password = setup("passkey", origin);
        assert_eq!(
            account_keys(&no_password)
                .expect_err("fallback required")
                .fields,
            ["AUTH_METHODS"]
        );
    }
}
