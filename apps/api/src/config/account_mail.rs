//! Headquarter's opt-in for the RSAuth mailer and the portal's account links.

use headquarter_core::{BoxError, Environment};
use headquarter_database::{Env, EnvParser};
use rsauth::smtp::SmtpConfig;
use rsauth::{AuthConfig, Signups};
use url::Url;

pub(crate) fn account_mail(
    env: &Env,
    environment: Environment,
    auth: &AuthConfig,
) -> Result<Option<SmtpConfig>, BoxError> {
    let Some(email) = auth.email() else {
        return Ok(None);
    };
    let smtp = SmtpConfig::parse(env.as_ref())?;
    let mut settings = EnvParser::new(env);
    let origin = Url::parse(auth.public_url())?.origin();
    let portal_link = |link: &str, path: &str| {
        Url::parse(link).is_ok_and(|url| {
            url.origin() == origin
                && url.path() == path
                && url.query().is_none()
                && url.fragment().is_none()
                && url.username().is_empty()
                && url.password().is_none()
        })
    };
    if !portal_link(email.link_url(), "/sign-in/email") {
        settings.reject("AUTH_EMAIL_LINK_URL");
    }
    if !email
        .recovery_url()
        .is_some_and(|link| portal_link(link, "/recover-password"))
    {
        settings.reject("AUTH_PASSWORD_RECOVERY_URL");
    }
    if email.new_accounts() != Signups::Off {
        settings.reject("AUTH_EMAIL_NEW_ACCOUNTS");
    }
    if !environment.is_local() {
        if smtp.as_ref().is_some_and(SmtpConfig::logs) {
            settings.reject("AUTH_SMTP_LOG");
        }
        // SmtpConfig already validated the flag. Keep the same false spellings it accepts.
        if env.get("AUTH_SMTP_ALLOW_PLAIN").is_some_and(|value| {
            !matches!(
                value.to_ascii_lowercase().as_str(),
                "false" | "0" | "no" | "off"
            )
        }) {
            settings.reject("AUTH_SMTP_ALLOW_PLAIN");
        }
    }
    if smtp.is_none() {
        settings.reject("AUTH_SMTP_URL");
    }
    settings.finish("api.auth.mail.invalid")?;
    Ok(smtp)
}

#[cfg(test)]
mod tests {
    use super::*;

    use headquarter_database::EnvError;

    fn email_settings(overrides: &[(&str, &str)]) -> Env {
        [
            ("AUTH_PUBLIC_URL", "https://hub.example.test".to_owned()),
            ("AUTH_OPAQUE_KEY", rsauth::opaque::generate_setup()),
            ("AUTH_EMAIL_SECRET", rsauth::opaque::generate_setup()),
            ("AUTH_METHODS", "password,email".to_owned()),
            (
                "AUTH_EMAIL_LINK_URL",
                "https://hub.example.test/sign-in/email".to_owned(),
            ),
            (
                "AUTH_PASSWORD_RECOVERY_URL",
                "https://hub.example.test/recover-password".to_owned(),
            ),
            ("AUTH_SMTP_URL", "smtps://mail.example.test".to_owned()),
            ("AUTH_SMTP_FROM", "mail@example.test".to_owned()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .chain(
            overrides
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string())),
        )
        .collect()
    }

    fn configured(env: &Env, environment: Environment) -> Result<Option<SmtpConfig>, BoxError> {
        let auth = AuthConfig::parse(env.as_ref())?;
        account_mail(env, environment, &auth)
    }

    #[test]
    fn password_only_leaves_mail_off() {
        let env = email_settings(&[
            ("AUTH_METHODS", "password"),
            ("AUTH_EMAIL_LINK_URL", ""),
            ("AUTH_EMAIL_SECRET", ""),
            ("AUTH_PASSWORD_RECOVERY_URL", ""),
        ]);
        assert!(
            configured(&env, Environment::Production)
                .expect("valid")
                .is_none()
        );
    }

    #[test]
    fn email_requires_smtp_recovery_and_trusted_links_without_signups() {
        assert!(
            configured(&email_settings(&[]), Environment::Production)
                .expect("valid")
                .is_some()
        );

        let env = email_settings(&[
            (
                "AUTH_EMAIL_LINK_URL",
                "https://other.example.test/sign-in/email",
            ),
            ("AUTH_PASSWORD_RECOVERY_URL", ""),
            ("AUTH_EMAIL_NEW_ACCOUNTS", "open"),
            ("AUTH_SMTP_URL", ""),
            ("AUTH_SMTP_FROM", ""),
        ]);
        let error = configured(&env, Environment::Production).expect_err("incomplete opt-in");
        let error = error
            .downcast_ref::<EnvError>()
            .expect("mail configuration error");
        assert_eq!(
            error.fields,
            [
                "AUTH_EMAIL_LINK_URL",
                "AUTH_PASSWORD_RECOVERY_URL",
                "AUTH_EMAIL_NEW_ACCOUNTS",
                "AUTH_SMTP_URL",
            ]
        );
    }

    #[test]
    fn development_mail_transports_are_local_only() {
        for (settings, field) in [
            (
                [
                    ("AUTH_SMTP_URL", "smtp://localhost:1025"),
                    ("AUTH_SMTP_ALLOW_PLAIN", "On"),
                ],
                "AUTH_SMTP_ALLOW_PLAIN",
            ),
            (
                [("AUTH_SMTP_URL", ""), ("AUTH_SMTP_LOG", "yes")],
                "AUTH_SMTP_LOG",
            ),
        ] {
            let env = email_settings(&settings);
            assert!(
                configured(&env, Environment::Local)
                    .expect("valid local mail")
                    .is_some()
            );
            let error = configured(&env, Environment::Staging).expect_err("local only");
            let error = error
                .downcast_ref::<EnvError>()
                .expect("mail configuration error");
            assert_eq!(error.fields, [field]);
        }
    }

    #[test]
    fn account_links_use_their_own_portal_landing_paths() {
        let env = email_settings(&[
            ("AUTH_EMAIL_LINK_URL", "https://hub.example.test/enroll"),
            (
                "AUTH_PASSWORD_RECOVERY_URL",
                "https://hub.example.test/recover-password?next=1",
            ),
        ]);
        let error = configured(&env, Environment::Production).expect_err("wrong landing URLs");
        let error = error
            .downcast_ref::<EnvError>()
            .expect("mail configuration error");
        assert_eq!(
            error.fields,
            ["AUTH_EMAIL_LINK_URL", "AUTH_PASSWORD_RECOVERY_URL"]
        );
    }
}
