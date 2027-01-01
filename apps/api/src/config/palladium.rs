use std::collections::HashMap;
use std::fmt;

use headquarter_database::EnvParser;
use serde_json::{Map, Value};
use url::Url;
use uuid::Uuid;

/// Browser links for devices using Palladium.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct PalladiumConfig {
    pub enabled: bool,
    urls: HashMap<Uuid, Url>,
}

impl fmt::Debug for PalladiumConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PalladiumConfig")
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl PalladiumConfig {
    pub(super) fn parse(parser: &mut EnvParser<'_>) -> Self {
        let enabled = parser.parse_or("PALLADIUM_ENABLED", false);
        Self::new(enabled, parser.optional("PALLADIUM_URLS").as_deref())
    }

    pub(crate) fn new(enabled: bool, urls: Option<&str>) -> Self {
        if !enabled {
            return Self::default();
        }

        let entries = urls
            .and_then(|value| serde_json::from_str::<Map<String, Value>>(value).ok())
            .unwrap_or_default();
        let urls = entries
            .into_iter()
            .filter_map(|(id, value)| Some((id.parse().ok()?, parse_url(value.as_str()?)?)))
            .collect();
        Self { enabled, urls }
    }

    pub fn browser_url(&self, id: Uuid) -> Option<&str> {
        if !self.enabled {
            return None;
        }
        self.urls.get(&id).map(Url::as_str)
    }
}

fn parse_url(value: &str) -> Option<Url> {
    if value.trim() != value || value.chars().any(|ch| ch.is_control() || ch == '\\') {
        return None;
    }

    // The URL parser tolerates empty userinfo and missing authority for special schemes.
    let (scheme, after_scheme) = value.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let url = Url::parse(value).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_urls_that_would_be_unsafe_to_publish() {
        for value in [
            "javascript:alert(1)",
            "ftp://dash.example/",
            "/palladium",
            "//dash.example/palladium",
            "https:dash.example/palladium",
            "https:alice:secret@dash.example/palladium://other.example/",
            "https:///palladium",
            "http://:8080/palladium",
            "https://dash.example\\palladium",
            "https://dash.example/palla\ndium",
            "https://dash.example/palladium\u{7f}",
            "https://dash.example/palladium ",
            "https://user:password@dash.example/palladium",
            "https://@dash.example/palladium",
            "https://:@dash.example/palladium",
            "https://dash.example/palladium?token=avoided",
            "https://dash.example/palladium?",
            "https://dash.example/palladium#section",
            "https://dash.example/palladium#",
        ] {
            assert!(parse_url(value).is_none(), "accepted {value:?}");
        }
    }
}
