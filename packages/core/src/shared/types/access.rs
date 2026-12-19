//! Who calls the API, at one of the four access levels of ADR-010.

use uuid::Uuid;

/// An access level. Each level includes the ones below it, so `Level` compares in that order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Level {
    /// Signed out: sees only what is Public.
    Guest,
    User,
    Manager,
    Administrator,
}

impl Level {
    pub const ALL: [Self; 4] = [Self::Guest, Self::User, Self::Manager, Self::Administrator];

    /// The id of an app's access level (#35): in the apps file, the API and the Activity log.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Guest => "public",
            Self::User => "signed-in",
            Self::Manager => "managers",
            Self::Administrator => "administrators",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|level| level.id() == id)
    }
}

/// The caller of one request: a signed-out guest, or an account with its level.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Caller {
    Guest,
    Account { id: Uuid, level: Level },
}

impl Caller {
    pub fn level(&self) -> Level {
        match self {
            Self::Guest => Level::Guest,
            Self::Account { level, .. } => *level,
        }
    }

    /// The account id, or `None` for a guest.
    pub fn id(&self) -> Option<Uuid> {
        match self {
            Self::Guest => None,
            Self::Account { id, .. } => Some(*id),
        }
    }

    /// Whether the caller holds `level` or a higher one.
    pub fn reaches(&self, level: Level) -> bool {
        self.level() >= level
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn higher_levels_include_lower_ones() {
        let manager = Caller::Account {
            id: Uuid::nil(),
            level: Level::Manager,
        };
        assert!(manager.reaches(Level::Guest));
        assert!(manager.reaches(Level::User));
        assert!(manager.reaches(Level::Manager));
        assert!(!manager.reaches(Level::Administrator));
        assert_eq!(manager.id(), Some(Uuid::nil()));
    }

    #[test]
    fn level_ids_round_trip() {
        for level in Level::ALL {
            assert_eq!(Level::parse(level.id()), Some(level));
        }
        assert_eq!(Level::parse("users"), None);
    }

    #[test]
    fn guests_reach_only_public() {
        assert!(Caller::Guest.reaches(Level::Guest));
        assert!(!Caller::Guest.reaches(Level::User));
        assert_eq!(Caller::Guest.id(), None);
    }
}
