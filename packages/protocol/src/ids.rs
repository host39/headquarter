//! Stable string ids for enums (catalog fields, capabilities, refusal reasons) and the tolerant
//! collections that skip ids from a newer peer instead of failing the whole message.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

/// An enum whose variants travel as fixed string ids.
pub(crate) trait Id: Sized + Copy + Ord {
    fn parse(id: &str) -> Option<Self>;
}

/// Declares an id enum with `ALL`, `id`, `parse`, `Display` and string serde.
macro_rules! ids {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident => $id:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The id on the wire.
            pub const fn id(self) -> &'static str {
                match self {
                    $(Self::$variant => $id,)+
                }
            }

            /// The variant for a wire id, or `None` for an id this build does not know.
            pub fn parse(id: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|item| item.id() == id)
            }
        }

        impl crate::ids::Id for $name {
            fn parse(id: &str) -> Option<Self> {
                Self::parse(id)
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(self.id())
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.id())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let id = String::deserialize(deserializer)?;
                Self::parse(&id)
                    .ok_or_else(|| serde::de::Error::custom(format_args!("unknown id `{id}`")))
            }
        }
    };
}

pub(crate) use ids;

/// Deserializes a set of ids, skipping ids this build does not know.
pub(crate) fn known_set<'de, D, T>(deserializer: D) -> Result<BTreeSet<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Id,
{
    struct SetVisitor<T>(PhantomData<T>);

    impl<'de, T: Id> Visitor<'de> for SetVisitor<T> {
        type Value = BTreeSet<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a list of ids")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut set = BTreeSet::new();
            while let Some(id) = seq.next_element::<String>()? {
                set.extend(T::parse(&id));
            }
            Ok(set)
        }
    }

    deserializer.deserialize_seq(SetVisitor(PhantomData))
}

/// Deserializes a map keyed by ids, skipping entries (whatever their value) under ids this build
/// does not know. Values under known ids must parse.
pub(crate) fn known_map<'de, D, K, V>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Id,
    V: Deserialize<'de>,
{
    struct MapVisitor<K, V>(PhantomData<(K, V)>);

    impl<'de, K: Id, V: Deserialize<'de>> Visitor<'de> for MapVisitor<K, V> {
        type Value = BTreeMap<K, V>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a map keyed by ids")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
            let mut map = BTreeMap::new();
            while let Some(id) = access.next_key::<String>()? {
                match K::parse(&id) {
                    Some(key) => {
                        map.insert(key, access.next_value()?);
                    }
                    None => {
                        access.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(MapVisitor(PhantomData))
}
