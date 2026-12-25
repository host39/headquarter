use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::Invalid;
use crate::limits::{TEXT_BYTES, VALUE_ITEMS};
use crate::{FieldId, Kind, Unit};

/// One field's value in a [`Sample`](crate::Sample). Its JSON shape follows the field's [`Kind`]:
/// a number, a string, a list of strings, an object of numbers, or a list of objects of strings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Value {
    Number(f64),
    Text(String),
    List(Vec<String>),
    Gauges(BTreeMap<String, f64>),
    Records(Vec<BTreeMap<String, String>>),
}

impl Value {
    /// Checks the value against the catalog entry of `field`: shape, unit range, sizes and columns.
    pub fn check(&self, field: FieldId) -> Result<(), Invalid> {
        let name = field.id();
        match (field.field().kind, self) {
            (Kind::Number(unit), Self::Number(number)) => number_in(unit, *number, name),
            (Kind::Text, Self::Text(line)) => text(line, name),
            (Kind::List, Self::List(items)) => {
                bounded(items.len(), name)?;
                items.iter().try_for_each(|item| text(item, name))
            }
            (Kind::Gauges(unit), Self::Gauges(gauges)) => {
                bounded(gauges.len(), name)?;
                gauges.iter().try_for_each(|(instance, number)| {
                    text(instance, name)?;
                    number_in(unit, *number, name)
                })
            }
            // JSON `[]` reads as an empty list, which is also an empty set of records.
            (Kind::Records(_), Self::List(items)) if items.is_empty() => Ok(()),
            (Kind::Records(columns), Self::Records(rows)) => {
                bounded(rows.len(), name)?;
                rows.iter().flatten().try_for_each(|(column, cell)| {
                    if !columns.contains(&column.as_str()) {
                        return Err(Invalid::Column {
                            field,
                            column: column.clone(),
                        });
                    }
                    text(cell, name)
                })
            }
            _ => Err(Invalid::Kind(field)),
        }
    }
}

/// Bounds of numbers without a natural limit, wide enough for any real device and narrow
/// enough that sums and averages stay exact.
const MOST_SECONDS: f64 = 1e11;
const MOST_LOAD: f64 = 1e6;
const COLDEST: f64 = -273.15;
const HOTTEST: f64 = 1e4;

fn number_in(unit: Unit, number: f64, name: &'static str) -> Result<(), Invalid> {
    let valid = match unit {
        Unit::Percent => (0.0..=100.0).contains(&number),
        Unit::Seconds => (0.0..=MOST_SECONDS).contains(&number),
        Unit::Load => (0.0..=MOST_LOAD).contains(&number),
        Unit::Celsius => (COLDEST..=HOTTEST).contains(&number),
    };
    if valid {
        Ok(())
    } else {
        Err(Invalid::Range(name))
    }
}

fn bounded(count: usize, name: &'static str) -> Result<(), Invalid> {
    if count > VALUE_ITEMS {
        return Err(Invalid::TooMany(name));
    }
    Ok(())
}

/// Text in a message: 1 to [`TEXT_BYTES`] bytes, no control characters.
pub(crate) fn text(text: &str, name: &'static str) -> Result<(), Invalid> {
    if text.is_empty() || text.len() > TEXT_BYTES || text.chars().any(char::is_control) {
        return Err(Invalid::Text(name));
    }
    Ok(())
}

/// A version string: 1 to 64 bytes of ASCII letters, digits, `.`, `-` and `+`.
pub(crate) fn version(version: &str, name: &'static str) -> Result<(), Invalid> {
    let valid = !version.is_empty()
        && version.len() <= 64
        && version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'+'));
    if valid {
        Ok(())
    } else {
        Err(Invalid::Version(name))
    }
}
