//! Registry of application tables and what the `readonly` role may read from them.
//!
//! Register each table as domains are added so readonly grants stay in sync. `migrate` revokes
//! `SELECT` on every table, then grants it back only for tables listed here.

/// A column the readonly role must not read, with the reason (for example a secret or token).
#[derive(Clone, Copy, Debug)]
pub struct OmittedColumn {
    pub name: &'static str,
    pub reason: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub struct TableDoc {
    pub name: &'static str,
    pub summary: &'static str,
    pub omitted_columns: &'static [OmittedColumn],
}

pub const SCHEMA_TABLES: &[TableDoc] = &[
    TableDoc {
        name: "devices",
        summary: "Enrolled devices: state, owner, platform, and the hash of the device key",
        omitted_columns: &[],
    },
    TableDoc {
        name: "enrollment_tokens",
        summary: "One-time enrollment tokens and the device settings they bind",
        omitted_columns: &[OmittedColumn {
            name: "secret_hash",
            reason: "hash of the token secret",
        }],
    },
    TableDoc {
        name: "retired_keys",
        summary: "Key hashes of deleted or replaced devices, which may never enroll again",
        omitted_columns: &[],
    },
    TableDoc {
        name: "audit_log",
        summary: "Append-only record of enrollment and device administration",
        omitted_columns: &[],
    },
];
