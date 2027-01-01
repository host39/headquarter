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
        name: "firewall_read_grants",
        summary: "Per-device firewall consent and expiry for named administrators",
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
        summary: "Enrollment, device administration and command history with the owner at write time",
        omitted_columns: &[],
    },
    TableDoc {
        name: "commands",
        summary: "Changes sent to devices, with their state, reason and times",
        omitted_columns: &[],
    },
    TableDoc {
        name: "telemetry_latest",
        summary: "The latest value of every field a device shares",
        omitted_columns: &[],
    },
    TableDoc {
        name: "telemetry_samples",
        summary: "Raw samples of numeric fields, in day partitions kept 48 hours",
        omitted_columns: &[],
    },
    TableDoc {
        name: "telemetry_hourly",
        summary: "Hourly minimum, maximum and average of numeric fields, kept per field's history",
        omitted_columns: &[],
    },
    TableDoc {
        name: "alerts",
        summary: "What the alert rules found wrong with devices, open and ended",
        omitted_columns: &[],
    },
    TableDoc {
        name: "alert_notices",
        summary: "What each channel was last told about an alert",
        omitted_columns: &[],
    },
    TableDoc {
        name: "alert_silences",
        summary: "Times during which alert messages are held back",
        omitted_columns: &[],
    },
    TableDoc {
        name: "app_levels",
        summary: "Each app's access level as of the last good load of the apps file",
        omitted_columns: &[],
    },
    TableDoc {
        name: "app_pins",
        summary: "Each account’s legacy plaintext app pins",
        omitted_columns: &[],
    },
    TableDoc {
        name: "app_pin_preferences",
        summary: "Account-owned revisions and sealed app pin preferences",
        omitted_columns: &[OmittedColumn {
            name: "sealed",
            reason: "encrypted personal preference",
        }],
    },
];
