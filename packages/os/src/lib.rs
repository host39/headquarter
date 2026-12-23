//! What the device agent asks an operating system whose answers need calls into its libraries
//! (ADR-017). Every function is safe and returns plain values, so the agent
//! keeps the workspace's ban on unsafe code. Linux needs none of this: it answers in `/proc`.

#[cfg(windows)]
pub mod windows;
