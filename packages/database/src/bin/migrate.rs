//! Local `make migrate` command.

use std::process::ExitCode;

use headquarter_database::operations::migrate;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    migrate::execute().await
}
