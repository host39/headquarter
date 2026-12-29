//! `headquarter-agent`: the command line around the agent core.
//!
//! ```text
//! headquarter-agent [--config <path>] [run]
//! headquarter-agent [--config <path>] enroll [--token-file <path>]
//! headquarter-agent [--config <path>] status
//! headquarter-agent [--config <path>] sample
//! headquarter-agent [--config <path>] apply <capability> <arguments>
//! headquarter-agent [--config <path>] update-apply
//! headquarter-agent smart                          (Linux)
//! headquarter-agent user-services                  (Linux with the user-services feature)
//! headquarter-agent --version
//! headquarter-agent install [--hub <host:port>]    (Windows)
//! headquarter-agent uninstall                      (Windows)
//! ```
//!
//! `enroll` reads the token from the file, or from standard input, so it stays out of shell
//! history and process lists, and deletes the file once the hub accepted it. `sample` prints what
//! the collectors read on this machine within the device policy, without contacting the hub.
//! `apply` runs one change on this machine as a command from the hub would, within the device
//! policy, and prints its outcome. `update-apply` is the updater: run as root by the update unit,
//! it installs the release the agent asked for, waits for the new agent and rolls back when it
//! does not come back (ADR-012). `smart`, run as root by its timer, asks the disks for their health
//! and leaves the answer for the agent. `install` and `uninstall` put the program and its services in
//! place on Windows and take the services away again (ADR-017). `--log-file`, before the command, sends
//! the log to a file on macOS, where launchd keeps none (ADR-018).

use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Duration;

use headquarter_agent::store::KEY;
use headquarter_agent::system::platform;
#[cfg(windows)]
use headquarter_agent::windows;
use headquarter_agent::{Agent, Config, Modules, Timing, VERSION, enroll, log};
use headquarter_protocol::{Keys, Outcome, Policy, Token};

enum Command {
    Run,
    Enroll {
        token_file: Option<PathBuf>,
    },
    Status,
    /// Ends the Read Only the device was enrolled with.
    AllowChanges,
    Sample,
    Apply {
        capability: String,
        arguments: String,
    },
    #[cfg(feature = "update")]
    UpdateApply,
    #[cfg(all(target_os = "linux", feature = "services"))]
    Smart,
    #[cfg(all(target_os = "linux", feature = "user-services"))]
    UserServices,
    Version,
    #[cfg(windows)]
    Install {
        hub: Option<String>,
    },
    #[cfg(windows)]
    Uninstall,
    /// What the service manager starts.
    #[cfg(windows)]
    Service,
    #[cfg(windows)]
    UpdateService,
}

fn main() -> ExitCode {
    log::install();
    match arguments(std::env::args().skip(1)).and_then(|(config, command)| execute(config, command))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(error = %error, "agent.failed");
            ExitCode::FAILURE
        }
    }
}

fn arguments(mut words: impl Iterator<Item = String>) -> Result<(PathBuf, Command), String> {
    let mut config = headquarter_agent::config::path();
    let mut command = None;
    let mut token_file = None;
    while let Some(word) = words.next() {
        match word.as_str() {
            "--config" => config = words.next().ok_or("--config needs a path")?.into(),
            #[cfg(target_os = "macos")]
            "--log-file" => {
                log::to_file(words.next().ok_or("--log-file needs a path")?.into());
            }
            "--token-file" => {
                token_file = Some(PathBuf::from(
                    words.next().ok_or("--token-file needs a path")?,
                ));
            }
            "--version" | "version" => command = Some(Command::Version),
            "run" => command = Some(Command::Run),
            "enroll" => command = Some(Command::Enroll { token_file: None }),
            "status" => command = Some(Command::Status),
            "allow-changes" => command = Some(Command::AllowChanges),
            "sample" => command = Some(Command::Sample),
            #[cfg(feature = "update")]
            "update-apply" => command = Some(Command::UpdateApply),
            #[cfg(all(target_os = "linux", feature = "services"))]
            "smart" => command = Some(Command::Smart),
            #[cfg(all(target_os = "linux", feature = "user-services"))]
            "user-services" => command = Some(Command::UserServices),
            #[cfg(windows)]
            "install" => command = Some(Command::Install { hub: None }),
            #[cfg(windows)]
            "--hub" => match &mut command {
                Some(Command::Install { hub }) => {
                    *hub = Some(words.next().ok_or("--hub needs host:port")?);
                }
                _ => return Err("--hub belongs to install".to_owned()),
            },
            #[cfg(windows)]
            "uninstall" => command = Some(Command::Uninstall),
            #[cfg(windows)]
            "service" => command = Some(Command::Service),
            #[cfg(windows)]
            "update-service" => command = Some(Command::UpdateService),
            "apply" => {
                let capability = words.next().ok_or("apply needs a capability")?;
                let arguments = words.next().ok_or("apply needs the arguments as JSON")?;
                command = Some(Command::Apply {
                    capability,
                    arguments,
                });
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let command = match (command.unwrap_or(Command::Run), token_file) {
        (Command::Enroll { .. }, token_file) => Command::Enroll { token_file },
        (_, Some(_)) => return Err("--token-file belongs to enroll".to_owned()),
        (command, None) => command,
    };
    Ok((config, command))
}

fn execute(path: PathBuf, command: Command) -> Result<(), String> {
    match &command {
        Command::Version => return say(&format!("headquarter-agent {VERSION}")),
        // Needs no config, and runs without the rights to read it.
        #[cfg(all(target_os = "linux", feature = "services"))]
        Command::Smart => {
            let disks = headquarter_agent::modules::smart::refresh()?;
            return say(&format!("Asked {disks} disks"));
        }
        #[cfg(all(target_os = "linux", feature = "user-services"))]
        Command::UserServices => {
            let services = headquarter_agent::modules::services::refresh_user()?;
            return say(&format!("Reported {services} user services"));
        }
        #[cfg(windows)]
        Command::Install { hub } => {
            windows::install(hub.as_deref())?;
            return say(&format!(
                "Installed {}\nEnroll with: enroll\nThen start the service: Start-Service headquarter-agent",
                windows::binary()?.display()
            ));
        }
        #[cfg(windows)]
        Command::Uninstall => {
            windows::uninstall()?;
            return say(&format!(
                "Removed the services\nDelete {} and {} to remove the program and this device's identity",
                windows::binary()?.display(),
                windows::data().display()
            ));
        }
        #[cfg(windows)]
        Command::Service => return windows::service(),
        #[cfg(windows)]
        Command::UpdateService => return windows::update_service(),
        // The package loads both daemons before the owner writes the config. Failing here would
        // make launchd start the agent again and again (ADR-018).
        #[cfg(target_os = "macos")]
        Command::Run if !path.exists() => {
            tracing::warn!("agent.not-configured");
            return Ok(());
        }
        #[cfg(all(target_os = "macos", feature = "update"))]
        Command::UpdateApply if !path.exists() => return Ok(()),
        _ => {}
    }
    let config = Config::load(&path).map_err(|error| error.to_string())?;
    log::set(config.log);
    match command {
        Command::Run => {
            let modules = Modules::builtin(&config);
            let agent = Agent::start(config, modules, Timing::default(), Keys::builtin());
            // Not a failure of the daemon, which launchd would start again and again (ADR-018).
            #[cfg(target_os = "macos")]
            if matches!(agent, Err(headquarter_agent::Failure::NotEnrolled)) {
                tracing::warn!("agent.not-enrolled");
                return Ok(());
            }
            let mut agent = agent.map_err(|error| error.to_string())?;
            agent.run(&AtomicBool::new(false));
            Ok(())
        }
        Command::Enroll { token_file } => {
            let text = match &token_file {
                Some(file) => fs::read_to_string(file).map_err(|error| error.to_string())?,
                None => {
                    let mut text = String::new();
                    io::stdin()
                        .take(1024)
                        .read_to_string(&mut text)
                        .map_err(|error| error.to_string())?;
                    text
                }
            };
            let token: Token = text.parse().map_err(|error| format!("{error}"))?;
            let enrolled = enroll(&config, &mut Modules::builtin(&config), token)
                .map_err(|error| error.to_string())?;
            if let Some(file) = token_file
                && let Err(error) = fs::remove_file(&file)
            {
                tracing::warn!(error = %error, "agent.token-file.not-removed");
            }
            let fingerprint = identity_fingerprint(&config)?;
            say(&format!(
                "Enrolled device {}\nKey fingerprint {fingerprint}\nState {:?}",
                enrolled.device, enrolled.state
            ))
        }
        Command::Status => {
            let store = config.store().map_err(|error| error.to_string())?;
            let saved = store.load().map_err(|error| error.to_string())?;
            let Some(saved) = saved else {
                return say("Not enrolled");
            };
            say(&format!(
                "Device {}\nKey fingerprint {}\nHub {}\nSettings version {}\nReport interval {} s",
                saved.device,
                identity_fingerprint(&config)?,
                config.address(),
                saved.settings.version,
                saved.settings.interval
            ))
        }
        Command::AllowChanges => {
            let store = config.store().map_err(|error| error.to_string())?;
            let saved = store.load().map_err(|error| error.to_string())?;
            let Some(mut saved) = saved else {
                return say("Not enrolled");
            };
            saved.read_only = false;
            store.save(&saved).map_err(|error| error.to_string())?;
            say("Changes allowed as far as the config allows them. Restart the agent.")
        }
        Command::Sample => {
            let platform = platform();
            let mut modules = Modules::builtin(&config);
            let policy = modules.policy(&config, platform);
            // Rates such as `health.cpu` need a previous reading, so the first one only primes.
            modules.collect(&policy.fields);
            thread::sleep(Duration::from_secs(1));
            let values = modules.collect(&policy.fields);
            let text = serde_json::to_string_pretty(&serde_json::json!({
                "platform": platform,
                "unavailable": policy.unavailable,
                "values": values,
            }))
            .map_err(|error| error.to_string())?;
            say(&text)
        }
        Command::Apply {
            capability,
            arguments,
        } => {
            let platform = platform();
            let mut modules = Modules::builtin(&config);
            let policy = modules.policy(&config, platform);
            let arguments = serde_json::from_str(&arguments)
                .map_err(|error| format!("the arguments are not JSON: {error}"))?;
            let command = headquarter_protocol::Command {
                id: uuid::Uuid::nil(),
                capability,
                arguments,
            };
            // Only the device policy: the owner policy lives on the hub.
            let owner = Policy {
                capabilities: policy.capabilities.clone(),
                ..Policy::default()
            };
            let outcome = match command.action(platform).and_then(|action| {
                policy.permit(&owner, action.capability())?;
                Ok(action)
            }) {
                Ok(action) => modules.apply(&action),
                Err(reason) => Outcome::Refused { reason },
            };
            let text = serde_json::to_string(&outcome).map_err(|error| error.to_string())?;
            say(&text)?;
            match outcome {
                Outcome::Applied => Ok(()),
                _ => Err("agent.apply.not-applied".to_owned()),
            }
        }
        #[cfg(feature = "update")]
        Command::UpdateApply => match headquarter_agent::update::apply(&config)? {
            Some(done) => {
                say(&serde_json::to_string(&done.outcome).map_err(|error| error.to_string())?)
            }
            None => say("No update requested"),
        },
        _ => unreachable!("handled above"),
    }
}

/// The fingerprint of the stored device key, as the portal shows it for approval.
fn identity_fingerprint(config: &Config) -> Result<String, String> {
    let store = config.store().map_err(|error| error.to_string())?;
    let pkcs8 = store
        .read(KEY)
        .map_err(|error| error.to_string())?
        .ok_or("no device key")?;
    let identity =
        headquarter_agent::identity::Identity::load(pkcs8).map_err(|error| error.to_string())?;
    Ok(identity.key.fingerprint())
}

fn say(text: &str) -> Result<(), String> {
    writeln!(io::stdout(), "{text}").map_err(|error| error.to_string())
}
