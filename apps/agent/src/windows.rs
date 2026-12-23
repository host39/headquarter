//! The agent as a Windows program ([ADR-017]): `install` puts it in place with its two services,
//! `service` and `update-service` are what the service manager starts, and [`replace`] is the
//! updater's installer.
//!
//! `headquarter-agent` runs all the time as a virtual account of its own, which owns nothing else
//! on the computer. `headquarter-agent-update` runs as the system, only while an update installs;
//! the agent may start it and nothing more, and it trusts nothing the agent wrote.
//!
//! [ADR-017]: https://github.com/host39/headquarter/blob/main/docs/adr/017-windows-agent.md

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use headquarter_os::windows::{private_directory, program_data, program_files, system};
use headquarter_protocol::Keys;
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceSidType, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::config::{self, Config};
use crate::error::Failure;
use crate::modules::Modules;
use crate::{Agent, Timing, log, process, update};

/// The folder under `C:\Program Files` and `C:\ProgramData`, and the agent's service.
const NAME: &str = "headquarter-agent";
const UPDATER: &str = "headquarter-agent-update";
/// The virtual account Windows makes for the service of this name.
const ACCOUNT: &str = r"NT SERVICE\headquarter-agent";
/// The account's id, which Windows derives from the service's name.
const SID: &str = "S-1-5-80-871087501-1996672157-3821804642-1357960056-4111862939";

/// `ERROR_SERVICE_DOES_NOT_EXIST` and `ERROR_SERVICE_ALREADY_RUNNING`.
const NO_SERVICE: i32 = 1060;
const RUNNING: i32 = 1056;

/// How long a service may take to stop.
const STOP: Duration = Duration::from_secs(30);

/// `C:\ProgramData\headquarter-agent`.
pub fn data() -> PathBuf {
    program_data()
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
        .join(NAME)
}

/// Puts this program, its folders and its services in place, or brings them up to date. `hub`
/// (`host:port`) is written to a new config; an existing config stays as it is. Needs an elevated
/// prompt.
pub fn install(hub: Option<&str>) -> Result<(), String> {
    let data = data();
    let config = data.join("config.json");
    if hub.is_none() && !config.exists() {
        return Err("install needs --hub <host:port> the first time".to_owned());
    }
    folders(&data).map_err(|error| format!("the data folder was not set up: {error}"))?;
    if let Some(hub) = hub
        && !config.exists()
    {
        let text = format!("{:#}\n", serde_json::json!({ "hub": hub }));
        fs::write(&config, text).map_err(|error| format!("the config was not written: {error}"))?;
    }
    Config::load(&config).map_err(|error| error.to_string())?;

    let binary = binary()?;
    let own = std::env::current_exe().map_err(|error| error.to_string())?;
    let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let was_running = stop(&manager, NAME)?;
    if own != binary {
        let folder = binary.parent().ok_or("no program folder")?;
        fs::create_dir_all(folder)
            .and_then(|()| swap(&own, &binary))
            .map_err(|error| format!("the program was not copied: {error}"))?;
    }
    services(&manager, &binary)?;
    if was_running {
        start(&manager, NAME)?;
    }
    Ok(())
}

/// Removes both services. The program and its data stay, since a running program cannot delete
/// itself and the data holds the device's identity.
pub fn uninstall() -> Result<(), String> {
    let manager = manager(ServiceManagerAccess::CONNECT)?;
    for name in [NAME, UPDATER] {
        stop(&manager, name)?;
        match manager.open_service(name, ServiceAccess::DELETE) {
            Ok(service) => service.delete().map_err(|error| failed(name, &error))?,
            Err(error) if code(&error) == Some(NO_SERVICE) => {}
            Err(error) => return Err(failed(name, &error)),
        }
    }
    Ok(())
}

/// `C:\Program Files\headquarter-agent\headquarter-agent.exe`.
pub fn binary() -> Result<PathBuf, String> {
    let folder = program_files().map_err(|error| error.to_string())?;
    Ok(folder.join(NAME).join("headquarter-agent.exe"))
}

/// The data folders. Everyone but the system and the administrators is shut out; the agent's
/// account may read the config and the updater's outcome, and change only its state, its log and
/// the spool.
fn folders(data: &Path) -> io::Result<()> {
    // Full access for the system and the administrators, here and in everything inside.
    const OWNERS: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    // Read and enter; and the same plus write and delete.
    let read = format!("{OWNERS}(A;OICI;0x1200a9;;;{SID})");
    let change = format!("{OWNERS}(A;OICI;0x1301bf;;;{SID})");
    private_directory(data, &read)?;
    for (name, rules) in [
        ("state", &change),
        ("log", &change),
        ("update", &change),
        ("updater", &read),
    ] {
        private_directory(&data.join(name), rules)?;
    }
    Ok(())
}

fn services(manager: &ServiceManager, binary: &Path) -> Result<(), String> {
    let agent = define(
        manager,
        &ServiceInfo {
            name: NAME.into(),
            display_name: "Headquarter Agent".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: binary.to_owned(),
            launch_arguments: vec!["service".into()],
            dependencies: Vec::new(),
            account_name: Some(ACCOUNT.into()),
            account_password: None,
        },
        "Reports this computer to its Headquarter hub, within what its owner shares.",
    )?;
    let restart = |seconds| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(seconds),
    };
    agent
        .set_delayed_auto_start(true)
        // The account may write only where its own id is allowed, not where all users are.
        .and_then(|()| agent.set_config_service_sid_info(ServiceSidType::Restricted))
        .and_then(|()| {
            agent.update_failure_actions(ServiceFailureActions {
                reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
                reboot_msg: None,
                command: None,
                actions: Some(vec![restart(5), restart(60), restart(300)]),
            })
        })
        .and_then(|()| agent.set_failure_actions_on_non_crash_failures(true))
        .map_err(|error| failed(NAME, &error))?;
    // No privilege but the one every program needs to walk folders.
    configure(&["privs", NAME, "SeChangeNotifyPrivilege"])?;

    define(
        manager,
        &ServiceInfo {
            name: UPDATER.into(),
            display_name: "Headquarter Agent Update".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::OnDemand,
            error_control: ServiceErrorControl::Normal,
            executable_path: binary.to_owned(),
            launch_arguments: vec!["update-service".into()],
            dependencies: Vec::new(),
            account_name: None,
            account_password: None,
        },
        "Installs a signed Headquarter Agent release and goes back if the new one fails.",
    )?;
    // Windows' own rules for a service, and for the agent: see its state (LC) and start it (RP).
    let rules = format!(
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)\
         (A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;LCRP;;;{SID})"
    );
    configure(&["sdset", UPDATER, &rules])
}

/// Creates a service, or sets an existing one to `info`.
fn define(
    manager: &ServiceManager,
    info: &ServiceInfo,
    description: &str,
) -> Result<Service, String> {
    // Restart as a failure action needs the right to start.
    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START;
    let service = match manager.open_service(&info.name, access) {
        Ok(service) => service.change_config(info).map(|()| service),
        Err(error) if code(&error) == Some(NO_SERVICE) => manager.create_service(info, access),
        Err(error) => Err(error),
    };
    service
        .and_then(|service| service.set_description(description).map(|()| service))
        .map_err(|error| failed(&info.name.to_string_lossy(), &error))
}

/// Settings the `windows-service` crate has no call for.
fn configure(arguments: &[&str]) -> Result<(), String> {
    let program = system().map_err(|error| error.to_string())?.join("sc.exe");
    process::run(&program.to_string_lossy(), arguments, process::TIMEOUT).map(drop)
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager, String> {
    ServiceManager::local_computer(None::<&OsStr>, access)
        .map_err(|error| failed("the service manager", &error))
}

/// Stops a service and waits for it. Returns whether it ran; a missing service did not.
fn stop(manager: &ServiceManager, name: &str) -> Result<bool, String> {
    let access = ServiceAccess::STOP | ServiceAccess::QUERY_STATUS;
    let service = match manager.open_service(name, access) {
        Ok(service) => service,
        Err(error) if code(&error) == Some(NO_SERVICE) => return Ok(false),
        Err(error) => return Err(failed(name, &error)),
    };
    let state = || {
        service
            .query_status()
            .map(|status| status.current_state)
            .map_err(|error| failed(name, &error))
    };
    if state()? == ServiceState::Stopped {
        return Ok(false);
    }
    // One that is already stopping refuses, which the wait below settles.
    let _ = service.stop();
    let deadline = Instant::now() + STOP;
    while state()? != ServiceState::Stopped {
        if Instant::now() >= deadline {
            return Err(format!("{name} did not stop within {} s", STOP.as_secs()));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(true)
}

/// Starts a service; one that runs already is fine.
fn start(manager: &ServiceManager, name: &str) -> Result<(), String> {
    let started = manager
        .open_service(name, ServiceAccess::START)
        .and_then(|service| service.start::<&OsStr>(&[]));
    match started {
        Err(error) if code(&error) != Some(RUNNING) => Err(failed(name, &error)),
        _ => Ok(()),
    }
}

/// The agent's side of an update: starts the updater, which finds the request in the spool.
pub fn start_updater() -> Result<(), String> {
    start(&manager(ServiceManagerAccess::CONNECT)?, UPDATER)
}

/// The updater's installer: the agent stops, its file is replaced, and it starts again.
pub fn replace(source: &Path, binary: &Path) -> Result<(), String> {
    let manager = manager(ServiceManagerAccess::CONNECT)?;
    stop(&manager, NAME)?;
    let swapped =
        swap(source, binary).map_err(|error| format!("the program was not replaced: {error}"));
    // Also after a failure, so the old agent comes back.
    swapped.and(start(&manager, NAME))
}

/// Replaces `binary` with a copy of `source`. Windows does not overwrite the file of a running
/// program (the updater runs from it), but lets it be renamed, so it steps aside and is deleted
/// at the next replacement.
fn swap(source: &Path, binary: &Path) -> io::Result<()> {
    let beside = binary.with_extension("new");
    fs::copy(source, &beside)?;
    let aside = ["old", "old2"]
        .map(|extension| binary.with_extension(extension))
        .into_iter()
        .find(|aside| {
            let _ = fs::remove_file(aside);
            !aside.exists()
        })
        .ok_or_else(|| io::Error::other("earlier copies of the program are still in use"))?;
    if binary.exists() {
        fs::rename(binary, &aside)?;
    }
    fs::rename(&beside, binary).inspect_err(|_| {
        // Best effort: without it no agent would be left.
        let _ = fs::rename(&aside, binary);
    })
}

fn code(error: &windows_service::Error) -> Option<i32> {
    match error {
        windows_service::Error::Winapi(error) => error.raw_os_error(),
        _ => None,
    }
}

fn failed(what: &str, error: &windows_service::Error) -> String {
    match error {
        windows_service::Error::Winapi(error) => format!("{what}: {error}"),
        error => format!("{what}: {error}"),
    }
}

define_windows_service!(agent_entry, agent_main);
define_windows_service!(updater_entry, updater_main);

/// `headquarter-agent service`: hands this process to the service manager as the agent.
pub fn service() -> Result<(), String> {
    dispatch(NAME, agent_entry)
}

/// `headquarter-agent update-service`: the same as the updater.
pub fn update_service() -> Result<(), String> {
    dispatch(UPDATER, updater_entry)
}

fn dispatch(name: &str, entry: extern "system" fn(u32, *mut *mut u16)) -> Result<(), String> {
    service_dispatcher::start(name, entry)
        .map_err(|error| format!("only the Windows service manager starts this: {error}"))
}

fn agent_main(_arguments: Vec<OsString>) {
    log::to_file(data().join("log").join("agent.log"));
    host(NAME, run);
}

fn run() -> Result<(), String> {
    let config = load()?;
    if update::pending(&config.updates()) {
        // The computer went down during an update: the updater finishes it.
        start_updater()?;
    }
    let modules = Modules::builtin(&config);
    match Agent::start(config, modules, Timing::default(), Keys::builtin()) {
        Ok(mut agent) => {
            agent.run(&AtomicBool::new(false));
            Ok(())
        }
        // Not a failure of the service, which Windows would start again and again.
        Err(Failure::NotEnrolled) => {
            tracing::warn!("agent.not-enrolled");
            Ok(())
        }
        Err(error) => Err(error.to_string()),
    }
}

/// The updater's log is beside the config, where the agent cannot write.
fn updater_main(_arguments: Vec<OsString>) {
    log::to_file(data().join("update.log"));
    host(UPDATER, || update::apply(&load()?).map(drop));
}

fn load() -> Result<Config, String> {
    let config = Config::load(&config::path()).map_err(|error| error.to_string())?;
    log::set(config.log);
    Ok(config)
}

/// Runs `work` as service `name` until it ends or the service manager asks to stop. A stop ends
/// the process with the work in it, which is safe: every file is replaced whole, and the updater
/// takes no stop. An error counts as a failure of the service, so Windows starts it again.
fn host(name: &str, work: fn() -> Result<(), String>) {
    let (sender, ended) = mpsc::channel();
    let stop = sender.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.send(Ok(()));
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let handle = match service_control_handler::register(name, handler) {
        Ok(handle) => handle,
        Err(error) => {
            tracing::error!(error = %error, "agent.service.not-registered");
            return;
        }
    };
    let report = |state, accepted, exit| {
        let status = ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            exit_code: exit,
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        };
        if let Err(error) = handle.set_service_status(status) {
            tracing::error!(error = %error, "agent.service.status-not-set");
        }
    };
    let accepted = if name == NAME {
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
    } else {
        ServiceControlAccept::empty()
    };
    report(ServiceState::Running, accepted, ServiceExitCode::Win32(0));
    thread::spawn(move || {
        let _ = sender.send(work());
    });
    let exit = match ended.recv() {
        Ok(Ok(())) => ServiceExitCode::Win32(0),
        Ok(Err(error)) => {
            tracing::error!(error = %error, "agent.failed");
            ServiceExitCode::ServiceSpecific(1)
        }
        // The work panicked.
        Err(_) => ServiceExitCode::ServiceSpecific(2),
    };
    report(ServiceState::Stopped, ServiceControlAccept::empty(), exit);
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
    use uuid::Uuid;

    use super::*;

    #[test]
    fn the_account_id_is_the_one_windows_derives_from_the_name() {
        let name: Vec<u8> = NAME
            .to_uppercase()
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &name);
        let parts: Vec<_> = hash
            .as_ref()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|part| u32::from_le_bytes(*part).to_string())
            .collect();
        assert_eq!(SID, format!("S-1-5-80-{}", parts.join("-")));
    }

    #[test]
    fn a_program_in_use_steps_aside() {
        let folder = std::env::temp_dir().join(format!("hq-swap-{}", Uuid::now_v7()));
        fs::create_dir_all(&folder).expect("folder");
        let binary = folder.join("agent.exe");
        let source = folder.join("download");
        for version in ["one", "two", "three"] {
            fs::write(&source, version).expect("download");
            swap(&source, &binary).expect("swapped");
            assert_eq!(fs::read_to_string(&binary).expect("binary"), version);
        }
        assert_eq!(
            fs::read_to_string(folder.join("agent.old")).expect("old"),
            "two"
        );
        fs::remove_dir_all(&folder).expect("cleanup");
    }
}
