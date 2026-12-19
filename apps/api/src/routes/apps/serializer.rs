//! Maps app views to the wire contracts.

use headquarter_contracts::{
    AppAccess, AppConfigurationDto, AppContainerDto, AppContainerStatus, AppCountsDto,
    AppDetailsDto, AppDto, AppFileErrorDto, AppHealthDto, AppLogsDto, AppStatus, ContainerDto,
    DetectedContainerDto,
};
use headquarter_core::{
    App, AppView, Caller, Configuration, Container, Detected, HealthStatus, Icon, Level, Link,
    LinkStatus, Links,
};

/// `links` is every app's links for an administrator, and empty for everyone else.
pub fn app(view: AppView, caller: &Caller, links: &Links) -> AppDto {
    let details = App::details_visible_to(caller).then(|| AppDetailsDto {
        access: access(view.app.access),
        health_check: view.app.health.clone(),
        health: view.health.as_ref().map(|health| AppHealthDto {
            status: status(health.status),
            code: health.code,
            millis: u32::try_from(health.millis).unwrap_or(u32::MAX),
            error: health.error.clone(),
            checked_at: health.checked.to_rfc3339(),
        }),
        logs: view.app.logs.as_ref().map(|logs| AppLogsDto {
            device_id: logs.device.to_string(),
            source: logs.source.id().to_owned(),
            name: logs.name.clone(),
            keep_days: logs.keep_days,
        }),
        containers: links.of(&view.app.key).iter().map(link).collect(),
    });
    let (icon, icon_url) = match &view.app.icon {
        Some(Icon::Builtin(name)) => (Some(name.clone()), None),
        Some(Icon::File(_)) => (None, Some(format!("/api/v1/apps/{}/icon", view.app.key))),
        None => (None, None),
    };
    AppDto {
        key: view.app.key,
        name: view.app.name,
        description: view.app.description,
        address: view.app.address,
        icon,
        icon_url,
        new_tab: view.app.new_tab,
        status: view.health.map(|health| status(health.status)),
        pinned: view.pinned,
        details,
    }
}

pub fn configuration(
    configuration: Configuration,
    caller: &Caller,
    links: &Links,
    logs_enabled: bool,
) -> AppConfigurationDto {
    let mut counts = AppCountsDto::default();
    for view in &configuration.apps {
        let count = match view.app.access {
            Level::Guest => &mut counts.public,
            Level::User => &mut counts.signed_in,
            Level::Manager => &mut counts.managers,
            Level::Administrator => &mut counts.administrators,
        };
        *count += 1;
    }
    let file = configuration.file;
    AppConfigurationDto {
        path: file.path,
        loaded_at: file.loaded.map(|loaded| loaded.to_rfc3339()),
        error: file.error.map(|error| AppFileErrorDto {
            message: error.message,
            line: error
                .line
                .map(|line| u32::try_from(line).unwrap_or(u32::MAX)),
        }),
        logs_enabled,
        counts,
        apps: configuration
            .apps
            .into_iter()
            .map(|view| app(view, caller, links))
            .collect(),
    }
}

pub fn detected(detected: Detected) -> DetectedContainerDto {
    DetectedContainerDto {
        device_id: detected.device.to_string(),
        device_name: detected.device_name,
        container: container(detected.container),
    }
}

fn link(link: &Link) -> AppContainerDto {
    AppContainerDto {
        device_id: link.device.to_string(),
        device_name: link.device_name.clone(),
        status: match link.status {
            LinkStatus::Found => AppContainerStatus::Found,
            LinkStatus::NotFound => AppContainerStatus::NotFound,
            LinkStatus::Unknown => AppContainerStatus::Unknown,
        },
        container: link.container.clone().map(container),
    }
}

fn container(container: Container) -> ContainerDto {
    ContainerDto {
        engine: container.engine.id().to_owned(),
        name: container.name,
        image: container.image,
        state: container.state,
        restarts: container.restarts,
    }
}

fn access(level: Level) -> AppAccess {
    match level {
        Level::Guest => AppAccess::Public,
        Level::User => AppAccess::SignedIn,
        Level::Manager => AppAccess::Managers,
        Level::Administrator => AppAccess::Administrators,
    }
}

fn status(status: HealthStatus) -> AppStatus {
    match status {
        HealthStatus::Up => AppStatus::Up,
        HealthStatus::Degraded => AppStatus::Degraded,
        HealthStatus::Down => AppStatus::Down,
    }
}
