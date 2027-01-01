//! Maps device entities to the wire contracts and wire values to domain types.

use headquarter_contracts::{
    BackgroundDto, DeviceDetailsDto, DeviceDto, DevicePlatform, DeviceState as StateDto,
    EnrollmentTokenDto, StandbyBucket, TokenExpiry,
};
use headquarter_core::{
    Caller, Device, DeviceState, DomainError, DomainResult, EnrollmentToken, Expiry, Release,
    rfc3339,
};
use headquarter_protocol::{Background, Bucket, Platform};
use uuid::Uuid;

/// `latest` is the newest agent release on the hub, for Needs Update. Without one the hub does not
/// know whether an agent is behind.
pub fn device(
    device: Device,
    caller: &Caller,
    online: bool,
    latest: Option<&Release>,
) -> DeviceDto {
    let details = device.details_visible_to(caller).then(|| DeviceDetailsDto {
        hostname: device.hostname.clone(),
        agent_version: device.agent.clone(),
        needs_update: latest.map(|release| release.newer_than(&device.agent)),
        address: device.address.clone(),
        fingerprint: device.key.fingerprint(),
        key_rotation_requested_at: device.rotation_requested_at.map(rfc3339),
        key_conflict_at: device.key_conflict_at.map(rfc3339),
        background: device.background.map(background),
    });
    DeviceDto {
        id: device.id.to_string(),
        name: device.name,
        platform: platform(device.platform),
        state: state(device.state),
        owner_id: device.owner.map(|owner| owner.to_string()),
        read_only: device.read_only,
        replaces: device.replaces.map(|id| id.to_string()),
        created_at: rfc3339(device.created_at),
        updated_at: rfc3339(device.updated_at),
        last_seen_at: rfc3339(device.last_seen_at),
        online,
        approved_at: device.approved_at.map(rfc3339),
        archived_at: device.archived_at.map(rfc3339),
        details,
        palladium: None,
        firewall_preview: None,
    }
}

pub fn token(token: EnrollmentToken) -> EnrollmentTokenDto {
    EnrollmentTokenDto {
        id: token.id.to_string(),
        name: token.name,
        platform: platform(token.platform),
        owner_id: token.owner.to_string(),
        read_only: token.read_only,
        require_approval: token.require_approval,
        replaces: token.replaces.map(|id| id.to_string()),
        created_by: token.created_by.to_string(),
        created_at: rfc3339(token.created_at),
        expires_at: rfc3339(token.expires_at),
    }
}

fn background(background: Background) -> BackgroundDto {
    BackgroundDto {
        bucket: match background.bucket {
            Bucket::Exempted => StandbyBucket::Exempted,
            Bucket::Active => StandbyBucket::Active,
            Bucket::WorkingSet => StandbyBucket::WorkingSet,
            Bucket::Frequent => StandbyBucket::Frequent,
            Bucket::Rare => StandbyBucket::Rare,
            Bucket::Restricted => StandbyBucket::Restricted,
        },
        exempt: background.exempt,
    }
}

fn platform(platform: Platform) -> DevicePlatform {
    match platform {
        Platform::Linux => DevicePlatform::Linux,
        Platform::OpenWrt => DevicePlatform::OpenWrt,
        Platform::Android => DevicePlatform::Android,
        Platform::Windows => DevicePlatform::Windows,
        Platform::MacOs => DevicePlatform::MacOs,
    }
}

pub fn to_platform(platform: DevicePlatform) -> Platform {
    match platform {
        DevicePlatform::Linux => Platform::Linux,
        DevicePlatform::OpenWrt => Platform::OpenWrt,
        DevicePlatform::Android => Platform::Android,
        DevicePlatform::Windows => Platform::Windows,
        DevicePlatform::MacOs => Platform::MacOs,
    }
}

fn state(state: DeviceState) -> StateDto {
    match state {
        DeviceState::Pending => StateDto::Pending,
        DeviceState::Active => StateDto::Active,
        DeviceState::Rejected => StateDto::Rejected,
        DeviceState::Revoked => StateDto::Revoked,
    }
}

pub fn expiry(expiry: TokenExpiry) -> Expiry {
    match expiry {
        TokenExpiry::Hour => Expiry::Hour,
        TokenExpiry::Day => Expiry::Day,
        TokenExpiry::Week => Expiry::Week,
    }
}

/// An id from a request body.
pub fn id(value: Option<String>, field: &str) -> DomainResult<Option<Uuid>> {
    value
        .map(|value| {
            value.parse().map_err(|_| {
                DomainError::validation(format!("`{field}` is not a valid id.")).with_field(field)
            })
        })
        .transpose()
}
