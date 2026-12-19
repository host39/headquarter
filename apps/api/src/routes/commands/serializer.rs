//! Maps commands and audit entries to the wire contracts, and wire filters to domain types.

use headquarter_contracts::{ActivityDto, CommandDto, CommandState as StateDto};
use headquarter_core::{Audit, AuditAction, Command, CommandState, DomainError, DomainResult};
use headquarter_protocol::{Action, CapabilityId};

pub fn command(command: Command) -> CommandDto {
    CommandDto {
        id: command.id.to_string(),
        device_id: command.device.to_string(),
        capability: command.capability().id().to_owned(),
        arguments: command.action.arguments(),
        state: state(command.state),
        reason: command.reason,
        requested_by: command.requested_by.to_string(),
        approved_by: command.approved_by.map(|id| id.to_string()),
        created_at: command.created_at.to_rfc3339(),
        approved_at: command.approved_at.map(|at| at.to_rfc3339()),
        sent_at: command.sent_at.map(|at| at.to_rfc3339()),
        finished_at: command.finished_at.map(|at| at.to_rfc3339()),
        expires_at: command.expires_at.map(|at| at.to_rfc3339()),
    }
}

fn state(state: CommandState) -> StateDto {
    match state {
        CommandState::AwaitingOwner => StateDto::AwaitingOwner,
        CommandState::Queued => StateDto::Queued,
        CommandState::Sent => StateDto::Sent,
        CommandState::Applied => StateDto::Applied,
        CommandState::Failed => StateDto::Failed,
        CommandState::Refused => StateDto::Refused,
        CommandState::Expired => StateDto::Expired,
        CommandState::NoResult => StateDto::NoResult,
        CommandState::Cancelled => StateDto::Cancelled,
    }
}

/// The typed action of a request's capability and arguments.
pub fn action(capability: &str, arguments: serde_json::Value) -> DomainResult<Action> {
    let capability = CapabilityId::parse(capability).ok_or_else(|| {
        DomainError::validation(format!("{capability} is not a capability."))
            .with_field("capability")
    })?;
    Action::parse(capability, arguments)
        .map_err(|error| DomainError::validation(error.to_string()).with_field("arguments"))
}

pub fn activity(entry: Audit) -> ActivityDto {
    ActivityDto {
        id: entry.id.to_string(),
        at: entry.at.to_rfc3339(),
        actor_id: entry.actor.map(|id| id.to_string()),
        device_id: entry.device.map(|id| id.to_string()),
        action: entry.action.id().to_owned(),
        details: entry.details,
    }
}

/// The actions a comma-separated filter names: each item is an action id (`command.applied`) or
/// an area (`command`) that stands for all of its actions.
pub fn actions(filter: &str) -> DomainResult<Vec<AuditAction>> {
    let mut actions = Vec::new();
    for item in filter
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let area = format!("{item}.");
        let matched: Vec<_> = AuditAction::ALL
            .into_iter()
            .filter(|action| action.id() == item || action.id().starts_with(&area))
            .collect();
        if matched.is_empty() {
            return Err(
                DomainError::validation(format!("{item} is not an action.")).with_field("action")
            );
        }
        actions.extend(matched);
    }
    Ok(actions)
}
