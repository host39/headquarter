//! A command for one device and its states (ADR-010, "Enforcement" and "Audit").
//!
//! The hub checks a command first and the agent decides last. Each state change is stored with
//! its time and written to the audit log.

use headquarter_protocol::{Action, CapabilityId, Outcome, Refusal};
use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use uuid::Uuid;

use crate::domains::devices::{Audit, AuditAction, Device};
use crate::shared::errors::{DomainError, DomainResult};

/// How long a command waits to be sent, or for the owner's approval, before it expires.
pub const WAIT: SignedDuration = SignedDuration::from_hours(1);

/// How long the hub waits for the result of a sent command before it shows No Result.
pub const RESULT_WAIT: SignedDuration = SignedDuration::from_mins(15);

/// The reason of a command the owner declined.
pub const DECLINED: &str = "owner.declined";

/// The reason of a waiting command whose capability is no longer allowed.
pub const PERMISSION_REMOVED: &str = "permission.removed";

/// The reason of a command whose sender is no longer an administrator.
pub const SENDER_REMOVED: &str = "sender.removed";

/// The reason of a waiting command an administrator or the owner cancelled.
pub const WITHDRAWN: &str = "withdrawn";

/// Where a command is. Applied, Failed, Refused, Expired and Cancelled are final; No Result
/// still takes a late result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandState {
    /// Waiting for the owner's approval (Ask Me Before Each Change).
    AwaitingOwner,
    /// Waiting for the device's next poll.
    Queued,
    /// Handed to the agent; waiting for its result.
    Sent,
    Applied,
    /// The agent tried and the change did not take effect.
    Failed,
    /// The hub or the agent did not try.
    Refused,
    /// Not sent, or not approved, in time.
    Expired,
    /// Sent, and no result came in time.
    NoResult,
    /// Declined by the owner, or its permission was removed while it waited.
    Cancelled,
}

impl CommandState {
    pub const ALL: [Self; 9] = [
        Self::AwaitingOwner,
        Self::Queued,
        Self::Sent,
        Self::Applied,
        Self::Failed,
        Self::Refused,
        Self::Expired,
        Self::NoResult,
        Self::Cancelled,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::AwaitingOwner => "awaiting_owner",
            Self::Queued => "queued",
            Self::Sent => "sent",
            Self::Applied => "applied",
            Self::Failed => "failed",
            Self::Refused => "refused",
            Self::Expired => "expired",
            Self::NoResult => "no_result",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.id() == id)
    }

    /// Queued or awaiting the owner: not handed to the agent yet.
    pub const fn waiting(self) -> bool {
        matches!(self, Self::AwaitingOwner | Self::Queued)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Command {
    pub id: Uuid,
    pub device: Uuid,
    pub action: Action,
    pub state: CommandState,
    /// Why it was refused (a [`Refusal`] id), failed (the agent's words) or cancelled.
    pub reason: Option<String>,
    /// The administrator who sent it.
    pub requested_by: Uuid,
    /// The owner who approved or declined it.
    pub approved_by: Option<Uuid>,
    pub created_at: Timestamp,
    pub approved_at: Option<Timestamp>,
    pub sent_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    /// When a waiting command expires or a sent one shows No Result.
    pub expires_at: Option<Timestamp>,
}

impl Command {
    /// A new command, checked by the hub (ADR-010): refused at once when the device does not
    /// permit it, waiting for the owner when they asked to approve each change and someone else
    /// sent it, queued otherwise.
    pub(crate) fn new(device: &Device, action: Action, requested_by: Uuid, now: Timestamp) -> Self {
        let mut command = Self {
            id: Uuid::now_v7(),
            device: device.id,
            action,
            state: CommandState::Queued,
            reason: None,
            requested_by,
            approved_by: None,
            created_at: now,
            approved_at: None,
            sent_at: None,
            finished_at: None,
            expires_at: Some(now + WAIT),
        };
        if let Err(refusal) = device.permit(command.capability()) {
            command = command.refuse(refusal, now);
        } else if command.needs_owner(device) {
            command.state = CommandState::AwaitingOwner;
        }
        command
    }

    pub fn capability(&self) -> CapabilityId {
        self.action.capability()
    }

    /// Whether the owner still has to approve it: they asked to approve each change, and they
    /// neither sent nor approved this one.
    pub(crate) fn needs_owner(&self, device: &Device) -> bool {
        device.ask
            && device.owner != Some(self.requested_by)
            && (self.approved_by.is_none() || self.approved_by != device.owner)
    }

    /// Whether the time to send or approve it has passed.
    pub(crate) fn overdue(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|at| at <= now)
    }

    /// Back to waiting for the owner, who turned on Ask Me after it was queued. They get the
    /// whole time to answer.
    pub(crate) fn hold(self, now: Timestamp) -> Self {
        Self {
            state: CommandState::AwaitingOwner,
            expires_at: Some(now + WAIT),
            ..self
        }
    }

    pub(crate) fn drop_sender(self, now: Timestamp) -> Self {
        self.end(CommandState::Refused, Some(SENDER_REMOVED.to_owned()), now)
    }

    pub(crate) fn withdraw(self, now: Timestamp) -> Self {
        self.end(CommandState::Cancelled, Some(WITHDRAWN.to_owned()), now)
    }

    /// The owner approved it: queued, unless the device no longer permits it.
    pub(crate) fn approve(self, device: &Device, owner: Uuid, now: Timestamp) -> Self {
        let approved = Self {
            approved_by: Some(owner),
            approved_at: Some(now),
            ..self
        };
        match device.permit(approved.capability()) {
            Err(refusal) => approved.refuse(refusal, now),
            Ok(()) => Self {
                state: CommandState::Queued,
                expires_at: Some(now + WAIT),
                ..approved
            },
        }
    }

    pub(crate) fn decline(self, owner: Uuid, now: Timestamp) -> Self {
        Self {
            approved_by: Some(owner),
            approved_at: Some(now),
            ..self.end(CommandState::Cancelled, Some(DECLINED.to_owned()), now)
        }
    }

    /// Lost its permission while it waited.
    pub(crate) fn cancel(self, now: Timestamp) -> Self {
        self.end(
            CommandState::Cancelled,
            Some(PERMISSION_REMOVED.to_owned()),
            now,
        )
    }

    pub(crate) fn refuse(self, refusal: Refusal, now: Timestamp) -> Self {
        self.end(CommandState::Refused, Some(refusal.id().to_owned()), now)
    }

    /// Handed to the agent at `now`.
    pub(crate) fn send(self, now: Timestamp) -> Self {
        Self {
            state: CommandState::Sent,
            sent_at: Some(now),
            expires_at: Some(now + RESULT_WAIT),
            ..self
        }
    }

    /// The agent's result.
    pub(crate) fn finish(self, outcome: Outcome, now: Timestamp) -> Self {
        match outcome {
            Outcome::Applied => self.end(CommandState::Applied, None, now),
            Outcome::Failed { reason } => self.end(CommandState::Failed, Some(reason), now),
            Outcome::Refused { reason } => self.refuse(reason, now),
        }
    }

    /// Its time ran out: Expired while waiting, No Result once sent.
    pub(crate) fn lapse(self, now: Timestamp) -> Self {
        let state = if self.state == CommandState::Sent {
            CommandState::NoResult
        } else {
            CommandState::Expired
        };
        self.end(state, None, now)
    }

    /// The entry that records this command's current state. The arguments go with every entry,
    /// so each one reads on its own; no capability carries a secret (ADR-010).
    pub(crate) fn audit(&self, action: AuditAction, actor: Option<Uuid>, now: Timestamp) -> Audit {
        Audit::new(
            now,
            actor,
            Some(self.device),
            action,
            json!({
                "command": self.id,
                "requestedBy": self.requested_by,
                "capability": self.capability().id(),
                "arguments": self.action.arguments(),
                "state": self.state.id(),
                "reason": self.reason,
            }),
        )
    }

    /// The entry for the state this command just reached.
    pub(crate) fn recorded(&self, actor: Option<Uuid>, now: Timestamp) -> Audit {
        let action = match self.state {
            CommandState::AwaitingOwner => AuditAction::CommandAwaitingOwner,
            CommandState::Queued | CommandState::Sent => AuditAction::CommandQueued,
            CommandState::Applied => AuditAction::CommandApplied,
            CommandState::Failed => AuditAction::CommandFailed,
            CommandState::Refused => AuditAction::CommandRefused,
            CommandState::Expired => AuditAction::CommandExpired,
            CommandState::NoResult => AuditAction::CommandNoResult,
            CommandState::Cancelled => AuditAction::CommandCancelled,
        };
        self.audit(action, actor, now)
    }

    pub(crate) fn expect(&self, state: CommandState, message: &str) -> DomainResult<()> {
        if self.state == state {
            Ok(())
        } else {
            Err(DomainError::business_rule(message, "COMMAND_STATE")
                .with_context("state", self.state.id()))
        }
    }

    fn end(self, state: CommandState, reason: Option<String>, now: Timestamp) -> Self {
        Self {
            state,
            reason,
            finished_at: Some(now),
            expires_at: None,
            ..self
        }
    }
}
