//! `nos-lsa` module served by a lower node (WP1001 §5): YANG text, parsing of the four RPC
//! (`commit-queued`, `queue-item-status`, `queue-item-rollback`, `lsa-devices-action`) and
//! rendering of their replies. The execution is delegated to the [`Core`] facade.

use crate::errors::{ErrorLabel, ErrorType, NorthError};
use crate::tls::{
    Core, Identity, LsaAction, LsaDeviceResult, LsaDeviceStatus, LsaErrorOption, QueueItemState,
    QueueItemStatus, QueuedCommitRequest,
};

/// XML namespace of the module.
pub(super) const NAMESPACE: &str = "urn:nos:params:xml:ns:yang:nos-lsa";

/// Module name.
pub(super) const MODULE: &str = "nos-lsa";

/// Module revision.
pub(super) const REVISION: &str = "2026-11-16";

/// Capability announced in the `<hello>`.
pub(super) const CAPABILITY: &str =
    "urn:nos:params:xml:ns:yang:nos-lsa?module=nos-lsa&revision=2026-11-16";

/// Normative YANG text of the module (WP1001 §5), without trailing spaces.
pub(super) const YANG: &str = r##"module nos-lsa {
  yang-version 1.1;
  namespace "urn:nos:params:xml:ns:yang:nos-lsa";
  prefix nos-lsa;

  organization
    "NOS";
  description
    "NETCONF RPC interface exposed by a lower NOS node for Layered Service Architecture (LSA).";

  revision 2026-11-16 {
    description
      "Initial LSA two-stage queue and cross-stage device action contract.";
  }

  typedef item-id {
    type uint64;
    description
      "Monotonic identifier of a commit queue item on the lower node.";
  }

  rpc commit-queued {
    description
      "Validate the session candidate datastore and enqueue it asynchronously on the lower node, even when the queue is disabled by default.";
    input {
      leaf error-option {
        type enumeration {
          enum continue;
          enum rollback;
          enum stop;
        }
        default "continue";
        description
          "Error handling policy for devices touched by this queue item.";
      }
      leaf atomic {
        type boolean;
        default true;
        description
          "Apply all touched devices atomically or independently.";
      }
      leaf label {
        type string;
        description
          "Idempotency label scoped to the calling user: repeating the same label returns the existing item-id.";
      }
      leaf comment {
        type string;
        description
          "Optional operator comment attached to the commit.";
      }
    }
    output {
      leaf item-id {
        type item-id;
        mandatory true;
        description
          "Assigned lower queue item identifier.";
      }
    }
  }

  rpc queue-item-status {
    description
      "Query the current execution state of a lower commit queue item.";
    input {
      leaf item-id {
        type item-id;
        mandatory true;
      }
    }
    output {
      leaf state {
        type enumeration {
          enum waiting;
          enum executing;
          enum locked;
          enum completed;
          enum failed;
        }
        mandatory true;
      }
      leaf-list waiting-for {
        type item-id;
        description
          "Older lower queue items currently blocking this item when state is waiting.";
      }
      list failed-device {
        key "name";
        description
          "Devices that failed during execution of this item.";
        leaf name {
          type string;
        }
        leaf reason {
          type string;
        }
      }
    }
  }

  rpc queue-item-rollback {
    description
      "Enqueue a rollback of a previously completed lower queue item.";
    input {
      leaf item-id {
        type item-id;
        mandatory true;
      }
    }
    output {
      leaf item-id {
        type item-id;
        mandatory true;
        description
          "New lower queue item identifier executing the rollback.";
      }
    }
  }

  rpc lsa-devices-action {
    description
      "Execute check-sync, compare-config, or sync-from on devices managed by the lower node.";
    input {
      leaf action {
        type enumeration {
          enum check-sync;
          enum compare-config;
          enum sync-from;
        }
        mandatory true;
      }
      leaf-list device {
        type string;
        description
          "Target device names; empty means all managed devices on the lower node.";
      }
    }
    output {
      list result {
        key "device";
        leaf device {
          type string;
        }
        leaf status {
          type enumeration {
            enum in-sync;
            enum out-of-sync;
            enum unknown;
            enum locked;
            enum ok;
            enum error;
          }
          mandatory true;
        }
        leaf diff {
          type string;
          description
            "Formatted configuration diff when action is compare-config and status is out-of-sync.";
        }
        leaf reason {
          type string;
          description
            "Sanitized diagnostic message on error, unknown, or locked status.";
        }
      }
    }
  }
}"##;

/// A parsed RPC of the module.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum LsaRpc {
    CommitQueued(QueuedCommitRequest),
    QueueItemStatus(u64),
    QueueItemRollback(u64),
    DevicesAction {
        action: LsaAction,
        devices: Vec<String>,
    },
}

fn error(label: ErrorLabel, message: &str) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Rpc,
        label,
        path: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn parse_item_id(fields: &[(String, String)]) -> Result<u64, NorthError> {
    let mut found = None;
    for (name, text) in fields {
        if name != "item-id" {
            return Err(error(ErrorLabel::UnknownElement, "unknown element"));
        }
        if found.is_some() {
            return Err(error(ErrorLabel::BadElement, "item-id given twice"));
        }
        found = Some(
            text.trim()
                .parse::<u64>()
                .map_err(|_| error(ErrorLabel::InvalidValue, "item-id must be a uint64"))?,
        );
    }
    found.ok_or_else(|| error(ErrorLabel::MissingElement, "item-id is required"))
}

fn parse_commit(fields: &[(String, String)]) -> Result<QueuedCommitRequest, NorthError> {
    let mut request = QueuedCommitRequest::default();
    for (name, text) in fields {
        match name.as_str() {
            "error-option" => {
                request.error_option = match text.trim() {
                    "continue" => LsaErrorOption::Continue,
                    "rollback" => LsaErrorOption::Rollback,
                    "stop" => LsaErrorOption::Stop,
                    _ => return Err(error(ErrorLabel::InvalidValue, "invalid error-option")),
                };
            }
            "atomic" => {
                request.atomic = match text.trim() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(error(ErrorLabel::InvalidValue, "invalid atomic")),
                };
            }
            "label" => request.label = Some(text.trim().to_owned()),
            "comment" => request.comment = Some(text.clone()),
            _ => return Err(error(ErrorLabel::UnknownElement, "unknown element")),
        }
    }
    Ok(request)
}

fn parse_devices_action(fields: &[(String, String)]) -> Result<LsaRpc, NorthError> {
    let mut action = None;
    let mut devices = Vec::new();
    for (name, text) in fields {
        match name.as_str() {
            "action" => {
                action = Some(match text.trim() {
                    "check-sync" => LsaAction::CheckSync,
                    "compare-config" => LsaAction::CompareConfig,
                    "sync-from" => LsaAction::SyncFrom,
                    _ => return Err(error(ErrorLabel::InvalidValue, "invalid action")),
                });
            }
            "device" => devices.push(text.trim().to_owned()),
            _ => return Err(error(ErrorLabel::UnknownElement, "unknown element")),
        }
    }
    let action = action.ok_or_else(|| error(ErrorLabel::MissingElement, "action is required"))?;
    Ok(LsaRpc::DevicesAction { action, devices })
}

/// Recognizes an RPC of the module from its local name and its direct children (name, text).
/// `Ok(None)`: not an RPC of this module.
pub(super) fn parse(name: &str, fields: &[(String, String)]) -> Result<Option<LsaRpc>, NorthError> {
    Ok(Some(match name {
        "commit-queued" => LsaRpc::CommitQueued(parse_commit(fields)?),
        "queue-item-status" => LsaRpc::QueueItemStatus(parse_item_id(fields)?),
        "queue-item-rollback" => LsaRpc::QueueItemRollback(parse_item_id(fields)?),
        "lsa-devices-action" => parse_devices_action(fields)?,
        _ => return Ok(None),
    }))
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn leaf(name: &str, value: &str) -> String {
    format!("<{name} xmlns=\"{NAMESPACE}\">{}</{name}>", escape(value))
}

fn state_text(state: QueueItemState) -> &'static str {
    match state {
        QueueItemState::Waiting => "waiting",
        QueueItemState::Executing => "executing",
        QueueItemState::Locked => "locked",
        QueueItemState::Completed => "completed",
        QueueItemState::Failed => "failed",
    }
}

fn status_text(status: LsaDeviceStatus) -> &'static str {
    match status {
        LsaDeviceStatus::InSync => "in-sync",
        LsaDeviceStatus::OutOfSync => "out-of-sync",
        LsaDeviceStatus::Unknown => "unknown",
        LsaDeviceStatus::Locked => "locked",
        LsaDeviceStatus::Ok => "ok",
        LsaDeviceStatus::Error => "error",
    }
}

fn render_status(status: &QueueItemStatus) -> String {
    let mut out = leaf("state", state_text(status.state));
    for id in &status.waiting_for {
        out.push_str(&leaf("waiting-for", &id.to_string()));
    }
    for failed in &status.failed_devices {
        out.push_str(&format!(
            "<failed-device xmlns=\"{NAMESPACE}\"><name>{}</name><reason>{}</reason></failed-device>",
            escape(&failed.name),
            escape(&failed.reason)
        ));
    }
    out
}

fn render_results(results: &[LsaDeviceResult]) -> String {
    let mut out = String::new();
    for result in results {
        out.push_str(&format!(
            "<result xmlns=\"{NAMESPACE}\"><device>{}</device><status>{}</status>",
            escape(&result.device),
            status_text(result.status)
        ));
        if let Some(diff) = &result.diff {
            out.push_str(&format!("<diff>{}</diff>", escape(diff)));
        }
        if let Some(reason) = &result.reason {
            out.push_str(&format!("<reason>{}</reason>", escape(reason)));
        }
        out.push_str("</result>");
    }
    out
}

/// Executes a parsed RPC through the core (rights already checked) and renders the reply body.
pub(super) async fn execute(
    core: &dyn Core,
    identity: &Identity,
    rpc: LsaRpc,
) -> Result<String, NorthError> {
    match rpc {
        LsaRpc::CommitQueued(request) => {
            let id = core.commit_queued(identity, request).await?;
            Ok(leaf("item-id", &id.to_string()))
        }
        LsaRpc::QueueItemStatus(id) => {
            let status = core.queue_item_status(identity, id).await?;
            Ok(render_status(&status))
        }
        LsaRpc::QueueItemRollback(id) => {
            let new_id = core.queue_item_rollback(identity, id).await?;
            Ok(leaf("item-id", &new_id.to_string()))
        }
        LsaRpc::DevicesAction { action, devices } => {
            let results = core.lsa_devices_action(identity, action, devices).await?;
            Ok(render_results(&results))
        }
    }
}

#[cfg(test)]
impl LsaRpc {
    pub(super) fn access(&self) -> crate::tls::AccessAction {
        use crate::tls::AccessAction;
        match self {
            LsaRpc::CommitQueued(_) | LsaRpc::QueueItemRollback(_) => AccessAction::Write,
            LsaRpc::QueueItemStatus(_) => AccessAction::Read,
            LsaRpc::DevicesAction { action, .. } => action.access(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::AccessAction;

    fn field(name: &str, text: &str) -> (String, String) {
        (name.to_owned(), text.to_owned())
    }

    #[test]
    fn parse_applies_contract_defaults() {
        let parsed = parse("commit-queued", &[]);
        assert_eq!(
            parsed.ok().flatten(),
            Some(LsaRpc::CommitQueued(QueuedCommitRequest::default()))
        );
    }

    #[test]
    fn parse_refuses_unknown_enumeration_values() {
        assert!(parse("commit-queued", &[field("error-option", "x")]).is_err());
        assert!(parse("lsa-devices-action", &[field("action", "x")]).is_err());
        assert!(parse("lsa-devices-action", &[]).is_err());
    }

    #[test]
    fn parse_ignores_foreign_rpc_and_checks_item_id() {
        assert_eq!(parse("other", &[]).ok().flatten(), None);
        assert!(parse("queue-item-status", &[]).is_err());
        assert!(parse("queue-item-status", &[field("item-id", "-1")]).is_err());
        assert_eq!(
            parse("queue-item-rollback", &[field("item-id", " 7 ")])
                .ok()
                .flatten(),
            Some(LsaRpc::QueueItemRollback(7))
        );
    }

    #[test]
    fn access_follows_the_contract() {
        assert_eq!(LsaRpc::QueueItemStatus(1).access(), AccessAction::Read);
        assert_eq!(LsaRpc::QueueItemRollback(1).access(), AccessAction::Write);
        let sync = LsaRpc::DevicesAction {
            action: LsaAction::SyncFrom,
            devices: Vec::new(),
        };
        assert_eq!(sync.access(), AccessAction::Write);
    }

    #[test]
    fn yang_text_is_the_module_of_the_contract() {
        assert!(YANG.contains("module nos-lsa {"));
        assert!(YANG.contains(REVISION));
        assert!(YANG.lines().all(|l| l == l.trim_end()));
        assert!(CAPABILITY.contains(MODULE));
    }
}
