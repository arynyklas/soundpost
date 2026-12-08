//! Control-generated effects outbox records written atomically inside the same control
//! transaction (`plan2` Task 2.17, ready for Task 2.18 barrier/reservation sagas).

use sp_model::Id;

use crate::command::{
    CommandError, decode_group_kind, encode_group_kind, read_bool, read_id, read_u8, read_u16,
    read_u64,
};
use crate::fence::MAX_SAGA_SLOTS;
use crate::layout::GroupKind;

/// Closed control-generated effect emitted atomically by [`crate::apply::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlEffect {
    /// Signals the driver to publish the updated immutable `AuthorityView` at `(term, applied_index)`.
    PublishAuthority { term: u64, applied_index: u64 },
    /// Signals that placement intent for `group` changed at `layout_revision`.
    LayoutIntentChanged {
        group: GroupKind,
        layout_revision: u64,
    },
    /// Signals a closing-epoch / barrier request for an org or project.
    BarrierRequested {
        org: Id,
        project: Option<Id>,
        epoch: u64,
    },
    /// Signals that a cancellation fence MUST be committed on `slot` before linearizable evidence
    /// is read (`C12-14`, `TwoSlotControl.tla`).
    CancelFenceRequested { reservation_id: Id, slot: u16 },
    /// Signals a full barrier saga requesting barriers across `slots` for `closing_epoch` (`C12-1`).
    SagaBarrierRequested {
        operation_id: Id,
        org: Id,
        project: Option<Id>,
        source: Option<Id>,
        closing_epoch: u64,
        slots: Vec<u16>,
    },
    /// Signals that a Phase 4/5 workflow or rule outbox intent was durably committed in the same
    /// control transaction (`C05-7`, `C07-6`, `C08-2`).
    WorkflowOutboxQueued {
        org: Id,
        project: Id,
        intent_id: Id,
        kind_code: u8,
    },
}

/// One persisted outbox record stored in [`crate::table::OutboxLedger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxRecord {
    pub seq: u64,
    pub effect: ControlEffect,
}

impl OutboxRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.seq.to_le_bytes());
        match &self.effect {
            ControlEffect::PublishAuthority {
                term,
                applied_index,
            } => {
                out.push(1);
                out.extend_from_slice(&term.to_le_bytes());
                out.extend_from_slice(&applied_index.to_le_bytes());
            }
            ControlEffect::LayoutIntentChanged {
                group,
                layout_revision,
            } => {
                out.push(2);
                encode_group_kind(&mut out, *group);
                out.extend_from_slice(&layout_revision.to_le_bytes());
            }
            ControlEffect::BarrierRequested {
                org,
                project,
                epoch,
            } => {
                out.push(3);
                out.extend_from_slice(org.as_bytes());
                match project {
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&epoch.to_le_bytes());
            }
            ControlEffect::CancelFenceRequested {
                reservation_id,
                slot,
            } => {
                out.push(4);
                out.extend_from_slice(reservation_id.as_bytes());
                out.extend_from_slice(&slot.to_le_bytes());
            }
            ControlEffect::SagaBarrierRequested {
                operation_id,
                org,
                project,
                source,
                closing_epoch,
                slots,
            } => {
                out.push(5);
                out.extend_from_slice(operation_id.as_bytes());
                out.extend_from_slice(org.as_bytes());
                match project {
                    Some(p) => {
                        out.push(1);
                        out.extend_from_slice(p.as_bytes());
                    }
                    None => out.push(0),
                }
                match source {
                    Some(s) => {
                        out.push(1);
                        out.extend_from_slice(s.as_bytes());
                    }
                    None => out.push(0),
                }
                out.extend_from_slice(&closing_epoch.to_le_bytes());
                out.extend_from_slice(&(slots.len() as u16).to_le_bytes());
                for &s in slots {
                    out.extend_from_slice(&s.to_le_bytes());
                }
            }
            ControlEffect::WorkflowOutboxQueued {
                org,
                project,
                intent_id,
                kind_code,
            } => {
                out.push(6);
                out.extend_from_slice(org.as_bytes());
                out.extend_from_slice(project.as_bytes());
                out.extend_from_slice(intent_id.as_bytes());
                out.push(*kind_code);
            }
        }
        out
    }

    pub fn decode(src: &[u8]) -> Result<OutboxRecord, CommandError> {
        let mut pos = 0usize;
        let seq = read_u64(src, &mut pos)?;
        let tag = read_u8(src, &mut pos)?;
        let effect = match tag {
            1 => ControlEffect::PublishAuthority {
                term: read_u64(src, &mut pos)?,
                applied_index: read_u64(src, &mut pos)?,
            },
            2 => ControlEffect::LayoutIntentChanged {
                group: decode_group_kind(src, &mut pos)?,
                layout_revision: read_u64(src, &mut pos)?,
            },
            3 => {
                let org = read_id(src, &mut pos)?;
                let has_project = read_bool(src, &mut pos)?;
                let project = if has_project {
                    Some(read_id(src, &mut pos)?)
                } else {
                    None
                };
                let epoch = read_u64(src, &mut pos)?;
                ControlEffect::BarrierRequested {
                    org,
                    project,
                    epoch,
                }
            }
            4 => ControlEffect::CancelFenceRequested {
                reservation_id: read_id(src, &mut pos)?,
                slot: read_u16(src, &mut pos)?,
            },
            5 => {
                let operation_id = read_id(src, &mut pos)?;
                let org = read_id(src, &mut pos)?;
                let project = if read_bool(src, &mut pos)? {
                    Some(read_id(src, &mut pos)?)
                } else {
                    None
                };
                let source = if read_bool(src, &mut pos)? {
                    Some(read_id(src, &mut pos)?)
                } else {
                    None
                };
                let closing_epoch = read_u64(src, &mut pos)?;
                let n_slots = read_u16(src, &mut pos)? as usize;
                if n_slots > MAX_SAGA_SLOTS {
                    return Err(CommandError::Oversized {
                        kind: "saga_slots",
                        len: n_slots,
                        limit: MAX_SAGA_SLOTS,
                    });
                }
                let mut slots = Vec::with_capacity(n_slots);
                for _ in 0..n_slots {
                    slots.push(read_u16(src, &mut pos)?);
                }
                ControlEffect::SagaBarrierRequested {
                    operation_id,
                    org,
                    project,
                    source,
                    closing_epoch,
                    slots,
                }
            }
            6 => ControlEffect::WorkflowOutboxQueued {
                org: read_id(src, &mut pos)?,
                project: read_id(src, &mut pos)?,
                intent_id: read_id(src, &mut pos)?,
                kind_code: read_u8(src, &mut pos)?,
            },
            _ => return Err(CommandError::InvalidField("outbox_effect_tag")),
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(OutboxRecord { seq, effect })
    }
}
