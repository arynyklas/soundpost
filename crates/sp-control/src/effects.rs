//! Control-generated effects outbox records written atomically inside the same control
//! transaction (`plan2` Task 2.17, ready for Task 2.18 barrier/reservation sagas).

use sp_model::Id;

use crate::command::{
    CommandError, decode_group_kind, encode_group_kind, read_bool, read_id, read_u8, read_u64,
};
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
    /// Signals a closing-epoch / barrier request for an org or project (extended in Task 2.18).
    BarrierRequested {
        org: Id,
        project: Option<Id>,
        epoch: u64,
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
            _ => return Err(CommandError::InvalidField("outbox_effect_tag")),
        };
        if pos != src.len() {
            return Err(CommandError::TrailingBytes);
        }
        Ok(OutboxRecord { seq, effect })
    }
}
