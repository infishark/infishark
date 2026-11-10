//! Ordered, bounded ownership of complete and fragmented device events.

use std::collections::VecDeque;

use crate::error::Error;
use crate::frame::Frame;
use crate::protocol::RESP_MORE;

pub(crate) const MAX_EVENT_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_BUFFERED_EVENTS: usize = 1024;
const MAX_BUFFERED_BYTES: usize = 8 * 1024 * 1024;

enum EventPhase {
    Receiving(Vec<u8>),
    Ready(Vec<u8>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WatchScope {
    BeforeCommand,
    SinceCommand,
}

impl EventPhase {
    fn len(&self) -> usize {
        match self {
            Self::Receiving(body) | Self::Ready(body) => body.len(),
        }
    }
}

struct PendingEvent {
    id: u16,
    phase: EventPhase,
    scope: WatchScope,
}

pub(crate) struct RoutedEvent {
    pub(crate) id: u16,
    pub(crate) body: Vec<u8>,
}

pub(crate) enum RoutingError {
    Capacity,
    Malformed,
    Oversized,
}

impl From<RoutingError> for Error {
    fn from(error: RoutingError) -> Self {
        Self::msg(match error {
            RoutingError::Capacity => "too many buffered events or event bytes".to_string(),
            RoutingError::Malformed => "malformed event header".to_string(),
            RoutingError::Oversized => {
                format!("event reassembly exceeded {MAX_EVENT_BYTES} bytes")
            }
        })
    }
}

#[derive(Default)]
pub(crate) struct EventRouter {
    // Slots retain first-fragment order, including across timeouts and commands.
    pending: VecDeque<PendingEvent>,
    bytes: usize,
}

impl EventRouter {
    pub(crate) fn len(&self) -> usize {
        self.pending.len()
    }

    /// Previously observed events belong to earlier work. Even a later fragment
    /// completing one of them must not become progress for this new command.
    pub(crate) fn begin_command(&mut self) {
        for event in &mut self.pending {
            event.scope = WatchScope::BeforeCommand;
        }
    }

    /// The wire has no fragment instance ID: fragments of one event ID must
    /// finish before another event of that same ID starts. Other IDs may interleave.
    pub(crate) fn push(&mut self, frame: &Frame) -> Result<(), RoutingError> {
        if frame.payload.len() < 3 {
            return Err(RoutingError::Malformed);
        }
        let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
        let more = frame.payload[2] & RESP_MORE != 0;
        let fragment = &frame.payload[3..];
        let receiving = self
            .pending
            .iter()
            .position(|event| event.id == id && matches!(event.phase, EventPhase::Receiving(_)));
        if let Some(index) = receiving {
            let size = self.pending[index].phase.len();
            if size + fragment.len() > MAX_EVENT_BYTES {
                self.pending.remove(index);
                self.bytes -= size;
                return Err(RoutingError::Oversized);
            }
        } else if self.len() >= MAX_BUFFERED_EVENTS {
            return Err(RoutingError::Capacity);
        }
        if self.bytes + fragment.len() > MAX_BUFFERED_BYTES {
            return Err(RoutingError::Capacity);
        }
        self.bytes += fragment.len();
        if let Some(index) = receiving {
            let EventPhase::Receiving(body) = &mut self.pending[index].phase else {
                unreachable!("only receiving events are selected");
            };
            body.extend_from_slice(fragment);
            if !more {
                self.pending[index].phase = EventPhase::Ready(std::mem::take(body));
            }
        } else {
            self.pending.push_back(PendingEvent {
                id,
                scope: WatchScope::SinceCommand,
                phase: if more {
                    EventPhase::Receiving(fragment.to_vec())
                } else {
                    EventPhase::Ready(fragment.to_vec())
                },
            });
        }
        Ok(())
    }

    /// Select the oldest matching event. A matching partial event holds its
    /// place; unrelated events never block a selective waiter or change order.
    pub(crate) fn pop_matching(&mut self, accepts: impl Fn(u16) -> bool) -> Option<RoutedEvent> {
        let index = self.pending.iter().position(|event| accepts(event.id))?;
        self.take_ready(index)
    }

    pub(crate) fn pop_watched(&mut self, accepts: impl Fn(u16) -> bool) -> Option<RoutedEvent> {
        let index = self
            .pending
            .iter()
            .position(|event| event.scope == WatchScope::SinceCommand && accepts(event.id))?;
        self.take_ready(index)
    }

    /// At EOF, incomplete events cannot hold completed events hostage. Preserve
    /// the partial assemblies, but deliver remaining ready events before Closed.
    pub(crate) fn pop_ready_matching(
        &mut self,
        accepts: impl Fn(u16) -> bool,
    ) -> Option<RoutedEvent> {
        let index = self
            .pending
            .iter()
            .position(|event| accepts(event.id) && matches!(event.phase, EventPhase::Ready(_)))?;
        self.take_ready(index)
    }

    fn take_ready(&mut self, index: usize) -> Option<RoutedEvent> {
        if !matches!(self.pending[index].phase, EventPhase::Ready(_)) {
            return None;
        }
        let event = self.pending.remove(index)?;
        self.bytes -= event.phase.len();
        let EventPhase::Ready(body) = event.phase else {
            unreachable!("only ready events are removed");
        };
        Some(RoutedEvent { id: event.id, body })
    }

    /// Discard both ready events and partial assemblies for the selected IDs.
    pub(crate) fn discard_matching(&mut self, accepts: impl Fn(u16) -> bool) {
        let mut removed_bytes = 0;
        self.pending.retain(|event| {
            if accepts(event.id) {
                removed_bytes += event.phase.len();
                false
            } else {
                true
            }
        });
        self.bytes -= removed_bytes;
    }
}
