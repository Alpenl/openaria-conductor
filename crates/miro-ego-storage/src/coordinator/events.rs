//! Bounded 128-slot capture event broadcaster (`miro-ego.capture-event.v1`).

use super::types::{CAPTURE_EVENT_SCHEMA, CaptureEvent, CaptureEventType, EVENT_REPLAY_CAPACITY};
use crate::util::now_rfc3339_utc;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::mpsc::{self, Receiver, RecvError, RecvTimeoutError, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

const SUBSCRIBER_CHANNEL_CAPACITY: usize = 128;
/// Hard cap on concurrent live capture-event subscribers (`STO-14`).
pub const MAX_EVENT_SUBSCRIBERS: usize = 64;

struct BroadcasterInner {
    next_delivery_id: u64,
    next_subscriber_id: u64,
    replay: VecDeque<(u64, Arc<CaptureEvent>)>,
    subscribers: Vec<(u64, SyncSender<Arc<CaptureEvent>>)>,
}

/// Non-blocking bounded event broadcaster with 128-slot replay ring for SSE reconnection.
pub struct CaptureEventBroadcaster {
    inner: Arc<Mutex<BroadcasterInner>>,
}

impl CaptureEventBroadcaster {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(BroadcasterInner {
                next_delivery_id: 1,
                next_subscriber_id: 1,
                replay: VecDeque::with_capacity(EVENT_REPLAY_CAPACITY),
                subscribers: Vec::new(),
            })),
        }
    }

    /// Subscribe to live capture events, returning `None` when [`MAX_EVENT_SUBSCRIBERS`]
    /// concurrent subscriptions are already active (`STO-14`).
    pub fn try_subscribe(&self) -> Option<CaptureEventSubscription> {
        let (tx, rx) = mpsc::sync_channel(SUBSCRIBER_CHANNEL_CAPACITY);
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.subscribers.len() >= MAX_EVENT_SUBSCRIBERS {
            return None;
        }
        let id = guard.next_subscriber_id;
        guard.next_subscriber_id = guard.next_subscriber_id.saturating_add(1);
        guard.subscribers.push((id, tx));
        drop(guard);
        Some(CaptureEventSubscription {
            id,
            rx,
            broadcaster: Arc::downgrade(&self.inner),
        })
    }

    /// Subscribe to live capture events. If [`MAX_EVENT_SUBSCRIBERS`] live subscribers are
    /// already attached, returns an immediately-disconnected handle without leaking state or
    /// evicting existing subscribers (`STO-14`).
    pub fn subscribe(&self) -> CaptureEventSubscription {
        self.try_subscribe().unwrap_or_else(|| {
            let (_tx, rx) = mpsc::sync_channel(0);
            CaptureEventSubscription {
                id: 0,
                rx,
                broadcaster: Weak::new(),
            }
        })
    }

    /// Current number of registered active subscribers.
    pub fn subscriber_count(&self) -> usize {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.subscribers.len()
    }

    pub fn emit(
        &self,
        authority_epoch: &str,
        source_revision: u64,
        event_type: CaptureEventType,
        session_id: Option<String>,
        data: Value,
    ) -> CaptureEvent {
        let occurred_at = now_rfc3339_utc();
        let event = {
            let mut guard = match self.inner.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let delivery_id = guard.next_delivery_id;
            guard.next_delivery_id = guard.next_delivery_id.saturating_add(1);
            let event = Arc::new(CaptureEvent {
                schema: CAPTURE_EVENT_SCHEMA.to_owned(),
                sse_delivery_id: delivery_id.to_string(),
                authority_epoch: authority_epoch.to_owned(),
                source_revision,
                event_type,
                occurred_at,
                session_id,
                data,
            });
            if guard.replay.len() >= EVENT_REPLAY_CAPACITY {
                guard.replay.pop_front();
            }
            guard.replay.push_back((delivery_id, Arc::clone(&event)));
            guard
                .subscribers
                .retain(|(_, sub)| match sub.try_send(Arc::clone(&event)) {
                    Ok(()) | Err(mpsc::TrySendError::Full(_)) => true,
                    Err(mpsc::TrySendError::Disconnected(_)) => false,
                });
            event
        };
        Arc::unwrap_or_clone(event)
    }

    /// Return `(needs_snapshot, events)` for an SSE client reconnecting with `Last-Event-ID`.
    pub fn replay_since(&self, last_delivery_id: Option<u64>) -> (bool, Vec<CaptureEvent>) {
        let shared_events: Option<Vec<Arc<CaptureEvent>>> = {
            let guard = match self.inner.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let Some(last_id) = last_delivery_id else {
                return (true, Vec::new());
            };
            let Some(&(oldest_id, _)) = guard.replay.front() else {
                return (true, Vec::new());
            };
            let latest_id = guard.next_delivery_id.saturating_sub(1);
            if last_id > latest_id || last_id.saturating_add(1) < oldest_id {
                return (true, Vec::new());
            }
            Some(
                guard
                    .replay
                    .iter()
                    .filter(|(id, _)| *id > last_id)
                    .map(|(_, ev)| Arc::clone(ev))
                    .collect(),
            )
        };
        let events = shared_events
            .unwrap_or_default()
            .into_iter()
            .map(Arc::unwrap_or_clone)
            .collect();
        (false, events)
    }
}

impl Default for CaptureEventBroadcaster {
    fn default() -> Self {
        Self::new()
    }
}

/// Subscriber handle receiving live [`CaptureEvent`] messages without blocking capture.
///
/// Automatically unregisters from [`CaptureEventBroadcaster`] on drop (`STO-14`).
pub struct CaptureEventSubscription {
    id: u64,
    rx: Receiver<Arc<CaptureEvent>>,
    broadcaster: Weak<Mutex<BroadcasterInner>>,
}

impl Drop for CaptureEventSubscription {
    fn drop(&mut self) {
        if self.id == 0 {
            return;
        }
        if let Some(inner) = self.broadcaster.upgrade() {
            let mut guard = match inner.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.subscribers.retain(|(id, _)| *id != self.id);
        }
    }
}

impl CaptureEventSubscription {
    pub fn recv(&self) -> Result<CaptureEvent, RecvError> {
        self.rx.recv().map(Arc::unwrap_or_clone)
    }

    pub fn try_recv(&self) -> Result<CaptureEvent, TryRecvError> {
        self.rx.try_recv().map(Arc::unwrap_or_clone)
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Result<CaptureEvent, RecvTimeoutError> {
        self.rx.recv_timeout(timeout).map(Arc::unwrap_or_clone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sto_14_unregisters_on_drop_caps_subscribers_and_shares_arc_events() {
        let broadcaster = CaptureEventBroadcaster::new();

        // Repeated connect/disconnect while idle (zero `emit()` calls) must never leak entries.
        for _ in 0..200 {
            let sub = broadcaster.subscribe();
            assert_eq!(broadcaster.subscriber_count(), 1);
            drop(sub);
            assert_eq!(broadcaster.subscriber_count(), 0);
        }

        // Hold MAX_EVENT_SUBSCRIBERS active subscriptions simultaneously.
        let mut active: Vec<CaptureEventSubscription> = (0..MAX_EVENT_SUBSCRIBERS)
            .map(|_| broadcaster.try_subscribe().expect("within subscriber cap"))
            .collect();
        assert_eq!(broadcaster.subscriber_count(), MAX_EVENT_SUBSCRIBERS);

        // Over-cap subscriptions fail closed without leaking or evicting active subscribers.
        assert!(broadcaster.try_subscribe().is_none());
        let overflow = broadcaster.subscribe();
        assert_eq!(broadcaster.subscriber_count(), MAX_EVENT_SUBSCRIBERS);
        assert!(matches!(
            overflow.try_recv(),
            Err(TryRecvError::Disconnected)
        ));
        drop(overflow);
        assert_eq!(broadcaster.subscriber_count(), MAX_EVENT_SUBSCRIBERS);

        // All 64 active subscribers receive emitted events cleanly and replay works.
        let emitted = broadcaster.emit(
            "epoch-1",
            7,
            CaptureEventType::State,
            Some("01950000-0000-7000-8000-000000000001".to_owned()),
            json!({ "nested": { "count": 42 } }),
        );
        for sub in &active {
            let received = sub.recv_timeout(Duration::from_millis(50)).unwrap();
            assert_eq!(received.sse_delivery_id, emitted.sse_delivery_id);
            assert_eq!(received.data["nested"]["count"], 42);
        }

        let (needs_snap, replayed) = broadcaster.replay_since(Some(0));
        assert!(!needs_snap);
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].sse_delivery_id, emitted.sse_delivery_id);

        // Dropping one active subscriber immediately frees a slot.
        active.pop();
        assert_eq!(broadcaster.subscriber_count(), MAX_EVENT_SUBSCRIBERS - 1);
        let replacement = broadcaster
            .try_subscribe()
            .expect("freed slot should accept new subscriber");
        assert_eq!(broadcaster.subscriber_count(), MAX_EVENT_SUBSCRIBERS);
        drop(replacement);
        active.clear();
        assert_eq!(broadcaster.subscriber_count(), 0);
    }
}
