//! The queues towards one client and the handle rooms hold to fill them:
//! the shared DELIVER encoding, the session/control/interactive byte
//! budget, and the hand-off to the bulk queue.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use bytes::Bytes;
use iroh::{EndpointId, endpoint::Connection};
use tokio::sync::{mpsc, watch};

use super::bulk::BulkQueue;
use crate::proto::{Lane, Member, RoomRoster, ServerFrame, Topic, close, frame_header, tag};
use crate::server::Stats;

/// A DELIVER frame, encoded once and shared by every recipient: a fresh
/// header plus the topic and payload sliced from the publisher's received
/// body.
#[derive(Clone)]
pub(crate) struct Deliver {
    head: Bytes,
    topic: Bytes,
    pub(crate) payload: Bytes,
}

impl Deliver {
    pub(crate) fn new(topic: Bytes, payload: Bytes) -> Self {
        debug_assert_eq!(topic.len(), 32);
        Self {
            head: frame_header(tag::DELIVER, topic.len() + payload.len()),
            topic,
            payload,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.head.len() + self.topic.len() + self.payload.len()
    }

    pub(crate) fn chunks(&self) -> [Bytes; 3] {
        [self.head.clone(), self.topic.clone(), self.payload.clone()]
    }
}

/// One client frame (or one ended connection) being applied to its rooms,
/// held while it is. Everything it queues carries a [`Settled`], which is how
/// a session writer knows when the last of it is in the queue.
pub(crate) struct Batch {
    _open: watch::Sender<()>,
    settled: Settled,
}

#[derive(Clone)]
pub(crate) struct Settled(watch::Receiver<()>);

impl Batch {
    pub(crate) fn new() -> Self {
        let (open, settled) = watch::channel(());
        Self {
            _open: open,
            settled: Settled(settled),
        }
    }

    pub(crate) fn settled(&self) -> Settled {
        self.settled.clone()
    }
}

impl Settled {
    /// Waits until the batch is dropped, which applying a frame never
    /// delays: it runs without awaiting anything.
    pub(crate) async fn wait(mut self) {
        while self.0.changed().await.is_ok() {}
    }
}

/// One device appearing in, changing its presence in or leaving one room,
/// shared by every recipient.
pub(crate) struct Change {
    pub(crate) id: EndpointId,
    pub(crate) topic: Topic,
    /// Its presence, or `None` once it left.
    pub(crate) presence: Option<Bytes>,
    pub(crate) settled: Settled,
}

impl Change {
    /// Whether the two can share an ONLINE or an OFFLINE.
    pub(crate) fn merges_with(&self, other: &Change) -> bool {
        self.id == other.id && self.presence.is_some() == other.presence.is_some()
    }

    /// Bytes of the frame that would carry this change alone.
    fn wire_len(&self) -> usize {
        5 + 64 + self.presence.as_ref().map_or(0, |blob| 4 + blob.len())
    }
}

/// Something queued on the session stream. The writer turns neighbouring
/// rosters, and neighbouring changes of one device, into shared frames.
pub(crate) enum SessionItem {
    /// An encoded ERROR.
    Error(Bytes),
    /// A newly followed room.
    Roster {
        room: RoomRoster,
        settled: Settled,
    },
    Change(Arc<Change>),
}

pub(crate) struct Queued<T> {
    pub(crate) item: T,
    /// What the item counts against the byte budget.
    pub(crate) size: usize,
}

/// Byte accounting for the queues that drop a slow consumer: the session
/// stream and the control and interactive lanes.
pub(crate) struct Budget {
    pub(crate) queued: AtomicUsize,
    pub(crate) limit: usize,
    pub(crate) overflowed: AtomicBool,
}

impl Budget {
    pub(crate) fn release(&self, size: usize) {
        self.queued.fetch_sub(size, Ordering::AcqRel);
    }
}

/// The queues towards one client. Dropping the last handle closes them, so
/// the writers drain and finish.
pub(crate) struct Outbound {
    pub(crate) budget: Arc<Budget>,
    pub(crate) session: mpsc::UnboundedSender<Queued<SessionItem>>,
    /// Control, then interactive.
    pub(crate) lanes: [mpsc::UnboundedSender<Queued<Deliver>>; 2],
    pub(crate) bulk: Arc<BulkQueue>,
    pub(crate) stats: Arc<Stats>,
}

impl Drop for Outbound {
    fn drop(&mut self) {
        self.bulk.close();
    }
}

/// The sending half of one client connection, as rooms hold it.
#[derive(Clone)]
pub(crate) struct MemberHandle {
    pub(crate) peer: EndpointId,
    pub(crate) conn_id: u64,
    pub(crate) out: Arc<Outbound>,
    pub(crate) conn: Connection,
}

impl MemberHandle {
    /// Counts `size` bytes against the session/control/interactive budget.
    /// A client that would go over it is disconnected rather than allowed to
    /// stall the room. Never logs: callers may hold a room lock.
    fn reserve(&self, size: usize) -> bool {
        let budget = &*self.out.budget;
        if budget.overflowed.load(Ordering::Acquire) {
            return false;
        }
        let before = budget.queued.fetch_add(size, Ordering::AcqRel);
        if before > 0 && before + size > budget.limit {
            budget.release(size);
            if !budget.overflowed.swap(true, Ordering::AcqRel) {
                self.conn
                    .close(close::SLOW_CONSUMER.into(), b"slow consumer");
            }
            return false;
        }
        true
    }

    fn push_session(&self, item: SessionItem, size: usize) {
        if self.reserve(size) && self.out.session.send(Queued { item, size }).is_err() {
            self.out.budget.release(size);
        }
    }

    pub(crate) fn push_roster(
        &self,
        topic: Topic,
        members: Vec<Member>,
        size: usize,
        settled: Settled,
    ) {
        let room = RoomRoster { topic, members };
        self.push_session(SessionItem::Roster { room, settled }, size);
    }

    pub(crate) fn push_change(&self, change: &Arc<Change>) {
        self.push_session(SessionItem::Change(change.clone()), change.wire_len());
    }

    /// Queues a DELIVER on `lane`. Never logs: callers hold a room lock.
    pub(crate) fn deliver(&self, lane: Lane, frame: &Deliver) {
        match lane {
            Lane::Bulk => {
                let dropped = self.out.bulk.push(frame.clone());
                if dropped > 0 {
                    self.out
                        .stats
                        .bulk_dropped
                        .fetch_add(dropped, Ordering::Relaxed);
                }
            }
            Lane::Control | Lane::Interactive => {
                let size = frame.len();
                let item = Queued {
                    item: frame.clone(),
                    size,
                };
                if self.reserve(size) && self.out.lanes[lane.index()].send(item).is_err() {
                    self.out.budget.release(size);
                }
            }
        }
    }

    pub(crate) fn error(&self, topic: Option<Topic>, reason: impl Into<String>) {
        let frame = ServerFrame::Error {
            topic,
            reason: reason.into(),
        }
        .encode();
        let size = frame.len();
        self.push_session(SessionItem::Error(frame), size);
    }
}
