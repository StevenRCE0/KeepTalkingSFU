//! The session stream's writer: merges what the rooms queued into ROSTER,
//! ONLINE and OFFLINE frames, off the room locks, and writes ERRORs.

use std::sync::Arc;

use bytes::Bytes;
use iroh::endpoint::{Connection, SendStream};
use tokio::sync::mpsc;

use crate::proto::{RoomPresence, ServerFrame, encode_rosters};
use crate::server::{
    Limits, Shared,
    data_channels::{
        queues::{Budget, Change, Queued, SessionItem},
        writers::{WriteFailure, stalled, write_chunks},
    },
};

type Queue = mpsc::UnboundedReceiver<Queued<SessionItem>>;

/// Writes the session stream until every queue handle is gone. A write that
/// makes no progress for `stall_timeout` closes the connection.
pub(crate) async fn session_writer(
    mut send: SendStream,
    mut rx: Queue,
    budget: Arc<Budget>,
    conn: Connection,
    shared: Arc<Shared>,
) {
    let limits = &shared.limits;
    let mut held: Option<Queued<SessionItem>> = None;
    loop {
        let first = match held.take() {
            Some(first) => first,
            None => match rx.recv().await {
                Some(first) => first,
                None => break,
            },
        };
        let (mut chunks, size) = merge(first, &mut rx, &mut held, limits).await;
        let written = write_chunks(&mut send, &mut chunks, limits).await;
        budget.release(size);
        match written {
            Ok(()) => {}
            Err(WriteFailure::Closed) => return,
            Err(WriteFailure::Stalled) => return stalled(&conn, &shared, "session"),
        }
    }
    let _ = send.finish();
}

/// Encodes `first` with the queued items right behind it that can share its
/// frame. The first item that cannot goes to `held`. Returns the frames and
/// what they count against the budget.
async fn merge(
    first: Queued<SessionItem>,
    rx: &mut Queue,
    held: &mut Option<Queued<SessionItem>>,
    limits: &Limits,
) -> (Vec<Bytes>, usize) {
    let mut size = first.size;
    let mut take = |size: &mut usize, fits: &dyn Fn(&SessionItem) -> bool| {
        if *size >= limits.roster_chunk_bytes {
            return None;
        }
        let next = rx.try_recv().ok()?;
        if !fits(&next.item) {
            *held = Some(next);
            return None;
        }
        *size += next.size;
        Some(next.item)
    };
    match first.item {
        SessionItem::Error(frame) => (vec![frame], size),
        SessionItem::Roster { room, settled } => {
            settled.wait().await;
            let mut rooms = vec![room];
            while let Some(SessionItem::Roster { room, .. }) = take(&mut size, &|item| {
                matches!(item, SessionItem::Roster { .. })
            }) {
                rooms.push(room);
            }
            let chunks = encode_rosters(
                &rooms,
                limits.roster_chunk_entries,
                limits.roster_chunk_bytes,
            );
            (chunks, size)
        }
        SessionItem::Change(first) => {
            first.settled.clone().wait().await;
            let mut changes = vec![first.clone()];
            while changes.len() < limits.roster_chunk_entries.max(1)
                && let Some(SessionItem::Change(next)) = take(
                    &mut size,
                    &|item| matches!(item, SessionItem::Change(next) if first.merges_with(next)),
                )
            {
                changes.push(next);
            }
            (vec![encode_changes(&first, &changes)], size)
        }
    }
}

/// One ONLINE or OFFLINE for changes that merge with `first`.
fn encode_changes(first: &Change, changes: &[Arc<Change>]) -> Bytes {
    let frame = match first.presence {
        Some(_) => ServerFrame::Online {
            id: first.id,
            rooms: changes
                .iter()
                .map(|change| RoomPresence {
                    topic: change.topic,
                    blob: change.presence.clone().unwrap_or_default(),
                })
                .collect(),
        },
        None => ServerFrame::Offline {
            id: first.id,
            topics: changes.iter().map(|change| change.topic).collect(),
        },
    };
    frame.encode()
}
