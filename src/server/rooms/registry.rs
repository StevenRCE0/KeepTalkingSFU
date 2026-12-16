//! Rooms: membership per topic, sharded, and the fan-out of membership
//! changes, DELIVERs and datagram targets to members.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
};

use bytes::Bytes;
use iroh::{EndpointId, endpoint::Connection};

use crate::proto::{Lane, Member, Topic, roster_wire_len};
use crate::server::{
    Limits,
    data_channels::queues::{Batch, Change, Deliver, MemberHandle},
};

/// Room shards; topics are uniformly random, so any byte picks a shard.
const SHARDS: usize = 64;

struct Slot {
    handle: MemberHandle,
    blob: Bytes,
    /// Whether the member gets the room's datagrams.
    listening: bool,
}

type Room = HashMap<EndpointId, Slot>;

/// Why a publish was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    NotSubscribed,
    NoSuchRecipient,
}

/// Rooms keyed by topic, members keyed by endpoint id, sharded by topic.
/// Every membership change is queued under the room's shard lock, so each
/// client sees a room's changes in a consistent order (roster first). The
/// receiving writer encodes and merges them, and nothing logs under the lock.
pub(crate) struct Rooms {
    shards: Box<[Mutex<HashMap<Topic, Room>>]>,
    max_members: usize,
    chunk_entries: usize,
}

impl Rooms {
    pub(crate) fn new(limits: &Limits) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            max_members: limits.max_members_per_topic.max(1),
            chunk_entries: limits.roster_chunk_entries.max(1),
        }
    }

    fn shard(&self, topic: &Topic) -> MutexGuard<'_, HashMap<Topic, Room>> {
        let index = usize::from(u16::from_le_bytes([topic.0[0], topic.0[1]])) % SHARDS;
        self.shards[index].lock().expect("rooms lock")
    }

    /// Adds the connection to the room with its presence and queues its
    /// roster. Returns the new room size, or `None` (changing nothing) if the
    /// room is full.
    pub(crate) fn follow(
        &self,
        topic: Topic,
        handle: &MemberHandle,
        blob: Bytes,
        batch: &Batch,
    ) -> Option<usize> {
        let online = change(topic, handle, Some(blob.clone()), batch);
        let mut shard = self.shard(&topic);
        let room = shard.entry(topic).or_default();
        // A newer connection from the same endpoint takes its slot over;
        // that does not grow the room. (A new room is never full: the limit
        // is at least 1.)
        if !room.contains_key(&handle.peer) && room.len() >= self.max_members {
            return None;
        }
        room.insert(
            handle.peer,
            Slot {
                handle: handle.clone(),
                blob,
                listening: false,
            },
        );
        let members: Vec<Member> = room
            .iter()
            .filter(|(id, _)| **id != handle.peer)
            .map(|(id, slot)| Member {
                id: *id,
                blob: slot.blob.clone(),
            })
            .collect();
        let size = roster_wire_len(&members, self.chunk_entries);
        handle.push_roster(topic, members, size, batch.settled());
        broadcast(room, &online);
        Some(room.len())
    }

    /// Removes the connection's slot (if it still owns it) and tells the
    /// room. Returns the remaining size if it left.
    pub(crate) fn unfollow(
        &self,
        topic: Topic,
        handle: &MemberHandle,
        batch: &Batch,
    ) -> Option<usize> {
        let offline = change(topic, handle, None, batch);
        let mut shard = self.shard(&topic);
        let room = shard.get_mut(&topic)?;
        // Only the connection that owns the slot may vacate it.
        owned_slot(room, handle)?;
        room.remove(&handle.peer);
        broadcast(room, &offline);
        let size = room.len();
        if size == 0 {
            shard.remove(&topic);
        }
        Some(size)
    }

    /// Replaces the connection's presence and tells the room. False if the
    /// connection no longer owns its slot.
    pub(crate) fn replace_presence(
        &self,
        topic: Topic,
        handle: &MemberHandle,
        blob: Bytes,
        batch: &Batch,
    ) -> bool {
        let online = change(topic, handle, Some(blob.clone()), batch);
        let mut shard = self.shard(&topic);
        let Some(room) = shard.get_mut(&topic) else {
            return false;
        };
        let Some(slot) = owned_slot(room, handle) else {
            return false;
        };
        slot.blob = blob;
        broadcast(room, &online);
        true
    }

    /// Starts or stops the room's datagrams towards the connection. False if
    /// it no longer owns its slot.
    pub(crate) fn listen(&self, topic: Topic, handle: &MemberHandle, on: bool) -> bool {
        let mut shard = self.shard(&topic);
        let slot = shard
            .get_mut(&topic)
            .and_then(|room| owned_slot(room, handle));
        let Some(slot) = slot else {
            return false;
        };
        slot.listening = on;
        true
    }

    /// Whether the connection holds its slot in the topic's room.
    pub(crate) fn is_member(&self, topic: Topic, handle: &MemberHandle) -> bool {
        self.shard(&topic)
            .get(&topic)
            .is_some_and(|room| owns_slot(room, handle))
    }

    /// Queues the DELIVER on `lane` for every other member; returns how many
    /// members it reached.
    pub(crate) fn publish(
        &self,
        topic: Topic,
        handle: &MemberHandle,
        lane: Lane,
        frame: &Deliver,
    ) -> Result<usize, Refusal> {
        let shard = self.shard(&topic);
        let room = shard
            .get(&topic)
            .filter(|room| owns_slot(room, handle))
            .ok_or(Refusal::NotSubscribed)?;
        let mut sent = 0;
        for (id, slot) in room {
            if *id != handle.peer {
                slot.handle.deliver(lane, frame);
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// Queues the DELIVER on `lane` for `recipient` alone, if it is another
    /// member of the room.
    pub(crate) fn publish_to(
        &self,
        topic: Topic,
        handle: &MemberHandle,
        recipient: EndpointId,
        lane: Lane,
        frame: &Deliver,
    ) -> Result<usize, Refusal> {
        let shard = self.shard(&topic);
        let room = shard
            .get(&topic)
            .filter(|room| owns_slot(room, handle))
            .ok_or(Refusal::NotSubscribed)?;
        if recipient == handle.peer {
            return Err(Refusal::NoSuchRecipient);
        }
        let slot = room.get(&recipient).ok_or(Refusal::NoSuchRecipient)?;
        slot.handle.deliver(lane, frame);
        Ok(1)
    }

    /// Connections of the room's other listening members, if `handle` is in
    /// the room.
    pub(crate) fn datagram_targets(
        &self,
        topic: Topic,
        handle: &MemberHandle,
    ) -> Option<Vec<Connection>> {
        let shard = self.shard(&topic);
        let room = shard.get(&topic)?;
        if !owns_slot(room, handle) {
            return None;
        }
        Some(
            room.iter()
                .filter(|(id, slot)| **id != handle.peer && slot.listening)
                .map(|(_, slot)| slot.handle.conn.clone())
                .collect(),
        )
    }

    pub(crate) fn members(&self, topic: Topic) -> Vec<EndpointId> {
        self.shard(&topic)
            .get(&topic)
            .map(|room| room.keys().copied().collect())
            .unwrap_or_default()
    }

    pub(crate) fn occupancy(&self) -> (usize, usize) {
        self.shards.iter().fold((0, 0), |(rooms, members), shard| {
            let shard = shard.lock().expect("rooms lock");
            (
                rooms + shard.len(),
                members + shard.values().map(HashMap::len).sum::<usize>(),
            )
        })
    }
}

fn owns_slot(room: &Room, handle: &MemberHandle) -> bool {
    room.get(&handle.peer)
        .is_some_and(|slot| slot.handle.conn_id == handle.conn_id)
}

fn owned_slot<'a>(room: &'a mut Room, handle: &MemberHandle) -> Option<&'a mut Slot> {
    room.get_mut(&handle.peer)
        .filter(|slot| slot.handle.conn_id == handle.conn_id)
}

fn change(
    topic: Topic,
    handle: &MemberHandle,
    presence: Option<Bytes>,
    batch: &Batch,
) -> Arc<Change> {
    Arc::new(Change {
        id: handle.peer,
        topic,
        presence,
        settled: batch.settled(),
    })
}

/// Queues `change` for everyone in `room` but the device it is about.
fn broadcast(room: &Room, change: &Arc<Change>) {
    for (id, slot) in room {
        if *id != change.id {
            slot.handle.push_change(change);
        }
    }
}
