//! The session stream's reader: FOLLOW, UNFOLLOW and LISTEN.

use std::{collections::HashMap, sync::Arc};

use anyhow::Result;
use bytes::Bytes;
use iroh::endpoint::RecvStream;
use tracing::debug;

use crate::proto::{
    ClientFrame, MAX_PRESENCE_LEN, RoomPresence, Topic, presence_entry_len, read_frame, reason,
};
use crate::server::{
    Stats,
    data_channels::{queues::Batch, readers::Readers},
    limits::rate_limiter::Bucket,
};

/// The session stream's reader: followed rooms and the presence in each.
pub(crate) struct Session {
    pub(crate) readers: Arc<Readers>,
    pub(crate) followed: HashMap<Topic, Bytes>,
    pub(crate) join_rate: Bucket,
}

impl Session {
    pub(crate) async fn read_loop(&mut self, recv: &mut RecvStream) -> Result<()> {
        while let Some((tag, body)) = read_frame(recv).await? {
            match ClientFrame::decode(tag, body) {
                Ok(frame) => self.handle_frame(frame),
                // Skip it; the stream is still in sync.
                Err(err) => self.readers.skip_malformed(tag, &err),
            }
        }
        Ok(())
    }

    fn handle_frame(&mut self, frame: ClientFrame) {
        match frame {
            ClientFrame::Follow { rooms } => {
                // Refusals go out after the rosters, so they do not split them.
                let mut refused = Vec::new();
                let batch = Batch::new();
                for room in rooms {
                    let topic = room.topic;
                    if let Err(reason) = self.follow(room, &batch) {
                        refused.push((topic, reason));
                    }
                }
                drop(batch);
                for (topic, reason) in refused {
                    self.readers.handle.error(Some(topic), reason);
                }
            }
            ClientFrame::Unfollow { topics } => {
                let readers = &*self.readers;
                let (handle, batch) = (&readers.handle, Batch::new());
                for topic in topics {
                    if self.followed.remove(&topic).is_some()
                        && let Some(size) = readers.shared.rooms.unfollow(topic, handle, &batch)
                    {
                        debug!(topic = %topic.fmt_short(), peer = %handle.peer.fmt_short(), size, "left");
                    }
                }
            }
            ClientFrame::Listen { topic, on } => {
                let readers = &*self.readers;
                let handle = &readers.handle;
                if !self.followed.contains_key(&topic) {
                    handle.error(Some(topic), reason::NOT_SUBSCRIBED);
                } else if readers.shared.rooms.listen(topic, handle, on) {
                    debug!(topic = %topic.fmt_short(), peer = %handle.peer.fmt_short(), on, "listen");
                }
            }
            ClientFrame::Publish { topic, .. } | ClientFrame::PublishTo { topic, .. } => {
                self.readers
                    .handle
                    .error(Some(topic), reason::PUBLISH_ON_SESSION);
            }
        }
    }

    /// Applies one entry of a FOLLOW, or says why it is refused.
    fn follow(&mut self, room: RoomPresence, batch: &Batch) -> Result<(), &'static str> {
        let readers = &*self.readers;
        let (rooms, stats, limits) = (
            &readers.shared.rooms,
            &readers.shared.stats,
            &readers.shared.limits,
        );
        let (handle, entry_len) = (&readers.handle, presence_entry_len(&room));
        let RoomPresence { topic, blob } = room;
        if blob.len() > MAX_PRESENCE_LEN {
            return Err(reason::PRESENCE_TOO_LARGE);
        }
        // A slice of the frame would keep the whole frame in memory.
        let blob = Bytes::copy_from_slice(&blob);
        if let Some(current) = self.followed.get_mut(&topic) {
            if *current == blob {
                return Ok(());
            }
            if !readers.take_publish(entry_len) {
                Stats::bump(&stats.rate_limited);
                return Err(reason::RATE_LIMITED);
            }
            *current = blob.clone();
            rooms.replace_presence(topic, handle, blob, batch);
            return Ok(());
        }
        if topic.is_zero() {
            return Err(reason::RESERVED_TOPIC);
        }
        if self.followed.len() >= limits.max_topics_per_connection {
            return Err(reason::TOO_MANY_TOPICS);
        }
        if !self.join_rate.try_take(0) {
            Stats::bump(&stats.rate_limited);
            return Err(reason::RATE_LIMITED);
        }
        let size = rooms
            .follow(topic, handle, blob.clone(), batch)
            .ok_or(reason::ROOM_FULL)?;
        self.followed.insert(topic, blob);
        debug!(topic = %topic.fmt_short(), peer = %handle.peer.fmt_short(), size, "joined");
        Ok(())
    }

    pub(crate) fn leave_all(&mut self) {
        let batch = Batch::new();
        for (topic, _) in self.followed.drain() {
            self.readers
                .shared
                .rooms
                .unfollow(topic, &self.readers.handle, &batch);
        }
    }
}
