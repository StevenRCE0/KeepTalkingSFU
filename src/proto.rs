//! Wire format of the SFU protocol (ALPN [`SFU_ALPN`]).
//!
//! A client's connection to the SFU carries one **session stream** for room
//! management, unidirectional **lane streams** for publishes and deliveries,
//! and QUIC datagrams. Every stream carries length-prefixed, type-tagged
//! frames:
//!
//! ```text
//! [4-byte BE length = 1 + body] [1-byte type] [body]
//! ```
//!
//! Rooms are keyed by a 32-byte **topic**. Clients derive it from their
//! context secret, so the SFU never learns which context a room is; it only
//! groups followers. Identity is the QUIC connection's authenticated
//! remote `EndpointId`; there is no hello/challenge. The all-zero topic is
//! reserved (it marks an ERROR that is not about a topic) and cannot be
//! followed.
//!
//! # Session stream
//!
//! The client opens exactly one bidirectional stream, before any lane
//! stream, and speaks first (the SFU only sees the stream once bytes arrive
//! on it). It carries room management only.
//!
//! | dir | tag  | frame    | body                                                            |
//! |-----|------|----------|-----------------------------------------------------------------|
//! | C→S | 0x21 | FOLLOW   | n × (topic(32) ‖ u32 len ‖ blob (≤ 1 KiB))                      |
//! | C→S | 0x22 | UNFOLLOW | n × topic(32)                                                   |
//! | C→S | 0x23 | LISTEN   | topic(32) ‖ on(u8: 0 or 1)                                      |
//! | S→C | 0x31 | ROSTER   | flags(u8) ‖ n × (topic(32) ‖ u16 m ‖ m × (id(32) ‖ u32 len ‖ blob)) |
//! | S→C | 0x32 | ONLINE   | id(32) ‖ n × (topic(32) ‖ u32 len ‖ blob)                       |
//! | S→C | 0x33 | OFFLINE  | id(32) ‖ n × topic(32)                                          |
//! | S→C | 0x3F | ERROR    | topic(32) ‖ UTF-8 reason (all-zero topic: not about a topic)    |
//!
//! Repeated entries (n) run to the end of the body; a body that ends inside
//! an entry is malformed and none of it applies. Tag 0x34 (PRESENCE in
//! sfu/2) is unused.
//!
//! A PUBLISH or PUBLISH_TO on the session stream is refused with
//! `ERROR(topic, "publish on a lane stream")` and dropped.
//!
//! # Lane streams
//!
//! Publishes and deliveries travel on unidirectional streams. The first
//! byte of a lane stream names its [`Lane`]; frames follow.
//!
//! | byte | lane        | client → SFU streams        | SFU → client streams                    |
//! |------|-------------|-----------------------------|-----------------------------------------|
//! | 0x01 | control     | long-lived, many frames     | one per client, opened on first DELIVER |
//! | 0x02 | interactive | long-lived, many frames     | one per client, opened on first DELIVER |
//! | 0x03 | bulk        | one frame per stream, FIN   | one DELIVER per stream, then FIN        |
//!
//! | dir | tag  | frame      | body                                                   |
//! |-----|------|------------|--------------------------------------------------------|
//! | C→S | 0x24 | PUBLISH    | topic(32) ‖ payload (≤ 1 MiB)                          |
//! | C→S | 0x25 | PUBLISH_TO | topic(32) ‖ recipient endpoint id(32) ‖ payload        |
//! | S→C | 0x35 | DELIVER    | topic(32) ‖ payload                                    |
//!
//! - PUBLISH is reliable fan-out: the SFU sends DELIVER with the same payload
//!   to every *other* follower of the topic, on the lane it arrived on, so
//!   a sender uploads once however large the room.
//! - PUBLISH_TO is directed: the SFU sends DELIVER only to `recipient`, on
//!   the same lane, if it follows the topic and is not the sender;
//!   otherwise it answers `ERROR(topic, "no such recipient")` on the session
//!   stream. Large rooms use it instead of a full mesh of connections.
//! - DELIVER does not name the sender (the sealed payload does), and is the
//!   same frame whichever way it was published.
//! - The sender must follow the topic, whatever the lane.
//! - A first byte that is not a lane: the SFU stops the stream
//!   (STOP_SENDING [`stream_error::UNKNOWN_LANE`]).
//! - A client bulk stream carries exactly one frame, then FIN. Data after the
//!   frame: the SFU stops the stream ([`stream_error::BULK_TRAILING`]); the
//!   frame itself was already forwarded.
//! - Only PUBLISH and PUBLISH_TO belong on lane streams. A malformed frame
//!   (valid length, bad tag or body) on a control or interactive stream is
//!   skipped like on the session stream; on a bulk stream the SFU stops the
//!   stream ([`stream_error::MALFORMED`]).
//! - The SFU resets a bulk stream towards a client that makes no progress
//!   for its stall timeout ([`stream_error::STALLED`]); the connection stays.
//! - Stream counts: the SFU lets a client keep 16 lane streams open (its two
//!   long-lived lanes plus concurrent bulk uploads; a further open waits for
//!   credit) and keeps up to 16 bulk streams open towards a client, so a
//!   client must accept at least 18 incoming unidirectional streams.
//!
//! ## Ordering
//!
//! Streams are independent. DELIVERs on one control or interactive stream
//! keep the order the SFU forwarded them in (per publisher, the order it
//! published them on that lane). Nothing is ordered across lanes, across
//! bulk streams, or between lane streams and the session stream: a DELIVER
//! may arrive before its topic's ROSTER is complete, and a lane frame can
//! overtake the FOLLOW it depends on, so a client publishes to a topic only
//! once its ROSTER has arrived.
//!
//! ## Priorities
//!
//! Both sides set QUIC send priorities on the streams they open (see
//! [`priority`]): control and session above interactive above bulk. In noq
//! a higher value is sent first and equal values share round-robin, so a
//! large bulk transfer never holds up control frames queued behind it.
//!
//! # Rooms
//!
//! A client keeps one list of followed rooms and edits it at any time.
//!
//! - FOLLOW takes every room it lists. For a room the connection does not
//!   follow yet it joins and stores the blob as the sender's presence (its
//!   context-sealed endpoint id); for one it already follows it only
//!   replaces the presence. An unchanged blob does nothing, so sending the
//!   whole list again is free. A zero-length blob means "no presence yet".
//! - Each room stands alone: one that is refused (see Errors) does not
//!   affect the others in the same FOLLOW.
//! - ROSTER answers newly followed rooms: the other members and their latest
//!   presence, possibly for many rooms at once. A room's ROSTER comes before
//!   any later ONLINE or OFFLINE that names the room. Replacing a presence
//!   sends no second ROSTER.
//! - ROSTER is chunked. Flags bit 0 is **MORE**: the last room in this frame
//!   is not complete and continues as the first room of the next ROSTER,
//!   which follows directly. Every other room in the frame is complete. The
//!   SFU cuts a chunk at [`ROSTER_CHUNK_ENTRIES`] members or
//!   [`ROSTER_CHUNK_BYTES`] of body, whichever comes first. An empty room is
//!   one entry with m = 0. Other flag bits are reserved: senders set them to
//!   0, receivers ignore them.
//! - ONLINE means the device is in these rooms now, with this presence:
//!   it just followed them, came back on a newer connection, or changed its
//!   presence. Receivers replace what they had. OFFLINE means it left these
//!   rooms or its connection ended.
//! - The SFU queues each room's changes in the order they happened and
//!   merges neighbouring changes of one device into one frame when it
//!   writes, so a device that drops and returns ends up online. Entries
//!   apply in order; a topic can appear twice in one ONLINE, and the later
//!   entry holds.
//! - LISTEN 1 asks for the room's datagrams (voice), LISTEN 0 stops them. It
//!   starts off with every FOLLOW of a new room, so a client sends it again
//!   after reconnecting or following the room anew.
//! - A room holds at most [`MAX_MEMBERS_PER_TOPIC`] members. Following a full
//!   room is answered with `ERROR(topic, "room full")`. One connection
//!   follows at most [`MAX_TOPICS_PER_CONNECTION`] rooms (`ERROR(topic, "too
//!   many topics")`).
//! - Only followers may LISTEN, PUBLISH, PUBLISH_TO or send datagrams to a
//!   topic.
//!
//! # Errors
//!
//! ERROR names the topic it is about, or the all-zero topic. Refused frames
//! have no other effect. The reasons the SFU sends for refusals are fixed
//! strings (see [`reason`]); malformed frames get a free-form reason.
//!
//! ## Framing errors
//!
//! - A length prefix of 0 or above [`MAX_FRAME_LEN`], on any stream, is
//!   fatal: the receiver closes the connection (the SFU with
//!   [`close::PROTOCOL`]).
//! - A frame with a valid length but an unknown tag or malformed body is
//!   skipped and the stream continues (except on bulk streams, see above).
//!   The SFU counts it and answers `ERROR(0, …)`; clients must skip unknown
//!   server frames the same way.
//!
//! # Server policy
//!
//! The SFU bounds each connection (defaults in `server::Limits`): a per
//! connection token bucket for PUBLISH+PUBLISH_TO across all lanes and for
//! replaced presences, each counting as one frame (bytes and frames; over the
//! limit → `ERROR(topic, "rate limited")`, frame dropped or presence kept as
//! it was), one for newly followed rooms, one token each (over the limit →
//! `ERROR(topic, "rate limited")`, not followed) and one for datagrams (over
//! the limit → dropped silently). Outbound, the session stream and the control and
//! interactive lanes share one byte budget: a connection over it is closed
//! with [`close::SLOW_CONSUMER`], one whose session, control or interactive
//! stream makes no write progress for the stall timeout with
//! [`close::STALLED`]. Bulk has its own budget: over it the SFU drops that
//! connection's oldest queued bulk deliveries instead. A connection that
//! opens no session stream in time is closed with [`close::NO_STREAM`].
//!
//! # Datagrams
//!
//! QUIC datagrams on the SFU connection are `topic(32) ‖ payload`. The SFU
//! forwards the identical bytes to every other member that is listening (see
//! LISTEN), best effort (voice). The sender needs to follow the topic, not to
//! listen.

use std::fmt;

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use iroh::EndpointId;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Version of the SFU protocol. A client reads it from the info document and
/// tells its user to update when it's higher than its own, so raise it, the
/// ALPN and the SDK's `KeepTalkingIrohSFUFrame.version` together.
pub const SFU_VERSION: u32 = 3;
/// ALPN for the SFU protocol; ends in [`SFU_VERSION`].
pub const SFU_ALPN: &[u8] = b"keeptalking/sfu/3";
/// Largest presence blob a FOLLOW entry may carry. Real blobs are ~112 bytes.
pub const MAX_PRESENCE_LEN: usize = 1024;
/// Largest payload a client may publish (one sealed envelope).
pub const MAX_PUBLISH_LEN: usize = 1 << 20;
/// Largest frame on the wire: a full publish plus headroom.
pub const MAX_FRAME_LEN: usize = MAX_PUBLISH_LEN + 64 * 1024;
/// Members one room may hold.
pub const MAX_MEMBERS_PER_TOPIC: usize = 1024;
/// Topics one connection may follow at once.
pub const MAX_TOPICS_PER_CONNECTION: usize = 512;
/// Most members in one ROSTER chunk, and most rooms in one merged ONLINE or
/// OFFLINE.
pub const ROSTER_CHUNK_ENTRIES: usize = 256;
/// Most body bytes in one ROSTER chunk or merged ONLINE (unless a single
/// entry is larger).
pub const ROSTER_CHUNK_BYTES: usize = 256 * 1024;
/// ROSTER flag: the frame's last room continues in the next ROSTER.
pub const ROSTER_MORE: u8 = 0x01;

/// Frame type tags.
pub mod tag {
    pub const FOLLOW: u8 = 0x21;
    pub const UNFOLLOW: u8 = 0x22;
    pub const LISTEN: u8 = 0x23;
    pub const PUBLISH: u8 = 0x24;
    pub const PUBLISH_TO: u8 = 0x25;
    pub const ROSTER: u8 = 0x31;
    pub const ONLINE: u8 = 0x32;
    pub const OFFLINE: u8 = 0x33;
    pub const DELIVER: u8 = 0x35;
    pub const ERROR: u8 = 0x3F;
}

/// Fixed ERROR reasons for refused frames.
pub mod reason {
    /// FOLLOW of a room at [`super::MAX_MEMBERS_PER_TOPIC`].
    pub const ROOM_FULL: &str = "room full";
    /// FOLLOW beyond [`super::MAX_TOPICS_PER_CONNECTION`].
    pub const TOO_MANY_TOPICS: &str = "too many topics";
    /// PUBLISH, a replaced presence or a newly followed room over the
    /// connection's rate limit.
    pub const RATE_LIMITED: &str = "rate limited";
    /// LISTEN/PUBLISH to a topic the connection does not follow.
    pub const NOT_SUBSCRIBED: &str = "not subscribed";
    /// FOLLOW blob above [`super::MAX_PRESENCE_LEN`].
    pub const PRESENCE_TOO_LARGE: &str = "announce too large";
    /// PUBLISH payload above [`super::MAX_PUBLISH_LEN`].
    pub const PUBLISH_TOO_LARGE: &str = "publish too large";
    /// FOLLOW of the all-zero topic.
    pub const RESERVED_TOPIC: &str = "reserved topic";
    /// PUBLISH/PUBLISH_TO on the session stream: publishes belong on a lane
    /// stream.
    pub const PUBLISH_ON_SESSION: &str = "publish on a lane stream";
    /// PUBLISH_TO whose recipient does not follow the topic, or is the
    /// sender.
    pub const NO_SUCH_RECIPIENT: &str = "no such recipient";
}

/// Application close codes the SFU uses.
pub mod close {
    /// Normal shutdown.
    pub const NORMAL: u32 = 0;
    /// The connection's outbound queue went over its byte budget.
    pub const SLOW_CONSUMER: u32 = 1;
    /// Fatal framing error (length prefix 0 or above `MAX_FRAME_LEN`).
    pub const PROTOCOL: u32 = 2;
    /// The stream made no write progress for the stall timeout.
    pub const STALLED: u32 = 3;
    /// The client did not open its session stream in time.
    pub const NO_STREAM: u32 = 4;
}

/// Application error codes on lane streams: STOP_SENDING on a client's
/// stream, RESET_STREAM on one of the SFU's bulk streams.
pub mod stream_error {
    /// The stream's first byte is not a lane.
    pub const UNKNOWN_LANE: u32 = 1;
    /// A bulk stream carried data after its one frame.
    pub const BULK_TRAILING: u32 = 2;
    /// A bulk stream's frame was malformed or not a lane frame.
    pub const MALFORMED: u32 = 3;
    /// A bulk delivery made no progress for the stall timeout.
    pub const STALLED: u32 = 4;
}

/// QUIC send priorities for the streams each side opens. In noq (as in
/// quinn) buffered data of a higher-priority stream is sent first and
/// streams of equal priority share round-robin; the default is 0.
pub mod priority {
    /// The session stream: room management and ERROR.
    pub const SESSION: i32 = 2;
    pub const CONTROL: i32 = 2;
    pub const INTERACTIVE: i32 = 1;
    pub const BULK: i32 = 0;
}

/// The lane a lane stream carries, named by the stream's first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Lane {
    /// Small, latency-critical frames: acks, liveness, signalling.
    Control,
    /// Ordinary messages.
    Interactive,
    /// Large payloads (context-sync pages): one frame per stream, dropped
    /// rather than queued without bound for a slow receiver.
    Bulk,
}

impl Lane {
    pub const ALL: [Lane; 3] = [Lane::Control, Lane::Interactive, Lane::Bulk];

    /// The lane named by a stream's first byte.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Lane::Control),
            0x02 => Some(Lane::Interactive),
            0x03 => Some(Lane::Bulk),
            _ => None,
        }
    }

    pub fn byte(self) -> u8 {
        match self {
            Lane::Control => 0x01,
            Lane::Interactive => 0x02,
            Lane::Bulk => 0x03,
        }
    }

    /// The first byte of a stream of this lane, ready to write.
    pub fn prefix(self) -> Bytes {
        match self {
            Lane::Control => Bytes::from_static(&[0x01]),
            Lane::Interactive => Bytes::from_static(&[0x02]),
            Lane::Bulk => Bytes::from_static(&[0x03]),
        }
    }

    /// 0, 1, 2 in [`Lane::ALL`] order, for per-lane arrays.
    pub fn index(self) -> usize {
        match self {
            Lane::Control => 0,
            Lane::Interactive => 1,
            Lane::Bulk => 2,
        }
    }

    /// QUIC send priority of this lane's streams.
    pub fn priority(self) -> i32 {
        match self {
            Lane::Control => priority::CONTROL,
            Lane::Interactive => priority::INTERACTIVE,
            Lane::Bulk => priority::BULK,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Lane::Control => "control",
            Lane::Interactive => "interactive",
            Lane::Bulk => "bulk",
        }
    }
}

impl fmt::Display for Lane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A room key: 32 opaque bytes the clients derive from their context secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Topic(pub [u8; 32]);

impl Topic {
    /// The reserved all-zero topic: "not about a topic" in ERROR.
    pub const ZERO: Topic = Topic([0; 32]);

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 32]
    }

    /// First 10 hex digits, like `EndpointId::fmt_short`.
    pub fn fmt_short(&self) -> String {
        hex(&self.0[..5])
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        ensure!(s.len() == 64, "topic must be 64 hex digits");
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).context("topic is not hex")?;
        }
        Ok(Self(out))
    }
}

impl fmt::Debug for Topic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Topic({})", self.fmt_short())
    }
}

impl fmt::Display for Topic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex(&self.0))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A room and one device's presence in it: an entry of FOLLOW and ONLINE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomPresence {
    pub topic: Topic,
    /// Empty if there is no presence yet.
    pub blob: Bytes,
}

/// A frame sent by a client to the SFU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientFrame {
    Follow {
        rooms: Vec<RoomPresence>,
    },
    Unfollow {
        topics: Vec<Topic>,
    },
    Listen {
        topic: Topic,
        on: bool,
    },
    Publish {
        topic: Topic,
        payload: Bytes,
    },
    PublishTo {
        topic: Topic,
        recipient: EndpointId,
        payload: Bytes,
    },
}

/// One other member in a [`RoomRoster`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub id: EndpointId,
    /// Latest presence, empty if the member has none yet.
    pub blob: Bytes,
}

/// The other members of one room, or a chunk of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomRoster {
    pub topic: Topic,
    pub members: Vec<Member>,
}

/// A frame sent by the SFU to a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFrame {
    /// The members of newly followed rooms; `more` means the last room
    /// continues in the next ROSTER. [`crate::client::SfuClient`] hands out
    /// complete rooms only (`more == false`).
    Roster {
        more: bool,
        rooms: Vec<RoomRoster>,
    },
    Online {
        id: EndpointId,
        rooms: Vec<RoomPresence>,
    },
    Offline {
        id: EndpointId,
        topics: Vec<Topic>,
    },
    Deliver {
        topic: Topic,
        payload: Bytes,
    },
    /// `topic` is `None` when the error is not about a topic (all-zero on
    /// the wire).
    Error {
        topic: Option<Topic>,
        reason: String,
    },
}

impl ClientFrame {
    pub fn encode(&self) -> Bytes {
        match self {
            ClientFrame::Follow { rooms } => encode(tag::FOLLOW, presences_len(rooms), |out| {
                put_presences(out, rooms);
            }),
            ClientFrame::Unfollow { topics } => encode(tag::UNFOLLOW, 32 * topics.len(), |out| {
                put_topics(out, topics);
            }),
            ClientFrame::Listen { topic, on } => encode(tag::LISTEN, 33, |out| {
                out.put_slice(topic.as_bytes());
                out.put_u8(u8::from(*on));
            }),
            ClientFrame::Publish { topic, payload } => {
                encode(tag::PUBLISH, 32 + payload.len(), |out| {
                    out.put_slice(topic.as_bytes());
                    out.put_slice(payload);
                })
            }
            ClientFrame::PublishTo {
                topic,
                recipient,
                payload,
            } => encode(tag::PUBLISH_TO, 64 + payload.len(), |out| {
                out.put_slice(topic.as_bytes());
                out.put_slice(recipient.as_bytes());
                out.put_slice(payload);
            }),
        }
    }

    /// PUBLISH and PUBLISH_TO, the frames that belong on lane streams.
    pub fn is_lane_frame(&self) -> bool {
        matches!(
            self,
            ClientFrame::Publish { .. } | ClientFrame::PublishTo { .. }
        )
    }

    pub fn decode(tag: u8, mut body: Bytes) -> Result<Self> {
        let frame = match tag {
            tag::FOLLOW => ClientFrame::Follow {
                rooms: take_presences(&mut body)?,
            },
            tag::UNFOLLOW => ClientFrame::Unfollow {
                topics: take_topics(&mut body)?,
            },
            tag::LISTEN => {
                let topic = take_topic(&mut body)?;
                ensure!(body.remaining() >= 1, "truncated listen flag");
                let on = match body.get_u8() {
                    0 => false,
                    1 => true,
                    other => bail!("listen flag {other} is neither 0 nor 1"),
                };
                ClientFrame::Listen { topic, on }
            }
            tag::PUBLISH => {
                let topic = take_topic(&mut body)?;
                return Ok(ClientFrame::Publish {
                    topic,
                    payload: body,
                });
            }
            tag::PUBLISH_TO => {
                let topic = take_topic(&mut body)?;
                let recipient = take_id(&mut body)?;
                return Ok(ClientFrame::PublishTo {
                    topic,
                    recipient,
                    payload: body,
                });
            }
            other => bail!("unknown client frame 0x{other:02x}"),
        };
        ensure!(
            body.is_empty(),
            "trailing bytes in client frame 0x{tag:02x}"
        );
        Ok(frame)
    }
}

impl ServerFrame {
    pub fn encode(&self) -> Bytes {
        match self {
            ServerFrame::Roster { more, rooms } => {
                let rooms: Vec<(Topic, &[Member])> = rooms
                    .iter()
                    .map(|room| {
                        let len = room.members.len().min(usize::from(u16::MAX));
                        (room.topic, &room.members[..len])
                    })
                    .collect();
                encode_roster_chunk(*more, &rooms)
            }
            ServerFrame::Online { id, rooms } => {
                encode(tag::ONLINE, 32 + presences_len(rooms), |out| {
                    out.put_slice(id.as_bytes());
                    put_presences(out, rooms);
                })
            }
            ServerFrame::Offline { id, topics } => {
                encode(tag::OFFLINE, 32 + 32 * topics.len(), |out| {
                    out.put_slice(id.as_bytes());
                    put_topics(out, topics);
                })
            }
            ServerFrame::Deliver { topic, payload } => {
                encode(tag::DELIVER, 32 + payload.len(), |out| {
                    out.put_slice(topic.as_bytes());
                    out.put_slice(payload);
                })
            }
            ServerFrame::Error { topic, reason } => encode(tag::ERROR, 32 + reason.len(), |out| {
                out.put_slice(topic.unwrap_or(Topic::ZERO).as_bytes());
                out.put_slice(reason.as_bytes());
            }),
        }
    }

    pub fn decode(tag: u8, mut body: Bytes) -> Result<Self> {
        let frame = match tag {
            tag::ROSTER => {
                ensure!(body.remaining() >= 1, "truncated roster flags");
                let flags = body.get_u8();
                let mut rooms = Vec::with_capacity(body.remaining() / ROOM_HEAD_LEN);
                while body.has_remaining() {
                    rooms.push(take_room_roster(&mut body)?);
                }
                ServerFrame::Roster {
                    more: flags & ROSTER_MORE != 0,
                    rooms,
                }
            }
            tag::ONLINE => ServerFrame::Online {
                id: take_id(&mut body)?,
                rooms: take_presences(&mut body)?,
            },
            tag::OFFLINE => ServerFrame::Offline {
                id: take_id(&mut body)?,
                topics: take_topics(&mut body)?,
            },
            tag::DELIVER => {
                let topic = take_topic(&mut body)?;
                return Ok(ServerFrame::Deliver {
                    topic,
                    payload: body,
                });
            }
            tag::ERROR => {
                let topic = take_topic(&mut body)?;
                let reason = String::from_utf8_lossy(&body).into_owned();
                return Ok(ServerFrame::Error {
                    topic: (!topic.is_zero()).then_some(topic),
                    reason,
                });
            }
            other => bail!("unknown server frame 0x{other:02x}"),
        };
        ensure!(
            body.is_empty(),
            "trailing bytes in server frame 0x{tag:02x}"
        );
        Ok(frame)
    }
}

/// Body bytes one room takes in FOLLOW and ONLINE: `topic ‖ u32 len ‖ blob`.
pub fn presence_entry_len(room: &RoomPresence) -> usize {
    32 + 4 + room.blob.len()
}

fn presences_len(rooms: &[RoomPresence]) -> usize {
    rooms.iter().map(presence_entry_len).sum()
}

fn put_presences(out: &mut BytesMut, rooms: &[RoomPresence]) {
    for room in rooms {
        out.put_slice(room.topic.as_bytes());
        out.put_u32(room.blob.len() as u32);
        out.put_slice(&room.blob);
    }
}

fn take_presences(body: &mut Bytes) -> Result<Vec<RoomPresence>> {
    let mut rooms = Vec::with_capacity(body.remaining() / 36);
    while body.has_remaining() {
        let topic = take_topic(body)?;
        let blob = take_blob(body)?;
        rooms.push(RoomPresence { topic, blob });
    }
    Ok(rooms)
}

fn put_topics(out: &mut BytesMut, topics: &[Topic]) {
    for topic in topics {
        out.put_slice(topic.as_bytes());
    }
}

fn take_topics(body: &mut Bytes) -> Result<Vec<Topic>> {
    let mut topics = Vec::with_capacity(body.remaining() / 32);
    while body.has_remaining() {
        topics.push(take_topic(body)?);
    }
    Ok(topics)
}

/// Body bytes one member takes in a ROSTER: `id(32) ‖ u32 len ‖ blob`.
pub fn member_entry_len(member: &Member) -> usize {
    32 + 4 + member.blob.len()
}

/// ROSTER body bytes before the first room: the flags.
const ROSTER_HEAD_LEN: usize = 1;
/// ROSTER body bytes before a room's members: `topic ‖ u16 m`.
const ROOM_HEAD_LEN: usize = 32 + 2;

fn take_room_roster(body: &mut Bytes) -> Result<RoomRoster> {
    let topic = take_topic(body)?;
    ensure!(body.remaining() >= 2, "truncated roster member count");
    let count = body.get_u16();
    // Each member takes at least 36 bytes, so a bogus count cannot make us
    // reserve much more than the body.
    let mut members = Vec::with_capacity(usize::from(count).min(body.remaining() / 36));
    for _ in 0..count {
        let id = take_id(body)?;
        let blob = take_blob(body)?;
        members.push(Member { id, blob });
    }
    Ok(RoomRoster { topic, members })
}

/// Encodes whole rooms into ROSTER chunks of at most `max_entries` members
/// and `max_body` body bytes, in order. A room that does not fit is split:
/// MORE is set and it continues as the next chunk's first room. A member
/// larger than `max_body` on its own still goes out, alone in its chunk.
pub fn encode_rosters(rooms: &[RoomRoster], max_entries: usize, max_body: usize) -> Vec<Bytes> {
    let max_entries = max_entries.clamp(1, usize::from(u16::MAX));
    let mut chunks = Vec::new();
    let mut chunk: Vec<(Topic, &[Member])> = Vec::new();
    let (mut entries, mut body) = (0, ROSTER_HEAD_LEN);
    for room in rooms {
        let mut rest = &room.members[..];
        loop {
            // Start the room in this chunk only if its head and first member
            // fit, unless the chunk is empty.
            let first = rest.first().map_or(0, member_entry_len);
            let full = entries >= max_entries && !rest.is_empty();
            if !chunk.is_empty() && (full || body + ROOM_HEAD_LEN + first > max_body) {
                chunks.push(encode_roster_chunk(false, &chunk));
                chunk.clear();
                (entries, body) = (0, ROSTER_HEAD_LEN);
            }
            body += ROOM_HEAD_LEN;
            let mut taken = 0;
            while taken < rest.len() && entries < max_entries {
                let entry = member_entry_len(&rest[taken]);
                if entries > 0 && body + entry > max_body {
                    break;
                }
                body += entry;
                entries += 1;
                taken += 1;
            }
            let (here, later) = rest.split_at(taken);
            chunk.push((room.topic, here));
            rest = later;
            if rest.is_empty() {
                break;
            }
            chunks.push(encode_roster_chunk(true, &chunk));
            chunk.clear();
            (entries, body) = (0, ROSTER_HEAD_LEN);
        }
    }
    if !chunk.is_empty() {
        chunks.push(encode_roster_chunk(false, &chunk));
    }
    chunks
}

/// Wire size of one room's ROSTER on its own, to within a few chunk
/// headers: cheap enough to compute under a lock (for queue accounting).
pub fn roster_wire_len(members: &[Member], max_entries: usize) -> usize {
    let entries: usize = members.iter().map(member_entry_len).sum();
    let chunks = (members.len() / max_entries.max(1)).max(entries / ROSTER_CHUNK_BYTES) + 1;
    entries + chunks * (5 + ROSTER_HEAD_LEN + ROOM_HEAD_LEN)
}

fn encode_roster_chunk(more: bool, rooms: &[(Topic, &[Member])]) -> Bytes {
    let body: usize = ROSTER_HEAD_LEN
        + rooms
            .iter()
            .map(|(_, members)| ROOM_HEAD_LEN + members.iter().map(member_entry_len).sum::<usize>())
            .sum::<usize>();
    encode(tag::ROSTER, body, |out| {
        out.put_u8(if more { ROSTER_MORE } else { 0 });
        for (topic, members) in rooms {
            out.put_slice(topic.as_bytes());
            out.put_u16(members.len() as u16);
            for member in *members {
                out.put_slice(member.id.as_bytes());
                out.put_u32(member.blob.len() as u32);
                out.put_slice(&member.blob);
            }
        }
    })
}

/// Builds an SFU datagram: `topic ‖ payload`.
pub fn datagram(topic: &Topic, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(32 + payload.len());
    out.put_slice(topic.as_bytes());
    out.put_slice(payload);
    out.freeze()
}

/// Splits an SFU datagram into its topic and payload.
pub fn split_datagram(mut datagram: Bytes) -> Option<(Topic, Bytes)> {
    let topic = take_topic(&mut datagram).ok()?;
    Some((topic, datagram))
}

/// The 5-byte frame header (`length ‖ tag`) for a body of `body_len` bytes,
/// for callers that send a body they already hold without copying it.
pub fn frame_header(tag: u8, body_len: usize) -> Bytes {
    let mut out = BytesMut::with_capacity(5);
    out.put_u32(1 + body_len as u32);
    out.put_u8(tag);
    out.freeze()
}

/// Encodes one frame into a single allocation.
fn encode(tag: u8, body_len: usize, body: impl FnOnce(&mut BytesMut)) -> Bytes {
    let mut out = BytesMut::with_capacity(5 + body_len);
    out.put_u32(1 + body_len as u32);
    out.put_u8(tag);
    body(&mut out);
    debug_assert_eq!(out.len(), 5 + body_len);
    out.freeze()
}

fn take_topic(body: &mut Bytes) -> Result<Topic> {
    ensure!(body.remaining() >= 32, "truncated topic");
    Ok(Topic(body.split_to(32)[..].try_into().expect("32 bytes")))
}

/// `u32 len ‖ blob`.
fn take_blob(body: &mut Bytes) -> Result<Bytes> {
    ensure!(body.remaining() >= 4, "truncated blob length");
    let len = body.get_u32() as usize;
    ensure!(body.remaining() >= len, "truncated blob");
    Ok(body.split_to(len))
}

fn take_id(body: &mut Bytes) -> Result<EndpointId> {
    ensure!(body.remaining() >= 32, "truncated endpoint id");
    let bytes: [u8; 32] = body.split_to(32)[..].try_into().expect("32 bytes");
    EndpointId::from_bytes(&bytes).context("invalid endpoint id")
}

/// A length prefix of 0 or above [`MAX_FRAME_LEN`]: the stream cannot be
/// resynchronised, so the connection must close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLengthError(pub usize);

impl fmt::Display for FrameLengthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "frame length {} out of range", self.0)
    }
}

impl std::error::Error for FrameLengthError {}

/// Bytes read per step while filling a frame body, so a peer has to send
/// data before we allocate memory for it.
const READ_STEP: usize = 64 * 1024;

/// Reads one raw frame. Returns `Ok(None)` when the stream ends cleanly on a
/// frame boundary. Every error is fatal for the stream; a bad length prefix
/// is a [`FrameLengthError`]. The tag and body are not validated: decode
/// them with [`ClientFrame::decode`] / [`ServerFrame::decode`] and skip the
/// frame if that fails.
pub async fn read_frame<R: AsyncRead + Unpin>(recv: &mut R) -> Result<Option<(u8, Bytes)>> {
    read_frame_up_to(recv, MAX_FRAME_LEN).await
}

/// [`read_frame`] with a smaller length cap, for streams whose frames are
/// all small.
pub async fn read_frame_up_to<R: AsyncRead + Unpin>(
    recv: &mut R,
    max_len: usize,
) -> Result<Option<(u8, Bytes)>> {
    let mut len = [0u8; 4];
    match recv.read_exact(&mut len).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if !(1..=max_len).contains(&len) {
        return Err(FrameLengthError(len).into());
    }
    // Grow the buffer as bytes arrive instead of trusting the declared
    // length up front: double it (never past `len`) each time it fills, so
    // the final buffer is exactly the frame, which DELIVER shares as is.
    let mut buf: Vec<u8> = Vec::with_capacity(len.min(READ_STEP));
    while buf.len() < len {
        if buf.len() == buf.capacity() {
            let target = (buf.capacity() * 2).max(READ_STEP).min(len);
            buf.reserve_exact(target - buf.len());
        }
        let room = (len - buf.len()).min(buf.capacity() - buf.len());
        let read = (&mut *recv)
            .take(room as u64)
            .read_buf(&mut buf)
            .await
            .context("reading frame body")?;
        ensure!(read > 0, "truncated frame");
    }
    let mut buf = Bytes::from(buf);
    let tag = buf.get_u8();
    Ok(Some((tag, buf)))
}

/// Reads a lane stream's first byte. `Ok(None)` if the stream ends before
/// it. The byte is not validated: see [`Lane::from_byte`].
pub async fn read_lane_byte<R: AsyncRead + Unpin>(recv: &mut R) -> Result<Option<u8>> {
    let mut byte = [0u8; 1];
    match recv.read_exact(&mut byte).await {
        Ok(_) => Ok(Some(byte[0])),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(err) => Err(err.into()),
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(send: &mut W, frame: &Bytes) -> Result<()> {
    send.write_all(frame).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    async fn roundtrip_server(frame: ServerFrame) -> ServerFrame {
        let bytes = frame.encode();
        let (tag, body) = read_frame(&mut &bytes[..]).await.unwrap().unwrap();
        ServerFrame::decode(tag, body).unwrap()
    }

    async fn roundtrip_client(frame: ClientFrame) -> ClientFrame {
        let bytes = frame.encode();
        let (tag, body) = read_frame(&mut &bytes[..]).await.unwrap().unwrap();
        ClientFrame::decode(tag, body).unwrap()
    }

    #[tokio::test]
    async fn frames_roundtrip() {
        let topic = Topic([7; 32]);
        for frame in [
            ClientFrame::Follow {
                rooms: vec![presence(topic, b"sealed"), presence(Topic([8; 32]), b"")],
            },
            ClientFrame::Follow { rooms: vec![] },
            ClientFrame::Unfollow {
                topics: vec![topic, Topic([8; 32])],
            },
            ClientFrame::Listen { topic, on: true },
            ClientFrame::Listen { topic, on: false },
            ClientFrame::Publish {
                topic,
                payload: Bytes::from_static(b"payload"),
            },
            ClientFrame::PublishTo {
                topic,
                recipient: id(5),
                payload: Bytes::from_static(b"directed"),
            },
            ClientFrame::PublishTo {
                topic,
                recipient: id(6),
                payload: Bytes::new(),
            },
        ] {
            assert_eq!(roundtrip_client(frame.clone()).await, frame);
        }
        for frame in [
            ServerFrame::Roster {
                more: true,
                rooms: vec![
                    RoomRoster {
                        topic,
                        members: vec![
                            Member {
                                id: id(1),
                                blob: Bytes::from_static(b"a"),
                            },
                            Member {
                                id: id(2),
                                blob: Bytes::new(),
                            },
                        ],
                    },
                    RoomRoster {
                        topic: Topic([8; 32]),
                        members: vec![],
                    },
                ],
            },
            ServerFrame::Roster {
                more: false,
                rooms: vec![],
            },
            ServerFrame::Online {
                id: id(3),
                rooms: vec![presence(topic, b"x"), presence(Topic([8; 32]), b"")],
            },
            ServerFrame::Offline {
                id: id(3),
                topics: vec![topic, Topic([8; 32])],
            },
            ServerFrame::Deliver {
                topic,
                payload: Bytes::from_static(b"y"),
            },
            ServerFrame::Error {
                topic: Some(topic),
                reason: "nope".into(),
            },
            ServerFrame::Error {
                topic: None,
                reason: "general".into(),
            },
        ] {
            assert_eq!(roundtrip_server(frame.clone()).await, frame);
        }
    }

    fn presence(topic: Topic, blob: &'static [u8]) -> RoomPresence {
        RoomPresence {
            topic,
            blob: Bytes::from_static(blob),
        }
    }

    /// `length ‖ tag ‖ body`, spelled out.
    fn wire(tag: u8, body: &[&[u8]]) -> Vec<u8> {
        let body = body.concat();
        let length = (1 + body.len() as u32).to_be_bytes();
        [&length[..], &[tag], &body].concat()
    }

    /// Every session frame byte for byte: clients are written from these.
    #[test]
    fn session_frame_layouts() {
        let (a, b) = (Topic([0xAA; 32]), Topic([0xBB; 32]));
        let (one, two) = (id(1), id(2));
        let (ta, tb) = (&a.0[..], &b.0[..]);

        let follow = ClientFrame::Follow {
            rooms: vec![presence(a, b"hi"), presence(b, b"")],
        };
        assert_eq!(
            follow.encode(),
            wire(0x21, &[ta, &[0, 0, 0, 2], b"hi", tb, &[0, 0, 0, 0]])
        );
        assert_eq!(&follow.encode()[..5], &[0, 0, 0, 75, 0x21]);
        let unfollow = ClientFrame::Unfollow { topics: vec![a, b] };
        assert_eq!(unfollow.encode(), wire(0x22, &[ta, tb]));
        for on in [false, true] {
            let listen = ClientFrame::Listen { topic: a, on };
            assert_eq!(listen.encode(), wire(0x23, &[ta, &[u8::from(on)]]));
        }

        let roster = ServerFrame::Roster {
            more: true,
            rooms: vec![
                RoomRoster {
                    topic: a,
                    members: vec![],
                },
                RoomRoster {
                    topic: b,
                    members: vec![
                        Member {
                            id: one,
                            blob: Bytes::from_static(b"p"),
                        },
                        Member {
                            id: two,
                            blob: Bytes::new(),
                        },
                    ],
                },
            ],
        };
        assert_eq!(
            roster.encode(),
            wire(
                0x31,
                &[
                    &[ROSTER_MORE],
                    ta,
                    &[0, 0],
                    tb,
                    &[0, 2],
                    one.as_bytes(),
                    &[0, 0, 0, 1],
                    b"p",
                    two.as_bytes(),
                    &[0, 0, 0, 0],
                ]
            )
        );
        let online = ServerFrame::Online {
            id: one,
            rooms: vec![presence(a, b"p"), presence(b, b"")],
        };
        assert_eq!(
            online.encode(),
            wire(
                0x32,
                &[one.as_bytes(), ta, &[0, 0, 0, 1], b"p", tb, &[0, 0, 0, 0]]
            )
        );
        let offline = ServerFrame::Offline {
            id: one,
            topics: vec![a, b],
        };
        assert_eq!(offline.encode(), wire(0x33, &[one.as_bytes(), ta, tb]));
        let error = ServerFrame::Error {
            topic: None,
            reason: "x".into(),
        };
        assert_eq!(error.encode(), wire(0x3F, &[&[0; 32], b"x"]));

        // Reserved flag bits are ignored.
        assert_eq!(
            ServerFrame::decode(tag::ROSTER, Bytes::from_static(&[0xFE])).unwrap(),
            ServerFrame::Roster {
                more: false,
                rooms: vec![]
            }
        );
    }

    fn members(count: usize, blob_len: usize) -> Vec<Member> {
        (0..count)
            .map(|i| Member {
                id: iroh::SecretKey::from_bytes(&[(i % 251) as u8 + 1; 32]).public(),
                blob: Bytes::from(vec![(i % 256) as u8; blob_len]),
            })
            .collect()
    }

    fn room(seed: u8, members: Vec<Member>) -> RoomRoster {
        RoomRoster {
            topic: Topic([seed; 32]),
            members,
        }
    }

    /// Decodes chunks and checks each one's size and that every room arrives
    /// whole and in order, split only where MORE says so. Returns the number
    /// of members per chunk.
    fn assert_chunked(
        chunks: &[Bytes],
        expected: &[RoomRoster],
        (max_entries, max_body): (usize, usize),
    ) -> Vec<usize> {
        let mut whole: Vec<RoomRoster> = Vec::new();
        let mut continues = false;
        let mut sizes = Vec::new();
        for chunk in chunks {
            let mut chunk = chunk.clone();
            assert_eq!(chunk.get_u32() as usize, chunk.len());
            let tag = chunk.get_u8();
            let body = chunk.len();
            let ServerFrame::Roster { more, rooms } = ServerFrame::decode(tag, chunk).unwrap()
            else {
                panic!("not a roster");
            };
            let entries: usize = rooms.iter().map(|room| room.members.len()).sum();
            assert!(entries <= max_entries);
            assert!(body <= max_body || entries == 1, "{body} body bytes");
            sizes.push(entries);
            for (i, room) in rooms.into_iter().enumerate() {
                if i == 0 && continues {
                    let started = whole.last_mut().unwrap();
                    assert_eq!(started.topic, room.topic);
                    started.members.extend(room.members);
                } else {
                    whole.push(room);
                }
            }
            continues = more;
        }
        assert!(!continues, "the last chunk has MORE");
        assert_eq!(whole, expected);
        sizes
    }

    const CUTS: (usize, usize) = (ROSTER_CHUNK_ENTRIES, ROSTER_CHUNK_BYTES);

    #[test]
    fn rosters_are_chunked_by_members() {
        let rooms = [room(1, members(600, 16))];
        let chunks = encode_rosters(&rooms, CUTS.0, CUTS.1);
        assert_eq!(assert_chunked(&chunks, &rooms, CUTS), [256, 256, 88]);
        assert_estimate(&chunks, &rooms[0].members);
    }

    fn assert_estimate(chunks: &[Bytes], members: &[Member]) {
        let actual = chunks.iter().map(Bytes::len).sum::<usize>();
        let estimate = roster_wire_len(members, ROSTER_CHUNK_ENTRIES);
        assert!(
            actual.abs_diff(estimate) <= 2 * (5 + ROSTER_HEAD_LEN + ROOM_HEAD_LEN),
            "{actual} vs {estimate}"
        );
    }

    #[test]
    fn rosters_are_chunked_by_bytes() {
        // 1024 members with maximal blobs: ~1 MiB, far above one chunk.
        let rooms = [room(2, members(MAX_MEMBERS_PER_TOPIC, MAX_PRESENCE_LEN))];
        let chunks = encode_rosters(&rooms, CUTS.0, CUTS.1);
        let sizes = assert_chunked(&chunks, &rooms, CUTS);
        assert!(sizes.len() >= 5, "{} chunks", sizes.len());
        assert!(sizes.iter().all(|entries| *entries < ROSTER_CHUNK_ENTRIES));
        assert_estimate(&chunks, &rooms[0].members);
        // A member larger than the cut still goes out, alone.
        let rooms = [room(3, members(3, 2048))];
        let chunks = encode_rosters(&rooms, 256, 1024);
        assert_eq!(assert_chunked(&chunks, &rooms, (256, 1024)), [1, 1, 1]);
    }

    /// Rooms share chunks; one that does not fit is split or starts the
    /// next chunk, and empty rooms are still listed.
    #[test]
    fn many_rooms_share_chunks() {
        let small: Vec<RoomRoster> = (1..=30).map(|i| room(i, members(3, 112))).collect();
        let chunks = encode_rosters(&small, CUTS.0, CUTS.1);
        assert_eq!(assert_chunked(&chunks, &small, CUTS), [90]);

        let mixed = [
            room(1, vec![]),
            room(2, members(3, 8)),
            room(3, members(5, 8)),
            room(4, vec![]),
            room(5, members(1, 8)),
            room(6, vec![]),
        ];
        let chunks = encode_rosters(&mixed, 4, CUTS.1);
        assert_eq!(assert_chunked(&chunks, &mixed, (4, CUTS.1)), [4, 4, 1]);
        for max_body in (100..1200).step_by(7) {
            for max_entries in 1..8 {
                let chunks = encode_rosters(&mixed, max_entries, max_body);
                assert_chunked(&chunks, &mixed, (max_entries, max_body));
            }
        }

        // The most rooms one connection follows, all empty, take one chunk.
        let empty: Vec<RoomRoster> = (0..MAX_TOPICS_PER_CONNECTION)
            .map(|i| room(i as u8, vec![]))
            .collect();
        assert_eq!(encode_rosters(&empty, CUTS.0, CUTS.1).len(), 1);
        assert!(encode_rosters(&[], CUTS.0, CUTS.1).is_empty());
    }

    #[tokio::test]
    async fn framing_errors() {
        assert!(read_frame(&mut &b""[..]).await.unwrap().is_none());
        let zero = read_frame(&mut &[0u8, 0, 0, 0][..]).await.unwrap_err();
        assert_eq!(zero.downcast_ref(), Some(&FrameLengthError(0)));
        let huge = ((MAX_FRAME_LEN + 1) as u32).to_be_bytes();
        let huge = read_frame(&mut &huge[..]).await.unwrap_err();
        assert_eq!(
            huge.downcast_ref(),
            Some(&FrameLengthError(MAX_FRAME_LEN + 1))
        );
        // A declared length the peer never sends is a truncation, not an
        // allocation of MAX_FRAME_LEN.
        let mut short = (MAX_FRAME_LEN as u32).to_be_bytes().to_vec();
        short.extend_from_slice(&[tag::PUBLISH, 1, 2, 3]);
        let err = read_frame(&mut &short[..]).await.unwrap_err();
        assert!(err.downcast_ref::<FrameLengthError>().is_none());
        // A large frame arriving in pieces is reassembled.
        let payload = Bytes::from(vec![9u8; 300_000]);
        let frame = ClientFrame::Publish {
            topic: Topic([4; 32]),
            payload: payload.clone(),
        }
        .encode();
        let (tag, body) = read_frame(&mut &frame[..]).await.unwrap().unwrap();
        assert_eq!(
            ClientFrame::decode(tag, body).unwrap(),
            ClientFrame::Publish {
                topic: Topic([4; 32]),
                payload
            }
        );

        // PUBLISH_TO needs a whole recipient id after the topic.
        assert!(ClientFrame::decode(tag::PUBLISH_TO, Bytes::from_static(&[1; 63])).is_err());
        // A body that ends inside an entry is malformed as a whole.
        let follow = ClientFrame::Follow {
            rooms: vec![
                presence(Topic([1; 32]), b"ok"),
                presence(Topic([2; 32]), b"cut"),
            ],
        }
        .encode()
        .slice(5..);
        for cut in [1, 3, 4, 20, 38] {
            let body = follow.slice(..follow.len() - cut);
            assert!(ClientFrame::decode(tag::FOLLOW, body).is_err(), "cut {cut}");
        }
        for len in [1, 31, 33, 63] {
            let body = Bytes::from(vec![1; len]);
            assert!(ClientFrame::decode(tag::UNFOLLOW, body).is_err());
        }
        // LISTEN takes exactly one flag, 0 or 1.
        for tail in [&[][..], &[2], &[1, 0]] {
            let body = Bytes::from([&[1; 32][..], tail].concat());
            assert!(ClientFrame::decode(tag::LISTEN, body).is_err());
        }
        // ROSTER needs its flags, ONLINE and OFFLINE a valid id.
        assert!(ServerFrame::decode(tag::ROSTER, Bytes::new()).is_err());
        assert!(ServerFrame::decode(tag::ONLINE, Bytes::from_static(&[1; 31])).is_err());
        assert!(ServerFrame::decode(tag::OFFLINE, Bytes::new()).is_err());
        // The tag PRESENCE had in sfu/2 is unknown now.
        assert!(ServerFrame::decode(0x34, Bytes::from_static(&[1; 64])).is_err());
        assert!(ServerFrame::decode(0x99, Bytes::new()).is_err());
        assert!(ServerFrame::decode(tag::ERROR, Bytes::from_static(b"short")).is_err());
    }

    #[test]
    fn publish_to_layout_and_lanes() {
        let topic = Topic([0xAB; 32]);
        let recipient = id(7);
        let encoded = ClientFrame::PublishTo {
            topic,
            recipient,
            payload: Bytes::from_static(b"hi"),
        }
        .encode();
        assert_eq!(&encoded[..5], &[0, 0, 0, 67, tag::PUBLISH_TO]);
        assert_eq!(&encoded[5..37], &[0xAB; 32]);
        assert_eq!(&encoded[37..69], recipient.as_bytes());
        assert_eq!(&encoded[69..], b"hi");

        for lane in Lane::ALL {
            assert_eq!(Lane::from_byte(lane.byte()), Some(lane));
            assert_eq!(&lane.prefix()[..], &[lane.byte()]);
            assert_eq!(Lane::ALL[lane.index()], lane);
        }
        assert_eq!(
            Lane::ALL.map(Lane::byte),
            [0x01, 0x02, 0x03],
            "lane bytes are wire format"
        );
        for byte in [0x00, 0x04, 0x21, 0xFF] {
            assert_eq!(Lane::from_byte(byte), None);
        }
        const {
            assert!(
                priority::CONTROL > priority::INTERACTIVE && priority::INTERACTIVE > priority::BULK
            )
        };
    }

    #[tokio::test]
    async fn lane_byte_reads() {
        assert_eq!(read_lane_byte(&mut &[0x03, 9][..]).await.unwrap(), Some(3));
        assert_eq!(read_lane_byte(&mut &b""[..]).await.unwrap(), None);
    }

    #[test]
    fn topics_and_datagrams() {
        let topic = Topic([0xAB; 32]);
        assert_eq!(&frame_header(tag::DELIVER, 32)[..], &[0, 0, 0, 33, 0x35]);

        let dg = datagram(&topic, b"voice");
        let (back, payload) = split_datagram(dg).unwrap();
        assert_eq!(back, topic);
        assert_eq!(&payload[..], b"voice");
        assert!(split_datagram(Bytes::from_static(&[0; 31])).is_none());
        assert_eq!(Topic::from_hex(&topic.to_string()).unwrap(), topic);
        assert!(Topic::ZERO.is_zero() && !topic.is_zero());
    }
}
