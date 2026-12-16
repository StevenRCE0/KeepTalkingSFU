//! Protocol rules against an in-process `Sfu`: merged and chunked frames,
//! room and topic caps, replaced presences, size limits, framing errors, room
//! cleanup, and who gets datagrams.

mod common;

use std::{collections::HashMap, sync::atomic::Ordering, time::Duration};

use bytes::Bytes;
use common::*;
use iroh::EndpointId;
use keeptalking_sfu::{
    client::Inbox,
    proto::{
        ClientFrame, Lane, MAX_FRAME_LEN, MAX_PRESENCE_LEN, MAX_PUBLISH_LEN, Member, ServerFrame,
        Topic, close, tag,
    },
    server::Limits,
};

/// Following a room again with the same presence changes nothing: no roster
/// and no ONLINE.
#[tokio::test]
async fn following_again_is_a_noop() {
    let h = Harness::start().await;
    let topic = random_topic();
    let (ea, eb, ec) = (
        h.endpoint(false).await,
        h.endpoint(false).await,
        h.endpoint(false).await,
    );
    let (a, mut ra) = h.direct_client(&ea).await;
    let (b, mut rb) = h.direct_client(&eb).await;
    a.follow([(topic, Bytes::new())]).await.unwrap();
    assert_eq!(next(&mut ra).await, roster(topic, vec![]));
    b.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut rb).await;
    assert_eq!(next(&mut ra).await, online(eb.id(), topic, Bytes::new()));
    a.follow([(topic, Bytes::from_static(b"blob-a"))])
        .await
        .unwrap();
    next(&mut rb).await; // presence

    for _ in 0..3 {
        a.follow([(topic, Bytes::from_static(b"blob-a"))])
            .await
            .unwrap();
    }
    assert_quiet(&mut ra).await;
    assert_quiet(&mut rb).await;
    assert_eq!(h.sfu.members(topic).len(), 2);

    let (c, mut rc) = h.direct_client(&ec).await;
    c.follow([(topic, Bytes::new())]).await.unwrap();
    let members = roster_members(next(&mut rc).await);
    assert_eq!(
        sorted(members),
        sorted(vec![
            Member {
                id: ea.id(),
                blob: Bytes::from_static(b"blob-a")
            },
            Member {
                id: eb.id(),
                blob: Bytes::new()
            },
        ])
    );
}

/// A full room refuses new members (but not a reconnect of an existing
/// one) and admits them again once someone leaves.
#[tokio::test]
async fn full_room_refuses_new_followers() {
    let h = Harness::with_limits(Limits {
        max_members_per_topic: 2,
        ..Limits::default()
    })
    .await;
    let topic = random_topic();
    let (ea, eb, ec) = (
        h.endpoint(false).await,
        h.endpoint(false).await,
        h.endpoint(false).await,
    );
    let (a, mut ra) = h.direct_client(&ea).await;
    let (b, mut rb) = h.direct_client(&eb).await;
    let (c, mut rc) = h.direct_client(&ec).await;
    a.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut ra).await;
    b.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut rb).await;
    next(&mut ra).await; // joined b

    c.follow([(topic, Bytes::new())]).await.unwrap();
    assert_eq!(next(&mut rc).await, error(topic, "room full"));
    assert_quiet(&mut ra).await;
    assert_quiet(&mut rb).await;
    assert_eq!(h.sfu.members(topic).len(), 2);
    // Refused means not followed.
    c.publish(Lane::Interactive, topic, Bytes::from_static(b"x"))
        .await
        .unwrap();
    assert_eq!(next(&mut rc).await, error(topic, "not subscribed"));

    // The same endpoint reconnecting takes its own slot over.
    let (a2, mut ra2) = h.direct_client(&ea).await;
    a2.follow([(topic, Bytes::new())]).await.unwrap();
    assert!(matches!(next(&mut ra2).await, ServerFrame::Roster { .. }));

    b.unfollow([topic]).await.unwrap();
    assert_eq!(next(&mut ra2).await, offline(eb.id(), topic));
    c.follow([(topic, Bytes::new())]).await.unwrap();
    assert!(matches!(next(&mut rc).await, ServerFrame::Roster { .. }));
    assert_eq!(next(&mut ra2).await, online(ec.id(), topic, Bytes::new()));
}

/// One connection holds at most `max_topics_per_connection` topics.
#[tokio::test]
async fn topic_cap_refuses_new_rooms() {
    let h = Harness::with_limits(Limits {
        max_topics_per_connection: 3,
        ..Limits::default()
    })
    .await;
    let ea = h.endpoint(false).await;
    let (a, mut ra) = h.direct_client(&ea).await;
    let topics: Vec<Topic> = (0..4).map(|_| random_topic()).collect();
    for topic in &topics[..3] {
        a.follow([(*topic, Bytes::new())]).await.unwrap();
        assert_eq!(next(&mut ra).await, roster(*topic, vec![]));
    }
    a.follow([(topics[3], Bytes::new())]).await.unwrap();
    assert_eq!(next(&mut ra).await, error(topics[3], "too many topics"));
    assert!(h.sfu.members(topics[3]).is_empty());

    a.unfollow([topics[0]]).await.unwrap();
    a.follow([(topics[3], Bytes::new())]).await.unwrap();
    assert_eq!(next(&mut ra).await, roster(topics[3], vec![]));
}

/// Oversized presences and publishes are refused with an ERROR naming the
/// topic and reach nobody; the reserved all-zero topic cannot be
/// followed.
#[tokio::test]
async fn oversized_frames_are_refused() {
    let h = Harness::start().await;
    let topic = random_topic();
    let (ea, eb) = (h.endpoint(false).await, h.endpoint(false).await);
    let (a, mut ra) = h.direct_client(&ea).await;
    let (b, mut rb) = h.direct_client(&eb).await;
    a.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut ra).await;
    b.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut rb).await;
    next(&mut ra).await; // joined b

    a.follow([(topic, bytes(MAX_PRESENCE_LEN + 1))])
        .await
        .unwrap();
    assert_eq!(next(&mut ra).await, error(topic, "announce too large"));
    assert_quiet(&mut rb).await;
    a.follow([(topic, bytes(MAX_PRESENCE_LEN))]).await.unwrap();
    assert_eq!(
        next(&mut rb).await,
        online(ea.id(), topic, bytes(MAX_PRESENCE_LEN))
    );

    for lane in Lane::ALL {
        a.publish(lane, topic, bytes(MAX_PUBLISH_LEN + 1))
            .await
            .unwrap();
        assert_eq!(next(&mut ra).await, error(topic, "publish too large"));
        assert_quiet(&mut rb).await;
        a.publish(lane, topic, bytes(MAX_PUBLISH_LEN))
            .await
            .unwrap();
        assert_eq!(
            delivery(&mut rb).await,
            deliver(lane, topic, bytes(MAX_PUBLISH_LEN))
        );
    }

    a.follow([(Topic::ZERO, Bytes::new())]).await.unwrap();
    assert_eq!(
        next(&mut ra).await,
        ServerFrame::Error {
            topic: None,
            reason: "reserved topic".into()
        }
    );
    assert!(h.sfu.members(Topic::ZERO).is_empty());
}

/// Frames with a valid length but an unknown tag or a malformed body are
/// skipped and answered with a general ERROR; the connection carries on.
/// A bad length prefix closes the connection.
#[tokio::test]
async fn malformed_frames_are_skipped() {
    let h = Harness::start().await;
    let (topic, later) = (random_topic(), random_topic());
    let endpoint = h.endpoint(false).await;
    let mut raw = h.raw(&endpoint).await;
    raw.send(follow(topic, Bytes::new())).await;
    assert_eq!(raw.next().await, roster(topic, vec![]));

    let malformed: [&[u8]; 3] = [
        // Unknown tag.
        &[0, 0, 0, 4, 0x7E, 1, 2, 3],
        // FOLLOW that ends inside its topic.
        &[&[0, 0, 0, 32, tag::FOLLOW][..], &[1; 31]].concat(),
        // PUBLISH too short to hold a topic.
        &[0, 0, 0, 3, tag::PUBLISH, 9, 9],
    ];
    for frame in malformed {
        raw.send_bytes(frame).await;
        let ServerFrame::Error {
            topic: None,
            reason,
        } = raw.next().await
        else {
            panic!("expected a general error");
        };
        assert!(reason.starts_with("malformed frame"), "{reason}");
    }
    raw.send(follow(later, Bytes::new())).await;
    assert_eq!(raw.next().await, roster(later, vec![]));
    assert_eq!(h.sfu.stats().malformed.load(Ordering::Relaxed), 3);
    assert_eq!(h.sfu.members(topic), vec![endpoint.id()]);

    let mut zero = h.raw(&endpoint).await;
    zero.send_bytes(&[0, 0, 0, 0]).await;
    assert_eq!(zero.closed().await.0, u64::from(close::PROTOCOL));

    let mut huge = h.raw(&endpoint).await;
    huge.send_bytes(&((MAX_FRAME_LEN + 1) as u32).to_be_bytes())
        .await;
    assert_eq!(huge.closed().await.0, u64::from(close::PROTOCOL));
}

/// A large room is split across ROSTER chunks with MORE on all but the last;
/// the reference client hands it out whole.
#[tokio::test]
async fn rosters_are_chunked() {
    let h = Harness::with_limits(Limits {
        roster_chunk_entries: 2,
        ..Limits::default()
    })
    .await;
    let topic = random_topic();

    // Five members follow, then each replaces its empty presence.
    let mut endpoints = Vec::new();
    let mut clients = Vec::new();
    for _ in 0..5 {
        let endpoint = h.endpoint(false).await;
        let (client, mut rx) = h.direct_client(&endpoint).await;
        client.follow([(topic, Bytes::new())]).await.unwrap();
        assert!(matches!(next(&mut rx).await, ServerFrame::Roster { .. }));
        endpoints.push(endpoint);
        clients.push((client, rx));
    }
    let expected: Vec<Member> = endpoints
        .iter()
        .enumerate()
        .map(|(i, e)| Member {
            id: e.id(),
            blob: Bytes::from(vec![b'm', i as u8]),
        })
        .collect();
    for ((client, _), member) in clients.iter().zip(&expected) {
        client.follow([(topic, member.blob.clone())]).await.unwrap();
    }
    // Every presence has landed once member 0 sees the others' presence
    // and member 1 sees member 0's.
    wait_for_blobs(&mut clients[0].1, &expected[1..]).await;
    wait_for_blobs(&mut clients[1].1, &expected[..1]).await;

    let watcher = h.endpoint(false).await;
    let mut raw = h.raw(&watcher).await;
    raw.send(follow(topic, Bytes::new())).await;
    let (mut shape, mut union) = (Vec::new(), Vec::new());
    loop {
        let frame = raw.next().await;
        let more = matches!(frame, ServerFrame::Roster { more: true, .. });
        let members = roster_members(frame);
        shape.push((more, members.len()));
        union.extend(members);
        if !more {
            break;
        }
    }
    assert_eq!(shape, vec![(true, 2), (true, 2), (false, 1)]);
    assert_eq!(sorted(union), sorted(expected.clone()));

    // The reference client hands out the union in one roster.
    let late = h.endpoint(false).await;
    let (client, mut rx) = h.direct_client(&late).await;
    client.follow([(topic, Bytes::new())]).await.unwrap();
    let members = roster_members(next(&mut rx).await);
    let mut want = expected.clone();
    want.push(Member {
        id: watcher.id(),
        blob: Bytes::new(),
    });
    assert_eq!(sorted(members), sorted(want));
    assert_eq!(client.skipped_frames(), 0);
}

/// Reads frames until every member in `want` has been seen with its blob,
/// in a roster or an ONLINE.
async fn wait_for_blobs(rx: &mut Inbox, want: &[Member]) {
    let mut missing: Vec<(EndpointId, Bytes)> =
        want.iter().map(|m| (m.id, m.blob.clone())).collect();
    while !missing.is_empty() {
        let seen: Vec<(EndpointId, Bytes)> = match next(rx).await {
            ServerFrame::Roster { rooms, .. } => rooms
                .into_iter()
                .flat_map(|room| room.members)
                .map(|m| (m.id, m.blob))
                .collect(),
            ServerFrame::Online { id, rooms } => {
                rooms.into_iter().map(|room| (id, room.blob)).collect()
            }
            _ => continue,
        };
        missing.retain(|entry| !seen.contains(entry));
    }
}

/// Rooms disappear once their last member leaves, whether by UNFOLLOW or by
/// disconnecting.
#[tokio::test]
async fn empty_rooms_are_removed() {
    let h = Harness::start().await;
    let (topic, other) = (random_topic(), random_topic());
    let (ea, eb) = (h.endpoint(false).await, h.endpoint(false).await);
    let (a, mut ra) = h.direct_client(&ea).await;
    let (b, mut rb) = h.direct_client(&eb).await;
    for topic in [topic, other] {
        a.follow([(topic, Bytes::new())]).await.unwrap();
        assert_eq!(next(&mut ra).await, roster(topic, vec![]));
    }
    b.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut rb).await;
    assert_eq!(h.sfu.occupancy(), (2, 3));

    a.unfollow([topic]).await.unwrap();
    eventually("a to leave", || h.sfu.occupancy() == (2, 2)).await;
    b.close();
    eventually("b's room to go", || h.sfu.occupancy() == (1, 1)).await;
    a.unfollow([other]).await.unwrap();
    eventually("every room to go", || h.sfu.occupancy() == (0, 0)).await;
    assert!(h.sfu.members(topic).is_empty());
}

/// Datagrams for a topic the sender does not follow are dropped.
#[tokio::test]
async fn datagrams_from_outside_the_room_are_dropped() {
    let h = Harness::start().await;
    let topic = random_topic();
    let (ea, eb, eo) = (
        h.endpoint(false).await,
        h.endpoint(false).await,
        h.endpoint(false).await,
    );
    let (a, mut ra) = h.direct_client(&ea).await;
    let (b, mut rb) = h.direct_client(&eb).await;
    let (outsider, mut ro) = h.direct_client(&eo).await;
    a.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut ra).await;
    b.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut rb).await;
    // The outsider is connected and in another room, just not this one.
    outsider
        .follow([(random_topic(), Bytes::new())])
        .await
        .unwrap();
    next(&mut ro).await;

    b.listen(topic, true).await.unwrap();
    applied(&b, &mut rb).await;

    for _ in 0..20 {
        outsider.send_datagram(&topic, b"intruder").unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let leaked = tokio::time::timeout(Duration::from_millis(500), b.read_datagram()).await;
    assert!(
        leaked.is_err(),
        "outsider datagram was forwarded: {leaked:?}"
    );

    // A member's datagrams still go through.
    let got = tokio::time::timeout(WAIT, async {
        loop {
            a.send_datagram(&topic, b"member").unwrap();
            if let Ok(Ok((t, payload))) =
                tokio::time::timeout(Duration::from_millis(50), b.read_datagram()).await
            {
                return (t, payload);
            }
        }
    })
    .await
    .expect("member datagram not forwarded");
    assert_eq!(got, (topic, Bytes::from_static(b"member")));
}

/// `count` rooms with one presence each.
fn many(count: usize, blob: &'static [u8]) -> Vec<(Topic, Bytes)> {
    (0..count)
        .map(|_| (random_topic(), Bytes::from_static(blob)))
        .collect()
}

fn follow_all(rooms: &[(Topic, Bytes)]) -> ClientFrame {
    ClientFrame::Follow {
        rooms: rooms
            .iter()
            .map(|(topic, blob)| presence(*topic, blob.clone()))
            .collect(),
    }
}

fn sorted_topics(topics: impl IntoIterator<Item = Topic>) -> Vec<Topic> {
    let mut topics: Vec<Topic> = topics.into_iter().collect();
    topics.sort();
    topics
}

/// Thirty rooms in one FOLLOW come back as one ROSTER, and reach a device
/// that shares them as one ONLINE. Its connection ending is one OFFLINE.
/// Multi-threaded, so the writers run while the frames are being applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thirty_rooms_take_one_frame_each_way() {
    let h = Harness::start().await;
    let (ea, eb) = (h.endpoint(false).await, h.endpoint(false).await);
    let (mut watcher, rooms) = (h.raw(&ea).await, many(30, b"b-here"));
    let topics: Vec<Topic> = rooms.iter().map(|(topic, _)| *topic).collect();
    for round in 0..20 {
        if round == 0 {
            let mine: Vec<_> = topics
                .iter()
                .map(|topic| (*topic, Bytes::from_static(b"a-here")))
                .collect();
            watcher.send(follow_all(&mine)).await;
            let ServerFrame::Roster { more, rooms } = watcher.next().await else {
                panic!("expected a roster");
            };
            assert!(!more);
            assert_eq!(rooms.iter().map(|r| r.topic).collect::<Vec<_>>(), topics);
            assert!(rooms.iter().all(|room| room.members.is_empty()));
        }

        let mut peer = h.raw(&eb).await;
        peer.send(follow_all(&rooms)).await;
        let ServerFrame::Roster { more, rooms: got } = peer.next().await else {
            panic!("expected a roster");
        };
        assert!(!more);
        assert_eq!(got.iter().map(|r| r.topic).collect::<Vec<_>>(), topics);
        assert!(
            got.iter()
                .all(|room| room.members == [member(ea.id(), &b"a-here"[..])])
        );
        assert_eq!(
            watcher.next().await,
            ServerFrame::Online {
                id: eb.id(),
                rooms: rooms
                    .iter()
                    .map(|(topic, blob)| presence(*topic, blob.clone()))
                    .collect(),
            }
        );

        peer.conn.close(0u32.into(), b"gone");
        let ServerFrame::Offline { id, topics: left } = watcher.next().await else {
            panic!("expected an OFFLINE");
        };
        assert_eq!(id, eb.id());
        assert_eq!(sorted_topics(left), sorted_topics(topics.clone()));
    }
}

/// UNFOLLOW of many rooms is one OFFLINE, and only for the rooms left.
#[tokio::test]
async fn unfollow_many_is_one_offline() {
    let h = Harness::start().await;
    let (ea, eb) = (h.endpoint(false).await, h.endpoint(false).await);
    let (a, mut ra) = h.direct_client(&ea).await;
    let (b, mut rb) = h.direct_client(&eb).await;
    let rooms = many(5, b"");
    a.follow(rooms.clone()).await.unwrap();
    next(&mut ra).await;
    b.follow(rooms.clone()).await.unwrap();
    next(&mut rb).await;
    next(&mut ra).await; // online b

    let leaving: Vec<Topic> = rooms[..3].iter().map(|(topic, _)| *topic).collect();
    // A room it never followed changes nothing.
    b.unfollow(leaving.iter().copied().chain([random_topic()]))
        .await
        .unwrap();
    assert_eq!(
        next(&mut ra).await,
        ServerFrame::Offline {
            id: eb.id(),
            topics: leaving
        }
    );
    assert_quiet(&mut rb).await;
    assert_eq!(h.sfu.members(rooms[4].0).len(), 2);
}

/// A device whose connection drops and which is back at once ends up online
/// in every room for everyone, whichever connection the SFU hears first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drop_and_return_ends_online() {
    let h = Harness::start().await;
    let (ea, eb) = (h.endpoint(false).await, h.endpoint(false).await);
    let (watcher, mut inbox) = h.direct_client(&ea).await;
    let rooms = many(30, b"");
    watcher.follow(rooms.clone()).await.unwrap();
    next(&mut inbox).await;

    let mut device = h.raw(&eb).await;
    device.send(follow_all(&rooms)).await;
    device.next().await;
    let mut state: HashMap<Topic, Option<Bytes>> = HashMap::new();
    for round in 0..40u8 {
        let mut back = h.raw(&eb).await;
        let blob = Bytes::from(vec![b'r', round]);
        let again: Vec<_> = rooms.iter().map(|(t, _)| (*t, blob.clone())).collect();
        let frame = follow_all(&again);
        // The old connection goes while the new one follows, racing.
        let old = std::mem::replace(&mut device.conn, back.conn.clone());
        let closing = tokio::spawn(async move { old.close(0u32.into(), b"gone") });
        if round % 2 == 0 {
            closing.await.unwrap();
        }
        back.send(frame).await;
        assert!(matches!(back.next().await, ServerFrame::Roster { .. }));
        device = back;

        let settled = |state: &HashMap<Topic, Option<Bytes>>| {
            rooms
                .iter()
                .all(|(t, _)| state.get(t) == Some(&Some(blob.clone())))
        };
        while !settled(&state) {
            apply(&mut state, eb.id(), next(&mut inbox).await);
        }
    }
    // Nothing late takes it offline again.
    tokio::time::sleep(Duration::from_millis(500)).await;
    while let Ok(frame) = inbox.frames.try_recv() {
        apply(&mut state, eb.id(), frame);
    }
    assert!(state.values().all(Option::is_some));
    assert!(rooms.iter().all(|(t, _)| h.sfu.members(*t).len() == 2));
}

/// What a client would show after `frame`: the device's presence per room.
fn apply(state: &mut HashMap<Topic, Option<Bytes>>, device: EndpointId, frame: ServerFrame) {
    match frame {
        ServerFrame::Online { id, rooms } => {
            assert_eq!(id, device);
            state.extend(rooms.into_iter().map(|room| (room.topic, Some(room.blob))));
        }
        ServerFrame::Offline { id, topics } => {
            assert_eq!(id, device);
            state.extend(topics.into_iter().map(|topic| (topic, None)));
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// A presence update in a followed room reaches the others as ONLINE, and
/// sends the device no second roster. In a mixed FOLLOW only the new room is
/// in the roster.
#[tokio::test]
async fn presence_update_sends_no_second_roster() {
    let h = Harness::start().await;
    let (known, new) = (random_topic(), random_topic());
    let (ea, eb) = (h.endpoint(false).await, h.endpoint(false).await);
    let (a, mut ra) = h.direct_client(&ea).await;
    let (b, mut rb) = h.direct_client(&eb).await;
    for (client, rx) in [(&a, &mut ra), (&b, &mut rb)] {
        client
            .follow([(known, Bytes::from_static(b"first"))])
            .await
            .unwrap();
        next(rx).await;
    }
    next(&mut ra).await; // online b

    a.follow([(known, Bytes::from_static(b"second"))])
        .await
        .unwrap();
    assert_eq!(next(&mut rb).await, online(ea.id(), known, &b"second"[..]));
    assert_quiet(&mut ra).await;

    a.follow([
        (known, Bytes::from_static(b"third")),
        (new, Bytes::from_static(b"third")),
    ])
    .await
    .unwrap();
    assert_eq!(next(&mut ra).await, roster(new, vec![]));
    assert_eq!(next(&mut rb).await, online(ea.id(), known, &b"third"[..]));
    assert_quiet(&mut ra).await;
    assert_quiet(&mut rb).await;
}

/// Every refusal in a FOLLOW is about its own room: the others go through,
/// in one roster.
#[tokio::test]
async fn one_refused_room_does_not_refuse_the_others() {
    let h = Harness::with_limits(Limits {
        max_members_per_topic: 1,
        max_topics_per_connection: 3,
        ..Limits::default()
    })
    .await;
    let (full, large) = (random_topic(), random_topic());
    let open: Vec<Topic> = (0..3).map(|_| random_topic()).collect();
    let (ea, eb) = (h.endpoint(false).await, h.endpoint(false).await);
    let (a, mut ra) = h.direct_client(&ea).await;
    let (b, mut rb) = h.direct_client(&eb).await;
    a.follow([(full, Bytes::new())]).await.unwrap();
    next(&mut ra).await;

    let beyond = random_topic();
    b.follow([
        (open[0], Bytes::new()),
        (full, Bytes::new()),
        (Topic::ZERO, Bytes::new()),
        (open[1], Bytes::new()),
        (large, bytes(MAX_PRESENCE_LEN + 1)),
        (open[2], Bytes::new()),
        (beyond, Bytes::new()),
    ])
    .await
    .unwrap();
    let ServerFrame::Roster { rooms, .. } = next(&mut rb).await else {
        panic!("expected a roster");
    };
    assert_eq!(rooms.iter().map(|r| r.topic).collect::<Vec<_>>(), open);
    assert_eq!(next(&mut rb).await, error(full, "room full"));
    assert_eq!(
        next(&mut rb).await,
        ServerFrame::Error {
            topic: None,
            reason: "reserved topic".into()
        }
    );
    assert_eq!(next(&mut rb).await, error(large, "announce too large"));
    assert_eq!(next(&mut rb).await, error(beyond, "too many topics"));
    assert!(open.iter().all(|t| h.sfu.members(*t) == [eb.id()]));
    assert_eq!(h.sfu.members(full), [ea.id()]);
    assert!(h.sfu.members(large).is_empty() && h.sfu.members(beyond).is_empty());
}

/// Voice goes to the members that asked for it, until they stop asking,
/// leave or reconnect.
#[tokio::test]
async fn datagrams_reach_listeners_only() {
    let h = Harness::start().await;
    let topic = random_topic();
    let (ea, eb, ec) = (
        h.endpoint(false).await,
        h.endpoint(false).await,
        h.endpoint(false).await,
    );
    let (a, mut ra) = h.direct_client(&ea).await;
    let (b, mut rb) = h.direct_client(&eb).await;
    let (c, mut rc) = h.direct_client(&ec).await;
    for (client, rx) in [(&a, &mut ra), (&b, &mut rb), (&c, &mut rc)] {
        client.follow([(topic, Bytes::new())]).await.unwrap();
        next(rx).await;
    }
    next(&mut rb).await; // online c
    b.listen(topic, true).await.unwrap();
    applied(&b, &mut rb).await;
    assert!(heard(&a, &b, topic).await);
    assert!(!heard(&a, &c, topic).await, "c never asked to listen");

    // Replacing its presence does not stop it.
    b.follow([(topic, Bytes::from_static(b"new"))])
        .await
        .unwrap();
    applied(&b, &mut rb).await;
    assert!(heard(&a, &b, topic).await);

    b.listen(topic, false).await.unwrap();
    applied(&b, &mut rb).await;
    assert!(!heard(&a, &b, topic).await, "b stopped listening");

    // Leaving and following the room anew starts without voice.
    b.listen(topic, true).await.unwrap();
    b.unfollow([topic]).await.unwrap();
    b.follow([(topic, Bytes::new())]).await.unwrap();
    assert!(matches!(next(&mut rb).await, ServerFrame::Roster { .. }));
    assert!(!heard(&a, &b, topic).await, "b followed the room anew");
}

/// Whether any of `from`'s datagrams reach `to` (best effort, so several).
async fn heard(
    from: &keeptalking_sfu::client::SfuClient,
    to: &keeptalking_sfu::client::SfuClient,
    topic: Topic,
) -> bool {
    // Whatever was still on its way belongs to the previous question.
    while tokio::time::timeout(Duration::from_millis(100), to.read_datagram())
        .await
        .is_ok()
    {}
    for _ in 0..20 {
        from.send_datagram(&topic, b"voice").unwrap();
        if let Ok(got) = tokio::time::timeout(Duration::from_millis(20), to.read_datagram()).await {
            assert_eq!(got.unwrap(), (topic, Bytes::from_static(b"voice")));
            return true;
        }
    }
    false
}
