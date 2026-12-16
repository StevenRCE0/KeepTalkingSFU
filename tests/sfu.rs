//! End-to-end tests against an in-process `Sfu` on localhost: topic rooms,
//! SFU fan-out of publishes and datagrams, the info endpoint, and peer
//! connections carried by the embedded relay.

mod common;

use std::{net::Ipv4Addr, time::Duration};

use bytes::Bytes;
use common::*;
use iroh::{Endpoint, EndpointAddr, endpoint::Connection};
use keeptalking_sfu::{
    client::{ClientOptions, SfuClient, bind_client},
    info,
    proto::{Lane, Member},
    server::{Limits, Sfu, SfuConfig},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn room_lifecycle() {
    let h = Harness::start().await;
    let topic = random_topic();
    let (ea, eb, ec) = (
        h.endpoint(false).await,
        h.endpoint(false).await,
        h.endpoint(false).await,
    );

    let (a, mut ra) = h.sfu_client(&ea).await;
    a.follow([(topic, Bytes::new())]).await.unwrap();
    assert_eq!(next(&mut ra).await, roster(topic, vec![]));

    let (b, mut rb) = h.sfu_client(&eb).await;
    b.follow([(topic, Bytes::new())]).await.unwrap();
    assert_eq!(
        next(&mut rb).await,
        roster(
            topic,
            vec![Member {
                id: ea.id(),
                blob: Bytes::new()
            }]
        )
    );
    assert_eq!(next(&mut ra).await, online(eb.id(), topic, Bytes::new()));

    a.follow([(topic, Bytes::from_static(b"sealed-a"))])
        .await
        .unwrap();
    assert_eq!(
        next(&mut rb).await,
        online(ea.id(), topic, Bytes::from_static(b"sealed-a"))
    );
    b.follow([(topic, Bytes::from_static(b"sealed-b"))])
        .await
        .unwrap();
    assert_eq!(
        next(&mut ra).await,
        online(eb.id(), topic, Bytes::from_static(b"sealed-b"))
    );

    // A late joiner gets everyone's latest presence in its roster.
    let (c, mut rc) = h.sfu_client(&ec).await;
    c.follow([(topic, Bytes::new())]).await.unwrap();
    let members = roster_members(next(&mut rc).await);
    assert_eq!(
        sorted(members),
        sorted(vec![
            Member {
                id: ea.id(),
                blob: Bytes::from_static(b"sealed-a")
            },
            Member {
                id: eb.id(),
                blob: Bytes::from_static(b"sealed-b")
            },
        ])
    );
    assert_eq!(next(&mut ra).await, online(ec.id(), topic, Bytes::new()));
    assert_eq!(next(&mut rb).await, online(ec.id(), topic, Bytes::new()));

    // Explicit leave.
    c.unfollow([topic]).await.unwrap();
    assert_eq!(next(&mut ra).await, offline(ec.id(), topic));
    assert_eq!(next(&mut rb).await, offline(ec.id(), topic));

    // Listening to a room you do not follow is refused.
    c.listen(topic, true).await.unwrap();
    assert_eq!(next(&mut rc).await, error(topic, "not subscribed"));
    assert_quiet(&mut ra).await;

    // Dropping the connection leaves every followed room.
    b.close();
    assert_eq!(next(&mut ra).await, offline(eb.id(), topic));
    assert_eq!(h.sfu.members(topic), vec![ea.id()]);
}

#[tokio::test]
async fn newer_connection_owns_the_slot() {
    let h = Harness::start().await;
    let topic = random_topic();
    let (ea, eb) = (h.endpoint(false).await, h.endpoint(false).await);

    let (watcher, mut rw) = h.sfu_client(&eb).await;
    watcher.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut rw).await; // roster

    let (old, mut ro) = h.sfu_client(&ea).await;
    old.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut ro).await;
    assert_eq!(next(&mut rw).await, online(ea.id(), topic, Bytes::new()));

    // Same endpoint reconnects (e.g. after a network change) before the old
    // connection has timed out.
    let (new, mut rn) = h.sfu_client(&ea).await;
    new.follow([(topic, Bytes::new())]).await.unwrap();
    next(&mut rn).await;
    assert_eq!(next(&mut rw).await, online(ea.id(), topic, Bytes::new()));

    // The stale connection going away must not evict the live one.
    old.close();
    assert_quiet(&mut rw).await;
    assert_eq!(
        sorted_ids(h.sfu.members(topic)),
        sorted_ids(vec![ea.id(), eb.id()])
    );

    new.follow([(topic, Bytes::from_static(b"still-here"))])
        .await
        .unwrap();
    assert_eq!(
        next(&mut rw).await,
        online(ea.id(), topic, Bytes::from_static(b"still-here"))
    );
}

fn sorted_ids(mut ids: Vec<iroh::EndpointId>) -> Vec<iroh::EndpointId> {
    ids.sort_by_key(|id| *id.as_bytes());
    ids
}

/// A publish reaches every other member once and never echoes back;
/// publishing to a topic you do not follow is refused.
#[tokio::test]
async fn publish_fans_out_to_the_room() {
    let h = Harness::start().await;
    let topic = random_topic();
    let other_topic = random_topic();
    let (ea, eb, ec, ed) = (
        h.endpoint(false).await,
        h.endpoint(false).await,
        h.endpoint(false).await,
        h.endpoint(false).await,
    );
    let (a, mut ra) = h.sfu_client(&ea).await;
    let (b, mut rb) = h.sfu_client(&eb).await;
    let (c, mut rc) = h.sfu_client(&ec).await;
    let (d, mut rd) = h.sfu_client(&ed).await;
    for (client, rx) in [(&a, &mut ra), (&b, &mut rb), (&c, &mut rc)] {
        client.follow([(topic, Bytes::new())]).await.unwrap();
        next(rx).await; // roster
    }
    d.follow([(other_topic, Bytes::new())]).await.unwrap();
    next(&mut rd).await;
    // Drain the ONLINE notifications.
    next(&mut ra).await;
    next(&mut ra).await;
    next(&mut rb).await;

    a.publish(
        Lane::Interactive,
        topic,
        Bytes::from_static(b"sealed-envelope"),
    )
    .await
    .unwrap();
    let delivered = deliver(Lane::Interactive, topic, &b"sealed-envelope"[..]);
    assert_eq!(delivery(&mut rb).await, delivered);
    assert_eq!(delivery(&mut rc).await, delivered);
    assert_quiet(&mut ra).await;
    assert_quiet(&mut rd).await;
    let stats = h.sfu.stats().snapshot();
    assert_eq!(stats.published.interactive, 1);
    assert_eq!(stats.delivered.interactive, 2);
    assert_eq!(stats.delivered.total(), 2);

    d.publish(Lane::Interactive, topic, Bytes::from_static(b"intruder"))
        .await
        .unwrap();
    assert_eq!(next(&mut rd).await, error(topic, "not subscribed"));
    assert_quiet(&mut rb).await;
}

/// Datagrams sent to the SFU reach the topic's other listening members.
#[tokio::test]
async fn datagrams_fan_out_to_the_room() {
    let h = Harness::start().await;
    let topic = random_topic();
    let (ea, eb, ec) = (
        h.endpoint(false).await,
        h.endpoint(false).await,
        h.endpoint(false).await,
    );
    let (a, mut ra) = h.sfu_client(&ea).await;
    let (b, mut rb) = h.sfu_client(&eb).await;
    let (c, mut rc) = h.sfu_client(&ec).await;
    for (client, rx) in [(&a, &mut ra), (&b, &mut rb), (&c, &mut rc)] {
        client.follow([(topic, Bytes::new())]).await.unwrap();
        next(rx).await;
    }
    b.listen(topic, true).await.unwrap();
    c.listen(topic, true).await.unwrap();
    // Datagrams are best effort: keep sending until both peers saw one.
    let got = tokio::time::timeout(WAIT, async {
        let (mut b_got, mut c_got) = (false, false);
        while !(b_got && c_got) {
            a.send_datagram(&topic, b"voice-frame").unwrap();
            tokio::select! {
                Ok((t, payload)) = b.read_datagram() => {
                    assert_eq!((t, &payload[..]), (topic, &b"voice-frame"[..]));
                    b_got = true;
                }
                Ok((t, payload)) = c.read_datagram() => {
                    assert_eq!((t, &payload[..]), (topic, &b"voice-frame"[..]));
                    c_got = true;
                }
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    })
    .await;
    assert!(got.is_ok(), "SFU did not forward datagrams");
}

/// `GET /kt/sfu` names the SFU, the relay and the protocol.
#[tokio::test]
async fn info_endpoint_serves_sfu_id() {
    let h = Harness::start().await;
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let body = info::sfu_info_json(
        &h.sfu.sfu_id().to_string(),
        h.sfu.relay_url().as_str(),
        Some(7842),
    );
    tokio::spawn(info::serve(listener, body, None));

    let get = |path: &'static str| async move {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).await.unwrap();
        out
    };
    let ok = get("/kt/sfu").await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(
        ok.contains(&format!(r#""sfu":"{}""#, h.sfu.sfu_id())),
        "{ok}"
    );
    assert!(ok.contains(r#""version":3,"#), "{ok}");
    assert!(ok.contains(r#""alpn":"keeptalking/sfu/3""#), "{ok}");
    assert!(ok.contains(r#""qad_port":7842"#), "{ok}");
    assert!(get("/other").await.starts_with("HTTP/1.1 404"));
    // The pre-rename path is gone.
    assert!(get("/kt/hub").await.starts_with("HTTP/1.1 404"));

    // The reference client reads it back.
    let url: url::Url = format!("http://{addr}{}", info::INFO_PATH).parse().unwrap();
    let fetched = info::fetch_info(&url, None).await.unwrap();
    assert_eq!(fetched.sfu, h.sfu.sfu_id());
    assert_eq!(&fetched.relay, h.sfu.relay_url());
    assert_eq!(fetched.qad_port, Some(7842));
    let old: url::Url = format!("http://{addr}/kt/hub").parse().unwrap();
    assert!(info::fetch_info(&old, None).await.is_err());
}

/// Without a certificate the relay speaks plain HTTP, and one address serves
/// it together with the info route, as `kt-sfu --dev-http` sets up for the
/// apps: a client that knows only that address gets a room and a relayed
/// peer.
#[tokio::test]
async fn one_plain_http_address_serves_relay_and_info() {
    let local = |port| (Ipv4Addr::LOCALHOST, port).into();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let url: url::Url = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let front = iroh::RelayUrl::from(url.clone());
    let sfu = Sfu::spawn(SfuConfig {
        relay_http_bind: local(0),
        relay_https_bind: local(0),
        relay_quic_bind: Some(local(0)),
        cert: None,
        public_relay_url: Some(front.clone()),
        public_quic_port: None,
        relay_rate_limit: None,
        sfu_bind: vec![local(0)],
        sfu_secret: iroh::SecretKey::generate(),
        sfu_ca: None,
        limits: Limits::default(),
        wake: None,
    })
    .await
    .unwrap();
    assert_eq!(sfu.relay_quic_addr(), None);
    let body = info::sfu_info_json(&sfu.sfu_id().to_string(), front.as_str(), None);
    tokio::spawn(info::serve(listener, body, sfu.relay_http_addr()));

    let info = info::fetch_info(&url.join("kt/sfu").unwrap(), None)
        .await
        .unwrap();
    assert_eq!((info.sfu, &info.relay), (sfu.sfu_id(), &front));
    let bind = || {
        bind_client(ClientOptions {
            relay_map: front.clone().into(),
            ca: None,
            alpns: vec![TEST_ALPN.to_vec()],
            secret_key: None,
            relay_only: true,
            transport: None,
        })
    };
    let (ea, eb) = (bind().await.unwrap(), bind().await.unwrap());
    let topic = random_topic();
    let addr = EndpointAddr::new(info.sfu).with_relay_url(info.relay);
    let (a, mut ra) = SfuClient::connect(&ea, addr).await.unwrap();
    a.follow([(topic, Bytes::new())]).await.unwrap();
    assert_eq!(next(&mut ra).await, roster(topic, vec![]));
    echo_roundtrip(&dial(&front, &ea, &eb).await).await;
}

/// A client that connects and never sends a request does not hold the
/// listener up for anyone else.
#[tokio::test]
async fn info_endpoint_survives_idle_clients() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(info::serve(listener, "{}".into(), None));
    let _idle: Vec<_> = idle_connections(addr, 20).await;
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /kt/sfu HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    tokio::time::timeout(WAIT, stream.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

async fn idle_connections(addr: std::net::SocketAddr, count: usize) -> Vec<tokio::net::TcpStream> {
    let mut idle = Vec::new();
    for _ in 0..count {
        idle.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    idle
}

/// Peers with no IP transports can only reach each other through the
/// embedded relay.
#[tokio::test]
async fn relay_carries_peer_traffic() {
    let h = Harness::start().await;
    let (ea, eb) = (h.endpoint(true).await, h.endpoint(true).await);
    let conn = dial(h.sfu.relay_url(), &ea, &eb).await;
    echo_roundtrip(&conn).await;
    let selected = conn
        .paths()
        .iter()
        .find(|p| p.is_selected())
        .map(|p| p.is_relay());
    assert_eq!(
        selected,
        Some(true),
        "relay-only connection should ride the relay"
    );
}

/// Dialled with only the relay URL, peers on the same host punch through to a
/// direct path.
#[tokio::test]
async fn peers_upgrade_to_direct() {
    let h = Harness::start().await;
    let (ea, eb) = (h.endpoint(false).await, h.endpoint(false).await);
    let conn = dial(h.sfu.relay_url(), &ea, &eb).await;
    echo_roundtrip(&conn).await;
    let direct = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if conn.paths().iter().any(|p| p.is_selected() && p.is_ip()) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(direct.is_ok(), "no direct path selected within 20s");
    echo_roundtrip(&conn).await;
}

/// `from` dials `to` knowing only its id and the relay URL, the same
/// information a peer gets from a presence blob. `to` echoes every stream.
async fn dial(relay: &iroh::RelayUrl, from: &Endpoint, to: &Endpoint) -> Connection {
    let acceptor = to.clone();
    tokio::spawn(async move {
        let conn = acceptor.accept().await.unwrap().await.unwrap();
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4];
                while recv.read_exact(&mut buf).await.is_ok() {
                    if send.write_all(&buf).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let addr = EndpointAddr::new(to.id()).with_relay_url(relay.clone());
    tokio::time::timeout(WAIT, from.connect(addr, TEST_ALPN))
        .await
        .unwrap()
        .unwrap()
}

async fn echo_roundtrip(conn: &Connection) {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    tokio::time::timeout(WAIT, recv.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"ping");
}
