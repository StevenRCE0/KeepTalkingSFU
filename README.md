# KeepTalkingSFU

A Rust rewrite of the KeepTalking SFU. It does three things:

- **Relay.** It embeds [`iroh-relay`](https://docs.rs/iroh-relay). The relay coordinates hole punching and carries traffic between peers that can't reach each other directly. It only ever sees QUIC ciphertext.
- **SFU.** An iroh endpoint keeps one room per **topic**: 32 bytes the clients derive from their context secret, so the SFU never learns which context a room is. It relays each member's sealed presence blob and, when a sender chooses SFU delivery, fans a published payload or datagram out to the rest of the room so the sender uploads once, or hands a payload to one named member, so large rooms don't need a full mesh. Payloads travel on three prioritised lanes (control, interactive, bulk), so a large transfer never holds up small messages.
- **Info.** `GET /kt/sfu` tells clients the SFU id, so apps only configure the relay's domain, and the protocol version, so an app older than the relay can tell its user to update.

Peers choose per message between **mesh** delivery (their own iroh connections, which start on this relay and go direct when hole punching works) and **SFU** delivery (one upload, fanned out here). The SFU never needs to read a payload.

This replaced the Swift SFU on `main` (2026-10-02). The Swift SFU's history is kept under the tag `swift-sfu`.

## Layout

| Path | What |
|---|---|
| `src/proto.rs` | SFU wire format: frames, datagrams, limits. The protocol reference is in the module docs. |
| `src/server/mod.rs` | `Sfu` and `SfuConfig`: starts the embedded relay and the SFU endpoint (QUIC transport bounds), accessors, shutdown. The module docs describe streams and resource bounds. |
| `src/server/connection.rs` | Accept loop, connection cap, and per-connection setup and teardown (readers, writers, queues). |
| `src/server/stats.rs` | `Stats` counters and their `StatsSnapshot`. |
| `src/server/rooms/registry.rs` | Sharded rooms: membership, presence, who is listening, fan-out and directed delivery. |
| `src/server/rooms/session.rs` | Session stream reader: FOLLOW, UNFOLLOW, LISTEN. |
| `src/server/rooms/session_writer.rs` | Session stream writer: merges queued changes into ROSTER, ONLINE and OFFLINE frames, and writes ERROR. |
| `src/server/data_channels/readers.rs` | Lane stream readers and the shared publish path (PUBLISH, PUBLISH_TO). |
| `src/server/data_channels/queues.rs` | Per-client queues: the shared DELIVER encoding, the slow-consumer byte budget, `MemberHandle`. |
| `src/server/data_channels/writers.rs` | Control and interactive lane writers, plus the stall-bounded chunk write. |
| `src/server/data_channels/bulk.rs` | Bulk lane: the dropping, acknowledgement-counted queue and the one-stream-per-delivery dispatcher. |
| `src/server/voice/datagrams.rs` | Datagram (voice) fan-out. |
| `src/server/limits/config.rs` | `Limits`, `Rate` and `RelayRateLimit`: every tunable bound, with the production defaults. |
| `src/server/limits/rate_limiter.rs` | The token bucket behind the per-connection rate limits. |
| `src/info.rs` | The one-route HTTP listener behind `/kt/sfu`, and `fetch_info`, its client. |
| `src/client.rs` | Reference SFU client plus client endpoint setup. The Swift SDK mirrors it on `iroh-ffi`. |
| `src/tls.rs` | PEM loading (reloaded for cert-manager) and self-signed dev certs. |
| `src/wake/mod.rs` | Push wakes (ALPN `keeptalking/wake/1`): MINT/SEND/MINTED/RESULT frames and routing by push provider. The protocol reference is in the module docs. |
| `src/wake/handle.rs` | Wake handles: a device's push address (one case per provider) sealed with AES-256-GCM under `--wake-secret`. |
| `src/wake/apns.rs` | The Apple provider: APNs addresses and body, ES256 provider token from the `.p8` key, HTTP/2 POST, one retry on `ExpiredProviderToken`. |
| `src/server/wake.rs` | A wake connection: one request stream, answered in order, rate limited. |
| `src/bin/kt-sfu.rs` | The service. |
| `src/bin/kt-probe.rs` | Probe: follows a topic and measures both mesh and SFU delivery to every other probe in it. |
| `tests/sfu.rs`, `tests/protocol.rs`, `tests/lanes.rs`, `tests/hardening.rs`, `tests/wake.rs` | End-to-end tests against an in-process server (`tests/common` is the harness). |

## Design rules

- **No DNS or DHT discovery.** Endpoints use iroh's `Minimal` preset and a relay map containing only this server.
- **Topics, not contexts.** Clients derive the topic from the context secret; the SFU groups by those 32 bytes and never sees a context id.
- **Identity comes from sealed presence, never from the server.** The `EndpointId` a peer dials must come out of the topic-sealed presence blob, so a malicious server can't substitute its own key.
- **Ephemeral client keys.** Clients bind with a fresh key per session. Only the SFU key is persistent (`--sfu-key`); clients get its id from `/kt/sfu`.
- **The QUIC connection is the identity.** The SFU reads `conn.remote_id()`, which is authenticated by the handshake. There is no hello/challenge exchange.
- **One connection, one list of rooms.** A process follows every topic over a single SFU connection and edits that list at any time. One FOLLOW carries the whole list with the presence for each room.
- **One device, one frame.** A device that appears in or drops out of thirty shared rooms reaches each peer as one ONLINE or OFFLINE. Changes are queued under the room's lock, so their order holds, and merged by the writer.
- **Voice only to those in the call.** Datagrams go to members that sent LISTEN, so following a room doesn't stream its calls.
- **Lanes, not one stream.** Room management has its own stream; payloads ride per-lane QUIC streams with priorities (control > interactive > bulk), so a 1 MiB context-sync page never sits in front of an ack or a liveness frame.
- **A newer connection owns the slot.** If an endpoint reconnects before its old connection times out, the old connection closing does not evict it.
- **Slow readers are dropped, slow bulk readers lose bulk.** A connection's session, control and interactive queues share a byte budget; a reader that goes over it, or whose stream stops accepting bytes, is disconnected rather than allowed to stall a room. Bulk has its own budget: over it the reader's oldest queued bulk deliveries are dropped and a stuck bulk stream is reset, but the connection stays.
- **Everything a stranger can make us hold is bounded.** Anyone can connect with any key, so connections, streams, receive windows, queues, room sizes, topics per connection and send rates all have caps (see [Limits](#limits)).
- **Only followers may publish, listen or send datagrams** to a topic, and a directed publish only reaches another follower of it.
- **No relay access control yet** (`AllowAll`), but every relay client is rate limited.

## SFU protocol (summary)

ALPN is `keeptalking/sfu/3` (a flag day: `sfu/2` is gone, so the relay and every client update together). Every stream carries frames `[u32 BE len][u8 tag][body]`. A connection has one **session stream**, **lane streams** in both directions, and datagrams.

**Session stream.** The client opens exactly one bidirectional stream, before any lane stream, and sends first (the SFU only sees the stream once bytes arrive; it closes a connection that opens none within 10 s). Room management only:

| Direction | Tag | Frame | Body |
|---|---|---|---|
| C→S | 0x21 | FOLLOW | n × (topic(32) ‖ u32 len ‖ blob (≤ 1 KiB)) |
| C→S | 0x22 | UNFOLLOW | n × topic(32) |
| C→S | 0x23 | LISTEN | topic(32) ‖ on(u8: 0 or 1) |
| S→C | 0x31 | ROSTER | flags(u8) ‖ n × (topic(32) ‖ u16 m ‖ m × (id(32) ‖ u32 len ‖ blob)) |
| S→C | 0x32 | ONLINE | id(32) ‖ n × (topic(32) ‖ u32 len ‖ blob) |
| S→C | 0x33 | OFFLINE | id(32) ‖ n × topic(32) |
| S→C | 0x3F | ERROR | topic(32) ‖ UTF-8 reason (all-zero topic = not about a topic) |

Repeated entries run to the end of the body. A body that ends inside an entry is malformed and none of it applies.

A PUBLISH or PUBLISH_TO on the session stream is refused with `ERROR(topic, "publish on a lane stream")`.

**Lane streams.** Unidirectional; the first byte names the lane, frames follow.

| Byte | Lane | Client → SFU | SFU → client | QUIC priority |
|---|---|---|---|---|
| 0x01 | control | long-lived, many frames | one stream per client, opened on first DELIVER | 2 (as the session stream) |
| 0x02 | interactive | long-lived, many frames | one stream per client, opened on first DELIVER | 1 |
| 0x03 | bulk | one frame, then FIN; a new stream per publish | one DELIVER, then FIN; a new stream per delivery | 0 |

| Direction | Tag | Frame | Body |
|---|---|---|---|
| C→S | 0x24 | PUBLISH | topic(32) ‖ payload (≤ 1 MiB) |
| C→S | 0x25 | PUBLISH_TO | topic(32) ‖ recipient endpoint id(32) ‖ payload (≤ 1 MiB) |
| S→C | 0x35 | DELIVER | topic(32) ‖ payload |

- PUBLISH reaches every *other* member as DELIVER on the same lane. PUBLISH_TO reaches only the recipient, on the same lane, if it follows the topic and isn't the sender; otherwise `ERROR(topic, "no such recipient")` on the session stream. DELIVER doesn't name the sender either way (the sealed payload does).
- The sender must follow the topic, on any lane. Lane streams are not ordered against the session stream, so a client publishes to a topic only after its ROSTER has arrived (and may see a DELIVER before a roster is complete).
- Order holds within one control or interactive stream; nothing is ordered across lanes or across bulk streams.
- An unknown lane byte: the SFU stops the stream (STOP_SENDING code 1). Data after a bulk stream's frame: stopped with code 2 (the frame itself was forwarded). A malformed frame on a bulk stream: code 3. Malformed frames (or session frames) on control and interactive streams are skipped like on the session stream. The SFU resets a bulk stream it sends that makes no progress for 20 s with code 4.
- Priorities are noq's `SendStream::set_priority`: a higher value is sent first and equal values share round-robin (send fairness stays on; without it noq finishes a partly sent stream before switching, priority or not).

**Rooms and errors.**

- FOLLOW joins every listed room the connection doesn't follow yet, with the blob as its presence. For a room it already follows it only replaces the presence, and an unchanged blob does nothing, so a client can send its whole list again at any time. A zero-length blob means "no presence yet".
- Each room in a FOLLOW stands alone: a refused one gets its own ERROR and the others go through.
- ROSTER lists the other members of newly followed rooms, often many rooms at once, and comes before any ONLINE or OFFLINE for those rooms. Replacing a presence sends no second ROSTER.
- ROSTER is chunked at 256 members or 256 KiB of body. Flags bit 0 is MORE: the frame's **last room** continues as the first room of the next ROSTER, which follows directly; every other room in the frame is complete. An empty room is listed with m = 0. Other flag bits are reserved (send 0, ignore).
- ONLINE means the device is in these rooms now with this presence, whether it just followed them, came back on a newer connection, or changed its presence: replace what you had. OFFLINE means it left these rooms or its connection ended. The SFU merges neighbouring changes of one device into one frame; entries apply in order, and if a topic appears twice the later one holds.
- LISTEN 1 asks for the room's datagrams, LISTEN 0 stops them. It is off after every FOLLOW of a new room, so send it again after a reconnect.
- A room holds at most 1024 members (`ERROR(topic, "room full")`, not followed); a connection follows at most 512 topics (`"too many topics"`). The all-zero topic is reserved.
- Refusals are `ERROR(topic, reason)` with fixed reasons: `room full`, `too many topics`, `rate limited`, `not subscribed`, `announce too large`, `publish too large`, `reserved topic`, `publish on a lane stream`, `no such recipient`.
- A frame with a valid length but an unknown tag or malformed body is skipped (the SFU answers `ERROR(0, "malformed frame …")`); clients skip unknown server frames too. A length prefix of 0 or above 1 MiB + 64 KiB, on any stream, is fatal: the connection is closed (SFU close code 2).

**Datagrams.** QUIC datagrams on the SFU connection are `topic(32) ‖ payload`; the SFU forwards the same bytes to every other member that is listening, best effort (voice). The sender has to follow the topic, not to listen.

The full reference, including close codes, is the module doc of `src/proto.rs`.

### Writing a client

What the Swift SDK has to do, in order:

1. Connect with ALPN `keeptalking/sfu/3`, open the bidirectional session stream, set its priority to 2, and send one FOLLOW with every room and its presence on it, then LISTEN for a room whose call you are in.
2. Accept at least 18 concurrent incoming uni streams (the SFU's two long-lived lanes plus up to 16 bulk streams; iroh's default is 100). Keep the connection receive window unbounded (the default) or read every stream promptly: unread bulk data must not use up the window the control lane needs.
3. Accept every uni stream the SFU opens, read its first byte to learn the lane, then read DELIVERs until FIN. Control and interactive streams stay open; a bulk stream carries one DELIVER. Skip streams with an unknown first byte and frames other than DELIVER.
4. Publish only after the topic's ROSTER arrived. For control and interactive, open one uni stream per lane on first use, write the lane byte, set its priority (2, 1), and keep writing frames to it. For bulk, open a new uni stream per publish, priority 0, write `0x03`, one frame, and finish. The SFU allows 16 concurrent uni streams per client, so a 15th bulk upload waits for stream credit.
5. PUBLISH_TO is PUBLISH with the recipient's 32-byte endpoint id between the topic and the payload, tag 0x25. The recipient is a member's id as learnt from its sealed presence.

## Push wakes

The SFU endpoint also offers `keeptalking/wake/1`. A device mints **handles** for its push address (one per purpose: context message, action authorisation); a peer holding one asks the SFU to push to that device. The handle is the whole capability: it is sealed with a key only the SFU holds and says nothing about contexts or rooms, so the SFU never learns what a wake is for. Each push carries the handle's id as `kt_wake_handle`, which the device maps back to what it minted the handle for. Wakes are rate limited per connection, and a provider's refusal comes back as it is.

An address names its provider, and each provider is optional: one that isn't configured answers 501 with its name as the reason, and an SFU with no providers at all answers every request that way, so clients meet one error for both. Providers today:

- **Apple (APNs).** Alerts collapse by handle and revocations go out as background pushes; bodies over 4 KB are refused before Apple sees them, and a 410 means drop the handle.

## Limits

Defaults from `server::Limits` and the protocol constants in `src/proto.rs`.

| What | Default | When exceeded |
|---|---|---|
| Concurrent SFU connections | 10 000 (`--max-connections`) | handshake refused |
| QUIC handshake | 15 s | connection dropped |
| Opening the session stream | 10 s | closed, code 4 `no stream opened` |
| Client-opened QUIC streams per connection | 1 bidi (session), 16 uni (two lanes + concurrent bulk uploads) | not grantable (the client waits for credit) |
| QUIC receive windows | 4 MiB per connection, 2 MiB per stream | flow control |
| QUIC send window | bulk budget + 8 MiB (16 MiB) | never reached by design, so priorities decide |
| Datagram receive buffer | 512 KiB | QUIC drops datagrams |
| Outbound session + control + interactive queues | 8 MiB per connection, shared (an empty budget always takes one frame) | closed, code 1 `slow consumer` |
| No write progress on the session, control or interactive stream | 20 s | closed, code 3 `stalled` |
| Outbound bulk, queued or unacknowledged | 8 MiB per connection | oldest queued bulk deliveries dropped (`bulk_dropped`) |
| Concurrent SFU → client bulk streams | 16 per connection | further deliveries queue (and count against the bulk budget) |
| No progress on one SFU → client bulk stream (writing or awaiting its ack) | 20 s | that stream reset, code 4 (`bulk_stalled`); connection stays |
| PUBLISH + PUBLISH_TO (all lanes) + replaced presences (one frame each) | 4 MiB/s (4 MiB burst) and 200 frames/s (400 burst) | `ERROR(topic, "rate limited")`, frame dropped or presence kept as it was |
| Newly followed rooms (each room in a FOLLOW) | 50/s (600 burst) | `ERROR(topic, "rate limited")`, not followed |
| Datagrams | 1 MiB/s (2 MiB burst) and 1000/s (2000 burst) | dropped silently |
| Members per room | 1024 | `ERROR(topic, "room full")` |
| Topics per connection | 512 | `ERROR(topic, "too many topics")` |
| Presence blob / publish payload | 1 KiB / 1 MiB | `ERROR(topic, "announce too large" / "publish too large")` |
| Relay reads per client | 2 MiB/s, 4 MiB burst (`--relay-client-rate`, `--relay-client-burst`) | relay stops reading (backpressure) |

The publish burst is half the disconnecting budget, so one publisher's burst cannot by itself push a healthy reader over it, even if it is all on the interactive lane. Partly received frames are bounded by the stream limits: at most one per open stream, so 17 × (1 MiB + 64 KiB) per connection. Bulk deliveries count against the bulk budget until the client acknowledges them, which keeps bulk from filling the QUIC send window and queueing control frames behind it. The relay limit also applies to the SFU endpoint's own relay connection, which carries its fan-out to clients that can only reach it through the relay: their combined SFU traffic shares that 2 MiB/s. Raise `--relay-client-rate` (or set it to 0) if relay-only clients make up much of the load.

## Run it locally

```bash
cargo run --bin kt-sfu -- --dev \
  --relay-http-bind 127.0.0.1:18080 --relay-https-bind 127.0.0.1:18443 \
  --relay-quic-bind 127.0.0.1:17842 --sfu-bind 127.0.0.1:19702 \
  --info-bind 127.0.0.1:18090
```

`--dev` generates a self-signed certificate. It writes it to `kt-sfu-dev-cert.pem`, and the SFU key to `kt-sfu.key`. On startup the server prints ready-to-paste probe commands. Run one in two or more terminals with the same `--context`:

```bash
cargo run --bin kt-probe -- room --info http://127.0.0.1:18090/kt/sfu \
  --relay-ca kt-sfu-dev-cert.pem --context <uuid> --duration 20
```

`--info <url>` looks the SFU id, relay URL and QAD port up at the info endpoint (`http` or `https`, e.g. `https://signal.rcex.live/kt/sfu`) and refuses an SFU that speaks another protocol version. Without it, pass `--sfu <id> --relay <url> [--qad-port <port>]`.

The probe reports, per peer:
- **mesh:** when the peer was learned and connected, when the connection switched from the relay to a direct path (`path … selected Ip(…)`), QUIC RTT, ping round trips and datagram echoes
- **SFU:** round trip of a ping published on the control lane and answered with a pong directed back through the SFU (PUBLISH_TO), how many SFU-forwarded datagrams arrived, and the bulk lane: each probe publishes one 256 KiB bulk payload per run once it sees a peer, every receiver acknowledges it with a directed control message, and the summary shows who acknowledged and the round trip

Useful flags:
- `--relay-only` drops IP transports, so that probe's connections stay on the relay.
- `--paths` logs every path iroh opens and closes, not just the selected one.

### With the apps

The apps only trust public certificates, so `--dev`'s self-signed one doesn't work for them. `--dev-http` serves the relay over plain HTTP instead, and puts it on the same address as `/kt/sfu`, as the proxy does in production:

```bash
IP=$(ipconfig getifaddr en0)
cargo run --release --bin kt-sfu -- --dev-http \
  --relay-http-bind 127.0.0.1:18080 --info-bind 0.0.0.0:18090 \
  --public-relay-url http://$IP:18090 --sfu-bind 0.0.0.0:19702 \
  --sfu-key kt-sfu-local.key
```

Set `http://<that ip>:18090` as the relay in each app on the same network; they look the SFU id up themselves. There is no QUIC address discovery in this mode. Development only: relay traffic is still end-to-end encrypted QUIC, but anyone on the network can change what `/kt/sfu` answers.

### Probing across machines

To test across machines, add `--dev-host <lan ip or name>` to the server so the dev certificate covers it, and use that host in `--relay`.

## Tests

```bash
cargo test
```

`tests/sfu.rs`:
- **Room lifecycle:** roster, follow, presence, a late follower's roster, unfollow, disconnect, and refusing LISTEN for a topic the client doesn't follow.
- **Publish fan-out:** every other member gets one DELIVER, the sender gets none, other topics stay quiet, and a publish from outside the room is refused.
- **Datagram fan-out** to the room's other listening members.
- **Info endpoint:** `/kt/sfu` names the SFU, relay, protocol version, ALPN and QAD port and `fetch_info` reads it back; `/kt/hub` and other paths are 404; idle clients don't block it.
- **Slot ownership across a reconnect.**
- **Relay-only peers communicate through the embedded relay.**
- **Direct upgrade:** peers dialed with only the relay URL upgrade to a direct path.

`tests/lanes.rs`:
- **Lane routing:** a publish on a lane is delivered on that lane, in order; the SFU uses one long-lived stream per lane for control and interactive and a fresh stream per bulk delivery, ended after one DELIVER.
- **Directed publish** reaches only the recipient, on every lane; a recipient that isn't a member (or is the sender) gets `no such recipient`, a sender outside the room `not subscribed`.
- **Stream rules:** a publish on the session stream is refused; an unknown lane byte, data after a bulk frame and a malformed bulk frame stop the stream with their codes; malformed frames on a control stream are skipped.
- **Bulk backpressure:** a receiver that never reads bulk loses bulk deliveries to its budget but stays connected while its control lane delivers; a stuck bulk stream is reset after the stall timeout, the connection stays.
- **No head-of-line blocking:** an interactive DELIVER arrives within 500 ms while 4 MiB of bulk to the same receiver is still being read slowly.

`tests/protocol.rs`:
- **One frame each way:** 30 rooms in one FOLLOW come back as one ROSTER and reach a peer as one ONLINE; the device dropping is one OFFLINE; UNFOLLOW of several rooms too.
- **Drop and return:** a device that reconnects while its old connection closes ends up online in every room, whichever the SFU hears first.
- **Presence:** following again with the same blob is a no-op; a new blob reaches the others and sends no second roster.
- **Refusals are per room:** a full room, the reserved topic, an oversized presence and a room past the cap don't stop the rest of the FOLLOW.
- **Roster chunking:** MORE on every chunk but the last, the union is the room, and `SfuClient` hands it out whole (with lowered chunk limits; `src/proto.rs` unit tests cover the real cuts, many rooms per chunk, and every session frame byte for byte).
- **Voice:** datagrams reach listeners only, and stop after LISTEN 0 or following the room anew.
- **Room cap** (`room full`, reconnects still take their slot) and **topic cap**.
- **Oversized presence/publish** (on every lane) and the reserved all-zero topic are refused.
- **Malformed frames** are skipped and counted, the connection carries on; a bad length prefix closes it.
- **Empty rooms are removed**; **datagrams from outside the room** are not forwarded.

`tests/wake.rs`:
- **Mint and send** against a fake HTTP/2 APNs: the device URL, `apns-topic`, push type, priority, collapse id, ES256 provider token, and the body's payload and handle id; revocations go out as background pushes.
- **Refusals:** a forged handle, the wrong kind for a handle, a payload that isn't a JSON object and a body over 4 KB never reach Apple; Apple's own refusal is relayed, and an expired provider token is renewed once.
- **Rate limit** per connection, and **501 naming the provider** when it isn't configured, whether no provider is or just not that one.

`tests/hardening.rs`:
- **Slow consumer** dropped by the byte budget (interactive lane), **stalled consumer** dropped by the stall timeout (control lane); the publisher and a healthy reader get every frame.
- **Rate limits** on publish frames (broadcast and directed, across lanes), publish/presence bytes, newly followed rooms and datagrams.
- **A connection that opens no stream** is closed; **the connection cap** refuses handshakes until a slot frees up.

## Production

| Port | Proto | Purpose | Required |
|---|---|---|---|
| 443 → 8443 | TCP | relay HTTPS (`/relay`) | yes |
| 80 → 8080 | TCP | captive-portal probe | recommended |
| 7842 | UDP | QUIC address discovery | recommended (better hole punching) |
| 9702 | UDP | SFU endpoint | optional |
| 127.0.0.1:18090 | TCP | `/kt/sfu` info (proxied at `https://<relay>/kt/sfu`) | yes |

- **Relay-only still works.** With only TCP 443 exposed everything still works: the SFU is a client of its own relay, so SFU traffic rides the relay like everything else.
- **TLS:** `--tls-cert` / `--tls-key` take cert-manager's PEM files directly, with no PKCS#12 step, and are re-read periodically.
- **Public addresses:** set `--public-relay-url https://signal.rcex.live`, plus `--public-quic-port` if the load balancer remaps it.
- **SFU flags:** `--sfu-bind` (UDP, default `[::]:9702`), `--sfu-key`, `--info-bind`, `--max-connections`, `--relay-client-rate`, `--relay-client-burst` (env `KT_SFU_BIND`, `KT_SFU_KEY`, `KT_SFU_INFO_BIND`, `KT_SFU_MAX_CONNECTIONS`, `KT_SFU_RELAY_CLIENT_RATE`, `KT_SFU_RELAY_CLIENT_BURST`).
- **Push wakes:** each provider's flags are prefixed with its name, and any configured provider needs `--wake-secret` (env `KT_SFU_WAKE_SECRET`): a file created on first start, shared by every provider. Persist it next to the SFU key, since losing it orphans every handle devices hold.
  - **Apple:** `--apple-apns-key` (the `AuthKey_<KEYID>.p8` PEM), `--apple-apns-key-id`, `--apple-apns-team-id` (env `KT_SFU_APPLE_APNS_KEY`, `KT_SFU_APPLE_APNS_KEY_ID`, `KT_SFU_APPLE_APNS_TEAM_ID`); all three or none. The handle picks sandbox or production APNs, so one key serves both.
- **SFU key:** persist `--sfu-key`. Clients look the SFU id up at `/kt/sfu`, but a changing id still drops every SFU session on restart.
- **CI:** `.github/workflows/docker.yml` runs `cargo test`, then builds `ghcr.io/stevenrce0/keeptalkingsfu` for amd64 and arm64. Pushes to `main` tag `latest`, `main` and `sha-<short>`; `v*.*.*` tags add semver tags.

## Deployed

Runs on the signal host as the podman quadlet `keeptalking-sfu-iroh.container` (host networking, Caddy in front: `/relay /derp /ping` → the relay, the info route → the info listener). The quadlet runs `ghcr.io/stevenrce0/keeptalkingsfu:latest`; the SFU key lives in `/opt/keeptalking-sfu-iroh/hub.key`.

The quadlet sets `AutoUpdate=registry` and `podman-auto-update.timer` is enabled, so the host picks up each new `latest` that CI publishes on its own; it needs no credentials because the image is public. To update right away: `podman auto-update`. `podman auto-update` rolls back by itself if the restarted unit fails; to roll back by hand, pull a `sha-<short>` tag, retag it as `latest` and restart `keeptalking-sfu-iroh`.

**Merging `sfu/3` to `main` deploys it:** CI publishes `latest`, the host picks it up by itself, and every client still on `sfu/2` loses the SFU. Merge only when all clients speak `sfu/3`.

**Changing the protocol:** raise `SFU_VERSION` and `SFU_ALPN` here and `KeepTalkingIrohSFUFrame.version` in the SDK together. Clients from `sfu/3` on compare `version` in `/kt/sfu` with their own, at launch and whenever the SFU refuses them, and say they're out of date when the relay's is higher. Older clients only lose the SFU.

The deployed build speaks `keeptalking/sfu/2` (since 2026-10-02 17:54 UTC; the previous `sfu/1` image is tagged `localhost/keeptalking-sfu-iroh:sfu-v1` for rollback). There is one protocol version: `/kt/sfu` reports `"alpn":"keeptalking/sfu/2"` (and no `version`, which starts with `sfu/3`), and a client built for another version (including `kt-probe --info`) refuses the SFU instead of failing mid-handshake. The quadlet is unchanged: same ports, flags and key, so the SFU id stays `1efb5c51…`.

### Beta

`https://signal.rcex.live:8443` runs the `always-connected` branch next to the live relay, for builds that speak `sfu/3`. Set it as the relay in the app. It shares nothing with the live relay but the host, its certificate and the push secrets, so wake handles work on both.

| Port | Purpose |
|---|---|
| 8443 TCP | relay and `/kt/sfu`, through `keeptalking-sfu-beta-proxy.service` (a Caddy of its own: reloading the live one drops every relay connection) |
| 7843 UDP | QUIC address discovery |
| 9703 UDP | SFU endpoint |

The quadlet is `keeptalking-sfu-beta.container`, the image `localhost/keeptalking-sfu-iroh:beta`, built here and loaded by hand; it doesn't update itself:

```sh
git archive HEAD | docker build --platform linux/amd64 -t keeptalking-sfu-iroh:beta -
docker save keeptalking-sfu-iroh:beta | gzip | ssh root@<signal host> 'gunzip | podman load &&
  podman tag docker.io/library/keeptalking-sfu-iroh:beta localhost/keeptalking-sfu-iroh:beta &&
  systemctl restart keeptalking-sfu-beta'
```

## Next steps

- Relay access control once there is a credential to check.
- Watch relay and SFU bandwidth once voice moves over (relayed mesh and SFU fan-out both multiply on this box).
- Rate limits are per sending connection, so fan-out still multiplies them by the room size (up to 1023 copies). Charging a sender per delivered copy would bound the SFU's egress directly; directed publishes already cost one copy.
- The `sfu totals` log line (every minute) now has per-lane `published.*`/`delivered.*`, `directed`, `bulk_dropped`, `bulk_stalled`, `bad_lanes` and `bulk_stopped`; watch `bulk_dropped` once context sync moves to the bulk lane.
