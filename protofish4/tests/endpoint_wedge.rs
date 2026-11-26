//! Reproduction: a sink that stops draining one transfer's reliable stream
//! freezes the whole endpoint.
//!
//! `Endpoint::on_datagram` takes the `entries` mutex and holds it across
//! `Endpoint::apply`, which awaits `entry.rel_tx.send(..)` for every
//! `RecvEvent::Reliable` (protofish4/src/receiver.rs:263 -> :365). The reliable
//! channel is 256 frames deep, so a consumer that stalls for longer than that
//! parks the datagram loop inside the lock: `run()` stops reading the socket,
//! and `tick()` — NACK retries, acks, the reliable-stream stall timeout and the
//! idle timeout that releases a dead transfer — blocks behind the same mutex.
//! Nothing times out, nothing is logged, and every transfer on the endpoint
//! stops, not just the one whose consumer stalled.
//!
//! `a_stalled_reliable_consumer_does_not_freeze_the_endpoint` asserts the
//! behaviour the endpoint is supposed to have, which is why it fails today and
//! is marked `#[ignore]`. `a_healthy_consumer_keeps_the_endpoint_serving` is
//! the positive control: same harness, nothing stalled, and it must pass.

use std::time::Duration;

use protofish4::proto::codec::encode_body;
use protofish4::proto::crypto;
use protofish4::proto::frame::Body;
use protofish4::proto::header::Header;
use protofish4::proto::types::Direction;
use protofish4::{Endpoint, ReceiverConfig, RequestId, SessionKey, TimestampMs};
use tokio::net::UdpSocket;

fn fresh_key() -> SessionKey {
    SessionKey::from_bytes(&protofish4::random_key()).unwrap()
}

fn seal_data(key: &SessionKey, id: RequestId, seq: u32, ts_ms: u64, len: usize) -> Vec<u8> {
    let body = Body::Data { ts: TimestampMs(ts_ms), payload: vec![7u8; len] };
    let header = Header::new(body.kind(), id, seq);
    let plaintext = encode_body(&body).unwrap();
    crypto::seal(key, header, Direction::Send, &plaintext).unwrap()
}

/// Drive 300 in-order frames at one armed request.
///
/// The receiver's reliable channel holds 256 frames, so with nobody reading it
/// the 257th `rel_tx.send(..).await` is the one that parks the datagram loop.
async fn flood(tap: &UdpSocket, key: &SessionKey, id: RequestId, frames: u32) {
    for seq in 1..=frames {
        tap.send(&seal_data(key, id, seq, seq as u64 * 20, 60)).await.unwrap();
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
#[ignore = "reproduces the endpoint-wide freeze: receiver.rs awaits rel_tx.send under the entries lock"]
async fn a_stalled_reliable_consumer_does_not_freeze_the_endpoint() {
    let endpoint = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let sink = endpoint.local_addr().unwrap();
    tokio::spawn({
        let e = std::sync::Arc::clone(&endpoint);
        async move {
            let _ = e.run().await;
        }
    });

    let cfg = ReceiverConfig::audio_engine();

    // Transfer A: armed, and its reliable stream is never read. The streams are
    // kept alive so the send blocks rather than failing.
    let id_a = RequestId::random();
    let key_a = fresh_key();
    let (_armed_a, _streams_a) = endpoint.arm(id_a, key_a.clone(), cfg.clone()).await.unwrap();

    let tap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tap.connect(sink).await.unwrap();
    flood(&tap, &key_a, id_a, 300).await;

    // Give the datagram loop time to reach the blocking send.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut blockers: Vec<String> = Vec::new();

    // Transfer B is a different request on the same socket and the same
    // endpoint. Arming it takes the same `entries` lock the flooded transfer is
    // holding, so even this can fail — in the engine that means `request_audio`
    // never returns.
    let id_b = RequestId::random();
    let key_b = fresh_key();
    let mut streams_b = match tokio::time::timeout(
        Duration::from_secs(2),
        endpoint.arm(id_b, key_b.clone(), cfg),
    )
    .await
    {
        Ok(Ok((_armed_b, streams_b))) => Some(streams_b),
        Ok(Err(e)) => {
            blockers.push(format!("arm() failed: {e}"));
            None
        }
        Err(_) => {
            blockers.push(
                "Endpoint::arm() blocked for 2s: the entries lock is held by the stalled transfer"
                    .to_string(),
            );
            None
        }
    };

    if let Some(streams_b) = streams_b.as_mut() {
        tap.send(&seal_data(&key_b, id_b, 1, 20, 60)).await.unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(2), streams_b.unrel.recv())
            .await
            .ok()
            .flatten();
        if delivered.is_none() {
            blockers.push(
                "transfer B received no frame within 2s: the endpoint stopped reading its socket"
                    .to_string(),
            );
        }
    }

    // Timers run behind the same mutex, so they are stopped too.
    if tokio::time::timeout(Duration::from_millis(500), endpoint.tick()).await.is_err() {
        blockers.push(
            "Endpoint::tick() blocked for 500ms: acks, NACK retries and the idle timeout are \
             stopped for every armed transfer"
                .to_string(),
        );
    }

    assert!(
        blockers.is_empty(),
        "the endpoint froze for every transfer because one reliable consumer was not draining \
         (receiver.rs:263 holds the entries lock across receiver.rs:365): {}",
        blockers.join(" | ")
    );
}

/// Positive control: the same harness with nothing stalled must serve the
/// second transfer. If this fails, the reproduction above proves nothing.
#[tokio::test]
async fn a_healthy_consumer_keeps_the_endpoint_serving() {
    let endpoint = Endpoint::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let sink = endpoint.local_addr().unwrap();
    tokio::spawn({
        let e = std::sync::Arc::clone(&endpoint);
        async move {
            let _ = e.run().await;
        }
    });

    let cfg = ReceiverConfig::audio_engine();

    let id_a = RequestId::random();
    let key_a = fresh_key();
    let (_armed_a, mut streams_a) = endpoint.arm(id_a, key_a.clone(), cfg.clone()).await.unwrap();
    tokio::spawn(async move {
        // A consumer that keeps up.
        while streams_a.rel.recv().await.is_some() {}
    });

    let tap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tap.connect(sink).await.unwrap();
    flood(&tap, &key_a, id_a, 300).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let id_b = RequestId::random();
    let key_b = fresh_key();
    let (_armed_b, mut streams_b) = endpoint.arm(id_b, key_b.clone(), cfg).await.unwrap();
    tap.send(&seal_data(&key_b, id_b, 1, 20, 60)).await.unwrap();

    let delivered = tokio::time::timeout(Duration::from_secs(2), streams_b.unrel.recv()).await;
    assert!(matches!(delivered, Ok(Some(_))), "a second transfer got no frame with nothing stalled");
    assert!(tokio::time::timeout(Duration::from_millis(500), endpoint.tick()).await.is_ok());
}
