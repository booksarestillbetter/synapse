//! Data that went bad on a seed's disk is never uploaded, stops the torrent with an error, and
//! after a recheck is downloaded again and handed to the completion plugins once more.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use diskio::DiskEngine;
use sha1::{Digest, Sha1};
use synapse_bencode::BEncode;
use synapse_engine::{
    connect_with_mode, LifecycleConfig, LifecycleDispatcher, SessionStore, SwarmEngine, SwarmState,
};
use synapse_meta::Info;
use synapse_picker::Bitfield;
use synapse_wire::EncryptionMode;

const PIECE: usize = 16 * 1024;

fn torrent(data: &[u8]) -> Info {
    let pieces: Vec<u8> = data
        .chunks(PIECE)
        .flat_map(|c| Sha1::digest(c).to_vec())
        .collect();
    let d = BTreeMap::from([
        (b"name".to_vec(), BEncode::String(b"t.bin".to_vec())),
        (b"piece length".to_vec(), BEncode::Int(PIECE as i64)),
        (b"pieces".to_vec(), BEncode::String(pieces)),
        (b"length".to_vec(), BEncode::Int(data.len() as i64)),
    ]);
    Info::from_bencode(BEncode::Dict(BTreeMap::from([(
        b"info".to_vec(),
        BEncode::Dict(d),
    )])))
    .unwrap()
}

async fn engine(
    id: u8,
    dir: &Path,
    data: &[u8],
    seed: bool,
    staging: Option<&Path>,
) -> (Arc<SwarmEngine>, SocketAddr) {
    // A seed drops its piece hashes from memory; the saved torrent is where it gets them back.
    let store = SessionStore::new(dir.join("session")).unwrap();
    let mut e = SwarmEngine::new(Arc::new(DiskEngine::auto().await), [id; 20])
        .with_session_store(Arc::new(store));
    if let Some(staging) = staging {
        e = e.with_lifecycle(Arc::new(LifecycleDispatcher::new(LifecycleConfig {
            staging_dir: Some(staging.to_path_buf()),
            auto_hardlink: true,
            ..Default::default()
        })));
    }
    let e = Arc::new(e);
    let info = torrent(data);
    let have = seed.then(|| {
        let mut b = Bitfield::new(info.pieces() as usize);
        (0..info.pieces()).for_each(|p| b.set(p as usize));
        b
    });
    e.add_torrent(Arc::new(info), dir.to_path_buf(), have.as_ref());
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    e.clone().start_listener(addr).await.unwrap();
    (e, addr)
}

/// Keeps `from` connected to `to` until the test ends.
fn keep_connected(from: &Arc<SwarmEngine>, id: u8, to: SocketAddr, hash: [u8; 20]) {
    let from = from.clone();
    tokio::spawn(async move {
        loop {
            if let Some(tx) = from.get_or_wake_torrent(&hash) {
                let mode = EncryptionMode::PlaintextOnly;
                let _ = connect_with_mode(to, [id; 20], hash, false, tx, mode).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting: {what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_seed_stops_and_a_recheck_repairs_and_files_it_again() {
    let data: Vec<u8> = (0..6 * PIECE).map(|i| (i / 7 % 251) as u8).collect();
    let hash = torrent(&data).hash;
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let [damaged, leech, good, staging] = [0, 1, 2, 3].map(|i| dirs[i].path().to_path_buf());

    let mut bad = data.clone();
    bad[2 * PIECE + 500..2 * PIECE + 900].fill(0);
    std::fs::write(damaged.join("t.bin"), &bad).unwrap();
    std::fs::write(good.join("t.bin"), &data).unwrap();

    let (a, a_addr) = engine(0xA1, &damaged, &data, true, Some(&staging)).await;
    let (l, _) = engine(0xB2, &leech, &data, false, None).await;
    keep_connected(&l, 0xB2, a_addr, hash);
    let state = |e: &Arc<SwarmEngine>| e.wake_torrent(&hash).unwrap().stats.read().state.clone();

    until(
        "the damage is noticed",
        || matches!(state(&a), SwarmState::Error(m) if m.contains("Piece #2 is corrupt")),
    )
    .await;
    assert_ne!(state(&l), SwarmState::Seeding);
    let failed = l.global_metrics().hash_fails_total;
    assert_eq!(failed, 0, "no bad data was sent");
    assert!(!staging.join("t.bin").exists());

    let (_g, g_addr) = engine(0xC3, &good, &data, true, None).await;
    assert!(a.recheck_torrent(&hash));
    until("the bad piece is wanted again", || {
        state(&a) == SwarmState::Downloading
    })
    .await;
    keep_connected(&a, 0xA1, g_addr, hash);

    until("the repair is done", || state(&a) == SwarmState::Seeding).await;
    until("it's filed again", || {
        std::fs::read(staging.join("t.bin")).is_ok_and(|d| d == data)
    })
    .await;
    assert_eq!(std::fs::read(damaged.join("t.bin")).unwrap(), data);
    until("the other peer gets all of it", || {
        state(&l) == SwarmState::Seeding
    })
    .await;
}
