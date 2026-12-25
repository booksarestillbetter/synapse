//! The queue / sequential / reannounce / tracker-replacement / blocklist RPCs, over a real
//! gRPC connection to a real engine.

use diskio::DiskEngine;
use std::sync::Arc;
use std::time::Duration;
use synapse_engine::SwarmEngine;
use synapse_rpc::proto_v2::synapse_control_client::SynapseControlClient;
use synapse_rpc::proto_v2::synapse_control_server::SynapseControlServer;
use synapse_rpc::proto_v2::*;
use synapse_rpc::{EventBus, SynapseService};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_stream::StreamExt;

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccc";

async fn start() -> (
    SynapseControlClient<tonic::transport::Channel>,
    Arc<SwarmEngine>,
) {
    let disk = Arc::new(DiskEngine::auto().await);
    let swarm = Arc::new(SwarmEngine::new(disk, [0x07; 20]));
    swarm.settings().write().download_dir = std::path::PathBuf::from("/tmp/downloads");
    let service =
        SynapseService::new(Arc::new(EventBus::new(256))).with_swarm_engine(swarm.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(SynapseControlServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let client = SynapseControlClient::connect(format!("http://{addr}"))
        .await
        .unwrap();
    (client, swarm)
}

async fn add(client: &mut SynapseControlClient<tonic::transport::Channel>, hash: &str) {
    let magnet =
        format!("magnet:?xt=urn:btih:{hash}&dn=T&tr=http://tracker.example.com:80/announce");
    let r = client
        .add_torrent(AddTorrentRequest {
            source: Some(add_torrent_request::Source::MagnetUri(magnet)),
            download_dir: Some("/tmp/downloads".into()),
            start_paused: Some(false),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success);
}

fn hex(h: &str) -> [u8; 20] {
    let mut out = [0u8; 20];
    out.copy_from_slice(&::hex::decode(h).unwrap());
    out
}

#[tokio::test]
async fn capabilities_advertise_the_new_operations() {
    let (mut client, _swarm) = start().await;
    let caps = client
        .get_capabilities(Empty {})
        .await
        .unwrap()
        .into_inner();
    for f in [
        "queue_move_v1",
        "sequential_download_v1",
        "reannounce_v1",
        "replace_trackers_v1",
        "ip_filter_reload_v1",
        "super_seeding_v1",
        "first_last_piece_priority_v1",
        "torrent_metadata_v1",
        "torrent_export_v1",
    ] {
        assert!(caps.features.iter().any(|x| x == f), "missing {f}");
    }
}

#[tokio::test]
async fn queue_moves_reorder_positions_and_the_torrent_list_reports_them() {
    let (mut client, swarm) = start().await;
    for h in [A, B, C] {
        add(&mut client, h).await;
    }
    let pos = swarm.queue_positions();
    assert_eq!(
        (pos[&hex(A)], pos[&hex(B)], pos[&hex(C)]),
        (0, 1, 2),
        "adds queue in the order they were made, even within the same second"
    );

    let r = client
        .move_in_queue(MoveInQueueRequest {
            hashes: vec![C.into()],
            direction: move_in_queue_request::Direction::Top as i32,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success);
    let pos = swarm.queue_positions();
    assert_eq!((pos[&hex(C)], pos[&hex(A)], pos[&hex(B)]), (0, 1, 2));

    // The list a client subscribes to carries the same positions.
    let mut stream = client
        .subscribe_torrents(SubscribeTorrentsRequest {
            chunk_size: 10,
            flush_window_ms: 50,
        })
        .await
        .unwrap()
        .into_inner();
    let mut seen = std::collections::HashMap::new();
    while seen.len() < 3 {
        let ev = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("snapshot arrives")
            .unwrap()
            .unwrap();
        if let Some(torrent_list_event::Event::Snapshot(chunk)) = ev.event {
            for t in chunk.items {
                seen.insert(t.hash, t.queue_position);
            }
        }
    }
    assert_eq!((seen[C], seen[A], seen[B]), (0, 1, 2));

    let r = client
        .move_in_queue(MoveInQueueRequest {
            hashes: vec!["dddddddddddddddddddddddddddddddddddddddd".into()],
            direction: move_in_queue_request::Direction::Down as i32,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !r.success,
        "unknown torrent is reported, not silently accepted"
    );
}

#[tokio::test]
async fn sequential_download_toggles_per_torrent() {
    let (mut client, swarm) = start().await;
    add(&mut client, A).await;
    add(&mut client, B).await;

    let r = client
        .set_sequential_download(SequentialDownloadRequest {
            hashes: vec![A.into()],
            enabled: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success);
    assert!(swarm.is_sequential(&hex(A)));
    assert!(!swarm.is_sequential(&hex(B)));

    client
        .set_sequential_download(SequentialDownloadRequest {
            hashes: vec![A.into()],
            enabled: false,
        })
        .await
        .unwrap();
    assert!(!swarm.is_sequential(&hex(A)));

    let r = client
        .set_sequential_download(SequentialDownloadRequest {
            hashes: vec!["dddddddddddddddddddddddddddddddddddddddd".into()],
            enabled: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!r.success);
}

#[tokio::test]
async fn replacing_trackers_changes_what_the_torrent_announces_to() {
    let (mut client, swarm) = start().await;
    add(&mut client, A).await;

    let urls = |swarm: &SwarmEngine| -> Vec<String> {
        let mut v: Vec<String> = swarm
            .get_tracker_reports(&hex(A))
            .into_iter()
            .map(|r| r.url)
            .filter(|u| u.contains("example"))
            .collect();
        v.sort();
        v
    };
    assert_eq!(urls(&swarm), ["http://tracker.example.com/announce"]);

    let r = client
        .replace_trackers(ReplaceTrackersRequest {
            hash: A.into(),
            trackers: vec![
                "http://new.example.org:8080/announce".into(),
                "not a url".into(),
                "http://new.example.org:8080/announce".into(),
            ],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success);
    // replace_trackers drops the old tracker's report synchronously, but the new tracker's
    // report only appears once the announce it just queued (reannounce() -> the background
    // announce scheduler) actually runs - a real but normally-sub-millisecond gap that a
    // loaded CI runner can occasionally lose a race against. Poll instead of asserting once.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let got = urls(&swarm);
        if got == ["http://new.example.org:8080/announce"] {
            break;
        }
        if std::time::Instant::now() >= deadline {
            assert_eq!(got, ["http://new.example.org:8080/announce"]);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Nothing usable in the list is an error, and leaves the current trackers alone.
    let r = client
        .replace_trackers(ReplaceTrackersRequest {
            hash: A.into(),
            trackers: vec!["nope".into()],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!r.success);

    // An empty list puts the torrent's own trackers back.
    let r = client
        .replace_trackers(ReplaceTrackersRequest {
            hash: A.into(),
            trackers: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success);
    assert_eq!(urls(&swarm), ["http://tracker.example.com/announce"]);
}

#[tokio::test]
async fn reannounce_targets_announcing_torrents_only() {
    let (mut client, _swarm) = start().await;
    add(&mut client, A).await;

    let r = client
        .reannounce_torrents(TorrentHashesRequest {
            hashes: vec![A.into()],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success, "{:?}", r.error);

    let r = client
        .reannounce_torrents(TorrentHashesRequest {
            hashes: vec!["dddddddddddddddddddddddddddddddddddddddd".into()],
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!r.success);
}

#[tokio::test]
async fn reloading_the_ip_filter_rereads_the_blocklist_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ipfilter.dat");
    std::fs::write(&path, "001.002.003.000 - 001.002.003.255 , 000 , test\n").unwrap();

    let (mut client, swarm) = start().await;
    swarm.load_ip_filter_config(&["10.0.0.0/8".to_string()], Some(&path));
    let base = swarm.ip_filter().read().total_rules();
    assert!(base >= 2);

    std::fs::write(
        &path,
        "001.002.003.000 - 001.002.003.255 , 000 , test\n\
         004.005.006.000 - 004.005.006.255 , 000 , test\n",
    )
    .unwrap();
    let r = client
        .reload_ip_filter(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.rules as usize, base + 1);
    assert!(swarm
        .ip_filter()
        .read()
        .is_blocked("4.5.6.7".parse().unwrap()));
}

#[tokio::test]
async fn a_pushed_filter_adds_to_the_configured_one_and_survives_a_restart() {
    let (mut client, swarm) = start().await;
    let file = std::env::temp_dir().join(format!("synapse-pushed-{}.bin", std::process::id()));
    swarm.restore_pushed_ip_filter(file.clone());
    swarm.load_ip_filter_config(&["192.0.2.0/24".into()], None);
    let blocked = |s: &SwarmEngine, ip: &str| s.ip_filter().read().is_blocked(ip.parse().unwrap());

    let v6 = |a: &str| a.parse::<std::net::Ipv6Addr>().unwrap().octets();
    let push = SetIpFilterRequest {
        v4_ranges: vec![4, 5, 6, 0, 4, 5, 6, 255],
        v6_ranges: [v6("2001:db8::"), v6("2001:db8::ff")].concat(),
    };
    let r = client
        .set_ip_filter(push.clone())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(r.rules, 3);
    for ip in ["4.5.6.0", "4.5.6.255", "2001:db8::7", "192.0.2.9"] {
        assert!(blocked(&swarm, ip), "{ip}");
    }
    assert!(!blocked(&swarm, "4.5.7.0") && !blocked(&swarm, "2001:db8::100"));

    // Cut-off data changes nothing.
    let bad = SetIpFilterRequest {
        v4_ranges: vec![1, 2, 3],
        v6_ranges: vec![],
    };
    assert!(client.set_ip_filter(bad).await.is_err());
    assert!(blocked(&swarm, "4.5.6.7"));

    // A new daemon finds it again.
    let (mut client, swarm) = start().await;
    swarm.restore_pushed_ip_filter(file.clone());
    swarm.load_ip_filter_config(&["192.0.2.0/24".into()], None);
    assert!(blocked(&swarm, "4.5.6.7") && blocked(&swarm, "2001:db8::7"));

    // Removing it leaves the configured ranges.
    let empty = SetIpFilterRequest::default();
    client.set_ip_filter(empty).await.unwrap();
    assert!(!blocked(&swarm, "4.5.6.7") && blocked(&swarm, "192.0.2.9"));
    assert!(!file.exists());
}

#[tokio::test]
async fn super_seeding_and_first_last_priority_toggle_the_torrent_handle() {
    let (mut client, swarm) = start().await;
    add(&mut client, A).await;

    let r = client
        .set_super_seeding(SuperSeedingRequest {
            hashes: vec![A.into()],
            enabled: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success, "{:?}", r.error);
    let handle = swarm.get_torrent(&hex(A)).unwrap();
    assert!(handle
        .super_seeding
        .load(std::sync::atomic::Ordering::Relaxed));

    let r = client
        .set_first_last_piece_priority(FirstLastPiecePriorityRequest {
            hashes: vec![A.into()],
            enabled: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success, "{:?}", r.error);
    assert!(handle
        .first_last_piece_priority
        .load(std::sync::atomic::Ordering::Relaxed));

    // Unknown hash is reported as not found, not silently ignored.
    let r = client
        .set_super_seeding(SuperSeedingRequest {
            hashes: vec!["dddddddddddddddddddddddddddddddddddddddd".into()],
            enabled: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!r.success);
}

#[tokio::test]
async fn torrent_metadata_patch_sets_clears_and_leaves_fields_alone() {
    let (mut client, swarm) = start().await;
    add(&mut client, A).await;

    // Set category, tags, and both limits.
    let r = client
        .update_torrent_metadata(UpdateTorrentMetadataRequest {
            hash: A.into(),
            category: Some("movies".into()),
            tags: Some(TagsPatch {
                tags: vec!["4k".into(), "keep".into()],
            }),
            seed_ratio_limit: Some(OptionalDouble { value: Some(2.0) }),
            seed_time_limit_secs: Some(OptionalUint64 { value: Some(3600) }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success, "{:?}", r.error);
    assert_eq!(r.category.as_deref(), Some("movies"));
    assert_eq!(r.tags, vec!["4k".to_string(), "keep".to_string()]);
    assert_eq!(r.seed_ratio_limit, Some(2.0));
    assert_eq!(r.seed_time_limit_secs, Some(3600));

    // Patch only the ratio limit (clear it) — category/tags/time-limit must be untouched.
    let r = client
        .update_torrent_metadata(UpdateTorrentMetadataRequest {
            hash: A.into(),
            category: None,
            tags: None,
            seed_ratio_limit: Some(OptionalDouble { value: None }),
            seed_time_limit_secs: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.success, "{:?}", r.error);
    assert_eq!(
        r.category.as_deref(),
        Some("movies"),
        "category must survive a patch that doesn't mention it"
    );
    assert_eq!(
        r.tags,
        vec!["4k".to_string(), "keep".to_string()],
        "tags must survive a patch that doesn't mention them"
    );
    assert_eq!(r.seed_ratio_limit, None, "explicit clear must take effect");
    assert_eq!(
        r.seed_time_limit_secs,
        Some(3600),
        "time limit must survive a patch that doesn't mention it"
    );

    let handle = swarm.get_torrent(&hex(A)).unwrap();
    let meta = handle.metadata.read();
    assert_eq!(meta.category.as_deref(), Some("movies"));
    assert_eq!(meta.seed_ratio_limit, None);
    assert_eq!(meta.seed_time_limit_secs, Some(3600));
}

#[tokio::test]
async fn exporting_an_unknown_torrent_fails_cleanly() {
    let (mut client, _swarm) = start().await;
    let r = client
        .export_torrent(ExportTorrentRequest {
            hash: "dddddddddddddddddddddddddddddddddddddddd".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!r.success);
    assert!(r.torrent_bytes.is_empty());
}
