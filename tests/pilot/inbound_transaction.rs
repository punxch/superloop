//! Copied into a private extraction of the pinned tag as a test module only.
//! No supervisor loop, actor, claim, billing or receipt production.
use super::*;

#[test]
fn offline_inbound_controls() -> Result<()> {
    let requests: Vec<Request> = serde_json::from_slice(include_bytes!("vectors.json"))?;
    let window = "P0000000001";
    let mut store = Store::open(Path::new(":memory:"), window.into())?;
    let tools = Ready {
        a: true,
        ..Ready::default()
    };
    // This local seed never goes through the simulated client.
    let seed: Request = serde_json::from_value(json!({
        "protocol_version":1, "window":window, "request_id":"seed", "session":"pilot",
        "op":{"type":"submit","order":{"name":"临时限幅13","text":"按件限幅 13",
               "mode":"A","steps":[{"limit":13}]}}
    }))?;
    assert!(pilot::allowed(&seed));
    let seed_reply = store.accept("seed.txt", seed, &tools)?;
    assert_eq!(seed_reply.jobs, ["J001"]);
    assert!(seed_reply.receipt.is_none());

    let cases = [
        ("已暂停", 2, Phase::Paused, true),
        ("已暂停", 2, Phase::Paused, false),
        ("请求冲突", 2, Phase::Paused, false),
        ("控制版本冲突", 2, Phase::Paused, false),
        ("排队中，下步 A", 3, Phase::Queued, true),
        ("已暂停", 3, Phase::Queued, false),
        ("已取消", 4, Phase::Cancelled, true),
        ("原终态不变", 4, Phase::Cancelled, false),
    ];
    assert_eq!(requests.len(), cases.len());
    let mut first = None;
    for (i, (request, (text, version, phase, changes))) in
        requests.into_iter().zip(cases).enumerate()
    {
        assert!(request.valid(window) && pilot::allowed(&request));
        let mut other = request.clone();
        other.session = "other".into();
        assert!(!pilot::allowed(&other));
        let mut before = json!(store.book);
        let reply = store.accept(&format!("control{i}.txt"), request, &tools)?;
        assert_eq!(reply.result, text);
        assert!(reply.receipt.is_none());
        if i == 0 {
            first = Some(reply.clone());
        } else if i == 1 || i == 5 {
            assert_eq!(Some(&reply), first.as_ref());
        }
        if !changes {
            before["seq"] = json!(store.book.seq);
            assert_eq!(json!(store.book), before);
        }
        let job = &store.book.jobs["J001"];
        assert_eq!(job.state.phase, phase);
        assert_eq!(job.state.control, version);
        assert!(job.receipt.is_none() && job.proofs.is_empty() && job.tokens == 0);
        assert_eq!(store.book.ready.len(), usize::from(phase == Phase::Queued));
        assert!(store.book.active.is_none() && store.book.launches == 0);
    }
    for (table, expected) in [
        ("deliveries", 9),
        ("requests", 6),
        ("jobs", 1),
        ("attempts", 0),
        ("proofs", 0),
        ("receipts", 0),
    ] {
        let sql = format!("SELECT count(*) FROM {table}");
        assert_eq!(
            store.db.query_row(&sql, [], |r| r.get::<_, i64>(0))?,
            expected
        );
    }
    Ok(())
}
