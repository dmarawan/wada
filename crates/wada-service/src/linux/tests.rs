use super::registry::Identity;
use super::survey::Partition;
use super::*;
use std::process::Command;

const ID: &str = "0123456789abcdef0123456789abcdef";

fn consent() -> Consent {
    let partitions = vec![
        Partition {
            slot: 1,
            guid: "real-esp".into(),
            device: "7:8".into(),
            offset: 1024,
            length: 8192,
            writable: false,
        },
        Partition {
            slot: 3,
            guid: "system".into(),
            device: "7:9".into(),
            offset: 16384,
            length: 8192,
            writable: true,
        },
    ];
    let plan = Summary {
        wwid: "wwid-A".into(),
        device: "7:0".into(),
        disk: "disk".into(),
        sequence: 123,
        gpt_sha256: "table".into(),
        geometry: [1 << 30, 512, 4096],
        rules: policy::rules("wwid-A", ID, &partitions).unwrap(),
        partitions,
        esp: Identity {
            device: 1,
            inode: 20,
            length: 8192,
        },
        esp_sha256: "sha".into(),
        prepare_sha256: "prepared".into(),
        source_generation: "gen".into(),
        private_guid: "private-esp".into(),
        esp_slot: 1,
        memory_mib: 4096,
        vcpus: 2,
        network: Default::default(),
        metadata_sha256: ["head".into(), "tail".into()],
    };
    Consent::new(
        ID.into(),
        "a".repeat(32),
        Caller {
            uid: 1000,
            session: "a".into(),
            pid: 42,
            start_ticks: 88,
        },
        100,
        plan,
    )
}

#[test]
fn rejects_untyped_arguments_paths_malformed_ids_and_trailing_data() {
    for op in ["prepare-plan", "stop", "status", "confirm-start"] {
        let mut msg = json!({"op":op,"id":ID});
        if op == "confirm-start" {
            msg["digest"] = json!("a".repeat(64))
        }
        let bytes = serde_json::to_vec(&msg).unwrap();
        parse(&bytes).unwrap();
        assert!(parse(&[bytes.clone(), bytes].concat()).is_err());
        for key in [
            "path", "command", "shell", "table", "qemu", "firmware", "uid", "expires", "session",
            "fd",
        ] {
            let mut bad = msg.clone();
            bad[key] = json!("untrusted");
            assert!(parse(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
        for id in [
            "",
            "../private",
            "/dev/foreign",
            "--help",
            "x0123456789abcdef0123456789abcde",
        ] {
            msg["id"] = json!(id);
            assert!(parse(&serde_json::to_vec(&msg).unwrap()).is_err());
        }
    }
    for cmd in [
        json!({"op":"start","id":ID}),
        json!({"op":"confirm-start","id":ID}),
        json!({"op":"confirm-start","id":ID,"digest":"short"}),
    ] {
        assert!(parse(&serde_json::to_vec(&cmd).unwrap()).is_err());
    }
    assert!(parse(&[b' '; 257]).is_err());
}

#[test]
fn one_use_even_on_denial_and_bound_to_caller_time_and_layout() -> Result<()> {
    let c = consent();
    let digest = c.digest()?;
    let caller = &c.caller;
    c.check(caller, &digest, 99)?;
    assert!(c.check(caller, &digest, 100).is_err());
    for other in [
        Caller {
            uid: 1001,
            ..caller.clone()
        },
        Caller {
            session: "b".into(),
            ..caller.clone()
        },
        Caller {
            pid: 133,
            ..caller.clone()
        },
        Caller {
            start_ticks: 89,
            ..caller.clone()
        },
    ] {
        assert!(c.check(&other, &digest, 99).is_err());
    }
    let mut drift = c.clone();
    drift.plan.partitions[1].offset += 512;
    assert!(drift.check(caller, &digest, 99).is_err());
    for token in ["wrong", &digest] {
        // A fresh directory each round: another test's fork can briefly
        // share the previous round's lock file until its child execs.
        let dir = tempfile::tempdir()?;
        let item = Pending {
            consent: c.clone(),
            lock: Lock::reserve(dir.path(), &c.plan.wwid)?,
        };
        let mut plans = HashMap::from([(ID.to_owned(), item)]);
        assert_eq!(
            take_once(&mut plans, ID, caller, token, 99).is_ok(),
            token == digest
        );
        assert!(take_once(&mut plans, ID, caller, &digest, 99).is_err());
    }
    Ok(())
}

#[test]
fn disk_lock_and_live_owner_block_recovery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let c = consent();
    let lock = Lock::reserve(dir.path(), &c.plan.wwid)?;
    assert!(Lock::reserve(dir.path(), &c.plan.wwid).is_err());
    Lock::reserve(dir.path(), "unrelated")?;
    let mut record = Record::intent(c)?;
    lock.save(&record)?;
    assert!(lock.transition(&mut record, Phase::Released).is_err());
    drop(lock);
    assert!(registry::reconcile(dir.path()).is_err());
    assert_eq!(registry::records(dir.path())?[0].phase, Phase::Intent);
    Ok(())
}

#[test]
fn crash_after_each_durable_transition() -> Result<()> {
    use Phase::*;
    let phases = [
        Intent,
        Suppressed,
        PrimaryCreated,
        Staged,
        Binding,
        Inactive,
        Claimed,
        Verified,
        Starting,
        Paused,
        Running,
        Stopping,
        Releasing,
        Released,
    ];
    if let Some(temp) = std::env::var_os("WADA_TEST_REGISTRY_CHILD") {
        let at: usize = std::env::var("WADA_TEST_EXIT_AFTER")?.parse()?;
        let mut record = Record::intent(consent())?;
        let lock = Lock::reserve(Path::new(&temp), &record.consent.plan.wwid)?;
        lock.save(&record)?;
        for &phase in phases.iter().skip(1).take(at) {
            if phase == PrimaryCreated {
                record.primary = Some(Identity {
                    device: 1,
                    inode: 21,
                    length: 1 << 20,
                });
            }
            if phase == Staged {
                record.backup = Some(Identity {
                    device: 1,
                    inode: 22,
                    length: 1 << 20,
                });
            }
            lock.transition(&mut record, phase)?;
        }
        // Terminate while holding the lock, without running destructors.
        std::process::exit(75);
    }
    for (i, phase) in phases.into_iter().enumerate() {
        let dir = tempfile::tempdir()?;
        let status = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "linux::tests::crash_after_each_durable_transition",
            ])
            .env("WADA_TEST_REGISTRY_CHILD", dir.path())
            .env("WADA_TEST_EXIT_AFTER", i.to_string())
            .status()?;
        assert_eq!(status.code(), Some(75));
        assert_eq!(registry::records(dir.path())?[0].phase, phase);
        registry::reconcile(dir.path())?;
        registry::reconcile(dir.path())?;
        let records = registry::records(dir.path())?;
        let recovered = &records[0];
        assert_eq!(
            recovered.phase,
            if phase == Released {
                Released
            } else {
                Quarantined
            }
        );
        assert_eq!(recovered.primary.is_some(), i >= 2);
        assert_eq!(recovered.backup.is_some(), i >= 3);
        assert_eq!(
            Lock::reserve(dir.path(), "wwid-A").is_ok(),
            phase == Released
        );
    }
    Ok(())
}

#[test]
fn prior_boot_or_reused_pid_never_releases_a_disk() -> Result<()> {
    for field in ["boot", "ticks"] {
        let dir = tempfile::tempdir()?;
        let lock = Lock::reserve(dir.path(), "wwid-A")?;
        let mut data = serde_json::to_value(Record::intent(consent())?)?;
        data["owner"][field] = if field == "boot" {
            json!("prior-boot")
        } else {
            json!(u64::MAX)
        };
        lock.save(&serde_json::from_value(data)?)?;
        drop(lock);
        registry::reconcile(dir.path())?;
        assert_eq!(registry::records(dir.path())?[0].phase, Phase::Quarantined);
    }
    Ok(())
}

#[test]
fn only_guest_slots_are_selected_and_no_rule_injection_is_possible() {
    let c = consent();
    assert!(c.plan.rules.contains("ATTR{partition}==\"3\""));
    assert!(!c.plan.rules.contains("ATTR{partition}==\"1\""));
    for id in [
        "",
        "..",
        "device/*",
        "bad\nrule",
        "\\",
        "a\", RUN+=\"stuff",
        "x?",
    ] {
        assert!(policy::rules(id, ID, &c.plan.partitions).is_err());
    }
}
