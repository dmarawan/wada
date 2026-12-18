use super::*;

fn settings() -> Settings<'static> {
    Settings {
        name: "Wada: Omarchy",
        memory_mib: 8192,
        cpus: 4,
        network: Network::Nat,
        boot_disk: false,
    }
}

fn value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key} = \"");
    let mut found = text.lines().filter_map(|l| l.strip_prefix(&prefix));
    let v = found.next()?.strip_suffix('"');
    assert!(found.next().is_none(), "{key} set twice");
    v
}

#[test]
fn the_vm_boots_uefi_from_the_descriptor_and_cannot_suspend_or_share() {
    let text = vmx(&settings()).unwrap();
    for (key, want) in [
        ("firmware", "efi"),
        ("uefi.secureBoot.enabled", "FALSE"),
        ("memsize", "8192"),
        ("numvcpus", "4"),
        ("sata0:0.deviceType", "rawDisk"),
        ("sata0:0.fileName", DESCRIPTOR),
        ("sata0:0.mode", "independent-persistent"),
        ("mks.enable3d", "TRUE"),
        ("virtualHW.version", "21"),
        ("svga.graphicsMemoryKB", "4194304"),
        ("snapshot.disabled", "TRUE"),
        ("suspend.disabled", "TRUE"),
        ("isolation.tools.hgfs.disable", "TRUE"),
        ("isolation.tools.dnd.disable", "TRUE"),
        ("sharedFolder.maxNum", "0"),
        ("ethernet0.present", "TRUE"),
        ("ethernet0.connectionType", "nat"),
        ("displayName", "Wada: Omarchy"),
    ] {
        assert_eq!(value(&text, key), Some(want), "{key}");
    }
    // The only disk is the descriptor; nothing else that VMware could
    // write is attached.
    let disks: Vec<_> = text.lines().filter(|l| l.contains(".fileName")).collect();
    assert_eq!(disks, [r#"sata0:0.fileName = "disk.vmdk""#]);
    assert!(!text.contains("sharedFolder0"));
    // Every line is `key = "value"`, each key once.
    let mut keys: Vec<_> = text
        .lines()
        .map(|l| l.split(" = ").next().unwrap())
        .collect();
    assert!(
        text.lines()
            .all(|l| l.split(" = \"").count() == 2 && l.ends_with('"'))
    );
    keys.sort_unstable();
    let n = keys.len();
    keys.dedup();
    assert_eq!(keys.len(), n);
}

#[test]
fn the_boot_disk_comes_after_the_shared_disk_and_keeps_no_writes() {
    let text = vmx(&Settings {
        boot_disk: true,
        ..settings()
    })
    .unwrap();
    let disks: Vec<_> = text.lines().filter(|l| l.contains(".fileName")).collect();
    assert_eq!(
        disks,
        [
            r#"sata0:0.fileName = "disk.vmdk""#,
            r#"sata0:1.fileName = "boot.vmdk""#
        ]
    );
    assert_eq!(
        value(&text, "sata0:1.mode"),
        Some("independent-nonpersistent")
    );
    assert_eq!(value(&text, "rtc.diffFromUTC"), Some("0"));
}

#[test]
fn no_network_means_no_adapter() {
    let text = vmx(&Settings {
        network: Network::Off,
        ..settings()
    })
    .unwrap();
    assert_eq!(value(&text, "ethernet0.present"), Some("FALSE"));
    assert_eq!(value(&text, "ethernet0.connectionType"), None);
}

#[test]
fn refuses_values_that_could_break_the_file() {
    for name in ["", "a\"b", "a|22b", "line\nbreak", &"x".repeat(65)] {
        let bad = Settings { name, ..settings() };
        assert_eq!(vmx(&bad), Err(VmxError::Name), "{name:?}");
    }
    for memory_mib in [0, 1023, 4097, 131_076] {
        let bad = Settings {
            memory_mib,
            ..settings()
        };
        assert_eq!(vmx(&bad), Err(VmxError::Memory), "{memory_mib}");
    }
    for cpus in [0, 65] {
        let bad = Settings { cpus, ..settings() };
        assert_eq!(vmx(&bad), Err(VmxError::Cpus));
    }
}

#[test]
fn reads_vmrun_list() {
    let vmx = r"C:\ProgramData\Wada\vmware\1a2b3c4d\wada.vmx";
    let running = "Total running VMs: 2\r\n\
        C:\\Users\\x\\Other\\other.vmx\r\n\
        c:\\programdata\\wada\\VMWARE\\1a2b3c4d\\wada.vmx\r\n";
    assert!(is_running(running, vmx));
    assert!(!is_running("Total running VMs: 0\r\n", vmx));
    let other = "Total running VMs: 1\nC:\\ProgramData\\Wada\\vmware\\1a2b3c4d\\wada.vmx.bak\n";
    assert!(!is_running(other, vmx));
    // A path in an error message before the count is not a running VM.
    assert!(!is_running(&format!("{vmx}\nTotal running VMs: 0\n"), vmx));
}

#[test]
fn notices_suspend_and_snapshot_files() {
    for name in ["wada.vmss", "WADA-Snapshot1.VMSN", "x.vmem"] {
        assert!(leftover_state(name), "{name}");
    }
    for name in [
        VMX,
        DESCRIPTOR,
        HEAD,
        TAIL,
        "wada.nvram",
        "vmware.log",
        "wada.vmsd",
    ] {
        assert!(!leftover_state(name), "{name}");
    }
}
