//! Read the Windows preparation's receipt from the selected installation. The journal also
//! contains intents, so check actual boot and power settings independently.
use super::ValidatedLayout;
use crate::{
    bcd::hive::{self, HiveError},
    ntfs::{NtfsError, preparation_file},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Ntfs(#[from] NtfsError),
    #[error(transparent)]
    Hive(#[from] HiveError),
    #[error(
        "missing, interrupted or stale Windows preparation. Run wada prepare on native Windows and shut down fully"
    )]
    Incomplete,
}
type Result<T> = std::result::Result<T, Error>;

fn dword(bytes: &[u8], path: &[&str], name: &str) -> Result<u32> {
    let v = hive::value_at(bytes, path, name)?;
    if v.kind != 4 {
        return Err(Error::Incomplete);
    }
    Ok(u32::from_le_bytes(
        v.data
            .as_slice()
            .try_into()
            .map_err(|_| Error::Incomplete)?,
    ))
}

fn verify(journal: &[u8], system: &[u8]) -> Result<(String, String)> {
    let log: Value = serde_json::from_slice(journal).map_err(|_| Error::Incomplete)?;
    let steps = log["changes"].as_array().ok_or(Error::Incomplete)?;
    let mut sequence = steps.as_slice();
    // Each package was staged only if absent, and the guest tools only if the
    // media had them, always in this order.
    for driver in ["Viostor", "NetKvm", "VioSerial", "Qxl"] {
        if let Some(step) = sequence.first()
            && step["Stage"]["package"]["driver"] == driver
        {
            if !step["Stage"]["published"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
            {
                return Err(Error::Incomplete);
            }
            sequence = &sequence[1..];
        }
    }
    let (step, tail) = sequence.split_first().ok_or(Error::Incomplete)?;
    let boot = &step["Boot"];
    let path = boot["image"].as_str().ok_or(Error::Incomplete)?;
    let digest = boot["storage"]["sys_hash"]
        .as_str()
        .ok_or(Error::Incomplete)?;
    let lower = path.to_ascii_lowercase();
    let dir = lower
        .strip_prefix(r"\systemroot\system32\driverstore\filerepository\")
        .and_then(|s| s.strip_suffix(r"\viostor.sys"))
        .ok_or(Error::Incomplete)?;
    if boot["storage"]["driver"] != "Viostor"
        || !dir.starts_with("viostor.inf_amd64_")
        || !dir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
        || digest.len() != 64
        || !digest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Incomplete);
    }
    match tail {
        [] => (),
        [power]
            if power["Power"]["after"]["fast_startup"] == 0
                && power["Power"]["after"]["enabled"] == 0
                && power["Power"]["after"]["active_file_type"] == 0 => {}
        _ => return Err(Error::Incomplete),
    }
    let n = dword(system, &["Select"], "Current")?;
    if !(1..=999).contains(&n) || dword(system, &["Select"], "Default")? != n {
        return Err(Error::Incomplete);
    }
    let set = format!("ControlSet{n:03}");
    let service = [set.as_str(), "Services", "viostor"];
    let image = hive::value_at(system, &service, "ImagePath")?;
    let wanted: Vec<u8> = path
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    if image.kind != 2
        || image.data != wanted
        || dword(system, &service, "Start")? != 0
        || dword(system, &service, "Type")? != 1
        || dword(system, &[&set, "Services", "viostor", "StartOverride"], "0")? != 0
        || dword(system, &[&set, "Control", "Power"], "HibernateEnabled")? != 0
        || dword(
            system,
            &[&set, "Control", "Session Manager", "Power"],
            "HiberbootEnabled",
        )? != 0
    {
        return Err(Error::Incomplete);
    }
    Ok((dir.into(), digest.into()))
}

/// Fingerprint a live, complete preparation. Neither hive is mounted,
/// repaired or replayed. A dirty hive blocks the handoff.
pub fn fingerprint(source: &mut (impl Read + Seek), layout: &ValidatedLayout) -> Result<String> {
    let part = layout
        .table()
        .partitions
        .iter()
        .find(|p| p.unique_guid == layout.installation().system)
        .ok_or(Error::Incomplete)?;
    let l = layout.kernel().geometry.logical;
    let mut get = |path: &[&str]| preparation_file(source, part.offset(l), part.size(l), path);
    let journal = hive::value_at(
        &get(&["Windows", "System32", "config", "SOFTWARE"])?,
        &[],
        "Wada.Prepare.v1",
    )?;
    if journal.kind != 3 || journal.data.len() > 16384 {
        return Err(Error::Incomplete);
    }
    let (dir, digest) = verify(
        &journal.data,
        &get(&["Windows", "System32", "config", "SYSTEM"])?,
    )?;
    let sys = get(&[
        "Windows",
        "System32",
        "DriverStore",
        "FileRepository",
        &dir,
        "viostor.sys",
    ])?;
    if format!("{:x}", Sha256::digest(sys)) != digest {
        return Err(Error::Incomplete);
    }
    Ok(format!("{:x}", Sha256::digest(journal.data)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bcd::fixture::{hive, node, utf16z};
    use serde_json::json;
    #[test]
    fn preparation_requires_service_and_power_evidence() {
        let image =
            r"\SystemRoot\System32\DriverStore\FileRepository\viostor.inf_amd64_abc\viostor.sys";
        let bytes = |start: u32, hiber: u32| {
            hive(
                &node("SYSTEM")
                    .child(
                        node("Select")
                            .value("Current", 4, 1u32.to_le_bytes().to_vec())
                            .value("Default", 4, 1u32.to_le_bytes().to_vec()),
                    )
                    .child(
                        node("ControlSet001")
                            .child(
                                node("Services").child(
                                    node("viostor")
                                        .value("Type", 4, 1u32.to_le_bytes().to_vec())
                                        .value("Start", 4, start.to_le_bytes().to_vec())
                                        .value("ImagePath", 2, utf16z(image))
                                        .child(node("StartOverride").value("0", 4, vec![0; 4])),
                                ),
                            )
                            .child(
                                node("Control")
                                    .child(node("Power").value(
                                        "HibernateEnabled",
                                        4,
                                        hiber.to_le_bytes().to_vec(),
                                    ))
                                    .child(node("Session Manager").child(node("Power").value(
                                        "HiberbootEnabled",
                                        4,
                                        vec![0; 4],
                                    ))),
                            ),
                    ),
            )
        };
        let mut log = json!({"changes":[{"Boot":{"image":image,"storage":{"driver":"Viostor","sys_hash":"a".repeat(64)}}}]});
        let good = log.to_string();
        assert!(verify(good.as_bytes(), &bytes(0, 0)).is_ok());
        assert!(verify(good.as_bytes(), &bytes(3, 0)).is_err());
        assert!(verify(good.as_bytes(), &bytes(0, 1)).is_err());
        log["changes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"Power":{"after":null}}));
        assert!(verify(log.to_string().as_bytes(), &bytes(0, 0)).is_err());
    }

    #[test]
    fn guest_tools_are_optional_but_ordered_and_received() {
        let image =
            r"\SystemRoot\System32\DriverStore\FileRepository\viostor.inf_amd64_abc\viostor.sys";
        let boot = json!({"Boot":{"image":image,"storage":{"driver":"Viostor","sys_hash":"a".repeat(64)}}});
        let stage = |driver: &str, published: Option<&str>| json!({"Stage":{"package":{"driver":driver},"published":published}});
        // Only the journal's shape is checked here; the hive is the same as above.
        let shape = |changes: Vec<Value>| -> bool {
            let log = json!({ "changes": changes }).to_string();
            !matches!(verify(log.as_bytes(), &[]), Err(Error::Incomplete))
        };
        let all = |d: &[&str]| {
            let mut v: Vec<_> = d.iter().map(|d| stage(d, Some("oem9.inf"))).collect();
            v.push(boot.clone());
            v
        };
        assert!(shape(all(&["Viostor", "NetKvm", "VioSerial", "Qxl"])));
        assert!(shape(all(&["Viostor", "Qxl"])));
        assert!(shape(all(&["VioSerial"])));
        assert!(!shape(all(&["Qxl", "VioSerial"])));
        assert!(!shape(all(&["Qxl", "Qxl"])));
        assert!(!shape(vec![stage("Qxl", None), boot.clone()]));
    }
}
