mod auth;
mod mapping;
mod policy;
mod registry;
mod survey;
#[cfg(test)]
mod tests;
mod worker;

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wada_core::firewall::private::{PrivateDir, PrivateFile};

use auth::Caller;
use registry::{Lock, Phase, Record};
use survey::{Summary, Survey};

const REGISTRY: &str = "/var/lib/wada/registry";
const PRIVATE: &str = "/var/lib/wada/private";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "op", rename_all = "kebab-case")]
enum Request {
    PreparePlan { id: String },
    ConfirmStart { id: String, digest: String },
    Status { id: String },
    Stop { id: String },
}

fn parse(bytes: &[u8]) -> Result<Request> {
    ensure!(bytes.len() <= 256);
    let request: Request = serde_json::from_slice(bytes)?;
    let hex = |s: &str, size| {
        s.len() == size
            && s.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    };
    let id = match &request {
        Request::PreparePlan { id } | Request::Status { id } | Request::Stop { id } => id,
        Request::ConfirmStart { id, digest } => {
            ensure!(hex(digest, 64));
            id
        }
    };
    ensure!(hex(id, 32));
    Ok(request)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Consent {
    id: String,
    enrollment: String,
    caller: Caller,
    expires: u64,
    plan: Summary,
    dm_uuid: String,
    primary: String,
    backup: String,
    esp: String,
}

impl Consent {
    fn new(id: String, enrollment: String, caller: Caller, expires: u64, plan: Summary) -> Self {
        Self {
            dm_uuid: format!("WADA-{id}"),
            primary: format!("{id}-primary"),
            backup: format!("{id}-backup"),
            esp: format!("{enrollment}.esp"),
            id,
            enrollment,
            caller,
            expires,
            plan,
        }
    }

    fn digest(&self) -> Result<String> {
        let mut hash = Sha256::new();
        hash.update(b"wada.confirm-start.v1\0");
        hash.update(serde_json::to_vec(self)?);
        Ok(format!("{:x}", hash.finalize()))
    }

    fn check(&self, caller: &Caller, digest: &str, now: u64) -> Result<()> {
        ensure!(
            self.caller == *caller && self.expires > now && self.digest()? == digest,
            "invalid, expired or misattributed confirmation"
        );
        Ok(())
    }
}

struct Pending {
    consent: Consent,
    lock: Lock,
}

struct Staged {
    record: Record,
    lock: Lock,
    primary: PrivateFile,
    backup: PrivateFile,
    survey: Survey,
}

struct Service {
    pending: HashMap<String, Pending>,
    staged: HashMap<String, (Staged, mapping::Mapping, worker::Worker)>,
    private: PrivateDir,
}

fn take_once(
    pending: &mut HashMap<String, Pending>,
    id: &str,
    caller: &Caller,
    digest: &str,
    now: u64,
) -> Result<Pending> {
    // Consume before contacting polkit. A denial, timeout or later drift
    // requires a new plan and a fresh authorization.
    let item = pending.remove(id).context("unknown or consumed plan")?;
    item.consent.check(caller, digest, now)?;
    Ok(item)
}

impl Service {
    fn handle(&mut self, socket: &UnixStream, request: Request) -> Result<Value> {
        let caller = auth::caller(socket)?;
        let now = auth::now()?;
        self.pending.retain(|_, p| p.consent.expires > now);
        match request {
            Request::PreparePlan { id: enrollment } => {
                ensure!(self.pending.len() < 32);
                let config = survey::enroll(&enrollment, caller.uid)?;
                let lock = Lock::reserve(Path::new(REGISTRY), &config.wwid)?;
                let id = fs::read_to_string("/proc/sys/kernel/random/uuid")?
                    .trim()
                    .replace('-', "");
                let survey = survey::survey(&config, &enrollment, &id)?;
                let consent = Consent::new(
                    id.clone(),
                    enrollment,
                    caller,
                    auth::now()? + 90,
                    survey.summary,
                );
                let response = json!({"id":id,"digest":consent.digest()?,"expires_boottime":consent.expires,
                    "disk":consent.plan.disk, "wwid":consent.plan.wwid,"geometry":consent.plan.geometry,
                    "partitions":consent.plan.partitions,"private_esp_slot":consent.plan.esp_slot,
                    "warning":"Guest writes can destroy data on the writable partitions. All other source partitions are omitted."});
                self.pending.insert(id, Pending { consent, lock });
                Ok(response)
            }
            Request::ConfirmStart { id, digest } => {
                let Pending { consent, lock } =
                    take_once(&mut self.pending, &id, &caller, &digest, now)?;
                auth::authorize(socket, &consent)?;
                let config = survey::enroll(&consent.enrollment, caller.uid)?;
                let survey = survey::survey(&config, &consent.enrollment, &id)?;
                ensure!(survey.summary == consent.plan, "plan drift");
                consent.check(&auth::caller(socket)?, &digest, auth::now()?)?;
                let mut record = Record::intent(consent)?;
                lock.save(&record)?;
                // An error after Intent leaves an unreleased journal entry.
                // Recovery must never silently unguard a partially staged disk.
                policy::suppress(&record.consent.plan, &id)?;
                lock.transition(&mut record, Phase::Suppressed)?;
                let primary = self
                    .private
                    .create_read_only(&record.consent.primary, survey.plan.primary())?;
                record.primary = Some(primary.identity().into());
                lock.transition(&mut record, Phase::PrimaryCreated)?;
                let backup = self
                    .private
                    .create_read_only(&record.consent.backup, survey.plan.backup())?;
                record.backup = Some(backup.identity().into());
                lock.transition(&mut record, Phase::Staged)?;
                let mut stage = Staged {
                    record,
                    lock,
                    primary,
                    backup,
                    survey,
                };
                let map = match mapping::Mapping::acquire(&mut stage) {
                    Ok(map) => map,
                    Err(e) => {
                        stage.record.phase = Phase::Quarantined;
                        stage.lock.save(&stage.record)?;
                        return Err(e);
                    }
                };
                let paused = (|| -> Result<_> {
                    stage.lock.transition(&mut stage.record, Phase::Starting)?;
                    let worker = worker::Worker::spawn(
                        &stage.survey.layout,
                        stage.survey.private,
                        map.disk()?,
                        &Path::new("/var/lib/wada/vms").join(&id),
                    )?;
                    map.revalidate(&stage)?;
                    stage.lock.transition(&mut stage.record, Phase::Paused)?;
                    Ok(worker)
                })();
                let worker = match paused {
                    Ok(worker) => worker,
                    Err(e) => {
                        stage.record.phase = Phase::Quarantined;
                        stage.lock.save(&stage.record)?;
                        return Err(e);
                    }
                };
                self.staged.insert(id, (stage, map, worker));
                Ok(json!({"phase":Phase::Paused}))
            }
            Request::Status { id } => {
                if let Some(p) = self.pending.get(&id) {
                    ensure!(p.consent.caller == caller);
                    return Ok(json!({"phase":"Pending"}));
                }
                let r = registry::records(Path::new(REGISTRY))?
                    .into_iter()
                    .find(|r| r.consent.id == id && r.consent.caller.uid == caller.uid)
                    .context("unknown session")?;
                Ok(json!({"phase":r.phase}))
            }
            Request::Stop { id } => {
                if let Some(p) = self.pending.get(&id) {
                    ensure!(p.consent.caller == caller);
                    self.pending.remove(&id);
                    return Ok(json!({"phase":"Cancelled"}));
                }
                let owner = &self
                    .staged
                    .get(&id)
                    .context("unknown session")?
                    .0
                    .record
                    .consent
                    .caller;
                ensure!(owner.uid == caller.uid && owner.session == caller.session);
                let (mut stage, map, worker) = self.staged.remove(&id).context("session")?;
                let release = (|| -> Result<()> {
                    worker.close()?;
                    map.revalidate(&stage)?;
                    stage.lock.transition(&mut stage.record, Phase::Releasing)?;
                    map.release()
                })();
                if let Err(error) = release {
                    stage.record.phase = Phase::Quarantined;
                    stage.lock.save(&stage.record)?;
                    return Err(error);
                }
                let Staged {
                    mut record,
                    lock,
                    primary,
                    backup,
                    survey,
                } = stage;
                self.private.remove(backup)?;
                self.private.remove(primary)?;
                drop(survey);
                policy::release(&record.consent.plan, &id)?;
                lock.transition(&mut record, Phase::Released)?;
                Ok(json!({"phase":Phase::Released}))
            }
        }
    }

    fn connection(&mut self, mut socket: UnixStream) -> Result<()> {
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut socket)
            .take(257)
            .read_to_end(&mut bytes)?;
        let response = match parse(&bytes).and_then(|req| self.handle(&socket, req)) {
            Ok(value) => value,
            Err(error) => {
                eprintln!("request refused: {error:#}");
                json!({"error":"refused"})
            }
        };
        socket.write_all(&serde_json::to_vec(&response)?)?;
        Ok(())
    }
}

pub fn serve() -> Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--vm-worker")) {
        return worker::run();
    }
    ensure!(
        !cfg!(feature = "claimed-fixture"),
        "the fixture build cannot serve client requests"
    );
    // SAFETY: geteuid has no preconditions.
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "requires the system service"
    );
    ensure!(
        std::env::var("LISTEN_PID")? == std::process::id().to_string()
            && std::env::var("LISTEN_FDS")? == "1"
    );
    // SAFETY: systemd passes ownership of one listening stream at fd 3.
    // Set close-on-exec before invoking any external program.
    ensure!(unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) } == 0);
    let listener = unsafe { UnixListener::from_raw_fd(3) };
    ensure!(listener.local_addr()?.as_pathname() == Some(Path::new("/run/wada.sock")));
    let _registry = PrivateDir::open(Path::new(REGISTRY))?;
    registry::reconcile(Path::new(REGISTRY))?;
    let mut service = Service {
        pending: HashMap::new(),
        staged: HashMap::new(),
        private: PrivateDir::open(Path::new(PRIVATE))?,
    };
    for stream in listener.incoming() {
        if let Err(error) = service.connection(stream?) {
            eprintln!("socket: {error:#}")
        }
    }
    Ok(())
}
