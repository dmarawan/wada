mod auth;
mod enroll;
mod mapping;
mod policy;
mod registry;
mod survey;
#[cfg(test)]
mod tests;
mod watch;
mod worker;

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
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
    Display { id: String },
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
        Request::PreparePlan { id }
        | Request::Status { id }
        | Request::Stop { id }
        | Request::Display { id } => id,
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

struct Running {
    worker: worker::Worker,
    map: mapping::Mapping,
    guard: watch::Watch,
    stage: Staged,
    power: bool,
    /// Display connections handed out in the current second.
    viewers: (std::time::Instant, u32),
}

struct Service {
    pending: HashMap<String, Pending>,
    staged: HashMap<String, Running>,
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
                    "memory_mib":consent.plan.memory_mib,"vcpus":consent.plan.vcpus,"network":consent.plan.network,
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
                ensure!(self.staged.is_empty(), "one VM at a time");
                let guard = watch::Watch::new()?;
                let prior = lock.previous(&consent.enrollment)?;
                let mut record = Record::intent(consent)?;
                record.generation = prior.clone();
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
                    let mut worker = worker::Worker::spawn(
                        &stage.survey.layout,
                        stage.survey.private,
                        map.disk()?,
                        &Path::new("/var/lib/wada/vms").join(&stage.record.consent.enrollment),
                        prior.as_deref(),
                        worker::Size {
                            memory_mib: stage.record.consent.plan.memory_mib,
                            vcpus: stage.record.consent.plan.vcpus,
                            network: stage.record.consent.plan.network,
                        },
                    )?;
                    map.revalidate(&stage)?;
                    stage.lock.transition(&mut stage.record, Phase::Paused)?;
                    worker.verify(map.disk()?)?;
                    stage
                        .record
                        .consent
                        .check(&auth::caller(socket)?, &digest, auth::now()?)?;
                    stage.lock.transition(&mut stage.record, Phase::Running)?;
                    worker.resume()?;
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
                self.staged.insert(
                    id,
                    Running {
                        worker,
                        map,
                        guard,
                        stage,
                        power: false,
                        viewers: (std::time::Instant::now(), 0),
                    },
                );
                Ok(json!({"phase":Phase::Running}))
            }
            // Answered by `connection` with a descriptor, never here.
            Request::Display { .. } => anyhow::bail!("display needs a descriptor reply"),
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
                let running = self.staged.get_mut(&id).context("unknown session")?;
                let owner = &running.stage.record.consent.caller;
                ensure!(owner.uid == caller.uid && owner.session == caller.session);
                if running.stage.record.phase == Phase::Running {
                    running
                        .stage
                        .lock
                        .transition(&mut running.stage.record, Phase::Stopping)?;
                    running.power = true;
                }
                Ok(json!({"phase":Phase::Stopping}))
            }
        }
    }

    fn tick(&mut self) -> Result<()> {
        let Some(id) = self.staged.keys().next().cloned() else {
            return Ok(());
        };
        let mut live = self.staged.remove(&id).context("session")?;
        let result = (|| -> Result<bool> {
            if live.worker.poll(std::mem::take(&mut live.power))? {
                return Ok(true);
            }
            if live.guard.due()? {
                live.map.monitor(&live.stage)?;
                live.worker.verify(live.map.disk()?)?;
            }
            Ok(false)
        })();
        match result {
            Ok(false) => {
                self.staged.insert(id, live);
                return Ok(());
            }
            Err(error) => {
                live.stage.record.phase = Phase::Quarantined;
                live.stage.lock.save(&live.stage.record)?;
                return Err(error);
            }
            Ok(true) => (),
        }
        let Running {
            worker,
            map,
            guard: _guard,
            mut stage,
            ..
        } = live;
        drop(worker);
        let outcome = (|| -> Result<()> {
            if stage.record.phase == Phase::Running {
                stage.lock.transition(&mut stage.record, Phase::Stopping)?;
            }
            map.disk()?.sync_all()?;
            map.revalidate(&stage)?;
            let state = Path::new("/var/lib/wada/vms").join(&stage.record.consent.enrollment);
            stage.record.generation = Some(worker::seal(&state)?);
            stage.lock.transition(&mut stage.record, Phase::Releasing)?;
            map.release()
        })();
        if let Err(error) = outcome {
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
        lock.transition(&mut record, Phase::Released)
    }

    /// One SPICE channel for the session's owner, from the same login
    /// session, while the guest runs. QEMU gets one end of a new socket pair
    /// and the caller the other: no path is opened on anyone's behalf.
    fn display(&mut self, socket: &UnixStream, id: &str) -> Result<OwnedFd> {
        let caller = auth::caller(socket)?;
        let running = self.staged.get_mut(id).context("unknown session")?;
        let owner = &running.stage.record.consent.caller;
        ensure!(owner.uid == caller.uid && owner.session == caller.session);
        ensure!(running.stage.record.phase == Phase::Running, "not running");
        let (since, count) = &mut running.viewers;
        if since.elapsed() >= Duration::from_secs(1) {
            (*since, *count) = (std::time::Instant::now(), 0);
        }
        *count += 1;
        ensure!(*count <= 32, "too many display connections");
        let (ours, theirs) = UnixStream::pair()?;
        running.worker.display(OwnedFd::from(theirs))?;
        Ok(OwnedFd::from(ours))
    }

    fn connection(&mut self, mut socket: UnixStream) -> Result<()> {
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut socket)
            .take(257)
            .read_to_end(&mut bytes)?;
        if let Ok(Request::Display { id }) = parse(&bytes) {
            match self.display(&socket, &id) {
                Ok(client) => {
                    wada_core::host::fdpass::send(
                        &socket,
                        br#"{"display":"spice"}"#,
                        client.as_raw_fd(),
                    )?;
                }
                Err(error) => {
                    eprintln!("display refused: {error:#}");
                    socket.write_all(br#"{"error":"refused"}"#)?;
                }
            }
            return Ok(());
        }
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
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.first().and_then(|a| a.to_str()) {
        Some("--vm-worker") => return worker::run(),
        Some("--enroll") => return enroll::enroll(&args[1..]),
        Some("--unenroll") => return enroll::unenroll(&args[1..]),
        _ => (),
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
    loop {
        if let Err(error) = service.tick() {
            eprintln!("session requires recovery: {error:#}");
        }
        let mut input = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout = if service.staged.is_empty() { -1 } else { 200 };
        // SAFETY: one initialized pollfd for a live listener.
        let n = unsafe { libc::poll(&mut input, 1, timeout) };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if n > 0 {
            ensure!(input.revents == libc::POLLIN);
            if let Err(error) = service.connection(listener.accept()?.0) {
                eprintln!("socket: {error:#}")
            }
        }
    }
}
