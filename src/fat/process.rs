//! Child processes (always reaped), deadlines and polling, free ports, and random secrets.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::error::FatError;

/// Poll period of [`ChildGuard::stop`].
const REAP_POLL: Duration = Duration::from_millis(20);
/// Bytes of a child log quoted in an error.
const LOG_TAIL: u64 = 2_048;

/// A point in time that bounds every wait.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline(Instant);

impl Deadline {
    /// `timeout` from now; an overflow is clamped to now.
    pub(crate) fn after(timeout: Duration) -> Self {
        let now = Instant::now();
        Self(now.checked_add(timeout).unwrap_or(now))
    }

    /// Time left, zero once passed.
    pub(crate) fn remaining(self) -> Duration {
        self.0.saturating_duration_since(Instant::now())
    }

    /// True once the deadline has passed.
    pub(crate) fn passed(self) -> bool {
        self.remaining().is_zero()
    }

    /// The earlier of this deadline and `timeout` from now.
    pub(crate) fn cap(self, timeout: Duration) -> Duration {
        self.remaining().min(timeout)
    }
}

/// Call `probe` every `every` until it yields a value or `deadline` passes.
///
/// `Ok(None)` and `Err` both mean "not yet"; the last error is quoted on timeout.
pub(crate) fn wait_for<T>(
    deadline: Deadline,
    every: Duration,
    what: &str,
    mut probe: impl FnMut() -> Result<Option<T>, String>,
) -> Result<T, String> {
    let mut last = String::from("no observation yet");
    loop {
        match probe() {
            Ok(Some(value)) => return Ok(value),
            Ok(None) => {}
            Err(e) => last = e,
        }
        if deadline.passed() {
            return Err(format!("timed out waiting for {what} (last: {last})"));
        }
        thread::sleep(deadline.cap(every));
    }
}

/// Wall-clock time in Unix milliseconds.
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Milliseconds elapsed since `start`.
pub(crate) fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// A loopback port that was free a moment ago. The caller retries if it is taken before use.
pub(crate) fn free_port() -> Result<u16, FatError> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| FatError::io("bind an ephemeral port", e))?;
    let port = listener
        .local_addr()
        .map_err(|e| FatError::io("read an ephemeral port", e))?
        .port();
    drop(listener);
    Ok(port)
}

/// `bytes` bytes from the operating system's cryptographic random source, as lowercase hex.
///
/// # Errors
///
/// [`FatError::Random`] when the OS random source fails.
pub(crate) fn random_hex(bytes: usize) -> Result<String, FatError> {
    let mut buf = vec![0_u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| FatError::Random(e.to_string()))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn open_log(path: &Path) -> Result<(File, File), FatError> {
    let out = File::create(path)
        .map_err(|e| FatError::io(format!("create log {}", path.display()), e))?;
    let err = out
        .try_clone()
        .map_err(|e| FatError::io(format!("clone log {}", path.display()), e))?;
    Ok((out, err))
}

/// Last bytes of a log file, lossily decoded, for error messages.
pub(crate) fn log_tail(path: &Path) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map_or(0, |m| m.len());
    let _ = file.seek(SeekFrom::Start(len.saturating_sub(LOG_TAIL)));
    let mut raw = Vec::new();
    let _ = file.take(LOG_TAIL).read_to_end(&mut raw);
    String::from_utf8_lossy(&raw).trim().replace('\n', " / ")
}

/// A running child whose output goes to a log file. Dropping it stops and reaps the child.
#[derive(Debug)]
pub(crate) struct ChildGuard {
    name: String,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    log: PathBuf,
}

impl ChildGuard {
    /// Start `cmd` with stdout and stderr appended to `log`. With `hold_stdin`, stdin is a
    /// pipe kept open until [`ChildGuard::stop`], so a `--stop-on-stdin-eof` child stops
    /// cleanly when it closes.
    pub(crate) fn spawn(
        name: &str,
        mut cmd: Command,
        log: &Path,
        hold_stdin: bool,
    ) -> Result<Self, FatError> {
        let (out, err) = open_log(log)?;
        cmd.stdout(Stdio::from(out)).stderr(Stdio::from(err));
        cmd.stdin(if hold_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        let mut child = cmd.spawn().map_err(|source| FatError::Spawn {
            program: format!("{:?}", cmd.get_program()),
            source,
        })?;
        let stdin = child.stdin.take();
        Ok(Self {
            name: name.to_owned(),
            child: Some(child),
            stdin,
            log: log.to_path_buf(),
        })
    }

    /// Operating system process id, `None` once the child was reaped.
    pub(crate) fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Exit status once the child has exited, `None` while it runs.
    pub(crate) fn exited(&mut self) -> Option<ExitStatus> {
        let child = self.child.as_mut()?;
        child.try_wait().ok().flatten()
    }

    /// Log tail, for errors.
    pub(crate) fn log_tail(&self) -> String {
        format!(
            "{}: {} [{}]",
            self.name,
            log_tail(&self.log),
            self.log.display()
        )
    }

    /// Kill the child at once (a crash, as seen by its peers) and reap it.
    pub(crate) fn kill(&mut self) {
        self.stdin = None;
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Close stdin, give the child `grace` to exit, then kill it; always reaps.
    pub(crate) fn stop(&mut self, grace: Duration) -> Option<ExitStatus> {
        self.stdin = None;
        let mut child = self.child.take()?;
        let deadline = Deadline::after(grace);
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                return Some(status);
            }
            if deadline.passed() {
                let _ = child.kill();
                return child.wait().ok();
            }
            thread::sleep(deadline.cap(REAP_POLL));
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let grace = if self.stdin.is_some() {
            Duration::from_secs(5)
        } else {
            Duration::ZERO
        };
        let _ = self.stop(grace);
    }
}

/// Run `cmd` to completion with `input` on stdin and output in `log`; killed after `timeout`.
pub(crate) fn run_with_input(
    mut cmd: Command,
    input: &[u8],
    log: &Path,
    timeout: Duration,
) -> Result<ExitStatus, FatError> {
    let (out, err) = open_log(log)?;
    cmd.stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .stdin(Stdio::piped());
    let program = format!("{:?}", cmd.get_program());
    let mut child = cmd
        .spawn()
        .map_err(|source| FatError::Spawn { program, source })?;
    if let Some(mut stdin) = child.stdin.take() {
        // A child that exits without reading closes the pipe; its status tells why.
        let _ = stdin.write_all(input);
    }
    let deadline = Deadline::after(timeout);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if deadline.passed() => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(FatError::NotReady {
                    what: format!("{:?}", cmd.get_program()),
                    detail: format!("still running after {timeout:?}; {}", log_tail(log)),
                });
            }
            Ok(None) => thread::sleep(deadline.cap(REAP_POLL)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(FatError::io("wait for a child", e));
            }
        }
    }
}

/// Create `dir` and its parents.
pub(crate) fn ensure_dir(dir: &Path) -> Result<(), FatError> {
    fs::create_dir_all(dir).map_err(|e| FatError::io(format!("create {}", dir.display()), e))
}

/// Write `contents` to `path`.
pub(crate) fn write_file(path: &Path, contents: &[u8]) -> Result<(), FatError> {
    fs::write(path, contents).map_err(|e| FatError::io(format!("write {}", path.display()), e))
}
