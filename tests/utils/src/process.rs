// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

//! Test utilities for running the real `praxis` binary as a child process.
//!
//! Process-wide state such as the open file limit and the descriptor table
//! is shared by every test running in the same test binary, so tests that
//! measure or change it must observe a separate process.

use std::{
    fs,
    io::{self, Read as _, Seek as _, SeekFrom},
    net::TcpStream,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use crate::praxis_bin;

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/// How long a spawned process may take to start listening.
pub const READY_TIMEOUT: Duration = Duration::from_secs(15);

/// Read offsets for bounded incremental process log capture.
#[derive(Debug, Default)]
pub struct ProcessLogCursor {
    /// Next byte offset in stdout.
    pub stdout: u64,
    /// Next byte offset in stderr.
    pub stderr: u64,
}

/// Newly read raw process output, bounded by the requested byte limit.
#[derive(Debug)]
pub struct ProcessLogChunk {
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Captured stderr bytes.
    pub stderr: Vec<u8>,
}

// -----------------------------------------------------------------------------
// PraxisProcess
// -----------------------------------------------------------------------------

/// A running `praxis` child process with captured output.
///
/// Dropping it kills the process. Call [`PraxisProcess::terminate`] for a
/// graceful shutdown that also flushes buffered logs.
pub struct PraxisProcess {
    /// The child, `None` once terminated.
    child: Option<Child>,

    /// Holds the config file and captured output alive.
    dir: tempfile::TempDir,
}

impl PraxisProcess {
    /// Captured stdout and stderr, with ANSI escapes removed.
    pub fn logs(&self) -> String {
        let read = |name: &str| fs::read_to_string(self.dir.path().join(name)).unwrap_or_default();
        strip_ansi(&format!("{}{}", read("stdout.log"), read("stderr.log")))
    }

    /// Read at most `max_bytes` of new stdout/stderr without collecting the
    /// complete log. The cursor preserves unread bytes for subsequent calls.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if a captured log cannot be opened, sought or read.
    pub fn logs_since(&self, cursor: &mut ProcessLogCursor, max_bytes: usize) -> io::Result<ProcessLogChunk> {
        let stdout_budget = max_bytes / 2 + max_bytes % 2;
        let stdout = read_log_chunk(self.dir.path().join("stdout.log"), &mut cursor.stdout, stdout_budget)?;
        let stderr = read_log_chunk(
            self.dir.path().join("stderr.log"),
            &mut cursor.stderr,
            max_bytes - stdout.len(),
        )?;
        Ok(ProcessLogChunk { stdout, stderr })
    }

    /// Number of descriptors the process holds open right now.
    ///
    /// # Panics
    ///
    /// Panics if `/proc/<pid>/fd` cannot be read.
    #[cfg(target_os = "linux")]
    pub fn open_fds(&self) -> usize {
        fs::read_dir(format!("/proc/{}/fd", self.pid()))
            .expect("read /proc/<pid>/fd")
            .count()
    }

    /// The process's `(soft, hard)` open file limit.
    ///
    /// # Panics
    ///
    /// Panics if `/proc/<pid>/limits` cannot be read or parsed.
    #[cfg(target_os = "linux")]
    pub fn open_file_limits(&self) -> (u64, u64) {
        open_file_limits_of(&format!("/proc/{}/limits", self.pid()))
    }

    /// Highest [`PraxisProcess::open_fds`] seen while `run` executes, sampled
    /// every `interval` on a background thread.
    ///
    /// # Panics
    ///
    /// Panics if the sampler thread panics.
    #[cfg(target_os = "linux")]
    pub fn peak_open_fds_during<T, F: FnOnce() -> T>(&self, interval: Duration, run: F) -> (usize, T) {
        let pid = self.pid();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sampler = {
            let stop = std::sync::Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut peak = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    if let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) {
                        peak = peak.max(entries.count());
                    }
                    std::thread::sleep(interval);
                }
                peak
            })
        };
        let result = run();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let peak = sampler.join().expect("fd sampler thread");
        (peak.max(self.open_fds()), result)
    }

    /// Process ID of the running `praxis`.
    ///
    /// # Panics
    ///
    /// Panics if the process was already terminated.
    pub fn pid(&self) -> u32 {
        self.child.as_ref().expect("process was terminated").id()
    }

    /// Send `signal`, a signal name `kill` accepts such as `INT` or `TERM`,
    /// without waiting for the process to exit.
    ///
    /// # Panics
    ///
    /// Panics if the process was already terminated or cannot be signalled.
    pub fn signal(&self, signal: &str) {
        let pid = self.pid().to_string();
        let status = Command::new("kill")
            .args([format!("-{signal}").as_str(), pid.as_str()])
            .status()
            .expect("run kill");
        assert!(status.success(), "kill -{signal} {pid} failed");
    }

    /// Spawn `praxis` with `config_yaml` and wait until `ready_addr` accepts
    /// TCP connections.
    ///
    /// # Panics
    ///
    /// Panics if the process cannot be spawned or never becomes ready.
    pub fn spawn(config_yaml: &str, ready_addr: &str) -> Self {
        Self::spawn_with_ulimit(config_yaml, ready_addr, None)
    }

    /// Spawn a proxy and wait for a tagged datagram exchange with the recording backend.
    ///
    /// # Errors
    ///
    /// Returns process setup errors or a UDP readiness timeout.
    ///
    /// # Panics
    ///
    /// Panics if [`praxis_bin`] cannot locate or build a compatible proxy binary.
    #[cfg(feature = "udp-proxy")]
    pub fn spawn_udp(config_yaml: &str, ready_addr: std::net::SocketAddr) -> io::Result<Self> {
        let process = Self::launch(config_yaml, None, &[])?;
        crate::udp::wait_ready(ready_addr)?;

        Ok(process)
    }

    /// Like [`PraxisProcess::spawn`], with each `(name, value)` in `env` set
    /// in the child's environment.
    ///
    /// Use it for config that reads the environment at startup: the test
    /// process's own environment cannot be changed safely while other tests
    /// run, and the values given here override anything the developer has
    /// exported under the same names.
    ///
    /// # Panics
    ///
    /// Panics if the process cannot be spawned or never becomes ready.
    pub fn spawn_with_env(config_yaml: &str, ready_addr: &str, env: &[(&str, &str)]) -> Self {
        Self::spawn_inner(config_yaml, ready_addr, None, env)
    }

    /// Like [`PraxisProcess::spawn`], first running the shell `ulimit`
    /// arguments in `ulimit` (for example `"-S -n 512"`) so the child
    /// starts with those resource limits.
    /// Set each resource in a separate invocation, for example
    /// `"-v 4194304 && ulimit -t 120"`: not every `sh` supports multiple
    /// resources in one invocation. A failed limit prevents startup.
    ///
    /// # Panics
    ///
    /// Panics if the process cannot be spawned or never becomes ready.
    pub fn spawn_with_ulimit(config_yaml: &str, ready_addr: &str, ulimit: Option<&str>) -> Self {
        Self::spawn_inner(config_yaml, ready_addr, ulimit, &[])
    }

    /// Like [`PraxisProcess::spawn_with_ulimit`], also setting the child's
    /// environment as in [`PraxisProcess::spawn_with_env`].
    ///
    /// # Panics
    ///
    /// Panics if the process cannot be spawned or never becomes ready.
    pub fn spawn_with_ulimit_and_env(
        config_yaml: &str,
        ready_addr: &str,
        ulimit: Option<&str>,
        env: &[(&str, &str)],
    ) -> Self {
        Self::spawn_inner(config_yaml, ready_addr, ulimit, env)
    }

    /// Send SIGTERM, wait for exit, and return the exit status. Buffered
    /// logs are flushed by the graceful shutdown.
    ///
    /// # Panics
    ///
    /// Panics if the process was already terminated or cannot be signalled.
    pub fn terminate(&mut self) -> ExitStatus {
        let mut child = self.child.take().expect("process was terminated");
        let _signalled = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .expect("send SIGTERM");
        child.wait().expect("wait for praxis")
    }

    /// Wait up to `timeout` for the process to exit and return its status,
    /// or `None` if it is still running then.
    ///
    /// # Panics
    ///
    /// Panics if the process was already terminated or cannot be waited on.
    pub fn wait_for_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            let child = self.child.as_mut().expect("process was terminated");
            if let Some(status) = child.try_wait().expect("wait for praxis") {
                self.child = None;
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Poll until [`PraxisProcess::open_fds`] is at most `ceiling`, returning
    /// the last count seen.
    #[cfg(target_os = "linux")]
    pub fn wait_open_fds_at_most(&self, ceiling: usize, timeout: Duration) -> usize {
        let deadline = Instant::now() + timeout;
        loop {
            let open = self.open_fds();
            if open <= ceiling || Instant::now() >= deadline {
                return open;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait for exit until `timeout`, then kill and reap the child. The
    /// boolean reports whether the deadline forced termination.
    ///
    /// # Panics
    ///
    /// Panics if the process was already terminated or cannot be killed or reaped.
    pub fn wait_or_kill(&mut self, timeout: Duration) -> (ExitStatus, bool) {
        if let Some(status) = self.wait_for_exit(timeout) {
            return (status, false);
        }
        let mut child = self.child.take().expect("process was terminated");
        if let Err(error) = child.kill() {
            if let Some(status) = child.try_wait().expect("wait after failed kill") {
                return (status, false);
            }
            panic!("kill timed-out praxis process: {error}");
        }
        (child.wait().expect("reap timed-out praxis process"), true)
    }

    /// Rewrite the running process's config file to trigger hot reload.
    ///
    /// # Panics
    ///
    /// Panics if the config file cannot be written.
    pub fn write_config(&self, config_yaml: &str) {
        fs::write(self.dir.path().join("praxis.yaml"), config_yaml).expect("write config");
    }

    /// Launch the binary with the requested resource limits and environment.
    fn launch(config_yaml: &str, ulimit: Option<&str>, env: &[(&str, &str)]) -> io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let config_path = dir.path().join("praxis.yaml");
        fs::write(&config_path, config_yaml)?;
        let stdout = fs::File::create(dir.path().join("stdout.log"))?;
        let stderr = fs::File::create(dir.path().join("stderr.log"))?;

        let prefix = ulimit.map_or_else(String::new, |args| format!("ulimit {args} && "));
        let child = Command::new("sh")
            .arg("-c")
            .arg(format!("{prefix}exec \"$0\" -c \"$1\""))
            .arg(praxis_bin())
            .arg(&config_path)
            .env("NO_COLOR", "1")
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()?;
        Ok(Self {
            child: Some(child),
            dir,
        })
    }

    /// Write `config_yaml` to a temp dir and start `praxis` on it, applying
    /// `ulimit` and `env` to the child, then wait for `ready_addr`.
    fn spawn_inner(config_yaml: &str, ready_addr: &str, ulimit: Option<&str>, env: &[(&str, &str)]) -> Self {
        let mut process = Self::launch(config_yaml, ulimit, env).expect("spawn praxis");
        process.wait_ready(ready_addr);
        process
    }

    /// Wait until `addr` accepts TCP connections.
    ///
    /// # Panics
    ///
    /// Panics with the captured logs if the process exits first or is not
    /// ready within [`READY_TIMEOUT`] (overridable like every readiness wait).
    fn wait_ready(&mut self, addr: &str) {
        let timeout = crate::net::wait::ready_timeout(READY_TIMEOUT);
        let deadline = Instant::now() + timeout;
        loop {
            if TcpStream::connect(addr).is_ok() {
                return;
            }
            let child = self.child.as_mut().expect("process was terminated");
            if let Ok(Some(status)) = child.try_wait() {
                panic!("praxis exited during startup with {status}:\n{}", self.logs());
            }
            assert!(
                Instant::now() < deadline,
                "praxis did not listen on {addr} within {timeout:?}:\n{}",
                self.logs()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for PraxisProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _killed = child.kill();
            let _reaped = child.wait();
        }
    }
}

// -----------------------------------------------------------------------------
// Process Limits
// -----------------------------------------------------------------------------

/// The calling process's `(soft, hard)` open file limit.
///
/// # Panics
///
/// Panics if `/proc/self/limits` cannot be read or parsed.
#[cfg(target_os = "linux")]
pub fn own_open_file_limits() -> (u64, u64) {
    open_file_limits_of("/proc/self/limits")
}

/// Raise this test process's soft open file limit to its hard limit, as the
/// proxy does for itself.
///
/// Load helpers hold a client socket per request and the in-process backends
/// a server socket per connection, so a few hundred concurrent requests need
/// more than the 1024 soft limit containers and desktop sessions often start
/// with. Without this the test process, not the proxy under test, runs out,
/// and its backends quietly serve in waves instead of all at once.
///
/// # Panics
///
/// Panics if the limit cannot be read or raised.
#[cfg(target_os = "linux")]
pub fn raise_own_open_file_limit() {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};

    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE).expect("read the open file limit");
    if soft < hard {
        setrlimit(Resource::RLIMIT_NOFILE, hard, hard).expect("raise the soft open file limit to the hard limit");
    }
}

/// Parse the `Max open files` row of a `/proc/<pid>/limits` file.
#[cfg(target_os = "linux")]
fn open_file_limits_of(path: &str) -> (u64, u64) {
    let limits = fs::read_to_string(path).expect("read limits");
    let row = limits
        .lines()
        .find(|line| line.starts_with("Max open files"))
        .expect("limits has a Max open files row");
    let mut values = row
        .trim_start_matches("Max open files")
        .split_whitespace()
        .map(|value| value.parse::<u64>().unwrap_or(u64::MAX));
    let soft = values.next().expect("soft limit");
    let hard = values.next().expect("hard limit");
    (soft, hard)
}

// -----------------------------------------------------------------------------
// Utility Functions
// -----------------------------------------------------------------------------

/// Read a bounded suffix from a single captured log file.
fn read_log_chunk(path: std::path::PathBuf, offset: &mut u64, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    if *offset > file.metadata()?.len() {
        *offset = 0;
    }
    file.seek(SeekFrom::Start(*offset))?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64).read_to_end(&mut bytes)?;
    *offset += bytes.len() as u64;
    Ok(bytes)
}

/// Remove ANSI SGR escape sequences (`ESC [ ... m`).
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            for inner in chars.by_ref() {
                if inner == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::{process::Command, time::Duration};

    use super::read_log_chunk;
    #[cfg(unix)]
    use super::{PraxisProcess, ProcessLogCursor};

    #[test]
    fn incremental_logs_resume_without_exceeding_the_budget() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"abcdefgh").unwrap();
        let mut offset = 0;
        assert_eq!(read_log_chunk(file.path().to_owned(), &mut offset, 3).unwrap(), b"abc");
        assert_eq!(read_log_chunk(file.path().to_owned(), &mut offset, 3).unwrap(), b"def");
        assert_eq!(read_log_chunk(file.path().to_owned(), &mut offset, 3).unwrap(), b"gh");
        assert_eq!(read_log_chunk(file.path().to_owned(), &mut offset, 3).unwrap(), b"");
    }

    #[cfg(unix)]
    #[test]
    fn process_logs_are_bounded_and_keep_independent_offsets() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("stdout.log"), b"abcdef").unwrap();
        std::fs::write(dir.path().join("stderr.log"), b"123456").unwrap();
        let child = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        let process = PraxisProcess {
            child: Some(child),
            dir,
        };
        let mut cursor = ProcessLogCursor::default();
        let first = process.logs_since(&mut cursor, 4).unwrap();
        assert_eq!(first.stdout, b"ab");
        assert_eq!(first.stderr, b"12");
        let second = process.logs_since(&mut cursor, 4).unwrap();
        assert_eq!(second.stdout, b"cd");
        assert_eq!(second.stderr, b"34");
    }

    #[cfg(unix)]
    #[test]
    fn process_deadline_kills_and_reaps_child() {
        let dir = tempfile::tempdir().unwrap();
        let child = Command::new("sh").args(["-c", "exec sleep 5"]).spawn().unwrap();
        let mut process = PraxisProcess {
            child: Some(child),
            dir,
        };
        let (status, forced) = process.wait_or_kill(Duration::from_millis(10));
        assert!(forced);
        assert!(!status.success());
    }
}
