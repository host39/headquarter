//! Runs a short-lived program with a time limit: the `uci`, `ubus` and init script calls of the
//! OpenWrt write capabilities. The agent's thread waits for it; two scoped threads drain the
//! program's output so a large answer cannot fill a pipe and stall it.

use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use crate::system::clean;

/// How long a program may run before it is killed.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// Most output kept of a program run with [`run`].
const OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// How long output is still read after the program ended: a program it started can keep the
/// pipes open for good.
const DRAIN: Duration = Duration::from_millis(200);

/// What became of a program run with [`stream`].
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    Done,
    /// It wrote more than the limit and was stopped.
    Full,
}

/// Runs `program` with `arguments` and no standard input. Returns its standard output when it
/// exits with 0; otherwise one line naming the exit code and the first line it wrote to standard
/// error.
pub fn run(program: &str, arguments: &[&str], timeout: Duration) -> Result<String, String> {
    let mut output = Vec::new();
    let end = stream(program, arguments, timeout, OUTPUT_BYTES, &mut |bytes| {
        output.extend_from_slice(bytes);
    })?;
    if end == End::Full {
        return Err(format!("{program} wrote too much"));
    }
    Ok(String::from_utf8_lossy(&output).into_owned())
}

/// Like [`run`], but hands standard output to `sink` as it comes, so what was read counts also
/// when the program then fails or runs too long. Stops it after `limit` bytes.
pub fn stream(
    program: &str,
    arguments: &[&str],
    timeout: Duration,
    limit: usize,
    sink: &mut dyn FnMut(&[u8]),
) -> Result<End, String> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program} did not start: {error}"))?;
    let output = pipe(child.stdout.take());
    let errors = pipe(child.stderr.take());
    let start = Instant::now();
    let mut taken = 0;
    let mut said = Vec::new();
    let mut ended: Option<(ExitStatus, Instant)> = None;
    loop {
        keep(&mut said, &errors);
        match output.recv_timeout(Duration::from_millis(20)) {
            Ok(bytes) => {
                let room = bytes.len().min(limit - taken);
                sink(&bytes[..room]);
                taken += room;
                if room < bytes.len() {
                    stop(&mut child);
                    return Ok(End::Full);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) if ended.is_some() => break,
            Err(RecvTimeoutError::Disconnected) => thread::sleep(Duration::from_millis(20)),
        }
        match ended {
            Some((_, at)) if at.elapsed() >= DRAIN => break,
            Some(_) => {}
            None => match child.try_wait() {
                Ok(Some(status)) => ended = Some((status, Instant::now())),
                Ok(None) if start.elapsed() >= timeout => {
                    stop(&mut child);
                    return Err(format!("{program} ran longer than {} s", timeout.as_secs()));
                }
                Ok(None) => {}
                Err(error) => return Err(format!("{program} could not be waited for: {error}")),
            },
        }
    }
    let Some((status, _)) = ended else {
        return Err(format!("{program} did not end"));
    };
    if status.success() {
        return Ok(End::Done);
    }
    keep(&mut said, &errors);
    let code = status
        .code()
        .map_or_else(|| "a signal".to_owned(), |code| format!("exit code {code}"));
    let detail = String::from_utf8_lossy(&said).lines().find_map(clean);
    Err(match detail {
        Some(detail) => format!("{program} returned {code}: {detail}"),
        None => format!("{program} returned {code}"),
    })
}

/// Takes all that waits in `errors`, so the program never blocks on it, and keeps its start.
fn keep(said: &mut Vec<u8>, errors: &Receiver<Vec<u8>>) {
    for chunk in errors.try_iter() {
        let room = 8192_usize.saturating_sub(said.len()).min(chunk.len());
        said.extend_from_slice(&chunk[..room]);
    }
}

/// The bytes of a child's pipe, read on a thread of their own. The thread is left behind when
/// nobody listens any more, and ends with the pipe.
fn pipe(source: Option<impl Read + Send + 'static>) -> Receiver<Vec<u8>> {
    let (sender, receiver) = sync_channel(16);
    if let Some(mut source) = source {
        thread::spawn(move || {
            let mut chunk = [0; 8192];
            // A read error ends the output; the exit status still decides.
            while let Ok(read @ 1..) = source.read(&mut chunk) {
                if sender.send(chunk[..read].to_vec()).is_err() {
                    break;
                }
            }
        });
    }
    receiver
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_output_or_the_reason() {
        assert_eq!(
            run("sh", &["-c", "echo hello"], TIMEOUT).as_deref(),
            Ok("hello\n")
        );
        assert_eq!(
            run(
                "sh",
                &["-c", "echo first >&2; echo second >&2; exit 3"],
                TIMEOUT
            ),
            Err("sh returned exit code 3: first".to_owned())
        );
        assert!(
            run("headquarter-no-such-program", &[], TIMEOUT)
                .is_err_and(|reason| reason.contains("did not start"))
        );
    }

    #[test]
    fn kills_a_program_that_runs_too_long() {
        let start = Instant::now();
        let result = run("sleep", &["5"], Duration::from_millis(200));
        assert_eq!(result, Err("sleep ran longer than 0 s".to_owned()));
        assert!(start.elapsed() < Duration::from_secs(4));
        // A program it started keeps the output open.
        let start = Instant::now();
        let output = run("sh", &["-c", "sleep 5 & echo done"], TIMEOUT);
        assert_eq!(output.as_deref(), Ok("done\n"));
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn reads_more_than_a_pipe_holds() {
        let output = run(
            "sh",
            &["-c", "head -c 200000 /dev/zero | tr '\\0' a"],
            TIMEOUT,
        )
        .expect("runs");
        assert_eq!(output.len(), 200_000);
        let noisy = run(
            "sh",
            &["-c", "head -c 400000 /dev/zero >&2; echo done"],
            TIMEOUT,
        );
        assert_eq!(noisy.as_deref(), Ok("done\n"));
    }
}
