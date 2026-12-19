//! Runs a short-lived program with a time limit: the `uci`, `ubus` and init script calls of the
//! OpenWrt write capabilities. The agent's thread waits for it; two scoped threads drain the
//! program's output so a large answer cannot fill a pipe and stall it.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::system::clean;

/// How long a program may run before it is killed.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// Runs `program` with `arguments` and no standard input. Returns its standard output when it
/// exits with 0; otherwise one line naming the exit code and the first line it wrote to standard
/// error.
pub fn run(program: &str, arguments: &[&str], timeout: Duration) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program} did not start: {error}"))?;
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let (status, output, errors) = thread::scope(|scope| {
        let output = scope.spawn(move || drain(stdout.as_mut()));
        let errors = scope.spawn(move || drain(stderr.as_mut()));
        let status = wait(&mut child, timeout);
        (
            status,
            output.join().unwrap_or_default(),
            errors.join().unwrap_or_default(),
        )
    });
    let status = status.map_err(|reason| format!("{program} {reason}"))?;
    if status.success() {
        return Ok(output);
    }
    let code = status
        .code()
        .map_or_else(|| "a signal".to_owned(), |code| format!("exit code {code}"));
    let detail = errors.lines().find_map(clean);
    Err(match detail {
        Some(detail) => format!("{program} returned {code}: {detail}"),
        None => format!("{program} returned {code}"),
    })
}

fn drain(pipe: Option<&mut impl Read>) -> String {
    let mut bytes = Vec::new();
    if let Some(pipe) = pipe {
        // A read error leaves what was read so far; the exit status still decides.
        let _ = pipe.read_to_end(&mut bytes);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn wait(child: &mut Child, timeout: Duration) -> Result<std::process::ExitStatus, String> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if start.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("ran longer than {} s", timeout.as_secs()));
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(error) => return Err(format!("could not be waited for: {error}")),
        }
    }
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
    }
}
