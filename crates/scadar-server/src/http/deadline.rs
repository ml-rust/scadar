use std::io::{self, ErrorKind, Read};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Socket reader that bounds the total time spent reading a request.
///
/// Each read waits at most the I/O timeout or the time left before the deadline, so a
/// client trickling bytes cannot hold a connection past the deadline.
#[derive(Debug)]
pub(super) struct DeadlineStream {
    stream: TcpStream,
    io_timeout: Duration,
    deadline: Option<Instant>,
    expired: bool,
}

fn expired_error() -> io::Error {
    io::Error::new(ErrorKind::TimedOut, "request deadline exceeded")
}

impl DeadlineStream {
    /// Wrap `stream`; reads must finish within `total` from now.
    pub(super) fn new(stream: TcpStream, io_timeout: Duration, total: Duration) -> Self {
        Self {
            stream,
            io_timeout,
            deadline: Instant::now().checked_add(total),
            expired: false,
        }
    }

    /// True once a read ran past the deadline.
    pub(super) const fn expired(&self) -> bool {
        self.expired
    }

    /// Lift the deadline and restore the plain I/O timeout.
    pub(super) fn clear_deadline(&mut self) -> io::Result<()> {
        self.deadline = None;
        self.stream.set_read_timeout(Some(self.io_timeout))
    }

    /// Set the read timeout of the wrapped stream.
    ///
    /// Use this, not a clone of the stream: on Windows a cloned socket handle keeps its own
    /// timeouts, so a timeout set through the clone does not bound reads made here.
    pub(super) fn set_read_timeout(&self, timeout: Duration) -> io::Result<()> {
        self.stream.set_read_timeout(Some(timeout))
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(deadline) = self.deadline else {
            return self.stream.read(buf);
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.expired = true;
            return Err(expired_error());
        }
        self.stream
            .set_read_timeout(Some(left.min(self.io_timeout)))?;
        match self.stream.read(buf) {
            Err(e)
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
                    && Instant::now() >= deadline =>
            {
                self.expired = true;
                Err(expired_error())
            }
            other => other,
        }
    }
}
