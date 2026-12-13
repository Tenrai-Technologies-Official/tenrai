use libp2p::futures::AsyncRead;
use std::{
    io,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    task::{Context, Poll},
};
use tokio::sync::Notify;

const CANCELLED: usize = usize::MAX;
const FINISHED: usize = usize::MAX - 1;

/// Local to one outbound substream. No counters or control messages go on the wire.
#[derive(Default)]
pub(in crate::p2p) struct Download {
    bytes: AtomicUsize,
    stop: Notify,
}

impl Download {
    pub(in crate::p2p) fn progress(&self) -> Option<usize> {
        let n = self.bytes.load(Relaxed);
        (n < FINISHED).then_some(n)
    }

    pub(in crate::p2p) fn cancelled(&self) -> bool {
        self.bytes.load(Relaxed) == CANCELLED
    }

    /// A read or a completed response since the last sample wins the race.
    pub(in crate::p2p) fn cancel(&self, sampled: usize) -> bool {
        if sampled >= FINISHED
            || self
                .bytes
                .compare_exchange(sampled, CANCELLED, Relaxed, Relaxed)
                .is_err()
        {
            return false;
        }
        self.stop.notify_one();
        true
    }

    pub(in crate::p2p) fn abort(&self) {
        if self.bytes.swap(CANCELLED, Relaxed) < FINISHED {
            self.stop.notify_one();
        }
    }

    pub(super) async fn until_cancelled<T>(
        &self,
        io: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        if !self.cancelled() {
            tokio::select! {
                biased;
                _ = self.stop.notified() => {}
                result = io => return result,
            }
        }
        Err(io::Error::from(io::ErrorKind::ConnectionAborted))
    }

    pub(super) fn finish(&self) {
        self.bytes.fetch_max(FINISHED, Relaxed);
    }

    pub(in crate::p2p) fn reader<'a, T: AsyncRead + Unpin>(
        &'a self,
        stream: &'a mut T,
    ) -> impl AsyncRead + Unpin + 'a {
        Reader {
            stream,
            progress: self,
        }
    }
}

struct Reader<'a, T> {
    stream: &'a mut T,
    progress: &'a Download,
}

impl<T: AsyncRead + Unpin> AsyncRead for Reader<'_, T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut *this.stream).poll_read(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            // Frames are bounded by the codec. A cancelled stream stays cancelled.
            let _ = this.progress.bytes.fetch_update(Relaxed, Relaxed, |count| {
                (count < FINISHED).then(|| count + n)
            });
        }
        result
    }
}
