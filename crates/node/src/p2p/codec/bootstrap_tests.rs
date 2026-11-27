use super::*;
use crate::p2p::bootstrap_wire::BootstrapReject;
use libp2p::futures::{future::poll_fn, io::Cursor};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::Semaphore;

struct BlockedWriter {
    block_flush: bool,
}

impl AsyncWrite for BlockedWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.block_flush {
            Poll::Ready(Ok(bytes.len()))
        } else {
            Poll::Pending
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn a_blocked_write_and_flush_hold_physical_credit_until_future_drop() {
    for block_flush in [false, true] {
        let slots = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&slots).try_acquire_owned().unwrap();
        let response = BootstrapCodecResponse::admitted(
            BootstrapResponse::Reject(BootstrapReject::Busy),
            permit,
        );
        let protocol = StreamProtocol::new("/test/bootstrap/lifetime");
        let mut codec = BootstrapCodec;
        let mut writer = BlockedWriter { block_flush };
        let mut write = Box::pin(codec.write_response(&protocol, &mut writer, response));
        poll_fn(|cx| {
            assert!(write.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(slots.available_permits(), 0);
        drop(write);
        assert_eq!(slots.available_permits(), 1);
    }
}

#[tokio::test]
async fn completed_writes_release_credit_and_preserve_the_exact_wire_frame() {
    let slots = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&slots).try_acquire_owned().unwrap();
    let response = BootstrapResponse::Reject(BootstrapReject::Unavailable);
    let expected = response.encode();
    let protocol = StreamProtocol::new("/test/bootstrap/lifetime");
    let mut writer = Cursor::new(Vec::new());
    BootstrapCodec
        .write_response(
            &protocol,
            &mut writer,
            BootstrapCodecResponse::admitted(response, permit),
        )
        .await
        .unwrap();
    assert_eq!(slots.available_permits(), 1);
    let bytes = writer.into_inner();
    assert_eq!(&bytes[..4], &(expected.len() as u32).to_be_bytes());
    assert_eq!(&bytes[4..], expected);
}

#[test]
fn cancellation_before_the_first_transport_poll_releases_owned_credit() {
    let slots = Arc::new(Semaphore::new(1));
    let permit = Arc::clone(&slots).try_acquire_owned().unwrap();
    let response =
        BootstrapCodecResponse::admitted(BootstrapResponse::Reject(BootstrapReject::Busy), permit);
    assert_eq!(slots.available_permits(), 0);
    drop(response);
    assert_eq!(slots.available_permits(), 1);
}
