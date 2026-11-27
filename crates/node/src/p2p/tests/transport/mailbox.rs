use super::*;

#[tokio::test]
async fn inactive_mailbox_requires_a_consumer() {
    let mailbox = ByteMailbox::new(1, 8, false);
    assert_eq!(mailbox.try_send(1_u8, 1), Err(MailboxError::Unavailable));

    let mut receiver = mailbox.take_receiver().unwrap();
    mailbox.try_send(2_u8, 1).unwrap();
    assert_eq!(receiver.recv().await.unwrap().into_inner(), 2);
}

#[tokio::test]
async fn delivery_releases_the_byte_reservation() {
    let mailbox = ByteMailbox::new(2, 4, false);
    let mut receiver = mailbox.take_receiver().unwrap();
    mailbox.try_send(1_u8, 4).unwrap();
    assert_eq!(mailbox.try_send(2_u8, 1), Err(MailboxError::Full));

    drop(receiver.recv().await.unwrap());
    mailbox.try_send(3_u8, 4).unwrap();
}

#[test]
fn receiver_can_only_be_claimed_once() {
    let mailbox = ByteMailbox::<u8>::new(1, 1, false);
    assert!(mailbox.take_receiver().is_some());
    assert!(mailbox.take_receiver().is_none());
}

#[tokio::test]
async fn active_mailbox_accepts_output_before_receiver_startup() {
    let mailbox = ByteMailbox::new(1, 8, true);
    mailbox.try_send(7_u8, 1).unwrap();

    let mut receiver = mailbox.take_receiver().unwrap();
    assert_eq!(receiver.recv().await.unwrap().into_inner(), 7);
}
