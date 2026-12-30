//! Tests for [`SendQueue::set_max_waiting_age`]: what waits behind a failed
//! message only follows by itself up to an age.
//!
//! [`SendQueue::set_max_waiting_age`]: matrix_sdk::send_queue::SendQueue::set_max_waiting_age

use std::{assert_matches, collections::BTreeMap, time::Duration};

use matrix_sdk::{
    Client, Room,
    attachment::{AttachmentConfig, Thumbnail},
    send_queue::{LocalEchoContent, RoomSendQueueUpdate, SendHandle},
    test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_base::store::{QueueWedgeError, QueuedRequestKind, SerializableEventContent};
use matrix_sdk_test::async_test;
use ruma::{
    MilliSecondsSinceUnixEpoch, OwnedTransactionId, TransactionId, UInt, device_id, event_id,
    events::{AnyMessageLikeEventContent, room::message::RoomMessageEventContent},
    owned_event_id, owned_mxc_uri, room_id,
    serde::Raw,
    uint, user_id,
};
use serde_json::{Value, json, value::to_raw_value};
use tokio::{sync::broadcast::Receiver, time::timeout};

const LIMIT: Duration = Duration::from_secs(60 * 60);

struct Setup {
    server: MatrixMockServer,
    client: Client,
    room: Room,
    updates: Receiver<RoomSendQueueUpdate>,
}

impl Setup {
    /// A room without any request, and the limit of an hour.
    async fn new() -> Self {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;
        let room = server.sync_joined_room(&client, room_id!("!a:b.c")).await;
        server.mock_room_state_encryption().plain().mount().await;
        server.mock_authenticated_media_config().ok_default().mount().await;
        server.mock_room_send().ok(event_id!("$sent")).mount().await;
        client.send_queue().set_max_waiting_age(Some(LIMIT));
        let (_, updates) = room.send_queue().subscribe().await.unwrap();
        Self { server, client, room, updates }
    }

    async fn queue(&self, request: QueuedRequestKind, minutes: u64) -> OwnedTransactionId {
        let transaction_id = TransactionId::new();
        let age = UInt::try_from(minutes * 60 * 1000).unwrap();
        let created_at = MilliSecondsSinceUnixEpoch(MilliSecondsSinceUnixEpoch::now().get() - age);
        self.client
            .state_store()
            .save_send_queue_request(
                self.room.room_id(),
                transaction_id.clone(),
                created_at,
                request,
                0,
            )
            .await
            .unwrap();
        transaction_id
    }

    /// Queue a message as if it had been written so many minutes ago.
    async fn message(&self, minutes: u64) -> OwnedTransactionId {
        let content: AnyMessageLikeEventContent =
            RoomMessageEventContent::text_plain(minutes.to_string()).into();
        self.queue(SerializableEventContent::new(&content).unwrap().into(), minutes).await
    }

    /// Queue any event as if it had been written so many minutes ago.
    async fn event(&self, event_type: &str, content: Value, minutes: u64) -> OwnedTransactionId {
        let content = Raw::from_json(to_raw_value(&content).unwrap());
        self.queue(SerializableEventContent::from_raw(content, event_type.into()).into(), minutes)
            .await
    }

    async fn fail(&self, transaction_id: &TransactionId, error: QueueWedgeError) {
        self.client
            .state_store()
            .update_send_queue_request_status(self.room.room_id(), transaction_id, Some(error))
            .await
            .unwrap();
    }

    /// Queue a message that failed.
    async fn failed_message(&self, minutes: u64) -> OwnedTransactionId {
        let transaction_id = self.message(minutes).await;
        self.fail(&transaction_id, QueueWedgeError::GenericApiError { msg: "too large".into() })
            .await;
        transaction_id
    }

    async fn echo(
        &self,
        transaction_id: &TransactionId,
    ) -> Option<(SendHandle, Option<QueueWedgeError>)> {
        let (echoes, _) = self.room.send_queue().subscribe().await.unwrap();
        echoes.into_iter().find(|echo| echo.transaction_id == transaction_id).map(|echo| match echo
            .content
        {
            LocalEchoContent::Event { send_handle, send_error, .. }
            | LocalEchoContent::Redaction { send_handle, send_error, .. } => {
                (send_handle, send_error)
            }
            LocalEchoContent::React { .. } => panic!("unexpected reaction"),
        })
    }

    async fn handle(&self, transaction_id: &TransactionId) -> SendHandle {
        self.echo(transaction_id).await.expect("it should still be queued").0
    }

    async fn error(&self, transaction_id: &TransactionId) -> Option<QueueWedgeError> {
        self.echo(transaction_id).await.expect("it should still be queued").1
    }

    /// Everything that is reported until nothing happens any more: what was
    /// sent, and what failed.
    async fn settle(&mut self) -> (Vec<OwnedTransactionId>, Vec<OwnedTransactionId>) {
        let (mut sent, mut failed) = (Vec::new(), Vec::new());
        while let Ok(update) = timeout(Duration::from_millis(500), self.updates.recv()).await {
            match update.unwrap() {
                RoomSendQueueUpdate::SentEvent { transaction_id, .. } => sent.push(transaction_id),
                RoomSendQueueUpdate::SendError { transaction_id, is_recoverable, .. } => {
                    assert!(!is_recoverable);
                    failed.push(transaction_id);
                }
                _ => {}
            }
        }
        (sent, failed)
    }

    /// The texts that the homeserver got, in order.
    async fn sent_texts(&self) -> Vec<String> {
        let requests = self.server.server().received_requests().await.unwrap();
        requests
            .iter()
            .filter(|request| request.url.path().contains("/send/m.room.message/"))
            .map(|request| request.body_json::<Value>().unwrap()["body"].as_str().unwrap().into())
            .collect()
    }
}

/// After a retry, a message of 59 minutes follows by itself.
#[async_test]
async fn test_recent_message_follows_a_retry() {
    let mut setup = Setup::new().await;
    let blocking = setup.failed_message(180).await;
    let recent = setup.message(59).await;

    setup.handle(&blocking).await.unwedge().await.unwrap();

    assert_eq!(setup.settle().await, (vec![blocking, recent], vec![]));
    assert_eq!(setup.sent_texts().await, ["180", "59"]);
}

/// After a retry, a message of 61 minutes is marked as failed too, and what
/// is behind it keeps its place until that one is retried.
#[async_test]
async fn test_old_message_is_held_back_after_a_retry() {
    let mut setup = Setup::new().await;
    let blocking = setup.failed_message(180).await;
    let old = setup.message(61).await;
    let recent = setup.message(59).await;

    setup.handle(&blocking).await.unwedge().await.unwrap();

    let (sent, failed) = setup.settle().await;
    assert_eq!(sent, [blocking]);
    assert!(!failed.is_empty() && failed.iter().all(|id| *id == old), "{failed:?}");
    // The text of an error about another message isn't taken over.
    assert_matches!(
        setup.error(&old).await,
        Some(QueueWedgeError::GenericApiError { msg }) if msg.is_empty()
    );
    assert!(setup.error(&recent).await.is_none());

    setup.handle(&old).await.unwedge().await.unwrap();

    assert_eq!(setup.settle().await, (vec![old, recent], vec![]));
    assert_eq!(setup.sent_texts().await, ["180", "61", "59"]);
}

/// Each old message must be retried on its own.
#[async_test]
async fn test_each_old_message_is_held_back() {
    let mut setup = Setup::new().await;
    let mut queued = vec![setup.failed_message(180).await];
    for minutes in [120, 90, 61] {
        queued.push(setup.message(minutes).await);
    }

    for (index, transaction_id) in queued.iter().enumerate() {
        setup.handle(transaction_id).await.unwedge().await.unwrap();

        let (sent, failed) = setup.settle().await;
        assert_eq!(sent, std::slice::from_ref(transaction_id));
        // Observers are told last which one blocks the queue now.
        assert_eq!(failed.last(), queued.get(index + 1));
        for later in &queued[index + 1..] {
            assert!(setup.error(later).await.is_some());
        }
    }
}

/// Removing the message that failed is the same as retrying it.
#[async_test]
async fn test_old_message_is_held_back_after_an_abort() {
    let mut setup = Setup::new().await;
    let blocking = setup.failed_message(180).await;
    let old = setup.message(61).await;
    let recent = setup.message(59).await;

    assert!(setup.handle(&blocking).await.abort().await.unwrap());

    let (sent, failed) = setup.settle().await;
    assert!(sent.is_empty());
    assert!(!failed.is_empty() && failed.iter().all(|id| *id == old), "{failed:?}");

    assert!(setup.handle(&old).await.abort().await.unwrap());

    assert_eq!(setup.settle().await, (vec![recent], vec![]));
    assert_eq!(setup.sent_texts().await, ["59"]);
}

/// So is editing it, as that sends it again.
#[async_test]
async fn test_old_message_is_held_back_after_an_edit() {
    let mut setup = Setup::new().await;
    let blocking = setup.failed_message(180).await;
    let old = setup.message(61).await;

    let edited = RoomMessageEventContent::text_plain("edited");
    assert!(setup.handle(&blocking).await.edit(edited.into()).await.unwrap());

    assert_eq!(setup.settle().await.0, [blocking]);
    assert!(setup.error(&old).await.is_some());
    assert_eq!(setup.sent_texts().await, ["edited"]);
}

/// Only the message that blocks the queue lets others go on, and one that was
/// already retried isn't held back again.
#[async_test]
async fn test_retried_message_is_not_held_back() {
    let mut setup = Setup::new().await;
    let blocking = setup.failed_message(180).await;
    let retried = setup.message(120).await;
    let old = setup.message(61).await;

    setup.handle(&retried).await.unwedge().await.unwrap();
    assert_eq!(setup.settle().await, (vec![], vec![]));
    assert!(setup.error(&old).await.is_none());

    setup.handle(&blocking).await.unwedge().await.unwrap();
    assert_eq!(setup.settle().await.0, [blocking, retried]);
    assert!(setup.error(&old).await.is_some());
}

/// Editing a message that only waits isn't a retry, so it's still held back.
#[async_test]
async fn test_edited_waiting_message_is_held_back() {
    let mut setup = Setup::new().await;
    let blocking = setup.failed_message(180).await;
    let old = setup.message(61).await;

    let edited = RoomMessageEventContent::text_plain("edited");
    assert!(setup.handle(&old).await.edit(edited.into()).await.unwrap());
    setup.handle(&blocking).await.unwedge().await.unwrap();

    assert_eq!(setup.settle().await.0, [blocking]);
    assert!(setup.error(&old).await.is_some());
}

/// What was held back behind a message with a rejected token isn't sent by
/// itself once there is a new token.
#[async_test]
async fn test_new_token_does_not_send_what_was_held_back() {
    let mut setup = Setup::new().await;
    let blocking = setup.message(180).await;
    setup.fail(&blocking, QueueWedgeError::ExpiredAccessToken).await;
    let old = setup.message(61).await;

    setup.handle(&blocking).await.unwedge().await.unwrap();

    assert_eq!(setup.settle().await.0, [blocking]);
    assert_matches!(
        setup.error(&old).await,
        Some(QueueWedgeError::GenericApiError { msg }) if msg.is_empty()
    );
}

/// Without a limit, everything follows.
#[async_test]
async fn test_no_limit() {
    let mut setup = Setup::new().await;
    setup.client.send_queue().set_max_waiting_age(None);
    let blocking = setup.failed_message(180).await;
    let old = setup.message(120).await;

    setup.handle(&blocking).await.unwedge().await.unwrap();

    assert_eq!(setup.settle().await, (vec![blocking, old], vec![]));
}

/// Messages that only wait, for example for the network, aren't held back.
#[async_test]
async fn test_queue_without_a_failure_is_left_alone() {
    let mut setup = Setup::new().await;
    setup.client.send_queue().set_enabled(false).await;
    let first = setup.message(180).await;
    let removed = setup.message(120).await;
    let last = setup.message(61).await;

    assert!(setup.handle(&removed).await.abort().await.unwrap());
    setup.handle(&first).await.unwedge().await.unwrap();
    setup.client.send_queue().set_enabled(true).await;

    assert_eq!(setup.settle().await, (vec![first, last], vec![]));
}

/// The removal of a message that was sent earlier isn't held back.
#[async_test]
async fn test_redaction_is_not_held_back() {
    let mut setup = Setup::new().await;
    setup.server.mock_room_redact().ok(event_id!("$redaction")).mock_once().mount().await;
    let blocking = setup.failed_message(180).await;
    let redaction = QueuedRequestKind::Redaction { redacts: owned_event_id!("$1"), reason: None };
    let redaction = setup.queue(redaction, 120).await;

    setup.handle(&blocking).await.unwedge().await.unwrap();

    assert_eq!(setup.settle().await, (vec![blocking, redaction], vec![]));
}

/// What only changes another item has no place of its own where it could be
/// retried, so it is never held back. Otherwise it would block the queue, and
/// nobody could tell.
#[async_test]
async fn test_what_belongs_to_another_event_is_not_held_back() {
    let relation = |rel_type: &str| json!({ "rel_type": rel_type, "event_id": "$1" });
    let edit = json!({
        "msgtype": "m.text",
        "body": "* edited",
        "m.new_content": { "msgtype": "m.text", "body": "edited" },
        "m.relates_to": relation("m.replace"),
    });
    let poll = json!({
        "question": { "org.matrix.msc1767.text": "Where?" },
        "kind": "org.matrix.msc3381.poll.disclosed",
        "max_selections": 1,
        "answers": [{ "id": "a", "org.matrix.msc1767.text": "Here" }],
    });
    let poll_edit = json!({
        "m.new_content": { "org.matrix.msc3381.poll.start": poll },
        "m.relates_to": relation("m.replace"),
    });
    let vote = json!({
        "org.matrix.msc3381.poll.response": { "answers": ["a"] },
        "m.relates_to": relation("m.reference"),
    });
    let poll_end = json!({
        "org.matrix.msc3381.poll.end": {},
        "org.matrix.msc1767.text": "Ended",
        "m.relates_to": relation("m.reference"),
    });
    let reaction =
        json!({ "m.relates_to": { "rel_type": "m.annotation", "event_id": "$1", "key": "👍" } });
    let decline = json!({ "m.relates_to": relation("m.reference") });

    for (event_type, content) in [
        ("m.room.message", edit),
        ("org.matrix.msc3381.poll.start", poll_edit),
        ("org.matrix.msc3381.poll.response", vote),
        ("org.matrix.msc3381.poll.end", poll_end),
        ("m.reaction", reaction),
        ("org.matrix.msc4310.rtc.decline", decline),
    ] {
        let mut setup = Setup::new().await;
        let blocking = setup.failed_message(180).await;
        let other = setup.event(event_type, content, 120).await;
        let recent = setup.message(59).await;

        setup.handle(&blocking).await.unwedge().await.unwrap();

        assert_eq!(setup.settle().await, (vec![blocking, other, recent], vec![]), "{event_type}");
    }
}

/// A message is held back whatever it relates to, and so are the other kinds
/// that have their own place in a timeline.
#[async_test]
async fn test_every_kind_of_message_is_held_back() {
    let reply = json!({
        "msgtype": "m.text",
        "body": "reply",
        "m.relates_to": { "m.in_reply_to": { "event_id": "$1" } },
    });
    let in_thread = json!({
        "msgtype": "m.text",
        "body": "in a thread",
        "m.relates_to": { "rel_type": "m.thread", "event_id": "$1" },
    });
    let location = json!({ "msgtype": "m.location", "body": "Here", "geo_uri": "geo:51.5,-0.1" });
    let sticker = json!({ "body": "sticker", "info": {}, "url": "mxc://b.c/sticker" });
    let poll = json!({
        "org.matrix.msc1767.text": "Where?",
        "org.matrix.msc3381.poll.start": {
            "question": { "org.matrix.msc1767.text": "Where?" },
            "kind": "org.matrix.msc3381.poll.disclosed",
            "max_selections": 1,
            "answers": [{ "id": "a", "org.matrix.msc1767.text": "Here" }],
        },
    });

    for (event_type, content) in [
        ("m.room.message", reply),
        ("m.room.message", in_thread),
        ("m.room.message", location),
        ("m.sticker", sticker),
        ("org.matrix.msc3381.poll.start", poll),
    ] {
        let mut setup = Setup::new().await;
        let blocking = setup.failed_message(180).await;
        let old = setup.event(event_type, content, 120).await;

        setup.handle(&blocking).await.unwedge().await.unwrap();

        assert_eq!(setup.settle().await.0, [blocking], "{event_type}");
        assert!(setup.error(&old).await.is_some(), "{event_type}");
    }
}

/// An old vote that failed because of an own device would block the queue
/// without anybody noticing, so it is retried whatever its age. The old message
/// behind it still doesn't follow by itself.
#[async_test]
async fn test_old_vote_blocked_by_own_devices_is_retried() {
    let mut setup = Setup::new().await;
    // This doesn't depend on the limit for the queue.
    setup.client.send_queue().set_max_waiting_age(None);
    let vote = json!({
        "org.matrix.msc3381.poll.response": { "answers": ["a"] },
        "m.relates_to": { "rel_type": "m.reference", "event_id": "$1" },
    });
    let vote = setup.event("org.matrix.msc3381.poll.response", vote, 180).await;
    let own_user = setup.client.user_id().unwrap().to_owned();
    let user_device_map = [(own_user, vec![device_id!("TABLET").to_owned()])].into();
    setup.fail(&vote, QueueWedgeError::InsecureDevices { user_device_map }).await;
    let old = setup.message(61).await;
    let recent = setup.message(59).await;

    let encryption = setup.client.encryption();
    assert_eq!(encryption.retry_messages_blocked_by_own_devices(LIMIT).await.unwrap(), 1);

    let (sent, failed) = setup.settle().await;
    assert_eq!(sent, [vote]);
    assert!(!failed.is_empty() && failed.iter().all(|id| *id == old), "{failed:?}");
    // What was marked just now isn't retried the next time either.
    assert_eq!(encryption.retry_messages_blocked_by_own_devices(LIMIT).await.unwrap(), 0);

    setup.handle(&old).await.unwedge().await.unwrap();

    assert_eq!(setup.settle().await, (vec![old, recent], vec![]));
}

/// A reason that is about devices or users holds for what waited too, so it is
/// taken over.
#[async_test]
async fn test_reason_about_devices_is_taken_over() {
    let mut setup = Setup::new().await;
    let blocking = setup.message(180).await;
    let devices: BTreeMap<_, _> =
        [(user_id!("@a:b.c").to_owned(), vec![device_id!("TABLET").to_owned()])].into();
    let error = QueueWedgeError::InsecureDevices { user_device_map: devices.clone() };
    setup.fail(&blocking, error).await;
    let old = setup.message(61).await;

    setup.handle(&blocking).await.unwedge().await.unwrap();

    assert_eq!(setup.settle().await.0, [blocking]);
    assert_matches!(
        setup.error(&old).await,
        Some(QueueWedgeError::InsecureDevices { user_device_map }) if user_device_map == devices
    );
}

/// An upload is held back as a whole, and known by the media event.
#[async_test]
async fn test_upload_is_held_back() {
    let mut setup = Setup::new().await;
    // An upload is always queued now, so nothing may wait at all.
    setup.client.send_queue().set_max_waiting_age(Some(Duration::ZERO));
    let mxc = owned_mxc_uri!("mxc://b.c/media");
    setup.server.mock_upload().ok(&mxc).expect(2).mount().await;

    let blocking = setup.failed_message(180).await;
    let thumbnail = Thumbnail {
        data: b"thumbnail".to_vec(),
        content_type: mime::IMAGE_JPEG,
        height: uint!(13),
        width: uint!(37),
        size: uint!(9),
    };
    let upload = setup
        .room
        .send_queue()
        .send_attachment(
            "image.jpeg",
            mime::IMAGE_JPEG,
            b"image".to_vec(),
            AttachmentConfig::new().thumbnail(Some(thumbnail)),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    setup.handle(&blocking).await.unwedge().await.unwrap();

    let (sent, failed) = setup.settle().await;
    assert_eq!(sent, [blocking]);
    assert!(!failed.is_empty() && failed.iter().all(|id| *id == upload.transaction_id()));
    assert!(setup.error(upload.transaction_id()).await.is_some());

    upload.unwedge().await.unwrap();

    assert_eq!(setup.settle().await, (vec![upload.transaction_id().to_owned()], vec![]));
}
