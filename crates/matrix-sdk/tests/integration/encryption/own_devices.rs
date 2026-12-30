//! Tests for unsigned devices of our own user, with two devices of Alice: a
//! phone which is signed, and a tablet which isn't.

use std::{
    path::Path,
    time::{Duration, SystemTime},
};

use matrix_sdk::{
    Client, Room,
    encryption::{EncryptionSettings, own_devices::OwnDeviceAcceptance},
    send_queue::{LocalEchoContent, RoomSendQueueUpdate, SendQueueUpdate},
    test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_base::crypto::CollectStrategy;
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{
    DeviceId, EventId, OwnedRoomId, RoomId, RoomVersionId, UserId, device_id, event_id,
    events::{AnySyncTimelineEvent, room::message::RoomMessageEventContent},
    room_id,
    serde::Raw,
    user_id,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::{
    sync::broadcast,
    time::{sleep, timeout},
};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path_regex},
};

const STRATEGY: CollectStrategy = CollectStrategy::ErrorOnVerifiedUserProblemExcludeOwnUnsigned;

fn alice() -> &'static UserId {
    user_id!("@alice:localhost")
}

fn phone_id() -> &'static DeviceId {
    device_id!("PHONE")
}

fn tablet_id() -> &'static DeviceId {
    device_id!("TABLET")
}

async fn server() -> MatrixMockServer {
    let server = MatrixMockServer::new().await;
    server.mock_crypto_endpoints_preset().await;
    // Room keys, and the notices for devices that don't get them.
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/.*/sendToDevice/.*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(server.server())
        .await;
    server
}

async fn phone(server: &MatrixMockServer, strategy: CollectStrategy, store: &Path) -> Client {
    server
        .client_builder_for_crypto_end_to_end(alice(), phone_id())
        .on_builder(|builder| {
            builder
                .sqlite_store(store, None)
                .with_room_key_recipient_strategy(strategy)
                .with_encryption_settings(EncryptionSettings {
                    auto_enable_cross_signing: true,
                    ..Default::default()
                })
        })
        .build()
        .await
}

/// Sign in to the tablet, and let the phone know.
async fn tablet(server: &MatrixMockServer, phone: &Client) -> Client {
    phone.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(phone, |_| {}).await;
    let tablet = server.set_up_new_device_for_encryption(phone, tablet_id(), vec![]).await;
    server.mock_sync().ok_and_run(phone, |_| {}).await;

    let device = phone.encryption().get_device(alice(), tablet_id()).await.unwrap().unwrap();
    assert!(!device.is_cross_signed_by_owner());
    tablet
}

async fn join(server: &MatrixMockServer, client: &Client, room_id: &RoomId) -> Room {
    let factory = EventFactory::new().room(room_id).sender(alice());
    let room = server
        .sync_room(
            client,
            JoinedRoomBuilder::new(room_id)
                .add_state_event(factory.create(alice(), RoomVersionId::V1))
                .add_state_event(factory.room_encryption())
                .add_state_event(factory.member(alice())),
        )
        .await;
    server.mock_get_members().ok(vec![factory.member(alice()).into_raw()]).mount().await;
    room
}

/// Send a message with the send queue of the phone, and return it as the
/// homeserver got it.
async fn send(
    server: &MatrixMockServer,
    room: &Room,
    event_id: &EventId,
    text: &str,
) -> Raw<AnySyncTimelineEvent> {
    let (event, mock) = server.mock_room_send().ok_with_capture(event_id, alice());
    let _guard = mock.mock_once().mount_as_scoped().await;
    room.send_queue().send(RoomMessageEventContent::text_plain(text).into()).await.unwrap();
    timeout(Duration::from_secs(5), event).await.expect("the message should be sent").unwrap()
}

/// The room of the next message that is sent.
async fn next_sent(updates: &mut broadcast::Receiver<SendQueueUpdate>) -> OwnedRoomId {
    loop {
        let update = timeout(Duration::from_secs(5), updates.recv()).await.unwrap().unwrap();
        match update.update {
            RoomSendQueueUpdate::SentEvent { .. } => return update.room_id,
            RoomSendQueueUpdate::SendError { error, .. } => panic!("{error}"),
            _ => {}
        }
    }
}

/// Whether the tablet can read the message, with all the keys it was sent.
async fn can_read(
    server: &MatrixMockServer,
    tablet: &Client,
    room: &Room,
    event: &Raw<AnySyncTimelineEvent>,
) -> bool {
    let requests = server.server().received_requests().await.unwrap();
    let keys: Vec<_> = requests
        .iter()
        .filter(|request| request.url.path().contains("/sendToDevice/m.room.encrypted/"))
        .filter_map(|request| {
            let body: Value = request.body_json().unwrap();
            body["messages"][alice().as_str()].get(tablet_id().as_str()).cloned()
        })
        .map(|content| json!({ "sender": alice(), "type": "m.room.encrypted", "content": content }))
        .collect();

    server
        .mock_sync()
        .ok_and_run(tablet, |builder| {
            for key in keys {
                builder.add_to_device_event(key);
            }
        })
        .await;

    let event = room.decrypt_event(event.cast_ref_unchecked(), None).await.unwrap();
    !event.kind.is_utd()
}

#[async_test]
async fn test_own_unsigned_device_is_left_out_until_signed() {
    let room_id = room_id!("!room:localhost");
    let store = tempdir().unwrap();
    let server = server().await;
    let phone = phone(&server, STRATEGY, store.path()).await;
    let tablet = tablet(&server, &phone).await;
    let phone_room = join(&server, &phone, room_id).await;
    let tablet_room = join(&server, &tablet, room_id).await;

    let first = send(&server, &phone_room, event_id!("$1"), "before").await;
    assert!(!can_read(&server, &tablet, &tablet_room, &first).await);

    // The phone signs the tablet.
    let device = phone.encryption().get_device(alice(), tablet_id()).await.unwrap().unwrap();
    device.verify().await.unwrap();
    server
        .mock_sync()
        .ok_and_run(&phone, |builder| {
            builder.add_change_device(alice());
        })
        .await;

    let second = send(&server, &phone_room, event_id!("$2"), "after").await;
    assert!(can_read(&server, &tablet, &tablet_room, &second).await);
}

#[async_test]
async fn test_accept_own_device() {
    let room_id = room_id!("!room:localhost");
    let store = tempdir().unwrap();
    let server = server().await;
    let phone = phone(&server, STRATEGY, store.path()).await;
    let tablet = tablet(&server, &phone).await;
    let phone_room = join(&server, &phone, room_id).await;
    let tablet_room = join(&server, &tablet, room_id).await;

    let encryption = phone.encryption();
    let key = tablet.encryption().ed25519_key().await.unwrap();
    let other_key = encryption.ed25519_key().await.unwrap();

    // A wrong key and an unknown device are refused, and nothing changes.
    for wrong in [other_key.as_str(), "", "not a key"] {
        assert_eq!(
            encryption.accept_own_device(tablet_id(), wrong).await.unwrap(),
            OwnDeviceAcceptance::KeyMismatch
        );
    }
    assert_eq!(
        encryption.accept_own_device(device_id!("NOBODY"), &key).await.unwrap(),
        OwnDeviceAcceptance::UnknownDevice
    );
    let event = send(&server, &phone_room, event_id!("$1"), "refused").await;
    assert!(!can_read(&server, &tablet, &tablet_room, &event).await);

    // The right key is accepted, also twice.
    for _ in 0..2 {
        assert_eq!(
            encryption.accept_own_device(tablet_id(), &key).await.unwrap(),
            OwnDeviceAcceptance::Accepted
        );
    }
    let device = encryption.get_device(alice(), tablet_id()).await.unwrap().unwrap();
    assert!(!device.is_verified());
    let event = send(&server, &phone_room, event_id!("$2"), "accepted").await;
    assert!(can_read(&server, &tablet, &tablet_room, &event).await);

    // Accepting the current device doesn't change how it is trusted.
    assert_eq!(
        encryption.accept_own_device(phone_id(), &other_key).await.unwrap(),
        OwnDeviceAcceptance::Accepted
    );
    assert!(encryption.get_own_device().await.unwrap().unwrap().is_locally_trusted());

    // Once cleared, the device can't read what is sent from then on.
    assert_eq!(encryption.clear_accepted_own_devices().await.unwrap(), 1);
    assert_eq!(encryption.clear_accepted_own_devices().await.unwrap(), 0);
    let event = send(&server, &phone_room, event_id!("$3"), "cleared").await;
    assert!(!can_read(&server, &tablet, &tablet_room, &event).await);
}

/// The homeserver is asked for a device that isn't known yet.
#[async_test]
async fn test_accept_own_device_that_is_not_known_yet() {
    let store = tempdir().unwrap();
    let server = server().await;
    let phone = phone(&server, STRATEGY, store.path()).await;
    phone.encryption().wait_for_e2ee_initialization_tasks().await;
    server.mock_sync().ok_and_run(&phone, |_| {}).await;

    let tablet = server.client_builder_for_crypto_end_to_end(alice(), tablet_id()).build().await;
    server.mock_sync().ok_and_run(&tablet, |_| {}).await;
    let key = tablet.encryption().ed25519_key().await.unwrap();

    let encryption = phone.encryption();
    assert!(encryption.get_device(alice(), tablet_id()).await.unwrap().is_none());
    assert_eq!(
        encryption.accept_own_device(tablet_id(), &key).await.unwrap(),
        OwnDeviceAcceptance::Accepted
    );
}

/// Messages got stuck in two rooms with the old strategy. After a restart with
/// the new one, they are sent once they are retried, and only those.
#[async_test]
async fn test_retry_messages_blocked_by_own_devices() {
    let rooms = [room_id!("!one:localhost"), room_id!("!two:localhost")];
    let plain_room = room_id!("!plain:localhost");
    let store = tempdir().unwrap();
    let server = server().await;
    let old = phone(&server, CollectStrategy::ErrorOnVerifiedUserProblem, store.path()).await;
    let _tablet = tablet(&server, &old).await;

    // A message that is stuck for another reason.
    let plain = server.sync_joined_room(&old, plain_room).await;
    server.mock_room_state_encryption().expect_any_access_token().plain().mount().await;
    {
        let _guard = server.mock_room_send().error_too_large().mock_once().mount_as_scoped().await;
        let mut errors = old.send_queue().subscribe_errors();
        plain.send_queue().send(RoomMessageEventContent::text_plain("large").into()).await.unwrap();
        timeout(Duration::from_secs(5), errors.recv()).await.unwrap().unwrap();
    }

    for room_id in rooms {
        let room = join(&server, &old, room_id).await;
        let mut errors = old.send_queue().subscribe_errors();
        for text in ["first", "second"] {
            room.send_queue().send(RoomMessageEventContent::text_plain(text).into()).await.unwrap();
        }
        let error = timeout(Duration::from_secs(5), errors.recv()).await.unwrap().unwrap();
        assert_eq!(error.room_id, room_id);
        assert!(error.error.to_string().contains("unsigned devices"), "{}", error.error);
    }
    drop(plain);
    drop(old);

    let new = phone(&server, STRATEGY, store.path()).await;
    new.send_queue().respawn_tasks_for_rooms_with_unsent_requests().await;
    server.mock_room_send().ok(event_id!("$sent")).expect(4).mount().await;
    let mut updates = new.send_queue().subscribe();

    // Nothing is sent by itself.
    assert!(timeout(Duration::from_millis(500), updates.recv()).await.is_err());

    assert_eq!(
        new.encryption().retry_messages_blocked_by_own_devices(Duration::MAX).await.unwrap(),
        2
    );

    let mut sent = Vec::new();
    while sent.len() < 4 {
        sent.push(next_sent(&mut updates).await);
    }
    for room_id in rooms {
        assert_eq!(sent.iter().filter(|sent| *sent == room_id).count(), 2);
    }

    // What is stuck for another reason stays stuck, and nothing is left to
    // retry.
    let left = new.send_queue().local_echoes().await.unwrap();
    assert_eq!(left.iter().filter(|(_, echoes)| !echoes.is_empty()).count(), 1);
    assert_eq!(left[plain_room].len(), 1);
    assert_eq!(
        new.encryption().retry_messages_blocked_by_own_devices(Duration::MAX).await.unwrap(),
        0
    );
}

/// Of the messages that got stuck, only those that aren't too old are retried.
/// What waits behind an older one stays where it is, until that one is retried
/// by hand.
#[async_test]
async fn test_retry_leaves_older_messages_alone() {
    let old_room = room_id!("!old:localhost");
    let new_room = room_id!("!new:localhost");
    let store = tempdir().unwrap();
    let server = server().await;
    let old = phone(&server, CollectStrategy::ErrorOnVerifiedUserProblem, store.path()).await;
    let _tablet = tablet(&server, &old).await;

    let limit = {
        let old_queue = join(&server, &old, old_room).await.send_queue();
        let new_queue = join(&server, &old, new_room).await.send_queue();
        let mut errors = old.send_queue().subscribe_errors();

        old_queue.send(RoomMessageEventContent::text_plain("old").into()).await.unwrap();
        timeout(Duration::from_secs(5), errors.recv()).await.unwrap().unwrap();
        sleep(Duration::from_millis(100)).await;
        let limit = SystemTime::now();
        sleep(Duration::from_millis(100)).await;

        // This one waits behind the old one.
        old_queue.send(RoomMessageEventContent::text_plain("waiting").into()).await.unwrap();
        for text in ["new", "newer"] {
            new_queue.send(RoomMessageEventContent::text_plain(text).into()).await.unwrap();
        }
        timeout(Duration::from_secs(5), errors.recv()).await.unwrap().unwrap();
        limit
    };
    drop(old);

    let new = phone(&server, STRATEGY, store.path()).await;
    new.send_queue().respawn_tasks_for_rooms_with_unsent_requests().await;
    server.mock_room_send().ok(event_id!("$sent")).expect(4).mount().await;
    let mut updates = new.send_queue().subscribe();

    let retry = |max_age| {
        let encryption = new.encryption();
        async move { encryption.retry_messages_blocked_by_own_devices(max_age).await.unwrap() }
    };
    assert_eq!(retry(Duration::ZERO).await, 0);
    assert_eq!(retry(limit.elapsed().unwrap()).await, 1);
    for _ in 0..2 {
        assert_eq!(next_sent(&mut updates).await, new_room);
    }
    // Nothing else is sent.
    assert!(timeout(Duration::from_millis(500), next_sent(&mut updates)).await.is_err());

    let mut left = new.send_queue().local_echoes().await.unwrap();
    assert!(left.get(new_room).is_none_or(|echoes| echoes.is_empty()));
    let left = left.remove(old_room).unwrap();
    assert_eq!(left.len(), 2);
    assert_eq!(retry(limit.elapsed().unwrap()).await, 0);

    // The old one is retried by hand, and the other one follows.
    let LocalEchoContent::Event { send_handle, send_error: Some(_), .. } = &left[0].content else {
        panic!("the old message should still be stuck");
    };
    send_handle.unwedge().await.unwrap();
    for _ in 0..2 {
        assert_eq!(next_sent(&mut updates).await, old_room);
    }
}
