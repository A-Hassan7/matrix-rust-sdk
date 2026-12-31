// Copyright 2026 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::{collections::BTreeSet, sync::Arc};

use ruma::{OwnedUserId, UserId, events::AnySyncTimelineEvent, serde::Raw};
use serde::Deserialize;

use crate::Room;

/// Message types that only count as messages, for the latest event of a room
/// and for its number of unread messages, if they are listed.
///
/// A bridge for example can tell something about the conversation with a
/// message type of its own. Some of these stand for something that somebody has
/// sent, others don't.
#[derive(Clone, Debug)]
pub struct RestrictedMessageTypes {
    /// The start of the `msgtype` of all these messages, e.g.
    /// `org.example.notice.`.
    pub prefix: String,

    /// What follows [`Self::prefix`] in the message types that count.
    ///
    /// An entry includes everything below it: `media` includes `media.photo`,
    /// but not `media_removed`.
    pub counted: Vec<String>,
}

impl RestrictedMessageTypes {
    /// Whether messages of this type count, `None` if the type isn't a
    /// restricted one.
    fn counts(&self, msgtype: &str) -> Option<bool> {
        let kind = msgtype.strip_prefix(&self.prefix)?;

        Some(self.counted.iter().any(|counted| {
            kind.strip_prefix(counted.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        }))
    }
}

/// Configuration for computing the latest events.
#[derive(Clone, Debug, Default)]
pub(crate) struct LatestEventsConfig {
    /// How many requests may be made per room to find a latest event in its
    /// older history. See
    /// [`ClientBuilder::with_latest_event_back_pagination_limit`].
    ///
    /// [`ClientBuilder::with_latest_event_back_pagination_limit`]: crate::ClientBuilder::with_latest_event_back_pagination_limit
    pub back_pagination_limit: Option<usize>,

    /// See [`RestrictedMessageTypes`].
    pub restricted_message_types: Option<Arc<RestrictedMessageTypes>>,
}

/// Tells the messages of a room that somebody has sent from notices about the
/// conversation.
#[derive(Clone, Debug, Default)]
pub(crate) struct MessageFilter {
    /// The members of the room that aren't part of the conversation, like the
    /// bot of a bridge.
    service_members: BTreeSet<OwnedUserId>,

    restricted_message_types: Option<Arc<RestrictedMessageTypes>>,
}

impl MessageFilter {
    pub fn new(
        service_members: BTreeSet<OwnedUserId>,
        restricted_message_types: Option<Arc<RestrictedMessageTypes>>,
    ) -> Self {
        Self { service_members, restricted_message_types }
    }

    pub fn for_room(room: &Room) -> Self {
        Self::new(
            room.service_members().unwrap_or_default(),
            room.client.inner.latest_events_config.restricted_message_types.clone(),
        )
    }

    /// Whether this event is a notice that doesn't count as a message.
    ///
    /// The type decides if it is a restricted one. Otherwise, an `m.notice` of
    /// a service member doesn't count.
    pub fn is_ignored_notice(&self, event: &Raw<AnySyncTimelineEvent>) -> bool {
        if self.service_members.is_empty() && self.restricted_message_types.is_none() {
            return false;
        }

        let Ok(Some(Content { msgtype: Some(msgtype) })) = event.get_field::<Content>("content")
        else {
            return false;
        };

        if let Some(counts) =
            self.restricted_message_types.as_ref().and_then(|types| types.counts(&msgtype))
        {
            return !counts;
        }

        msgtype == "m.notice"
            && event
                .get_field::<OwnedUserId>("sender")
                .ok()
                .flatten()
                .is_some_and(|sender| self.is_service_member(&sender))
    }

    fn is_service_member(&self, user_id: &UserId) -> bool {
        self.service_members.contains(user_id)
    }
}

/// The only part of the content of an event that's needed here.
#[derive(Deserialize)]
struct Content {
    msgtype: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::{ops::Not, sync::Arc};

    use matrix_sdk_test::event_factory::EventFactory;
    use ruma::{events::AnySyncTimelineEvent, owned_user_id, serde::Raw, user_id};
    use serde_json::json;

    use super::{MessageFilter, RestrictedMessageTypes};

    fn filter() -> MessageFilter {
        MessageFilter::new(
            [owned_user_id!("@bot:b.c")].into(),
            Some(Arc::new(RestrictedMessageTypes {
                prefix: "org.example.notice.".to_owned(),
                counted: vec!["media".to_owned(), "call".to_owned()],
            })),
        )
    }

    fn message(sender: &str, msgtype: &str) -> Raw<AnySyncTimelineEvent> {
        Raw::from_json_string(
            json!({
                "type": "m.room.message",
                "event_id": "$ev0",
                "sender": sender,
                "origin_server_ts": 1,
                "content": { "msgtype": msgtype, "body": "hello" },
            })
            .to_string(),
        )
        .unwrap()
    }

    #[test]
    fn test_only_a_notice_of_a_service_member_is_ignored() {
        assert!(filter().is_ignored_notice(&message("@bot:b.c", "m.notice")));
        assert!(filter().is_ignored_notice(&message("@bot:b.c", "m.text")).not());
        assert!(filter().is_ignored_notice(&message("@other_bot:b.c", "m.notice")).not());
        assert!(MessageFilter::default().is_ignored_notice(&message("@bot:b.c", "m.notice")).not());
    }

    #[test]
    fn test_a_restricted_message_type_counts_only_if_listed() {
        // Whoever sends it.
        for sender in ["@bot:b.c", "@alice:b.c"] {
            for counted in ["call", "media", "media.photo"] {
                let event = message(sender, &format!("org.example.notice.{counted}"));
                assert!(filter().is_ignored_notice(&event).not(), "{counted} should count");
            }

            for ignored in ["pinned", "media_removed", "missed_call", ""] {
                let event = message(sender, &format!("org.example.notice.{ignored}"));
                assert!(filter().is_ignored_notice(&event), "{ignored} shouldn't count");
            }
        }
    }

    #[test]
    fn test_other_events_are_not_notices() {
        let event = EventFactory::new()
            .sender(user_id!("@bot:b.c"))
            .room_topic("new room topic")
            .into_raw_sync();

        assert!(filter().is_ignored_notice(&event).not());
    }
}
