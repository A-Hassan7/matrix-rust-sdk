//! Helpers for a user's own devices that aren't signed by their identity.

use std::time::Duration;

use matrix_sdk_base::{crypto::LocalTrust, store::QueueWedgeError};
use ruma::{DeviceId, MilliSecondsSinceUnixEpoch};

use super::Encryption;
use crate::{
    Result,
    send_queue::{LocalEchoContent, RoomSendQueueError, is_message, is_recent},
};

/// The outcome of [`Encryption::accept_own_device`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum OwnDeviceAcceptance {
    /// The device has the expected key, and gets room keys from now on.
    Accepted,
    /// Our user has no such device, not even according to the homeserver.
    UnknownDevice,
    /// The device has another key. Nothing was changed.
    KeyMismatch,
}

impl Encryption {
    /// Accept a device of our own user although it isn't signed, so that it
    /// gets room keys with [`CollectStrategy::ErrorOnVerifiedUserProblem`] and
    /// [`CollectStrategy::ErrorOnVerifiedUserProblemExcludeOwnUnsigned`].
    ///
    /// The homeserver is asked for the device if we don't know it yet. The
    /// device isn't marked as verified.
    ///
    /// # Arguments
    ///
    /// * `device_id` - The ID of the device.
    /// * `ed25519_key` - The device's public Ed25519 key, as unpadded base64.
    ///   The device is only accepted if it has exactly this key.
    ///
    /// [`CollectStrategy::ErrorOnVerifiedUserProblem`]: matrix_sdk_base::crypto::CollectStrategy::ErrorOnVerifiedUserProblem
    /// [`CollectStrategy::ErrorOnVerifiedUserProblemExcludeOwnUnsigned`]: matrix_sdk_base::crypto::CollectStrategy::ErrorOnVerifiedUserProblemExcludeOwnUnsigned
    pub async fn accept_own_device(
        &self,
        device_id: &DeviceId,
        ed25519_key: &str,
    ) -> Result<OwnDeviceAcceptance> {
        let Some(user_id) = self.client.user_id() else {
            return Ok(OwnDeviceAcceptance::UnknownDevice);
        };

        let mut device = self.get_device(user_id, device_id).await?;
        if device.is_none() {
            self.request_user_identity(user_id).await?;
            device = self.get_device(user_id, device_id).await?;
        }
        let Some(device) = device else { return Ok(OwnDeviceAcceptance::UnknownDevice) };

        if device.ed25519_key().is_none_or(|key| key.to_base64() != ed25519_key) {
            return Ok(OwnDeviceAcceptance::KeyMismatch);
        }

        // Leave a device alone that is trusted already, like the current one.
        if matches!(device.local_trust_state(), LocalTrust::Unset | LocalTrust::BlackListed) {
            device.set_local_trust(LocalTrust::Ignored).await?;
        }

        Ok(OwnDeviceAcceptance::Accepted)
    }

    /// Take back every earlier acceptance of a device of our own user, however
    /// it was given, and return how many there were.
    ///
    /// Unless they are signed, these devices are treated as the
    /// [`CollectStrategy`] says again.
    ///
    /// [`CollectStrategy`]: matrix_sdk_base::crypto::CollectStrategy
    pub async fn clear_accepted_own_devices(&self) -> Result<u32> {
        let Some(user_id) = self.client.user_id() else { return Ok(0) };

        let mut cleared = 0;
        for device in self.get_user_devices(user_id).await?.devices() {
            if device.local_trust_state() == LocalTrust::Ignored {
                device.set_local_trust(LocalTrust::Unset).await?;
                cleared += 1;
            }
        }

        Ok(cleared)
    }

    /// Retry the messages, in all rooms, that couldn't be sent because of
    /// unsigned devices of our own user and of nobody else, and return how many
    /// there were.
    ///
    /// Messages that wait behind them are sent too, unless they're older than
    /// `max_age`: those are marked as failed. A send queue that is disabled
    /// stays so, and sends them once it is enabled.
    ///
    /// # Arguments
    ///
    /// * `max_age` - Messages that were queued longer ago than this are left as
    ///   they are, and so is what waits behind them, whatever its age. They can
    ///   still be retried one by one with [`SendHandle::unwedge`]. A message
    ///   whose time lies in the future is left too, as its age isn't known.
    ///   What isn't a message, such as an edit, a reaction or a vote, is
    ///   retried whatever its age, as it has no place of its own where that
    ///   could be done.
    ///
    /// [`SendHandle::unwedge`]: crate::send_queue::SendHandle::unwedge
    pub async fn retry_messages_blocked_by_own_devices(
        &self,
        max_age: Duration,
    ) -> Result<u32, RoomSendQueueError> {
        let Some(user_id) = self.client.user_id() else { return Ok(0) };
        let now = MilliSecondsSinceUnixEpoch::now();

        let mut retried = 0;
        for echo in self.client.send_queue().local_echoes().await?.into_values().flatten() {
            if let LocalEchoContent::Event {
                serialized_event,
                send_handle,
                send_error: Some(QueueWedgeError::InsecureDevices { user_device_map }),
                ..
            } = echo.content
                && user_device_map.keys().all(|user| user == user_id)
                && (!is_message(&serialized_event)
                    || is_recent(send_handle.created_at, now, max_age))
            {
                send_handle.unwedge_automatically(max_age).await?;
                retried += 1;
            }
        }

        Ok(retried)
    }
}
