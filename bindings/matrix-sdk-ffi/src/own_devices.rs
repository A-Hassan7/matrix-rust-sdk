use std::time::Duration;

use matrix_sdk::encryption::own_devices::OwnDeviceAcceptance;

use crate::{encryption::Encryption, error::ClientError};

#[matrix_sdk_ffi_macros::export]
impl Encryption {
    /// Accept a device of our own user although it isn't signed, so that it
    /// gets the keys of the messages we send.
    ///
    /// The homeserver is asked for the device if we don't know it yet. The
    /// device isn't marked as verified.
    ///
    /// # Arguments
    ///
    /// * `device_id` - The ID of the device.
    /// * `ed25519_key` - The device's public Ed25519 key, as unpadded base64.
    ///   The device is only accepted if it has exactly this key.
    pub async fn accept_own_device(
        &self,
        device_id: String,
        ed25519_key: String,
    ) -> Result<OwnDeviceAcceptance, ClientError> {
        Ok(self.inner.accept_own_device(device_id.as_str().into(), &ed25519_key).await?)
    }

    /// Take back every earlier acceptance of a device of our own user, however
    /// it was given, and return how many there were.
    pub async fn clear_accepted_own_devices(&self) -> Result<u32, ClientError> {
        Ok(self.inner.clear_accepted_own_devices().await?)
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
    ///   still be retried one by one with their send handle. What isn't a
    ///   message, such as an edit, a reaction or a vote, is retried whatever
    ///   its age.
    pub async fn retry_messages_blocked_by_own_devices(
        &self,
        max_age: Duration,
    ) -> Result<u32, ClientError> {
        Ok(self.inner.retry_messages_blocked_by_own_devices(max_age).await?)
    }
}
