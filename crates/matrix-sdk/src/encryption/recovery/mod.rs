// Copyright 2023 The Matrix.org Foundation C.I.C.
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

//! The recovery module
//!
//! The recovery module attempts to provide a unified and simplified view over
//! the secret storage and backup subsystems.
//!
//! **Note**: If you are using this module, do not use the [`SecretStorage`] and
//! [`Backups`] subsystems directly. This module makes assumptions that might be
//! broken by the direct usage of the respective lower level modules.
//!
//! **Note**: The term Recovery used in this submodule is not the same as the
//! [`Recovery key`] mentioned in the spec. The recovery key from the spec is
//! solely about backups, while the term recovery in this file includes both the
//! backups and the secret storage subsystems. The recovery key mentioned in
//! this file is the secret storage key.
//!
//! You should configure your client to bootstrap cross-signing automatically
//! and may choose to let your client automatically create a backup, if it
//! doesn't exist, as well:
//!
//! ```no_run
//! use matrix_sdk::{Client, encryption::EncryptionSettings};
//!
//! # async {
//! # let homeserver = "http://example.org";
//! let client = Client::builder()
//!     .homeserver_url(homeserver)
//!     .with_encryption_settings(EncryptionSettings {
//!         auto_enable_cross_signing: true,
//!         auto_enable_backups: true,
//!         ..Default::default()
//!     })
//!     .build()
//!     .await?;
//! # anyhow::Ok(()) };
//! ```
//!
//! # Examples
//!
//! For a newly registered user you will want to enable recovery, either
//! immediately or before the user logs out.
//!
//! ```no_run
//! # use matrix_sdk::{Client, encryption::recovery::EnableProgress};
//! # use url::Url;
//! # async {
//! # let homeserver = Url::parse("http://example.com")?;
//! # let client = Client::new(homeserver).await?;
//! let recovery = client.encryption().recovery();
//!
//! // Create a new recovery key, you can use the provided passphrase, or the returned recovery key
//! // to recover.
//! let recovery_key = recovery
//!     .enable()
//!     .wait_for_backups_to_upload()
//!     .with_passphrase("my passphrase")
//!     .await;
//! # anyhow::Ok(()) };
//! ```
//!
//! If the user logs in with another device, you'll want to let the user recover
//! its secrets by entering the recovery key or recovery passphrase.
//!
//! ```no_run
//! # use matrix_sdk::{Client, encryption::recovery::EnableProgress};
//! # use url::Url;
//! # async {
//! # let homeserver = Url::parse("http://example.com")?;
//! # let client = Client::new(homeserver).await?;
//! let recovery = client.encryption().recovery();
//!
//! // Create a new recovery key, you can use the provided passphrase, or the returned recovery key
//! // to recover.
//! recovery.recover("my recovery key or passphrase").await;
//! # anyhow::Ok(()) };
//! ```
//!
//! [`Recovery key`]: https://spec.matrix.org/v1.8/client-server-api/#recovery-key

use futures_core::{Future, Stream};
use futures_util::StreamExt as _;
use matrix_sdk_base::crypto::{store::types::BackupDecryptionKey, types::RoomKeyBackupInfo};
use ruma::{
    api::client::keys::get_keys,
    events::{
        GlobalAccountDataEventType,
        key_backup::KeyBackupEventContent,
        secret::{request::SecretName, send::ToDeviceSecretSendEvent},
        secret_storage::{default_key::SecretStorageDefaultKeyEvent, secret::SecretEventContent},
    },
    serde::Raw,
};
use serde_json::{json, value::to_raw_value};
use tracing::{error, info, instrument, warn};
use zeroize::Zeroizing;

#[cfg(doc)]
use crate::encryption::{backups::Backups, secret_storage::SecretStorage};
use crate::{
    Client,
    encryption::{
        backups::{BackupState, EnableBackupError},
        secret_storage::{ImportError, SecretStorageError, SecretStore},
    },
};

pub mod futures;
mod types;
pub use self::types::{EnableProgress, MissingBackupOutcome, RecoveryError, RecoveryState, Result};
use self::{
    futures::{Enable, RecoverAndReset, Reset},
    types::{BackupDisabledContent, SecretStorageDisabledContent},
};
use crate::encryption::{AuthData, CrossSigningResetAuthType, CrossSigningResetHandle};

/// The recovery manager for the [`Client`].
#[derive(Debug)]
pub struct Recovery {
    pub(super) client: Client,
}

impl Recovery {
    /// The list of known secrets that are contained in secret storage once
    /// recover is enabled.
    pub const KNOWN_SECRETS: &[SecretName] = &[
        SecretName::CrossSigningMasterKey,
        SecretName::CrossSigningUserSigningKey,
        SecretName::CrossSigningSelfSigningKey,
        SecretName::RecoveryKey,
    ];

    /// Get the current [`RecoveryState`] for this [`Client`].
    pub fn state(&self) -> RecoveryState {
        self.client.inner.e2ee.recovery_state.get()
    }

    /// Get a stream of updates to the [`RecoveryState`].
    ///
    /// This method will send out the current state as the first update.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let recovery = client.encryption().recovery();
    ///
    /// let mut state_stream = recovery.state_stream();
    ///
    /// while let Some(update) = state_stream.next().await {
    ///     match update {
    ///         RecoveryState::Enabled => {
    ///             println!("Recovery has been enabled");
    ///         }
    ///         _ => (),
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub fn state_stream(&self) -> impl Stream<Item = RecoveryState> + use<> {
        self.client.inner.e2ee.recovery_state.subscribe_reset()
    }

    /// Enable secret storage _and_ backups.
    ///
    /// This method will create a new secret storage key and a new backup if one
    /// doesn't already exist. It will then upload all the locally cached
    /// secrets, including the backup recovery key, to the new secret store.
    ///
    /// This method will throw an error if a backup already exists on the
    /// homeserver but this [`Client`] isn't connected to the existing backup.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::EnableProgress};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// use futures_util::StreamExt;
    ///
    /// let recovery = client.encryption().recovery();
    ///
    /// let enable = recovery
    ///     .enable()
    ///     .wait_for_backups_to_upload()
    ///     .with_passphrase("my passphrase");
    ///
    /// let mut progress_stream = enable.subscribe_to_progress();
    ///
    /// tokio::spawn(async move {
    ///     while let Some(update) = progress_stream.next().await {
    ///         let Ok(update) = update else {
    ///             panic!("Update to the enable progress lagged")
    ///         };
    ///
    ///         match update {
    ///             EnableProgress::CreatingBackup => {
    ///                 println!("Creating a new backup");
    ///             }
    ///             EnableProgress::CreatingRecoveryKey => {
    ///                 println!("Creating a new recovery key");
    ///             }
    ///             EnableProgress::Done { .. } => {
    ///                 println!("Recovery has been enabled");
    ///                 break;
    ///             }
    ///             _ => (),
    ///         }
    ///     }
    /// });
    ///
    /// let recovery_key = enable.await?;
    ///
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub fn enable(&self) -> Enable<'_> {
        Enable::new(self)
    }

    /// Create a new backup if one does not exist yet.
    ///
    /// This method will throw an error if a backup already exists on the
    /// homeserver but this [`Client`] isn't connected to the existing backup.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::backups::BackupState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// recovery.enable_backup().await?;
    ///
    /// assert_eq!(client.encryption().backups().state(), BackupState::Enabled);
    ///
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn enable_backup(&self) -> Result<()> {
        if !self.client.encryption().backups().fetch_exists_on_server().await? {
            self.mark_backup_as_enabled().await?;

            self.client.encryption().backups().create().await?;
            self.client.encryption().backups().maybe_trigger_backup();

            Ok(())
        } else {
            Err(RecoveryError::BackupExistsOnServer)
        }
    }

    /// Disable recovery completely.
    ///
    /// This method will do the following steps:
    ///
    /// 1. Disable the uploading of room keys to a currently active backup.
    /// 2. Delete the currently active backup.
    /// 3. Set the `m.secret_storage.default_key` global account data event to
    ///    an empty JSON content.
    /// 4. Set a global account data event so clients won't attempt to
    ///    automatically re-enable a backup.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// recovery.disable().await?;
    ///
    /// assert_eq!(recovery.state(), RecoveryState::Disabled);
    ///
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn disable(&self) -> Result<()> {
        self.client.encryption().backups().disable().await?;

        // Why oh why, can't we delete account data events?
        //
        // Alright, let's attempt to "delete" the content of our current default
        // key, for this we first need to check if there is a default key, then
        // deserialize the content and find out the key ID.
        //
        // Then we finally set the event to an empty JSON content.
        if let Ok(Some(default_event)) =
            self.client.encryption().secret_storage().fetch_default_key_id().await
            && let Ok(default_event) = default_event.deserialize()
        {
            let key_id = default_event.key_id;
            let event_type = GlobalAccountDataEventType::SecretStorageKey(key_id);

            self.client
                .account()
                .set_account_data_raw(event_type, Raw::new(&json!({})).expect("").cast_unchecked())
                .await?;
        }

        // Now let's "delete" the actual `m.secret.storage.default_key` event.
        self.client.account().set_account_data(SecretStorageDisabledContent {}).await?;
        // Make sure that we don't re-enable backups automatically.
        self.client.account().set_account_data(KeyBackupEventContent::new(false)).await?;
        // (Unstable prefix version of `m.key_backup`)
        self.client.account().set_account_data(BackupDisabledContent { disabled: true }).await?;
        // Finally, "delete" all the known secrets we have in the account data.
        self.delete_all_known_secrets().await?;

        self.update_recovery_state().await?;

        Ok(())
    }

    /// Reset the recovery key.
    ///
    /// This will rotate the secret storage key and re-upload all the secrets to
    /// the [`SecretStore`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// let new_recovery_key =
    ///     recovery.reset_key().with_passphrase("my passphrase").await;
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub fn reset_key(&self) -> Reset<'_> {
        // TODO: Should this only be possible if we're in the
        // RecoveryState::Enabled state? Otherwise we'll create a new secret
        // store but won't be able to upload all the secrets.
        Reset::new(self)
    }

    /// Reset the recovery key but first import all the secrets from secret
    /// storage.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// let new_recovery_key = recovery
    ///     .recover_and_reset("my old passphrase or key")
    ///     .with_passphrase("my new passphrase")
    ///     .await?;
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub fn recover_and_reset<'a>(&'a self, old_key: &'a str) -> RecoverAndReset<'a> {
        RecoverAndReset::new(self, old_key)
    }

    /// Completely reset the current user's crypto identity. This method will go
    /// through the following steps:
    ///
    /// 1. Go through the cross-signing key reset flow, which may require
    ///    authentication
    /// 2. Disable backing up room keys and delete the active backup
    /// 3. Disable recovery and delete secret storage
    /// 4. Finally, re-enable key backups (only if they were already enabled)
    ///
    /// Steps 2-4 only happen once the cross-signing reset has been authorized,
    /// so cancelling or failing the authentication leaves backups and recovery
    /// untouched.
    ///
    /// Disclaimer: failures in this flow will potentially leave the user in an
    /// inconsistent state but they're expected to just run the reset flow again
    /// as presumably the reason they started it to begin with was that they no
    /// longer had access to any of their data.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{
    ///     encryption::recovery, encryption::CrossSigningResetAuthType, Client,
    ///   };
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// # let user_id = unimplemented!();
    /// let encryption = client.encryption();
    ///
    /// if let Some(handle) = encryption.recovery().reset_identity().await? {
    ///     match handle.auth_type() {
    ///         CrossSigningResetAuthType::Uiaa(uiaa) => {
    ///             let password = "1234".to_owned();
    ///
    ///             handle.reset(uiaa.as_password_auth_data(user_id, password)).await?;
    ///         }
    ///         CrossSigningResetAuthType::OAuth(oauth) => {
    ///             println!(
    ///                 "To reset your end-to-end encryption cross-signing identity, \
    ///                 you first need to approve it at {}",
    ///                 oauth.approval_url
    ///             );
    ///             handle.reset(oauth.as_auth_data()).await?;
    ///         }
    ///     }
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    pub async fn reset_identity(&self) -> Result<Option<IdentityResetHandle>> {
        // 1. Reset cross-signing first, it may require authentication. If the
        // user cancels or fails the authentication we don't want to have
        // deleted their backup and recovery already.
        let cross_signing_reset_handle = self.client.encryption().reset_cross_signing().await?;

        if let Some(handle) = cross_signing_reset_handle {
            // Authentication required, the rest of the reset happens in
            // [`IdentityResetHandle::reset`] once it succeeds.
            Ok(Some(IdentityResetHandle {
                client: self.client.clone(),
                cross_signing_reset_handle: handle,
            }))
        } else {
            self.reset_backup_and_recovery().await?;

            Ok(None)
        }
    }

    /// Carry out the remaining steps of [`Recovery::reset_identity`] after a
    /// successful cross-signing reset:
    ///
    /// 1. Disable backing up room keys and delete the active backup
    /// 2. Disable recovery and delete secret storage
    /// 3. Re-enable key backups, but only if they were enabled before
    ///
    /// This must only be called once the cross-signing reset has been
    /// committed. Deleting the backup and recovery any earlier would leave the
    /// user without either if they cancel or fail the reset's authentication.
    async fn reset_backup_and_recovery(&self) -> Result<()> {
        self.client.encryption().backups().disable_and_delete().await?; // 1.

        // 2. (We can't delete account data events)
        self.client.account().set_account_data(SecretStorageDisabledContent {}).await?;
        self.update_recovery_state().await?;

        if self.should_auto_enable_backups().await? {
            self.enable_backup().await?; // 3.
        }

        Ok(())
    }

    /// Recover all the secrets from the homeserver.
    ///
    /// This method is a convenience method around the
    /// [`SecretStore::import_secrets()`] method, please read the documentation
    /// of this method for more information about what happens if you call this
    /// method.
    ///
    /// In short, this method will turn a newly created [`Client`] into a fully
    /// end-to-end encryption enabled client.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// recovery.recover("my recovery key or passphrase").await;
    ///
    /// assert_eq!(recovery.state(), RecoveryState::Enabled);
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn recover(&self, recovery_key: &str) -> Result<()> {
        let store =
            self.client.encryption().secret_storage().open_secret_store(recovery_key).await?;

        store.import_secrets().await?;
        self.update_recovery_state().await?;

        Ok(())
    }

    /// Recover all the secrets from the homeserver, and, if the key backup
    /// information is inconsistent, create a new key backup.
    ///
    /// Please read the documentation for [`SecretStore::import_secrets()`] for
    /// more information about the recovery of identity information.
    ///
    /// This will create a new key backup if:
    ///
    /// - Key backup is enabled and the backup decryption key is missing from
    ///   Recovery, or
    /// - Key backup is enabled and the backup decryption key does not match the
    ///   public key
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::RecoveryState};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// recovery.recover_and_fix_backup("my recovery key or passphrase").await;
    ///
    /// assert_eq!(recovery.state(), RecoveryState::Enabled);
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn recover_and_fix_backup(&self, recovery_key: &str) -> Result<()> {
        let store =
            self.client.encryption().secret_storage().open_secret_store(recovery_key).await?;

        let delete_and_recreate_backup = match store.import_secrets().await {
            Ok(()) => false,
            Err(SecretStorageError::InconsistentBackupDecryptionKey) => {
                warn!(
                    "Key storage decryption key does not match the current backup - creating a new key backup"
                );
                true
            }
            Err(SecretStorageError::MissingOrInvalidBackupDecryptionKey) => {
                warn!("Missing or invalid backup decryption key - creating a new key backup");
                true
            }
            Err(e) => return Err(e.into()),
        };

        if delete_and_recreate_backup {
            self.client.encryption().backups().disable_and_delete().await?;
            self.enable_backup().await?;
            store.export_secrets().await?;
        }

        self.update_recovery_state().await?;

        Ok(())
    }

    /// Create a new backup if the account lost its backup, without changing the
    /// recovery key.
    ///
    /// If the homeserver says that there is no backup, and backups are not
    /// switched off for the account, this creates a new backup whose key can be
    /// found in secret storage using the given recovery key. It then uploads
    /// all room keys of this device.
    ///
    /// The key of the backup is put into secret storage before the backup is
    /// created. If secret storage already has a key, the new backup uses it.
    /// Multiple devices calling this method at the same time therefore use the
    /// same key.
    ///
    /// This method never deletes a backup, and doesn't create one if there
    /// already is one. If the homeserver has a backup whose key is known to
    /// this device but missing from secret storage, the key is put there.
    ///
    /// Call [`Recovery::recover()`] with the same recovery key first. This
    /// method doesn't import the cross-signing keys, and a backup created by an
    /// unverified device isn't signed by the identity of the user. Don't use
    /// [`Recovery::recover_and_fix_backup()`] for this, it can delete a backup.
    ///
    /// [`Recovery::recover()`] fails with
    /// [`SecretStorageError::InconsistentBackupDecryptionKey`] if the
    /// homeserver has a backup that doesn't fit the key in secret storage. Call
    /// this method in that case too, this device might have the right key.
    ///
    /// It returns once all room keys have been uploaded, which can take a
    /// while. The progress can be observed using
    /// [`Backups::wait_for_steady_state()`].
    ///
    /// # Errors
    ///
    /// An error means that a step failed or that the state of the account
    /// couldn't be determined. It is always safe to call this method again, it
    /// continues from where it stopped.
    ///
    /// A wrong recovery key is a [`RecoveryError::SecretStorage`]. A failed
    /// request, for example without a connection, is a [`RecoveryError::Sdk`].
    ///
    /// If secret storage has a backup key that can't be read, or has nothing to
    /// check the recovery key against and no backup key, trying again always
    /// fails.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use matrix_sdk::{Client, encryption::recovery::MissingBackupOutcome};
    /// # use url::Url;
    /// # async {
    /// # let homeserver = Url::parse("http://example.com")?;
    /// # let client = Client::new(homeserver).await?;
    /// let recovery = client.encryption().recovery();
    ///
    /// match recovery.restore_missing_backup("my recovery key or passphrase").await? {
    ///     MissingBackupOutcome::Restored => println!("Created a new backup"),
    ///     outcome => println!("No backup was created: {outcome:?}"),
    /// }
    /// # anyhow::Ok(()) };
    /// ```
    #[instrument(skip_all)]
    pub async fn restore_missing_backup(&self, recovery_key: &str) -> Result<MissingBackupOutcome> {
        /// Storing the key, creating the backup, using it and checking the
        /// result take one round each. The others are for changes made by other
        /// devices.
        const MAX_ROUNDS: usize = 10;

        let encryption = self.client.encryption();
        let backups = encryption.backups();

        // This might be about to create a backup.
        encryption.wait_until_e2ee_initialization_ended().await;

        // Switching backups off also removes the secret storage key, so check
        // this before using it.
        if self.are_backups_marked_as_disabled_strict().await? {
            return Ok(MissingBackupOutcome::BackupsDisabled);
        }

        let store = encryption
            .secret_storage()
            .open_secret_store(recovery_key)
            .await
            .map_err(Self::expose_sdk_error)?;

        let mut created = false;
        let mut uploaded_to = None;
        let mut uploaded_again = false;

        // Every round looks at the state of the account and does a single step.
        // That way it doesn't matter if a previous call was interrupted, or if
        // another device changes something in the meantime.
        for _ in 0..MAX_ROUNDS {
            let stored_key = Self::stored_backup_key(&store).await?;
            // Has to be known before the homeserver counts, new room keys might
            // get uploaded at any time.
            let uploaded_count = self.uploaded_room_key_count().await?;

            let version = backups.get_current_version_strict().await?;

            // Another device might be switching backups off right now. It
            // deletes the backup first, so check this after looking for the
            // backup.
            if self.are_backups_marked_as_disabled_strict().await? {
                return Ok(MissingBackupOutcome::BackupsDisabled);
            }

            let Some(version) = version else {
                if created {
                    return Err(Self::unsettled("The created backup is missing"));
                }

                if let Some(key) = stored_key {
                    created = backups.create_missing_version(&key).await?;
                } else {
                    let key = store
                        .key
                        .derive_backup_decryption_key()
                        .ok_or(SecretStorageError::MissingOrInvalidBackupDecryptionKey)?;

                    Self::replace_stored_backup_key(&store, None, &key).await?;
                }

                continue;
            };

            let backup_info: RoomKeyBackupInfo =
                version.algorithm.deserialize_as().map_err(crate::Error::from)?;

            if let Some(key) = &stored_key
                && key.backup_key_matches(&backup_info)
            {
                // Only the round after the upload can tell that it worked.
                // Until then the stored key or the backup could have been
                // replaced.
                if uploaded_to.as_ref() == Some(&version.version)
                    && backups.uses_version(&version.version, &backup_info).await?
                {
                    if u64::from(version.count) >= uploaded_count {
                        self.update_recovery_state_no_fail().await;

                        return Ok(if created {
                            MissingBackupOutcome::Restored
                        } else {
                            MissingBackupOutcome::BackupExists
                        });
                    }

                    if uploaded_again {
                        return Err(Self::unsettled("Room keys are missing from the backup"));
                    }

                    // The homeserver lost room keys without losing the backup.
                    warn!("Room keys are missing from the backup, uploading all of them again");
                    backups.forget_uploaded_room_keys().await?;
                    uploaded_again = true;
                }

                uploaded_to =
                    self.use_backup_and_upload_keys(key).await?.then_some(version.version);

                continue;
            }

            let local_key = {
                let olm_machine = self.client.olm_machine().await;
                let olm_machine = olm_machine.as_ref().ok_or(crate::Error::NoOlmMachine)?;

                olm_machine
                    .backup_machine()
                    .get_backup_keys()
                    .await
                    .map_err(crate::Error::from)?
                    .decryption_key
                    .filter(|key| key.backup_key_matches(&backup_info))
            };

            let Some(key) = local_key else {
                warn!("The key of the current backup is unknown");
                return Ok(MissingBackupOutcome::KeyUnknown);
            };

            // A stored key that we could decrypt shows that the recovery key is
            // right. Without one, don't encrypt anything using an unchecked
            // one.
            if stored_key.is_none() && store.key.derive_backup_decryption_key().is_none() {
                return Err(SecretStorageError::MissingOrInvalidBackupDecryptionKey.into());
            }

            if let Err(e) =
                Self::put_backup_key(&store, stored_key.as_ref(), &key, &version.version).await
            {
                warn!("Could not put the key of the current backup into secret storage: {e:?}");
                return Ok(MissingBackupOutcome::KeyNotStored);
            }
        }

        Err(Self::unsettled("The backup keeps changing"))
    }

    fn unsettled(message: &'static str) -> RecoveryError {
        crate::Error::UnknownError(message.into()).into()
    }

    /// Turn a failed request into a [`RecoveryError::Sdk`], so that it can be
    /// told apart from a wrong recovery key.
    fn expose_sdk_error(error: SecretStorageError) -> RecoveryError {
        match error {
            SecretStorageError::Sdk(error)
            | SecretStorageError::ImportError { error: ImportError::Sdk(error), .. } => {
                RecoveryError::Sdk(error)
            }
            error => RecoveryError::SecretStorage(error),
        }
    }

    async fn stored_backup_key(store: &SecretStore) -> Result<Option<BackupDecryptionKey>> {
        let Some(secret) = store
            .get_secret(SecretName::RecoveryKey)
            .await
            .map_err(Self::expose_sdk_error)?
            .map(Zeroizing::new)
        else {
            return Ok(None);
        };

        let key = BackupDecryptionKey::from_base64(&secret)
            .map_err(|_| SecretStorageError::MissingOrInvalidBackupDecryptionKey)?;

        Ok(Some(key))
    }

    /// Put the key of the current backup into secret storage, in place of the
    /// given one.
    ///
    /// The replaced key might belong to an older backup, so it is kept under
    /// another name.
    async fn put_backup_key(
        store: &SecretStore,
        replaced: Option<&BackupDecryptionKey>,
        key: &BackupDecryptionKey,
        version: &str,
    ) -> Result<()> {
        if let Some(replaced) = replaced {
            let name = format!("org.matrix.rust-sdk.replaced_backup_key.{version}");
            let secret = Zeroizing::new(replaced.to_base64());

            store.put_secret(name.as_str(), &secret).await.map_err(Self::expose_sdk_error)?;
        }

        Self::replace_stored_backup_key(store, replaced, key).await
    }

    /// Put the given key into secret storage if the stored one still is the
    /// expected one.
    ///
    /// If it isn't, this does nothing. The caller has to look at the state of
    /// the account again in any case.
    async fn replace_stored_backup_key(
        store: &SecretStore,
        expected: Option<&BackupDecryptionKey>,
        key: &BackupDecryptionKey,
    ) -> Result<()> {
        let secret = Zeroizing::new(key.to_base64());

        // Compare the keys, another client might have encoded the same key
        // differently.
        let encode = |key: &BackupDecryptionKey| Zeroizing::new(key.to_base64());
        let is_expected = |current: Option<&str>| match (current, expected) {
            (None, None) => true,
            (Some(current), Some(expected)) => BackupDecryptionKey::from_base64(current)
                .is_ok_and(|current| encode(&current) == encode(expected)),
            _ => false,
        };

        let replaced = store
            .replace_secret(SecretName::RecoveryKey, &secret, is_expected)
            .await
            .map_err(Self::expose_sdk_error)?;

        if !replaced {
            info!("Another device changed the backup key in secret storage");
        }

        Ok(())
    }

    /// The number of room keys that this device uploaded to the current backup.
    async fn uploaded_room_key_count(&self) -> Result<u64> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(crate::Error::NoOlmMachine)?;
        let counts =
            olm_machine.backup_machine().room_key_counts().await.map_err(crate::Error::from)?;

        Ok(counts.backed_up as u64)
    }

    /// Use the current backup and upload all room keys to it.
    ///
    /// Returns `false` if the backup was replaced in the meantime. The caller
    /// has to check which backup was used.
    async fn use_backup_and_upload_keys(&self, key: &BackupDecryptionKey) -> Result<bool> {
        let backups = self.client.encryption().backups();
        let secret = Zeroizing::new(key.to_base64());

        match backups.maybe_enable_backups(&secret).await {
            Ok(true) => (),
            Ok(false) | Err(EnableBackupError::InconsistentBackupDecryptionKey) => {
                return Ok(false);
            }
            Err(EnableBackupError::Error(e)) => return Err(e.into()),
        }

        let result = backups.backup_room_keys().await;

        // If the homeserver refuses the room keys since the backup isn't the
        // current one anymore, backups get disabled. The upload task, which
        // runs at the same time, might have been the one to notice.
        if !backups.are_enabled().await {
            return Ok(false);
        }

        result?;

        Ok(true)
    }

    /// Is this device the last device the user has?
    ///
    /// This method is useful to check if we should recommend to the user that
    /// they should enable recovery, typically done before logging out.
    ///
    /// If the user does not enable recovery before logging out of their last
    /// device, they will not be able to decrypt historic messages once they
    /// create a new device.
    pub async fn is_last_device(&self) -> Result<bool> {
        let olm_machine = self.client.olm_machine().await;
        let olm_machine = olm_machine.as_ref().ok_or(crate::Error::NoOlmMachine)?;
        let user_id = olm_machine.user_id();

        self.client.encryption().ensure_initial_key_query().await?;

        let devices = self.client.encryption().get_user_devices(user_id).await?;

        Ok(devices.devices().count() == 1)
    }

    /// Did we correctly set up cross-signing and backups?
    async fn all_known_secrets_available(&self) -> Result<bool> {
        // Cross-signing state is fine if we have all the private cross-signing
        // keys, as indicated in the status.
        let cross_signing_complete = self
            .client
            .encryption()
            .cross_signing_status()
            .await
            .map(|status| status.is_complete());
        if !cross_signing_complete.unwrap_or_default() {
            return Ok(false);
        }

        // The backup state is fine if we have backups enabled locally, or if
        // backups have been marked as disabled.
        if self.client.encryption().backups().are_enabled().await {
            Ok(true)
        } else {
            self.are_backups_marked_as_disabled().await
        }
    }

    async fn should_auto_enable_backups(&self) -> Result<bool> {
        // If we didn't already enable backups, we don't see a backup version on
        // the server, and finally if backups have not been marked to be
        // explicitly disabled, then we can automatically enable them.
        Ok(self.client.inner.e2ee.encryption_settings.auto_enable_backups
            && !self.client.encryption().backups().are_enabled().await
            && !self.client.encryption().backups().fetch_exists_on_server().await?
            && !self.are_backups_marked_as_disabled().await?)
    }

    pub(crate) async fn setup(&self) -> Result<()> {
        info!("Setting up account data listeners and trying to setup recovery");

        self.client.add_event_handler(Self::default_key_event_handler);
        self.client.add_event_handler(Self::secret_send_event_handler);
        self.client.inner.e2ee.initialize_recovery_state_update_task(&self.client);

        self.update_recovery_state().await?;

        if self.should_auto_enable_backups().await? {
            info!("Trying to automatically enable backups");

            if let Err(e) = self.enable_backup().await {
                warn!("Could not automatically enable backups: {e:?}");
            }
        }

        Ok(())
    }

    /// Delete all the known secrets we are keeping in secret storage.
    ///
    /// The exact list of secrets is defined in [`Recovery::KNOWN_SECRETS`] and
    /// might change over time.
    ///
    /// Since account data events can't actually be deleted, due to a missing
    /// DELETE API, we're replacing the events with an empty
    /// [`SecretEventContent`].
    async fn delete_all_known_secrets(&self) -> Result<()> {
        for secret_name in Self::KNOWN_SECRETS {
            let event_type = GlobalAccountDataEventType::from(secret_name.to_owned());
            let content = SecretEventContent::new(Default::default());
            let secret_content = Raw::from_json(
                to_raw_value(&content)
                    .expect("We should be able to serialize a raw empty secret event content"),
            );
            self.client.account().set_account_data_raw(event_type, secret_content).await?;
        }

        Ok(())
    }

    /// Run a network request to figure whether backups have been disabled at
    /// the account level.
    async fn are_backups_marked_as_disabled(&self) -> Result<bool> {
        if let Some(key_backup_content) =
            self.client.account().fetch_account_data_static::<KeyBackupEventContent>().await?
        {
            Ok(key_backup_content.deserialize().map(|event| !event.enabled).unwrap_or(false))
        } else {
            Ok(self
                .client
                .account()
                .fetch_account_data_static::<BackupDisabledContent>()
                .await?
                .map(|event| event.deserialize().map(|event| event.disabled).unwrap_or(false))
                .unwrap_or(false))
        }
    }

    /// Like [`Recovery::are_backups_marked_as_disabled()`], but fails if the
    /// account data can't be understood.
    async fn are_backups_marked_as_disabled_strict(&self) -> Result<bool> {
        let account = self.client.account();

        if let Some(content) = account.fetch_account_data_static::<KeyBackupEventContent>().await? {
            return Ok(!content.deserialize().map_err(crate::Error::from)?.enabled);
        }

        match account.fetch_account_data_static::<BackupDisabledContent>().await? {
            Some(content) => Ok(content.deserialize().map_err(crate::Error::from)?.disabled),
            None => Ok(false),
        }
    }

    async fn mark_backup_as_enabled(&self) -> Result<()> {
        self.client.account().set_account_data(KeyBackupEventContent::new(true)).await?;

        // Unstable prefix: will be removed when sufficient time has passed for
        // clients to use the stable prefix.
        self.client.account().set_account_data(BackupDisabledContent { disabled: false }).await?;

        Ok(())
    }

    async fn check_recovery_state(&self) -> Result<RecoveryState> {
        Ok(if self.client.encryption().secret_storage().is_enabled().await? {
            if self.all_known_secrets_available().await? {
                RecoveryState::Enabled
            } else {
                RecoveryState::Incomplete
            }
        } else {
            RecoveryState::Disabled
        })
    }

    async fn update_recovery_state(&self) -> Result<()> {
        let new_state = self.check_recovery_state().await?;
        let old_state = self.client.inner.e2ee.recovery_state.set(new_state);

        if new_state != old_state {
            info!("Recovery state changed from {old_state:?} to {new_state:?}");
        }

        Ok(())
    }

    async fn update_recovery_state_no_fail(&self) {
        if let Err(e) = self.update_recovery_state().await {
            error!("Couldn't update the recovery state: {e:?}");
        }
    }

    #[instrument]
    async fn secret_send_event_handler(_: ToDeviceSecretSendEvent, client: Client) {
        client.encryption().recovery().update_recovery_state_no_fail().await;
    }

    #[instrument]
    async fn default_key_event_handler(_: SecretStorageDefaultKeyEvent, client: Client) {
        client.encryption().recovery().update_recovery_state_no_fail().await;
    }

    /// Listen for changes in the [`BackupState`] and, if necessary, update the
    /// [`RecoveryState`] accordingly.
    ///
    /// This should not be called directly, this method is put into a background
    /// task which is always listening for updates in the [`BackupState`].
    pub(crate) fn update_state_after_backup_state_change(
        client: &Client,
    ) -> impl Future<Output = ()> + use<> {
        let mut stream = client.encryption().backups().state_stream();
        let weak = client.downgrade();

        async move {
            while let Some(update) = stream.next().await {
                if let Some(client) = weak.get() {
                    match update {
                        Ok(update) => {
                            // The recovery state only cares about these two
                            // states, the intermediate states that tell us that
                            // we're creating a backup are not interesting.
                            if matches!(update, BackupState::Unknown | BackupState::Enabled) {
                                client
                                    .encryption()
                                    .recovery()
                                    .update_recovery_state_no_fail()
                                    .await;
                            }
                        }
                        Err(_) => {
                            // We missed some updates, let's update our state in
                            // case something changed.
                            client.encryption().recovery().update_recovery_state_no_fail().await;
                        }
                    }
                } else {
                    break;
                }
            }
        }
    }

    #[instrument(skip_all)]
    pub(crate) async fn update_state_after_keys_query(&self, response: &get_keys::v3::Response) {
        if let Some(user_id) = self.client.user_id()
            && response.master_keys.contains_key(user_id)
        {
            // TODO: This is unnecessarily expensive, we could let the crypto
            // crate notify us that our private keys got erased... But, the
            // OlmMachine gets recreated and... You know the drill by now...
            self.update_recovery_state_no_fail().await;
        }
    }
}

/// A helper struct that continues resetting a user's crypto identity after
/// authentication was required, deleting backups and recovery and re-enabling
/// backups (if necessary) at the end of it
#[derive(Debug)]
pub struct IdentityResetHandle {
    client: Client,
    cross_signing_reset_handle: CrossSigningResetHandle,
}

impl IdentityResetHandle {
    /// Get the underlying [`CrossSigningResetAuthType`] this identity reset
    /// process is using.
    pub fn auth_type(&self) -> &CrossSigningResetAuthType {
        &self.cross_signing_reset_handle.auth_type
    }

    /// This method will retry to upload the device keys after the previous try
    /// failed due to required authentication, then delete backups and recovery
    /// and re-enable backups if they were enabled before
    pub async fn reset(&self, auth: AuthData) -> Result<()> {
        // Only delete the backup and recovery if this call committed the
        // reset. If it was cancelled, or a concurrent call won the race, no
        // new identity was uploaded by us and there is nothing to clean up.
        if self.cross_signing_reset_handle.auth(auth).await? {
            self.client.encryption().recovery().reset_backup_and_recovery().await?;
        }

        Ok(())
    }

    /// Cancel the ongoing identity reset process
    pub async fn cancel(&self) {
        self.cross_signing_reset_handle.cancel().await;
    }
}

// The http mocking library is not supported for wasm32
#[cfg(all(test, not(target_family = "wasm")))]
pub(crate) mod tests {
    use assert_matches::assert_matches;
    use matrix_sdk_test::async_test;
    use ruma::{
        events::{secret::request::SecretName, secret_storage::key},
        serde::Base64,
    };
    use serde_json::json;

    use super::Recovery;
    use crate::{
        encryption::{recovery::types::RecoveryError, secret_storage::SecretStorageError},
        test_utils::mocks::MatrixMockServer,
    };

    // If recovery fails due when importing a secret from secret storage, we
    // should get the `ImportError` variant of `SecretStorageError`. The
    // following tests test different import failures.
    #[async_test]
    async fn test_recover_with_no_cross_signing_key() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_get_secret_storage_key()
            .ok(
                client.user_id().unwrap(),
                &key::SecretStorageKeyEventContent::new(
                    "abc".into(),
                    key::SecretStorageEncryptionAlgorithm::V1AesHmacSha2(
                        key::SecretStorageV1AesHmacSha2Properties::new(
                            Some(Base64::parse("xv5b6/p3ExEw++wTyfSHEg==").unwrap()),
                            Some(
                                Base64::parse("ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8=")
                                    .unwrap(),
                            ),
                        ),
                    ),
                ),
            )
            .mount()
            .await;
        server
            .mock_get_default_secret_storage_key()
            .ok(client.user_id().unwrap(), "abc")
            .mount()
            .await;

        let recovery = Recovery { client };

        let ret =
            recovery.recover("EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd").await;

        assert_matches!(
            ret,
            Err(RecoveryError::SecretStorage(SecretStorageError::ImportError {
                name: SecretName::CrossSigningMasterKey,
                error: _
            }))
        );
    }

    #[async_test]
    async fn test_recover_with_invalid_cross_signing_key() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_get_secret_storage_key()
            .ok(
                client.user_id().unwrap(),
                &key::SecretStorageKeyEventContent::new(
                    "abc".into(),
                    key::SecretStorageEncryptionAlgorithm::V1AesHmacSha2(
                        key::SecretStorageV1AesHmacSha2Properties::new(
                            Some(Base64::parse("xv5b6/p3ExEw++wTyfSHEg==").unwrap()),
                            Some(
                                Base64::parse("ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8=")
                                    .unwrap(),
                            ),
                        ),
                    ),
                ),
            )
            .mount()
            .await;
        server
            .mock_get_default_secret_storage_key()
            .ok(client.user_id().unwrap(), "abc")
            .mount()
            .await;
        server.mock_get_master_signing_key().ok(client.user_id().unwrap(), json!({})).mount().await;

        let recovery = Recovery { client };

        let ret =
            recovery.recover("EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd").await;

        assert_matches!(
            ret,
            Err(RecoveryError::SecretStorage(SecretStorageError::ImportError {
                name: SecretName::CrossSigningMasterKey,
                error: _
            }))
        );
    }

    #[async_test]
    async fn test_recover_with_undecryptable_cross_signing_key() {
        let server = MatrixMockServer::new().await;
        let client = server.client_builder().build().await;

        server
            .mock_get_secret_storage_key()
            .ok(
                client.user_id().unwrap(),
                &key::SecretStorageKeyEventContent::new(
                    "abc".into(),
                    key::SecretStorageEncryptionAlgorithm::V1AesHmacSha2(
                        key::SecretStorageV1AesHmacSha2Properties::new(
                            Some(Base64::parse("xv5b6/p3ExEw++wTyfSHEg==").unwrap()),
                            Some(
                                Base64::parse("ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8=")
                                    .unwrap(),
                            ),
                        ),
                    ),
                ),
            )
            .mount()
            .await;
        server
            .mock_get_default_secret_storage_key()
            .ok(client.user_id().unwrap(), "abc")
            .mount()
            .await;
        server
            .mock_get_master_signing_key()
            .ok(
                client.user_id().unwrap(),
                json!({
                    "encrypted": {
                        "abc": {
                            "iv": "xv5b6/p3ExEw++wTyfSHEg==",
                            "mac": "ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8=",
                            "ciphertext": "abcd"
                        }
                    }
                }),
            )
            .mount()
            .await;

        let recovery = Recovery { client };

        let ret =
            recovery.recover("EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd").await;

        assert_matches!(
            ret,
            Err(RecoveryError::SecretStorage(SecretStorageError::ImportError {
                name: SecretName::CrossSigningMasterKey,
                error: _
            }))
        );
    }
}
