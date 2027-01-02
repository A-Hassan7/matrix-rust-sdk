// Copyright 2025 The Matrix.org Foundation C.I.C.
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
// See the License for that specific language governing permissions and
// limitations under the License.

use std::sync::{Arc, RwLock};

use futures_util::{Stream, StreamExt};
use matrix_sdk::{
    Account,
    encryption::{
        Encryption,
        identities::UserIdentity,
        verification::{
            CancelInfo as SdkCancelInfo, SasState, SasVerification, VerificationRequest,
            VerificationRequestState,
        },
    },
    ruma::events::key::verification::VerificationMethod,
};
use matrix_sdk_common::{SendOutsideWasm, SyncOutsideWasm};
use ruma::{OwnedDeviceId, UserId};
use tracing::{error, warn};

use crate::{
    client::UserProfile, error::ClientError, runtime::get_runtime_handle, utils::Timestamp,
};

#[derive(uniffi::Object)]
pub struct SessionVerificationEmoji {
    symbol: String,
    description: String,
}

#[matrix_sdk_ffi_macros::export]
impl SessionVerificationEmoji {
    pub fn symbol(&self) -> String {
        self.symbol.clone()
    }

    pub fn description(&self) -> String {
        self.description.clone()
    }
}

#[derive(uniffi::Enum)]
pub enum SessionVerificationData {
    Emojis { emojis: Vec<Arc<SessionVerificationEmoji>>, indices: Vec<u8> },
    Decimals { values: Vec<u16> },
}

/// Details about the incoming verification request
#[derive(uniffi::Record)]
pub struct SessionVerificationRequestDetails {
    sender_profile: UserProfile,
    flow_id: String,
    device_id: String,
    device_display_name: Option<String>,
    /// First time this device was seen in milliseconds since epoch.
    first_seen_timestamp: Timestamp,
}

/// Information about why a verification was cancelled
#[derive(uniffi::Record, Clone)]
pub struct SessionVerificationCancelInfo {
    reason: String,
    cancel_code: String,
    cancelled_by_us: bool,
}

impl From<SdkCancelInfo> for SessionVerificationCancelInfo {
    fn from(info: SdkCancelInfo) -> Self {
        Self {
            reason: info.reason().to_owned(),
            cancel_code: info.cancel_code().as_str().to_owned(),
            cancelled_by_us: info.cancelled_by_us(),
        }
    }
}

#[matrix_sdk_ffi_macros::export(callback_interface)]
pub trait SessionVerificationControllerDelegate: SyncOutsideWasm + SendOutsideWasm {
    fn did_receive_verification_request(&self, details: SessionVerificationRequestDetails);
    /// The other side accepted a verification request we sent.
    fn did_accept_verification_request(&self);
    fn did_start_sas_verification(&self);
    fn did_receive_verification_data(&self, data: SessionVerificationData);
    fn did_fail(&self);
    fn did_cancel(&self);
    fn did_finish(&self);
}

pub type Delegate = Arc<RwLock<Option<Arc<dyn SessionVerificationControllerDelegate>>>>;

#[derive(Clone, uniffi::Object)]
pub struct SessionVerificationController {
    encryption: Encryption,
    user_identity: UserIdentity,
    account: Account,
    delegate: Delegate,
    verification_request: Arc<RwLock<Option<VerificationRequest>>>,
    sas_verification: Arc<RwLock<Option<SasVerification>>>,
    request_cancel_info: Arc<RwLock<Option<SessionVerificationCancelInfo>>>,
    sas_cancel_info: Arc<RwLock<Option<SessionVerificationCancelInfo>>>,
}

#[matrix_sdk_ffi_macros::export]
impl SessionVerificationController {
    pub fn set_delegate(&self, delegate: Option<Box<dyn SessionVerificationControllerDelegate>>) {
        *self.delegate.write().unwrap() = delegate.map(Arc::from);
    }

    /// Set this particular request as the currently active one and register for
    /// events pertaining it.
    ///
    /// - `sender_id` - The user requesting verification.
    /// - `flow_id` - - The ID that uniquely identifies the verification flow.
    pub async fn acknowledge_verification_request(
        &self,
        sender_id: String,
        flow_id: String,
    ) -> Result<(), ClientError> {
        let sender_id = UserId::parse(sender_id.clone())?;

        let verification_request = self
            .encryption
            .get_verification_request(&sender_id, flow_id)
            .await
            .ok_or(ClientError::from_str("Unknown session verification request", None))?;

        self.set_ongoing_verification_request(verification_request)
    }

    /// Accept the previously acknowledged verification request
    pub async fn accept_verification_request(&self) -> Result<(), ClientError> {
        let verification_request = self.verification_request.read().unwrap().clone();

        if let Some(verification_request) = verification_request {
            let methods = vec![VerificationMethod::SasV1];
            verification_request.accept_with_methods(methods).await?;
        }

        Ok(())
    }

    /// Request verification for the current device
    pub async fn request_device_verification(&self) -> Result<(), ClientError> {
        let methods = vec![VerificationMethod::SasV1];
        let verification_request =
            self.user_identity.request_verification_with_methods(methods).await?;

        self.set_ongoing_verification_request(verification_request)
    }

    /// Request verification from one particular device of our own user.
    ///
    /// [`Self::request_device_verification`] asks the devices that are already
    /// verified, and all of them only if there are none. This asks the given
    /// one, whether it is verified or not, and no other.
    ///
    /// Returns an error if we don't know the device, or if it is this one.
    ///
    /// - `device_id` - The ID of the device.
    pub async fn request_own_device_verification(
        &self,
        device_id: String,
    ) -> Result<(), ClientError> {
        let device_id = OwnedDeviceId::from(device_id);

        let device = self
            .encryption
            .get_device(self.user_identity.user_id(), &device_id)
            .await?
            .ok_or(ClientError::from_str("Unknown device", None))?;

        let our_device = self.encryption.get_own_device().await?;
        if our_device.is_some_and(|ours| ours.device_id().as_str() == device_id.as_str()) {
            return Err(ClientError::from_str("A device can't verify itself", None));
        }

        let methods = vec![VerificationMethod::SasV1];
        let verification_request = device.request_verification_with_methods(methods).await?;

        self.set_ongoing_verification_request(verification_request)
    }

    /// Request verification for the given user
    pub async fn request_user_verification(&self, user_id: String) -> Result<(), ClientError> {
        let user_id = UserId::parse(user_id)?;

        let user_identity = self
            .encryption
            .get_user_identity(&user_id)
            .await?
            .ok_or(ClientError::from_str("Unknown user identity", None))?;

        if user_identity.is_verified() {
            return Err(ClientError::from_str("User is already verified", None));
        }

        let methods = vec![VerificationMethod::SasV1];

        let verification_request = user_identity.request_verification_with_methods(methods).await?;

        self.set_ongoing_verification_request(verification_request)
    }

    /// Transition the current verification request into a SAS verification
    /// flow.
    pub async fn start_sas_verification(&self) -> Result<(), ClientError> {
        let verification_request = self.verification_request.read().unwrap().clone();

        let Some(verification_request) = verification_request else {
            return Err(ClientError::from_str("Verification request missing.", None));
        };

        // Either side may send the `m.key.verification.start`. If the other
        // side already did, the flow is handled by
        // `listen_to_verification_request_changes` and starting our own
        // would replace the SAS we already accepted.
        if matches!(verification_request.state(), VerificationRequestState::Transitioned { .. }) {
            return Ok(());
        }

        // Don't store the returned verification here. If the other side started
        // one too, it may already have replaced ours by the time our
        // `m.key.verification.start` has been sent, and we would then confirm
        // the wrong one. Only `listen_to_verification_request_changes` stores
        // it: it is told about both, in order.
        if !matches!(verification_request.start_sas().await, Ok(Some(_)))
            && Self::is_waiting_for_a_start(&verification_request)
            && let Some(delegate) = Self::current_delegate(&self.delegate)
        {
            delegate.did_fail()
        }

        Ok(())
    }

    /// Confirm that the short auth strings match on both sides.
    ///
    /// Returns an error if there is no short auth string to confirm.
    pub async fn approve_verification(&self) -> Result<(), ClientError> {
        let sas_verification = self.sas_verification.read().unwrap().clone();

        let Some(sas_verification) = sas_verification else {
            return Err(ClientError::from_str("SAS verification missing", None));
        };

        // `confirm()` does nothing then, and the caller would wait forever.
        if !sas_verification.can_be_presented() {
            return Err(ClientError::from_str("SAS verification can't be confirmed", None));
        }

        Ok(sas_verification.confirm().await?)
    }

    /// Reject the short auth string
    pub async fn decline_verification(&self) -> Result<(), ClientError> {
        let sas_verification = self.sas_verification.read().unwrap().clone();

        let Some(sas_verification) = sas_verification else {
            return Err(ClientError::from_str("SAS verification missing", None));
        };

        Ok(sas_verification.mismatch().await?)
    }

    /// Cancel the current verification request
    pub async fn cancel_verification(&self) -> Result<(), ClientError> {
        let verification_request = self.verification_request.read().unwrap().clone();

        let Some(verification_request) = verification_request else {
            return Err(ClientError::from_str("Verification request missing.", None));
        };

        Ok(verification_request.cancel().await?)
    }

    /// Get the cancel info for the verification request, if it was cancelled
    pub fn request_cancel_info(&self) -> Option<SessionVerificationCancelInfo> {
        self.request_cancel_info.read().unwrap().clone()
    }

    /// Get the cancel info for the SAS verification, if it was cancelled
    pub fn sas_cancel_info(&self) -> Option<SessionVerificationCancelInfo> {
        self.sas_cancel_info.read().unwrap().clone()
    }
}

impl SessionVerificationController {
    pub(crate) fn new(
        encryption: Encryption,
        user_identity: UserIdentity,
        account: Account,
    ) -> Self {
        SessionVerificationController {
            encryption,
            user_identity,
            account,
            delegate: Arc::new(RwLock::new(None)),
            verification_request: Arc::new(RwLock::new(None)),
            sas_verification: Arc::new(RwLock::new(None)),
            request_cancel_info: Arc::new(RwLock::new(None)),
            sas_cancel_info: Arc::new(RwLock::new(None)),
        }
    }

    /// Ask the controller to process an incoming request based on the sender
    /// and flow identifier. It will fetch the request, verify that it's in the
    /// correct state and then and notify the delegate.
    pub(crate) async fn process_incoming_verification_request(
        &self,
        sender: &UserId,
        flow_id: impl AsRef<str>,
    ) {
        let cross_signing_status = self.encryption.cross_signing_status().await;

        if sender != self.user_identity.user_id() {
            if !cross_signing_status.as_ref().is_some_and(|status| status.is_complete()) {
                error!(
                    "Cannot verify other users until our own device's cross-signing status \
                     is complete: {cross_signing_status:?}"
                );
                return;
            }
        } else if !cross_signing_status.as_ref().is_some_and(|status| status.has_self_signing) {
            // Signing one of our own devices needs the private self-signing
            // key. Not having it is only fine while we are the session that is
            // about to be verified. If we are already verified the flow could
            // only fail, so don't surface the request at all.
            let we_are_verified = self
                .encryption
                .get_own_device()
                .await
                .ok()
                .flatten()
                .is_some_and(|device| device.is_cross_signed_by_owner());

            if we_are_verified {
                error!(
                    "Cannot verify another one of our devices, this session is missing \
                     the private self-signing key: {cross_signing_status:?}"
                );
                return;
            }
        }

        let Some(request) = self.encryption.get_verification_request(sender, flow_id).await else {
            error!("Failed retrieving verification request");
            return;
        };

        let VerificationRequestState::Requested { other_device_data, .. } = request.state() else {
            error!("Received verification request event but the request is in the wrong state.");
            return;
        };

        let Ok(sender_profile) = UserProfile::fetch(&self.account, sender).await else {
            error!("Failed fetching user profile for verification request");
            return;
        };

        if let Some(delegate) = Self::current_delegate(&self.delegate) {
            delegate.did_receive_verification_request(SessionVerificationRequestDetails {
                sender_profile,
                flow_id: request.flow_id().into(),
                device_id: other_device_data.device_id().into(),
                device_display_name: other_device_data.display_name().map(str::to_owned),
                first_seen_timestamp: other_device_data.first_time_seen_ts().into(),
            });
        }
    }

    fn set_ongoing_verification_request(
        &self,
        verification_request: VerificationRequest,
    ) -> Result<(), ClientError> {
        if let Some(ongoing_verification_request) =
            self.verification_request.read().unwrap().clone()
            && !ongoing_verification_request.is_done()
            && !ongoing_verification_request.is_cancelled()
        {
            return Err(ClientError::from_str("There is another verification flow ongoing.", None));
        }

        *self.verification_request.write().unwrap() = Some(verification_request.clone());

        get_runtime_handle().spawn(Self::listen_to_verification_request_changes(
            verification_request,
            self.sas_verification.clone(),
            self.delegate.clone(),
            self.request_cancel_info.clone(),
            self.sas_cancel_info.clone(),
        ));

        Ok(())
    }

    /// Does the request still need one of the two sides to start a SAS?
    ///
    /// If our own start couldn't be sent, it doesn't matter if the other side
    /// has started one or knows ours after all. If the request was cancelled,
    /// the delegate hears about that instead.
    fn is_waiting_for_a_start(verification_request: &VerificationRequest) -> bool {
        match verification_request.state() {
            VerificationRequestState::Transitioned { verification } => {
                verification.sas().is_none_or(|sas| matches!(sas.state(), SasState::Created { .. }))
            }
            VerificationRequestState::Done | VerificationRequestState::Cancelled(_) => false,
            _ => true,
        }
    }

    /// Clone the current delegate out of the lock, releasing the read guard
    /// before it is returned. Callbacks must never be invoked while the guard
    /// is held: a delegate that detaches itself via `set_delegate` (which takes
    /// the write guard) would otherwise deadlock. See issue #6669.
    fn current_delegate(
        delegate: &Delegate,
    ) -> Option<Arc<dyn SessionVerificationControllerDelegate>> {
        delegate.read().unwrap().clone()
    }

    async fn listen_to_verification_request_changes(
        verification_request: VerificationRequest,
        sas_verification: Arc<RwLock<Option<SasVerification>>>,
        delegate: Delegate,
        request_cancel_info: Arc<RwLock<Option<SessionVerificationCancelInfo>>>,
        sas_cancel_info: Arc<RwLock<Option<SessionVerificationCancelInfo>>>,
    ) {
        // The request may have changed before this task started to run.
        let mut stream = verification_request.state_and_changes();

        while let Some(state) = stream.next().await {
            match state {
                VerificationRequestState::Transitioned { verification } => {
                    let Some(verification) = verification.sas() else {
                        error!("Invalid, non-sas verification flow. Returning.");
                        return;
                    };

                    *sas_verification.write().unwrap() = Some(verification.clone());

                    // Listen before accepting. The other side may answer before
                    // our request to accept has returned.
                    let sas_changes = verification.state_and_changes();

                    if verification.accept().await.is_ok() {
                        if let Some(current_delegate) = Self::current_delegate(&delegate) {
                            current_delegate.did_start_sas_verification()
                        }

                        get_runtime_handle().spawn(Self::listen_to_sas_verification_changes(
                            sas_changes,
                            delegate.clone(),
                            sas_cancel_info.clone(),
                        ));
                    } else if let Some(current_delegate) = Self::current_delegate(&delegate) {
                        current_delegate.did_fail()
                    }
                }
                // Only notify when the other side accepted our request. When we are the
                // ones accepting, the state changes before our `m.key.verification.ready`
                // is sent, so callers must rely on `accept_verification_request` returning.
                VerificationRequestState::Ready { .. } if verification_request.we_started() => {
                    if let Some(current_delegate) = Self::current_delegate(&delegate) {
                        current_delegate.did_accept_verification_request()
                    }
                }
                VerificationRequestState::Cancelled(cancel_info) => {
                    let info = SessionVerificationCancelInfo::from(cancel_info);
                    warn!(
                        "Verification request cancelled: code={}, reason={}, by_us={}",
                        info.cancel_code, info.reason, info.cancelled_by_us
                    );
                    *request_cancel_info.write().unwrap() = Some(info);
                    if let Some(current_delegate) = Self::current_delegate(&delegate) {
                        current_delegate.did_cancel();
                    }

                    // The request can't change anymore.
                    break;
                }
                // The request can't change anymore. Stop listening, otherwise this task
                // would keep the request, and the `Client` it holds, alive forever: the
                // stream only ends once the request is dropped.
                VerificationRequestState::Done => break,
                _ => {}
            }
        }
    }

    async fn listen_to_sas_verification_changes(
        mut stream: impl Stream<Item = SasState> + Unpin,
        delegate: Delegate,
        sas_cancel_info: Arc<RwLock<Option<SessionVerificationCancelInfo>>>,
    ) {
        while let Some(state) = stream.next().await {
            match state {
                SasState::KeysExchanged { emojis, decimals } => {
                    if let Some(current_delegate) = Self::current_delegate(&delegate) {
                        if let Some(emojis) = emojis {
                            current_delegate.did_receive_verification_data(
                                SessionVerificationData::Emojis {
                                    emojis: emojis
                                        .emojis
                                        .into_iter()
                                        .map(|emoji| {
                                            Arc::new(SessionVerificationEmoji {
                                                symbol: emoji.symbol.to_owned(),
                                                description: emoji.description.to_owned(),
                                            })
                                        })
                                        .collect(),
                                    indices: emojis.indices.to_vec(),
                                },
                            );
                        } else {
                            current_delegate.did_receive_verification_data(
                                SessionVerificationData::Decimals {
                                    values: vec![decimals.0, decimals.1, decimals.2],
                                },
                            )
                        }
                    }
                }
                SasState::Done { .. } => {
                    if let Some(current_delegate) = Self::current_delegate(&delegate) {
                        current_delegate.did_finish()
                    }
                    break;
                }
                SasState::Cancelled(cancel_info) => {
                    let info = SessionVerificationCancelInfo::from(cancel_info);
                    warn!(
                        "SAS verification cancelled: code={}, reason={}, by_us={}",
                        info.cancel_code, info.reason, info.cancelled_by_us
                    );
                    *sas_cancel_info.write().unwrap() = Some(info);
                    if let Some(current_delegate) = Self::current_delegate(&delegate) {
                        current_delegate.did_cancel()
                    }
                    break;
                }
                SasState::Created { .. }
                | SasState::Started { .. }
                | SasState::Accepted { .. }
                | SasState::Confirmed => (),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, RwLock};

    use super::{
        Delegate, SessionVerificationController, SessionVerificationControllerDelegate,
        SessionVerificationData, SessionVerificationRequestDetails,
    };

    /// A delegate that detaches itself from within a callback. The only
    /// documented way to detach is `set_delegate(None)`, which takes the
    /// delegate write guard. Mirrors the deadlock repro from issue #6669.
    struct ReentrantDelegate {
        slot: Delegate,
    }

    impl SessionVerificationControllerDelegate for ReentrantDelegate {
        fn did_cancel(&self) {
            *self.slot.write().unwrap() = None;
        }
        fn did_receive_verification_request(&self, _: SessionVerificationRequestDetails) {}
        fn did_accept_verification_request(&self) {}
        fn did_start_sas_verification(&self) {}
        fn did_receive_verification_data(&self, _: SessionVerificationData) {}
        fn did_fail(&self) {}
        fn did_finish(&self) {}
    }

    #[test]
    fn invoking_a_callback_does_not_hold_the_delegate_read_guard() {
        let slot: Delegate = Arc::new(RwLock::new(None));
        *slot.write().unwrap() = Some(Arc::new(ReentrantDelegate { slot: slot.clone() }));

        // `current_delegate` must release the read guard before the callback
        // runs. If it held the guard, the re-entrant `set_delegate` (write
        // guard) inside `did_cancel` would deadlock here.
        if let Some(delegate) = SessionVerificationController::current_delegate(&slot) {
            delegate.did_cancel();
        }

        assert!(slot.read().unwrap().is_none(), "delegate should have detached itself");
    }
}

/// Tests of a whole SAS verification between two devices of one user.
#[cfg(all(test, not(target_family = "wasm")))]
mod sas_tests {
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use matrix_sdk::{
        Client,
        encryption::verification::{VerificationRequest, VerificationRequestState},
        ruma::{
            OwnedUserId, api::client::keys::get_keys, device_id,
            events::key::verification::VerificationMethod, owned_device_id, owned_user_id,
        },
        test_utils::mocks::{MatrixMockServer, encryption::PendingToDeviceMessages},
    };
    use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
    use serde_json::{Value, json};
    use strass::assert_let;
    use wiremock::{
        Mock, MockGuard, Request, ResponseTemplate,
        matchers::{header, method, path_regex},
    };

    use super::{
        SessionVerificationController, SessionVerificationControllerDelegate,
        SessionVerificationData, SessionVerificationRequestDetails,
    };

    /// How often each callback was called.
    #[derive(Default)]
    struct Calls {
        /// The flow IDs of the requests that were received.
        requests: Mutex<Vec<String>>,
        accepted: AtomicUsize,
        started: AtomicUsize,
        received_data: AtomicUsize,
        failed: AtomicUsize,
        cancelled: AtomicUsize,
    }

    impl Calls {
        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        fn accepted(&self) -> usize {
            self.accepted.load(Ordering::SeqCst)
        }

        fn started(&self) -> usize {
            self.started.load(Ordering::SeqCst)
        }

        fn received_data(&self) -> usize {
            self.received_data.load(Ordering::SeqCst)
        }

        fn failed(&self) -> usize {
            self.failed.load(Ordering::SeqCst)
        }

        fn cancelled(&self) -> usize {
            self.cancelled.load(Ordering::SeqCst)
        }
    }

    struct CountingDelegate(Arc<Calls>);

    impl SessionVerificationControllerDelegate for CountingDelegate {
        fn did_receive_verification_request(&self, details: SessionVerificationRequestDetails) {
            self.0.requests.lock().unwrap().push(details.flow_id);
        }
        fn did_accept_verification_request(&self) {
            self.0.accepted.fetch_add(1, Ordering::SeqCst);
        }
        fn did_start_sas_verification(&self) {
            self.0.started.fetch_add(1, Ordering::SeqCst);
        }
        fn did_receive_verification_data(&self, _: SessionVerificationData) {
            self.0.received_data.fetch_add(1, Ordering::SeqCst);
        }
        fn did_fail(&self) {
            self.0.failed.fetch_add(1, Ordering::SeqCst);
        }
        fn did_cancel(&self) {
            self.0.cancelled.fetch_add(1, Ordering::SeqCst);
        }
        fn did_finish(&self) {}
    }

    /// Two devices of one user. The other one has asked for a verification.
    struct TestVerification {
        queue: Arc<Mutex<PendingToDeviceMessages>>,
        _queue_guard: MockGuard,
        server: MatrixMockServer,
        ours: Client,
        theirs: Client,
        their_request: VerificationRequest,
        controller: SessionVerificationController,
        calls: Arc<Calls>,
    }

    impl TestVerification {
        /// Our device has received the request, and hasn't looked at it yet.
        async fn requested() -> Self {
            let server = MatrixMockServer::new().await;
            server.mock_crypto_endpoints_preset().await;

            let queue = Arc::new(Mutex::new(PendingToDeviceMessages::default()));
            let queue_guard = server.capture_put_to_device_traffic(queue.clone()).await;

            // If both devices send a start, the one of the smaller device ID
            // wins. So the one of our device, `C`, gets replaced.
            let user_id = owned_user_id!("@alice:example.org");
            let ours = server
                .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("C"))
                .build()
                .await;
            ours.encryption().wait_for_e2ee_initialization_tasks().await;
            ours.encryption().bootstrap_cross_signing(None).await.unwrap();

            let theirs = server
                .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("A"))
                .build()
                .await;
            theirs.encryption().wait_for_e2ee_initialization_tasks().await;
            server.mock_sync().ok_and_run(&theirs, |_| {}).await;
            server
                .mock_sync()
                .ok_and_run(&ours, |builder| {
                    builder.add_change_device(&user_id);
                })
                .await;

            let identity = ours.encryption().get_user_identity(&user_id).await.unwrap().unwrap();
            let controller =
                SessionVerificationController::new(ours.encryption(), identity, ours.account());
            let calls = Arc::new(Calls::default());
            controller.set_delegate(Some(Box::new(CountingDelegate(calls.clone()))));

            let their_request = theirs
                .encryption()
                .get_user_identity(&user_id)
                .await
                .unwrap()
                .unwrap()
                .request_verification_with_methods(vec![VerificationMethod::SasV1])
                .await
                .unwrap();
            server.sync_back_pending_to_device_messages(queue.clone(), &ours).await;

            Self {
                queue,
                _queue_guard: queue_guard,
                server,
                ours,
                theirs,
                their_request,
                controller,
                calls,
            }
        }

        /// Our device has accepted the request.
        async fn ready() -> Self {
            let test = Self::requested().await;

            test.controller
                .acknowledge_verification_request(
                    test.ours.user_id().unwrap().to_string(),
                    test.their_request.flow_id().to_owned(),
                )
                .await
                .unwrap();
            test.controller.accept_verification_request().await.unwrap();
            test.sync_theirs().await;

            test
        }

        /// A third device of the user, which our device has verified.
        async fn add_verified_device(&self) -> Client {
            let user_id = self.ours.user_id().unwrap();
            let device = self
                .server
                .set_up_new_device_for_encryption(&self.ours, device_id!("B"), vec![])
                .await;

            let encryption = self.ours.encryption();
            let ours_view = encryption.get_device(user_id, device_id!("B")).await.unwrap().unwrap();
            ours_view.verify().await.unwrap();
            self.server
                .mock_sync()
                .ok_and_run(&self.ours, |builder| {
                    builder.add_change_device(user_id);
                })
                .await;

            let ours_view = encryption.get_device(user_id, device_id!("B")).await.unwrap().unwrap();
            assert!(ours_view.is_cross_signed_by_owner());
            device
        }

        /// Answer our device like this when it sends an event of this type. The
        /// event isn't delivered to the other device then.
        async fn respond_to_our(&self, event_type: &str, response: ResponseTemplate) {
            let authorization = format!("Bearer {}", self.ours.access_token().unwrap());

            Mock::given(method("PUT"))
                .and(path_regex(format!("/sendToDevice/{}/", event_type.replace('.', r"\."))))
                .and(header("authorization", authorization))
                .respond_with(response)
                .with_priority(1)
                .expect(1)
                .mount(self.server.server())
                .await;
        }

        /// The content of an event for the other device that the homeserver has
        /// received, even if the response is still on its way.
        async fn received_by_the_homeserver(&self, event_type: &str) -> Value {
            let path = format!("/sendToDevice/{event_type}/");

            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let requests = self.server.server().received_requests().await.unwrap();

                    if let Some(request) = requests.iter().find(|r| r.url.path().contains(&path)) {
                        let body: Value = request.body_json().unwrap();
                        let user_id = self.theirs.user_id().unwrap().as_str();
                        let device_id = self.theirs.device_id().unwrap().as_str();
                        return body["messages"][user_id][device_id].clone();
                    }

                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("Our device should have sent the event")
        }

        /// Deliver what has been sent to our device.
        async fn sync_ours(&self) {
            self.server.sync_back_pending_to_device_messages(self.queue.clone(), &self.ours).await;
        }

        /// Deliver what has been sent to the other device.
        async fn sync_theirs(&self) {
            self.server
                .sync_back_pending_to_device_messages(self.queue.clone(), &self.theirs)
                .await;
        }

        /// The ID of the verification that our device has asked the other one
        /// for, before that is delivered.
        fn requested_flow_id(&self) -> String {
            let queue = self.queue.lock().unwrap();
            let events = &queue[self.theirs.user_id().unwrap()][self.theirs.device_id().unwrap()];
            let request = events
                .iter()
                .find(|event| {
                    event.get_field::<String>("type").unwrap().as_deref()
                        == Some("m.key.verification.request")
                })
                .expect("Our device should have asked the other one");

            let content: Value = request.get_field("content").unwrap().unwrap();
            content["transaction_id"].as_str().unwrap().to_owned()
        }

        /// Is an event of this type on its way to the other device?
        fn is_sent_to_theirs(&self, event_type: &str) -> bool {
            self.queue
                .lock()
                .unwrap()
                .get(self.theirs.user_id().unwrap())
                .and_then(|devices| devices.get(self.theirs.device_id().unwrap()))
                .is_some_and(|events| {
                    events.iter().any(|event| {
                        event.get_field::<String>("type").unwrap().as_deref() == Some(event_type)
                    })
                })
        }
    }

    fn rejection() -> ResponseTemplate {
        ResponseTemplate::new(400).set_body_json(json!({ "errcode": "M_UNKNOWN", "error": "No" }))
    }

    async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("Timed out waiting for: {what}"));
    }

    /// Both devices start the SAS verification, and ours is the one that gets
    /// replaced, while the response to our `m.key.verification.start` is still
    /// on its way. Approving must confirm the verification whose emojis are
    /// shown.
    #[tokio::test]
    async fn approving_confirms_the_sas_that_replaced_ours_while_our_start_was_being_sent() {
        let test = TestVerification::ready().await;

        // Both start. The response to our start takes until their start has
        // been received and accepted.
        let their_sas = test.their_request.start_sas().await.unwrap().unwrap();
        test.respond_to_our(
            "m.key.verification.start",
            ResponseTemplate::new(200).set_body_json(json!({})).set_delay(Duration::from_secs(3)),
        )
        .await;

        let start = tokio::spawn({
            let controller = test.controller.clone();
            async move { controller.start_sas_verification().await }
        });
        wait_until("our own SAS", || test.calls.started() == 1).await;

        test.sync_ours().await;
        wait_until("our accept", || test.is_sent_to_theirs("m.key.verification.accept")).await;
        assert!(!start.is_finished(), "Our start should still be waiting for its response");
        start.await.unwrap().unwrap();

        // The accept, and then both keys.
        test.sync_theirs().await;
        test.sync_ours().await;
        test.sync_theirs().await;
        assert!(their_sas.can_be_presented(), "The emojis should be shown");
        wait_until("our emojis", || test.calls.received_data() > 0).await;

        test.controller.approve_verification().await.unwrap();

        assert!(
            test.is_sent_to_theirs("m.key.verification.mac"),
            "Approving should have told the other device that the emojis match"
        );

        // Once for our own verification, and once for the one that replaced it.
        assert_eq!(test.calls.started(), 2);
        assert_eq!(test.calls.received_data(), 1);
        assert_eq!(test.calls.failed(), 0);
        assert_eq!(test.calls.cancelled(), 0);
    }

    /// Only our device starts the SAS verification.
    #[tokio::test]
    async fn starting_a_sas_tells_the_delegate_once() {
        let test = TestVerification::ready().await;

        test.controller.start_sas_verification().await.unwrap();
        wait_until("our own SAS", || test.calls.started() > 0).await;

        test.sync_theirs().await;
        assert_let!(
            VerificationRequestState::Transitioned { verification } = test.their_request.state()
        );
        let their_sas = verification.sas().unwrap();
        their_sas.accept().await.unwrap();

        // The accept, and then both keys.
        test.sync_ours().await;
        test.sync_theirs().await;
        test.sync_ours().await;
        assert!(their_sas.can_be_presented(), "The emojis should be shown");
        wait_until("our emojis", || test.calls.received_data() > 0).await;

        test.controller.approve_verification().await.unwrap();

        assert!(test.is_sent_to_theirs("m.key.verification.mac"));
        assert_eq!(test.calls.started(), 1);
        assert_eq!(test.calls.received_data(), 1);
        assert_eq!(test.calls.failed(), 0);
        assert_eq!(test.calls.cancelled(), 0);
    }

    /// The homeserver rejects our `m.key.verification.start`.
    #[tokio::test]
    async fn failing_to_send_our_start_tells_the_delegate_once() {
        let test = TestVerification::ready().await;
        test.respond_to_our("m.key.verification.start", rejection()).await;

        test.controller.start_sas_verification().await.unwrap();
        wait_until("our own SAS", || test.calls.started() > 0).await;

        assert_eq!(test.calls.started(), 1);
        assert_eq!(test.calls.received_data(), 0);
        assert_eq!(test.calls.failed(), 1);
        assert_eq!(test.calls.cancelled(), 0);
    }

    /// Our `m.key.verification.start` is rejected, but only after the other
    /// device has started a SAS that replaced ours.
    #[tokio::test]
    async fn failing_to_send_a_replaced_start_is_not_a_failure() {
        let test = TestVerification::ready().await;

        test.their_request.start_sas().await.unwrap().unwrap();
        test.respond_to_our(
            "m.key.verification.start",
            rejection().set_delay(Duration::from_secs(3)),
        )
        .await;

        let start = tokio::spawn({
            let controller = test.controller.clone();
            async move { controller.start_sas_verification().await }
        });
        wait_until("our own SAS", || test.calls.started() == 1).await;

        test.sync_ours().await;
        wait_until("their SAS", || test.calls.started() == 2).await;
        assert!(!start.is_finished(), "Our start should still be waiting for its response");
        start.await.unwrap().unwrap();

        assert_eq!(test.calls.started(), 2);
        assert_eq!(test.calls.failed(), 0);
        assert_eq!(test.calls.cancelled(), 0);
    }

    /// The keys are exchanged while the response to our
    /// `m.key.verification.accept` is still on its way.
    #[tokio::test]
    async fn emojis_that_are_known_before_our_accept_has_returned_are_shown() {
        let test = TestVerification::ready().await;

        let their_sas = test.their_request.start_sas().await.unwrap().unwrap();
        test.respond_to_our(
            "m.key.verification.accept",
            ResponseTemplate::new(200).set_body_json(json!({})).set_delay(Duration::from_secs(3)),
        )
        .await;
        test.sync_ours().await;

        let accept = test.received_by_the_homeserver("m.key.verification.accept").await;
        test.server
            .mock_sync()
            .ok_and_run(&test.theirs, |builder| {
                builder.add_to_device_event(json!({
                    "sender": test.ours.user_id().unwrap(),
                    "type": "m.key.verification.accept",
                    "content": accept,
                }));
            })
            .await;

        // Both keys.
        test.sync_ours().await;
        test.sync_theirs().await;
        assert!(their_sas.can_be_presented(), "The other device should show the emojis");
        assert_eq!(test.calls.started(), 0, "Our accept should still wait for its response");

        wait_until("our emojis", || test.calls.received_data() > 0).await;
        assert_eq!(test.calls.started(), 1);
        assert_eq!(test.calls.failed(), 0);

        test.controller.approve_verification().await.unwrap();
        assert!(test.is_sent_to_theirs("m.key.verification.mac"));
    }

    /// The request of the other device was ignored, so a new one cancels both
    /// before we can listen to it.
    #[tokio::test]
    async fn a_request_that_is_cancelled_from_the_start_tells_the_delegate() {
        let test = TestVerification::requested().await;

        // Our request goes to all devices at once, which the captured traffic
        // doesn't support. The other device doesn't need to hear about it.
        let authorization = format!("Bearer {}", test.ours.access_token().unwrap());
        Mock::given(method("PUT"))
            .and(path_regex(r"/sendToDevice/m\.key\.verification\.(request|cancel)/"))
            .and(header("authorization", authorization))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .with_priority(1)
            .mount(test.server.server())
            .await;

        test.controller.request_device_verification().await.unwrap();

        wait_until("the cancellation", || test.calls.cancelled() > 0).await;
        assert_eq!(test.calls.cancelled(), 1);
        assert_eq!(test.calls.started(), 0);
        assert!(test.controller.request_cancel_info().is_some());
    }

    /// A new device has asked for a verification, which was cancelled. Another
    /// device is verified already, so a request to all would only reach that
    /// one.
    #[tokio::test]
    async fn a_request_to_one_device_reaches_it_although_another_one_is_verified() {
        let test = TestVerification::ready().await;
        test.controller.cancel_verification().await.unwrap();
        wait_until("the cancellation", || test.calls.cancelled() > 0).await;
        test.sync_theirs().await;
        assert!(test.their_request.is_cancelled());

        let verified = test.add_verified_device().await;

        test.controller
            .request_own_device_verification(test.theirs.device_id().unwrap().to_string())
            .await
            .unwrap();

        assert!(test.is_sent_to_theirs("m.key.verification.request"));
        assert!(
            test.queue
                .lock()
                .unwrap()
                .get(verified.user_id().unwrap())
                .is_none_or(|devices| !devices.contains_key(verified.device_id().unwrap())),
            "The other device shouldn't have been asked"
        );

        // The one that was asked can go on with it.
        let flow_id = test.requested_flow_id();
        test.sync_theirs().await;
        let request = test
            .theirs
            .encryption()
            .get_verification_request(test.ours.user_id().unwrap(), flow_id)
            .await
            .expect("The other device should know the request");
        request.accept_with_methods(vec![VerificationMethod::SasV1]).await.unwrap();
        test.sync_ours().await;
        wait_until("their answer", || test.calls.accepted() > 0).await;

        assert_eq!(test.calls.failed(), 0);
        assert_eq!(test.calls.cancelled(), 1);
    }

    /// Nobody is asked then, neither another device nor all of them.
    #[tokio::test]
    async fn a_request_to_an_unknown_device_or_ourselves_is_an_error() {
        let test = TestVerification::requested().await;

        for device_id in ["UNKNOWN", test.ours.device_id().unwrap().as_str()] {
            test.controller
                .request_own_device_verification(device_id.to_owned())
                .await
                .unwrap_err();
        }

        assert!(!test.is_sent_to_theirs("m.key.verification.request"));
        assert!(!test.their_request.is_cancelled());
    }

    /// There is nothing to confirm before the emojis are known.
    #[tokio::test]
    async fn approving_without_emojis_is_an_error() {
        let test = TestVerification::ready().await;

        test.controller.start_sas_verification().await.unwrap();
        wait_until("our own SAS", || test.calls.started() > 0).await;

        assert!(test.controller.approve_verification().await.is_err());
        assert!(!test.is_sent_to_theirs("m.key.verification.mac"));
    }

    /// Our device, in a whole FFI client, and requests that other devices send
    /// it before or after we know them.
    struct RequestsOfNewDevices {
        queue: Arc<Mutex<PendingToDeviceMessages>>,
        _queue_guard: MockGuard,
        server: MatrixMockServer,
        user_id: OwnedUserId,
        ours: Client,
        controller: Arc<SessionVerificationController>,
        calls: Arc<Calls>,
        /// Owns the controller that the event handlers use.
        _ffi_client: crate::client::Client,
    }

    impl RequestsOfNewDevices {
        async fn new() -> Self {
            let server = MatrixMockServer::new().await;
            server.mock_crypto_endpoints_preset().await;

            let queue = Arc::new(Mutex::new(PendingToDeviceMessages::default()));
            let queue_guard = server.capture_put_to_device_traffic(queue.clone()).await;

            let user_id = owned_user_id!("@alice:example.org");
            server.mock_get_profile(&user_id).ok_with_fields(vec![]).mount().await;

            let ours = server
                .client_builder_for_crypto_end_to_end(&user_id, &owned_device_id!("C"))
                .on_builder(|builder| {
                    builder.cross_process_store_config(CrossProcessLockConfig::SingleProcess)
                })
                .build()
                .await;
            ours.encryption().wait_for_e2ee_initialization_tasks().await;
            ours.encryption().bootstrap_cross_signing(None).await.unwrap();
            server
                .mock_sync()
                .ok_and_run(&ours, |builder| {
                    builder.add_change_device(&user_id);
                })
                .await;

            let ffi_client =
                crate::client::Client::new(ours.clone(), None, None, None).await.unwrap();
            let controller = ffi_client.get_session_verification_controller().await.unwrap();
            let calls = Arc::new(Calls::default());
            controller.set_delegate(Some(Box::new(CountingDelegate(calls.clone()))));

            Self {
                queue,
                _queue_guard: queue_guard,
                server,
                user_id,
                ours,
                controller,
                calls,
                _ffi_client: ffi_client,
            }
        }

        /// A new device uploads its keys. Our device doesn't hear about it yet.
        async fn add_device(&self, device_id: &str) {
            let device = self
                .server
                .client_builder_for_crypto_end_to_end(&self.user_id, device_id.into())
                .build()
                .await;
            self.server.mock_sync().ok_and_run(&device, |_| {}).await;
        }

        async fn knows_device(&self, device_id: &str) -> bool {
            let encryption = self.ours.encryption();
            encryption.get_device(&self.user_id, device_id.into()).await.unwrap().is_some()
        }

        /// A sync that says that our devices have changed, and delivers these
        /// events. Our device asks for the keys only after that.
        async fn sync(&self, events: impl IntoIterator<Item = Value>) {
            self.server
                .mock_sync()
                .ok_and_run(&self.ours, |builder| {
                    builder.add_change_device(&self.user_id);
                    for event in events {
                        builder.add_to_device_event(event);
                    }
                })
                .await;
        }

        /// A request that a device of our user sent this many seconds ago.
        fn request(&self, flow_id: &str, device_id: &str, age: u64) -> Value {
            let sent = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() - age;

            json!({
                "sender": self.user_id,
                "type": "m.key.verification.request",
                "content": {
                    "from_device": device_id,
                    "methods": ["m.sas.v1"],
                    "timestamp": sent * 1000,
                    "transaction_id": flow_id,
                },
            })
        }

        /// Don't answer our device when it asks for keys.
        async fn reject_key_queries(&self) -> Arc<()> {
            self.answer_key_queries(rejection()).await
        }

        /// Answer as if this device had been removed.
        async fn hide_device(&self, device_id: &str) -> Arc<()> {
            self.answer_key_queries(self.keys_without_device(device_id).await).await
        }

        /// The answer to a key query, but without this device.
        async fn keys_without_device(&self, device_id: &str) -> ResponseTemplate {
            let mut keys = self.ours.send(get_keys::v3::Request::new()).await.unwrap();
            let devices = keys.device_keys.get_mut(&self.user_id).unwrap();
            devices.remove(<&matrix_sdk::ruma::DeviceId>::from(device_id)).unwrap();

            ResponseTemplate::new(200).set_body_json(json!({
                "device_keys": keys.device_keys,
                "master_keys": keys.master_keys,
                "self_signing_keys": keys.self_signing_keys,
                "user_signing_keys": keys.user_signing_keys,
            }))
        }

        /// How many times the homeserver was asked for keys, even if the answer
        /// is still on its way.
        async fn key_queries(&self) -> usize {
            let requests = self.server.server().received_requests().await.unwrap();
            requests.iter().filter(|r| r.url.path().ends_with("/keys/query")).count()
        }

        /// Answer like this until the returned guard is dropped. A `MockGuard`
        /// can't do that: it may unmount another mock if there is a priority.
        async fn answer_key_queries(&self, response: ResponseTemplate) -> Arc<()> {
            let guard = Arc::new(());
            let is_active = Arc::downgrade(&guard);

            Mock::given(method("POST"))
                .and(path_regex("/keys/query"))
                .and(move |_: &Request| is_active.strong_count() > 0)
                .respond_with(response)
                .with_priority(1)
                .mount(self.server.server())
                .await;

            guard
        }

        /// Does our device know a request with this ID?
        async fn knows_request(&self, flow_id: &str) -> bool {
            self.ours.encryption().get_verification_request(&self.user_id, flow_id).await.is_some()
        }

        /// The requests the app was told about, once nothing is on its way
        /// anymore.
        async fn requests_in_the_end(&self) -> Vec<String> {
            // The handlers of a kept request run in a task of their own.
            tokio::time::sleep(Duration::from_millis(500)).await;
            self.calls.requests()
        }
    }

    /// Our device was asleep while a new one signed in and asked for a
    /// verification. So both arrive in the same sync, and we only get the keys
    /// of the new device after that.
    #[tokio::test]
    async fn a_request_that_arrives_together_with_its_new_device_reaches_the_app_once() {
        let test = RequestsOfNewDevices::new().await;
        test.add_device("A").await;
        assert!(!test.knows_device("A").await);

        test.sync([test.request("flow", "A", 0)]).await;
        wait_until("the request", || !test.calls.requests().is_empty()).await;

        // Another answer with our devices doesn't bring it back.
        test.sync([]).await;
        assert_eq!(test.requests_in_the_end().await, ["flow"]);

        // It can be accepted like any other.
        test.controller
            .acknowledge_verification_request(test.user_id.to_string(), "flow".to_owned())
            .await
            .unwrap();
        test.controller.accept_verification_request().await.unwrap();

        let queue = test.queue.lock().unwrap();
        let answer = &queue[&test.user_id][device_id!("A")][0];
        assert_eq!(
            answer.get_field::<String>("type").unwrap().as_deref(),
            Some("m.key.verification.ready")
        );
    }

    /// The normal case: we don't need any keys then.
    #[tokio::test]
    async fn a_request_from_a_known_device_reaches_the_app_once() {
        let test = RequestsOfNewDevices::new().await;
        test.add_device("A").await;
        test.sync([]).await;
        assert!(test.knows_device("A").await);

        let no_keys = test.reject_key_queries().await;
        test.sync([test.request("flow", "A", 0)]).await;
        assert_eq!(test.requests_in_the_end().await, ["flow"]);

        drop(no_keys);
        test.sync([]).await;
        assert_eq!(test.requests_in_the_end().await, ["flow"]);
    }

    /// One request is too old when it arrives, the other one gets too old while
    /// we wait for the keys.
    #[tokio::test]
    async fn a_request_that_is_too_old_once_the_device_is_known_is_dropped() {
        let test = RequestsOfNewDevices::new().await;
        test.add_device("A").await;

        // A request is valid for 10 minutes.
        let no_keys = test.reject_key_queries().await;
        test.sync([test.request("too old", "A", 660), test.request("nearly", "A", 597)]).await;
        tokio::time::sleep(Duration::from_secs(5)).await;

        drop(no_keys);
        test.sync([]).await;
        assert!(test.knows_device("A").await);

        assert!(test.requests_in_the_end().await.is_empty());
        assert!(!test.knows_request("too old").await);
        assert!(!test.knows_request("nearly").await);
    }

    /// The other request shows that both would still have been there.
    #[tokio::test]
    async fn a_request_that_is_cancelled_before_the_device_is_known_is_dropped() {
        let test = RequestsOfNewDevices::new().await;
        test.add_device("A").await;

        let no_keys = test.reject_key_queries().await;
        test.sync([test.request("cancelled", "A", 0), test.request("other", "A", 0)]).await;
        test.sync([json!({
            "sender": test.user_id,
            "type": "m.key.verification.cancel",
            "content": {
                "code": "m.user",
                "reason": "The user cancelled the verification.",
                "transaction_id": "cancelled",
            },
        })])
        .await;
        assert!(test.requests_in_the_end().await.is_empty());

        drop(no_keys);
        test.sync([]).await;

        assert_eq!(test.requests_in_the_end().await, ["other"]);
        assert!(!test.knows_request("cancelled").await);
    }

    /// The answer doesn't have the device. That it appears later doesn't bring
    /// the request back.
    #[tokio::test]
    async fn a_request_from_a_device_that_stays_unknown_is_dropped() {
        let test = RequestsOfNewDevices::new().await;

        test.sync([test.request("flow", "A", 0)]).await;
        assert!(!test.knows_device("A").await);

        test.add_device("A").await;
        test.sync([]).await;
        assert!(test.knows_device("A").await);

        assert!(test.requests_in_the_end().await.is_empty());
        assert!(!test.knows_request("flow").await);
    }

    /// We asked for the keys before the device and its request arrived, and the
    /// answer comes after them. It can't have the device, but the next one has.
    #[tokio::test]
    async fn an_older_answer_without_the_device_doesnt_drop_its_request() {
        let test = RequestsOfNewDevices::new().await;
        test.add_device("A").await;

        let old_answer = test.keys_without_device("A").await.set_delay(Duration::from_secs(3));
        let old_answer = test.answer_key_queries(old_answer).await;
        let key_queries = test.key_queries().await;
        let old_query = tokio::spawn({
            let encryption = test.ours.encryption();
            let user_id = test.user_id.clone();
            async move { encryption.request_user_identity(&user_id).await.map(|_| ()) }
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while test.key_queries().await == key_queries {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("Our device should have asked for the keys");
        drop(old_answer);

        // The query after this sync fails, so the old answer is the first one.
        let no_keys = test.reject_key_queries().await;
        test.sync([test.request("flow", "A", 0)]).await;
        assert!(!old_query.is_finished(), "The old answer should still be on its way");
        old_query.await.unwrap().unwrap();
        assert!(!test.knows_device("A").await);
        assert!(test.requests_in_the_end().await.is_empty());

        drop(no_keys);
        test.sync([]).await;
        assert!(test.knows_device("A").await);
        assert_eq!(test.requests_in_the_end().await, ["flow"]);
    }

    /// We knew the device, but it was removed before its request arrived.
    #[tokio::test]
    async fn a_request_from_a_removed_device_is_dropped() {
        let test = RequestsOfNewDevices::new().await;
        test.add_device("A").await;
        test.sync([]).await;
        assert!(test.knows_device("A").await);

        let removed = test.hide_device("A").await;
        test.sync([]).await;
        assert!(!test.knows_device("A").await);
        test.sync([test.request("flow", "A", 0)]).await;

        drop(removed);
        test.sync([]).await;
        assert!(test.knows_device("A").await);

        assert!(test.requests_in_the_end().await.is_empty());
        assert!(!test.knows_request("flow").await);
    }

    /// Only the newest few are kept, and other users can't push them out. Each
    /// request cancels one that is still waiting, and itself, as it does if we
    /// know the device. So of the last five, only the last one remains.
    #[tokio::test]
    async fn of_many_requests_at_once_only_the_newest_few_are_kept() {
        let test = RequestsOfNewDevices::new().await;
        test.add_device("A").await;

        let ours = (1..=8).map(|i| test.request(&format!("flow {i}"), "A", 0));
        let of_others = (1..=8).map(|i| {
            let mut request = test.request(&format!("other {i}"), "M", 0);
            request["sender"] = json!("@mallory:example.org");
            request
        });
        test.sync(ours.chain(of_others)).await;

        assert_eq!(test.requests_in_the_end().await, ["flow 8"]);
        assert!(!test.knows_request("flow 3").await);
        assert!(test.knows_request("flow 4").await);
    }
}
