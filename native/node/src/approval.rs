// One evaluation per assertion. Never use a persisted result or an agent-supplied PIN.
use napi::{Env, Error, Result, Task, bindgen_prelude::AsyncTask};
use napi_derive::napi;
use std::time::{Duration, Instant};

pub struct Approval {
    reason: String,
    deadline: Instant,
}

#[napi]
pub fn verify_device_owner(reason: String, timeout_ms: u32) -> Result<AsyncTask<Approval>> {
    if reason.is_empty() || reason.len() > 1024 || !(1..=120_000).contains(&timeout_ms) {
        return Err(Error::from_reason("Invalid authentication request"));
    }
    Ok(AsyncTask::new(Approval {
        reason,
        deadline: Instant::now() + Duration::from_millis(timeout_ms.into()),
    }))
}
impl Task for Approval {
    type Output = bool;
    type JsValue = bool;
    fn compute(&mut self) -> Result<bool> {
        if Instant::now() >= self.deadline {
            return Ok(false);
        }
        platform::verify(&self.reason, self.deadline)
    }
    fn resolve(&mut self, _: Env, approved: bool) -> Result<bool> {
        Ok(approved && Instant::now() < self.deadline)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use block2::RcBlock;
    use objc2::{rc::autoreleasepool, runtime::Bool};
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};
    use std::sync::mpsc;
    pub fn verify(reason: &str, deadline: Instant) -> Result<bool> {
        autoreleasepool(|_| {
            let policy = LAPolicy::DeviceOwnerAuthentication;
            // SAFETY: fresh context confined to this worker. Only a Send channel
            // crosses to Apple's reply queue. The NSError pointer is never retained.
            let ctx = unsafe { LAContext::new() };
            unsafe { ctx.canEvaluatePolicy_error(policy) }
                .map_err(|_| Error::from_reason("macOS device owner authentication unavailable"))?;
            let (tx, rx) = mpsc::channel();
            let reply = RcBlock::new(move |success: Bool, err: *mut NSError| {
                let _ = tx.send(success.as_bool() && err.is_null());
            });
            let prompt = NSString::from_str(reason);
            // SAFETY: the reply owns its sender and is valid on any queue.
            unsafe { ctx.evaluatePolicy_localizedReason_reply(policy, &prompt, &reply) };
            let decision = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
            // SAFETY: invalidate on the creating thread, including on timeout.
            unsafe { ctx.invalidate() };
            Ok(matches!(decision, Ok(true)))
        })
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use windows::{
        Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier},
        Win32::{
            System::{
                Console::GetConsoleWindow,
                WinRT::{
                    IUserConsentVerifierInterop, RO_INIT_MULTITHREADED, RoInitialize,
                    RoUninitialize,
                },
            },
            UI::WindowsAndMessaging::GetForegroundWindow,
        },
        core::{HSTRING, factory},
    };
    use windows_future::{AsyncStatus, IAsyncOperation};
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: paired with a successful RoInitialize on this worker.
            unsafe { RoUninitialize() }
        }
    }
    pub fn verify(reason: &str, deadline: Instant) -> Result<bool> {
        request(reason, deadline)
            .map_err(|_| Error::from_reason("Windows Hello unavailable or cancelled"))
    }
    fn request(reason: &str, deadline: Instant) -> windows::core::Result<bool> {
        // SAFETY: borrow only the caller's active console. Never activate a window.
        let window = unsafe { GetConsoleWindow() };
        if window.0.is_null() || window != unsafe { GetForegroundWindow() } {
            return Ok(false);
        }
        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }?;
        let _apartment = Apartment;
        let verifier = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()?;
        // SAFETY: the desktop verifier receives a valid active application HWND.
        let op: IAsyncOperation<UserConsentVerificationResult> =
            unsafe { verifier.RequestVerificationForWindowAsync(window, &HSTRING::from(reason)) }?;
        while op.Status()? == AsyncStatus::Started {
            if Instant::now() >= deadline {
                op.Cancel()?;
                return Ok(false);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(op.GetResults()? == UserConsentVerificationResult::Verified)
    }
}
#[cfg(not(any(target_os = "macos", windows)))]
mod platform {
    use super::*;
    pub fn verify(_: &str, _: Instant) -> Result<bool> {
        Err(Error::from_reason(
            "No supported OS user verification provider on this platform",
        ))
    }
}
