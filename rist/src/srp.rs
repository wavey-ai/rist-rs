use crate::{Error, Result};
use std::ptr;

pub(crate) unsafe fn enable_from_peer_config(
    peer: *mut rist_sys::rist_peer,
    config: &rist_sys::rist_peer_config,
) -> Result<()> {
    if !has_peer_credentials(config) {
        return Ok(());
    }

    let ret = unsafe {
        rist_sys::rist_enable_eap_srp_2(
            peer,
            config.srp_username.as_ptr(),
            config.srp_password.as_ptr(),
            None,
            ptr::null_mut(),
        )
    };
    if ret != 0 {
        return Err(Error::Configuration(format!(
            "failed to enable SRP authentication: {ret}"
        )));
    }
    Ok(())
}

pub(crate) fn has_peer_credentials(config: &rist_sys::rist_peer_config) -> bool {
    !c_char_array_is_empty(&config.srp_username) && !c_char_array_is_empty(&config.srp_password)
}

fn c_char_array_is_empty(input: &[std::os::raw::c_char]) -> bool {
    input.first().copied().unwrap_or_default() == 0
}

#[cfg(unix)]
pub(crate) use verifier::install_provider;
#[cfg(unix)]
pub use verifier::{SrpVerifier, SrpVerifierGroup, SrpVerifierHashVersion, SrpVerifierProvider};

#[cfg(unix)]
mod verifier {
    use super::{Error, Result};
    use std::cmp::Ordering;
    use std::ffi::{c_char, c_int, c_void, CStr, CString};
    use std::mem;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::ptr::{self, NonNull};
    use std::sync::Arc;
    use zeroize::Zeroize;

    // Leave space for EAP and length fields in librist's 1500-byte challenge.
    const MAX_CHALLENGE_DATA: usize = 1400;
    const MAX_SALT_BYTES: usize = 64;

    /// Hashing versions used by librist's SRP verifier lookup.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    #[repr(i32)]
    pub enum SrpVerifierHashVersion {
        /// Historical Mbed TLS combined hashing. Only supported by librist's
        /// compatible Mbed TLS builds.
        LegacyMbedTlsSha256 = 0,
        CorrectSha256 = 1,
    }

    impl SrpVerifierHashVersion {
        fn maximum(raw: c_int) -> Option<Self> {
            match raw {
                0 => Some(Self::LegacyMbedTlsSha256),
                1.. => Some(Self::CorrectSha256),
                _ => None,
            }
        }
    }

    /// Group to advertise for an SRP verifier.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SrpVerifierGroup {
        Default2048,
        /// Hex constants from a trusted SRP group. Use an odd modulus between
        /// 128 and 1024 bytes and a generator strictly between 1 and the modulus.
        /// Librist 0.2.20 pads explicit-group challenges. Use
        /// [`Self::Default2048`] in all-librist 0.2.20 sessions. The native
        /// rist-rs client accepts the padded challenge.
        Explicit {
            modulus: CString,
            generator: CString,
        },
    }

    /// An application-supplied verifier and its generation. The verifier and
    /// salt are unsigned big-endian bytes, not the user's passphrase.
    #[derive(Clone)]
    pub struct SrpVerifier {
        salt: Vec<u8>,
        verifier: Vec<u8>,
        group: SrpVerifierGroup,
        hash_version: SrpVerifierHashVersion,
        generation: u64,
    }

    impl SrpVerifier {
        pub fn new(
            salt: Vec<u8>,
            verifier: Vec<u8>,
            group: SrpVerifierGroup,
            hash_version: SrpVerifierHashVersion,
            generation: u64,
        ) -> Result<Self> {
            let record = Self {
                salt,
                verifier,
                group,
                hash_version,
                generation,
            };
            record.validate()?;
            Ok(record)
        }

        pub fn hash_version(&self) -> SrpVerifierHashVersion {
            self.hash_version
        }

        /// Zero opts into librist's periodic reauthentication without
        /// generation-only polls. Nonzero values identify a credential version.
        pub fn generation(&self) -> u64 {
            self.generation
        }

        fn validate(&self) -> Result<()> {
            let (modulus_bytes, challenge_group_bytes) = match &self.group {
                SrpVerifierGroup::Default2048 => (256, 0),
                SrpVerifierGroup::Explicit { modulus, generator } => {
                    let modulus = significant_hex(modulus).ok_or_else(invalid_group)?;
                    let generator = significant_hex(generator).ok_or_else(invalid_group)?;
                    let modulus_bytes = modulus.len().div_ceil(2);
                    if !(128..=1024).contains(&modulus_bytes)
                        || !modulus
                            .last()
                            .is_some_and(|byte| b"13579bBdDfF".contains(byte))
                        || generator == b"1"
                        || hex_cmp(generator, modulus) != Ordering::Less
                    {
                        return Err(invalid_group());
                    }
                    (modulus_bytes, modulus_bytes + generator.len().div_ceil(2))
                }
            };
            if self.salt.is_empty()
                || self.salt.len() > MAX_SALT_BYTES
                || self.salt.len() > MAX_CHALLENGE_DATA.saturating_sub(challenge_group_bytes)
            {
                return Err(Error::Configuration(
                    "SRP salt does not fit the challenge".into(),
                ));
            }
            if self.verifier.len() > modulus_bytes || !self.verifier.iter().any(|&byte| byte != 0) {
                return Err(Error::Configuration(
                    "invalid SRP verifier length or value".into(),
                ));
            }
            Ok(())
        }
    }

    impl Drop for SrpVerifier {
        fn drop(&mut self) {
            self.salt.zeroize();
            self.verifier.zeroize();
        }
    }

    /// Supply verifiers to one librist peer from the protocol worker. Keep
    /// lookups bounded and avoid calling back into the same librist context.
    pub trait SrpVerifierProvider: Send + Sync + 'static {
        /// Return a verifier at or below the maximum hashing version. `None`
        /// refuses authentication for the supplied username.
        fn lookup(&self, username: &CStr, maximum: SrpVerifierHashVersion) -> Option<SrpVerifier>;

        /// Check a cached nonzero generation. An unchanged value leaves
        /// the current session authenticated. A changed value or `None`
        /// requests reauthentication. Override to avoid loading a verifier
        /// for each generation poll.
        fn current_generation(
            &self,
            username: &CStr,
            maximum: SrpVerifierHashVersion,
            _cached_generation: u64,
        ) -> Option<u64> {
            self.lookup(username, maximum)
                .filter(|record| record.hash_version() <= maximum)
                .map(|record| record.generation())
        }
    }

    pub(crate) fn install_provider<P: SrpVerifierProvider>(
        peer: NonNull<rist_sys::rist_peer>,
        provider: P,
    ) -> Result<Arc<dyn SrpVerifierProvider>> {
        let provider = Arc::new(provider);
        let code = unsafe {
            rist_sys::rist_enable_eap_srp_2(
                peer.as_ptr(),
                ptr::null(),
                ptr::null(),
                Some(lookup::<P>),
                Arc::as_ptr(&provider).cast_mut().cast(),
            )
        };
        crate::ffi::check(code, "enable peer SRP verifier provider")?;
        Ok(provider)
    }

    unsafe extern "C" fn lookup<P: SrpVerifierProvider>(
        username: *mut c_char,
        data: *mut rist_sys::librist_verifier_lookup_data_t,
        hash_version: *mut c_int,
        generation: *mut u64,
        opaque: *mut c_void,
    ) {
        let (Some(provider), Some(hash_version), Some(generation)) = (
            unsafe { opaque.cast::<P>().as_ref() },
            unsafe { hash_version.as_mut() },
            unsafe { generation.as_mut() },
        ) else {
            return;
        };
        let cached_generation = *generation;
        *generation = 0;
        let mut output = unsafe { data.as_mut() };
        if let Some(out) = output.as_deref_mut() {
            *out = Default::default();
        }
        let Some(maximum) = SrpVerifierHashVersion::maximum(*hash_version) else {
            return;
        };
        if username.is_null() {
            return;
        }
        let username = unsafe { CStr::from_ptr(username) };
        let result = catch_unwind(AssertUnwindSafe(|| {
            if let Some(output) = output {
                let Some(record) = provider
                    .lookup(username, maximum)
                    .filter(|record| record.hash_version() <= maximum)
                else {
                    return;
                };
                if let Some(data) = copy_for_librist(&record) {
                    *output = data;
                    *hash_version = record.hash_version() as c_int;
                    *generation = record.generation();
                }
            } else if let Some(current) =
                provider.current_generation(username, maximum, cached_generation)
            {
                *generation = current;
            }
        }));
        if let Err(panic_payload) = result {
            // Dropping an application-defined panic payload can panic again.
            mem::forget(panic_payload);
        }
    }

    fn copy_for_librist(record: &SrpVerifier) -> Option<rist_sys::librist_verifier_lookup_data_t> {
        let verifier = CBytes::copy(&record.verifier)?;
        let salt = CBytes::copy(&record.salt)?;
        let groups = match &record.group {
            SrpVerifierGroup::Default2048 => None,
            SrpVerifierGroup::Explicit { modulus, generator } => Some((
                CBytes::copy(modulus.as_bytes_with_nul())?,
                CBytes::copy(generator.as_bytes_with_nul())?,
            )),
        };
        let (modulus, generator): (*mut c_char, *mut c_char) = groups.map_or(
            (ptr::null_mut(), ptr::null_mut()),
            |(modulus, generator)| (modulus.into_raw().cast(), generator.into_raw().cast()),
        );
        Some(rist_sys::librist_verifier_lookup_data_t {
            verifier_len: record.verifier.len(),
            verifier: verifier.into_raw(),
            salt_len: record.salt.len(),
            salt: salt.into_raw(),
            default_ng: modulus.is_null(),
            n_modulus_ascii: modulus,
            generator_ascii: generator,
        })
    }

    // C owns the buffers after publication and releases them with free().
    // The guards also release every earlier allocation on partial failure.
    struct CBytes(NonNull<u8>);

    impl CBytes {
        fn copy(bytes: &[u8]) -> Option<Self> {
            let address = NonNull::new(unsafe { libc::malloc(bytes.len()) }.cast::<u8>())?;
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), address.as_ptr(), bytes.len()) };
            Some(Self(address))
        }

        fn into_raw(self) -> *mut u8 {
            let address = self.0.as_ptr();
            mem::forget(self);
            address
        }
    }

    impl Drop for CBytes {
        fn drop(&mut self) {
            unsafe { libc::free(self.0.as_ptr().cast()) };
        }
    }

    fn significant_hex(string: &CStr) -> Option<&[u8]> {
        let bytes = string.to_bytes();
        if bytes.len() > 2048 || !bytes.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        bytes
            .iter()
            .position(|&byte| byte != b'0')
            .map(|first| &bytes[first..])
    }

    fn hex_cmp(left: &[u8], right: &[u8]) -> Ordering {
        left.len().cmp(&right.len()).then_with(|| {
            left.iter()
                .map(u8::to_ascii_lowercase)
                .cmp(right.iter().map(u8::to_ascii_lowercase))
        })
    }

    fn invalid_group() -> Error {
        Error::Configuration("invalid explicit SRP group".into())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

        #[derive(Default)]
        struct Probe {
            full: AtomicUsize,
            checks: AtomicUsize,
        }

        impl SrpVerifierProvider for Probe {
            fn lookup(&self, _: &CStr, _: SrpVerifierHashVersion) -> Option<SrpVerifier> {
                self.full.fetch_add(1, Relaxed);
                SrpVerifier::new(
                    vec![9],
                    vec![2],
                    SrpVerifierGroup::Default2048,
                    SrpVerifierHashVersion::CorrectSha256,
                    7,
                )
                .ok()
            }

            fn current_generation(
                &self,
                _: &CStr,
                _: SrpVerifierHashVersion,
                cached: u64,
            ) -> Option<u64> {
                self.checks.fetch_add(1, Relaxed);
                Some(cached)
            }
        }

        #[test]
        fn generation_query_and_hash_version_denial_do_not_publish_verifier_memory() {
            let user = CString::new("test").unwrap();
            let probe = Probe::default();
            let opaque = (&probe as *const Probe).cast_mut().cast();
            let mut hash_version = SrpVerifierHashVersion::LegacyMbedTlsSha256 as c_int;
            let mut generation = 0;
            let mut output = rist_sys::librist_verifier_lookup_data_t::default();
            unsafe {
                lookup::<Probe>(
                    user.as_ptr().cast_mut(),
                    &mut output,
                    &mut hash_version,
                    &mut generation,
                    opaque,
                );
            }
            assert!(output.verifier.is_null());
            assert!(output.salt.is_null());
            assert_eq!(generation, 0);

            hash_version = SrpVerifierHashVersion::CorrectSha256 as c_int;
            generation = 7;
            unsafe {
                lookup::<Probe>(
                    user.as_ptr().cast_mut(),
                    ptr::null_mut(),
                    &mut hash_version,
                    &mut generation,
                    opaque,
                );
            }
            assert_eq!(generation, 7);
            assert_eq!(probe.full.load(Relaxed), 1);
            assert_eq!(probe.checks.load(Relaxed), 1);
        }
    }
}
