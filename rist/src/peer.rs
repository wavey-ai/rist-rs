use crate::{Error, Result};
use std::collections::HashMap;
use std::ffi::CString;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};

/// All fields in the linked librist peer configuration. Settings may include
/// a passphrase and SRP credentials.
pub use rist_sys::rist_peer_config as PeerSettings;

/// A reusable peer configuration parsed and initialized by librist.
pub struct PeerConfiguration(pub(crate) crate::ffi::ParsedPeerConfig);

impl PeerConfiguration {
    pub fn parse(url: &str) -> Result<Self> {
        Ok(Self(crate::ffi::ParsedPeerConfig::parse(url)?))
    }

    pub fn settings(&self) -> &PeerSettings {
        self.0.settings()
    }

    /// Edit the versioned peer settings. Invalid edits leave the
    /// configuration available with its previous values.
    pub fn update(&mut self, edit: impl FnOnce(&mut PeerSettings)) -> Result<()> {
        self.0.configure(|settings| {
            let mut candidate = *settings;
            edit(&mut candidate);
            validate_settings(&candidate, settings.version)?;
            *settings = candidate;
            Ok(())
        })
    }
}

fn validate_settings(settings: &PeerSettings, version: i32) -> Result<()> {
    if settings.version != version {
        return Err(Error::Configuration(
            "peer configuration version is immutable".into(),
        ));
    }
    let strings: [(&str, &[std::ffi::c_char]); 7] = [
        ("address", &settings.address),
        ("miface", &settings.miface),
        ("secret", &settings.secret),
        ("cname", &settings.cname),
        ("srp_username", &settings.srp_username),
        ("srp_password", &settings.srp_password),
        ("multicast_source", &settings.multicast_source),
    ];
    for (field, string) in strings {
        if !string.contains(&0) {
            return Err(Error::Configuration(format!(
                "peer field {field} needs a NUL terminator"
            )));
        }
    }
    if settings.address[0] == 0 || !matches!(settings.key_size, 0 | 128 | 192 | 256) {
        return Err(Error::Configuration(
            "invalid peer address or AES key size".into(),
        ));
    }
    if settings.profile_set != 0 && settings.profile > rist_sys::rist_profile_RIST_PROFILE_ADVANCED
    {
        return Err(Error::Configuration("invalid peer profile".into()));
    }
    if settings.recovery_mode > rist_sys::rist_recovery_mode_RIST_RECOVERY_MODE_TIME
        || settings.congestion_control_mode
            > rist_sys::rist_congestion_control_mode_RIST_CONGESTION_CONTROL_MODE_AGGRESSIVE
        || settings.timing_mode > rist_sys::rist_timing_mode_RIST_TIMING_MODE_RTC
        || settings.split_mode > 2
        || settings.merge_mode > 2
    {
        return Err(Error::Configuration("invalid peer transport mode".into()));
    }
    #[cfg(unix)]
    if !matches!(settings.address_family, 0 | libc::AF_INET | libc::AF_INET6) {
        return Err(Error::Configuration("invalid peer address family".into()));
    }
    Ok(())
}

/// A configured peer belonging to one sender or receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerHandle(u64);

/// Librist's ID and UDP socket descriptors for a configured peer.
///
/// Descriptors are provided for inspection. Librist owns them and may close
/// or replace them as its session changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: u32,
    pub socket: i32,
    pub extra_socket: Option<i32>,
}

#[derive(Default)]
pub(crate) struct Peers {
    configured: HashMap<PeerHandle, ConfiguredPeer>,
    profile_locked: bool,
}

struct ConfiguredPeer {
    pointer: NonNull<rist_sys::rist_peer>,
    #[cfg(unix)]
    srp: Option<PeerSrp>,
}

#[cfg(unix)]
enum PeerSrp {
    Credentials,
    Provider {
        _owner: std::sync::Arc<dyn crate::SrpVerifierProvider>,
    },
}

impl Peers {
    pub(crate) fn profile_locked(&self) -> bool {
        self.profile_locked
    }

    pub(crate) fn lock_profile(&mut self) {
        self.profile_locked = true;
    }

    pub(crate) fn insert(
        &mut self,
        ctx: *mut rist_sys::rist_ctx,
        config: &crate::ffi::ParsedPeerConfig,
    ) -> Result<PeerHandle> {
        self.insert_after(ctx, config, || {})
    }

    // `try_update`, the replacement for this API, requires a newer Rust.
    #[allow(deprecated)]
    pub(crate) fn insert_after(
        &mut self,
        ctx: *mut rist_sys::rist_ctx,
        config: &crate::ffi::ParsedPeerConfig,
        before_create: impl FnOnce(),
    ) -> Result<PeerHandle> {
        static NEXT_HANDLE: AtomicU64 = AtomicU64::new(0);
        let handle = NEXT_HANDLE
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map(PeerHandle)
            .map_err(|_| Error::Configuration("peer handle space exhausted".into()))?;
        before_create();
        let peer = unsafe { config.create_peer_tracking_profile(ctx, &mut self.profile_locked)? };
        self.configured.insert(
            handle,
            ConfiguredPeer {
                pointer: NonNull::new(peer).expect("created peer"),
                #[cfg(unix)]
                srp: crate::srp::has_peer_credentials(config.settings())
                    .then_some(PeerSrp::Credentials),
            },
        );
        Ok(handle)
    }

    pub(crate) fn get(&self, handle: PeerHandle) -> Result<*mut rist_sys::rist_peer> {
        self.configured
            .get(&handle)
            .map(|peer| peer.pointer.as_ptr())
            .ok_or(Error::UnknownPeer)
    }

    pub(crate) fn remove(
        &mut self,
        ctx: *mut rist_sys::rist_ctx,
        handle: PeerHandle,
    ) -> Result<()> {
        let peer = self.get(handle)?;
        crate::ffi::check(
            unsafe { rist_sys::rist_peer_destroy(ctx, peer) },
            "remove peer",
        )?;
        // Librist destroys the configured peer and its child SRP contexts
        // under the peer-list lock before the provider is released.
        self.configured.remove(&handle);
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn set_srp_provider(
        &mut self,
        handle: PeerHandle,
        provider: impl crate::SrpVerifierProvider,
    ) -> Result<()> {
        let peer = self.configured.get_mut(&handle).ok_or(Error::UnknownPeer)?;
        if peer.srp.is_some() {
            return Err(Error::Configuration(
                "peer already has SRP authentication configured".into(),
            ));
        }
        let owner = crate::srp::install_provider(peer.pointer, provider)?;
        peer.srp = Some(PeerSrp::Provider { _owner: owner });
        Ok(())
    }

    pub(crate) fn set_weight(
        &self,
        ctx: *mut rist_sys::rist_ctx,
        handle: PeerHandle,
        weight: u32,
    ) -> Result<()> {
        let peer = self.get(handle)?;
        crate::ffi::check(
            unsafe { rist_sys::rist_peer_weight_set(ctx, peer, weight) },
            "set peer weight",
        )
    }

    pub(crate) fn update_secret(&self, handle: PeerHandle, secret: &str) -> Result<()> {
        let peer = self.get(handle)?;
        let secret = CString::new(secret)?;
        crate::ffi::check(
            unsafe { rist_sys::rist_peer_update_secret(peer, secret.as_ptr()) },
            "update peer secret",
        )
    }

    pub(crate) fn info(&self, handle: PeerHandle) -> Result<PeerInfo> {
        let peer = self.get(handle)?;
        let mut socket = -1;
        let mut extra_socket = -1;
        let result =
            unsafe { rist_sys::rist_peer_get_socket(peer, &mut socket, &mut extra_socket) };
        if result < 0 {
            crate::ffi::check(result, "get peer sockets")?;
        }
        Ok(PeerInfo {
            id: unsafe { rist_sys::rist_peer_get_id(peer) },
            socket,
            extra_socket: (result == 1).then_some(extra_socket),
        })
    }

    pub(crate) fn cname(&self, handle: PeerHandle) -> Result<Option<CString>> {
        let peer = self.get(handle)?;
        let mut cname = std::ptr::null();
        let length = unsafe { rist_sys::rist_peer_get_cname(peer, &mut cname) };
        if length == 0 || cname.is_null() {
            return Ok(None);
        }
        // Configured peers get their local names at creation, before the
        // worker uses them. Incoming peers are not in this handle table.
        let bytes = unsafe { std::slice::from_raw_parts(cname.cast::<u8>(), length as usize) };
        Ok(Some(CString::new(bytes)?))
    }
}
