use crate::{Error, Profile, Result};
use std::ffi::CString;
use std::ptr;

pub(crate) fn check(code: i32, operation: &'static str) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(Error::Librist { operation, code })
    }
}

pub(crate) fn milliseconds(duration: std::time::Duration) -> Result<i32> {
    duration
        .as_millis()
        .try_into()
        .map_err(|_| Error::TimeoutOverflow)
}

pub(crate) fn requested_peer_profile(
    settings: &rist_sys::rist_peer_config,
) -> Option<rist_sys::rist_profile> {
    (settings.version >= 4 && settings.profile_set != 0).then_some(settings.profile)
}

pub(crate) fn validate_receiver_peer_address(
    settings: &rist_sys::rist_peer_config,
    profile: rist_sys::rist_profile,
    version: &[u8],
) -> Result<()> {
    if profile == Profile::Simple.to_raw()
        && matches!(version, b"v0.2.20" | b"0.2.20")
        && unsupported_simple_address(settings)
    {
        return Err(Error::Configuration(
            "librist 0.2.20 Simple receivers require a hostname or an IPv4 URL. Use the native receiver for literal IPv6.".into(),
        ));
    }
    Ok(())
}

fn unsupported_simple_address(settings: &rist_sys::rist_peer_config) -> bool {
    // Simple retargets only the text address for RTCP. Typed C settings
    // continue using the original physical port, while the URL parser
    // removes the closing bracket needed to reparse an IPv6 literal.
    let authority = settings
        .address
        .split(|&byte| byte == 0)
        .next()
        .unwrap_or_default()
        .rsplit(|&byte| byte == b'/' as _)
        .next()
        .unwrap_or_default();
    let host = authority.strip_prefix(&[b'@' as _]).unwrap_or(authority);
    settings.address_family != 0 || host.first() == Some(&(b'[' as _))
}

/// An owned snapshot of a librist peer configuration.
pub(crate) struct ParsedPeerConfig {
    config: rist_sys::rist_peer_config,
    url: String,
}

impl ParsedPeerConfig {
    pub(crate) fn parse(url: &str) -> Result<Self> {
        let url_c = CString::new(url)?;
        let mut ptr = ptr::null_mut();
        let ret = unsafe { rist_sys::rist_parse_address2(url_c.as_ptr(), &mut ptr) };
        let endpoint = url.split('?').next().unwrap_or_default();
        if ret != 0 || ptr.is_null() {
            unsafe { rist_sys::rist_peer_config_free2(&mut ptr) };
            return Err(Error::UrlParse(endpoint.to_string()));
        }
        let config = unsafe { *ptr };
        unsafe { rist_sys::rist_peer_config_free2(&mut ptr) };
        Ok(Self {
            config,
            url: endpoint.to_owned(),
        })
    }

    pub(crate) fn settings(&self) -> &rist_sys::rist_peer_config {
        &self.config
    }

    pub(crate) fn configure(
        &mut self,
        configure: impl FnOnce(&mut rist_sys::rist_peer_config) -> Result<()>,
    ) -> Result<()> {
        configure(&mut self.config)
    }

    #[cfg(feature = "tokio")]
    pub(crate) unsafe fn create_peer(
        &self,
        ctx: *mut rist_sys::rist_ctx,
    ) -> Result<*mut rist_sys::rist_peer> {
        let mut profile_locked = false;
        unsafe { self.create_peer_tracking_profile(ctx, &mut profile_locked) }
    }

    pub(crate) unsafe fn create_peer_tracking_profile(
        &self,
        ctx: *mut rist_sys::rist_ctx,
        profile_locked: &mut bool,
    ) -> Result<*mut rist_sys::rist_peer> {
        let mut peer = ptr::null_mut();
        // Librist retargets the address field while creating the Simple
        // RTCP socket, even though the C parameter is const-qualified.
        let mut config = self.config;
        let ret = unsafe { rist_sys::rist_peer_create(ctx, &mut peer, ptr::addr_of_mut!(config)) };
        if ret == 0 {
            *profile_locked = true;
        }
        if ret != 0 || peer.is_null() {
            return Err(Error::PeerCreation(self.url.clone()));
        }

        if let Err(error) = unsafe { crate::srp::enable_from_peer_config(peer, &config) } {
            unsafe { rist_sys::rist_peer_destroy(ctx, peer) };
            return Err(error);
        }
        Ok(peer)
    }
}
