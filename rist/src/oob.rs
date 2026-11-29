use crate::{Error, Result};
use std::ffi::c_void;
use std::ptr;
use std::sync::mpsc::{Receiver, SyncSender};

/// An owned librist out-of-band packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfBandPacket {
    pub payload: Vec<u8>,
    /// NTP timestamp supplied by librist.
    pub timestamp: u64,
    /// Source ID when delivered by a callback.
    pub peer_id: Option<u32>,
}

#[derive(Default)]
pub(crate) struct OutOfBand {
    enabled: bool,
    callback: Option<crate::events::CallbackQueue<OutOfBandPacket>>,
}

impl OutOfBand {
    pub(crate) fn enable(&mut self, ctx: *mut rist_sys::rist_ctx) -> Result<()> {
        if self.callback.is_some() {
            return Err(Error::Configuration(
                "out-of-band reception is configured to use a callback queue".into(),
            ));
        }
        if !self.enabled {
            crate::ffi::check(
                unsafe { rist_sys::rist_oob_callback_set(ctx, None, ptr::null_mut()) },
                "enable out-of-band data",
            )?;
            self.enabled = true;
        }
        Ok(())
    }

    pub(crate) fn subscribe(
        &mut self,
        ctx: *mut rist_sys::rist_ctx,
        capacity: usize,
    ) -> Result<Receiver<OutOfBandPacket>> {
        if self.enabled {
            return Err(Error::Configuration(
                "out-of-band data is already enabled".into(),
            ));
        }
        let (callback, packets) = crate::events::subscribe(capacity, |userdata| {
            crate::ffi::check(
                unsafe { rist_sys::rist_oob_callback_set(ctx, Some(receive), userdata) },
                "subscribe to out-of-band data",
            )
        })?;
        self.enabled = true;
        self.callback = Some(callback);
        Ok(packets)
    }

    pub(crate) fn read(&mut self, ctx: *mut rist_sys::rist_ctx) -> Result<Option<OutOfBandPacket>> {
        self.check_enabled()?;
        if self.callback.is_some() {
            return Err(Error::Configuration(
                "out-of-band reception is configured to use a callback queue".into(),
            ));
        }
        let mut packet = ptr::null();
        let code = unsafe { rist_sys::rist_oob_read(ctx, &mut packet) };
        if code < 0 {
            crate::ffi::check(code, "read out-of-band data")?;
        }
        let Some(packet) = (unsafe { packet.as_ref() }) else {
            return Ok(None);
        };
        // C owns the payload through the next read or context destruction.
        Ok(Some(unsafe { copy_packet(packet, None) }))
    }

    pub(crate) fn write(
        &self,
        ctx: *mut rist_sys::rist_ctx,
        peer: *mut rist_sys::rist_peer,
        payload: &[u8],
    ) -> Result<()> {
        self.check_enabled()?;
        let block = rist_sys::rist_oob_block {
            peer,
            payload: payload.as_ptr().cast(),
            payload_len: payload.len(),
            ts_ntp: 0,
        };
        crate::ffi::check(
            unsafe { rist_sys::rist_oob_write(ctx, &block) },
            "queue out-of-band data",
        )
    }

    fn check_enabled(&self) -> Result<()> {
        if self.enabled {
            Ok(())
        } else {
            Err(Error::Configuration("out-of-band data is disabled".into()))
        }
    }
}

unsafe fn copy_packet(packet: &rist_sys::rist_oob_block, peer_id: Option<u32>) -> OutOfBandPacket {
    let payload = if packet.payload_len == 0 || packet.payload.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(packet.payload.cast::<u8>(), packet.payload_len) }
            .to_vec()
    };
    OutOfBandPacket {
        payload,
        timestamp: packet.ts_ntp,
        peer_id,
    }
}

unsafe extern "C" fn receive(
    userdata: *mut c_void,
    packet: *const rist_sys::rist_oob_block,
) -> i32 {
    if let Some(packet) = unsafe { packet.as_ref() } {
        let sender = unsafe { &*userdata.cast::<SyncSender<OutOfBandPacket>>() };
        let peer_id =
            (!packet.peer.is_null()).then(|| unsafe { rist_sys::rist_peer_get_id(packet.peer) });
        let _ = sender.try_send(unsafe { copy_packet(packet, peer_id) });
    }
    0
}
