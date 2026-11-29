use crate::{DataBlock, Result};
use std::ffi::{c_char, c_void, CStr};
use std::marker::PhantomData;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

/// A librist peer state transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionEvent {
    pub peer_id: u32,
    pub status: ConnectionStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionStatus {
    Established,
    TimedOut,
    ClientConnected,
    ClientTimedOut,
    Other(u32),
}

/// Receiver notifications delivered independently of the packet FIFO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiverEvent {
    SessionTimedOut { flow_id: u32 },
    FlowAttributes { peer_id: u32, json: Vec<u8> },
}

/// Peer addresses supplied to a synchronous admission handler.
#[derive(Debug, Clone, Copy)]
pub struct IncomingPeer<'a> {
    pub peer_id: u32,
    pub remote_ip: &'a CStr,
    pub remote_port: u16,
    pub local_ip: &'a CStr,
    pub local_port: u16,
}

/// A librist thread's startup or shutdown notification.
#[derive(Debug)]
pub struct ThreadEvent<'a> {
    pub created: bool,
    pub kind: i32,
    native_handle: *mut c_void,
    lifetime: PhantomData<&'a ()>,
}

impl ThreadEvent<'_> {
    /// The OS-specific handle supplied by librist. Its validity is limited
    /// to the callback. The operating system defines the handle's type.
    pub fn native_handle(&self) -> *mut c_void {
        self.native_handle
    }
}

pub(crate) type CallbackQueue<T> = Box<SyncSender<T>>;
pub(crate) type Admission = Box<dyn Fn(IncomingPeer<'_>) -> bool + Send + Sync>;
pub(crate) struct AdmissionCallback(pub(crate) Admission);
pub(crate) struct ThreadCallback {
    notify: Box<dyn Fn(ThreadEvent<'_>) + Send + Sync>,
    release_argument_order: bool,
}

pub(crate) fn subscribe<T>(
    capacity: usize,
    register: impl FnOnce(*mut c_void) -> Result<()>,
) -> Result<(CallbackQueue<T>, Receiver<T>)> {
    let (sender, receiver) = sync_channel(capacity);
    let mut queue = Box::new(sender);
    register((&mut *queue as *mut SyncSender<T>).cast())?;
    Ok((queue, receiver))
}

pub(crate) fn subscribe_connections(
    ctx: *mut rist_sys::rist_ctx,
    capacity: usize,
) -> Result<(CallbackQueue<ConnectionEvent>, Receiver<ConnectionEvent>)> {
    subscribe(capacity, |userdata| {
        crate::ffi::check(
            unsafe {
                rist_sys::rist_connection_status_callback_set(ctx, Some(connection), userdata)
            },
            "subscribe to connection events",
        )
    })
}

pub(crate) fn subscribe_receiver(
    ctx: *mut rist_sys::rist_ctx,
    capacity: usize,
) -> Result<(CallbackQueue<ReceiverEvent>, Receiver<ReceiverEvent>)> {
    subscribe(capacity, |userdata| {
        crate::ffi::check(
            unsafe {
                rist_sys::rist_receiver_session_timeout_callback_set(ctx, Some(timeout), userdata)
            },
            "subscribe to receiver timeouts",
        )?;
        let result = crate::ffi::check(
            unsafe {
                rist_sys::rist_receiver_flow_attr_callback_set(ctx, Some(flow_attributes), userdata)
            },
            "subscribe to flow attributes",
        );
        if result.is_err() {
            unsafe {
                rist_sys::rist_receiver_session_timeout_callback_set(
                    ctx,
                    None,
                    std::ptr::null_mut(),
                );
            }
        }
        result
    })
}

pub(crate) fn subscribe_packets(
    ctx: *mut rist_sys::rist_ctx,
    capacity: usize,
) -> Result<(CallbackQueue<DataBlock>, Receiver<DataBlock>)> {
    subscribe(capacity, |userdata| {
        crate::ffi::check(
            unsafe {
                rist_sys::rist_receiver_data_callback_set2(ctx, Some(receive_packet), userdata)
            },
            "subscribe to receiver packets",
        )
    })
}

pub(crate) fn set_admission(
    ctx: *mut rist_sys::rist_ctx,
    admission: Admission,
) -> Result<Box<AdmissionCallback>> {
    let mut callback = Box::new(AdmissionCallback(admission));
    let userdata = (&mut *callback as *mut AdmissionCallback).cast();
    crate::ffi::check(
        unsafe { rist_sys::rist_auth_handler_set(ctx, Some(authorize), None, userdata) },
        "set peer admission handler",
    )?;
    Ok(callback)
}

pub(crate) fn set_thread_callback(
    ctx: *mut rist_sys::rist_ctx,
    notify: impl Fn(ThreadEvent<'_>) + Send + Sync + 'static,
) -> Result<Box<ThreadCallback>> {
    let version = crate::librist_versions().0.to_bytes();
    let mut handler = Box::new(ThreadCallback {
        notify: Box::new(notify),
        release_argument_order: matches!(version, b"0.2.20" | b"v0.2.20"),
    });
    let userdata = (&mut *handler as *mut ThreadCallback).cast();
    let mut callback = rist_sys::rist_thread_callback_t {
        thread_callback: Some(thread_lifecycle),
    };
    crate::ffi::check(
        unsafe {
            rist_sys::rist_set_opt(
                ctx,
                rist_sys::rist_opt_RIST_OPT_THREAD_CALLBACK,
                ptr::addr_of_mut!(callback).cast(),
                userdata,
                ptr::null_mut(),
            )
        },
        "set thread lifecycle callback",
    )?;
    Ok(handler)
}

unsafe extern "C" fn thread_lifecycle(
    handle: *mut c_void,
    kind: i32,
    created: bool,
    userdata: *mut c_void,
) {
    let handler = unsafe { &*userdata.cast::<ThreadCallback>() };
    // The v0.2.20 trampoline passes the startup boolean in the type slot.
    let (kind, created) = if handler.release_argument_order && !created && kind == 1 {
        (0, true)
    } else {
        (kind, created)
    };
    let event = ThreadEvent {
        created,
        kind,
        native_handle: handle,
        lifetime: PhantomData,
    };
    let _ = catch_unwind(AssertUnwindSafe(|| (handler.notify)(event)));
}

unsafe extern "C" fn authorize(
    userdata: *mut c_void,
    remote_ip: *const c_char,
    remote_port: u16,
    local_ip: *const c_char,
    local_port: u16,
    peer: *mut rist_sys::rist_peer,
) -> i32 {
    if remote_ip.is_null() || local_ip.is_null() {
        return -1;
    }
    let callback = unsafe { &*userdata.cast::<AdmissionCallback>() };
    let incoming = IncomingPeer {
        peer_id: unsafe { rist_sys::rist_peer_get_id(peer) },
        remote_ip: unsafe { CStr::from_ptr(remote_ip) },
        remote_port,
        local_ip: unsafe { CStr::from_ptr(local_ip) },
        local_port,
    };
    match catch_unwind(AssertUnwindSafe(|| (callback.0)(incoming))) {
        Ok(true) => 0,
        _ => -1,
    }
}

unsafe extern "C" fn connection(
    userdata: *mut c_void,
    peer: *mut rist_sys::rist_peer,
    status: rist_sys::rist_connection_status,
) {
    use rist_sys::{
        rist_connection_status_RIST_CLIENT_CONNECTED as CLIENT_CONNECTED,
        rist_connection_status_RIST_CLIENT_TIMED_OUT as CLIENT_TIMED_OUT,
        rist_connection_status_RIST_CONNECTION_ESTABLISHED as ESTABLISHED,
        rist_connection_status_RIST_CONNECTION_TIMED_OUT as TIMED_OUT,
    };
    let status = match status {
        ESTABLISHED => ConnectionStatus::Established,
        TIMED_OUT => ConnectionStatus::TimedOut,
        CLIENT_CONNECTED => ConnectionStatus::ClientConnected,
        CLIENT_TIMED_OUT => ConnectionStatus::ClientTimedOut,
        raw => ConnectionStatus::Other(raw),
    };
    let sender = unsafe { &*userdata.cast::<SyncSender<ConnectionEvent>>() };
    let peer_id = unsafe { rist_sys::rist_peer_get_id(peer) };
    let _ = sender.try_send(ConnectionEvent { peer_id, status });
}

unsafe extern "C" fn timeout(userdata: *mut c_void, flow_id: u32) -> i32 {
    let sender = unsafe { &*userdata.cast::<SyncSender<ReceiverEvent>>() };
    let _ = sender.try_send(ReceiverEvent::SessionTimedOut { flow_id });
    0
}

unsafe extern "C" fn flow_attributes(
    userdata: *mut c_void,
    peer: *mut rist_sys::rist_peer,
    json: *const c_char,
    length: usize,
) -> i32 {
    if !json.is_null() {
        let sender = unsafe { &*userdata.cast::<SyncSender<ReceiverEvent>>() };
        let peer_id = unsafe { rist_sys::rist_peer_get_id(peer) };
        let json = unsafe { std::slice::from_raw_parts(json.cast::<u8>(), length) }.to_vec();
        let _ = sender.try_send(ReceiverEvent::FlowAttributes { peer_id, json });
    }
    0
}

unsafe extern "C" fn receive_packet(
    userdata: *mut c_void,
    block: *mut rist_sys::rist_data_block,
) -> i32 {
    if !block.is_null() {
        let sender = unsafe { &*userdata.cast::<SyncSender<DataBlock>>() };
        let _ = sender.try_send(unsafe { DataBlock::copy_from_raw(block) });
    }
    0
}
