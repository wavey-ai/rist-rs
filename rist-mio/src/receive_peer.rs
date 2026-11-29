use std::sync::atomic::{AtomicU64, Ordering};

use super::{MainMioReceiver, SimpleMioReceiver, WireReceivePath};

/// An owned identity for a native receive peer.
///
/// It identifies the physical peer, independently of its receive flow and
/// sequence epoch. It remains comparable after that peer has disconnected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceivePeerId(u64);

impl ReceivePeerId {
    pub(crate) fn allocate() -> Self {
        static NEXT_PEER: AtomicU64 = AtomicU64::new(0);
        #[allow(deprecated)]
        let id = NEXT_PEER
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .expect("receive peer identifier space exhausted");
        Self(id)
    }
}

impl MainMioReceiver {
    /// Resolve a receive peer's current media path while it is retained.
    pub fn receive_peer_path(&self, peer_id: ReceivePeerId) -> Option<WireReceivePath> {
        let (&path, _) = self
            .peer_runtime
            .iter()
            .find(|(_, runtime)| runtime.peer_id == peer_id)?;
        let local = match path.listener.checked_sub(1) {
            Some(index) => self.bonded_listeners.get(index)?.0.bound_local,
            None => self.socket.bound_local,
        };
        Some(WireReceivePath {
            local,
            remote: path.peer,
            bonded: self.receive_bond_priority(path).is_some(),
        })
    }
}

impl SimpleMioReceiver {
    /// Resolve a receive peer's current media path while it is retained.
    pub fn receive_peer_path(&self, peer_id: ReceivePeerId) -> Option<WireReceivePath> {
        if let Some(path) = self.bond.address_for_peer(peer_id) {
            let local = match path.listener.checked_sub(1) {
                Some(index) => self.bonded_listeners.get(index)?.rtp.bound_local,
                None => self.rtp_socket.bound_local,
            };
            return Some(WireReceivePath {
                local,
                remote: path.remote,
                bonded: true,
            });
        }
        let remote = if self.configured_receive_peer_id == Some(peer_id) {
            self.configured_peer?
        } else {
            self.sessions.address_for_peer(peer_id)?
        };
        Some(WireReceivePath {
            local: self.rtp_socket.bound_local,
            remote,
            bonded: false,
        })
    }
}
