use super::{MainMioReceiver, MainReceiveFraming, SimpleMioReceiver, WireReceivePath};
use std::time::Duration;

impl MainMioReceiver {
    /// Arm a playout restart in the recovery tracker for this live epoch.
    pub fn request_playout_reanchor(
        &mut self,
        epoch: u64,
        bonded: bool,
        window: Duration,
        uses_source_clock: bool,
    ) -> bool {
        let Some(identity) = self
            .receive_epochs
            .flows_by_epoch
            .get(&epoch)
            .filter(|identity| identity.bonded == bonded)
        else {
            return false;
        };
        let flow = identity.flow_id;
        let framing = identity.framing;
        if bonded {
            if !self
                .bonded_core_mut_for_framing(framing)
                .request_playout_reanchor(flow, window, uses_source_clock)
            {
                return false;
            }
            if framing == MainReceiveFraming::Direct {
                self.advanced_bond_clocks.reset_playout_source(flow);
            }
            return true;
        }
        let Some(runtime) = self.peer_runtime.values_mut().find(|runtime| {
            runtime
                .receive_flows
                .get(&flow)
                .is_some_and(|live| live.epoch == epoch)
        }) else {
            return false;
        };
        if !runtime
            .core
            .request_playout_reanchor(flow, window, uses_source_clock)
        {
            return false;
        }
        if framing == MainReceiveFraming::Direct {
            runtime.advanced.reset_playout_source(flow);
        }
        true
    }
}

impl SimpleMioReceiver {
    /// Arm a playout restart for the Simple path and its current flow epoch.
    pub fn request_playout_reanchor(
        &mut self,
        path: WireReceivePath,
        flow: u32,
        epoch: u64,
        window: Duration,
        uses_source_clock: bool,
    ) -> bool {
        if path.bonded {
            return self
                .bond
                .request_playout_reanchor(flow, epoch, window, uses_source_clock);
        }
        if epoch != 0 {
            return self.sessions.request_playout_reanchor(
                path.remote,
                flow,
                epoch,
                window,
                uses_source_clock,
            );
        }
        if self.configured_peer != Some(path.remote) || self.core.peer_ssrc() != Some(flow) {
            return false;
        }
        self.core
            .request_playout_reanchor(window, uses_source_clock);
        true
    }
}
