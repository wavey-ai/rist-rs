use std::time::Instant;

use rist_core::pairing::merge_payload_pair;
use rist_mio::PairMergeMetadata;

use super::ReceivedBlock;

#[derive(Default)]
pub(super) struct OrderedPairMerge {
    first_half: Option<(ReceivedBlock, PairMergeMetadata)>,
}

impl OrderedPairMerge {
    pub(super) fn is_waiting(&self) -> bool {
        self.first_half.is_some()
    }

    pub(super) fn take_waiting(&mut self) -> Option<ReceivedBlock> {
        self.first_half.take().map(|(first, _)| first)
    }

    /// Try pairing after the sequence queue has decided which packet is next.
    pub(super) fn push_ordered(
        &mut self,
        block: ReceivedBlock,
        metadata: Option<PairMergeMetadata>,
    ) -> [Option<ReceivedBlock>; 2] {
        let orphan = match self.first_half.take() {
            Some((mut first, first_meta)) => {
                if first.payload.sequence.wrapping_add(1) == block.payload.sequence
                    && !block.flags.flow_buffer_start
                    && !block.flags.discontinuity
                    && metadata.is_some_and(|last_meta| first_meta.can_pair_with(last_meta))
                {
                    first.payload = merge_payload_pair(first.payload, block.payload);
                    first.metadata.sequence /= 2;
                    return [Some(first), None];
                }
                Some(first)
            }
            None => None,
        };
        if let Some(metadata) = metadata.filter(|_| block.payload.sequence % 2 == 0) {
            self.first_half = Some((block, metadata));
            [orphan, None]
        } else {
            [orphan, Some(block)]
        }
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.first_half
            .as_ref()
            .and_then(|(_, metadata)| metadata.deadline())
    }

    pub(super) fn release_expired(&mut self, now: Instant) -> Option<ReceivedBlock> {
        if self.next_deadline().is_some_and(|deadline| now >= deadline) {
            self.take_waiting()
        } else {
            None
        }
    }
}
