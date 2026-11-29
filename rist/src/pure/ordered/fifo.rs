use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use super::{
    BackgroundReceiverBuilder, OrderedReceiver, ReadyBlock, ReceivedBlock, SequenceStream,
};
use crate::pure::{Error, Result};

struct OutputQueue {
    index: usize,
    flow_id: u32,
    blocks: VecDeque<ReceivedBlock>,
    overflow: bool,
}

pub(super) struct OutputFifo {
    capacity: usize,
    queues: HashMap<SequenceStream, OutputQueue>,
    next_index: usize,
}

impl OutputFifo {
    pub(super) fn default_size() -> Self {
        Self {
            capacity: 1_023,
            queues: HashMap::new(),
            next_index: 0,
        }
    }

    pub(super) fn new(size: u32) -> Result<Self> {
        let mut fifo = Self {
            capacity: 0,
            queues: HashMap::new(),
            next_index: 0,
        };
        fifo.set_size(size)?;
        Ok(fifo)
    }

    pub(super) fn set_size(&mut self, size: u32) -> Result<()> {
        if size > 65_536 || !size.is_power_of_two() {
            return Err(Error::InvalidOutputFifoSize(size));
        }
        self.capacity = size as usize - 1;
        if self.capacity == 0 {
            self.queues.clear();
        }
        for queue in self.queues.values_mut() {
            if queue.blocks.len() > self.capacity {
                queue.overflow = true;
                queue.blocks.truncate(self.capacity);
            }
        }
        Ok(())
    }

    pub(super) fn push(&mut self, ready: ReadyBlock) -> bool {
        if self.capacity == 0 {
            return false;
        }
        let queue = self.queues.entry(ready.stream).or_insert_with(|| {
            let index = self.next_index;
            self.next_index += 1;
            OutputQueue {
                index,
                flow_id: ready.block.metadata.flow_id,
                blocks: VecDeque::new(),
                overflow: false,
            }
        });
        queue.flow_id = ready.block.metadata.flow_id;
        queue.overflow = queue.blocks.len() == self.capacity;
        if queue.overflow {
            return false;
        }
        queue.blocks.push_back(ready.block);
        true
    }

    pub(super) fn read(&mut self) -> Option<(ReceivedBlock, usize)> {
        let queue = self
            .queues
            .values_mut()
            .filter(|queue| !queue.blocks.is_empty())
            .max_by_key(|queue| (queue.blocks.len(), Reverse(queue.index)))?;
        let mut block = queue.blocks.pop_front()?;
        block.metadata.flow_id = queue.flow_id;
        block.flags.overflow = queue.overflow;
        Some((block, queue.blocks.len()))
    }

    pub(super) fn has_blocks(&self) -> bool {
        self.queues.values().any(|queue| !queue.blocks.is_empty())
    }

    pub(super) fn refresh(&mut self, ordered: &OrderedReceiver) {
        self.queues.retain(|stream, queue| {
            let Some(flow_id) = stream.live_output_flow_id(&ordered.receiver, &ordered.streams)
            else {
                return false;
            };
            queue.flow_id = flow_id;
            true
        });
    }
}

/// Caller-driven application output FIFO for a native ordered receiver.
/// Drive input with [`Self::service`] and consume queued blocks with [`Self::try_read`].
pub struct FifoReceiver {
    ordered: OrderedReceiver,
    output: OutputFifo,
}

impl FifoReceiver {
    pub(super) fn new(ordered: OrderedReceiver, size: u32) -> Result<Self> {
        Ok(Self {
            ordered,
            output: OutputFifo::new(size)?,
        })
    }

    /// Move this receiver and its queued blocks to a background driver.
    pub fn background(self) -> BackgroundReceiverBuilder {
        BackgroundReceiverBuilder::new(self.ordered, self.output)
    }

    /// Process up to `budget` receive iterations without reading the application FIFO.
    /// Returns the number of released blocks, including blocks dropped by a full FIFO.
    pub fn service(&mut self, scratch: &mut [u8], budget: usize) -> Result<usize> {
        let mut processed = 0;
        for _ in 0..budget {
            let (ready, progressed) = self.ordered.poll_output(scratch)?;
            if let Some(ready) = ready {
                self.output.push(ready);
                processed += 1;
            }
            if !progressed {
                break;
            }
        }
        self.output.refresh(&self.ordered);
        Ok(processed)
    }

    /// Pop the oldest block from the deepest live stream queue.
    /// Each read reports that stream's overflow state until it admits a new block.
    pub fn try_read(&mut self) -> Option<ReceivedBlock> {
        self.try_read_with_backlog().map(|(block, _)| block)
    }

    /// Pop a block and count the blocks still queued on that stream.
    pub fn try_read_with_backlog(&mut self) -> Option<(ReceivedBlock, usize)> {
        self.ordered.expire_receive_flows(Instant::now());
        self.output.refresh(&self.ordered);
        self.output.read()
    }

    /// Next ordered output or receive-flow expiration deadline to service.
    pub fn next_timeout(&self) -> Option<Instant> {
        self.ordered.next_timeout()
    }

    pub fn ordered(&self) -> &OrderedReceiver {
        &self.ordered
    }

    /// Access the ordered transport for readiness registration and control polling.
    pub fn ordered_mut(&mut self) -> &mut OrderedReceiver {
        &mut self.ordered
    }
}
