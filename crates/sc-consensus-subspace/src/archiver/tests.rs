use crate::archiver::{CreateObjectMappings, SegmentHeadersStore};
use parity_scale_codec::Encode;
use parking_lot::RwLock;
use sc_client_api::AuxStore;
use std::collections::HashMap;
use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::Arc;
use subspace_archiving::archiver::{Archiver, Segment, SegmentItem};
use subspace_core_primitives::objects::BlockObjectMapping;
use subspace_core_primitives::pieces::Record;
use subspace_core_primitives::segments::{
    ArchivedBlockProgress, LastArchivedBlock, RecordedHistorySegment, SegmentHeader, SegmentIndex,
};
use subspace_erasure_coding::ErasureCoding;
use subspace_kzg::Kzg;

struct MemAuxStore {
    store: RwLock<HashMap<Vec<u8>, Vec<u8>>>,
}

impl MemAuxStore {
    fn new() -> Self {
        Self {
            store: RwLock::new(Default::default()),
        }
    }
}

impl AuxStore for MemAuxStore {
    fn insert_aux<
        'a,
        'b: 'a,
        'c: 'a,
        I: IntoIterator<Item = &'a (&'c [u8], &'c [u8])>,
        D: IntoIterator<Item = &'a &'b [u8]>,
    >(
        &self,
        insert: I,
        delete: D,
    ) -> sp_blockchain::Result<()> {
        let mut storage = self.store.write();
        for (k, v) in insert {
            storage.insert(k.to_vec(), v.to_vec());
        }
        for k in delete {
            storage.remove(*k);
        }
        Ok(())
    }

    fn get_aux(&self, key: &[u8]) -> sp_blockchain::Result<Option<Vec<u8>>> {
        Ok(self.store.read().get(key).cloned())
    }
}

#[test]
fn segment_headers_store_block_number_queries_work() {
    let confirmation_depth_k = 100;
    let segment_headers =
        SegmentHeadersStore::new(Arc::new(MemAuxStore::new()), confirmation_depth_k).unwrap();

    // Several starting segments from gemini-3h

    let segment_header0 = SegmentHeader::V0 {
        segment_index: SegmentIndex::ZERO,
        segment_commitment: Default::default(),
        prev_segment_header_hash: Default::default(),
        last_archived_block: LastArchivedBlock {
            number: 0,
            archived_progress: ArchivedBlockProgress::Partial(5),
        },
    };

    let segment_header1 = SegmentHeader::V0 {
        segment_index: SegmentIndex::ONE,
        segment_commitment: Default::default(),
        prev_segment_header_hash: Default::default(),
        last_archived_block: LastArchivedBlock {
            number: 652,
            archived_progress: ArchivedBlockProgress::Partial(5),
        },
    };

    let segment_header2 = SegmentHeader::V0 {
        segment_index: SegmentIndex::from(2),
        segment_commitment: Default::default(),
        prev_segment_header_hash: Default::default(),
        last_archived_block: LastArchivedBlock {
            number: 752,
            archived_progress: ArchivedBlockProgress::Partial(5),
        },
    };

    let segment_header3 = SegmentHeader::V0 {
        segment_index: SegmentIndex::from(3),
        segment_commitment: Default::default(),
        prev_segment_header_hash: Default::default(),
        last_archived_block: LastArchivedBlock {
            number: 806,
            archived_progress: ArchivedBlockProgress::Partial(5),
        },
    };

    let segment_header4 = SegmentHeader::V0 {
        segment_index: SegmentIndex::from(4),
        segment_commitment: Default::default(),
        prev_segment_header_hash: Default::default(),
        last_archived_block: LastArchivedBlock {
            number: 806,
            archived_progress: ArchivedBlockProgress::Partial(5),
        },
    };

    segment_headers
        .add_segment_headers(&[segment_header0])
        .unwrap();

    // Initial segment
    let segment_header0 = segment_headers
        .get_segment_header(SegmentIndex::ZERO)
        .unwrap();
    let result = segment_headers.segment_headers_for_block(1u32);
    assert_eq!(result, vec![segment_header0]);

    // Special case, genesis segment header is included in block 1, not later
    let result = segment_headers.segment_headers_for_block(confirmation_depth_k + 1);
    assert_eq!(result, vec![]);

    for num in 2u32..752u32 {
        let result = segment_headers.segment_headers_for_block(num);
        assert_eq!(result, vec![]);
    }

    segment_headers
        .add_segment_headers(&[
            segment_header1,
            segment_header2,
            segment_header3,
            segment_header4,
        ])
        .unwrap();

    for num in 2u32..752u32 {
        let result = segment_headers.segment_headers_for_block(num);
        assert_eq!(result, vec![]);
    }

    // End of first segment
    let segment_header1 = segment_headers
        .get_segment_header(SegmentIndex::ONE)
        .unwrap();
    // last archived block + confirmation depth + 1
    let result = segment_headers.segment_headers_for_block(753u32);
    assert_eq!(result, vec![segment_header1]);

    // No segment headers in between
    for num in 754u32..852u32 {
        let result = segment_headers.segment_headers_for_block(num);
        assert_eq!(result, vec![]);
    }

    // End of the second segment
    let segment_header2 = segment_headers
        .get_segment_header(SegmentIndex::from(2))
        .unwrap();
    let result = segment_headers.segment_headers_for_block(853u32);
    assert_eq!(result, vec![segment_header2]);

    // End of third segment
    let segment_header3 = segment_headers
        .get_segment_header(SegmentIndex::from(3))
        .unwrap();
    let result = segment_headers.segment_headers_for_block(907u32);
    assert_eq!(result, vec![segment_header3, segment_header4]);
}

#[test]
fn object_mappings_are_never_created_for_genesis() {
    for create_object_mappings in [
        CreateObjectMappings::Yes,
        CreateObjectMappings::Block(NonZeroU32::MIN),
    ] {
        assert!(!create_object_mappings.is_enabled_for_block(0));
        assert!(create_object_mappings.is_enabled_for_block(1));
    }
    assert!(!CreateObjectMappings::No.is_enabled_for_block(1));
}

/// Archives blocks the same way archiver task does, where segment 1 has `space_left` bytes left
/// before block 2 of `block_2_size` bytes is added.
///
/// Returns store with all segment headers, produced segment headers and indices of segment headers
/// that inherents contained with corresponding block numbers.
fn produce_and_include_segment_headers(
    space_left: usize,
    block_2_size: usize,
    confirmation_depth_k: u32,
) -> (
    SegmentHeadersStore<MemAuxStore>,
    Vec<SegmentHeader>,
    Vec<(u32, SegmentIndex)>,
) {
    let store =
        SegmentHeadersStore::new(Arc::new(MemAuxStore::new()), confirmation_depth_k).unwrap();
    let erasure_coding = ErasureCoding::new(
        NonZeroUsize::new(Record::NUM_S_BUCKETS.next_power_of_two().ilog2() as usize)
            .expect("Not zero; qed"),
    )
    .unwrap();
    let mut archiver = Archiver::new(Kzg::new(), erasure_coding);
    let mut archive_block = |bytes: Vec<u8>| {
        let segment_headers = archiver
            .add_block(bytes, BlockObjectMapping::default(), false)
            .archived_segments
            .into_iter()
            .map(|archived_segment| archived_segment.segment_header)
            .collect::<Vec<_>>();
        store.add_segment_headers(&segment_headers).unwrap();
        segment_headers
    };

    // Genesis block is archived during archiver initialization, it spills over into segment 1
    let genesis_block_size = RecordedHistorySegment::SIZE + 100_000;
    let mut produced = archive_block(vec![0; genesis_block_size]);
    let genesis_block_remainder = genesis_block_size
        - produced[0]
            .last_archived_block()
            .partial_archived()
            .unwrap() as usize;
    // Segment item enum variant and compact bytes length, which is 4 bytes for a block of this size
    let block_1_item_overhead = 1 + 4;
    let block_1_size = RecordedHistorySegment::SIZE
        - Segment::default().encoded_size()
        - SegmentItem::ParentSegmentHeader(produced[0]).encoded_size()
        - SegmentItem::BlockContinuation {
            bytes: vec![0; genesis_block_remainder],
            object_mapping: BlockObjectMapping::default(),
        }
        .encoded_size()
        - block_1_item_overhead
        - space_left;

    let mut included = Vec::new();
    for importing_block_number in 1..=confirmation_depth_k + 4 {
        // Inherents are created and checked before archiver is notified about the block
        included.extend(
            store
                .segment_headers_for_block(importing_block_number)
                .into_iter()
                .map(|segment_header| (importing_block_number, segment_header.segment_index())),
        );

        let block = match importing_block_number.checked_sub(confirmation_depth_k) {
            Some(1) => vec![1; block_1_size],
            Some(2) => vec![2; block_2_size],
            // Fills segment 2
            Some(3) => vec![3; RecordedHistorySegment::SIZE],
            _ => {
                continue;
            }
        };
        produced.extend(archive_block(block));
    }

    (store, produced, included)
}

fn assert_all_segment_headers_included(space_left: usize, block_2_size: usize) {
    let confirmation_depth_k = 100;
    let (store, produced, included) =
        produce_and_include_segment_headers(space_left, block_2_size, confirmation_depth_k);

    assert_eq!(produced.len(), 3);
    assert_eq!(
        included
            .iter()
            .map(|(_block_number, segment_index)| *segment_index)
            .collect::<Vec<_>>(),
        produced
            .iter()
            .map(|segment_header| segment_header.segment_index())
            .collect::<Vec<_>>(),
        "Included: {included:?}, produced: {produced:?}"
    );

    // Node that syncs from DSN has all segment headers in advance and must expect them in the same
    // blocks
    let expected_during_sync = (1..=confirmation_depth_k + 4)
        .flat_map(|block_number| {
            store
                .segment_headers_for_block(block_number)
                .into_iter()
                .map(move |segment_header| (block_number, segment_header.segment_index()))
        })
        .collect::<Vec<_>>();
    assert_eq!(expected_during_sync, included);
}

#[test]
fn segment_header_included_with_3_bytes_left_in_segment() {
    assert_all_segment_headers_included(3, 16 * 1024);
}

#[test]
fn segment_header_included_with_4_bytes_left_in_segment() {
    assert_all_segment_headers_included(4, 16 * 1024);
}

#[test]
fn segment_header_included_with_5_bytes_left_in_segment() {
    assert_all_segment_headers_included(5, 16 * 1024);
}
