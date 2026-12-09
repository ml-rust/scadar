use std::fs;

use scadar_core::{CoreError, CriticalSpill};

use super::frame::{self, FrameKind, HEADER_LEN};
use super::{FileSpill, MAX_FRAME_PAYLOAD, SpillConfig};
use crate::error::{StoreError, StoreResult};
use crate::test_support::{TempPath, io};

const BUDGET: u64 = 1 << 24;

fn open(tmp: &TempPath) -> StoreResult<FileSpill<u64>> {
    FileSpill::open(SpillConfig::new(tmp.path(), BUDGET))
}

fn drain(spill: &mut FileSpill<u64>) -> StoreResult<Vec<u64>> {
    let mut out = Vec::new();
    while let Some(item) = spill.peek_front()? {
        out.push(item);
        spill.ack_front()?;
    }
    Ok(out)
}

/// Write three data frames (items 1, 2, 3); return the file bytes and frame offsets.
fn three_frames(tmp: &TempPath) -> StoreResult<(Vec<u8>, [u64; 3])> {
    let mut spill = open(tmp)?;
    let mut offsets = [0u64; 3];
    for (slot, item) in offsets.iter_mut().zip(1u64..) {
        *slot = spill.stats().bytes;
        spill.append(&item)?;
    }
    drop(spill);
    Ok((fs::read(tmp.path()).map_err(io)?, offsets))
}

fn data(seq: u64, payload: &[u8]) -> StoreResult<Vec<u8>> {
    frame::encode(FrameKind::Data, seq, payload).map_err(io)
}

fn file_len(tmp: &TempPath) -> StoreResult<u64> {
    Ok(fs::metadata(tmp.path()).map_err(io)?.len())
}

fn flip(bytes: &mut [u8], at: u64) -> StoreResult<()> {
    let idx = usize::try_from(at).map_err(io)?;
    let byte = bytes
        .get_mut(idx)
        .ok_or_else(|| StoreError::SpillIo("flip offset out of range".to_owned()))?;
    *byte ^= 0x01;
    Ok(())
}

#[test]
fn append_reopen_replays_in_order() -> StoreResult<()> {
    let tmp = TempPath::new("order");
    let mut spill = open(&tmp)?;
    for item in 1..=5u64 {
        spill.append(&item)?;
    }
    drop(spill);
    let mut spill = open(&tmp)?;
    assert_eq!(spill.len(), 5);
    assert_eq!(drain(&mut spill)?, vec![1, 2, 3, 4, 5]);
    Ok(())
}

#[test]
fn ack_then_reopen_resumes_after_acked_frame() -> StoreResult<()> {
    let tmp = TempPath::new("ack");
    let mut spill = open(&tmp)?;
    for item in 1..=3u64 {
        spill.append(&item)?;
    }
    assert_eq!(spill.peek_front()?, Some(1));
    spill.ack_front()?;
    drop(spill);
    let mut spill = open(&tmp)?;
    assert_eq!(spill.stats().unacked, 2);
    spill.append(&4)?;
    drop(spill);
    let mut spill = open(&tmp)?;
    assert_eq!(drain(&mut spill)?, vec![2, 3, 4]);
    Ok(())
}

#[test]
fn torn_tail_at_every_offset_keeps_valid_prefix() -> StoreResult<()> {
    let src = TempPath::new("torn-src");
    let (bytes, [_, _, last]) = three_frames(&src)?;
    let full = u64::try_from(bytes.len()).map_err(io)?;
    for cut in last..full {
        let tmp = TempPath::new("torn");
        let end = usize::try_from(cut).map_err(io)?;
        let prefix = bytes
            .get(..end)
            .ok_or_else(|| StoreError::SpillIo("cut out of range".to_owned()))?;
        fs::write(tmp.path(), prefix).map_err(io)?;
        let mut spill = open(&tmp)?;
        let stats = spill.stats();
        assert_eq!(stats.unacked, 2, "cut {cut}");
        assert_eq!(
            stats.recovered_truncated_bytes,
            cut.saturating_sub(last),
            "cut {cut}"
        );
        assert_eq!(file_len(&tmp)?, last, "cut {cut}");
        assert_eq!(drain(&mut spill)?, vec![1, 2]);
    }
    Ok(())
}

#[test]
fn bit_flip_in_middle_frame_is_corrupt() -> StoreResult<()> {
    let tmp = TempPath::new("flip-mid");
    let (mut bytes, [_, second, _]) = three_frames(&tmp)?;
    flip(&mut bytes, second.saturating_add(13))?;
    fs::write(tmp.path(), &bytes).map_err(io)?;
    assert!(matches!(
        open(&tmp),
        Err(StoreError::SpillCorrupt { offset }) if offset == second
    ));
    Ok(())
}

#[test]
fn bit_flip_in_last_frame_is_torn_tail() -> StoreResult<()> {
    let tmp = TempPath::new("flip-last");
    let (mut bytes, [_, _, last]) = three_frames(&tmp)?;
    flip(&mut bytes, last.saturating_add(13))?;
    fs::write(tmp.path(), &bytes).map_err(io)?;
    let mut spill = open(&tmp)?;
    assert_eq!(file_len(&tmp)?, last);
    assert_eq!(drain(&mut spill)?, vec![1, 2]);
    Ok(())
}

#[test]
fn sequence_gap_is_corrupt() -> StoreResult<()> {
    let tmp = TempPath::new("gap");
    let mut bytes = frame::header().to_vec();
    bytes.extend(data(1, b"1")?);
    let second = u64::try_from(bytes.len()).map_err(io)?;
    bytes.extend(data(3, b"3")?);
    fs::write(tmp.path(), &bytes).map_err(io)?;
    assert!(matches!(
        open(&tmp),
        Err(StoreError::SpillCorrupt { offset }) if offset == second
    ));
    Ok(())
}

#[test]
fn ack_of_wrong_sequence_is_corrupt() -> StoreResult<()> {
    let tmp = TempPath::new("bad-ack");
    let mut bytes = frame::header().to_vec();
    bytes.extend(data(1, b"1")?);
    bytes.extend(data(2, b"2")?);
    bytes.extend(frame::encode(FrameKind::Ack, 2, &[]).map_err(io)?);
    fs::write(tmp.path(), &bytes).map_err(io)?;
    assert!(matches!(open(&tmp), Err(StoreError::SpillCorrupt { .. })));
    Ok(())
}

#[test]
fn bad_magic_and_version_are_rejected() -> StoreResult<()> {
    for at in [0u64, 8] {
        let tmp = TempPath::new("header");
        let mut bytes = frame::header().to_vec();
        flip(&mut bytes, at)?;
        fs::write(tmp.path(), &bytes).map_err(io)?;
        assert!(matches!(
            open(&tmp),
            Err(StoreError::SpillCorrupt { offset: 0 })
        ));
    }
    Ok(())
}

#[test]
fn oversized_length_is_rejected_without_allocation() -> StoreResult<()> {
    let mut head = vec![1u8];
    head.extend(u32::MAX.to_le_bytes());
    head.extend(2u64.to_le_bytes());
    head.extend([0u8; 32]);

    let tail = TempPath::new("oversized-tail");
    let mut bytes = frame::header().to_vec();
    bytes.extend(data(1, b"1")?);
    let end = u64::try_from(bytes.len()).map_err(io)?;
    bytes.extend(&head);
    fs::write(tail.path(), &bytes).map_err(io)?;
    let spill = open(&tail)?;
    assert_eq!((spill.stats().unacked, file_len(&tail)?), (1, end));

    let mid = TempPath::new("oversized-mid");
    let mut bytes = frame::header().to_vec();
    bytes.extend(&head);
    bytes.extend(data(1, b"1")?);
    fs::write(mid.path(), &bytes).map_err(io)?;
    assert!(matches!(
        open(&mid),
        Err(StoreError::SpillCorrupt { offset }) if offset == HEADER_LEN
    ));
    Ok(())
}

#[test]
fn oversized_append_is_refused() -> StoreResult<()> {
    let tmp = TempPath::new("big-append");
    let mut spill = FileSpill::<String>::open(SpillConfig::new(tmp.path(), BUDGET * 4))?;
    let big = "x".repeat(usize::try_from(MAX_FRAME_PAYLOAD).unwrap_or(usize::MAX));
    assert!(matches!(
        spill.append(&big),
        Err(CoreError::CriticalSpillFailed { reason }) if reason.contains("exceeds")
    ));
    assert_eq!(spill.stats().bytes, HEADER_LEN);
    Ok(())
}

#[test]
fn drain_to_empty_compacts_to_header() -> StoreResult<()> {
    let tmp = TempPath::new("compact");
    let mut spill = open(&tmp)?;
    for item in 1..=3u64 {
        spill.append(&item)?;
    }
    assert_eq!(drain(&mut spill)?, vec![1, 2, 3]);
    assert_eq!(spill.stats().bytes, HEADER_LEN);
    assert_eq!(file_len(&tmp)?, HEADER_LEN);
    spill.append(&7)?;
    drop(spill);
    let mut spill = open(&tmp)?;
    assert_eq!(drain(&mut spill)?, vec![7]);
    Ok(())
}

#[test]
fn byte_budget_refuses_append() -> StoreResult<()> {
    let tmp = TempPath::new("budget");
    let mut spill = FileSpill::<u64>::open(SpillConfig::new(tmp.path(), HEADER_LEN + 40))?;
    spill.append(&1)?;
    assert!(matches!(
        spill.append(&2),
        Err(CoreError::CriticalSpillFailed { reason }) if reason.contains("budget")
    ));
    assert_eq!(spill.len(), 1);
    Ok(())
}

#[test]
fn peek_front_n_reads_in_order_without_acking() -> StoreResult<()> {
    let tmp = TempPath::new("peek-n");
    let mut spill = open(&tmp)?;
    for item in 1..=4u64 {
        spill.append(&item)?;
    }
    assert_eq!(spill.peek_front_n(3)?, vec![1, 2, 3]);
    assert_eq!(spill.peek_front_n(9)?, vec![1, 2, 3, 4]);
    assert!(spill.peek_front_n(0)?.is_empty());
    assert_eq!(spill.len(), 4);
    spill.ack_front()?;
    assert_eq!(spill.peek_front_n(2)?, vec![2, 3]);
    Ok(())
}
