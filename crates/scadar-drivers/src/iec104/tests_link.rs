use fieldr_iec104::{ApciFrame, UFunction};

use super::link::{Link, LinkError, Timers, seq_dist, seq_next};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TIMERS: Timers = Timers {
    k: 3,
    w: 2,
    t0: 1_000,
    t1: 1_000,
    t2: 300,
    t3: 2_000,
};

fn started(now: u64) -> Result<Link, LinkError> {
    let mut l = Link::new(TIMERS, now);
    l.start(now);
    assert_eq!(l.take_out(), vec![ApciFrame::U(UFunction::StartDtAct)]);
    l.on_frame(ApciFrame::U(UFunction::StartDtCon), now)?;
    assert!(l.started());
    Ok(l)
}

fn i_frame(send_seq: u16, receive_seq: u16) -> ApciFrame {
    ApciFrame::I {
        send_seq,
        receive_seq,
        asdu: vec![1],
    }
}

#[test]
fn sequence_numbers_wrap_at_32768() {
    assert_eq!(seq_next(32_767), 0);
    assert_eq!(seq_dist(32_760, 5), 13);
    assert_eq!(seq_dist(5, 5), 0);
}

#[test]
fn k_window_blocks_until_acknowledged() -> TestResult {
    let mut l = started(0)?;
    for _ in 0..3 {
        l.send_i(vec![1], 0)?;
    }
    assert!(!l.can_send());
    assert!(l.send_i(vec![1], 0).is_err());
    l.on_frame(ApciFrame::S { receive_seq: 2 }, 10)?;
    assert_eq!(l.outstanding(), 1);
    assert!(l.can_send());
    // An acknowledgement of a frame never sent closes the link.
    assert!(matches!(
        l.on_frame(ApciFrame::S { receive_seq: 9 }, 10),
        Err(LinkError::Ack { ack: 9 })
    ));
    Ok(())
}

#[test]
fn send_and_receive_sequences_wrap_through_many_frames() -> TestResult {
    let mut l = started(0)?;
    for n in 0..40_000_u32 {
        l.send_i(vec![1], 0)?;
        l.on_frame(
            ApciFrame::S {
                receive_seq: l.send_seq(),
            },
            0,
        )?;
        let rx = l.recv_seq();
        l.on_frame(i_frame(rx, l.send_seq()), 0)?;
        l.take_out();
        assert_eq!(u32::from(l.send_seq()), (n + 1) % 32_768);
    }
    assert_eq!(l.recv_seq(), u16::try_from(40_000 % 32_768)?);
    Ok(())
}

#[test]
fn w_received_frames_are_acknowledged_at_once() -> TestResult {
    let mut l = started(0)?;
    l.on_frame(i_frame(0, 0), 0)?;
    assert!(l.take_out().is_empty());
    l.on_frame(i_frame(1, 0), 0)?;
    assert_eq!(l.take_out(), vec![ApciFrame::S { receive_seq: 2 }]);
    Ok(())
}

#[test]
fn t2_acknowledges_a_lone_frame() -> TestResult {
    let mut l = started(0)?;
    l.on_frame(i_frame(0, 0), 100)?;
    l.tick(399)?;
    assert!(l.take_out().is_empty());
    l.tick(400)?;
    assert_eq!(l.take_out(), vec![ApciFrame::S { receive_seq: 1 }]);
    Ok(())
}

#[test]
fn t1_expiry_closes_for_i_and_u_frames() -> TestResult {
    let mut l = started(0)?;
    l.send_i(vec![1], 0)?;
    l.tick(999)?;
    assert_eq!(l.tick(1_000), Err(LinkError::T1("I-frame acknowledgement")));
    let mut l = Link::new(TIMERS, 0);
    l.start(0);
    assert_eq!(l.tick(1_000), Err(LinkError::T1("STARTDT con")));
    Ok(())
}

#[test]
fn t3_idle_sends_testfr_and_answers_station_tests() -> TestResult {
    let mut l = started(0)?;
    l.take_out();
    l.tick(2_000)?;
    assert_eq!(l.take_out(), vec![ApciFrame::U(UFunction::TestFrAct)]);
    l.on_frame(ApciFrame::U(UFunction::TestFrCon), 2_100)?;
    l.tick(3_500)?;
    assert!(l.take_out().is_empty(), "TESTFR con restarts t3");
    l.on_frame(ApciFrame::U(UFunction::TestFrAct), 3_600)?;
    assert_eq!(l.take_out(), vec![ApciFrame::U(UFunction::TestFrCon)]);
    // TESTFR act unanswered for t1 closes.
    l.tick(5_600)?;
    l.take_out();
    assert_eq!(l.tick(6_600), Err(LinkError::T1("TESTFR con")));
    Ok(())
}

#[test]
fn protocol_violations_close() -> TestResult {
    let mut l = Link::new(TIMERS, 0);
    assert!(
        l.on_frame(i_frame(0, 0), 0).is_err(),
        "I-frame before STARTDT"
    );
    let mut l = started(0)?;
    assert_eq!(
        l.on_frame(i_frame(5, 0), 0),
        Err(LinkError::Sequence {
            expected: 0,
            got: 5
        })
    );
    let mut l = started(0)?;
    assert!(l.on_frame(ApciFrame::U(UFunction::StartDtAct), 0).is_err());
    assert!(l.on_frame(ApciFrame::U(UFunction::StartDtCon), 0).is_err());
    Ok(())
}
