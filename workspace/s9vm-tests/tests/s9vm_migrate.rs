//! L2: cold local migration state machines, pins and phase gating.

extern crate alloc;

#[path = "../../kernel/src/s9vm/migrate.rs"]
mod migrate;

use migrate::{
    validate_chunk, MemoryPins, MigrationError, MigrationPhase, SourcePhase, TargetPhase,
    MAX_CHUNK, MAX_PINS,
};

const SOURCE_PHASES: [SourcePhase; 7] = [
    SourcePhase::Idle,
    SourcePhase::Tracking,
    SourcePhase::Round,
    SourcePhase::Frozen,
    SourcePhase::Sent,
    SourcePhase::InDoubt,
    SourcePhase::Released,
];

const TARGET_PHASES: [TargetPhase; 6] = [
    TargetPhase::Reserved,
    TargetPhase::Receiving,
    TargetPhase::Validated,
    TargetPhase::Committed,
    TargetPhase::Runnable,
    TargetPhase::Aborted,
];

#[test]
fn source_transition_table_is_exhaustive_and_strict() {
    use SourcePhase::*;
    for from in SOURCE_PHASES {
        for to in SOURCE_PHASES {
            let expected = matches!(
                (from, to),
                (Idle, Tracking)
                    | (Tracking, Round | Frozen | Idle)
                    | (Round, Round | Tracking | Frozen | Idle)
                    | (Frozen, Sent | Idle)
                    | (Sent, Released | InDoubt)
            );
            assert_eq!(from.can_transition_to(to), expected, "{from:?}->{to:?}");
            let result = from.transition(to);
            if expected {
                assert_eq!(result, Ok(to));
            } else {
                assert_eq!(result, Err(MigrationError::InvalidTransition));
            }
        }
    }
}

#[test]
fn source_full_sequence_and_terminals() {
    let s = SourcePhase::Idle.transition(SourcePhase::Tracking).unwrap();
    let s = s.transition(SourcePhase::Round).unwrap();
    let s = s.transition(SourcePhase::Round).unwrap();
    let s = s.transition(SourcePhase::Frozen).unwrap();
    let s = s.transition(SourcePhase::Sent).unwrap();
    assert!(!s.is_terminal());
    let released = s.transition(SourcePhase::Released).unwrap();
    assert!(released.is_terminal());
    for to in SOURCE_PHASES {
        assert!(!released.can_transition_to(to));
        assert!(released.transition(to).is_err());
    }
    assert!(released.abort().is_err());
    assert!(!released.blocks_lifecycle());
}

#[test]
fn in_doubt_is_terminal_persistent_and_never_resumes() {
    let s = SourcePhase::Sent.transition(SourcePhase::InDoubt).unwrap();
    assert!(s.is_terminal());
    assert!(s.is_in_doubt());
    assert!(!s.allows_resume());
    assert!(s.blocks_lifecycle());
    assert!(s.blocks_operations());
    for to in SOURCE_PHASES {
        assert!(!s.can_transition_to(to));
        assert_eq!(s.transition(to), Err(MigrationError::InvalidTransition));
    }
    assert!(s.abort().is_err());
    let phase = MigrationPhase::Source(s);
    assert!(phase.is_in_doubt());
    assert!(phase.blocks_lifecycle());
    assert!(phase.blocks_operations());
    assert!(phase.blocks_run());
}

#[test]
fn source_abort_rules() {
    for p in [SourcePhase::Tracking, SourcePhase::Round, SourcePhase::Frozen] {
        assert_eq!(p.abort(), Ok(SourcePhase::Idle));
    }
    assert_eq!(SourcePhase::Sent.abort(), Ok(SourcePhase::Released));
    assert!(SourcePhase::Idle.abort().is_err());
    assert!(SourcePhase::InDoubt.abort().is_err());
    assert!(SourcePhase::Released.abort().is_err());
    assert!(SourcePhase::Idle.allows_resume());
    for p in [
        SourcePhase::Tracking,
        SourcePhase::Round,
        SourcePhase::Frozen,
        SourcePhase::Sent,
        SourcePhase::InDoubt,
    ] {
        assert!(!p.allows_resume(), "{p:?}");
        assert!(p.blocks_lifecycle());
        assert!(p.blocks_operations());
    }
}

#[test]
fn target_transition_table_is_exhaustive_and_strict() {
    use TargetPhase::*;
    for from in TARGET_PHASES {
        for to in TARGET_PHASES {
            let expected = matches!(
                (from, to),
                (Reserved, Receiving | Aborted)
                    | (Receiving, Receiving | Validated | Aborted)
                    | (Validated, Committed | Aborted)
                    | (Committed, Runnable)
            );
            assert_eq!(from.can_transition_to(to), expected, "{from:?}->{to:?}");
            let result = from.transition(to);
            if expected {
                assert_eq!(result, Ok(to));
            } else {
                assert_eq!(result, Err(MigrationError::InvalidTransition));
            }
        }
    }
}

#[test]
fn target_is_not_executable_before_commit() {
    use TargetPhase::*;
    for p in TARGET_PHASES {
        assert_eq!(p.is_executable(), matches!(p, Runnable), "{p:?}");
        assert_eq!(p.allows_run(), matches!(p, Runnable), "{p:?}");
        let phase = MigrationPhase::Target(p);
        let blocked = matches!(p, Reserved | Receiving | Validated | Committed);
        assert_eq!(phase.blocks_operations(), blocked, "{p:?}");
        assert_eq!(phase.blocks_lifecycle(), blocked, "{p:?}");
        assert_eq!(
            phase.blocks_run(),
            matches!(p, Reserved | Receiving | Validated | Committed),
            "{p:?}"
        );
    }
    assert!(Reserved.transition(Committed).is_err());
    assert!(Receiving.transition(Committed).is_err());
    assert!(Validated.transition(Committed).is_ok());
    let runnable = Committed.transition(Runnable).unwrap();
    assert!(runnable.is_executable());
    assert!(runnable.is_terminal());
    assert!(!runnable.blocks_operations());
    assert!(!MigrationPhase::Target(runnable).blocks_run());
}

#[test]
fn target_abort_rules_and_terminal() {
    use TargetPhase::*;
    for p in [Reserved, Receiving, Validated] {
        assert_eq!(p.abort(), Ok(Aborted));
    }
    for p in [Committed, Runnable, Aborted] {
        assert!(p.abort().is_err(), "{p:?}");
    }
    assert!(Aborted.is_terminal());
    for to in TARGET_PHASES {
        assert!(Aborted.transition(to).is_err());
        assert!(Runnable.transition(to).is_err());
    }
    assert!(!Aborted.is_executable());
}

#[test]
fn migration_phase_none_is_transparent() {
    let none = MigrationPhase::None;
    assert!(none.is_none());
    assert!(!none.is_in_doubt());
    assert!(!none.blocks_operations());
    assert!(!none.blocks_lifecycle());
    assert!(!none.blocks_run());
    assert_eq!(MigrationPhase::default(), MigrationPhase::None);
}

#[test]
fn memory_pins_validate_bounds_and_overlap() {
    let mut pins = MemoryPins::new();
    assert!(pins.is_empty());
    assert_eq!(pins.pin(0, 0), Err(MigrationError::InvalidRange));
    assert_eq!(pins.pin(0, 4096).unwrap(), ());
    assert!(pins.contains(0));
    assert!(pins.contains(4095));
    assert!(!pins.contains(4096));
    assert_eq!(pins.pin(0, 4096), Err(MigrationError::AlreadyPinned));
    assert_eq!(pins.pin(2048, 4096), Err(MigrationError::AlreadyPinned));
    assert_eq!(pins.pin(u64::MAX, 1), Err(MigrationError::Overflow));
    pins.pin(4096, 4096).unwrap();
    assert_eq!(pins.pin(4096, 4096), Err(MigrationError::AlreadyPinned));
    assert_eq!(pins.len(), 2);
    let ranges: Vec<(u64, u64)> = pins.iter().collect();
    assert_eq!(ranges, vec![(0, 4096), (4096, 4096)]);
    assert!(pins.unpin(0));
    assert!(!pins.unpin(0));
    assert!(!pins.contains(0));
    pins.clear();
    assert!(pins.is_empty());
}

#[test]
fn read_write_chunk_bounds_are_strict() {
    assert_eq!(MAX_CHUNK, 1024 * 1024);
    assert_eq!(validate_chunk(0), Err(MigrationError::InvalidRange));
    assert_eq!(validate_chunk(1), Ok(()));
    assert_eq!(validate_chunk(MAX_CHUNK), Ok(()));
    assert_eq!(
        validate_chunk(MAX_CHUNK + 1),
        Err(MigrationError::InvalidRange)
    );
    assert_eq!(validate_chunk(usize::MAX), Err(MigrationError::InvalidRange));
}

#[test]
fn memory_pins_are_bounded() {
    let mut pins = MemoryPins::new();
    for index in 0..MAX_PINS as u64 {
        pins.pin(index * 4096, 4096).unwrap();
    }
    assert_eq!(pins.len(), MAX_PINS);
    assert_eq!(
        pins.pin(MAX_PINS as u64 * 4096, 4096),
        Err(MigrationError::PinLimit)
    );
}
