//! Host stand-in for the kernel guardian: same sealed shape, but the
//! `IrqDisabled` implementation is a no-op (nothing to save or restore on the
//! host).

use super::IrqDisabledToken;

// ========== Sealed trait ==============================

mod private {
    pub trait Sealed {}
}

/// Determines how interrupts / preemption are handled while a lock is held.
pub trait Guardian: private::Sealed {
    /// Token type that proves the CPU is in the right protection mode.
    type Token;

    /// Enter the protected mode and return the token.
    fn enter() -> GuardianState<Self::Token>;
    /// Exit the protected mode, restoring the previous CPU state.
    fn exit(state: GuardianState<Self::Token>);
}

/// Opaque state returned by [`Guardian::enter`] and consumed by
/// [`Guardian::exit`].
pub struct GuardianState<Token> {
    pub(crate) token: Token,
    pub(crate) saved_flags: u64,
    pub(crate) restore_flags: bool,
}

// ========== IrqDisabled ==============================

/// No-op guardian for the host build.
pub struct IrqDisabled;

impl private::Sealed for IrqDisabled {}

impl Guardian for IrqDisabled {
    type Token = IrqDisabledToken;

    #[inline]
    fn enter() -> GuardianState<Self::Token> {
        GuardianState {
            token: crate::sync::IrqDisabledToken,
            saved_flags: 0,
            restore_flags: false,
        }
    }

    #[inline]
    fn exit(_state: GuardianState<Self::Token>) {}
}
