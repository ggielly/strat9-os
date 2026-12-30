/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */
//! Live kernel update state machine.
//!
//! A new kernel image is staged in memory, verified by digest, then
//! activated; the previous image is kept for rollback. This module only
//! tracks the transitions and verifies digests: the architecture-specific
//! hand-off is outside its scope.

/// Description of a loaded kernel image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelImage {
    /// Entry point address.
    pub entry: u64,
    /// Size in bytes.
    pub size: u64,
    /// Digest of the image bytes.
    pub hash: [u8; 32],
}

impl KernelImage {
    /// Builds an image descriptor.
    pub const fn new(entry: u64, size: u64, hash: [u8; 32]) -> Self {
        Self { entry, size, hash }
    }
}

/// Current stage of a live update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateState {
    /// Nothing staged.
    Idle,
    /// An image is staged and waits for verification.
    Staged,
    /// The staged image is running.
    Active,
}

/// Errors returned by live update operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LiveUpdateError {
    /// No image has been staged.
    #[error("no kernel image staged")]
    NotStaged,
    /// The measured digest differs from the staged image.
    #[error("staged kernel digest mismatch")]
    DigestMismatch,
    /// There is no previous image to roll back to.
    #[error("no previous kernel image")]
    NoPreviousImage,
    /// The staged image has a zero entry point or size.
    #[error("invalid kernel image")]
    InvalidImage,
    /// An image is already staged.
    #[error("a kernel image is already staged")]
    AlreadyStaged,
}

/// Live update tracker.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LiveUpdate {
    staged: Option<KernelImage>,
    running: Option<KernelImage>,
    previous: Option<KernelImage>,
    state: UpdateState,
}

impl Default for UpdateState {
    fn default() -> Self {
        Self::Idle
    }
}

impl LiveUpdate {
    /// Creates an idle tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current state.
    pub fn state(&self) -> UpdateState {
        self.state
    }

    /// Image currently staged, if any.
    pub fn staged(&self) -> Option<KernelImage> {
        self.staged
    }

    /// Image currently running, if known.
    pub fn running(&self) -> Option<KernelImage> {
        self.running
    }

    /// Image kept for rollback.
    pub fn previous(&self) -> Option<KernelImage> {
        self.previous
    }

    /// Marks `image` as the currently running kernel.
    pub fn set_running(&mut self, image: KernelImage) {
        self.running = Some(image);
    }

    /// Stages a new image for activation.
    pub fn stage(&mut self, image: KernelImage) -> Result<(), LiveUpdateError> {
        if image.entry == 0 || image.size == 0 {
            return Err(LiveUpdateError::InvalidImage);
        }
        if self.staged.is_some() {
            return Err(LiveUpdateError::AlreadyStaged);
        }
        self.staged = Some(image);
        self.state = UpdateState::Staged;
        Ok(())
    }

    /// Verifies the measured digest of the staged image.
    pub fn verify(&self, measured_hash: [u8; 32]) -> Result<(), LiveUpdateError> {
        let staged = self.staged.ok_or(LiveUpdateError::NotStaged)?;
        if staged.hash == measured_hash {
            Ok(())
        } else {
            Err(LiveUpdateError::DigestMismatch)
        }
    }

    /// Activates the staged image after checking its digest.
    pub fn activate(&mut self, measured_hash: [u8; 32]) -> Result<(), LiveUpdateError> {
        self.verify(measured_hash)?;
        let staged = self.staged.take().ok_or(LiveUpdateError::NotStaged)?;
        self.previous = self.running;
        self.running = Some(staged);
        self.state = UpdateState::Active;
        Ok(())
    }

    /// Drops a staged image without activating it.
    pub fn cancel(&mut self) -> Result<(), LiveUpdateError> {
        if self.staged.take().is_none() {
            return Err(LiveUpdateError::NotStaged);
        }
        self.state = UpdateState::Idle;
        Ok(())
    }

    /// Restores the previous image as running.
    ///
    /// The rollback is consumed: a second rollback needs another update.
    pub fn rollback(&mut self) -> Result<KernelImage, LiveUpdateError> {
        let previous = self
            .previous
            .take()
            .ok_or(LiveUpdateError::NoPreviousImage)?;
        self.running = Some(previous);
        self.staged = None;
        self.state = UpdateState::Idle;
        Ok(previous)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn image(entry: u64, byte: u8) -> KernelImage {
        KernelImage::new(entry, 0x1000, hash(byte))
    }

    #[test]
    fn staging_validation() {
        let mut update = LiveUpdate::new();
        assert_eq!(update.state(), UpdateState::Idle);
        assert_eq!(update.staged(), None);
        assert_eq!(
            update.stage(KernelImage::new(0, 16, hash(1))),
            Err(LiveUpdateError::InvalidImage)
        );
        assert_eq!(
            update.stage(KernelImage::new(16, 0, hash(1))),
            Err(LiveUpdateError::InvalidImage)
        );
        assert_eq!(update.stage(image(16, 1)), Ok(()));
        assert_eq!(update.state(), UpdateState::Staged);
        assert_eq!(update.staged(), Some(image(16, 1)));
        assert_eq!(
            update.stage(image(32, 2)),
            Err(LiveUpdateError::AlreadyStaged)
        );
        assert_eq!(update.cancel(), Ok(()));
        assert_eq!(update.state(), UpdateState::Idle);
        assert_eq!(update.cancel(), Err(LiveUpdateError::NotStaged));
    }

    #[test]
    fn activation_requires_matching_digest_and_keeps_previous() {
        let mut update = LiveUpdate::new();
        let old = image(0x1000, 1);
        let new = image(0x2000, 2);
        update.set_running(old);
        assert_eq!(update.activate(hash(2)), Err(LiveUpdateError::NotStaged));

        update.stage(new).unwrap();
        assert_eq!(update.verify(hash(9)), Err(LiveUpdateError::DigestMismatch));
        assert_eq!(
            update.activate(hash(9)),
            Err(LiveUpdateError::DigestMismatch)
        );
        assert_eq!(update.state(), UpdateState::Staged);
        assert_eq!(update.running(), Some(old));

        assert_eq!(update.activate(hash(2)), Ok(()));
        assert_eq!(update.state(), UpdateState::Active);
        assert_eq!(update.running(), Some(new));
        assert_eq!(update.previous(), Some(old));
        assert_eq!(update.staged(), None);

        assert_eq!(update.rollback(), Ok(old));
        assert_eq!(update.running(), Some(old));
        assert_eq!(update.previous(), None);
        assert_eq!(update.state(), UpdateState::Idle);
        assert_eq!(update.rollback(), Err(LiveUpdateError::NoPreviousImage));
    }

    #[test]
    fn first_activation_has_no_previous_and_verify_after_cancel_fails() {
        let mut update = LiveUpdate::new();
        let first = image(0x3000, 3);
        update.stage(first).unwrap();
        update.activate(hash(3)).unwrap();
        assert_eq!(update.running(), Some(first));
        assert_eq!(update.previous(), None);
        assert_eq!(update.rollback(), Err(LiveUpdateError::NoPreviousImage));

        update.stage(image(0x4000, 4)).unwrap();
        update.cancel().unwrap();
        assert_eq!(update.verify(hash(4)), Err(LiveUpdateError::NotStaged));
    }
}
