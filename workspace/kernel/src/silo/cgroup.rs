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

//! Per-silo hierarchical cgroup tree.
//!
//! Each silo owns a tree rooted at `/`. Controllers are inherited from parent
//! to child (a child can narrow but never widen its parent's controllers), and
//! node limits are composed along the root-to-leaf path:
//! - memory and pids limits use the most restrictive non-zero ancestor value;
//! - CPU bandwidth uses the most restrictive `quota/period` ratio;
//! - CPU shares inherit from the nearest ancestor that sets them.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use crate::syscall::error::SyscallError;

pub const CONTROLLER_MEMORY: u32 = 1 << 0;
pub const CONTROLLER_CPU: u32 = 1 << 1;
pub const CONTROLLER_PIDS: u32 = 1 << 2;
pub const CONTROLLER_ALL: u32 = CONTROLLER_MEMORY | CONTROLLER_CPU | CONTROLLER_PIDS;
pub const MAX_CGROUP_DEPTH: usize = 16;
pub const MAX_CGROUP_NAME: usize = 64;

/// Limits attached to one cgroup node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupLimits {
    pub mem_max: u64,
    pub cpu_shares: u32,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub max_tasks: u32,
}

impl CgroupLimits {
    pub fn validate(&self) -> Result<(), SyscallError> {
        if self.max_tasks > 64 {
            return Err(SyscallError::InvalidArgument);
        }
        if self.cpu_shares != 0
            && !(crate::process::scheduler::silo_cpu::MIN_SHARES
                ..=crate::process::scheduler::silo_cpu::MAX_SHARES)
                .contains(&self.cpu_shares)
        {
            return Err(SyscallError::InvalidArgument);
        }
        if self.cpu_quota_us != 0 && self.cpu_period_us == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        if self.cpu_period_us != 0
            && !(crate::process::scheduler::silo_cpu::MIN_PERIOD_US
                ..=crate::process::scheduler::silo_cpu::MAX_PERIOD_US)
                .contains(&self.cpu_period_us)
        {
            return Err(SyscallError::InvalidArgument);
        }
        if self.cpu_quota_us != 0
            && self.cpu_quota_us < crate::process::scheduler::silo_cpu::MIN_QUOTA_US
        {
            return Err(SyscallError::InvalidArgument);
        }
        Ok(())
    }

    pub(crate) fn controllers_used(&self) -> u32 {
        let mut mask = 0;
        if self.mem_max != 0 {
            mask |= CONTROLLER_MEMORY;
        }
        if self.cpu_shares != 0 || self.cpu_quota_us != 0 || self.cpu_period_us != 0 {
            mask |= CONTROLLER_CPU;
        }
        if self.max_tasks != 0 {
            mask |= CONTROLLER_PIDS;
        }
        mask
    }
}

#[derive(Clone)]
struct CgroupNode {
    name: String,
    path: String,
    parent: Option<usize>,
    children: Vec<usize>,
    controllers: u32,
    limits: CgroupLimits,
}

/// Hierarchical cgroup tree rooted at `/`.
#[derive(Clone)]
pub struct CgroupTree {
    nodes: Vec<CgroupNode>,
}

impl CgroupTree {
    pub fn new() -> Self {
        Self {
            nodes: alloc::vec![CgroupNode {
                name: String::new(),
                path: String::from("/"),
                parent: None,
                children: Vec::new(),
                controllers: CONTROLLER_ALL,
                limits: CgroupLimits::default(),
            }],
        }
    }

    /// Normalizes an OCI-style cgroup path to a canonical absolute path.
    pub fn normalize_path(raw: &str) -> Result<String, SyscallError> {
        if raw.is_empty() || raw.len() > 256 {
            return Err(SyscallError::InvalidArgument);
        }
        if raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            return Err(SyscallError::InvalidArgument);
        }
        let trimmed = raw.strip_prefix('/').unwrap_or(raw);
        if trimmed.is_empty() {
            return Ok(String::from("/"));
        }
        if trimmed.ends_with('/') || trimmed.contains("//") {
            return Err(SyscallError::InvalidArgument);
        }
        let segments: Vec<&str> = trimmed.split('/').collect();
        if segments.len() > MAX_CGROUP_DEPTH {
            return Err(SyscallError::InvalidArgument);
        }
        let mut out = String::new();
        for segment in segments {
            if segment.is_empty()
                || segment == "."
                || segment == ".."
                || segment.len() > MAX_CGROUP_NAME
            {
                return Err(SyscallError::InvalidArgument);
            }
            out.push('/');
            out.push_str(segment);
        }
        Ok(out)
    }

    fn find(&self, path: &str) -> Result<usize, SyscallError> {
        let normalized = Self::normalize_path(path)?;
        self.nodes
            .iter()
            .position(|node| node.path == normalized)
            .ok_or(SyscallError::NotFound)
    }

    /// Creates missing nodes along `path` (child controllers and limits are
    /// inherited from the parent) and returns the leaf index.
    pub fn ensure_path(&mut self, path: &str) -> Result<usize, SyscallError> {
        let normalized = Self::normalize_path(path)?;
        if normalized == "/" {
            return Ok(0);
        }
        let mut current = 0usize;
        let mut built = String::new();
        for segment in normalized.trim_start_matches('/').split('/') {
            built.push('/');
            built.push_str(segment);
            if let Some(child) = self.nodes[current]
                .children
                .iter()
                .copied()
                .find(|child| self.nodes[*child].name == segment)
            {
                current = child;
                continue;
            }
            let controllers = self.nodes[current].controllers;
            let index = self.nodes.len();
            self.nodes
                .try_reserve(1)
                .map_err(|_| SyscallError::OutOfMemory)?;
            self.nodes.push(CgroupNode {
                name: segment.to_string(),
                path: built.clone(),
                parent: Some(current),
                children: Vec::new(),
                controllers,
                limits: CgroupLimits::default(),
            });
            self.nodes[current]
                .children
                .try_reserve(1)
                .map_err(|_| SyscallError::OutOfMemory)?;
            self.nodes[current].children.push(index);
            current = index;
        }
        Ok(current)
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn controllers(&self, path: &str) -> Result<u32, SyscallError> {
        let index = self.find(path)?;
        Ok(self.nodes[index].controllers)
    }

    fn validate_subtree_controllers(&self, index: usize, allowed: u32) -> Result<(), SyscallError> {
        let node = &self.nodes[index];
        let effective = node.controllers & allowed;
        if node.limits.controllers_used() & !effective != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        for &child in &node.children {
            self.validate_subtree_controllers(child, effective)?;
        }
        Ok(())
    }

    fn apply_subtree_controllers(&mut self, index: usize, allowed: u32) {
        let effective = self.nodes[index].controllers & allowed;
        self.nodes[index].controllers = effective;
        let children = self.nodes[index].children.clone();
        for child in children {
            self.apply_subtree_controllers(child, effective);
        }
    }

    /// Restricts the set of controllers available to `path` and all its
    /// descendants. Controllers cannot be widened beyond the parent.
    pub fn set_controllers(&mut self, path: &str, controllers: u32) -> Result<(), SyscallError> {
        if controllers & !CONTROLLER_ALL != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        let index = self.find(path)?;
        let parent_allowed = match self.nodes[index].parent {
            Some(parent) => self.nodes[parent].controllers,
            None => CONTROLLER_ALL,
        };
        if controllers & !parent_allowed != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        self.validate_subtree_controllers(index, controllers)?;
        self.apply_subtree_controllers(index, controllers);
        Ok(())
    }

    /// Stores per-node limits after validating them and checking that the
    /// controllers they use are enabled on the node.
    pub fn set_limits(&mut self, path: &str, limits: CgroupLimits) -> Result<(), SyscallError> {
        limits.validate()?;
        let index = self.find(path)?;
        if limits.controllers_used() & !self.nodes[index].controllers != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        self.nodes[index].limits = limits;
        Ok(())
    }

    pub fn node_limits(&self, path: &str) -> Result<CgroupLimits, SyscallError> {
        let index = self.find(path)?;
        Ok(self.nodes[index].limits)
    }

    pub fn contains_path(&self, path: &str) -> bool {
        self.find(path).is_ok()
    }

    /// Child directory names of the node at `path`.
    pub fn child_names(&self, path: &str) -> Result<Vec<String>, SyscallError> {
        let index = self.find(path)?;
        Ok(self.nodes[index]
            .children
            .iter()
            .map(|&child| self.nodes[child].name.clone())
            .collect())
    }

    fn compose_limits(&self, chain: &[usize]) -> CgroupLimits {
        let mut effective = CgroupLimits::default();
        let mut cpu_pair: Option<(u64, u64)> = None;
        for &node_index in chain {
            let node = &self.nodes[node_index];
            let limits = node.limits;
            if limits.mem_max != 0 && (effective.mem_max == 0 || limits.mem_max < effective.mem_max)
            {
                effective.mem_max = limits.mem_max;
            }
            if limits.max_tasks != 0
                && (effective.max_tasks == 0 || limits.max_tasks < effective.max_tasks)
            {
                effective.max_tasks = limits.max_tasks;
            }
            if limits.cpu_shares != 0 {
                effective.cpu_shares = limits.cpu_shares;
            }
            if limits.cpu_quota_us != 0 && limits.cpu_period_us != 0 {
                let replace = match cpu_pair {
                    None => true,
                    Some((quota, period)) => {
                        (limits.cpu_quota_us as u128) * (period as u128)
                            < (quota as u128) * (limits.cpu_period_us as u128)
                    }
                };
                if replace {
                    cpu_pair = Some((limits.cpu_quota_us, limits.cpu_period_us));
                }
            }
        }
        if let Some((quota, period)) = cpu_pair {
            effective.cpu_quota_us = quota;
            effective.cpu_period_us = period;
        }
        effective
    }

    /// Computes effective limits by composing the root-to-leaf path.
    pub fn effective_limits(&self, path: &str) -> Result<CgroupLimits, SyscallError> {
        let index = self.find(path)?;
        let mut chain = Vec::new();
        let mut cur = Some(index);
        while let Some(item) = cur {
            chain.push(item);
            cur = self.nodes[item].parent;
        }
        chain.reverse();
        Ok(self.compose_limits(&chain))
    }

    /// Effective limits inherited from ancestors only (excluding `path`).
    pub fn effective_parent_limits(&self, path: &str) -> Result<CgroupLimits, SyscallError> {
        let index = self.find(path)?;
        let mut chain = Vec::new();
        let mut cur = self.nodes[index].parent;
        while let Some(item) = cur {
            chain.push(item);
            cur = self.nodes[item].parent;
        }
        chain.reverse();
        Ok(self.compose_limits(&chain))
    }
}
