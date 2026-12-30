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
//! CPU topology and work-stealing placement.
//!
//! Describes the hardware as nodes (NUMA packages), cores, and logical CPUs
//! (SMT siblings). Scheduler placement and stealing use it to prefer CPUs
//! close to a task's home node, to keep SMT siblings together, and to pick
//! the busiest stealable donor instead of scanning queues blindly.

use alloc::{collections::BTreeMap, vec::Vec};

/// Logical CPU identifier.
pub type CpuId = u16;

/// One logical CPU in the topology tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuDescriptor {
    /// Logical CPU id.
    pub id: CpuId,
    /// Topology node (package) index.
    pub node: u16,
    /// Physical core index within the node (or globally unique).
    pub core: u32,
}

impl CpuDescriptor {
    /// Builds a CPU descriptor.
    pub const fn new(id: CpuId, node: u16, core: u32) -> Self {
        Self { id, node, core }
    }
}

/// Topology validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TopologyError {
    /// Two descriptors share the same CPU id.
    #[error("duplicate CPU id")]
    DuplicateCpu,
}

/// Immutable CPU topology snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Topology {
    cpus: Vec<CpuDescriptor>,
    by_node: BTreeMap<u16, Vec<CpuId>>,
    by_core: BTreeMap<u32, Vec<CpuId>>,
}

impl Topology {
    /// Builds a topology from CPU descriptors.
    pub fn new(descriptors: &[CpuDescriptor]) -> Result<Self, TopologyError> {
        let mut cpus = Vec::with_capacity(descriptors.len());
        let mut by_node: BTreeMap<u16, Vec<CpuId>> = BTreeMap::new();
        let mut by_core: BTreeMap<u32, Vec<CpuId>> = BTreeMap::new();
        for desc in descriptors {
            if cpus
                .iter()
                .any(|existing: &CpuDescriptor| existing.id == desc.id)
            {
                return Err(TopologyError::DuplicateCpu);
            }
            cpus.push(*desc);
            by_node.entry(desc.node).or_default().push(desc.id);
            by_core.entry(desc.core).or_default().push(desc.id);
        }
        Ok(Self {
            cpus,
            by_node,
            by_core,
        })
    }

    /// All CPUs.
    pub fn cpus(&self) -> &[CpuDescriptor] {
        &self.cpus
    }

    /// Descriptor for `cpu`.
    pub fn cpu(&self, cpu: CpuId) -> Option<&CpuDescriptor> {
        self.cpus.iter().find(|desc| desc.id == cpu)
    }

    /// Node of `cpu`.
    pub fn node_of(&self, cpu: CpuId) -> Option<u16> {
        self.cpu(cpu).map(|desc| desc.node)
    }

    /// Number of nodes present.
    pub fn node_count(&self) -> usize {
        self.by_node.len()
    }

    /// Logical CPUs in a node.
    pub fn node_cpus(&self, node: u16) -> &[CpuId] {
        self.by_node.get(&node).map(Vec::as_slice).unwrap_or(&[])
    }

    /// SMT siblings sharing the physical core with `cpu` (excluding `cpu`).
    pub fn smt_siblings(&self, cpu: CpuId) -> Vec<CpuId> {
        let Some(desc) = self.cpu(cpu) else {
            return Vec::new();
        };
        self.by_core
            .get(&desc.core)
            .map(|ids| ids.iter().copied().filter(|id| *id != cpu).collect())
            .unwrap_or_default()
    }
}

/// Load sample of one CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuLoad {
    /// CPU sampled.
    pub cpu: CpuId,
    /// Runnable tasks queued on it.
    pub runnable: u16,
    /// Tasks that may be stolen from it.
    pub stealable: u16,
}

/// Placement error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PlacementError {
    /// The preferred node has no CPU allowed by the mask.
    #[error("no eligible CPU in the preferred node")]
    NoCpuInNode,
    /// The topology is empty.
    #[error("empty topology")]
    Empty,
}

fn allowed(mask: u64, cpu: CpuId) -> bool {
    cpu < 64 && (mask & (1u64 << cpu)) != 0
}

impl Topology {
    /// Picks the least loaded CPU of `node` allowed by `allowed_mask`.
    ///
    /// Ties prefer the lowest CPU id. Returns `None` when no CPU of the node
    /// is allowed or present in `loads`.
    pub fn least_loaded_in_node(
        &self,
        node: u16,
        allowed_mask: u64,
        loads: &[CpuLoad],
    ) -> Option<CpuId> {
        let mut best: Option<(CpuId, u16)> = None;
        for cpu in self.node_cpus(node) {
            if !allowed(allowed_mask, *cpu) {
                continue;
            }
            let Some(load) = loads.iter().find(|load| load.cpu == *cpu) else {
                continue;
            };
            let better = match best {
                None => true,
                Some((best_cpu, best_load)) => {
                    load.runnable < best_load || (load.runnable == best_load && *cpu < best_cpu)
                }
            };
            if better {
                best = Some((*cpu, load.runnable));
            }
        }
        best.map(|(cpu, _)| cpu)
    }

    /// Picks a target CPU for a task whose preferred node is `home_node`.
    ///
    /// Falls back to any other node when the home node has no eligible CPU.
    pub fn place(
        &self,
        home_node: u16,
        allowed_mask: u64,
        loads: &[CpuLoad],
    ) -> Result<CpuId, PlacementError> {
        if self.cpus.is_empty() {
            return Err(PlacementError::Empty);
        }
        if let Some(cpu) = self.least_loaded_in_node(home_node, allowed_mask, loads) {
            return Ok(cpu);
        }
        let mut best = self.least_loaded_in_node(home_node, allowed_mask, loads);
        for node in self.by_node.keys().copied() {
            if node == home_node {
                continue;
            }
            if let Some(cpu) = self.least_loaded_in_node(node, allowed_mask, loads) {
                best = Some(match best {
                    None => cpu,
                    Some(current) => {
                        let current_load = loads
                            .iter()
                            .find(|load| load.cpu == current)
                            .map(|load| load.runnable)
                            .unwrap_or(u16::MAX);
                        let candidate_load = loads
                            .iter()
                            .find(|load| load.cpu == cpu)
                            .map(|load| load.runnable)
                            .unwrap_or(u16::MAX);
                        if candidate_load < current_load {
                            cpu
                        } else {
                            current
                        }
                    }
                });
            }
        }
        best.ok_or(PlacementError::NoCpuInNode)
    }

    /// Chooses a donor CPU for work stealing.
    ///
    /// Only CPUs in the same node as `requester` are considered first (a
    /// cross-node steal requires a fallback search). The donor must have at
    /// least one stealable task; the one with the most stealable work wins,
    /// ties preferring the lowest CPU id.
    pub fn steal_donor(
        &self,
        requester: CpuId,
        allowed_mask: u64,
        loads: &[CpuLoad],
    ) -> Option<CpuId> {
        let home = self.node_of(requester)?;
        let pick = |cpus: &[CpuId]| -> Option<CpuId> {
            let mut best: Option<(CpuId, u16)> = None;
            for cpu in cpus.iter().copied() {
                if cpu == requester || !allowed(allowed_mask, cpu) {
                    continue;
                }
                let Some(load) = loads.iter().find(|load| load.cpu == cpu) else {
                    continue;
                };
                if load.stealable == 0 {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some((best_cpu, best_steal)) => {
                        load.stealable > best_steal
                            || (load.stealable == best_steal && cpu < best_cpu)
                    }
                };
                if better {
                    best = Some((cpu, load.stealable));
                }
            }
            best.map(|(cpu, _)| cpu)
        };

        if let Some(cpu) = pick(self.node_cpus(home)) {
            return Some(cpu);
        }
        let all: Vec<CpuId> = self.cpus.iter().map(|desc| desc.id).collect();
        pick(&all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_topology() -> Topology {
        // Node 0: CPUs 0,1 (core 0) and 2,3 (core 1).
        // Node 1: CPUs 4,5 (core 2).
        Topology::new(&[
            CpuDescriptor::new(0, 0, 0),
            CpuDescriptor::new(1, 0, 0),
            CpuDescriptor::new(2, 0, 1),
            CpuDescriptor::new(3, 0, 1),
            CpuDescriptor::new(4, 1, 2),
            CpuDescriptor::new(5, 1, 2),
        ])
        .unwrap()
    }

    fn loads(runnable: &[u16], stealable: &[u16]) -> Vec<CpuLoad> {
        runnable
            .iter()
            .zip(stealable)
            .enumerate()
            .map(|(cpu, (r, s))| CpuLoad {
                cpu: cpu as CpuId,
                runnable: *r,
                stealable: *s,
            })
            .collect()
    }

    #[test]
    fn topology_indexes_nodes_and_smt_siblings() {
        let topo = sample_topology();
        assert_eq!(topo.cpus().len(), 6);
        assert_eq!(topo.node_count(), 2);
        assert_eq!(topo.node_of(3), Some(0));
        assert_eq!(topo.node_of(99), None);
        assert_eq!(topo.node_cpus(0), &[0, 1, 2, 3]);
        assert_eq!(topo.node_cpus(1), &[4, 5]);
        assert_eq!(topo.smt_siblings(0), alloc::vec![1]);
        assert_eq!(topo.smt_siblings(2), alloc::vec![3]);
        assert_eq!(topo.smt_siblings(99), Vec::<CpuId>::new());
        assert_eq!(
            Topology::new(&[CpuDescriptor::new(0, 0, 0), CpuDescriptor::new(0, 1, 1)]),
            Err(TopologyError::DuplicateCpu)
        );
    }

    #[test]
    fn placement_prefers_home_node_and_least_loaded_cpu() {
        let topo = sample_topology();
        let l = loads(&[4, 1, 2, 0, 9, 8], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(topo.place(0, 0b111111, &l), Ok(3));
        assert_eq!(topo.place(1, 0b111111, &l), Ok(5));
        // Mask excludes the home node: falls back to the least loaded of node 1.
        assert_eq!(topo.place(0, 0b110000, &l), Ok(5));
        assert_eq!(topo.place(0, 0b000001, &l), Ok(0));
        assert_eq!(topo.place(0, 1 << 6, &l), Err(PlacementError::NoCpuInNode));
        let empty = Topology::default();
        assert_eq!(empty.place(0, 0b111111, &[]), Err(PlacementError::Empty));
    }

    #[test]
    fn steal_donor_stays_in_node_and_requires_stealable_work() {
        let topo = sample_topology();
        // CPU 0 requester: node 0 siblings 1,2,3; CPU 3 has 0 stealable.
        let l = loads(&[1, 2, 5, 0, 9, 9], &[0, 2, 5, 0, 7, 1]);
        assert_eq!(topo.steal_donor(0, 0b111111, &l), Some(2));
        // Mask excludes CPU 2: next best is CPU 1.
        assert_eq!(topo.steal_donor(0, 0b111011, &l), Some(1));
        // Nothing stealable in node 0: fallback to other nodes.
        let l2 = loads(&[1, 0, 0, 0, 7, 3], &[0, 0, 0, 0, 7, 3]);
        assert_eq!(topo.steal_donor(0, 0b111111, &l2), Some(4));
        // Requester not in topology.
        assert_eq!(topo.steal_donor(99, 0b111111, &l), None);
        // Everything excluded.
        assert_eq!(topo.steal_donor(0, 0, &l), None);
        // All siblings forbidden: fallback also excludes them.
        let all_restricted = loads(&[0; 6], &[0; 6]);
        assert_eq!(topo.steal_donor(0, 0b111111, &all_restricted), None);
    }
}
