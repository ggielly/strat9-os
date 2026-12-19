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

// riscv64 stub of the x86_64 crate surface used by not-yet-gated code.
// The paging surface is real (Sv39, backed by arch/riscv64/paging.rs);
// remaining items trap at runtime or are no-ops so the riscv build can
// typecheck while call-sites are migrated (jalons R2-R5).

// Compatibility paths retained by shared legacy call sites. These point to
// the RISC-V facade implementations and keep x86-only code out of the build.
pub use crate::arch::facade_riscv::{gdt, idt, msi, pci};
pub use crate::arch::riscv64::{boot_timestamp, cpuid, serial, speaker};
pub use crate::arch::riscv64::{cli, hlt, init_cpu_extensions, interrupts_enabled, rdtsc, restore_flags, save_flags_and_cli, sti};

pub mod registers {
    pub mod control {
        pub struct Cr3;
        pub struct Cr4;
        #[derive(Clone, Copy)]
        pub struct Cr3Flags;
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct Cr4Flags(pub u64);
        impl Cr4Flags {
            pub const PCID: Cr4Flags = Cr4Flags(1 << 17);
            pub fn contains(self, _o: Cr4Flags) -> bool { false }
            pub fn read() -> Cr4Flags { Cr4Flags(0) }
        }
        impl Cr3 {
            pub fn read() -> (crate::arch::xshim::PhysFrame<crate::arch::xshim::Size4KiB>, Cr3Flags) {
                panic!("Cr3::read on riscv64")
            }
            pub fn write(_frame: crate::arch::xshim::PhysFrame<crate::arch::xshim::Size4KiB>, _flags: Cr3Flags) {
                panic!("Cr3::write on riscv64")
            }
        }
        impl Cr4 {
            pub fn read() -> Cr4Flags { Cr4Flags(0) }
        }
        impl Cr3Flags {
            pub const fn empty() -> Cr3Flags { Cr3Flags }
        }
    }
}
pub mod instructions {
    pub mod port {
        // Sealed value trait: which widths a port can transfer.
        pub trait PortValue: Copy {
            fn zero() -> Self;
            fn max() -> Self;
        }
        impl PortValue for u8 { fn zero() -> Self { 0xFF } fn max() -> Self { 0xFF } }
        impl PortValue for u16 { fn zero() -> Self { 0xFFFF } fn max() -> Self { 0xFFFF } }
        impl PortValue for u32 { fn zero() -> Self { 0xFFFF_FFFF } fn max() -> Self { 0xFFFF_FFFF } }

        pub struct Port<T>(core::marker::PhantomData<T>);
        impl<T: PortValue> Port<T> {
            pub fn new(_addr: u16) -> Self { panic!("port I/O on riscv64") }
            pub fn read(&mut self) -> T { panic!("port in on riscv64") }
            pub fn write(&mut self, _v: T) {}
        }
    }
    pub use crate::arch::riscv64::hlt;
}
pub mod structures {
    pub mod paging {
        pub use crate::arch::xshim::{PageTableFlags, PhysFrame, Size2MiB, Size4KiB};
        pub use crate::arch::xshim::{PhysAddr, VirtAddr};
        #[derive(Clone, Copy)]
        pub struct Page<S: PageSize> {
            start: VirtAddr,
            _size: core::marker::PhantomData<S>,
        }

        pub trait PageSize {
            const SIZE: u64;
            /// Build the matching `PhysFrame<Self>` at `addr`.
            fn phys_frame(addr: PhysAddr) -> PhysFrame<Self>
            where
                Self: Sized;
        }
        impl PageSize for Size4KiB {
            const SIZE: u64 = 4096;
            fn phys_frame(addr: PhysAddr) -> PhysFrame<Self> {
                PhysFrame::<Size4KiB>::containing_address(addr)
            }
        }
        impl PageSize for Size2MiB {
            const SIZE: u64 = 2 * 1024 * 1024;
            fn phys_frame(addr: PhysAddr) -> PhysFrame<Self> {
                PhysFrame::<Size2MiB>::containing_address(addr)
            }
        }

        impl<S: PageSize> Page<S> {
            pub fn containing_address(a: VirtAddr) -> Self {
                Self { start: VirtAddr::new(a.as_u64() & !(S::SIZE - 1)), _size: core::marker::PhantomData }
            }
            pub fn start_address(&self) -> VirtAddr {
                self.start
            }
            pub fn from_start_address(a: VirtAddr) -> Result<Self, ()> {
                if a.as_u64() % S::SIZE != 0 {
                    return Err(());
                }
                Ok(Self { start: a, _size: core::marker::PhantomData })
            }
        }

        /// Raw Sv39 PTE (V R W X U G A D RSW PPN[2:0]).
        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct PageTableEntry(pub u64);
        impl PageTableEntry {
            pub fn is_unused(&self) -> bool { self.0 == 0 }
        }

        pub struct PageTable {
            entries: [PageTableEntry; 512],
        }

        impl PageTable {
            pub const fn new() -> Self {
                // SAFETY of zeroed PTEs: all-zero means "not present".
                Self { entries: [PageTableEntry(0); 512] }
            }
            pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, PageTableEntry> {
                self.entries.iter_mut()
            }
            pub fn iter(&self) -> core::slice::Iter<'_, PageTableEntry> {
                self.entries.iter()
            }
        }

        impl Default for PageTable {
            fn default() -> Self { Self::new() }
        }

        impl core::ops::Index<usize> for PageTable {
            type Output = PageTableEntry;
            fn index(&self, i: usize) -> &PageTableEntry {
                &self.entries[i]
            }
        }
        impl core::ops::IndexMut<usize> for PageTable {
            fn index_mut(&mut self, i: usize) -> &mut PageTableEntry {
                &mut self.entries[i]
            }
        }
        pub trait Mapper<S> {}
        pub trait Translate {
            fn translate(&self, _a: VirtAddr) -> Option<(PhysAddr, PageTableFlags)> { None }
        }
        /// Sv39 page-table mapper over one Sv39 root.
        pub struct OffsetPageTable<'a> {
            l4: &'a mut PageTable,
            _phys_offset: u64,
            _marker: core::marker::PhantomData<&'a ()>,
        }

        impl<'a> OffsetPageTable<'a> {
            /// SAFETY: `l4` must point at a valid Sv39 root table.
            pub unsafe fn new(l4: &'a mut PageTable, phys_offset: crate::arch::xshim::VirtAddr) -> Self {
                Self { l4, _phys_offset: phys_offset.as_u64(), _marker: core::marker::PhantomData }
            }
        }

        pub struct MapperFlush<S>(core::marker::PhantomData<S>);
        impl<S> MapperFlush<S> {
            /// The Sv39 mapper already issues `sfence.vma` on every change,
            /// so the flush token is a no-op.
            pub fn flush(self) {}
            pub fn ignore(self) {}
        }

        impl<'a> OffsetPageTable<'a> {
            /// Physical address of the Sv39 root this mapper was built from.
            ///
            /// On riscv64 the HHDM is the identity map, but going through
            /// `virt_to_phys` keeps this correct for any future offset.
            fn root_phys(&self) -> u64 {
                crate::memory::virt_to_phys(self.l4 as *const PageTable as u64)
            }

            /// Walk the Sv39 tables rooted at this mapper's root.
            pub fn translate(
                &self,
                vaddr: crate::arch::xshim::VirtAddr,
            ) -> Option<crate::arch::xshim::TranslateResult> {
                let va = vaddr.as_u64();
                let (pa, pte) =
                    crate::arch::riscv64::paging::translate_pte_in_root(self.root_phys(), va)?;
                let frame = crate::arch::xshim::PhysFrame::<Size4KiB>::containing_address(
                    crate::arch::xshim::PhysAddr::new(pa),
                );
                Some(crate::arch::xshim::TranslateResult::Mapped {
                    frame,
                    offset: pa - frame.start_address().as_u64(),
                    flags: crate::arch::riscv64::paging::shim_flags_from_pte(pte),
                })
            }

            pub fn translate_addr(
                &self,
                vaddr: crate::arch::xshim::VirtAddr,
            ) -> Option<crate::arch::xshim::PhysAddr> {
                let va = vaddr.as_u64();
                crate::arch::riscv64::paging::translate_in_root(self.root_phys(), va)
                    .map(crate::arch::xshim::PhysAddr::new)
            }
        }
        pub mod mapper {
            pub type TranslateResult = crate::arch::xshim::TranslateResult;
            #[derive(Debug, Clone, Copy)]
            pub enum MapToError<S> {
                FrameAllocationFailed,
                ParentEntryHugePage,
                PageAlreadyMapped(crate::arch::xshim::PhysAddr),
                _Phantom(core::marker::PhantomData<S>),
            }
                        pub trait Translate2 {
                fn translate(&self, _a: crate::arch::xshim::VirtAddr) -> Option<crate::arch::xshim::PhysAddr> { None }
            }
        }
        pub trait FrameAllocator<S> {
            fn allocate_frame(&mut self) -> Option<crate::arch::xshim::PhysFrame<S>>;
        }

        // ---- PageTableEntry accessors (Sv39 PTE layout) ----
        impl PageTableEntry {
            pub const fn new() -> Self { PageTableEntry(0) }
            pub fn set_unused(&mut self) { self.0 = 0; }
            pub fn set_frame(&mut self, f: crate::arch::xshim::PhysFrame<Size4KiB>, flags: crate::arch::xshim::PageTableFlags) {
                self.0 = ((f.start_address().as_u64() >> 12) << 10)
                    | crate::arch::riscv64::paging::leaf_flags_from_shim(flags);
            }
            /// Interpret the Sv39 PTE as architecture-neutral shim flags.
            ///
            /// `HUGE_PAGE` is reported for every leaf: Sv39 has no PS bit,
            /// so a leaf is any PTE with R/W/X set. Teardown code uses it to
            /// stop recursing (never treat a leaf's PPN as a table).
            pub fn flags(&self) -> crate::arch::xshim::PageTableFlags {
                crate::arch::riscv64::paging::shim_flags_from_pte(self.0)
            }
            /// Physical address encoded in PPN[2:0].
            pub fn frame(&self) -> crate::arch::xshim::PhysFrame<Size4KiB> {
                crate::arch::xshim::PhysFrame::<Size4KiB>::containing_address(
                    crate::arch::xshim::PhysAddr::new((self.0 >> 10) << 12),
                )
            }
        }
        impl Default for PageTableEntry {
            fn default() -> Self { Self::new() }
        }

        /// The Mapper surface shared code expects, backed by the Sv39 mapper in
        /// `arch/riscv64/paging.rs` (per-root page tables).
        impl<'a> OffsetPageTable<'a> {
            pub unsafe fn map_to<S: PageSize>(
                &mut self,
                page: Page<S>,
                frame: crate::arch::xshim::PhysFrame<S>,
                flags: crate::arch::xshim::PageTableFlags,
                _alloc: &mut dyn FrameAllocator<Size4KiB>,
            ) -> Result<MapperFlush<S>, mapper::MapToError<S>> {
                use crate::arch::riscv64::paging::{map_2mib_in, map_4k_in, MapError};
                let root = self.root_phys();
                let virt = page.start_address().as_u64();
                let phys = frame.start_address().as_u64();
                let pte_flags = crate::arch::riscv64::paging::leaf_flags_from_shim(flags);
                let result = match S::SIZE {
                    4096 => map_4k_in(root, virt, phys, pte_flags),
                    2_097_152 => map_2mib_in(root, virt, phys, pte_flags),
                    _ => Err(MapError::Unaligned),
                };
                match result {
                    Ok(()) => Ok(MapperFlush(core::marker::PhantomData)),
                    Err(MapError::AlreadyMapped) => Err(mapper::MapToError::PageAlreadyMapped(
                        crate::arch::xshim::PhysAddr::new(phys),
                    )),
                    Err(_) => Err(mapper::MapToError::FrameAllocationFailed),
                }
            }
            pub unsafe fn update_flags<S: PageSize>(
                &mut self,
                page: Page<S>,
                flags: crate::arch::xshim::PageTableFlags,
            ) -> Result<MapperFlush<S>, mapper::MapToError<S>> {
                let pte_flags = crate::arch::riscv64::paging::leaf_flags_from_shim(flags);
                crate::arch::riscv64::paging::set_flags_in_root(
                    self.root_phys(),
                    page.start_address().as_u64(),
                    S::SIZE,
                    pte_flags,
                )
                .map(|()| MapperFlush(core::marker::PhantomData))
                .map_err(|_| mapper::MapToError::FrameAllocationFailed)
            }
            pub fn unmap<S: PageSize>(
                &mut self,
                page: Page<S>,
            ) -> Result<(crate::arch::xshim::PhysFrame<S>, MapperFlush<S>), ()> {
                let pa = crate::arch::riscv64::paging::unmap_in(
                    self.root_phys(),
                    page.start_address().as_u64(),
                    S::SIZE,
                )
                .map_err(|_| ())?;
                Ok((
                    S::phys_frame(crate::arch::xshim::PhysAddr::new(pa)),
                    MapperFlush(core::marker::PhantomData),
                ))
            }
        }
        pub trait Translate3 {
            fn translate(&self, _a: crate::arch::xshim::VirtAddr) -> Option<crate::arch::xshim::TranslateResult>;
            fn translate_addr(&self, a: crate::arch::xshim::VirtAddr) -> Option<crate::arch::xshim::PhysAddr> {
                self.translate(a).map(|r| match r {
                    crate::arch::xshim::TranslateResult::Mapped { frame, .. } => frame.start_address(),
                    _ => crate::arch::xshim::PhysAddr::null(),
                })
            }
        }
    }
    pub mod tss {
        pub struct TaskStateSegment;
    }
}
pub use structures::paging::{PhysAddr, VirtAddr};
pub mod mapper {
    pub type TranslateResult = crate::arch::xshim::TranslateResult;
}
pub trait FrameAllocator<S> {
    fn allocate_frame(&mut self) -> Option<crate::arch::xshim::PhysFrame<S>>;
}
