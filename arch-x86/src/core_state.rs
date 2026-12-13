//! Pure per-CPU architectural state (`CoreState`).
//!
//! Exclusively borrowed as `&mut CoreState` once at the Ring-0 entry boundary
//! (`isr_handler`) and passed down explicitly. Zero `unsafe`, zero raw pointers,
//! zero TLS statics (the `#[thread_local]` cell lives in `glue`).

use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use arch_abi::Regs;

use crate::glue::paging::{Entry, Entry32, Entry64, TypedPaging};
use crate::glue::x86::FxState;
use crate::paging::CpuPaging;

pub(crate) struct CoreState {
    pub(crate) paging: CpuPaging,
    pub(crate) ring1_regs: Regs,
    pub(crate) user_pf_handler: Option<(u32, u32, u32, u32, u32, u32)>,
    pub(crate) apic_id: Option<u32>,
    pub(crate) clean_fx: FxState,
}

impl CoreState {
    pub(crate) const fn new() -> Self {
        Self {
            paging: CpuPaging::new(),
            ring1_regs: Regs::empty(),
            user_pf_handler: None,
            apic_id: None,
            clean_fx: FxState::zeroed(),
        }
    }

    #[inline]
    pub(crate) fn as_typed_mut(&mut self) -> CoreMut<'_> {
        if self.paging.is_pae() {
            CoreMut::E64(unsafe { &mut *(self as *mut CoreState as *mut Core<Entry64>) })
        } else {
            CoreMut::E32(unsafe { &mut *(self as *mut CoreState as *mut Core<Entry32>) })
        }
    }
}

/// Mode-typed view of [`CoreState`], cast once at the Ring-0 entry boundary.
#[repr(transparent)]
pub(crate) struct Core<E>(pub(crate) CoreState, PhantomData<E>);

pub(crate) enum CoreMut<'a> {
    E32(&'a mut Core<Entry32>),
    E64(&'a mut Core<Entry64>),
}

impl<E> Deref for Core<E> {
    type Target = CoreState;
    #[inline] fn deref(&self) -> &CoreState { &self.0 }
}
impl<E> DerefMut for Core<E> {
    #[inline] fn deref_mut(&mut self) -> &mut CoreState { &mut self.0 }
}

impl<E: Entry> Core<E> {
    #[inline]
    pub(crate) fn paging_mut(&mut self) -> &mut TypedPaging<E> {
        unsafe { TypedPaging::from_mut(&mut self.0.paging) }
    }
}
