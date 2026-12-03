//! Shared storage ownership for the VGA model and scanout.
use alloc::sync::Arc;
use core::sync::atomic::AtomicU8;
pub use planar::{Byte, Bytes, Word, Dword, Registers};

enum Backing {
    Owned(Arc<Registers>),
    Shared(&'static Registers),
    Mapped(Arc<dyn AsRef<[AtomicU8]> + Send + Sync>),
}

/// Cloning a saved process creates an independent device. Scanout explicitly
/// shares the original register file with `share`, retaining its lifetime.
pub struct RegisterFile(Backing);
impl Default for RegisterFile {
    fn default() -> Self { Self::allocate(None) }
}
impl Clone for RegisterFile {
    fn clone(&self) -> Self { Self::allocate(Some(self)) }
}
impl RegisterFile {
    pub fn from_static(regs: &'static Registers) -> Self { Self(Backing::Shared(regs)) }
    pub fn from_mapped(backing: Arc<dyn AsRef<[AtomicU8]> + Send + Sync>) -> Self {
        let _ = Registers::from_page(backing.as_ref().as_ref());
        Self(Backing::Mapped(backing))
    }
    pub fn is_shared(&self) -> bool { matches!(self.0, Backing::Shared(_) | Backing::Mapped(_)) }

    fn allocate(source: Option<&Registers>) -> Self {
        let mut allocation = Arc::<Registers>::new_uninit();
        let p = Arc::get_mut(&mut allocation).unwrap().as_mut_ptr();
        // Initialize the final allocation in place: cloning a DOS device must
        // not put a second 768-byte DAC image on the kernel's fork/exec stack.
        unsafe {
            macro_rules! byte {
                ($field:ident, $default:expr) => {
                    core::ptr::addr_of_mut!((*p).$field).write(Byte::new(
                        source.map_or($default, |s| s.$field.get())));
                };
            }
            macro_rules! bytes {
                ($field:ident, $n:expr, $default:expr) => {
                    let dst = core::ptr::addr_of_mut!((*p).$field).cast::<AtomicU8>();
                    for i in 0..$n {
                        dst.add(i).write(AtomicU8::new(source.map_or_else(
                            || ($default)(i), |s| s.$field.get(i))));
                    }
                };
            }
            core::ptr::addr_of_mut!((*p).profile).write(planar::Profile::new());
            core::ptr::addr_of_mut!((*p).trap_mode_bits).write(Dword::new(0));
            byte!(enabled, 1); byte!(profile_enabled, 0);
            byte!(seq_index, 0); byte!(gc_index, 0);
            byte!(crtc_index, 0); byte!(ac_index, 0x20); byte!(ac_pending_data, 0);
            byte!(dac_index, 0); byte!(dac_state, 0);
            byte!(dac_read_index, 0); byte!(dac_rsub, 0); byte!(dac_wsub, 0);
            byte!(latches_valid, 1);
            bytes!(latches, 4, |_| 0);
            byte!(misc_output, 0); byte!(feature_ctl, 0);
            byte!(cga_mode_ctl, 0); byte!(cga_color_select, 0); byte!(dac_mask, 255);
            bytes!(seq, 5, |_| 0); bytes!(crtc, 25, |_| 0);
            bytes!(gc, 9, |i| if i == 8 { 255 } else { 0 });
            bytes!(ac, 21, |i| if i == 16 { 8 } else { 0 });
            bytes!(dac, 768, |_| 0);
            if source.is_none() {
                // Exclusive, not yet published: non-atomic initialization is
                // valid here. AtomicU8 has the size and alignment of u8.
                let palette = &mut *core::ptr::addr_of_mut!((*p).dac).cast::<[u8; 768]>();
                crate::fill_fallback_palette(palette);
            }
            let svga = core::ptr::addr_of_mut!((*p).svga);
            core::ptr::addr_of_mut!((*svga).active).write(Byte::new(source.map_or(0, |s| s.svga.active.get())));
            core::ptr::addr_of_mut!((*svga).bpp).write(Byte::new(source.map_or(0, |s| s.svga.bpp.get())));
            core::ptr::addr_of_mut!((*svga).dac_bits).write(Byte::new(source.map_or(6, |s| s.svga.dac_bits.get())));
            core::ptr::addr_of_mut!((*svga).linear_mode).write(Byte::new(source.map_or(0, |s| s.svga.linear_mode.get())));
            core::ptr::addr_of_mut!((*svga).mode_number).write(Word::new(source.map_or(0, |s| s.svga.mode_number.get())));
            core::ptr::addr_of_mut!((*svga).width).write(Word::new(source.map_or(0, |s| s.svga.width.get())));
            core::ptr::addr_of_mut!((*svga).height).write(Word::new(source.map_or(0, |s| s.svga.height.get())));
            core::ptr::addr_of_mut!((*svga).logical_pitch).write(Word::new(source.map_or(0, |s| s.svga.logical_pitch.get())));
            core::ptr::addr_of_mut!((*svga).bank).write(Word::new(source.map_or(0, |s| s.svga.bank.get())));
            core::ptr::addr_of_mut!((*svga).display_start_x).write(Word::new(source.map_or(0, |s| s.svga.display_start_x.get())));
            core::ptr::addr_of_mut!((*svga).display_start_y).write(Word::new(source.map_or(0, |s| s.svga.display_start_y.get())));
            core::ptr::addr_of_mut!((*svga).framebuffer_bytes).write(Dword::new(source.map_or(0, |s| s.svga.framebuffer_bytes.get())));
            let sp = core::ptr::addr_of_mut!((*svga).palette).cast::<AtomicU8>();
            for i in 0..768 {
                sp.add(i).write(AtomicU8::new(source.map_or(0, |s| s.svga.palette.get(i))));
            }
            Self(Backing::Owned(allocation.assume_init()))
        }
    }
    pub fn share(&self) -> Self {
        match &self.0 {
            Backing::Owned(arc) => Self(Backing::Owned(arc.clone())),
            Backing::Shared(regs) => Self(Backing::Shared(regs)),
            Backing::Mapped(arc) => Self(Backing::Mapped(arc.clone())),
        }
    }
    pub fn same_device(&self, other: &Self) -> bool {
        core::ptr::eq(&**self as *const Registers, &**other as *const Registers)
    }
}
impl core::ops::Deref for RegisterFile {
    type Target = Registers;
    fn deref(&self) -> &Registers {
        match &self.0 {
            Backing::Owned(arc) => arc,
            Backing::Shared(regs) => regs,
            Backing::Mapped(arc) => Registers::from_page(arc.as_ref().as_ref()),
        }
    }
}
