# x86 supervisor core

Both metal and KVM enter this crate through the native adapter in
`//arch-x86`. The only library dependency of `//arch-x86/core` is
`//arch-abi`. The crate forbids unsafe Rust.

The adapter obtains the CPU-local state, selects the active table layout and
decodes Ring 1 request buffers. `dispatch::dispatch` receives these as borrows.
A nested Ring 0 interrupt goes through `dispatch::handle_ring0` with only
`InterruptHardware`, so it cannot borrow the interrupted supervisor's state.

The recursive window is sparse. `PageHardware` extends `LiveEntries` so
each load or exchange resolves one slot through the current parent tables.
The caller must establish that the slot is reachable and invalidate stale
translations when changing mappings. The native adapter uses atomic words
of the selected width. No Rust slice spans the window.

`Entry32` and `Entry64` are plain values. Detached boot tables and saved
roots can still use arrays. The Lean contract in `X86/LiveEntries.lean`
defines slot access in terms of the CPU walk and unified physical memory.

## Checks

From the workspace root, run the host tests and exercise the native adapter
under KVM.

```sh
bazelisk test //arch-x86/core:core_test //arch-x86:entry_frame_test
bazelisk test --config=host //arch-interp:arch-interp-kvm-test
```

To extract the entire core to LLBC with Charon, use the repository's ABI
helper and the production crate root. This checks extraction separately from
Aeneas translation and proof checking.

```sh
out=$(mktemp -d)
bash tools/aeneas_extract.sh rlib arch-abi/src/lib.rs "$out/libarch_abi.rlib"
charon rustc --preset=aeneas --dest-file "$out/arch_x86_core.llbc" \
  -- --crate-type=lib --crate-name=arch_x86_core --edition=2024 \
  --extern arch_abi="$out/libarch_abi.rlib" arch-x86/core/src/lib.rs
```
