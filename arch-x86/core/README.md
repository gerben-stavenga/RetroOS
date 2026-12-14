# x86 supervisor core

Both metal and KVM enter this crate through the native adapter in
`//arch-x86`. The only library dependency of `//arch-x86/core` is
`//arch-abi`. The crate forbids unsafe Rust.

The adapter obtains the CPU-local state, selects the active table layout and
decodes Ring 1 request buffers. `dispatch::dispatch` receives these as borrows.
A nested Ring 0 interrupt goes through `dispatch::handle_ring0` with only
`InterruptHardware`, so it cannot borrow the interrupted supervisor's state.

Live PAE slots implement `paging::Entry` in the native adapter to preserve
atomic loads and swaps on a 32-bit CPU. The core's `Entry64` represents
detached values. Keep raw memory access, TLS, assembly and boot storage in
the adapter.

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
