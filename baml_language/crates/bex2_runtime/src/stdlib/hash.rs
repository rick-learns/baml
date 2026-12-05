//! Native BEP-092 C-ABI implementation for `baml.hash.DefaultHasher`.
//!
//! 100% Tokio-free: wraps `std::collections::hash_map::DefaultHasher` inside a
//! `Mutex` stored in a `RustInstanceObject` (`baml.hash.DefaultHasher`).

use std::{
    collections::hash_map::DefaultHasher,
    hash::Hasher as _,
    sync::{Mutex, PoisonError},
};

use bex2_abi::OSWorker;
use bex2_heap_types::Value;

use super::{alloc_baml_rust_class, arg, read_baml_rust_class, throw_baml_panic, write_out};
use crate::ops::read_bytes_slice;

/// Allocates a fresh `baml.hash.DefaultHasher` with deterministic initial state.
pub(crate) fn new_default_hasher(w: &mut OSWorker) -> Value {
    alloc_baml_rust_class(w, "hash.DefaultHasher", Mutex::new(DefaultHasher::new()))
}

/// If `val` is a `baml.hash.DefaultHasher`, writes `bytes` directly into its
/// inner `DefaultHasher` and returns `true`; returns `false` for other hashers.
pub(crate) unsafe fn try_write_default_hasher(val: Value, bytes: &[u8]) -> bool {
    let Some(hasher) = (unsafe { read_baml_rust_class::<Mutex<DefaultHasher>>(val) }) else {
        return false;
    };
    hasher
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .write(bytes);
    true
}

/// Reads the current 64-bit hash from a `baml.hash.DefaultHasher` without
/// resetting its state.
pub(crate) unsafe fn finish_default_hasher(val: Value) -> Option<u64> {
    let hasher = unsafe { read_baml_rust_class::<Mutex<DefaultHasher>>(val) }?;
    Some(
        hasher
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finish(),
    )
}

/// `baml.hash.DefaultHasher.new() -> DefaultHasher throws never` (SYNC)
#[unsafe(export_name = "__baml_rust_M_4_baml_1_4_hash_13_DefaultHasher_3_new")]
pub unsafe extern "C" fn baml_hash_default_hasher_new(
    worker: *mut OSWorker,
    _argv: *const Value,
    out: *mut Value,
) {
    let w = unsafe { &mut *worker };
    let inst = new_default_hasher(w);
    unsafe { write_out(out, inst) };
}

/// `baml.hash.DefaultHasher._write(self, bytes: uint8array) -> void throws never` (SYNC)
#[unsafe(export_name = "__baml_rust_M_4_baml_1_4_hash_13_DefaultHasher_7__uwrite")]
pub unsafe extern "C" fn baml_hash_default_hasher_write(
    worker: *mut OSWorker,
    argv: *const Value,
    out: *mut Value,
) {
    let w = unsafe { &mut *worker };
    let self_val = unsafe { arg(argv, 0) };
    let bytes = unsafe { read_bytes_slice(arg(argv, 1)) }.unwrap_or(&[]);
    if !unsafe { try_write_default_hasher(self_val, bytes) } {
        throw_baml_panic(w, "hash.DefaultHasher._write: invalid hasher handle");
    }
    unsafe { write_out(out, Value::NULL) };
}

/// `baml.hash.DefaultHasher._finish(self) -> int throws never` (SYNC)
#[unsafe(export_name = "__baml_rust_M_4_baml_1_4_hash_13_DefaultHasher_8__ufinish")]
pub unsafe extern "C" fn baml_hash_default_hasher_finish(
    worker: *mut OSWorker,
    argv: *const Value,
    out: *mut Value,
) {
    let w = unsafe { &mut *worker };
    let self_val = unsafe { arg(argv, 0) };
    let Some(hash) = (unsafe { finish_default_hasher(self_val) }) else {
        throw_baml_panic(w, "hash.DefaultHasher._finish: invalid hasher handle");
        unsafe { write_out(out, Value::NULL) };
        return;
    };
    unsafe { write_out(out, Value::int(hash.cast_signed())) };
}
