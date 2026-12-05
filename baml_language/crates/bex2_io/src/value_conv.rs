//! Heap value extraction and BAML value allocation helpers for `bex2_io`.
//!
//! All `extract_*` helpers copy/clone inputs into owned Rust types (`String`,
//! `Arc<[u8]>`, `Arc<Handle>`) synchronously inside `baml_io_*_start` so ZERO
//! garbage-collected pointers ever live inside a boxed `Future`.

use std::{ffi::c_void, ptr::NonNull, sync::Arc};

use bex2_abi::{
    OSWorker, array_storage_data_ptr, fnv1a_32, instance_slots_ptr, map_entries_hashes_ptr_raw,
    map_entries_records_ptr, map_index_slots_ptr, rust_instance_to_value, value_as_raw_ptr,
    value_layout,
};
use bex2_heap::{read_string_bytes, read_string_str};
use bex2_heap_types::{
    ArrayObject, BytesObject, ClassObject, InstanceObject, MapObject, ObjectLayout,
    RustInstanceData, ThinPtr, Value,
};
use bex2_scheduler::snapshot_array_len_and_storage;

/// Extracts an owned `String` from any BAML string value (`SmolString`,
/// `String`, or `StringSlice`).
pub fn extract_string(val: Value) -> Option<String> {
    unsafe { read_string_str(val) }.map(str::to_string)
}

/// Extracts an owned `Arc<[u8]>` from a [`BytesObject`] (`uint8array`) or string value.
pub fn extract_bytes_arc(val: Value) -> Option<Arc<[u8]>> {
    match unsafe { value_layout(val) }? {
        ObjectLayout::Bytes => {
            let b = value_as_raw_ptr(val).cast::<BytesObject>();
            let slice = unsafe { (*b).text.as_deref().unwrap_or(&[]) };
            Some(Arc::from(slice))
        }
        ObjectLayout::SmolString | ObjectLayout::String | ObjectLayout::StringSlice => {
            let bytes = unsafe { read_string_bytes(val)? };
            Some(Arc::from(bytes))
        }
        _ => None,
    }
}

/// Extracts a `Vec<String>` from a BAML `string[]` [`ArrayObject`].
pub fn extract_string_array(val: Value) -> Vec<String> {
    let mut out = Vec::new();
    if unsafe { value_layout(val) } != Some(ObjectLayout::Array) {
        return out;
    }
    let arr = value_as_raw_ptr(val).cast::<ArrayObject>();
    let (len, storage) = unsafe { snapshot_array_len_and_storage(arr) };
    if len == 0 {
        return out;
    }
    let data = unsafe { array_storage_data_ptr(storage.addr().as_ptr().cast::<u8>()) };
    out.reserve(len);
    for i in 0..len {
        let elem = unsafe { (*data.add(i)).get_relaxed() };
        if let Some(s) = extract_string(elem) {
            out.push(s);
        }
    }
    out
}

/// Extracts `(key, value)` string pairs from a BAML `map<string, string>`.
pub fn extract_string_map(val: Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if unsafe { value_layout(val) } != Some(ObjectLayout::Map) {
        return out;
    }
    let map = value_as_raw_ptr(val).cast::<MapObject>();
    let used = unsafe { (*map).used } as usize;
    let entries_ptr = unsafe { (*map).entries };
    let cap = usize::try_from(unsafe { *entries_ptr.as_ref().capacity() }).unwrap_or(0);
    if used == 0 || cap == 0 {
        return out;
    }
    let bound = used.min(cap);
    let entries_raw = entries_ptr.addr().as_ptr().cast::<u8>();
    let records = unsafe { map_entries_records_ptr(entries_raw) };
    let hashes = unsafe { map_entries_hashes_ptr_raw(entries_raw, cap) };
    out.reserve(bound);
    for i in 0..bound {
        if unsafe { *hashes.add(i) } == 0 {
            continue;
        }
        let rec = unsafe { &*records.add(i) };
        let k = rec.key.get_relaxed();
        let v = rec.value.get_relaxed();
        if let (Some(ks), Some(vs)) = (extract_string(k), extract_string(v)) {
            out.push((ks, vs));
        }
    }
    out
}

/// Extracts `(key, Option<String>)` pairs from a BAML `map<string, string?>`.
pub fn extract_optional_string_map(val: Value) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    if unsafe { value_layout(val) } != Some(ObjectLayout::Map) {
        return out;
    }
    let map = value_as_raw_ptr(val).cast::<MapObject>();
    let used = unsafe { (*map).used } as usize;
    let entries_ptr = unsafe { (*map).entries };
    let cap = usize::try_from(unsafe { *entries_ptr.as_ref().capacity() }).unwrap_or(0);
    if used == 0 || cap == 0 {
        return out;
    }
    let bound = used.min(cap);
    let entries_raw = entries_ptr.addr().as_ptr().cast::<u8>();
    let records = unsafe { map_entries_records_ptr(entries_raw) };
    let hashes = unsafe { map_entries_hashes_ptr_raw(entries_raw, cap) };
    out.reserve(bound);
    for i in 0..bound {
        if unsafe { *hashes.add(i) } == 0 {
            continue;
        }
        let rec = unsafe { &*records.add(i) };
        let k = rec.key.get_relaxed();
        let v = rec.value.get_relaxed();
        if let Some(ks) = extract_string(k) {
            let opt_v = if v.is_null() { None } else { extract_string(v) };
            out.push((ks, opt_v));
        }
    }
    out
}

/// Reads slot `idx` from an [`InstanceObject`], returning `Value::NULL` if out of bounds.
#[inline]
pub fn read_instance_slot(val: Value, idx: usize) -> Value {
    if unsafe { value_layout(val) } != Some(ObjectLayout::Instance) {
        return Value::NULL;
    }
    let inst_raw = value_as_raw_ptr(val);
    let inst = unsafe {
        ThinPtr::<InstanceObject>::from_addr(NonNull::new_unchecked(inst_raw.cast())).as_ref()
    };
    let slot_count = usize::from(*inst.type_args()) + usize::from(*inst.fields());
    if idx >= slot_count {
        return Value::NULL;
    }
    let slots = unsafe { instance_slots_ptr(inst_raw) };
    unsafe { (*slots.add(idx)).get_relaxed() }
}

/// Allocates a UTF-8 BAML string (inline [`bex2_heap_types::SmolStringObject`]
/// for `<= 29` bytes, or off-heap [`bex2_heap_types::StringObject`] backed by `SharedStr`).
#[inline]
pub fn alloc_owned_string(worker: &mut OSWorker, text: &str) -> Value {
    worker.alloc_string_val(text)
}

/// Allocates a UTF-8 BAML string from raw UTF-8 bytes.
#[inline]
pub fn alloc_external_utf8(worker: &mut OSWorker, bytes: &[u8]) -> Value {
    let text = std::str::from_utf8(bytes).unwrap_or("");
    worker.alloc_string_val(text)
}

/// Drop hook for [`bex2_heap_types::RustInstanceObject`]s holding a boxed `Arc<T>`.
pub unsafe extern "C" fn drop_boxed_arc<T>(data: *mut c_void) {
    if !data.is_null() {
        unsafe { drop(Box::from_raw(data.cast::<Arc<T>>())) };
    }
}

/// Allocates a [`bex2_heap_types::RustInstanceObject`] of `cls` wrapping `(data, drop_fn)`.
pub unsafe fn alloc_handle_instance(
    worker: &mut OSWorker,
    cls: Option<ThinPtr<ClassObject>>,
    data: *mut c_void,
    drop_fn: unsafe extern "C" fn(*mut c_void),
) -> Value {
    let cls = cls.unwrap_or_else(|| worker.runtime().anonymous_rust_class());
    let payload = unsafe { RustInstanceData::new(data, Some(drop_fn)) };
    let ri = unsafe { worker.alloc_rust_instance(cls, payload, &[]) };
    unsafe { rust_instance_to_value(ri) }
}

/// Allocates an [`InstanceObject`] of `cls` and populates its field slots starting
/// after `cls.type_args`, keeping all `fields` rooted across allocation.
pub fn alloc_instance_fields(
    worker: &mut OSWorker,
    cls: ThinPtr<ClassObject>,
    fields: &[Value],
) -> Value {
    let mark = worker.root_mark();
    let mut roots = Vec::with_capacity(fields.len());
    for &f in fields {
        roots.push(worker.push_root(f));
    }
    let inst_val = unsafe { worker.alloc_instance_val(cls) };
    let inst_raw = value_as_raw_ptr(inst_val);
    let inst = unsafe {
        ThinPtr::<InstanceObject>::from_addr(NonNull::new_unchecked(inst_raw.cast())).as_ref()
    };
    let base = usize::from(*inst.type_args());
    let total = base + usize::from(*inst.fields());
    let slots = unsafe { instance_slots_ptr(inst_raw) };
    for (i, &r_idx) in roots.iter().enumerate() {
        if base + i < total {
            let v = worker.get_root(r_idx);
            unsafe { (*slots.add(base + i)).store_pub(v) };
        }
    }
    worker.pop_roots_to(mark);
    inst_val
}

/// Allocates a fresh BAML `map<string, string>` ([`MapObject`]) populated with `entries`,
/// deduplicating duplicate keys (last value wins, matching `Map.set` semantics).
///
/// Layout (`MapEntriesObject` records + trailing `fnv1a_32` hashes, plus `MapIndexObject`
/// when capacity `> 8`) matches `bex2_heap_types::MapObject` exactly.
pub fn alloc_string_map(worker: &mut OSWorker, entries: Vec<(String, String)>) -> Value {
    // Deduplicate keys preserving first-seen order (last value wins).
    let mut dedup: Vec<(String, String)> = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        if let Some(existing) = dedup.iter_mut().find(|(ek, _)| ek == &k) {
            existing.1 = v;
        } else {
            dedup.push((k, v));
        }
    }

    let count = dedup.len();
    let initial_cap = if count == 0 {
        0
    } else {
        count.next_power_of_two().max(4)
    };
    let map_val = worker.alloc_map_val(initial_cap, None, None);
    if count == 0 {
        return map_val;
    }

    let mark = worker.root_mark();
    let r_map = worker.push_root(map_val);

    for (idx, (k_str, v_str)) in dedup.into_iter().enumerate() {
        let hash = fnv1a_32(k_str.as_bytes());
        let k_val = alloc_owned_string(worker, &k_str);
        let r_k = worker.push_root(k_val);
        let v_val = alloc_owned_string(worker, &v_str);
        let cur_k = worker.get_root(r_k);
        worker.pop_roots_to(r_k);

        let cur_map = worker.get_root(r_map);
        let map_ptr = value_as_raw_ptr(cur_map).cast::<MapObject>();
        unsafe {
            let entries_obj = (*map_ptr).entries;
            let cap = usize::try_from(*entries_obj.as_ref().capacity()).unwrap_or(0);
            let entries_raw = entries_obj.addr().as_ptr().cast::<u8>();
            let record = map_entries_records_ptr(entries_raw).add(idx);
            let hashes = map_entries_hashes_ptr_raw(entries_raw, cap);
            (*record).key.store_pub(cur_k);
            (*record).value.store_pub(v_val);
            *hashes.add(idx) = hash;

            if let Some(index_obj) = (*map_ptr).index {
                let mask = (*map_ptr).mask as usize;
                let slots = map_index_slots_ptr(index_obj.addr().as_ptr().cast::<u8>());
                let mut slot = (hash as usize) & mask;
                #[allow(clippy::cast_possible_truncation)]
                let packed = u64::from(hash) | (u64::from((idx + 1) as u32) << 32);
                loop {
                    if *slots.add(slot) == 0 {
                        *slots.add(slot) = packed;
                        break;
                    }
                    slot = (slot + 1) & mask;
                }
            }
        }
    }

    let final_map = worker.get_root(r_map);
    let map_ptr = value_as_raw_ptr(final_map).cast::<MapObject>();
    unsafe {
        #[allow(clippy::cast_possible_truncation)]
        let count_u32 = count as u32;
        (*map_ptr).len = count_u32;
        (*map_ptr).used = count_u32;
    }
    worker.pop_roots_to(mark);
    final_map
}
