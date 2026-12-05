//! Permanently-live, properly-headered heap singletons owned by [`crate::Heap`].
//!
//! Provides three canonical singleton objects:
//! - [`Sentinels::empty_array_storage`]: 0-capacity [`ArrayStorageObject`]
//! - [`Sentinels::empty_map_entries`]: 0-capacity [`MapEntriesObject`]
//! - [`Sentinels::unknown_type`]: [`TypeObject`] with `RealizedTy::Unknown`
//!
//! All three live inside a dedicated [`PackageArena`] outside the Cheney
//! semi-spaces, so GC never moves or collects them while the [`crate::Heap`]
//! is alive, and [`Drop`] releases the backing arena cleanly.

use baml_type::RealizedTy;
use bex2_heap_types::{
    ArrayStorageObject, MapEntriesObject, ObjectLayout, PackageArena, ThinPtr, TypeObject,
    write_header,
};

use crate::{
    arena_builder::{PackageArenaBuilder, PackageArenaSizer},
    layout::{array_storage_alloc_size, map_entries_alloc_size, prefix_mut, thin_from_raw},
};

/// Permanently-live singleton objects allocated in a dedicated [`PackageArena`].
pub struct Sentinels {
    arena: ThinPtr<PackageArena>,
    /// Valid 0-capacity [`ArrayStorageObject`] shared by all empty [`bex2_heap_types::ArrayObject`]s.
    pub empty_array_storage: ThinPtr<ArrayStorageObject>,
    /// Valid 0-capacity [`MapEntriesObject`] shared by all empty [`bex2_heap_types::MapObject`]s.
    pub empty_map_entries: ThinPtr<MapEntriesObject>,
    /// Valid [`TypeObject`] representing `unknown` (`RealizedTy::Unknown`).
    pub unknown_type: ThinPtr<TypeObject>,
}

// SAFETY: Every sentinel object is immutable for the lifetime of `Sentinels`
// (0-capacity storage/entries have no mutable slots, and `TypeObject` is read-only).
unsafe impl Send for Sentinels {}
unsafe impl Sync for Sentinels {}

impl Sentinels {
    /// Allocates a new immutable set of sentinel singletons in a fresh [`PackageArena`].
    pub fn new() -> Self {
        let arr_size = array_storage_alloc_size(0);
        let map_size = map_entries_alloc_size(0);

        let mut sizer = PackageArenaSizer::new();
        sizer.reserve_unsized_object::<ArrayStorageObject>(arr_size);
        sizer.reserve_unsized_object::<MapEntriesObject>(map_size);
        sizer.reserve_object::<TypeObject>();

        let mut builder = PackageArenaBuilder::with_capacity(sizer.finish());

        // 1. 0-capacity ArrayStorageObject
        let arr_raw = builder.reserve_unsized_slot(arr_size).as_ptr();
        let arr_prefix = prefix_mut!(arr_raw, ArrayStorageObject);
        let empty_array_storage = unsafe {
            write_header(arr_raw, ObjectLayout::ArrayStorage);
            (&raw mut (*arr_prefix).capacity).write(0);
            thin_from_raw::<ArrayStorageObject>(arr_raw)
        };

        // 2. 0-capacity MapEntriesObject
        let map_raw = builder.reserve_unsized_slot(map_size).as_ptr();
        let map_prefix = prefix_mut!(map_raw, MapEntriesObject);
        let empty_map_entries = unsafe {
            write_header(map_raw, ObjectLayout::MapEntries);
            (&raw mut (*map_prefix).capacity).write(0);
            thin_from_raw::<MapEntriesObject>(map_raw)
        };

        // 3. TypeObject(RealizedTy::Unknown)
        let unknown_type = builder.write_object(TypeObject::new(None, RealizedTy::Unknown));

        debug_assert_eq!(builder.used_bytes(), builder.capacity());
        let arena = builder.finish();

        Self {
            arena,
            empty_array_storage,
            empty_map_entries,
            unknown_type,
        }
    }

    /// Returns the backing [`PackageArena`] pointer holding these sentinels.
    #[inline]
    pub const fn arena(&self) -> ThinPtr<PackageArena> {
        self.arena
    }
}

impl Default for Sentinels {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Sentinels {
    fn drop(&mut self) {
        unsafe { PackageArena::release(self.arena) };
    }
}
