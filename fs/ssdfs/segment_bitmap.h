/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/segment_bitmap.h - segment bitmap declarations.
 *
 * Copyright (c) 2014-2019 HGST, a Western Digital Company.
 *              http://www.hgst.com/
 * Copyright (c) 2014-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 *
 * (C) Copyright 2014-2019, HGST, Inc., All rights reserved.
 *
 * Created by HGST, San Jose Research Center, Storage Architecture Group
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 *
 * Acknowledgement: Cyril Guyot
 *                  Zvonimir Badic
 */

#ifndef _SSDFS_SEGMENT_BITMAP_H
#define _SSDFS_SEGMENT_BITMAP_H

#include "common_bitmap.h"
#include "request_queue.h"
#include "folio_array.h"
#include "superblock_payload.h"

/* Segment states */
enum {
	SSDFS_SEG_CLEAN				= 0x0,
	SSDFS_SEG_DATA_USING			= 0x1,
	SSDFS_SEG_LEAF_NODE_USING		= 0x2,
	SSDFS_SEG_HYBRID_NODE_USING		= 0x5,
	SSDFS_SEG_INDEX_NODE_USING		= 0x3,
	SSDFS_SEG_USED				= 0x7,
	SSDFS_SEG_PRE_DIRTY			= 0x6,
	SSDFS_SEG_DIRTY				= 0x4,
	SSDFS_SEG_BAD				= 0x8,
	SSDFS_SEG_RESERVED			= 0x9,
	SSDFS_SEG_DATA_USING_INVALIDATED	= 0xA,
	SSDFS_SEG_STATE_MAX			= 0xB
};

/* Segment state flags */
#define SSDFS_SEG_CLEAN_STATE_FLAG			(1 << 0)
#define SSDFS_SEG_DATA_USING_STATE_FLAG			(1 << 1)
#define SSDFS_SEG_LEAF_NODE_USING_STATE_FLAG		(1 << 2)
#define SSDFS_SEG_HYBRID_NODE_USING_STATE_FLAG		(1 << 3)
#define SSDFS_SEG_INDEX_NODE_USING_STATE_FLAG		(1 << 4)
#define SSDFS_SEG_USED_STATE_FLAG			(1 << 5)
#define SSDFS_SEG_PRE_DIRTY_STATE_FLAG			(1 << 6)
#define SSDFS_SEG_DIRTY_STATE_FLAG			(1 << 7)
#define SSDFS_SEG_BAD_STATE_FLAG			(1 << 8)
#define SSDFS_SEG_RESERVED_STATE_FLAG			(1 << 9)
#define SSDFS_SEG_DATA_USING_INVALIDATED_STATE_FLAG	(1 << 10)

/* Segment state masks */
#define SSDFS_SEG_CLEAN_USING_MASK \
	(SSDFS_SEG_CLEAN_STATE_FLAG | \
	 SSDFS_SEG_DATA_USING_STATE_FLAG | \
	 SSDFS_SEG_LEAF_NODE_USING_STATE_FLAG | \
	 SSDFS_SEG_HYBRID_NODE_USING_STATE_FLAG | \
	 SSDFS_SEG_INDEX_NODE_USING_STATE_FLAG | \
	 SSDFS_SEG_DATA_USING_INVALIDATED_STATE_FLAG)
#define SSDFS_SEG_USED_DIRTY_MASK \
	(SSDFS_SEG_USED_STATE_FLAG | \
	 SSDFS_SEG_PRE_DIRTY_STATE_FLAG | \
	 SSDFS_SEG_DIRTY_STATE_FLAG)
#define SSDFS_SEG_BAD_STATE_MASK \
	(SSDFS_SEG_BAD_STATE_FLAG)

#define SSDFS_SEG_STATE_BITS	4
#define SSDFS_SEG_STATE_MASK	0xF

struct ssdfs_segment_bmap;

/*
 * struct ssdfs_segbmap_fragment_desc - fragment descriptor
 * @state: fragment's state
 * @fragment_id: fragment's ID in the whole sequence
 * @total_segs: total count of segments in fragment
 * @clean_or_using_segs: count of clean or using segments in fragment
 * @used_or_dirty_segs: count of used, pre-dirty, dirty or reserved segments
 * @bad_segs: count of bad segments in fragment
 * @init_end: wait of init ending
 * @flush_pairs: array of flush requests
 * @segbmap: pointer on segment bitmap object
 * @frag_kobj: fragment kobject for sysfs
 * @frag_kobj_unregister: completion for fragment kobject cleanup
 * @sysfs_kobj_created: has @frag_kobj been registered in sysfs?
 */
struct ssdfs_segbmap_fragment_desc {
	int state;
	u16 fragment_id;
	u16 total_segs;
	u16 clean_or_using_segs;
	u16 used_or_dirty_segs;
	u16 bad_segs;
	struct completion init_end;

#define SSDFS_SEGBMAP_FLUSH_REQS_MAX		(2)
	struct {
		struct ssdfs_segment_info *si;
		struct ssdfs_segment_request req;
	} flush_pairs[SSDFS_SEGBMAP_FLUSH_REQS_MAX];

	struct ssdfs_segment_bmap *segbmap;

	/* /sys/fs/<ssdfs>/<device>/segbmap/fragments/fragment<N> */
	struct kobject frag_kobj;
	struct completion frag_kobj_unregister;
	bool sysfs_kobj_created;
};

/* Fragment's state */
enum {
	SSDFS_SEGBMAP_FRAG_CREATED	= 0,
	SSDFS_SEGBMAP_FRAG_UNDER_INIT	= 1,
	SSDFS_SEGBMAP_FRAG_INIT_FAILED	= 2,
	SSDFS_SEGBMAP_FRAG_INITIALIZED	= 3,
	SSDFS_SEGBMAP_FRAG_DIRTY	= 4,
	SSDFS_SEGBMAP_FRAG_TOWRITE	= 5,
	SSDFS_SEGBMAP_FRAG_STATE_MAX	= 6,
};

/* Fragments bitmap types */
enum {
	SSDFS_SEGBMAP_CLEAN_USING_FBMAP,
	SSDFS_SEGBMAP_USED_DIRTY_FBMAP,
	SSDFS_SEGBMAP_BAD_FBMAP,
	SSDFS_SEGBMAP_MODIFICATION_FBMAP,
	SSDFS_SEGBMAP_FBMAP_TYPE_MAX,
};

/*
 * struct ssdfs_segment_bmap - segments bitmap
 * @resize_lock: lock for possible resize operation
 * @flags: bitmap flags
 * @bytes_count: count of bytes in the whole segment bitmap
 * @items_count: count of volume's segments
 * @fragments_count: count of fragments in the whole segment bitmap
 * @fragments_per_seg: segbmap's fragments per segment
 * @fragments_per_peb: segbmap's fragments per PEB
 * @fragment_size: size of fragment in bytes
 * @extents: metadata extents (rows of main and copy extents)
 * @segs_count: count of segment objects are used for segment bitmap
 * @segs: xarrays of pointers on segment objects (main and copy)
 * @search_lock: lock for search and change state operations
 * @fbmap: array of fragment bitmaps
 * @desc_array: xarray of fragments' descriptors indexed by fragment index
 * @folios: memory folios of the whole segment bitmap
 * @frags_sysfs_ready: is .../segbmap/fragments sysfs group created?
 * @fsi: pointer on shared file system object
 */
struct ssdfs_segment_bmap {
	struct rw_semaphore resize_lock;
	u16 flags;
	u32 bytes_count;
	u64 items_count;
	u16 fragments_count;
	u16 fragments_per_seg;
	u16 fragments_per_peb;
	u16 fragment_size;
	struct ssdfs_meta_extents extents;
	u16 segs_count;
	struct xarray segs[SSDFS_SEGBMAP_SEG_COPY_MAX];

	struct rw_semaphore search_lock;
	unsigned long *fbmap[SSDFS_SEGBMAP_FBMAP_TYPE_MAX];
	struct xarray desc_array;
	struct ssdfs_folio_array folios;

	bool frags_sysfs_ready;
	struct ssdfs_fs_info *fsi;
};

/*
 * ssdfs_segbmap_get_fragment_desc() - get fragment descriptor by index
 * @bmap: pointer on segment bitmap object
 * @fragment_index: index of fragment descriptor
 */
static inline
struct ssdfs_segbmap_fragment_desc *
__ssdfs_segbmap_get_fragment_desc(struct ssdfs_segment_bmap *bmap,
				  pgoff_t fragment_index)
{
	return xa_load(&bmap->desc_array, fragment_index);
}

struct ssdfs_segbmap_fragment_desc *
ssdfs_segbmap_get_fragment_desc(struct ssdfs_segment_bmap *bmap,
				pgoff_t fragment_index);

/*
 * ssdfs_segbmap_segment() - get segment object by index
 * @bmap: pointer on segment bitmap object
 * @array_type: type of segments' xarray (main or copy)
 * @seg_index: index of segment object in the sequence
 */
static inline
struct ssdfs_segment_info *
ssdfs_segbmap_segment(struct ssdfs_segment_bmap *bmap,
		      int array_type, u16 seg_index)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(array_type >= SSDFS_SEGBMAP_SEG_COPY_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	return xa_load(&bmap->segs[array_type], seg_index);
}

/*
 * Inline functions
 */
static inline
u32 SEG_BMAP_BYTES(u64 items_count)
{
	u64 bytes;

	bytes = items_count + SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS) - 1;
	bytes /= SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS);

	BUG_ON(bytes >= U32_MAX);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("items_count %llu, bytes %llu\n",
		  items_count, bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return (u32)bytes;
}

static inline
u16 SEG_BMAP_FRAGMENTS(u64 items_count)
{
	u32 hdr_size = sizeof(struct ssdfs_segbmap_fragment_header);
	u32 bytes = SEG_BMAP_BYTES(items_count);
	u32 pages, fragments;

	pages = (bytes + PAGE_SIZE - 1) >> PAGE_SHIFT;
	bytes += pages * hdr_size;

	fragments = (bytes + PAGE_SIZE - 1) >> PAGE_SHIFT;
	BUG_ON(fragments >= U16_MAX);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("items_count %llu, pages %u, "
		  "bytes %u, fragments %u\n",
		  items_count, pages,
		  bytes, fragments);
#endif /* CONFIG_SSDFS_DEBUG */

	return (u16)fragments;
}

static inline
u32 ssdfs_segbmap_items_per_fragment(size_t fragment_size)
{
	u32 hdr_size = sizeof(struct ssdfs_segbmap_fragment_header);
	u32 payload_bytes;
	u64 items;

	BUG_ON(hdr_size >= fragment_size);

	payload_bytes = fragment_size - hdr_size;
	items = payload_bytes * SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS);

	BUG_ON(items >= U32_MAX);

	return (u32)items;
}

static inline
u64 ssdfs_segbmap_define_first_fragment_item(pgoff_t fragment_index,
					     size_t fragment_size)
{
	return fragment_index * ssdfs_segbmap_items_per_fragment(fragment_size);
}

static inline
u16 ssdfs_segbmap_seg_2_fragment_index(u64 seg)
{
	u32 items_per_fragment = ssdfs_segbmap_items_per_fragment(PAGE_SIZE);
	u64 fragment_index;

	fragment_index = div_u64(seg, items_per_fragment);
	BUG_ON(fragment_index >= U16_MAX);

	return (u16)fragment_index;
}

static inline
u32 ssdfs_segbmap_get_item_byte_offset(u32 fragment_item)
{
	u32 hdr_size = sizeof(struct ssdfs_segbmap_fragment_header);
	u32 items_per_byte = SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS);
	return hdr_size + (fragment_item / items_per_byte);
}

static inline
bool ssdfs_segbmap_fragment_has_content(struct folio *folio)
{
	bool has_content = false;
	void *kaddr;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);

	SSDFS_DBG("folio %p\n", folio);
#endif /* CONFIG_SSDFS_DEBUG */

	kaddr = kmap_local_folio(folio, 0);
	if (memchr_inv(kaddr, 0xff, PAGE_SIZE) != NULL)
		has_content = true;
	kunmap_local(kaddr);

	return has_content;
}

static inline
bool IS_STATE_GOOD_FOR_MASK(int mask, int state)
{
	bool is_good = false;

	switch (state) {
	case SSDFS_SEG_CLEAN:
		is_good = mask & SSDFS_SEG_CLEAN_STATE_FLAG;
		break;

	case SSDFS_SEG_DATA_USING:
		is_good = mask & SSDFS_SEG_DATA_USING_STATE_FLAG;
		break;

	case SSDFS_SEG_DATA_USING_INVALIDATED:
		is_good = mask & SSDFS_SEG_DATA_USING_INVALIDATED_STATE_FLAG;
		break;

	case SSDFS_SEG_LEAF_NODE_USING:
		is_good = mask & SSDFS_SEG_LEAF_NODE_USING_STATE_FLAG;
		break;

	case SSDFS_SEG_HYBRID_NODE_USING:
		is_good = mask & SSDFS_SEG_HYBRID_NODE_USING_STATE_FLAG;
		break;

	case SSDFS_SEG_INDEX_NODE_USING:
		is_good = mask & SSDFS_SEG_INDEX_NODE_USING_STATE_FLAG;
		break;

	case SSDFS_SEG_USED:
		is_good = mask & SSDFS_SEG_USED_STATE_FLAG;
		break;

	case SSDFS_SEG_PRE_DIRTY:
		is_good = mask & SSDFS_SEG_PRE_DIRTY_STATE_FLAG;
		break;

	case SSDFS_SEG_DIRTY:
		is_good = mask & SSDFS_SEG_DIRTY_STATE_FLAG;
		break;

	case SSDFS_SEG_BAD:
		is_good = mask & SSDFS_SEG_BAD_STATE_FLAG;
		break;

	case SSDFS_SEG_RESERVED:
		is_good = mask & SSDFS_SEG_RESERVED_STATE_FLAG;
		break;

	default:
		BUG();
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mask %#x, state %#x, is_good %#x\n",
		  mask, state, is_good);
#endif /* CONFIG_SSDFS_DEBUG */

	return is_good;
}

static inline
void ssdfs_debug_segbmap_object(struct ssdfs_segment_bmap *bmap)
{
#ifdef CONFIG_SSDFS_DEBUG
	int i, j;
	u32 total_rows;
	size_t bytes;

	BUG_ON(!bmap);

	SSDFS_DBG("flags %#x, bytes_count %u, items_count %llu, "
		  "fragments_count %u, fragments_per_seg %u, "
		  "fragments_per_peb %u, fragment_size %u\n",
		  bmap->flags, bmap->bytes_count, bmap->items_count,
		  bmap->fragments_count, bmap->fragments_per_seg,
		  bmap->fragments_per_peb, bmap->fragment_size);

	total_rows = ssdfs_meta_extents_total_rows(&bmap->extents.array,
						   SSDFS_SEGBMAP_SEG_COPY_MAX);

	for (i = 0; i < total_rows; i++) {
		for (j = 0; j < SSDFS_SEGBMAP_SEG_COPY_MAX; j++) {
			struct ssdfs_meta_area_extent extent;
			int err;

			err = ssdfs_meta_extents_get(&bmap->extents.array,
						     SSDFS_SEGBMAP_SEG_COPY_MAX,
						     j, i, &extent);
			if (unlikely(err))
				continue;

			SSDFS_DBG("extents[%d][%d]: start_id %llu, "
				  "len %u, type %#x, flags %#x\n",
				  i, j,
				  le64_to_cpu(extent.start_id),
				  le32_to_cpu(extent.len),
				  le16_to_cpu(extent.type),
				  le16_to_cpu(extent.flags));
		}
	}

	SSDFS_DBG("segs_count %u\n", bmap->segs_count);

	for (j = 0; j < SSDFS_SEGBMAP_SEG_COPY_MAX; j++) {
		if (xa_empty(&bmap->segs[j]))
			continue;

		for (i = 0; i < bmap->segs_count; i++) {
			SSDFS_DBG("segs[%d][%d] = %p\n",
				  j, i,
				  xa_load(&bmap->segs[j], i));
		}
	}

	bytes = bmap->fragments_count + BITS_PER_LONG - 1;
	bytes /= BITS_PER_BYTE;

	for (i = 0; i < SSDFS_SEGBMAP_FBMAP_TYPE_MAX; i++) {
		SSDFS_DBG("fbmap[%d]\n", i);
		print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
					bmap->fbmap[i], bytes);
	}

	for (i = 0; i < bmap->fragments_count; i++) {
		struct ssdfs_segbmap_fragment_desc *desc;

		desc = xa_load(&bmap->desc_array, i);
		if (!desc)
			continue;

		SSDFS_DBG("state %#x, total_segs %u, "
			  "clean_or_using_segs %u, used_or_dirty_segs %u, "
			  "bad_segs %u\n",
			  desc->state, desc->total_segs,
			  desc->clean_or_using_segs,
			  desc->used_or_dirty_segs,
			  desc->bad_segs);
	}

	for (i = 0; i < bmap->fragments_count; i++) {
		struct folio *folio;
		void *kaddr;

		folio = ssdfs_folio_array_get_folio_locked(&bmap->folios, i);

		SSDFS_DBG("folio[%d] %p\n", i, folio);
		if (!folio)
			continue;

		SSDFS_DBG("folio_index %llu, flags %#lx\n",
			  (u64)folio->index, folio->flags.f);

		kaddr = kmap_local_folio(folio, 0);
		print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
					kaddr, PAGE_SIZE);
		kunmap_local(kaddr);

		ssdfs_folio_unlock(folio);
		ssdfs_folio_put(folio);

		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
	}
#endif /* CONFIG_SSDFS_DEBUG */
}

/* Search tables (segment_bitmap_tables.c) */
extern const bool detect_clean_seg[U8_MAX + 1];
extern const bool detect_data_using_seg[U8_MAX + 1];
extern const bool detect_data_using_invalidated_seg[U8_MAX + 1];
extern const bool detect_lnode_using_seg[U8_MAX + 1];
extern const bool detect_hnode_using_seg[U8_MAX + 1];
extern const bool detect_idxnode_using_seg[U8_MAX + 1];
extern const bool detect_used_seg[U8_MAX + 1];
extern const bool detect_pre_dirty_seg[U8_MAX + 1];
extern const bool detect_dirty_seg[U8_MAX + 1];
extern const bool detect_bad_seg[U8_MAX + 1];
extern const bool detect_clean_using_mask[U8_MAX + 1];
extern const bool detect_used_dirty_mask[U8_MAX + 1];

/*
 * Segment bitmap's API
 */
int ssdfs_segbmap_create(struct ssdfs_fs_info *fsi);
void ssdfs_segbmap_destroy(struct ssdfs_fs_info *fsi);
int ssdfs_segbmap_check_fragment_header(struct ssdfs_peb_container *pebc,
					u16 seg_index,
					u16 sequence_id,
					struct folio *folio);
int ssdfs_segbmap_fragment_init(struct ssdfs_peb_container *pebc,
				u16 sequence_id,
				struct folio *folio,
				int state);
int ssdfs_segbmap_finish_peb_fragments_init(struct ssdfs_segment_bmap *segbmap,
					    struct ssdfs_segment_info *si,
					    u16 seg_index, u16 peb_index);
int ssdfs_segbmap_flush(struct ssdfs_segment_bmap *segbmap);
int ssdfs_segbmap_resize(struct ssdfs_segment_bmap *segbmap,
			 u64 new_items_count);

int ssdfs_segbmap_check_state(struct ssdfs_segment_bmap *segbmap,
				u64 seg, int state,
				struct completion **end);
int ssdfs_segbmap_get_state(struct ssdfs_segment_bmap *segbmap,
			    u64 seg, struct completion **end);
int ssdfs_segbmap_change_state(struct ssdfs_segment_bmap *segbmap,
				u64 seg, int new_state,
				struct completion **end);
int ssdfs_segbmap_find(struct ssdfs_segment_bmap *segbmap,
			u64 start, u64 max,
			int state, int mask,
			u64 *seg, struct completion **end);
int ssdfs_segbmap_find_and_set(struct ssdfs_segment_bmap *segbmap,
				u64 start, u64 max,
				int state, int mask,
				int new_state,
				u64 *seg, struct completion **end);
int ssdfs_segbmap_reserve_clean_segment(struct ssdfs_segment_bmap *segbmap,
					u64 start, u64 max,
					u64 *seg, struct completion **end);
int ssdfs_segbmap_seg_id_2_seg_index(struct ssdfs_segment_bmap *segbmap,
				     u64 seg_id);

#endif /* _SSDFS_SEGMENT_BITMAP_H */
