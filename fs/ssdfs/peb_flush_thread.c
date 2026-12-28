/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/peb_flush_thread.c - flush thread functionality.
 *
 * Copyright (c) 2014-2019 HGST, a Western Digital Company.
 *              http://www.hgst.com/
 * Copyright (c) 2014-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * Copyright (c) 2022-2023 Bytedance Ltd. and/or its affiliates.
 *              https://www.bytedance.com/
 *
 * (C) Copyright 2014-2019, HGST, Inc., All rights reserved.
 *
 * Created by HGST, San Jose Research Center, Storage Architecture Group
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 *
 * Acknowledgement: Cyril Guyot
 *                  Zvonimir Bandic
 *                  Cong Wang
 */

#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/kthread.h>
#include <linux/folio_batch.h>
#include <linux/delay.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"
#include "compression.h"
#include "block_bitmap.h"
#include "peb_block_bitmap.h"
#include "segment_block_bitmap.h"
#include "folio_array.h"
#include "peb.h"
#include "offset_translation_table.h"
#include "peb_container.h"
#include "segment_bitmap.h"
#include "segment.h"
#include "current_segment.h"
#include "peb_mapping_table.h"
#include "btree_search.h"
#include "btree_node.h"
#include "extents_queue.h"
#include "btree.h"
#include "shared_extents_tree.h"
#include "extents_tree.h"
#include "diff_on_write.h"
#include "invalidated_extents_tree.h"

#include <trace/events/ssdfs.h>

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_flush_folio_leaks;
atomic64_t ssdfs_flush_memory_leaks;
atomic64_t ssdfs_flush_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_flush_cache_leaks_increment(void *kaddr)
 * void ssdfs_flush_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_flush_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_flush_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_flush_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_flush_kfree(void *kaddr)
 * struct folio *ssdfs_flush_alloc_folio(gfp_t gfp_mask,
 *                                       unsigned int order)
 * struct folio *ssdfs_flush_add_batch_folio(struct folio_batch *batch,
 *                                           unsigned int order)
 * void ssdfs_flush_free_folio(struct folio *folio)
 * void ssdfs_flush_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(flush)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(flush)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_flush_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_flush_folio_leaks, 0);
	atomic64_set(&ssdfs_flush_memory_leaks, 0);
	atomic64_set(&ssdfs_flush_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_flush_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_flush_folio_leaks) != 0) {
		SSDFS_ERR("FLUSH THREAD: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_flush_folio_leaks));
	}

	if (atomic64_read(&ssdfs_flush_memory_leaks) != 0) {
		SSDFS_ERR("FLUSH THREAD: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_flush_memory_leaks));
	}

	if (atomic64_read(&ssdfs_flush_cache_leaks) != 0) {
		SSDFS_ERR("FLUSH THREAD: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_flush_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

/*
 * struct ssdfs_fragment_source - fragment source descriptor
 * @page: memory page that contains uncompressed fragment
 * @start_offset: offset into page to fragment's begin
 * @data_bytes: size of fragment in bytes
 * @sequence_id: fragment's sequence number
 * @fragment_type: fragment type
 * @fragment_flags: fragment's flags
 */
struct ssdfs_fragment_source {
	struct page *page;
	u32 start_offset;
	size_t data_bytes;
	u8 sequence_id;
	u8 fragment_type;
	u8 fragment_flags;
};

/*
 * struct ssdfs_fragment_destination - fragment destination descriptor
 * @area_offset: offset of area from log's beginning
 * @write_offset: offset of @store pointer from area's begin
 * @store: pointer for storing fragment
 * @free_space: available space in bytes for fragment storing [in|out]
 * @compr_size: size of fragment in bytes after compression [out]
 * @desc: fragment descriptor [out]
 */
struct ssdfs_fragment_destination {
	u32 area_offset;
	u32 write_offset;
	unsigned char *store;
	size_t free_space;
	size_t compr_size;
	struct ssdfs_fragment_desc *desc;
};

/*
 * struct ssdfs_byte_stream_descriptor - byte stream descriptor
 * @blk_state: logical block's content
 * @start_offset: offset in bytes of byte stream in pagevec
 * @data_bytes: size of uncompressed byte stream
 * @write_offset: write offset of byte stream in area [out]
 * @compr_bytes: size of byte stream after compression [out]
 */
struct ssdfs_byte_stream_descriptor {
	struct ssdfs_request_content_block *blk_state;
	u32 start_offset;
	u32 data_bytes;
	u32 write_offset;
	u32 compr_bytes;
};

/*
 * struct ssdfs_bmap_descriptor - block bitmap flush descriptor
 * @pebi: pointer on PEB object
 * @snapshot: block bitmap snapshot
 * @peb_index: PEB index of bitmap owner
 * @flags: fragment flags
 * @type: fragment type
 * @compression_type: type of compression
 * @last_free_blk: last logical free block
 * @metadata_blks: count of physical pages are used by metadata
 * @invalid_blks: count of invalid blocks
 * @items_capacity: total number of blocks tracked by bitmap
 * @bytes_count: number of bytes in block bitmap
 * @frag_id: pointer on fragment counter
 * @log_offset: pointer on current log offset
 */
struct ssdfs_bmap_descriptor {
	struct ssdfs_peb_info *pebi;
	struct ssdfs_folio_vector *snapshot;
	u16 peb_index;
	u8 flags;
	u8 type;
	u8 compression_type;
	u32 last_free_blk;
	u32 metadata_blks;
	u32 invalid_blks;
	size_t items_capacity;
	size_t bytes_count;
	u8 *frag_id;
	struct ssdfs_peb_log_offset *log_offset;
};

/*
 * struct ssdfs_batch_descriptor - batch descriptor
 * @pebi: pointer on PEB object
 * @batch: folio vector with data
 * @start_sequence_id: start sequence id
 * @area_offset: offset of area
 * @bytes_count: size in bytes of valid data in pagevec
 * @desc_array: array of fragment descriptors
 * @array_capacity: capacity of fragment descriptors' array
 * @compression_type: type of compression
 * @compr_size: whole size of all compressed fragments [out]
 * @uncompr_size: whole size of all fragments in uncompressed state [out]
 * @fragments_count: count of saved fragments
 * @log_offset: pointer on current log offset
 */
struct ssdfs_batch_descriptor {
	struct ssdfs_peb_info *pebi;
	struct ssdfs_folio_vector *batch;
	u16 start_sequence_id;
	u32 area_offset;
	size_t bytes_count;
	struct ssdfs_fragment_desc *desc_array;
	size_t array_capacity;
	u8 compression_type;
	u32 compr_size;
	u32 uncompr_size;
	u16 fragments_count;
	struct ssdfs_peb_log_offset *log_offset;
};

#ifdef CONFIG_SSDFS_DEBUG
#define GET_THREAD_STATE(pebc) \
	(&pebc->thread_state[SSDFS_PEB_FLUSH_THREAD])
#define GET_CALL_STACK(pebc) \
	(&GET_THREAD_STATE(pebc)->call_stack)
#define REMEMBER_CODE_LINE(pebc) \
	(ssdfs_thread_call_stack_remember(GET_CALL_STACK(pebc), \
					  __FILE__, __func__, __LINE__))
#define FORGET_CODE_LINE(pebc) \
	(ssdfs_thread_call_stack_forget(GET_CALL_STACK(pebc)))
#endif /* CONFIG_SSDFS_DEBUG */

/******************************************************************************
 *                         FLUSH THREAD FUNCTIONALITY                         *
 ******************************************************************************/

/*
 * __ssdfs_peb_estimate_blk_bmap_bytes() - estimate block bitmap's bytes
 * @bits_count: bits count in bitmap
 * @is_migrating: is PEB migrating?
 */
static inline
int __ssdfs_peb_estimate_blk_bmap_bytes(u32 bits_count, bool is_migrating)
{
	size_t blk_bmap_hdr_size = sizeof(struct ssdfs_block_bitmap_header);
	size_t blk_bmap_frag_hdr_size = sizeof(struct ssdfs_block_bitmap_fragment);
	size_t frag_desc_size = sizeof(struct ssdfs_fragment_desc);
	size_t blk_bmap_bytes;
	int reserved_bytes = 0;

	blk_bmap_bytes = BLK_BMAP_BYTES(bits_count);

	reserved_bytes += blk_bmap_hdr_size;

	if (is_migrating) {
		reserved_bytes += 2 * blk_bmap_frag_hdr_size;
		reserved_bytes += 2 * frag_desc_size;
		reserved_bytes += 2 * blk_bmap_bytes;
	} else {
		reserved_bytes += blk_bmap_frag_hdr_size;
		reserved_bytes += frag_desc_size;
		reserved_bytes += blk_bmap_bytes;
	}

	return reserved_bytes;
}

/*
 * ssdfs_peb_estimate_blk_bmap_bytes() - estimate block bitmap's bytes
 * @pages_per_peb: number of pages in one PEB
 * @is_migrating: is PEB migrating?
 * @prev_log_bmap_bytes: bytes count in block bitmap of previous log
 */
static inline
int ssdfs_peb_estimate_blk_bmap_bytes(u32 pages_per_peb, bool is_migrating,
				      u32 prev_log_bmap_bytes)
{
	int reserved_bytes = 0;

	reserved_bytes = __ssdfs_peb_estimate_blk_bmap_bytes(pages_per_peb,
							     is_migrating);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_bytes %d, prev_log_bmap_bytes %u\n",
		  reserved_bytes, prev_log_bmap_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	if (prev_log_bmap_bytes < S32_MAX) {
		if (is_migrating) {
			reserved_bytes = max_t(int, reserved_bytes,
						(int)(prev_log_bmap_bytes * 2));
		} else {
			reserved_bytes = max_t(int, reserved_bytes,
						(int)prev_log_bmap_bytes);
		}
	}

	return reserved_bytes;
}

/*
 * __ssdfs_peb_estimate_blk2off_bytes() - estimate blk2off table's bytes
 * @items_number: number of allocated logical blocks
 * @pebs_per_seg: number of PEBs in one segment
 */
static inline
int __ssdfs_peb_estimate_blk2off_bytes(u32 items_number, u32 pebs_per_seg)
{
	size_t blk2off_tbl_hdr_size = sizeof(struct ssdfs_blk2off_table_header);
	size_t pot_tbl_hdr_size = sizeof(struct ssdfs_phys_offset_table_header);
	size_t phys_off_desc_size = sizeof(struct ssdfs_phys_offset_descriptor);
	int reserved_bytes = 0;

	reserved_bytes += blk2off_tbl_hdr_size;
	reserved_bytes += pot_tbl_hdr_size;
	reserved_bytes += (phys_off_desc_size * items_number) * pebs_per_seg;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("items_number %u, pebs_per_seg %u, "
		  "reserved_bytes %d\n",
		  items_number, pebs_per_seg, reserved_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return reserved_bytes;
}

/*
 * ssdfs_peb_estimate_blk2off_bytes() - estimate blk2off table's bytes
 * @log_pages: number of pages in the full log
 * @pebs_per_seg: number of PEBs in one segment
 * @log_start_page: start page of the log
 * @pages_per_peb: number of pages per PEB
 */
static inline
int ssdfs_peb_estimate_blk2off_bytes(u16 log_pages, u32 pebs_per_seg,
				     u16 log_start_page, u32 pages_per_peb)
{
	u32 items_number;

#ifdef CONFIG_SSDFS_SAVE_WHOLE_BLK2OFF_TBL_IN_EVERY_LOG
	items_number = max_t(u32, (u32)log_start_page, pages_per_peb);
#else
	items_number = min_t(u32, log_pages - (log_start_page % log_pages),
				pages_per_peb - log_start_page);
#endif /* CONFIG_SSDFS_SAVE_WHOLE_BLK2OFF_TBL_IN_EVERY_LOG */

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("items_number %u, log_pages %u, "
		  "pages_per_peb %u, log_start_page %u\n",
		  items_number, log_pages,
		  pages_per_peb, log_start_page);
#endif /* CONFIG_SSDFS_DEBUG */

	return __ssdfs_peb_estimate_blk2off_bytes(items_number, pebs_per_seg);
}

/*
 * __ssdfs_peb_estimate_blk_desc_tbl_bytes() - estimate block desc table's bytes
 * @items_number: number of allocated logical blocks
 */
static inline
int __ssdfs_peb_estimate_blk_desc_tbl_bytes(u32 items_number)
{
	size_t blk_desc_tbl_hdr_size = sizeof(struct ssdfs_area_block_table);
	size_t blk_desc_size = sizeof(struct ssdfs_block_descriptor);
	int reserved_bytes = 0;

	reserved_bytes += blk_desc_tbl_hdr_size;
	reserved_bytes += blk_desc_size * items_number;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("items_number %u, reserved_bytes %d\n",
		  items_number, reserved_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return reserved_bytes;
}

/*
 * ssdfs_peb_estimate_blk_desc_tbl_bytes() - estimate block desc table's bytes
 * @log_pages: number of pages in the full log
 * @log_start_page: start page of the log
 * @pages_per_peb: number of pages per PEB
 */
static inline
int ssdfs_peb_estimate_blk_desc_tbl_bytes(u16 log_pages,
					  u16 log_start_page,
					  u32 pages_per_peb)
{
	u32 items_number;
	int reserved_bytes = 0;

	items_number = min_t(u32,
				log_pages - (log_start_page % log_pages),
				pages_per_peb - log_start_page);

	reserved_bytes = __ssdfs_peb_estimate_blk_desc_tbl_bytes(items_number);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("log_pages %u, log_start_page %u, "
		  "pages_per_peb %u, items_number %u, "
		  "reserved_bytes %d\n",
		  log_pages, log_start_page,
		  pages_per_peb, items_number,
		  reserved_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return reserved_bytes;
}

/*
 * ssdfs_peb_estimate_reserved_metapages() - estimate reserved metapages in log
 * @page_size: size of page in bytes
 * @pages_per_peb: number of pages in one PEB
 * @log_pages: number of pages in the full log
 * @pebs_per_seg: number of PEBs in one segment
 * @is_migrating: is PEB migrating?
 */
u16 ssdfs_peb_estimate_reserved_metapages(u32 page_size, u32 pages_per_peb,
					  u16 log_pages, u32 pebs_per_seg,
					  bool is_migrating)
{
	size_t seg_hdr_size = sizeof(struct ssdfs_segment_header);
	size_t lf_hdr_size = sizeof(struct ssdfs_log_footer);
	u32 reserved_bytes = 0;
	u32 reserved_pages = 0;

	/* segment header */
	reserved_bytes += seg_hdr_size;

	/* block bitmap */
	reserved_bytes += ssdfs_peb_estimate_blk_bmap_bytes(pages_per_peb,
							    is_migrating,
							    U32_MAX);

	/* blk2off table */
	reserved_bytes += ssdfs_peb_estimate_blk2off_bytes(log_pages,
							   pebs_per_seg,
							   0, pages_per_peb);

	/* block descriptor table */
	reserved_bytes += ssdfs_peb_estimate_blk_desc_tbl_bytes(log_pages, 0,
								pages_per_peb);

	reserved_bytes += page_size - 1;
	reserved_bytes /= page_size;
	reserved_bytes *= page_size;

	/* log footer header */
	reserved_bytes += lf_hdr_size;

	/* block bitmap */
	reserved_bytes += ssdfs_peb_estimate_blk_bmap_bytes(pages_per_peb,
							    is_migrating,
							    U32_MAX);

	/* blk2off table */
	reserved_bytes += ssdfs_peb_estimate_blk2off_bytes(log_pages,
							   pebs_per_seg,
							   0, pages_per_peb);

	reserved_bytes += page_size - 1;
	reserved_bytes /= page_size;
	reserved_bytes *= page_size;

	reserved_pages = reserved_bytes / page_size;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_bytes %u, reserved_pages %u\n",
		  reserved_bytes, reserved_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	BUG_ON(reserved_pages >= U16_MAX);

	return reserved_pages;
}

/*
 * ssdfs_peb_blk_bmap_reserved_bytes() - calculate block bitmap's reserved bytes
 * @pebi: pointer on PEB object
 */
static inline
int ssdfs_peb_blk_bmap_reserved_bytes(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_peb_container *pebc = pebi->pebc;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_segment_blk_bmap *seg_blk_bmap = &si->blk_bmap;
	struct ssdfs_peb_blk_bmap *peb_blk_bmap = NULL;
	u32 pages_per_peb;
	bool is_migrating = false;
	u32 prev_log_bmap_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(pebi->peb_index >= seg_blk_bmap->pebs_count);
#endif /* CONFIG_SSDFS_DEBUG */

	peb_blk_bmap = &seg_blk_bmap->peb[pebi->peb_index];
	pages_per_peb = atomic_read(&peb_blk_bmap->peb_blks_capacity);
	/*
	 * Block bitmap describes all logical blocks of segment.
	 * So, it can contain more items than PEB's capacity.
	 */
	pages_per_peb = max_t(u32, pages_per_peb, seg_blk_bmap->pages_per_seg);

	switch (atomic_read(&pebc->migration_state)) {
	case SSDFS_PEB_MIGRATION_PREPARATION:
	case SSDFS_PEB_RELATION_PREPARATION:
	case SSDFS_PEB_UNDER_MIGRATION:
		is_migrating = true;
		break;

	default:
		is_migrating = false;
		break;
	}

	prev_log_bmap_bytes = pebi->current_log.prev_log.bmap_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("prev_log_bmap_bytes %u, pages_per_peb %u\n",
		  prev_log_bmap_bytes, pages_per_peb);
#endif /* CONFIG_SSDFS_DEBUG */

	return ssdfs_peb_estimate_blk_bmap_bytes(pages_per_peb, is_migrating,
						 prev_log_bmap_bytes);
}

/*
 * ssdfs_peb_blk2off_reserved_bytes() - calculate blk2off table's reserved bytes
 * @pebi: pointer on PEB object
 */
static inline
int ssdfs_peb_blk2off_reserved_bytes(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_peb_container *pebc = pebi->pebc;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	struct ssdfs_segment_blk_bmap *seg_blk_bmap = &si->blk_bmap;
	struct ssdfs_peb_blk_bmap *peb_blk_bmap = NULL;
	u32 pebs_per_seg = fsi->pebs_per_seg;
	u16 log_blocks = pebi->log_blocks;
	u32 pages_per_peb;
	u16 log_start_block = pebi->current_log.start_block;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(pebi->peb_index >= seg_blk_bmap->pebs_count);
#endif /* CONFIG_SSDFS_DEBUG */

	peb_blk_bmap = &seg_blk_bmap->peb[pebi->peb_index];
	pages_per_peb = atomic_read(&peb_blk_bmap->peb_valid_blks);

	return ssdfs_peb_estimate_blk2off_bytes(log_blocks, pebs_per_seg,
						log_start_block, pages_per_peb);
}

/*
 * ssdfs_peb_blk_desc_tbl_reserved_bytes() - calculate block desc reserved bytes
 * @pebi: pointer on PEB object
 */
static inline
int ssdfs_peb_blk_desc_tbl_reserved_bytes(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_peb_container *pebc = pebi->pebc;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	u16 log_blocks = pebi->log_blocks;
	u32 pages_per_peb = fsi->pages_per_peb;
	u16 log_start_block = pebi->current_log.start_block;

	return ssdfs_peb_estimate_blk_desc_tbl_bytes(log_blocks,
						     log_start_block,
						     pages_per_peb);
}

/*
 * ssdfs_peb_log_footer_reserved_bytes() - calculate log footer's reserved bytes
 * @pebi: pointer on PEB object
 */
static inline
u32 ssdfs_peb_log_footer_reserved_bytes(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_peb_container *pebc = pebi->pebc;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	size_t lf_hdr_size = sizeof(struct ssdfs_log_footer);
	u32 page_size = fsi->pagesize;
	u32 reserved_bytes = 0;

	/* log footer header */
	reserved_bytes = lf_hdr_size;

	/* block bitmap */
	reserved_bytes += atomic_read(&pebi->reserved_bytes.blk_bmap);

	/* blk2off table */
	reserved_bytes += atomic_read(&pebi->reserved_bytes.blk2off_tbl);

	reserved_bytes += page_size - 1;
	reserved_bytes /= page_size;
	reserved_bytes *= page_size;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("block_bitmap %d, blk2off_table %d, "
		  "reserved_bytes %u\n",
		  atomic_read(&pebi->reserved_bytes.blk_bmap),
		  atomic_read(&pebi->reserved_bytes.blk2off_tbl),
		  reserved_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return reserved_bytes;
}

/*
 * ssdfs_peb_log_footer_metapages() - calculate log footer's metadata pages
 * @pebi: pointer on PEB object
 */
static inline
u32 ssdfs_peb_log_footer_metapages(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_peb_container *pebc = pebi->pebc;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	u32 page_size = fsi->pagesize;
	u32 reserved_pages = 0;

	reserved_pages = ssdfs_peb_log_footer_reserved_bytes(pebi) / page_size;

	BUG_ON(reserved_pages >= U16_MAX);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_pages %u\n", reserved_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	return reserved_pages;
}

/*
 * ssdfs_peb_define_reserved_metapages() - calculate reserved metadata pages
 * @pebi: pointer on PEB object
 */
static
u16 ssdfs_peb_define_reserved_metapages(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_peb_container *pebc = pebi->pebc;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	struct ssdfs_peb_prev_log *prev_log;
	size_t seg_hdr_size = sizeof(struct ssdfs_segment_header);
	u32 page_size = fsi->pagesize;
	u32 bytes_count;
	u32 reserved_bytes = 0;
	u32 reserved_pages = 0;

	prev_log = &pebi->current_log.prev_log;

	/* segment header */
	reserved_bytes += seg_hdr_size;

	/* block bitmap */
	if (prev_log->bmap_bytes < S32_MAX) {
		bytes_count = max_t(u32, prev_log->bmap_bytes,
				ssdfs_peb_blk_bmap_reserved_bytes(pebi));
		atomic_set(&pebi->reserved_bytes.blk_bmap, bytes_count);
	} else {
		atomic_set(&pebi->reserved_bytes.blk_bmap,
			   ssdfs_peb_blk_bmap_reserved_bytes(pebi));
	}

	reserved_bytes += atomic_read(&pebi->reserved_bytes.blk_bmap);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebi->reserved_bytes.blk_bmap %d\n",
		  atomic_read(&pebi->reserved_bytes.blk_bmap));
#endif /* CONFIG_SSDFS_DEBUG */

	/* blk2off table */
	if (prev_log->blk2off_bytes < S32_MAX) {
		bytes_count = max_t(u32, prev_log->blk2off_bytes,
				ssdfs_peb_blk2off_reserved_bytes(pebi));
		atomic_set(&pebi->reserved_bytes.blk2off_tbl, bytes_count);
	} else {
		atomic_set(&pebi->reserved_bytes.blk2off_tbl,
			   ssdfs_peb_blk2off_reserved_bytes(pebi));
	}

	reserved_bytes += atomic_read(&pebi->reserved_bytes.blk2off_tbl);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebi->reserved_bytes.blk2off_tbl %d\n",
		  atomic_read(&pebi->reserved_bytes.blk2off_tbl));
#endif /* CONFIG_SSDFS_DEBUG */

	/* block descriptor table */
	if (prev_log->blk_desc_bytes < S32_MAX) {
		bytes_count = max_t(u32, prev_log->blk_desc_bytes,
				ssdfs_peb_blk_desc_tbl_reserved_bytes(pebi));
		atomic_set(&pebi->reserved_bytes.blk_desc_tbl, bytes_count);
	} else {
		atomic_set(&pebi->reserved_bytes.blk_desc_tbl,
			   ssdfs_peb_blk_desc_tbl_reserved_bytes(pebi));
	}

	reserved_bytes += atomic_read(&pebi->reserved_bytes.blk_desc_tbl);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebi->reserved_bytes.blk_desc_tbl %d\n",
		  atomic_read(&pebi->reserved_bytes.blk_desc_tbl));
#endif /* CONFIG_SSDFS_DEBUG */

	reserved_bytes += page_size - 1;
	reserved_bytes /= page_size;
	reserved_bytes *= page_size;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_bytes %u\n",
		  reserved_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	reserved_bytes += ssdfs_peb_log_footer_reserved_bytes(pebi);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_bytes %u\n", reserved_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	reserved_pages = reserved_bytes / page_size;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_pages %u\n", reserved_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	BUG_ON(reserved_pages >= U16_MAX);

	return reserved_pages;
}

static
int ssdfs_peb_grow_log_area(struct ssdfs_peb_info *pebi, int area_type,
			    u32 fragment_size);

/*
 * ssdfs_peb_grab_area_folio() - get area's folio
 * @pebi: pointer on PEB object
 * @area_folios: folio array of area
 * @area_type: area type
 * @index: folio index
 * @fragment_size: size of data for storing into area
 *
 * This function tries to grab locked folio from area's
 * folio array. If there is no folio for the requested
 * index, then area tries to grow.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENOMEM     - fail to allocate the memory.
 * %-EAGAIN     - log is full.
 */
static inline
struct folio *ssdfs_peb_grab_area_folio(struct ssdfs_peb_info *pebi,
					struct ssdfs_folio_array *area_folios,
					int area_type,
					pgoff_t index,
					u32 fragment_size)
{
	struct folio *folio = NULL;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !area_folios);

	SSDFS_DBG("area_type %#x, index %lu, "
		  "fragment_size %u\n",
		  area_type, index, fragment_size);
#endif /* CONFIG_SSDFS_DEBUG */

	folio = ssdfs_folio_array_get_folio_locked(area_folios, index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);

		if (err == -ENOENT) {
			err = ssdfs_peb_grow_log_area(pebi, area_type,
							fragment_size);
			if (err == -ENOSPC) {
				err = -EAGAIN;
				SSDFS_DBG("log is full\n");
				return ERR_PTR(err);
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to grow log area: "
					  "type %#x, err %d\n",
					  area_type, err);
				return ERR_PTR(err);
			}
		} else {
			SSDFS_ERR("fail to get page: "
				  "index %lu for area %#x\n",
				  index, area_type);
			return ERR_PTR(err);
		}

		/* try to get folio again */
		folio = ssdfs_folio_array_get_folio_locked(area_folios,
							   index);
		if (IS_ERR_OR_NULL(folio)) {
			err = folio == NULL ? -ERANGE : PTR_ERR(folio);
			SSDFS_ERR("fail to get folio: "
				  "index %lu for area %#x\n",
				  index, area_type);
			return folio;
		}
	}

	return folio;
}

/*
 * ssdfs_peb_reserve_blk_desc_space() - reserve space for block descriptors
 * @pebi: pointer on PEB object
 * @metadata: pointer on area's metadata
 *
 * This function tries to reserve space for block descriptors.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENOMEM     - fail to allocate the memory.
 */
static
int ssdfs_peb_reserve_blk_desc_space(struct ssdfs_peb_info *pebi,
				     struct ssdfs_peb_area_metadata *metadata)
{
	struct ssdfs_peb_area *area;
	struct ssdfs_folio_array *area_folios;
	struct folio *folio;
	size_t blk_desc_tbl_hdr_size = sizeof(struct ssdfs_area_block_table);
	size_t blk_desc_size = sizeof(struct ssdfs_block_descriptor);
	size_t count;
	int buf_size;
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb %llu, current_log.start_block %u\n",
		  pebi->peb_id, pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */

	buf_size = atomic_read(&pebi->reserved_bytes.blk_desc_tbl);

	if (buf_size <= blk_desc_tbl_hdr_size) {
		SSDFS_ERR("invalid reserved_size %d\n",
			  atomic_read(&pebi->reserved_bytes.blk_desc_tbl));
		return -ERANGE;
	}

	buf_size -= blk_desc_tbl_hdr_size;

	if (buf_size < blk_desc_size) {
		SSDFS_ERR("invalid reserved_size %d\n",
			  buf_size);
		return -ERANGE;
	}

	count = buf_size / blk_desc_size;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("buf_size %d, blk_desc_size %zu, count %zu\n",
		  buf_size, blk_desc_size, count);
#endif /* CONFIG_SSDFS_DEBUG */

	area = &pebi->current_log.area[area_type];
	area_folios = &area->array;
	folio = ssdfs_peb_grab_area_folio(pebi, area_folios, area_type,
					  0, blk_desc_tbl_hdr_size);
	if (IS_ERR_OR_NULL(folio)) {
		err = (folio == NULL ? -ERANGE : PTR_ERR(folio));
		SSDFS_ERR("fail to get folio for area %#x\n",
			  area_type);
		return err;
	}

	__ssdfs_memzero_folio(folio, 0, folio_size(folio), folio_size(folio));

	ssdfs_folio_put(folio);
	ssdfs_folio_unlock(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	metadata->area.blk_desc.items_count = 0;
	metadata->area.blk_desc.capacity = count;

	return 0;
}

/*
 * ssdfs_peb_estimate_min_partial_log_pages() - estimate min partial log size
 * @pebi: pointer on PEB object
 */
u16 ssdfs_peb_estimate_min_partial_log_pages(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_peb_container *pebc = pebi->pebc;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	u32 reserved_bytes = 0;
	u32 reserved_pages = 0;
	size_t pl_hdr_size = sizeof(struct ssdfs_partial_log_header);
	u32 page_size = fsi->pagesize;
	size_t lf_hdr_size = sizeof(struct ssdfs_log_footer);

	/* partial log header */
	reserved_bytes += pl_hdr_size;

	/* block bitmap */
	reserved_bytes += ssdfs_peb_blk_bmap_reserved_bytes(pebi);

	/* blk2off table */
	reserved_bytes += ssdfs_peb_blk2off_reserved_bytes(pebi);

	/* block descriptor table */
	reserved_bytes += ssdfs_peb_blk_desc_tbl_reserved_bytes(pebi);

	reserved_bytes += page_size - 1;
	reserved_bytes /= page_size;
	reserved_bytes *= page_size;

	/* log footer header */
	reserved_bytes += lf_hdr_size;

	/* block bitmap */
	reserved_bytes += ssdfs_peb_blk_bmap_reserved_bytes(pebi);

	/* blk2off table */
	reserved_bytes += ssdfs_peb_blk2off_reserved_bytes(pebi);

	reserved_bytes += page_size - 1;
	reserved_bytes /= page_size;
	reserved_bytes *= page_size;

	reserved_pages = reserved_bytes / page_size;

	BUG_ON(reserved_pages >= U16_MAX);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_pages %u, reserved_bytes %u, "
		  "blk_bmap_reserved_bytes %d, "
		  "blk2off_reserved_bytes %d, "
		  "blk_desc_tbl_reserved_bytes %d\n",
		  reserved_pages, reserved_bytes,
		  ssdfs_peb_blk_bmap_reserved_bytes(pebi),
		  ssdfs_peb_blk2off_reserved_bytes(pebi),
		  ssdfs_peb_blk_desc_tbl_reserved_bytes(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	return reserved_pages;
}

/*
 * ssdfs_peb_prev_log_metadata_pages() - calculate prev log metadata pages
 * @pebi: pointer on PEB object
 *
 * This function tries to calculate the number of metadata pages
 * in the previous log.
 */
static inline
u16 ssdfs_peb_prev_log_metadata_pages(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_peb_container *pebc = pebi->pebc;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	struct ssdfs_peb_prev_log *prev_log;
	size_t pl_hdr_size = sizeof(struct ssdfs_partial_log_header);
	u32 page_size = fsi->pagesize;
	size_t lf_hdr_size = sizeof(struct ssdfs_log_footer);
	u32 calculated_bytes = 0;
	u32 calculated_pages = 0;

	prev_log = &pebi->current_log.prev_log;

	/* partial log header */
	calculated_bytes += pl_hdr_size;

	/* block bitmap */
	if (prev_log->bmap_bytes < S32_MAX) {
		calculated_bytes += prev_log->bmap_bytes * 2;
	} else {
		calculated_bytes += ssdfs_peb_blk_bmap_reserved_bytes(pebi);
	}

	/* blk2off table */
	if (prev_log->blk2off_bytes < S32_MAX) {
		calculated_bytes += prev_log->blk2off_bytes;
	} else {
		calculated_bytes += ssdfs_peb_blk2off_reserved_bytes(pebi);
	}

	/* block descriptor table */
	if (prev_log->blk_desc_bytes < S32_MAX) {
		calculated_bytes += prev_log->blk_desc_bytes;
	} else {
		calculated_bytes += ssdfs_peb_blk_desc_tbl_reserved_bytes(pebi);
	}

	calculated_bytes += page_size - 1;
	calculated_bytes /= page_size;
	calculated_bytes *= page_size;

	/* log footer header */
	calculated_bytes += lf_hdr_size;

	calculated_bytes += page_size - 1;
	calculated_bytes /= page_size;
	calculated_bytes *= page_size;

	calculated_pages = calculated_bytes / page_size;
	BUG_ON(calculated_pages == 0);
	BUG_ON(calculated_pages >= U16_MAX);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("calculated_pages %u, calculated_bytes %u, "
		  "blk_bmap_reserved_bytes %d, "
		  "blk2off_reserved_bytes %d, "
		  "blk_desc_tbl_reserved_bytes %d, "
		  "prev_log (bmap_bytes %u, blk2off_bytes %u, "
		  "blk_desc_bytes %u)\n",
		  calculated_pages, calculated_bytes,
		  ssdfs_peb_blk_bmap_reserved_bytes(pebi),
		  ssdfs_peb_blk2off_reserved_bytes(pebi),
		  ssdfs_peb_blk_desc_tbl_reserved_bytes(pebi),
		  prev_log->bmap_bytes,
		  prev_log->blk2off_bytes,
		  prev_log->blk_desc_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return calculated_pages;
}

enum {
	SSDFS_START_FULL_LOG,
	SSDFS_START_PARTIAL_LOG,
	SSDFS_CONTINUE_PARTIAL_LOG,
	SSDFS_FINISH_PARTIAL_LOG,
	SSDFS_FINISH_FULL_LOG
};

/*
 * is_log_partial() - should the next log be partial?
 * @pebi: pointer on PEB object
 */
static inline
int is_log_partial(struct ssdfs_peb_info *pebi)
{
	u16 log_blocks;
	u16 free_data_blocks;
	u16 reserved_blocks;
	u16 min_partial_log_blocks;
	u16 prev_log_metadata_blocks;
	u16 expected_log_blocks;
	int sequence_id;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	log_blocks = pebi->log_blocks;
	free_data_blocks = pebi->current_log.free_data_blocks;
	reserved_blocks = pebi->current_log.reserved_blocks;
	sequence_id = atomic_read(&pebi->current_log.sequence_id);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("log_blocks %u, free_data_blocks %u, "
		  "reserved_blocks %u, sequence_id %d\n",
		  log_blocks, free_data_blocks,
		  reserved_blocks, sequence_id);
#endif /* CONFIG_SSDFS_DEBUG */

	if (free_data_blocks == 0) {
		if (sequence_id > 0)
			return SSDFS_FINISH_PARTIAL_LOG;
		else
			return SSDFS_FINISH_FULL_LOG;
	}

	if (free_data_blocks >= log_blocks)
		return SSDFS_START_FULL_LOG;

	min_partial_log_blocks = ssdfs_peb_estimate_min_partial_log_pages(pebi);
	prev_log_metadata_blocks = ssdfs_peb_prev_log_metadata_pages(pebi);
	expected_log_blocks = max_t(u16, min_partial_log_blocks,
					prev_log_metadata_blocks);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("min_partial_log_blocks %u, "
		  "prev_log_metadata_blocks %u, "
		  "expected_log_blocks %u, "
		  "reserved_blocks %u\n",
		  min_partial_log_blocks,
		  prev_log_metadata_blocks,
		  expected_log_blocks,
		  reserved_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	if (reserved_blocks == 0) {
		if (free_data_blocks <= expected_log_blocks) {
			if (sequence_id > 0)
				return SSDFS_FINISH_PARTIAL_LOG;
			else
				return SSDFS_FINISH_FULL_LOG;
		}
	} else {
		u32 available_blocks = free_data_blocks + reserved_blocks;

		if (available_blocks <= expected_log_blocks) {
			if (sequence_id > 0)
				return SSDFS_FINISH_PARTIAL_LOG;
			else
				return SSDFS_FINISH_FULL_LOG;
		} else if (free_data_blocks < expected_log_blocks) {
			/*
			 * Next partial log cannot be created
			 */
			if (sequence_id > 0)
				return SSDFS_FINISH_PARTIAL_LOG;
			else
				return SSDFS_FINISH_FULL_LOG;
		}
	}

	if (sequence_id == 0)
		return SSDFS_START_PARTIAL_LOG;

	return SSDFS_CONTINUE_PARTIAL_LOG;
}

/*
 * ssdfs_peb_log_rest_blocks() - number of blocks available for current log
 * @pebi: pointer on PEB object
 *
 * The current log cannot cross the boundary of the log_blocks
 * window and the end of the PEB. This method returns the number
 * of blocks from the current log's start block to that boundary.
 */
static inline
u32 ssdfs_peb_log_rest_blocks(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_fs_info *fsi = pebi->pebc->parent_si->fsi;
	u32 blocks_per_peb;
	u32 start_block = pebi->current_log.start_block;
	u32 rest_blocks;

	blocks_per_peb = min_t(u32, fsi->leb_pages_capacity,
				    fsi->peb_pages_capacity);

	if (pebi->log_blocks == 0 || start_block >= blocks_per_peb)
		return 0;

	rest_blocks = pebi->log_blocks - (start_block % pebi->log_blocks);
	rest_blocks = min_t(u32, rest_blocks, blocks_per_peb - start_block);

	return rest_blocks;
}

/*
 * ssdfs_peb_check_log_space() - check consistency of log's space counters
 * @pebi: pointer on PEB object
 *
 * free_data_blocks + reserved_blocks cannot exceed the number of
 * blocks available for the current log. The last log of the log_blocks
 * window (SSDFS_FINISH_PARTIAL_LOG, SSDFS_FINISH_FULL_LOG) is an
 * exception. ssdfs_peb_create_log() adds the log footer's blocks to
 * free_data_blocks, but reserved_blocks keeps them too, because the footer
 * is stored only if the data and metadata leave space for it
 * (see ssdfs_peb_commit_last_partial_log()). So, the footer's blocks are
 * counted twice for such log.
 */
static inline
void ssdfs_peb_check_log_space(struct ssdfs_peb_info *pebi)
{
	u32 rest_blocks = ssdfs_peb_log_rest_blocks(pebi);
	u32 free_blocks = pebi->current_log.free_data_blocks;
	u32 reserved_blocks = pebi->current_log.reserved_blocks;
	u32 footer_blocks = 0;
	int log_strategy;

	if ((free_blocks + reserved_blocks) <= rest_blocks)
		return;

	log_strategy = is_log_partial(pebi);

	switch (log_strategy) {
	case SSDFS_FINISH_PARTIAL_LOG:
	case SSDFS_FINISH_FULL_LOG:
		footer_blocks = ssdfs_peb_log_footer_metapages(pebi);
		footer_blocks = min_t(u32, footer_blocks, reserved_blocks);
		break;

	default:
		/* footer's blocks are not counted twice */
		break;
	}

	if ((free_blocks + reserved_blocks - footer_blocks) <= rest_blocks)
		return;

	SSDFS_ERR("inconsistent log space: "
		  "seg %llu, peb %llu, log_blocks %u, start_block %u, "
		  "sequence_id %d, log_strategy %#x, rest_blocks %u, "
		  "free_data_blocks %u, reserved_blocks %u, "
		  "footer_blocks %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->log_blocks, pebi->current_log.start_block,
		  atomic_read(&pebi->current_log.sequence_id),
		  log_strategy, rest_blocks, free_blocks,
		  reserved_blocks, footer_blocks);
}

/*
 * ssdfs_peb_create_log() - create new log
 * @pebi: pointer on PEB object
 *
 * This function tries to create new log in page cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOSPC     - PEB is full.
 * %-EIO        - area contain dirty (not committed) pages.
 * %-EAGAIN     - current log is not initialized.
 */
static
int ssdfs_peb_create_log(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_peb_log *log;
	struct ssdfs_metadata_options *options;
	int log_state;
	int log_strategy;
	u32 pages_per_peb;
	u32 free_data_blocks;
	u32 log_footer_blocks;
	int compr_type;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebi->pebc->parent_si;
	log_state = atomic_read(&pebi->current_log.state);

	switch (log_state) {
	case SSDFS_LOG_UNKNOWN:
	case SSDFS_LOG_PREPARED:
		SSDFS_ERR("peb %llu current log is not initialized\n",
			  pebi->peb_id);
		return -ERANGE;

	case SSDFS_LOG_INITIALIZED:
	case SSDFS_LOG_COMMITTED:
		/* do function's work */
		break;

	case SSDFS_LOG_CREATED:
		SSDFS_WARN("peb %llu current log is not initialized\n",
			   pebi->peb_id);
		return -ERANGE;

	default:
		BUG();
	};

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("seg %llu, peb %llu, current_log.start_block %u\n",
		  si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block);
#else
	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u\n",
		  si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	log = &pebi->current_log;
	pages_per_peb = min_t(u32, si->fsi->leb_pages_capacity,
				   si->fsi->peb_pages_capacity);
	free_data_blocks = log->free_data_blocks;

	/*
	 * Start page of the next log should be defined during commit.
	 * It needs to check this value here only.
	 */

	if (log->start_block >= pages_per_peb) {
		SSDFS_ERR("current_log.start_block %u >= pages_per_peb %u\n",
			  log->start_block, pages_per_peb);
		err = -ENOSPC;
		goto finish_log_create;
	}

#ifdef CONFIG_SSDFS_CHECK_LOGICAL_BLOCK_EMPTYNESS
	if (pebi->pebc->parent_si->fsi->devops->can_write_block) {
		struct ssdfs_fs_info *fsi;
		loff_t peb_offset;
		u64 byte_offset;
		u32 log_start_off;

		fsi = pebi->pebc->parent_si->fsi;

		peb_offset = pebi->peb_id * fsi->pages_per_peb;
		peb_offset <<= fsi->log_pagesize;

		log_start_off = pebi->current_log.start_block;
		log_start_off <<= fsi->log_pagesize;

		byte_offset = peb_offset + log_start_off;

		err = fsi->devops->can_write_block(fsi->sb,
						   fsi->pagesize,
						   byte_offset,
						   true);
		if (err) {
			SSDFS_WARN("offset %llu err %d\n",
				   byte_offset, err);
		}
	}
#endif /* CONFIG_SSDFS_CHECK_LOGICAL_BLOCK_EMPTYNESS */

	log_strategy = is_log_partial(pebi);

	switch (log_strategy) {
	case SSDFS_START_FULL_LOG:
		if ((log->start_block + log->free_data_blocks) %
							pebi->log_blocks) {
			SSDFS_WARN("unexpected state: "
				   "log->start_block %u, "
				   "log->free_data_blocks %u, "
				   "pebi->log_blocks %u\n",
				   log->start_block,
				   log->free_data_blocks,
				   pebi->log_blocks);
		}

		log->reserved_blocks = ssdfs_peb_define_reserved_metapages(pebi);
		break;

	case SSDFS_START_PARTIAL_LOG:
		log->reserved_blocks = ssdfs_peb_define_reserved_metapages(pebi);
		break;

	case SSDFS_CONTINUE_PARTIAL_LOG:
		log->reserved_blocks = ssdfs_peb_define_reserved_metapages(pebi);
		log_footer_blocks = ssdfs_peb_log_footer_metapages(pebi);
		log->reserved_blocks -= log_footer_blocks;
		break;

	case SSDFS_FINISH_PARTIAL_LOG:
	case SSDFS_FINISH_FULL_LOG:
		if (log->free_data_blocks == 0) {
			err = -ENOSPC;
			SSDFS_ERR("seg %llu, peb %llu, "
				  "start_block %u, free_data_blocks %u\n",
				  si->seg_id, pebi->peb_id,
				  log->start_block, log->free_data_blocks);
			goto finish_log_create;
		} else {
			log->reserved_blocks =
				ssdfs_peb_define_reserved_metapages(pebi);
			log_footer_blocks =
				ssdfs_peb_log_footer_metapages(pebi);
			/*
			 * The reserved pages imply presence of header
			 * and footer. However, it needs to add the page
			 * for data itself. If header's page is able
			 * to keep the data too then footer will be in
			 * the log. Otherwise, footer will be absent.
			 */
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log_footer_blocks %u, log->reserved_blocks %u\n",
				  log_footer_blocks, log->reserved_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

			log->free_data_blocks += log_footer_blocks;
		}
		break;

	default:
		err = -ERANGE;
		SSDFS_CRIT("unexpected log strategy %#x\n",
			   log_strategy);
		goto finish_log_create;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("log_strategy %#x, free_data_blocks %u, reserved_blocks %u, "
		  "reserved_metapages %u, log_footer_metapages %u\n",
		  log_strategy, log->free_data_blocks, log->reserved_blocks,
		  ssdfs_peb_define_reserved_metapages(pebi),
		  ssdfs_peb_log_footer_metapages(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	if (log->free_data_blocks < log->reserved_blocks) {
		u32 prev_log_metapages = 0;

		log->free_data_blocks = free_data_blocks;

		/*
		 * The rest of PEB cannot keep the log of full size.
		 * Estimate the metadata of the log by the previous one.
		 * The estimation has to include the partial log header,
		 * the potential growth of block bitmap, and the log
		 * footer. Otherwise, the data blocks of the log
		 * can be accepted beyond the PEB's end.
		 */
		prev_log_metapages = ssdfs_peb_prev_log_metadata_pages(pebi);

		if (prev_log_metapages >= log->free_data_blocks) {
			/* the rest of PEB cannot keep a log: PEB is full */
			err = -ENOSPC;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("free_data_blocks %u <= metadata blocks %u\n",
				  log->free_data_blocks, prev_log_metapages);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_log_create;
		} else {
			log->reserved_blocks = prev_log_metapages;
		}
	}

	err = ssdfs_segment_blk_bmap_reserve_metapages(&si->blk_bmap,
							pebi,
							log->reserved_blocks);
	if (err == -ENOSPC) {
		/*
		 * The goal of reservation is to decrease the number of
		 * free logical blocks because some PEB's space is used
		 * for the metadata. Such decreasing prevents from
		 * allocation of logical blocks out of physically
		 * available space in the PEB. However, if no space
		 * for reservation but there are some physical pages
		 * for logs creation then the operation of reservation
		 * can be simply ignored. Because, current log's
		 * metadata structure manages the real available
		 * space in the PEB.
		 */
		err = 0;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to reserve metadata blocks: "
			  "count %u, err %d\n",
			  log->reserved_blocks, err);
		goto finish_log_create;
	}

	log->free_data_blocks -= log->reserved_blocks;
	pebi->current_log.seg_flags = 0;

	ssdfs_peb_check_log_space(pebi);

	memset(&log->blk2off_tbl.hdr, 0xFF,
		sizeof(struct ssdfs_blk2off_table_header));
	log->blk2off_tbl.reserved_offset = U32_MAX;
	log->blk2off_tbl.compressed_offset = 0;

	for (i = 0; i < SSDFS_LOG_AREA_MAX; i++) {
		struct ssdfs_peb_area *area;
		struct ssdfs_folio_array *area_folios;
		struct ssdfs_peb_area_metadata *metadata;
		struct ssdfs_fragments_chain_header *chain_hdr;
		size_t metadata_size = sizeof(struct ssdfs_peb_area_metadata);
		size_t blk_table_size = sizeof(struct ssdfs_area_block_table);
		size_t desc_size = sizeof(struct ssdfs_fragment_desc);

		area = &pebi->current_log.area[i];
		area_folios = &area->array;

		if (atomic_read(&area_folios->state) == SSDFS_FOLIO_ARRAY_DIRTY) {
			/*
			 * It needs to repeat the commit.
			 */
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("PEB %llu is dirty on log creation\n",
				  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		} else {
			err = ssdfs_folio_array_release_all_folios(area_folios);
			if (unlikely(err)) {
				ssdfs_fs_error(si->fsi->sb,
						__FILE__, __func__, __LINE__,
						"fail to release folios: "
						"PEB %llu\n",
						pebi->peb_id);
				err = -EIO;
				goto finish_log_create;
			}
		}

		metadata = &area->metadata;

		switch (i) {
		case SSDFS_LOG_BLK_DESC_AREA:
			memset(&metadata->area.blk_desc.table,
			       0, sizeof(struct ssdfs_area_block_table));
			chain_hdr = &metadata->area.blk_desc.table.chain_hdr;
			chain_hdr->desc_size = cpu_to_le16(desc_size);
			chain_hdr->magic = SSDFS_CHAIN_HDR_MAGIC;

			options = &si->fsi->metadata_options;

			/*
			 * Snapshot the configuration of offsets table.
			 * The whole log is built with this configuration
			 * even if tunefs changes it while the log is open.
			 */
			log->blk2off_flags = READ_ONCE(options->blk2off_tbl.flags);
			log->blk2off_compression =
				READ_ONCE(options->blk2off_tbl.compression);
			compr_type = log->blk2off_compression;

			err = ssdfs_peb_prepare_blk_desc_compr_buffer(pebi);
			if (unlikely(err)) {
				SSDFS_ERR("fail to allocate flush buffer: "
					  "err %d\n", err);
				goto finish_log_create;
			}

			switch (compr_type) {
			case SSDFS_BLK2OFF_TBL_NOCOMPR_TYPE:
				chain_hdr->type = SSDFS_BLK_DESC_CHAIN_HDR;
				break;
			case SSDFS_BLK2OFF_TBL_ZLIB_COMPR_TYPE:
				chain_hdr->type = SSDFS_BLK_DESC_ZLIB_CHAIN_HDR;
				break;
			case SSDFS_BLK2OFF_TBL_LZO_COMPR_TYPE:
				chain_hdr->type = SSDFS_BLK_DESC_LZO_CHAIN_HDR;
				break;
			case SSDFS_BLK2OFF_TBL_LZ4_COMPR_TYPE:
				chain_hdr->type = SSDFS_BLK_DESC_LZ4_CHAIN_HDR;
				break;
			case SSDFS_BLK2OFF_TBL_ZSTD_COMPR_TYPE:
				chain_hdr->type = SSDFS_BLK_DESC_ZSTD_CHAIN_HDR;
				break;
			default:
				BUG();
			}

			area->has_metadata = true;
			area->write_offset = blk_table_size;
			area->compressed_offset = blk_table_size;
			metadata->area.blk_desc.capacity = 0;
			metadata->area.blk_desc.items_count = 0;
			metadata->reserved_offset = 0;
			metadata->sequence_id = 0;

			err = ssdfs_peb_reserve_blk_desc_space(pebi, metadata);
			if (unlikely(err)) {
				SSDFS_ERR("fail to reserve blk desc space: "
					  "err %d\n", err);
				goto finish_log_create;
			}
			break;

		case SSDFS_LOG_DIFFS_AREA:
			memset(metadata, 0, metadata_size);
			chain_hdr = &metadata->area.diffs.table.hdr.chain_hdr;
			chain_hdr->desc_size = cpu_to_le16(desc_size);
			chain_hdr->magic = SSDFS_CHAIN_HDR_MAGIC;
			chain_hdr->type = SSDFS_BLK_STATE_CHAIN_HDR;
			area->has_metadata = false;
			area->write_offset = 0;
			area->metadata.reserved_offset = 0;
			break;

		case SSDFS_LOG_JOURNAL_AREA:
			memset(metadata, 0, metadata_size);
			chain_hdr = &metadata->area.journal.table.hdr.chain_hdr;
			chain_hdr->desc_size = cpu_to_le16(desc_size);
			chain_hdr->magic = SSDFS_CHAIN_HDR_MAGIC;
			chain_hdr->type = SSDFS_BLK_STATE_CHAIN_HDR;
			area->has_metadata = false;
			area->write_offset = 0;
			area->metadata.reserved_offset = 0;
			break;

		case SSDFS_LOG_MAIN_AREA:
			memset(metadata, 0, metadata_size);
			area->has_metadata = false;
			area->write_offset = 0;
			area->metadata.reserved_offset = 0;
			break;

		default:
			BUG();
		};
	}

	ssdfs_peb_set_current_log_state(pebi, SSDFS_LOG_CREATED);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("log created: "
		  "seg %llu, peb %llu, "
		  "current_log.start_block %u, free_data_blocks %u\n",
		  si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  log->free_data_blocks);
#else
	SSDFS_DBG("log created: "
		  "seg %llu, peb %llu, "
		  "current_log.start_block %u, free_data_blocks %u\n",
		  si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  log->free_data_blocks);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

finish_log_create:
	return err;
}

/*
 * ssdfs_peb_grow_log_area() - grow log's area
 * @pebi: pointer on PEB object
 * @area_type: area type
 * @fragment_size: size of fragment
 *
 * This function tries to add memory page into log's area.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOSPC     - log is full.
 * %-ENOMEM     - fail to allocate memory.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_grow_log_area(struct ssdfs_peb_info *pebi, int area_type,
			    u32 fragment_size)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_info *si;
	struct ssdfs_peb_area *area;
	struct ssdfs_folio_array *area_folios;
	struct folio *folio;
	u32 write_offset;
	pgoff_t folio_start, folio_end;
	pgoff_t logical_blk_start, logical_blk_end;
	u16 metadata_blocks = 0;
	u16 free_data_blocks;
	u16 reserved_blocks;
	u32 logical_blks = 0;
	int log_strategy;
	u32 min_log_blocks;
	u32 footer_blocks;
	bool is_compressed;
	bool need_decrease_free_data_blocks = true;
#ifdef CONFIG_SSDFS_DEBUG
	int i;
#endif /* CONFIG_SSDFS_DEBUG */
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("peb %llu, current_log.free_data_blocks %u, "
		  "area_type %#x, area.write_offset %u, "
		  "fragment_size %u\n",
		  pebi->peb_id,
		  pebi->current_log.free_data_blocks,
		  area_type,
		  pebi->current_log.area[area_type].write_offset,
		  fragment_size);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	si = pebi->pebc->parent_si;
	area = &pebi->current_log.area[area_type];
	area_folios = &area->array;

	if (area_type == SSDFS_LOG_BLK_DESC_AREA) {
		is_compressed = pebi->current_log.blk2off_flags &
					SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION;
		if (is_compressed)
			write_offset = area->compressed_offset;
		else
			write_offset = area->write_offset;
	} else {
		write_offset = area->write_offset;
	}

	BUG_ON(fragment_size > (2 * fsi->pagesize));

	logical_blk_start = write_offset >> fsi->log_pagesize;
	logical_blk_end = write_offset + fragment_size + fsi->pagesize - 1;
	logical_blk_end >>= fsi->log_pagesize;

	folio_start = logical_blk_start << fsi->log_pagesize;
	folio_start /= area_folios->folio_size;
	folio_end = logical_blk_end << fsi->log_pagesize;
	folio_end /= area_folios->folio_size;

	do {
		folio = ssdfs_folio_array_get_folio(area_folios, folio_start);
		if (IS_ERR_OR_NULL(folio))
			break;
		else {
			folio_start++;
			ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */
		}
	} while (folio_start < folio_end);

	if (folio_start >= folio_end) {
		SSDFS_DBG("log doesn't need to grow\n");
		return 0;
	}

	logical_blks = logical_blk_end - logical_blk_start;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("area_folios->folio_size %zu, fsi->pagesize %u, "
		  "folio_start %lu, folio_end %lu, "
		  "logical_blk_start %lu, logical_blk_end %lu, "
		  "logical_blks %u\n",
		  area_folios->folio_size, fsi->pagesize,
		  folio_start, folio_end,
		  logical_blk_start, logical_blk_end,
		  logical_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	reserved_blocks = pebi->current_log.reserved_blocks;

	if (area_type == SSDFS_LOG_BLK_DESC_AREA) {
		unsigned long allocated_folios =
			ssdfs_folio_array_get_folios_count(area_folios);

		if ((reserved_blocks/2) > allocated_folios) {
			need_decrease_free_data_blocks = false;
			goto allocate_folio;
		}
	}

	log_strategy = is_log_partial(pebi);
	free_data_blocks = pebi->current_log.free_data_blocks;
	min_log_blocks = ssdfs_peb_estimate_min_partial_log_pages(pebi);
	footer_blocks = ssdfs_peb_log_footer_metapages(pebi);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("min_log_blocks %u, footer_blocks %u, "
		  "log_strategy %#x, free_data_blocks %u, "
		  "reserved_blocks %u\n",
		  min_log_blocks, footer_blocks,
		  log_strategy, free_data_blocks,
		  reserved_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	if (logical_blks <= free_data_blocks) {
		/*
		 * Continue logic.
		 */
	} else if (logical_blks <= (free_data_blocks + footer_blocks) &&
		   reserved_blocks >= min_log_blocks) {
		switch (log_strategy) {
		case SSDFS_START_FULL_LOG:
		case SSDFS_FINISH_FULL_LOG:
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("new_block_count %u > free_data_blocks %u\n",
				  logical_blks,
				  pebi->current_log.free_data_blocks);
#endif /* CONFIG_SSDFS_DEBUG */
			return -ENOSPC;

		case SSDFS_START_PARTIAL_LOG:
			pebi->current_log.free_data_blocks += footer_blocks;
			pebi->current_log.reserved_blocks -= footer_blocks;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("use footer block for data: "
				  "free_data_blocks %u, reserved_blocks %u\n",
				  pebi->current_log.free_data_blocks,
				  pebi->current_log.reserved_blocks);
#endif /* CONFIG_SSDFS_DEBUG */
			break;

		case SSDFS_CONTINUE_PARTIAL_LOG:
		case SSDFS_FINISH_PARTIAL_LOG:
			/* no free space available */

		default:
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("new_block_count %u > free_data_blocks %u\n",
				  logical_blks,
				  pebi->current_log.free_data_blocks);
#endif /* CONFIG_SSDFS_DEBUG */
			return -ENOSPC;
		}
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("new_block_count %u > free_data_blocks %u\n",
			  logical_blks,
			  pebi->current_log.free_data_blocks);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENOSPC;
	}

allocate_folio:
	for (; folio_start < folio_end; folio_start++) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio_index %lu, current_log.free_data_blocks %u\n",
			  folio_start, pebi->current_log.free_data_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

		folio = ssdfs_folio_array_grab_folio(area_folios, folio_start);
		if (IS_ERR_OR_NULL(folio)) {
			SSDFS_ERR("fail to add folio %lu into area %#x space\n",
				  folio_start, area_type);
			return -ENOMEM;
		}

		__ssdfs_memzero_folio(folio, 0, folio_size(folio),
				      folio_size(folio));

		ssdfs_folio_put(folio);
		ssdfs_folio_unlock(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */
	}

	if (!need_decrease_free_data_blocks) {
		if (area_type == SSDFS_LOG_BLK_DESC_AREA) {
			/*
			 * We already reserved logical blocks
			 * for metadata. Skip subtraction of
			 * calculated metadata logical blocks
			 * from free data blocks.
			 */
		} else
			BUG();
	} else
		pebi->current_log.free_data_blocks -= logical_blks;

	if (area_type == SSDFS_LOG_BLK_DESC_AREA)
		metadata_blocks = logical_blks;

	if (metadata_blocks > 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("metadata_blocks %u\n",
			  metadata_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_segment_blk_bmap_reserve_metapages(&si->blk_bmap,
								pebi,
								metadata_blocks);
		if (err == -ENOSPC) {
			/*
			 * The goal of reservation is to decrease the number of
			 * free logical blocks because some PEB's space is used
			 * for the metadata. Such decreasing prevents from
			 * allocation of logical blocks out of physically
			 * available space in the PEB. However, if no space
			 * for reservation but there are some physical pages
			 * for logs creation then the operation of reservation
			 * can be simply ignored. Because, current log's
			 * metadata structure manages the real available
			 * space in the PEB.
			 */
			err = 0;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to reserve metadata blocks: "
				  "count %u, err %d\n",
				  metadata_blocks, err);
			return err;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb %llu, current_log.free_data_blocks %u, "
		  "area_type %#x, area.write_offset %u, "
		  "fragment_size %u\n",
		  pebi->peb_id,
		  pebi->current_log.free_data_blocks,
		  area_type,
		  pebi->current_log.area[area_type].write_offset,
		  fragment_size);

	for (i = 0; i < SSDFS_LOG_AREA_MAX; i++) {
		SSDFS_DBG("AREA[%d]: write_offset %u, "
			  "folios_count %lu\n",
			  i,
			  pebi->current_log.area[i].write_offset,
			  pebi->current_log.area[i].array.folios_count);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_peb_store_fragment() - store fragment into page cache
 * @from: fragment source descriptor
 * @to: fragment destination descriptor [in|out]
 *
 * This function tries to store fragment into log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EAGAIN     - fail to store fragment into available space.
 */
static
int ssdfs_peb_store_fragment(struct ssdfs_fragment_source *from,
			     struct ssdfs_fragment_destination *to)
{
	int compr_type;
	unsigned char *src;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!from || !to);
	BUG_ON(!from->page || !to->store || !to->desc);
	BUG_ON((from->start_offset + from->data_bytes) > PAGE_SIZE);
	BUG_ON(from->fragment_type <= SSDFS_UNKNOWN_FRAGMENT_TYPE ||
		from->fragment_type >= SSDFS_FRAGMENT_DESC_MAX_TYPE);
	BUG_ON(from->fragment_flags & ~SSDFS_FRAGMENT_DESC_FLAGS_MASK);
	BUG_ON(to->free_space > PAGE_SIZE);

	SSDFS_DBG("page %p, start_offset %u, data_bytes %zu, "
		  "sequence_id %u, fragment_type %#x, fragment_flags %#x, "
		  "write_offset %u, store %p, free_space %zu\n",
		  from->page, from->start_offset, from->data_bytes,
		  from->sequence_id, from->fragment_type,
		  from->fragment_flags,
		  to->write_offset, to->store, to->free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	if (from->data_bytes == 0) {
		SSDFS_WARN("from->data_bytes == 0\n");
		return 0;
	}

	if (to->free_space == 0) {
		SSDFS_WARN("to->free_space is not enough\n");
		return -EAGAIN;
	}

	switch (from->fragment_type) {
	case SSDFS_FRAGMENT_UNCOMPR_BLOB:
		compr_type = SSDFS_COMPR_NONE;
		break;
	case SSDFS_FRAGMENT_ZLIB_BLOB:
		compr_type = SSDFS_COMPR_ZLIB;
		break;
	case SSDFS_FRAGMENT_LZO_BLOB:
		compr_type = SSDFS_COMPR_LZO;
		break;
	case SSDFS_FRAGMENT_LZ4_BLOB:
		compr_type = SSDFS_COMPR_LZ4;
		break;
	case SSDFS_FRAGMENT_ZSTD_BLOB:
		compr_type = SSDFS_COMPR_ZSTD;
		break;
	default:
		BUG();
	};

	if (!ssdfs_can_compress_data(from->page, from->data_bytes)) {
		compr_type = SSDFS_COMPR_NONE;
		from->fragment_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;
	}

	to->compr_size = to->free_space;

	src = kmap_local_page(from->page);
	src += from->start_offset;
	to->desc->checksum = ssdfs_crc32_le(src, from->data_bytes);
	err = ssdfs_compress(compr_type, src, to->store,
			     &from->data_bytes, &to->compr_size);
	kunmap_local(src);

	if (err == -E2BIG || err == -EOPNOTSUPP) {
		BUG_ON(from->data_bytes > PAGE_SIZE);
		BUG_ON(from->data_bytes > to->free_space);

		from->fragment_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;

		src = kmap_local_page(from->page);
		err = ssdfs_memcpy(to->store, 0, to->free_space,
				   src, from->start_offset, PAGE_SIZE,
				   from->data_bytes);
		kunmap_local(src);

		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: err %d\n", err);
			return err;
		}

		to->compr_size = from->data_bytes;
	} else if (err) {
		SSDFS_ERR("fail to compress fragment: "
			  "data_bytes %zu, free_space %zu, err %d\n",
			  from->data_bytes, to->free_space, err);
		return err;
	}

	BUG_ON(to->area_offset > to->write_offset);
	to->desc->offset = cpu_to_le32(to->write_offset - to->area_offset);

#ifdef CONFIG_SSDFS_DEBUG
	WARN_ON(to->compr_size > U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
	to->desc->compr_size = cpu_to_le16((u16)to->compr_size);

#ifdef CONFIG_SSDFS_DEBUG
	WARN_ON(from->data_bytes > U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
	to->desc->uncompr_size = cpu_to_le16((u16)from->data_bytes);

#ifdef CONFIG_SSDFS_DEBUG
	WARN_ON(from->sequence_id >= U8_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
	to->desc->sequence_id = from->sequence_id;
	to->desc->magic = SSDFS_FRAGMENT_DESC_MAGIC;
	to->desc->type = from->fragment_type;
	to->desc->flags = from->fragment_flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("offset %u, compr_size %u, "
		  "uncompr_size %u, checksum %#x\n",
		  to->desc->offset,
		  to->desc->compr_size,
		  to->desc->uncompr_size,
		  le32_to_cpu(to->desc->checksum));
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_define_stream_fragments_count() - calculate fragments count
 * @start_offset: offset byte stream in bytes
 * @data_bytes: size of stream in bytes
 *
 * This function calculates count of fragments of byte stream.
 * The byte stream is part of memory page or it can be distributed
 * between several memory pages. One fragment can't be greater
 * than memory page (PAGE_SIZE) in bytes. Logic of this
 * function calculates count of parts are divided between
 * memory pages.
 */
static inline
u16 ssdfs_define_stream_fragments_count(u32 start_offset,
					u32 data_bytes)
{
	u16 count = 0;
	u32 partial_offset;
	u32 front_part;

	if (data_bytes == 0)
		return 0;

	partial_offset = start_offset % PAGE_SIZE;
	front_part = PAGE_SIZE - partial_offset;
	front_part = min_t(u32, front_part, data_bytes);

	if (front_part < data_bytes) {
		count++;
		data_bytes -= front_part;
	}

	count += (data_bytes + PAGE_SIZE - 1) >> PAGE_SHIFT;

	return count;
}

/*
 * ssdfs_peb_store_data_block_fragment() - store data block's fragment
 * @pebi: pointer on PEB object
 * @from: fragment source descriptor
 * @write_offset: write offset
 * @type: area type
 * @desc: pointer on fragment descriptor
 *
 * This function tries to store data block's fragment into log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - fail to get memory page.
 * %-EAGAIN     - unable to store data fragment.
 */
static
int ssdfs_peb_store_data_block_fragment(struct ssdfs_peb_info *pebi,
					struct ssdfs_fragment_source *from,
					u32 write_offset,
					int type,
					struct ssdfs_fragment_desc *desc)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_fragment_destination to;
	struct folio *folio;
	pgoff_t index;
	u32 offset;
	u32 written_bytes = 0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !from);
	BUG_ON(type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("from->page %p, from->start_offset %u, "
		  "from->data_bytes %zu, from->sequence_id %u, "
		  "write_offset %u, type %#x\n",
		  from->page, from->start_offset, from->data_bytes,
		  from->sequence_id, write_offset, type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	to.area_offset = 0;
	to.write_offset = write_offset;

	to.store = ssdfs_flush_kzalloc(PAGE_SIZE, GFP_KERNEL);
	if (!to.store) {
		SSDFS_ERR("fail to allocate buffer for fragment\n");
		return -ENOMEM;
	}

	to.free_space = PAGE_SIZE;
	to.compr_size = 0;
	to.desc = desc;

	err = ssdfs_peb_store_fragment(from, &to);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to store data fragment: "
			  "write_offset %u, dst_free_space %zu\n",
			  write_offset, to.free_space);
#endif /* CONFIG_SSDFS_DEBUG */
		goto free_compr_buffer;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to store fragment: "
			  "sequence_id %u, write_offset %u, err %d\n",
			  from->sequence_id, write_offset, err);
		goto free_compr_buffer;
	}

	BUG_ON(to.compr_size == 0);

	do {
		struct ssdfs_folio_array *area_folios;
		u32 size;

		area_folios = &pebi->current_log.area[type].array;

		offset = to.write_offset + written_bytes;
		/*
		 * ssdfs_peb_grow_log_area() defines the range of folios
		 * starting from area's write_offset that is equal to
		 * to.write_offset and it is not changed till the whole
		 * fragment is stored. So, the size has to be the whole
		 * size of stored (compressed) fragment. The remaining size
		 * of fragment cannot be used here because the range will
		 * not include the next folio (@index) if the fragment
		 * crosses the boundary of logical block.
		 */
		size = to.compr_size;
		index = offset / area_folios->folio_size;

		folio = ssdfs_peb_grab_area_folio(pebi, area_folios, type,
						  index, size);
		if (IS_ERR_OR_NULL(folio)) {
			err = (folio == NULL ? -ERANGE : PTR_ERR(folio));
			if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("log is full: "
					  "folio %lu, area %#x\n",
					  index, type);
#endif /* CONFIG_SSDFS_DEBUG */
			} else {
				SSDFS_ERR("fail to get folio %lu for area %#x\n",
					  index, type);
			}
			goto free_compr_buffer;
		}

		offset %= folio_size(folio);
		size = folio_size(folio) - offset;
		size = min_t(u32, size, to.compr_size - written_bytes);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio_index %lu, folio->index %lu, "
			  "offset %u, size %u, written_bytes %u\n",
			  index, folio->index, offset,
			  size, written_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

		err = __ssdfs_memcpy_to_folio(folio,
					      offset, folio_size(folio),
					      to.store,
					      written_bytes, to.free_space,
					      size);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: err %d\n", err);
			goto finish_copy;
		}

		folio_mark_uptodate(folio);

		err = ssdfs_folio_array_set_folio_dirty(area_folios,
							index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: "
				  "err %d\n",
				  index, err);
		}

finish_copy:
		ssdfs_folio_unlock(folio);
		ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

		if (err)
			goto free_compr_buffer;

		written_bytes += size;
	} while (written_bytes < to.compr_size);

free_compr_buffer:
	ssdfs_flush_kfree(to.store);

	return err;
}

/*
 * ssdfs_peb_store_block_state_desc() - store block state descriptor
 * @pebi: pointer on PEB object
 * @write_offset: write offset
 * @type: area type
 * @desc: pointer on block state descriptor
 * @array: fragment descriptors array
 * @array_size: number of items in array
 *
 * This function tries to store block state descriptor into log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - fail to get memory page.
 */
static
int ssdfs_peb_store_block_state_desc(struct ssdfs_peb_info *pebi,
				     u32 write_offset,
				     int type,
				     struct ssdfs_block_state_descriptor *desc,
				     struct ssdfs_fragment_desc *array,
				     u32 array_size)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_folio_array *area_folios;
	struct ssdfs_smart_folio folio;
	unsigned char *kaddr;
	size_t desc_size = sizeof(struct ssdfs_block_state_descriptor);
	size_t table_size = sizeof(struct ssdfs_fragment_desc) * array_size;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(!desc || !array);
	BUG_ON(array_size == 0);
	BUG_ON(type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("write_offset %u, type %#x, desc %p, "
		  "array %p, array_size %u\n",
		  write_offset, type, desc, array, array_size);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	area_folios = &pebi->current_log.area[type].array;

	err = SSDFS_OFF2FOLIO(area_folios->folio_size,
			      write_offset, &folio.desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert offset into folio: "
			  "write_offset %u, err %d\n",
			  write_offset, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!IS_SSDFS_OFF2FOLIO_VALID(&folio.desc));
#endif /* CONFIG_SSDFS_DEBUG */

	folio.ptr = ssdfs_folio_array_get_folio_locked(area_folios,
							folio.desc.folio_index);
	if (IS_ERR_OR_NULL(folio.ptr)) {
		err = folio.ptr == NULL ? -ERANGE : PTR_ERR(folio.ptr);
		SSDFS_ERR("fail to get folio %u for area %#x\n",
			  folio.desc.folio_index, type);
		return err;
	}

	kaddr = kmap_local_folio(folio.ptr, folio.desc.page_offset);

	err = ssdfs_memcpy(kaddr, folio.desc.offset_inside_page, PAGE_SIZE,
			   desc, 0, desc_size,
			   desc_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: err %d\n", err);
		goto fail_copy;
	}

	err = ssdfs_memcpy(kaddr,
			   folio.desc.offset_inside_page + desc_size, PAGE_SIZE,
			   array,
			   0, table_size,
			   table_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: err %d\n", err);
		goto fail_copy;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("write_offset %u, "
		  "desc_size %zu, table_size %zu\n",
		  write_offset, desc_size, table_size);
	SSDFS_DBG("BLOCK STATE DESC AREA DUMP:\n");
	print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
			     kaddr, PAGE_SIZE);
	SSDFS_DBG("\n");
#endif /* CONFIG_SSDFS_DEBUG */

fail_copy:
	flush_dcache_folio(folio.ptr);
	kunmap_local(kaddr);

	if (unlikely(err))
		goto finish_copy;

	folio_mark_uptodate(folio.ptr);

	err = ssdfs_folio_array_set_folio_dirty(area_folios,
						folio.desc.folio_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set folio %u dirty: "
			  "err %d\n",
			  folio.desc.folio_index, err);
	}

finish_copy:
	ssdfs_folio_unlock(folio.ptr);
	ssdfs_folio_put(folio.ptr);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio.ptr, folio_ref_count(folio.ptr));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_peb_store_byte_stream_in_main_area() - store byte stream into main area
 * @pebi: pointer on PEB object
 * @stream: byte stream descriptor
 * @cno: checkpoint
 * @parent_snapshot: parent snapshot number
 *
 * This function tries to store store data block of some size
 * from pagevec into main area.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_byte_stream_in_main_area(struct ssdfs_peb_info *pebi,
				struct ssdfs_byte_stream_descriptor *stream,
				u64 cno,
				u64 parent_snapshot)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_area *area;
	int area_type = SSDFS_LOG_MAIN_AREA;
	struct ssdfs_fragment_desc cur_desc = {0};
	struct folio_batch *batch;
	int fragment_index = 0;
	u16 fragments;
	u32 written_bytes = 0;
	int i;
#ifdef CONFIG_SSDFS_DEBUG
	void *kaddr;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !stream);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!stream->blk_state);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, "
		  "write_offset %u, "
		  "stream->start_offset %u, stream->data_bytes %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.area[area_type].write_offset,
		  stream->start_offset, stream->data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	batch = &stream->blk_state->new_state.batch;

	if (folio_batch_count(batch) == 0) {
		SSDFS_ERR("empty stream batch\n");
		return -EINVAL;
	}

	area = &pebi->current_log.area[area_type];

	fragments = ssdfs_define_stream_fragments_count(stream->start_offset,
							stream->data_bytes);
	if (fragments == 0) {
		SSDFS_ERR("invalid fragments count %u\n", fragments);
		return -ERANGE;
	}

	stream->write_offset = area->write_offset;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("write_offset %u\n", area->write_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < folio_batch_count(batch); i++) {
		struct ssdfs_fragment_source from;
		struct folio *folio;
		u32 write_offset;
		u32 folio_processed_bytes = 0;
		int page_index = 0;

		if (written_bytes >= stream->data_bytes) {
			SSDFS_ERR("written_bytes %u >= data_bytes %u\n",
				  written_bytes, stream->data_bytes);
			err = -ERANGE;
			goto finish_store_byte_stream;
		}

		folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);

		SSDFS_DBG("stream->start_offset %u, "
			  "folio_size %zu, page_index %d\n",
			  stream->start_offset,
			  folio_size(folio),
			  page_index);
#endif /* CONFIG_SSDFS_DEBUG */

		do {
			from.page = folio_page(folio, page_index);

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!from.page);

			kaddr = kmap_local_page(from.page);
			SSDFS_DBG("PAGE DUMP: "
				  "folio_index %d, page_index %d\n",
				  i, page_index);
			print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
					     kaddr,
					     PAGE_SIZE);
			SSDFS_DBG("\n");
			kunmap_local(kaddr);
#endif /* CONFIG_SSDFS_DEBUG */

			from.start_offset = written_bytes % PAGE_SIZE;
			from.data_bytes = min_t(u32, PAGE_SIZE,
						stream->data_bytes -
							written_bytes);
			from.sequence_id = fragment_index;
			from.fragment_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;
			from.fragment_flags = 0;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("from.start_offset %u, from.data_bytes %zu, "
				  "page_index %d\n",
				  from.start_offset, from.data_bytes,
				  page_index);
#endif /* CONFIG_SSDFS_DEBUG */

try_get_next_page:
			write_offset = area->write_offset;
			err = ssdfs_peb_store_data_block_fragment(pebi, &from,
								  write_offset,
								  area_type,
								  &cur_desc);

			if (err == -EAGAIN) {
				u32 page_off = write_offset % PAGE_SIZE;
				u32 rest = PAGE_SIZE - page_off;

				if (page_off == 0)
					goto finish_store_byte_stream;

#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("try to get next page: "
					  "write_offset %u, free_space %u\n",
					  write_offset, rest);
#endif /* CONFIG_SSDFS_DEBUG */

				area->write_offset += rest;
				goto try_get_next_page;
			}

			if (err) {
				SSDFS_ERR("fail to store fragment: "
					  "sequence_id %u, write_offset %u, "
					  "err %d\n",
					  from.sequence_id,
					  area->write_offset,
					  err);
				goto finish_store_byte_stream;
			}

			folio_processed_bytes += PAGE_SIZE;
			page_index++;

			written_bytes += from.data_bytes;
			area->write_offset += le16_to_cpu(cur_desc.compr_size);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("written_bytes %u, write_offset %u\n",
				  written_bytes, area->write_offset);
#endif /* CONFIG_SSDFS_DEBUG */
		} while (folio_processed_bytes < folio_size(folio));

		if (fragment_index >= fragments)
			break;

		fragment_index++;
	}

	stream->compr_bytes = area->write_offset;

finish_store_byte_stream:
	if (err)
		area->write_offset = 0;

	return err;
}

static
int ssdfs_peb_define_metadata_space(struct ssdfs_peb_info *pebi,
				    int area_type,
				    u32 start_offset,
				    u32 data_bytes,
				    u32 *metadata_offset,
				    u32 *metadata_space)
{
	struct ssdfs_peb_area *area;
	u16 fragments;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!metadata_offset || !metadata_space);

	SSDFS_DBG("seg %llu, peb %llu, "
		  "area_type %#x, write_offset %u, "
		  "start_offset %u, data_bytes %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  area_type,
		  pebi->current_log.area[area_type].write_offset,
		  start_offset, data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	area = &pebi->current_log.area[area_type];

	*metadata_offset = area->write_offset;
	*metadata_space = sizeof(struct ssdfs_block_state_descriptor);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("metadata_offset %u, metadata_space %u\n",
		  *metadata_offset, *metadata_space);
#endif /* CONFIG_SSDFS_DEBUG */

	fragments = ssdfs_define_stream_fragments_count(start_offset,
							data_bytes);
	if (fragments == 0) {
		SSDFS_ERR("invalid fragments count %u\n", fragments);
		return -ERANGE;
	}

	*metadata_space += fragments * sizeof(struct ssdfs_fragment_desc);
	*metadata_offset = ssdfs_peb_correct_area_write_offset(*metadata_offset,
							       *metadata_space);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fragments %u, metadata_offset %u, metadata_space %u\n",
		  fragments, *metadata_offset, *metadata_space);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_peb_store_byte_stream() - store byte stream into log
 * @pebi: pointer on PEB object
 * @stream: byte stream descriptor
 * @area_type: area type
 * @fragment_type: fragment type
 * @cno: checkpoint
 * @parent_snapshot: parent snapshot number
 *
 * This function tries to store store data block of some size
 * from pagevec into log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENOMEM     - fail to allocate memory.
 */
static
int ssdfs_peb_store_byte_stream(struct ssdfs_peb_info *pebi,
				struct ssdfs_byte_stream_descriptor *stream,
				int area_type,
				int fragment_type,
				u64 cno,
				u64 parent_snapshot)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_block_state_descriptor state_desc;
	struct ssdfs_fragment_desc cur_desc = {0};
	struct ssdfs_peb_area *area;
	struct ssdfs_fragment_desc *array = NULL;
	struct folio_batch *batch;
	u16 fragments;
	int fragment_index = 0;
	u32 metadata_offset;
	u32 metadata_space;
	u32 written_bytes = 0;
	int i;
#ifdef CONFIG_SSDFS_DEBUG
	void *kaddr;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !stream);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!stream->blk_state);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	batch = &stream->blk_state->new_state.batch;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(fragment_type <= SSDFS_UNKNOWN_FRAGMENT_TYPE ||
		fragment_type >= SSDFS_FRAGMENT_DESC_MAX_TYPE);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, "
		  "area_type %#x, fragment_type %#x, write_offset %u, "
		  "stream->start_offset %u, stream->data_bytes %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  area_type, fragment_type,
		  pebi->current_log.area[area_type].write_offset,
		  stream->start_offset, stream->data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	if (folio_batch_count(batch) == 0) {
		SSDFS_ERR("empty stream batch\n");
		return -EINVAL;
	}

	area = &pebi->current_log.area[area_type];

	fragments = ssdfs_define_stream_fragments_count(stream->start_offset,
							stream->data_bytes);
	if (fragments == 0) {
		SSDFS_ERR("invalid fragments count %u\n", fragments);
		return -ERANGE;
	} else if (fragments > 1) {
		array = ssdfs_flush_kcalloc(fragments,
				      sizeof(struct ssdfs_fragment_desc),
				      GFP_KERNEL);
		if (!array) {
			SSDFS_ERR("fail to allocate fragment desc array: "
				  "fragments %u\n",
				  fragments);
			return -ENOMEM;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fragments %u, start_offset %u, data_bytes %u\n",
		  fragments, stream->start_offset, stream->data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_define_metadata_space(pebi, area_type,
						stream->start_offset,
						stream->data_bytes,
						&metadata_offset,
						&metadata_space);
	if (err) {
		SSDFS_ERR("fail to define metadata space: err %d\n",
			  err);
		goto free_array;
	}

	stream->write_offset = area->write_offset = metadata_offset;
	area->write_offset += metadata_space;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("write_offset %u\n", area->write_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < folio_batch_count(batch); i++) {
		struct ssdfs_fragment_source from;
		struct folio *folio;
		u32 write_offset;
		u32 folio_processed_bytes = 0;
		int page_index = 0;

		if (written_bytes >= stream->data_bytes) {
			SSDFS_ERR("written_bytes %u >= data_bytes %u\n",
				  written_bytes, stream->data_bytes);
			err = -ERANGE;
			goto free_array;
		}

		folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);

		SSDFS_DBG("stream->start_offset %u, "
			  "folio_index %d, "
			  "folio_size %zu, batch_count %u\n",
			  stream->start_offset,
			  i, folio_size(folio),
			  folio_batch_count(batch));
		SSDFS_DBG("stream->start_offset %u, "
			  "folio_size %zu, page_index %d\n",
			  stream->start_offset,
			  folio_size(folio),
			  page_index);
#endif /* CONFIG_SSDFS_DEBUG */

		do {
			from.page = folio_page(folio, page_index);

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!from.page);

			kaddr = kmap_local_page(from.page);
			SSDFS_DBG("PAGE DUMP: "
				  "folio_index %d, page_index %d\n",
				  i, page_index);
			print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
					     kaddr,
					     PAGE_SIZE);
			SSDFS_DBG("\n");
			kunmap_local(kaddr);
#endif /* CONFIG_SSDFS_DEBUG */

			from.start_offset = written_bytes % PAGE_SIZE;
			from.data_bytes = min_t(u32, PAGE_SIZE,
						stream->data_bytes -
							written_bytes);
			from.sequence_id = fragment_index;
			from.fragment_type = fragment_type;
			from.fragment_flags = SSDFS_FRAGMENT_HAS_CSUM;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("from.start_offset %u, from.data_bytes %zu, "
				  "page_index %d\n",
				  from.start_offset, from.data_bytes,
				  page_index);
#endif /* CONFIG_SSDFS_DEBUG */

try_get_next_page:
			write_offset = area->write_offset;
			err = ssdfs_peb_store_data_block_fragment(pebi, &from,
								  write_offset,
								  area_type,
								  &cur_desc);

			if (err == -EAGAIN) {
				u32 page_off = write_offset % PAGE_SIZE;
				u32 rest = PAGE_SIZE - page_off;

				if (page_off == 0)
					goto free_array;

#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("try to get next page: "
					  "write_offset %u, free_space %u\n",
					  write_offset, rest);
#endif /* CONFIG_SSDFS_DEBUG */

				area->write_offset += rest;
				goto try_get_next_page;
			}

			if (err) {
				SSDFS_ERR("fail to store fragment: "
					  "sequence_id %u, write_offset %u, "
					  "err %d\n",
					  from.sequence_id,
					  area->write_offset,
					  err);
				goto free_array;
			}

			if (array) {
				ssdfs_memcpy(&array[fragment_index],
					0, sizeof(struct ssdfs_fragment_desc),
					&cur_desc,
					0, sizeof(struct ssdfs_fragment_desc),
					sizeof(struct ssdfs_fragment_desc));
			} else if (fragment_index > 0)
				BUG();

			folio_processed_bytes += PAGE_SIZE;
			page_index++;

			written_bytes += from.data_bytes;
			area->write_offset += le16_to_cpu(cur_desc.compr_size);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("written_bytes %u, write_offset %u\n",
				  written_bytes, area->write_offset);
#endif /* CONFIG_SSDFS_DEBUG */

			if (written_bytes > stream->data_bytes) {
				SSDFS_ERR("written_bytes %u >= data_bytes %u\n",
					  written_bytes, stream->data_bytes);
				err = -ERANGE;
				goto free_array;
			} else if (written_bytes == stream->data_bytes) {
				/* finish storing data */
				goto prepare_chain_header;
			}

			if (fragment_index >= fragments)
				break;

			fragment_index++;
		} while (folio_processed_bytes < folio_size(folio));
	}

prepare_chain_header:
	stream->compr_bytes =
		area->write_offset - (metadata_offset + metadata_space);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("write_offset %u, metadata_offset %u, metadata_space %u\n",
		  area->write_offset, metadata_offset, metadata_space);
#endif /* CONFIG_SSDFS_DEBUG */

	state_desc.cno = cpu_to_le64(cno);
	state_desc.parent_snapshot = cpu_to_le64(parent_snapshot);

	state_desc.chain_hdr.compr_bytes = cpu_to_le32(stream->compr_bytes);
	state_desc.chain_hdr.uncompr_bytes = cpu_to_le32(written_bytes);
	state_desc.chain_hdr.fragments_count = cpu_to_le16(fragments);
	state_desc.chain_hdr.desc_size =
			cpu_to_le16(sizeof(struct ssdfs_fragment_desc));
	state_desc.chain_hdr.magic = SSDFS_CHAIN_HDR_MAGIC;
	state_desc.chain_hdr.type = SSDFS_BLK_STATE_CHAIN_HDR;
	state_desc.chain_hdr.flags = 0;

	if (array) {
		err = ssdfs_peb_store_block_state_desc(pebi, metadata_offset,
							area_type, &state_desc,
							array, fragments);
	} else {
		err = ssdfs_peb_store_block_state_desc(pebi, metadata_offset,
							area_type, &state_desc,
							&cur_desc, 1);
	}

	if (unlikely(err)) {
		SSDFS_ERR("fail to store block state descriptor: "
			  "write_offset %u, area_type %#x, err %d\n",
			  metadata_offset, area_type, err);
		goto free_array;
	}

free_array:
	if (array)
		ssdfs_flush_kfree(array);

	if (err)
		area->write_offset = metadata_offset;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, "
		  "area_type %#x, fragment_type %#x, write_offset %u, "
		  "stream->start_offset %u, stream->data_bytes %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  area_type, fragment_type,
		  pebi->current_log.area[area_type].write_offset,
		  stream->start_offset, stream->data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * is_area_empty() - check that area is empty
 * @pebi: pointer on PEB object
 * @area_type: area type
 */
static inline
bool is_area_empty(struct ssdfs_peb_info *pebi, int area_type)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_log *current_log;
	struct ssdfs_peb_area *area;
	unsigned long folios_count;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("area_type %#x\n", area_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	current_log = &pebi->current_log;
	area = &current_log->area[area_type];

	down_read(&area->array.lock);
	folios_count = area->array.folios_count;
	up_read(&area->array.lock);

	return folios_count == 0;
}

/*
 * ssdfs_area_free_space() - calculate area's free space
 * @pebi: pointer on PEB object
 * @area_type: area type
 */
static
u32 ssdfs_area_free_space(struct ssdfs_peb_info *pebi, int area_type)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_log *current_log;
	struct ssdfs_peb_area *area;
	u32 write_offset;
	u32 folio_index;
	unsigned long folios_count;
	u32 free_space = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("area_type %#x\n", area_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	current_log = &pebi->current_log;
	area = &current_log->area[area_type];

	write_offset = area->write_offset;

	down_read(&area->array.lock);
	folio_index = write_offset / area->array.folio_size;
	folios_count = area->array.folios_count;
	up_read(&area->array.lock);

	if (folio_index < folios_count)
		free_space += fsi->pagesize - (write_offset % fsi->pagesize);

	free_space += current_log->free_data_blocks * fsi->pagesize;

	/*
	 * Reserved logical blocks could be used for segment header
	 * and log footer. However, partial log header is
	 * the special combination of segment header and
	 * log footer. Usually, latest log has to be ended
	 * by the log footer. However, it could be used
	 * only partial log header if it needs to use
	 * the reserved space for log footer by user data.
	 */
	free_space += (current_log->reserved_blocks - 1) * fsi->pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("current_log->free_data_blocks %u, "
		  "current_log->reserved_blocks %u, "
		  "write_offset %u, free_space %u\n",
		  current_log->free_data_blocks,
		  current_log->reserved_blocks,
		  write_offset, free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	return free_space;
}

/*
 * can_area_add_fragment() - do we can store fragment into area?
 * @pebi: pointer on PEB object
 * @area_type: area type
 * @fragment_size: size of fragment
 *
 * This function checks that we can add fragment into
 * free space of requested area.
 */
static
bool can_area_add_fragment(struct ssdfs_peb_info *pebi, int area_type,
			   u32 fragment_size)
{
	u32 write_offset;
	u32 free_space;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(fragment_size == 0);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("area_type %#x, fragment_size %u\n",
		  area_type, fragment_size);
#endif /* CONFIG_SSDFS_DEBUG */

	write_offset = pebi->current_log.area[area_type].write_offset;
	free_space = ssdfs_area_free_space(pebi, area_type);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("write_offset %u, free_space %u\n",
		  write_offset, free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	return fragment_size <= free_space;
}

/*
 * has_current_block_free_space() - check current area's logical block
 * @pebi: pointer on PEB object
 * @area_type: area type
 * @fragment_size: size of fragment
 *
 * This function checks that we can add fragment into
 * free space of current logical block.
 */
static
bool has_current_block_free_space(struct ssdfs_peb_info *pebi,
				  int area_type,
				  u32 fragment_size)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_log *current_log;
	struct ssdfs_peb_area *area;
	struct ssdfs_folio_array *area_folios;
	struct folio *folio;
	bool is_space_enough, is_folio_available;
	u32 write_offset;
	pgoff_t folio_index;
	unsigned long folios_count;
	u32 free_space = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(fragment_size == 0);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("area_type %#x, fragment_size %u\n",
		  area_type, fragment_size);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	current_log = &pebi->current_log;
	area = &current_log->area[area_type];

	write_offset = area->write_offset;

	down_read(&area->array.lock);
	folio_index = write_offset / area->array.folio_size;
	folios_count = area->array.folios_count;
	up_read(&area->array.lock);

	if (folio_index < folios_count)
		free_space += fsi->pagesize - (write_offset % fsi->pagesize);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("write_offset %u, free_space %u\n",
		  write_offset, free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	is_space_enough = fragment_size <= free_space;

	area_folios = &area->array;
	folio = ssdfs_folio_array_get_folio(area_folios, folio_index);
	if (IS_ERR_OR_NULL(folio))
		is_folio_available = false;
	else {
		is_folio_available = true;
		ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("is_space_enough %#x, is_folio_available %#x\n",
		  is_space_enough, is_folio_available);
#endif /* CONFIG_SSDFS_DEBUG */

	return is_space_enough && is_folio_available;
}

/*
 * ssdfs_peb_get_area_free_frag_desc() - get free fragment descriptor
 * @pebi: pointer on PEB object
 * @area_type: area type
 *
 * This function tries to get next vacant fragment descriptor
 * from block table.
 *
 * RETURN:
 * [success] - pointer on vacant fragment descriptor.
 * [failure] - NULL (block table is full).
 */
static
struct ssdfs_fragment_desc *
ssdfs_peb_get_area_free_frag_desc(struct ssdfs_peb_info *pebi, int area_type)
{
	struct ssdfs_area_block_table *table;
	u16 vacant_item;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (area_type) {
	case SSDFS_LOG_MAIN_AREA:
	case SSDFS_LOG_DIFFS_AREA:
	case SSDFS_LOG_JOURNAL_AREA:
		/* these areas haven't area block table */
		SSDFS_DBG("area block table doesn't be created\n");
		return ERR_PTR(-ERANGE);

	case SSDFS_LOG_BLK_DESC_AREA:
		/* store area block table */
		break;

	default:
		BUG();
	};

	table = &pebi->current_log.area[area_type].metadata.area.blk_desc.table;
	vacant_item = le16_to_cpu(table->chain_hdr.fragments_count);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("area_type %#x, vacant_item %u\n",
		  area_type, vacant_item);
#endif /* CONFIG_SSDFS_DEBUG */

	BUG_ON(vacant_item > SSDFS_BLK_TABLE_MAX);
	if (vacant_item == SSDFS_BLK_TABLE_MAX) {
		SSDFS_DBG("block table is full\n");
		return NULL;
	}

	le16_add_cpu(&table->chain_hdr.fragments_count, 1);
	return &table->blk[vacant_item];
}

/*
 * ssdfs_peb_get_area_cur_frag_desc() - get current fragment descriptor
 * @pebi: pointer on PEB object
 * @area_type: area type
 *
 * This function tries to get current fragment descriptor
 * from block table.
 *
 * RETURN:
 * [success] - pointer on current fragment descriptor.
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
struct ssdfs_fragment_desc *
ssdfs_peb_get_area_cur_frag_desc(struct ssdfs_peb_info *pebi, int area_type)
{
	struct ssdfs_area_block_table *table;
	u16 fragments_count;
	u16 cur_item = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (area_type) {
	case SSDFS_LOG_MAIN_AREA:
	case SSDFS_LOG_DIFFS_AREA:
	case SSDFS_LOG_JOURNAL_AREA:
		/* these areas haven't area block table */
		SSDFS_DBG("area block table doesn't be created\n");
		return ERR_PTR(-ERANGE);

	case SSDFS_LOG_BLK_DESC_AREA:
		/* store area block table */
		break;

	default:
		BUG();
	};

	table = &pebi->current_log.area[area_type].metadata.area.blk_desc.table;
	fragments_count = le16_to_cpu(table->chain_hdr.fragments_count);

	if (fragments_count > 0)
		cur_item = fragments_count - 1;
	else
		cur_item = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("area_type %#x, cur_item %u\n",
		  area_type, cur_item);
#endif /* CONFIG_SSDFS_DEBUG */

	BUG_ON(cur_item >= SSDFS_BLK_TABLE_MAX);

	return &table->blk[cur_item];
}

/*
 * ssdfs_peb_store_area_block_table() - store block table
 * @pebi: pointer on PEB object
 * @area_type: area type
 * @flags: area block table header's flags
 *
 * This function tries to store block table into area's address
 * space by reserved offset.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_area_block_table(struct ssdfs_peb_info *pebi,
				     int area_type, u16 flags)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_area *area;
	struct ssdfs_area_block_table *table;
	struct ssdfs_fragment_desc *last_desc;
	struct ssdfs_smart_folio folio;
	size_t blk_table_size = sizeof(struct ssdfs_area_block_table);
	u16 fragments;
	u32 reserved_offset, new_offset;
	u16 hdr_flags;
	bool is_compressed = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	switch (area_type) {
	case SSDFS_LOG_MAIN_AREA:
	case SSDFS_LOG_DIFFS_AREA:
	case SSDFS_LOG_JOURNAL_AREA:
		/* these areas haven't area block table */
		SSDFS_DBG("area block table doesn't be created\n");
		return 0;

	case SSDFS_LOG_BLK_DESC_AREA:
		/* store area block table */
		break;

	default:
		BUG();
	};

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_offset %u, area_type %#x\n",
		  pebi->current_log.area[area_type].metadata.reserved_offset,
		  area_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	is_compressed = pebi->current_log.blk2off_flags &
				SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION;

	area = &pebi->current_log.area[area_type];
	table = &area->metadata.area.blk_desc.table;

	fragments = le16_to_cpu(table->chain_hdr.fragments_count);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("table->chain_hdr.fragments_count %u\n",
		  fragments);
#endif /* CONFIG_SSDFS_DEBUG */

	if (fragments < SSDFS_BLK_TABLE_MAX) {
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(flags & SSDFS_MULTIPLE_HDR_CHAIN);
#endif /* CONFIG_SSDFS_DEBUG */

		if (fragments == 0) {
			last_desc = &table->blk[0];
			last_desc->magic = SSDFS_FRAGMENT_DESC_MAGIC;
			last_desc->type = SSDFS_DATA_BLK_DESC;
			last_desc->flags = 0;
			last_desc->offset = cpu_to_le32(0);
			last_desc->compr_size = cpu_to_le16(0);
			last_desc->uncompr_size = cpu_to_le16(0);
			last_desc->sequence_id = 0;
			last_desc->checksum = 0;
		}
	} else if (flags & SSDFS_MULTIPLE_HDR_CHAIN) {
		u32 write_offset = 0;

		BUG_ON(fragments > SSDFS_BLK_TABLE_MAX);

		last_desc = &table->blk[SSDFS_NEXT_BLK_TABLE_INDEX];

		if (is_compressed) {
			write_offset = area->compressed_offset;
			new_offset =
			    ssdfs_peb_correct_area_write_offset(write_offset,
								blk_table_size);
			area->compressed_offset = new_offset;
		} else {
			write_offset = area->write_offset;
			new_offset =
			    ssdfs_peb_correct_area_write_offset(write_offset,
								blk_table_size);
			area->write_offset = new_offset;
		}

		last_desc->offset = cpu_to_le32(new_offset);

		last_desc->compr_size = cpu_to_le16(blk_table_size);
		last_desc->uncompr_size = cpu_to_le16(blk_table_size);
		last_desc->checksum = 0;

		if (area->metadata.sequence_id == U8_MAX)
			area->metadata.sequence_id = 0;

		last_desc->sequence_id = area->metadata.sequence_id++;

		last_desc->magic = SSDFS_FRAGMENT_DESC_MAGIC;
		last_desc->type = SSDFS_NEXT_TABLE_DESC;
		last_desc->flags = 0;
	}

	hdr_flags = le16_to_cpu(table->chain_hdr.flags);
	hdr_flags |= flags;
	table->chain_hdr.flags = cpu_to_le16(hdr_flags);

	reserved_offset = area->metadata.reserved_offset;

	err = SSDFS_OFF2FOLIO(area->array.folio_size,
			      reserved_offset, &folio.desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert offset into folio: "
			  "reserved_offset %u, err %d\n",
			  reserved_offset, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!IS_SSDFS_OFF2FOLIO_VALID(&folio.desc));
#endif /* CONFIG_SSDFS_DEBUG */

	folio.ptr = ssdfs_folio_array_get_folio_locked(&area->array,
							folio.desc.folio_index);
	if (IS_ERR_OR_NULL(folio.ptr)) {
		SSDFS_ERR("fail to get folio %u for area %#x\n",
			  folio.desc.folio_index, area_type);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_offset %u, folio_index %u\n",
		  reserved_offset, folio.desc.folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_memcpy_to_folio(&folio,
				    table, 0, blk_table_size,
				    blk_table_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: err %d\n", err);
		goto finish_copy;
	}

	folio_mark_uptodate(folio.ptr);

	err = ssdfs_folio_array_set_folio_dirty(&area->array,
						folio.desc.folio_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set folio %u dirty: "
			  "err %d\n",
			  folio.desc.folio_index, err);
	}

finish_copy:
	ssdfs_folio_unlock(folio.ptr);
	ssdfs_folio_put(folio.ptr);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio.ptr, folio_ref_count(folio.ptr));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_peb_allocate_area_block_table() - reserve block table
 * @pebi: pointer on PEB object
 * @area_type: area type
 *
 * This function tries to prepare new in-core block table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - log is full.
 */
static
int ssdfs_peb_allocate_area_block_table(struct ssdfs_peb_info *pebi,
					int area_type)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_area *area;
	struct ssdfs_area_block_table *table;
	struct ssdfs_fragment_desc *last_desc;
	size_t blk_table_size = sizeof(struct ssdfs_area_block_table);
	u16 fragments;
	u32 write_offset = 0;
	bool is_compressed = false;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	switch (area_type) {
	case SSDFS_LOG_MAIN_AREA:
	case SSDFS_LOG_DIFFS_AREA:
	case SSDFS_LOG_JOURNAL_AREA:
		/* these areas haven't area block table */
		SSDFS_DBG("area block table doesn't be created\n");
		return 0;

	case SSDFS_LOG_BLK_DESC_AREA:
		/* store area block table */
		break;

	default:
		BUG();
	};

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("write_offset %u, area_type %#x\n",
		  pebi->current_log.area[area_type].write_offset,
		  area_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	is_compressed = pebi->current_log.blk2off_flags &
				SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION;

	area = &pebi->current_log.area[area_type];
	table = &area->metadata.area.blk_desc.table;
	fragments = le16_to_cpu(table->chain_hdr.fragments_count);

	BUG_ON(fragments > SSDFS_BLK_TABLE_MAX);

	if (fragments < SSDFS_BLK_TABLE_MAX) {
		SSDFS_ERR("invalid fragments count %u\n", fragments);
		return -ERANGE;
	}

	last_desc = &table->blk[SSDFS_NEXT_BLK_TABLE_INDEX];

	if (is_compressed)
		write_offset = area->compressed_offset;
	else
		write_offset = area->write_offset;

	if (le32_to_cpu(last_desc->offset) != write_offset) {
		SSDFS_ERR("last_desc->offset %u != write_offset %u\n",
			  le32_to_cpu(last_desc->offset), write_offset);
		return -ERANGE;
	}

	if (!has_current_block_free_space(pebi, area_type, blk_table_size)) {
		err = ssdfs_peb_grow_log_area(pebi, area_type, blk_table_size);
		if (err == -ENOSPC) {
			SSDFS_DBG("log is full\n");
			return -EAGAIN;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to grow log area: "
				  "type %#x, err %d\n",
				  area_type, err);
			return err;
		}
	}

	table->chain_hdr.compr_bytes = 0;
	table->chain_hdr.uncompr_bytes = 0;
	table->chain_hdr.fragments_count = 0;
	table->chain_hdr.desc_size =
			cpu_to_le16(sizeof(struct ssdfs_fragment_desc));
	table->chain_hdr.magic = SSDFS_CHAIN_HDR_MAGIC;
	table->chain_hdr.flags = 0;

	memset(table->blk, 0,
		sizeof(struct ssdfs_fragment_desc) * SSDFS_BLK_TABLE_MAX);

	area->metadata.reserved_offset = write_offset;

	if (is_compressed) {
		area->compressed_offset += blk_table_size;
		area->write_offset += blk_table_size;
	} else
		area->write_offset += blk_table_size;

	return 0;
}

/* try to estimate fragment size in the log */
static inline
u32 ssdfs_peb_estimate_data_fragment_size(u32 uncompr_bytes)
{
	u32 estimated_compr_size;

	/*
	 * There are several alternatives:
	 * (1) overestimate size;
	 * (2) underestimate size;
	 * (3) try to predict possible size by means of some formula.
	 *
	 * Currently, try to estimate size as 65% from uncompressed state
	 * for compression case.
	 */

	estimated_compr_size = (uncompr_bytes * 65) / 100;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("uncompr_bytes %u, estimated_compr_size %u\n",
		  uncompr_bytes, estimated_compr_size);
#endif /* CONFIG_SSDFS_DEBUG */

	return estimated_compr_size;
}

/*
 * ssdfs_request_rest_bytes() - define rest bytes in request
 * @pebi: pointer on PEB object
 * @req: I/O request
 */
u32 ssdfs_request_rest_bytes(struct ssdfs_peb_info *pebi,
			     struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi = pebi->pebc->parent_si->fsi;
	u32 processed_bytes = req->result.processed_blks * fsi->pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("processed_bytes %u, req->extent.data_bytes %u\n",
		  processed_bytes, req->extent.data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	if (processed_bytes > req->extent.data_bytes)
		return 0;
	else
		return req->extent.data_bytes - processed_bytes;
}

/*
 * ssdfs_peb_increase_area_payload_size() - increase area size
 * @pebi: pointer on PEB object
 * @area_type: area type
 * @p: byte stream object ponter
 */
static void
ssdfs_peb_increase_area_payload_size(struct ssdfs_peb_info *pebi,
				     int area_type,
				     struct ssdfs_byte_stream_descriptor *p)
{
	struct ssdfs_peb_area *area;
	struct ssdfs_fragments_chain_header *chain_hdr;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !p);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	area = &pebi->current_log.area[area_type];

	switch (area_type) {
	case SSDFS_LOG_BLK_DESC_AREA:
		chain_hdr = &area->metadata.area.blk_desc.table.chain_hdr;
		break;

	case SSDFS_LOG_DIFFS_AREA:
		chain_hdr = &area->metadata.area.diffs.table.hdr.chain_hdr;
		break;

	case SSDFS_LOG_JOURNAL_AREA:
		chain_hdr = &area->metadata.area.journal.table.hdr.chain_hdr;
		break;

	case SSDFS_LOG_MAIN_AREA:
		chain_hdr = &area->metadata.area.main.desc.chain_hdr;
		break;

	default:
		BUG();
	};

	le32_add_cpu(&chain_hdr->compr_bytes, p->compr_bytes);
	le32_add_cpu(&chain_hdr->uncompr_bytes, (u32)p->data_bytes);
}

/*
 * ssdfs_peb_define_area_offset() - define fragment's offset
 * @pebi: pointer on PEB object
 * @area_type: area type
 * @p: byte stream object ponter
 * @off: PEB's physical offset to data [out]
 */
static
int ssdfs_peb_define_area_offset(struct ssdfs_peb_info *pebi,
				  int area_type,
				  struct ssdfs_byte_stream_descriptor *p,
				  struct ssdfs_peb_phys_offset *off)
{
	int id;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !p);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	id = ssdfs_get_peb_migration_id_checked(pebi);
	if (unlikely(id < 0)) {
		SSDFS_ERR("invalid peb_migration_id: "
			  "seg %llu, peb_id %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, id);
		return id;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(id > U8_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	off->peb_index = pebi->peb_index;
	off->peb_migration_id = (u8)id;
	off->log_area = area_type;
	off->byte_offset = p->write_offset;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("off->peb_index %u, off->peb_migration_id %u, "
		  "off->log_area %#x, off->byte_offset %u\n",
		  pebi->peb_index, id, area_type, p->write_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

static inline
void ssdfs_prepare_user_data_options(struct ssdfs_fs_info *fsi,
				     u8 *compression)
{
	u16 flags;
	u8 type;

	flags = fsi->metadata_options.user_data.flags;
	type = fsi->metadata_options.user_data.compression;

	*compression = SSDFS_FRAGMENT_UNCOMPR_BLOB;

	if (flags & SSDFS_USER_DATA_MAKE_COMPRESSION) {
		switch (type) {
		case SSDFS_USER_DATA_NOCOMPR_TYPE:
			*compression = SSDFS_FRAGMENT_UNCOMPR_BLOB;
			break;

		case SSDFS_USER_DATA_ZLIB_COMPR_TYPE:
			*compression = SSDFS_FRAGMENT_ZLIB_BLOB;
			break;

		case SSDFS_USER_DATA_LZO_COMPR_TYPE:
			*compression = SSDFS_FRAGMENT_LZO_BLOB;
			break;

		case SSDFS_USER_DATA_LZ4_COMPR_TYPE:
			*compression = SSDFS_FRAGMENT_LZ4_BLOB;
			break;

		case SSDFS_USER_DATA_ZSTD_COMPR_TYPE:
			*compression = SSDFS_FRAGMENT_ZSTD_BLOB;
			break;
		}
	}
}

/*
 * ssdfs_prepare_compression_options() - define compression type of request
 * @fsi: pointer on shared file system object
 * @ino: inode ID of the request
 * @compression: type of fragment's compression [out]
 *
 * The segment bitmap and the mapping table are compressed by
 * their own compression types. Other inodes are compressed by
 * the user data's compression type.
 */
static inline
void ssdfs_prepare_compression_options(struct ssdfs_fs_info *fsi,
					u64 ino, u8 *compression)
{
	switch (ino) {
	case SSDFS_SEG_BMAP_INO:
		*compression = fsi->metadata_options.segbmap.compression;
		break;

	case SSDFS_MAPTBL_INO:
		*compression = fsi->metadata_options.maptbl.compression;
		break;

	default:
		ssdfs_prepare_user_data_options(fsi, compression);
		break;
	}
}

/*
 * ssdfs_peb_store_fragment_in_area() - try to store fragment into area
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @area_type: area type
 * @start_offset: start offset of fragment in bytes
 * @data_bytes: size of fragment in bytes
 * @off: PEB's physical offset to data [out]
 *
 * This function tries to store fragment into data area (diff updates
 * or journal) of the log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to store data block in current log.
 */
static
int ssdfs_peb_store_fragment_in_area(struct ssdfs_peb_info *pebi,
				     struct ssdfs_segment_request *req,
				     int area_type,
				     u32 start_offset,
				     u32 data_bytes,
				     struct ssdfs_peb_phys_offset *off)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_byte_stream_descriptor byte_stream = {0};
	u8 compression_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;
	u32 metadata_offset;
	u32 metadata_space;
	u32 estimated_compr_size = data_bytes;
	u32 check_bytes;
	u32 blk_index;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!req || !off);
	BUG_ON(req->extent.data_bytes <
		(req->result.processed_blks *
			pebi->pebc->parent_si->fsi->pagesize));
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, ino %llu, "
		  "processed_blks %d, area_type %#x, "
		  "start_offset %u, data_bytes %u\n",
		  req->place.start.seg_id, pebi->peb_id, req->extent.ino,
		  req->result.processed_blks, area_type,
		  start_offset, data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	err = ssdfs_peb_define_metadata_space(pebi, area_type,
						start_offset,
						data_bytes,
						&metadata_offset,
						&metadata_space);
	if (err) {
		SSDFS_ERR("fail to define metadata space: err %d\n",
			  err);
		return err;
	}

	ssdfs_prepare_compression_options(fsi, req->extent.ino,
					  &compression_type);

	switch (compression_type) {
	case SSDFS_FRAGMENT_UNCOMPR_BLOB:
		estimated_compr_size = data_bytes;
		break;

	case SSDFS_FRAGMENT_ZLIB_BLOB:
#if defined(CONFIG_SSDFS_ZLIB)
		estimated_compr_size =
			ssdfs_peb_estimate_data_fragment_size(data_bytes);
#else
		compression_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;
		estimated_compr_size = data_bytes;
		SSDFS_WARN("ZLIB compression is not supported\n");
#endif
		break;

	case SSDFS_FRAGMENT_LZO_BLOB:
#if defined(CONFIG_SSDFS_LZO)
		estimated_compr_size =
			ssdfs_peb_estimate_data_fragment_size(data_bytes);
#else
		compression_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;
		estimated_compr_size = data_bytes;
		SSDFS_WARN("LZO compression is not supported\n");
#endif
		break;

	case SSDFS_FRAGMENT_LZ4_BLOB:
#if defined(CONFIG_SSDFS_LZ4)
		estimated_compr_size =
			ssdfs_peb_estimate_data_fragment_size(data_bytes);
#else
		compression_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;
		estimated_compr_size = data_bytes;
		SSDFS_WARN("LZ4 compression is not supported\n");
#endif
		break;

	case SSDFS_FRAGMENT_ZSTD_BLOB:
#if defined(CONFIG_SSDFS_ZSTD)
		estimated_compr_size =
			ssdfs_peb_estimate_data_fragment_size(data_bytes);
#else
		compression_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;
		estimated_compr_size = data_bytes;
		SSDFS_WARN("ZSTD compression is not supported\n");
#endif
		break;

	default:
		BUG();
	}

	check_bytes = metadata_space + estimated_compr_size;

	if (!can_area_add_fragment(pebi, area_type, check_bytes)) {
		pebi->current_log.free_data_blocks = 0;
		SSDFS_DBG("log is full\n");
		return -EAGAIN;
	}

	if (!has_current_block_free_space(pebi, area_type, check_bytes)) {
		err = ssdfs_peb_grow_log_area(pebi, area_type, check_bytes);
		if (err == -ENOSPC) {
			SSDFS_DBG("log is full\n");
			return -EAGAIN;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to grow log area: "
				  "type %#x, err %d\n",
				  area_type, err);
			return err;
		}
	}

	blk_index = req->result.processed_blks;

	byte_stream.blk_state = &req->result.content.blocks[blk_index];
	byte_stream.start_offset = start_offset;
	byte_stream.data_bytes = data_bytes;

	err = ssdfs_peb_store_byte_stream(pebi, &byte_stream, area_type,
					  compression_type,
					  req->extent.cno,
					  req->extent.parent_snapshot);

	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to add byte stream: "
			  "start_offset %u, data_bytes %u, area_type %#x, "
			  "cno %llu, parent_snapshot %llu\n",
			  byte_stream.start_offset, data_bytes, area_type,
			  req->extent.cno, req->extent.parent_snapshot);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to add byte stream: "
			  "start_offset %u, data_bytes %u, area_type %#x, "
			  "cno %llu, parent_snapshot %llu\n",
			  byte_stream.start_offset, data_bytes, area_type,
			  req->extent.cno, req->extent.parent_snapshot);
		return err;
	}

	ssdfs_peb_increase_area_payload_size(pebi, area_type, &byte_stream);

	err = ssdfs_peb_define_area_offset(pebi, area_type, &byte_stream, off);
	if (unlikely(err)) {
		SSDFS_ERR("fail to define area offset: "
			  "seg %llu, peb_id %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_peb_store_in_journal_area() - try to store fragment into Journal area
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @start_offset: start offset of fragment in bytes
 * @data_bytes: size of fragment in bytes
 * @off: PEB's physical offset to data [out]
 *
 * This function tries to store fragment into Journal area of the log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to store data block in current log.
 */
static inline
int ssdfs_peb_store_in_journal_area(struct ssdfs_peb_info *pebi,
				    struct ssdfs_segment_request *req,
				    u32 start_offset,
				    u32 data_bytes,
				    struct ssdfs_peb_phys_offset *off)
{
	int area_type = SSDFS_LOG_JOURNAL_AREA;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!req || !off);
	BUG_ON(req->extent.data_bytes <
		(req->result.processed_blks *
			pebi->pebc->parent_si->fsi->pagesize));
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, ino %llu, "
		  "processed_blks %d, start_offset %u, data_bytes %u\n",
		  req->place.start.seg_id, pebi->peb_id, req->extent.ino,
		  req->result.processed_blks, start_offset, data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return ssdfs_peb_store_fragment_in_area(pebi, req, area_type,
						start_offset, data_bytes,
						off);
}

/*
 * ssdfs_peb_store_in_diff_area() - try to store fragment into Diff area
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @start_offset: start offset of fragment in bytes
 * @data_bytes: size of fragment in bytes
 * @off: PEB's physical offset to data [out]
 *
 * This function tries to store fragment into Diff Updates area of the log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to store data block in current log.
 */
static inline
int ssdfs_peb_store_in_diff_area(struct ssdfs_peb_info *pebi,
				 struct ssdfs_segment_request *req,
				 u32 start_offset,
				 u32 data_bytes,
				 struct ssdfs_peb_phys_offset *off)
{
	int area_type = SSDFS_LOG_DIFFS_AREA;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!req || !off);
	BUG_ON(req->extent.data_bytes <
		(req->result.processed_blks *
			pebi->pebc->parent_si->fsi->pagesize));
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, ino %llu, "
		  "processed_blks %d, start_offset %u, data_bytes %u\n",
		  req->place.start.seg_id, pebi->peb_id, req->extent.ino,
		  req->result.processed_blks, start_offset, data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return ssdfs_peb_store_fragment_in_area(pebi, req, area_type,
						start_offset, data_bytes,
						off);
}

/*
 * ssdfs_peb_store_in_main_area() - try to store fragment into Main area
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @start_offset: start offset of fragment in bytes
 * @data_bytes: size of fragment in bytes
 * @off: PEB's physical offset to data [out]
 *
 * This function tries to store fragment into Main area of the log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to store data block in current log.
 */
static
int ssdfs_peb_store_in_main_area(struct ssdfs_peb_info *pebi,
				 struct ssdfs_segment_request *req,
				 u32 start_offset,
				 u32 data_bytes,
				 struct ssdfs_peb_phys_offset *off)
{
	int area_type = SSDFS_LOG_MAIN_AREA;
	struct ssdfs_byte_stream_descriptor byte_stream = {0};
	u32 blk_index;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!req || !off);
	BUG_ON(req->extent.data_bytes <
		(req->result.processed_blks *
			pebi->pebc->parent_si->fsi->pagesize));
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, ino %llu, "
		  "processed_blks %d, data_bytes %u\n",
		  req->place.start.seg_id, pebi->peb_id, req->extent.ino,
		  req->result.processed_blks,
		  data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!can_area_add_fragment(pebi, area_type, data_bytes)) {
		pebi->current_log.free_data_blocks = 0;
		SSDFS_DBG("log is full\n");
		return -EAGAIN;
	}

	if (!has_current_block_free_space(pebi, area_type, data_bytes)) {
		err = ssdfs_peb_grow_log_area(pebi, area_type, data_bytes);
		if (err == -ENOSPC) {
			SSDFS_DBG("log is full\n");
			return -EAGAIN;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to grow log area: "
				  "type %#x, err %d\n",
				  area_type, err);
			return err;
		}
	}

	blk_index = req->result.processed_blks;

	byte_stream.blk_state = &req->result.content.blocks[blk_index];
	byte_stream.start_offset = start_offset;
	byte_stream.data_bytes = data_bytes;

	err = ssdfs_peb_store_byte_stream_in_main_area(pebi, &byte_stream,
						req->extent.cno,
						req->extent.parent_snapshot);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to add byte stream: "
			  "start_offset %u, data_bytes %u, area_type %#x, "
			  "cno %llu, parent_snapshot %llu\n",
			  start_offset, data_bytes, area_type,
			  req->extent.cno, req->extent.parent_snapshot);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to add byte stream: "
			  "start_offset %u, data_bytes %u, area_type %#x, "
			  "cno %llu, parent_snapshot %llu\n",
			  start_offset, data_bytes, area_type,
			  req->extent.cno, req->extent.parent_snapshot);
		return err;
	}

	ssdfs_peb_increase_area_payload_size(pebi, area_type, &byte_stream);

	err = ssdfs_peb_define_area_offset(pebi, area_type, &byte_stream, off);
	if (unlikely(err)) {
		SSDFS_ERR("fail to define area offset: "
			  "seg %llu, peb_id %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, err);
		return err;
	}

	return 0;
}

/*
 * is_ssdfs_block_full() - check that data size is equal to page size
 * @pagesize: page size in bytes
 * @data_size: data size in bytes
 */
static inline
bool is_ssdfs_block_full(u32 pagesize, u32 data_size)
{
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pagesize %u, data_size %u\n",
		  pagesize, data_size);
#endif /* CONFIG_SSDFS_DEBUG */

	if (pagesize > PAGE_SIZE)
		return data_size >= pagesize;

	return data_size >= PAGE_SIZE;
}

/*
 * can_ssdfs_batch_be_compressed() - check that folio batch can be compressed
 * @fsi: pointer on shared file system object
 * @start_block: starting logical block
 * @blocks_count: count of logical blocks in the portion
 * @bytes_count: bytes number in the portion
 * @req: segment request
 */
static
bool can_ssdfs_batch_be_compressed(struct ssdfs_fs_info *fsi,
				   u32 start_block, u32 blocks_count,
				   u32 bytes_count,
				   struct ssdfs_segment_request *req)
{
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *folio;
	u32 upper_block;
	u32 processed_blocks = 0;
	u32 tested_bytes = 0;
	int state;
	u32 can_compress[2] = {0, 0};
	int i, j;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req);

	SSDFS_DBG("start_block %u, blocks_count %u, "
		  "bytes_count %u, "
		  "req->result.content.count %u\n",
		  start_block, blocks_count, bytes_count,
		  req->result.content.count);
#endif /* CONFIG_SSDFS_DEBUG */

	upper_block = start_block + blocks_count;

	for (i = start_block; i < upper_block; i++) {
		if (i >= req->result.content.count) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("STOP PROCESSING: cur_index %d, "
				  "start_block %u, upper_block %u, "
				  "req->result.content.count %u\n",
				  i, start_block, upper_block,
				  req->result.content.count);
#endif /* CONFIG_SSDFS_DEBUG */
			break;
		}

		block = &req->result.content.blocks[i];
		blk_state = &block->new_state;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("batch_count %u\n",
			  folio_batch_count(&blk_state->batch));
#endif /* CONFIG_SSDFS_DEBUG */

		for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
			u32 processed_bytes = 0;

			folio = blk_state->batch.folios[j];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			while (processed_bytes < folio_size(folio)) {
				struct page *page;
				int page_index = processed_bytes >> PAGE_SHIFT;
				u32 portion_size = PAGE_SIZE;

#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("folio_index %d, processed_bytes %u, "
					  "folio_size %zu, tested_bytes %u, "
					  "bytes_count %u\n",
					  j, processed_bytes,
					  folio_size(folio),
					  tested_bytes,
					  bytes_count);
#endif /* CONFIG_SSDFS_DEBUG */

				if (tested_bytes >= bytes_count)
					break;

				portion_size = min_t(u32, portion_size,
						bytes_count - tested_bytes);

				page = folio_page(folio, page_index);
				if (ssdfs_can_compress_data(page, portion_size))
					state = 1;
				else
					state = 0;

				can_compress[state]++;
				tested_bytes += portion_size;
				processed_bytes += portion_size;
			}
		}

#ifdef CONFIG_SSDFS_DEBUG
		if (tested_bytes % fsi->pagesize) {
			SSDFS_ERR("start_block %u, blocks_count %u, "
				  "bytes_count %u, tested_bytes %u, "
				  "pagesize %u\n",
				  start_block, blocks_count, bytes_count,
				  tested_bytes, fsi->pagesize);

			for (j = 0;
			     j < folio_batch_count(&blk_state->batch); j++) {
				folio = blk_state->batch.folios[j];
				SSDFS_ERR("BLOCK[%d] FOLIO[%d] folio_size %zu\n",
					  i, j, folio_size(folio));
			}

			BUG();
		}
#endif /* CONFIG_SSDFS_DEBUG */

		processed_blocks = tested_bytes / fsi->pagesize;

		if (processed_blocks >= blocks_count)
			break;
	}

	if (processed_blocks == 0) {
		SSDFS_ERR("invalid processed_blocks %u\n",
			  processed_blocks);
	}

	return can_compress[true] >= can_compress[false];
}

/*
 * ssdfs_peb_define_area_type() - define area type
 * @pebi: pointer on PEB object
 * @bytes_count: bytes number in the portion
 * @start_block: starting logical block
 * @blocks_count: count of logiczl blocks in the portion
 * @req: I/O request
 * @desc_off: block descriptor offset
 * @pos: offset position
 * @area_type: type of area [out]
 */
static
int ssdfs_peb_define_area_type(struct ssdfs_peb_info *pebi,
				u32 bytes_count,
				u32 start_block, u32 blocks_count,
				struct ssdfs_segment_request *req,
				struct ssdfs_phys_offset_descriptor *desc_off,
				struct ssdfs_offset_position *pos,
				int *area_type)
{
	struct ssdfs_fs_info *fsi;
	bool can_be_compressed = false;
	u8 compression_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;
#ifdef CONFIG_SSDFS_DIFF_ON_WRITE_USER_DATA
	int i;
	int err;
#endif /* CONFIG_SSDFS_DIFF_ON_WRITE_USER_DATA */

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!req || !area_type);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, ino %llu, "
		  "processed_blks %d, bytes_count %u, "
		  "start_block %u, blocks_count %u\n",
		  req->place.start.seg_id, pebi->peb_id, req->extent.ino,
		  req->result.processed_blks,
		  bytes_count, start_block, blocks_count);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	*area_type = SSDFS_LOG_AREA_MAX;

	if (req->private.class == SSDFS_PEB_DIFF_ON_WRITE_REQ) {
		*area_type = SSDFS_LOG_DIFFS_AREA;
	} else if (!is_ssdfs_block_full(fsi->pagesize, bytes_count))
		*area_type = SSDFS_LOG_JOURNAL_AREA;
	else {
#ifdef CONFIG_SSDFS_DIFF_ON_WRITE_USER_DATA
		if (req->private.class == SSDFS_PEB_UPDATE_REQ) {
			for (i = 0; i < blocks_count; i++) {
				u32 blk_index = start_block + i;
				err = ssdfs_user_data_prepare_diff(pebi->pebc,
								   desc_off,
								   pos,
								   blk_index,
								   req);
				if (unlikely(err))
					break;
			}
		} else
			err = -ENOENT;

		if (err == -ENOENT) {
			err = 0;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to prepare user data diff: "
				  "seg %llu, peb %llu, ino %llu, "
				  "processed_blks %d, bytes_count %u, "
				  "start_block %u, blocks_count %u\n",
				  req->place.start.seg_id,
				  pebi->peb_id,
				  req->extent.ino,
				  req->result.processed_blks,
				  bytes_count, start_block,
				  blocks_count);
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_prepare_compression_options(fsi,
							req->extent.ino,
							&compression_type);

			/* uncompressed blocks are stored in main area */
			if (compression_type == SSDFS_FRAGMENT_UNCOMPR_BLOB) {
				can_be_compressed = false;
			} else {
				can_be_compressed =
				    can_ssdfs_batch_be_compressed(fsi,
								  start_block,
								  blocks_count,
								  bytes_count,
								  req);
			}

			if (can_be_compressed)
				*area_type = SSDFS_LOG_DIFFS_AREA;
			else
				*area_type = SSDFS_LOG_MAIN_AREA;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to prepare user data diff: "
				  "seg %llu, peb %llu, ino %llu, "
				  "processed_blks %d, bytes_count %u, "
				  "start_block %u, blocks_count %u, err %d\n",
				  req->place.start.seg_id,
				  pebi->peb_id,
				  req->extent.ino,
				  req->result.processed_blks,
				  bytes_count, start_block,
				  blocks_count, err);
			return err;
		} else
			*area_type = SSDFS_LOG_DIFFS_AREA;
#else
		ssdfs_prepare_compression_options(fsi, req->extent.ino,
						  &compression_type);

		/* uncompressed blocks are stored in main area */
		if (compression_type == SSDFS_FRAGMENT_UNCOMPR_BLOB) {
			can_be_compressed = false;
		} else {
			can_be_compressed =
				can_ssdfs_batch_be_compressed(fsi,
							      start_block,
							      blocks_count,
							      bytes_count,
							      req);
		}

		if (can_be_compressed)
			*area_type = SSDFS_LOG_DIFFS_AREA;
		else
			*area_type = SSDFS_LOG_MAIN_AREA;
#endif /* CONFIG_SSDFS_DIFF_ON_WRITE_USER_DATA */
	}

	return 0;
}

/*
 * ssdfs_peb_add_block_into_data_area() - try to add data block into log
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @desc_off: block descriptor offset
 * @pos: offset position
 * @off: PEB's physical offset to data [out]
 * @written_bytes: amount of written bytes [out]
 *
 * This function tries to add data block into data area (main, diff updates
 * or journal) of the log. If attempt to add data or block descriptor
 * has failed with %-EAGAIN error then it needs to return request into
 * head of the queue.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to store data block in current log.
 */
static
int ssdfs_peb_add_block_into_data_area(struct ssdfs_peb_info *pebi,
				struct ssdfs_segment_request *req,
				struct ssdfs_phys_offset_descriptor *desc_off,
				struct ssdfs_offset_position *pos,
				struct ssdfs_peb_phys_offset *off,
				u32 *written_bytes)
{
	struct ssdfs_fs_info *fsi;
	int area_type = SSDFS_LOG_AREA_MAX;
	u32 rest_bytes;
	u32 start_block = 0;
	u32 blocks_count = 0;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!req || !off);
	BUG_ON(req->extent.data_bytes <
		(req->result.processed_blks *
			pebi->pebc->parent_si->fsi->pagesize));
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	*written_bytes = 0;
	rest_bytes = ssdfs_request_rest_bytes(pebi, req);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, ino %llu, "
		  "processed_blks %d, rest_bytes %u\n",
		  req->place.start.seg_id, pebi->peb_id, req->extent.ino,
		  req->result.processed_blks, rest_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	start_block = req->result.processed_blks;
	blocks_count = 1;

	err = ssdfs_peb_define_area_type(pebi, rest_bytes,
					 start_block, blocks_count,
					 req, desc_off, pos, &area_type);
	if (unlikely(err)) {
		SSDFS_ERR("fail to define area type: "
			  "rest_bytes %u, start_block %u, "
			  "blocks_count %u, err %d\n",
			  rest_bytes, start_block,
			  blocks_count, err);
		return err;
	}

	for (i = 0; i < blocks_count; i++) {
		int block_index = i + start_block;
		u32 start_offset = block_index << fsi->log_pagesize;
		u32 portion_size = fsi->pagesize;

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(*written_bytes >= rest_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

		portion_size = min_t(u32, portion_size,
					  rest_bytes - *written_bytes);

		switch (area_type) {
		case SSDFS_LOG_JOURNAL_AREA:
			err = ssdfs_peb_store_in_journal_area(pebi, req,
							      start_offset,
							      portion_size,
							      off);
			break;

		case SSDFS_LOG_DIFFS_AREA:
			err = ssdfs_peb_store_in_diff_area(pebi, req,
							   start_offset,
							   portion_size,
							   off);
			break;

		case SSDFS_LOG_MAIN_AREA:
			err = ssdfs_peb_store_in_main_area(pebi, req,
							   start_offset,
							   portion_size,
							   off);
			break;

		default:
			BUG();
		}

		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to add block into current log: "
				  "index %d, portion_size %u\n",
				  block_index, portion_size);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to add block into current log: "
				  "index %d, portion_size %u\n",
				  block_index, portion_size);
#endif /* CONFIG_SSDFS_DEBUG */
			return -EAGAIN;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to add block: "
				  "index %d, portion_size %u, err %d\n",
				  block_index, portion_size, err);
			return err;
		}

		*written_bytes += portion_size;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("written_bytes %u\n", *written_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * need_reserve_free_space() - check necessuty to reserve free space
 * @pebi: pointer on PEB object
 * @area_type: area type
 * @fragment_size: size of fragment
 *
 * This function checks that it needs to reserve free space.
 */
static
bool need_reserve_free_space(struct ssdfs_peb_info *pebi,
			     int area_type,
			     u32 fragment_size)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_log *current_log;
	struct ssdfs_peb_area *area;
	struct ssdfs_folio_array *area_folios;
	struct folio *folio;
	struct ssdfs_peb_area_metadata *metadata;
	bool is_space_enough, is_block_available;
	u32 write_offset;
	pgoff_t folio_index;
	unsigned long folios_count;
	u32 free_space = 0;
	u16 flags;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(fragment_size == 0);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("area_type %#x, fragment_size %u\n",
		  area_type, fragment_size);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	current_log = &pebi->current_log;
	area = &current_log->area[area_type];

	switch (area_type) {
	case SSDFS_LOG_BLK_DESC_AREA:
		flags = pebi->current_log.blk2off_flags;
		if (flags & SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION) {
			/*
			 * continue logic
			 */
		} else
			return has_current_block_free_space(pebi, area_type,
							    fragment_size);
		break;

	default:
		return has_current_block_free_space(pebi, area_type,
						    fragment_size);
	}

	write_offset = area->write_offset;

	down_read(&area->array.lock);
	folio_index = write_offset / area->array.folio_size;
	folios_count = area->array.folios_count;
	up_read(&area->array.lock);

	if (folio_index < folios_count)
		free_space += fsi->pagesize - (write_offset % fsi->pagesize);

	metadata = &area->metadata;
	write_offset = metadata->area.blk_desc.flush_buf.write_offset;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("write_offset %u, free_space %u\n",
		  write_offset, free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	is_space_enough = (write_offset / 2) < free_space;

	write_offset = area->write_offset;

	area_folios = &area->array;
	folio_index = write_offset / area_folios->folio_size;

	folio = ssdfs_folio_array_get_folio(area_folios, folio_index);
	if (IS_ERR_OR_NULL(folio))
		is_block_available = false;
	else {
		is_block_available = true;
		ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */
	}

	return is_space_enough && is_block_available;
}

/*
 * ssdfs_peb_reserve_block_descriptor() - reserve block descriptor space
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to reserve space for block descriptor in
 * block descriptor area. If attempt to add data or block descriptor
 * has failed with %-EAGAIN error then it needs to return request into
 * head of the queue.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to reserve block descriptor in current log.
 */
static
int ssdfs_peb_reserve_block_descriptor(struct ssdfs_peb_info *pebi,
					struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	struct ssdfs_peb_area_metadata *metadata;
	struct ssdfs_area_block_table *table;
	int items_count, capacity;
	size_t blk_desc_size = sizeof(struct ssdfs_block_descriptor);
	u16 flags;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!req);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("ino %llu, logical_offset %llu, processed_blks %d\n",
		  req->extent.ino, req->extent.logical_offset,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	flags = pebi->current_log.blk2off_flags;

	metadata = &pebi->current_log.area[area_type].metadata;
	table = &metadata->area.blk_desc.table;

	items_count = metadata->area.blk_desc.items_count;
	capacity = metadata->area.blk_desc.capacity;

	if (items_count > capacity) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("items_count %d > capacity %d\n",
			  items_count, capacity);
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("items_count %d, capacity %d\n",
			  items_count, capacity);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	if (flags & SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION) {
		if (need_reserve_free_space(pebi, area_type,
					    blk_desc_size)) {
			err = ssdfs_peb_grow_log_area(pebi, area_type,
						      blk_desc_size);
			if (err == -ENOSPC) {
				SSDFS_DBG("log is full\n");
				return -EAGAIN;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to grow log area: "
					  "type %#x, err %d\n",
					  area_type, err);
				return err;
			}
		}
	} else {
		if (!has_current_block_free_space(pebi, area_type,
						  blk_desc_size)) {
			err = ssdfs_peb_grow_log_area(pebi, area_type,
						      blk_desc_size);
			if (err == -ENOSPC) {
				SSDFS_DBG("log is full\n");
				return -EAGAIN;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to grow log area: "
					  "type %#x, err %d\n",
					  area_type, err);
				return err;
			}
		}
	}

	metadata->area.blk_desc.items_count++;

	return 0;
}

/*
 * ssdfs_peb_init_block_descriptor_state() - init block descriptor's state
 * @pebi: pointer on PEB object
 * @data: data offset inside PEB
 * @state: block descriptor's state [out]
 *
 * This function initializes a state of block descriptor.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO        - corrupted block descriptor.
 * %-ERANGE     - internal error.
 */
static inline
int ssdfs_peb_init_block_descriptor_state(struct ssdfs_peb_info *pebi,
					  struct ssdfs_peb_phys_offset *data,
					  struct ssdfs_blk_state_offset *state)
{
	int id;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !data || !state);
#endif /* CONFIG_SSDFS_DEBUG */

	state->log_start_page = cpu_to_le16(pebi->current_log.start_block);
	state->log_area = data->log_area;
	state->byte_offset = cpu_to_le32(data->byte_offset);

	id = ssdfs_get_peb_migration_id_checked(pebi);
	if (unlikely(id < 0)) {
		SSDFS_ERR("invalid peb_migration_id: "
			  "seg %llu, peb_id %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, id);
		return id;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(id > U8_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	state->peb_migration_id = (u8)id;

	return 0;
}

/*
 * ssdfs_prepare_deduplicated_block_descriptor() - prepare deduplicated block descriptor
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @data: data offset inside PEB
 * @desc: block descriptor [out]
 *
 * This function prepares deduplicated block descriptor.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO        - corrupted block descriptor.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_prepare_deduplicated_block_descriptor(struct ssdfs_peb_info *pebi,
					    struct ssdfs_segment_request *req,
					    struct ssdfs_peb_phys_offset *data,
					    struct ssdfs_block_descriptor *desc)
{
	u64 logical_offset;
	u32 pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req || !desc || !data);
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(data->state != SSDFS_PHYS_OFFSET_DEDUPLICATED_OFFSET);

	SSDFS_DBG("ino %llu, logical_offset %llu, processed_blks %d\n",
		  req->extent.ino, req->extent.logical_offset,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	pagesize = pebi->pebc->parent_si->fsi->pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(req->result.processed_blks > req->place.len);
#endif /* CONFIG_SSDFS_DEBUG */

	logical_offset = req->extent.logical_offset +
			 (req->result.processed_blks * pagesize);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(logical_offset >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	logical_offset /= pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	DEBUG_BLOCK_DESCRIPTOR(pebi->pebc->parent_si->seg_id,
				pebi->peb_id, desc);
#endif /* CONFIG_SSDFS_DEBUG */

	desc->ino = cpu_to_le64(req->extent.ino);
	desc->logical_offset = cpu_to_le32((u32)logical_offset);
	desc->peb_index = cpu_to_le16(data->peb_index);
	desc->peb_page = cpu_to_le16(data->peb_page);

#ifdef CONFIG_SSDFS_DEBUG
	DEBUG_BLOCK_DESCRIPTOR(pebi->pebc->parent_si->seg_id,
				pebi->peb_id, desc);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_prepare_regular_block_descriptor() - prepare new state of block descriptor
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @data: data offset inside PEB
 * @desc: block descriptor [out]
 *
 * This function prepares new state of block descriptor.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO        - corrupted block descriptor.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_prepare_regular_block_descriptor(struct ssdfs_peb_info *pebi,
					   struct ssdfs_segment_request *req,
					   struct ssdfs_peb_phys_offset *data,
					   struct ssdfs_block_descriptor *desc)
{
	u64 logical_offset;
	u32 pagesize;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req || !desc || !data);
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(data->state != SSDFS_PHYS_OFFSET_REGULAR_OFFSET);

	SSDFS_DBG("ino %llu, logical_offset %llu, "
		  "processed_blks %d, peb_page %u\n",
		  req->extent.ino, req->extent.logical_offset,
		  req->result.processed_blks,
		  data->peb_page);
#endif /* CONFIG_SSDFS_DEBUG */

	pagesize = pebi->pebc->parent_si->fsi->pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(req->result.processed_blks > req->place.len);
#endif /* CONFIG_SSDFS_DEBUG */

	logical_offset = req->extent.logical_offset +
			 (req->result.processed_blks * pagesize);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(logical_offset >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	logical_offset /= pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	DEBUG_BLOCK_DESCRIPTOR(pebi->pebc->parent_si->seg_id,
				pebi->peb_id, desc);
#endif /* CONFIG_SSDFS_DEBUG */

	i = 0;

	do {
		if (IS_SSDFS_BLK_STATE_OFFSET_INVALID(&desc->state[i]))
			break;
		else
			i++;
	} while (i < SSDFS_BLK_STATE_OFF_MAX);

	if (i == 0) {
		/* empty block descriptor */
		desc->ino = cpu_to_le64(req->extent.ino);
		desc->logical_offset = cpu_to_le32((u32)logical_offset);
		desc->peb_index = cpu_to_le16(data->peb_index);
		desc->peb_page = cpu_to_le16(data->peb_page);

		err = ssdfs_peb_init_block_descriptor_state(pebi, data,
							    &desc->state[0]);
		if (unlikely(err)) {
			SSDFS_ERR("fail to init block descriptor state: "
				  "err %d\n", err);
			return err;
		}
	} else if (i >= SSDFS_BLK_STATE_OFF_MAX) {
		SSDFS_WARN("block descriptor is exhausted: "
			   "seg_id %llu, peb_id %llu, "
			   "ino %llu, logical_offset %llu\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   req->extent.ino,
			   req->extent.logical_offset);
		return -ERANGE;
	} else {
		if (le64_to_cpu(desc->ino) != req->extent.ino) {
			SSDFS_ERR("corrupted block state: "
				  "ino1 %llu != ino2 %llu\n",
				  le64_to_cpu(desc->ino),
				  req->extent.ino);
			return -EIO;
		}

		if (le32_to_cpu(desc->logical_offset) != logical_offset) {
			SSDFS_ERR("corrupted block state: "
				  "logical_offset1 %u != logical_offset2 %llu\n",
				  le32_to_cpu(desc->logical_offset),
				  logical_offset);
			return -EIO;
		}

		if (le16_to_cpu(desc->peb_index) != data->peb_index) {
			SSDFS_ERR("corrupted block state: "
				  "peb_index1 %u != peb_index2 %u\n",
				  le16_to_cpu(desc->peb_index),
				  data->peb_index);
			return -EIO;
		}

		if (le16_to_cpu(desc->peb_page) != data->peb_page) {
			SSDFS_ERR("corrupted block state: "
				  "peb_page1 %u != peb_page2 %u\n",
				  le16_to_cpu(desc->peb_page),
				  data->peb_page);
			return -EIO;
		}

		err = ssdfs_peb_init_block_descriptor_state(pebi, data,
							    &desc->state[i]);
		if (unlikely(err)) {
			SSDFS_ERR("fail to init block descriptor state: "
				  "err %d\n", err);
			return err;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	DEBUG_BLOCK_DESCRIPTOR(pebi->pebc->parent_si->seg_id,
				pebi->peb_id, desc);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_peb_prepare_block_descriptor() - prepare new state of block descriptor
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @data: data offset inside PEB
 * @desc: block descriptor [out]
 *
 * This function prepares new state of block descriptor.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO        - corrupted block descriptor.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_prepare_block_descriptor(struct ssdfs_peb_info *pebi,
					struct ssdfs_segment_request *req,
					struct ssdfs_peb_phys_offset *data,
					struct ssdfs_block_descriptor *desc)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req || !desc || !data);
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);

	SSDFS_DBG("ino %llu, logical_offset %llu, "
		  "processed_blks %d, peb_page %u\n",
		  req->extent.ino, req->extent.logical_offset,
		  req->result.processed_blks,
		  data->peb_page);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (data->state) {
	case SSDFS_PHYS_OFFSET_DEDUPLICATED_OFFSET:
		err = ssdfs_prepare_deduplicated_block_descriptor(pebi, req,
								  data, desc);
		break;

	case SSDFS_PHYS_OFFSET_REGULAR_OFFSET:
		err = ssdfs_prepare_regular_block_descriptor(pebi, req,
							     data, desc);
		break;

	default:
		BUG();
	}

	if (unlikely(err)) {
		SSDFS_ERR("fail to prepare block descriptor: err %d\n", err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_peb_write_block_descriptor() - write block descriptor into area
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @desc: block descriptor
 * @data_off: offset to data in PEB [in]
 * @off: block descriptor offset in PEB [out]
 * @write_offset: write offset for written block descriptor [out]
 *
 * This function tries to write block descriptor into dedicated area.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-E2BIG      - buffer is full.
 */
static
int ssdfs_peb_write_block_descriptor(struct ssdfs_peb_info *pebi,
					struct ssdfs_segment_request *req,
					struct ssdfs_block_descriptor *desc,
					struct ssdfs_peb_phys_offset *data_off,
					struct ssdfs_peb_phys_offset *off,
					u32 *write_offset)
{
	struct ssdfs_fs_info *fsi;
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	struct ssdfs_peb_area *area;
	struct ssdfs_peb_area_metadata *metadata;
	struct ssdfs_peb_temp_buffer *buf;
	struct folio *folio;
	size_t blk_desc_size = sizeof(struct ssdfs_block_descriptor);
	pgoff_t folio_index;
	u32 offset_inside_folio;
	int id;
	int items_count, capacity;
	u16 flags;
	bool is_buffer_full = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !req || !desc || !off || !write_offset);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("ino %llu, logical_offset %llu, processed_blks %d\n",
		  req->extent.ino, req->extent.logical_offset,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	flags = pebi->current_log.blk2off_flags;

	area = &pebi->current_log.area[area_type];
	metadata = &area->metadata;
	items_count = metadata->area.blk_desc.items_count;
	capacity = metadata->area.blk_desc.capacity;

	if (items_count < 1) {
		SSDFS_ERR("block descriptor is not reserved\n");
		return -ERANGE;
	}

	*write_offset = ssdfs_peb_correct_area_write_offset(area->write_offset,
							    blk_desc_size);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("area->write_offset %u, write_offset %u\n",
		  area->write_offset, *write_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	if (flags & SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION) {
		buf = &metadata->area.blk_desc.flush_buf;

#ifdef CONFIG_SSDFS_DEBUG
		if (buf->write_offset % blk_desc_size) {
			SSDFS_ERR("invalid write_offset %u\n",
				  buf->write_offset);
			return -ERANGE;
		}
#endif /* CONFIG_SSDFS_DEBUG */

		if ((buf->write_offset + buf->granularity) > buf->size) {
			SSDFS_ERR("buffer is full: "
				  "write_offset %u, granularity %zu, "
				  "size %zu\n",
				  buf->write_offset,
				  buf->granularity,
				  buf->size);

			return -ERANGE;
		}

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!buf->ptr);

		if (buf->granularity != blk_desc_size) {
			SSDFS_ERR("invalid granularity: "
				  "granularity %zu, item_size %zu\n",
				  buf->granularity, blk_desc_size);
			return -ERANGE;
		}
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_memcpy(buf->ptr, buf->write_offset, buf->size,
				   desc, 0, blk_desc_size,
				   blk_desc_size);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: "
				  "write_offset %u, blk_desc_size %zu, "
				  "err %d\n",
				  buf->write_offset, blk_desc_size, err);
			return err;
		}

		buf->write_offset += blk_desc_size;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("buf->write_offset %u, buf->size %zu\n",
			  buf->write_offset, buf->size);
#endif /* CONFIG_SSDFS_DEBUG */

		if (buf->write_offset == buf->size) {
			err = ssdfs_peb_realloc_write_buffer(buf);
			if (err == -E2BIG) {
				err = 0;

#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("buffer is full: "
					  "write_offset %u, size %zu\n",
					  buf->write_offset,
					  buf->size);
#endif /* CONFIG_SSDFS_DEBUG */

				is_buffer_full = true;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to reallocate buffer: "
					  "err %d\n", err);
				return err;
			}
		}
	} else {
		folio_index = *write_offset / area->array.folio_size;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("area->write_offset %u, blk_desc_size %zu, "
			  "write_offset %u, folio_index %lu\n",
			  area->write_offset, blk_desc_size,
			  *write_offset, folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

		folio = ssdfs_peb_grab_area_folio(pebi, &area->array, area_type,
						  folio_index, blk_desc_size);
		if (IS_ERR_OR_NULL(folio)) {
			err = (folio == NULL ? -ERANGE : PTR_ERR(folio));
			SSDFS_ERR("fail to get folio %lu for area %#x\n",
				  folio_index, area_type);
			return err;
		}

		offset_inside_folio = *write_offset % folio_size(folio);

		err = __ssdfs_memcpy_to_folio(folio,
					      offset_inside_folio,
					      folio_size(folio),
					      desc,
					      0, blk_desc_size,
					      blk_desc_size);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: "
				  "offset_inside_folio %u, blk_desc_size %zu, "
				  "err %d\n",
				  offset_inside_folio, blk_desc_size, err);
			goto finish_copy;
		}

		folio_mark_uptodate(folio);

		err = ssdfs_folio_array_set_folio_dirty(&area->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: "
				  "err %d\n",
				  folio_index, err);
		}

finish_copy:
		ssdfs_folio_unlock(folio);
		ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

		if (unlikely(err))
			return err;
	}

	id = ssdfs_get_peb_migration_id_checked(pebi);
	if (unlikely(id < 0)) {
		SSDFS_ERR("invalid peb_migration_id: "
			  "seg %llu, peb_id %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, id);
		return id;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(id > U8_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	/* Prepare block descriptor's offset in PEB */
	off->peb_index = pebi->peb_index;
	off->peb_migration_id = (u8)id;
	off->peb_page = data_off->peb_page;
	off->log_area = area_type;
	off->byte_offset = *write_offset;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, peb_id %llu, "
		  "peb_index %u, peb_migration_id %u, peb_page %u, "
		  "log_area %#x, byte_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  off->peb_index,
		  off->peb_migration_id,
		  off->peb_page,
		  off->log_area,
		  off->byte_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	area->write_offset = *write_offset + blk_desc_size;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("area->write_offset %u, write_offset %u\n",
		  area->write_offset, *write_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_buffer_full)
		return -E2BIG;

	return 0;
}

/*
 * ssdfs_peb_compress_blk_desc_fragment_in_place() - compress fragment in place
 * @pebi: pointer on PEB object
 * @uncompr_size: uncompressed size
 * @compr_size: compressed size of data [out]
 *
 * This method tries to compressed data directly into destination
 * page. If available space is not enough, then method returns error.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOENT     - memory page is not available.
 * %-E2BIG      - available space is not enough for compression.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_compress_blk_desc_fragment_in_place(struct ssdfs_peb_info *pebi,
						  size_t uncompr_size,
						  size_t *compr_size)
{
	struct ssdfs_fs_info *fsi;
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	struct ssdfs_peb_area *area;
	struct ssdfs_peb_temp_buffer *buf;
	struct ssdfs_smart_folio folio;
	unsigned char *kaddr;
	u8 compr_type;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !compr_size);

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "uncompr_size %zu\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  pebi->current_log.start_block,
		  uncompr_size);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	area = &pebi->current_log.area[area_type];
	buf = &area->metadata.area.blk_desc.flush_buf;

	if (uncompr_size > buf->size) {
		SSDFS_ERR("uncompr_size %zu > buf->size %zu\n",
			  uncompr_size, buf->size);
		return -ERANGE;
	}

	switch (pebi->current_log.blk2off_compression) {
	case SSDFS_BLK2OFF_TBL_NOCOMPR_TYPE:
		compr_type = SSDFS_COMPR_NONE;
		break;
	case SSDFS_BLK2OFF_TBL_ZLIB_COMPR_TYPE:
		compr_type = SSDFS_COMPR_ZLIB;
		break;
	case SSDFS_BLK2OFF_TBL_LZO_COMPR_TYPE:
		compr_type = SSDFS_COMPR_LZO;
		break;
	case SSDFS_BLK2OFF_TBL_LZ4_COMPR_TYPE:
		compr_type = SSDFS_COMPR_LZ4;
		break;
	case SSDFS_BLK2OFF_TBL_ZSTD_COMPR_TYPE:
		compr_type = SSDFS_COMPR_ZSTD;
		break;
	default:
		BUG();
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!buf->ptr);

	SSDFS_DBG("BUF DUMP: size %zu\n",
		  buf->size);
	print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
			     buf->ptr,
			     buf->size);
	SSDFS_DBG("\n");
#endif /* CONFIG_SSDFS_DEBUG */

	err = SSDFS_OFF2FOLIO(area->array.folio_size,
			      area->compressed_offset, &folio.desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert offset into folio: "
			  "compressed_offset %u, err %d\n",
			  area->compressed_offset, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!IS_SSDFS_OFF2FOLIO_VALID(&folio.desc));
#endif /* CONFIG_SSDFS_DEBUG */

	folio.ptr = ssdfs_peb_grab_area_folio(pebi, &area->array, area_type,
					      folio.desc.folio_index,
					      uncompr_size);
	if (IS_ERR_OR_NULL(folio.ptr)) {
		err = (folio.ptr == NULL ? -ERANGE : PTR_ERR(folio.ptr));
		SSDFS_ERR("fail to get folio %u for area %#x\n",
			  folio.desc.folio_index, area_type);
		return err;
	}

	*compr_size = PAGE_SIZE - folio.desc.offset_inside_page;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("area->compressed_offset %u, folio_index %u, "
		  "offset_inside_page %u, compr_size %zu\n",
		  area->compressed_offset, folio.desc.folio_index,
		  folio.desc.offset_inside_page, *compr_size);
#endif /* CONFIG_SSDFS_DEBUG */

	kaddr = kmap_local_folio(folio.ptr, folio.desc.page_offset);
	err = ssdfs_compress(compr_type,
			     buf->ptr,
			     (u8 *)kaddr + folio.desc.offset_inside_page,
			     &uncompr_size, compr_size);
	flush_dcache_folio(folio.ptr);
	kunmap_local(kaddr);

	if (err == -E2BIG) {
		*compr_size = uncompr_size;
		SSDFS_DBG("unable to compress fragment in place: "
			  "uncompr_size %zu\n",
			  uncompr_size);
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to compress fragment in place: "
			  "uncompr_size %zu, err %d\n",
			  uncompr_size, err);
	} else {
		folio_mark_uptodate(folio.ptr);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("area->compressed_offset %u, folio_index %u, "
			  "offset_inside_page %u, compr_size %zu\n",
			  area->compressed_offset, folio.desc.folio_index,
			  folio.desc.offset_inside_page, *compr_size);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_folio_array_set_folio_dirty(&area->array,
							folio.desc.folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %u dirty: "
				  "err %d\n",
				  folio.desc.folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio.ptr);
	ssdfs_folio_put(folio.ptr);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio.ptr, folio_ref_count(folio.ptr));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * __ssdfs_peb_copy_blob_into_page_cache() - copy blob into page cache
 * @pebi: pointer on PEB object
 * @blob: pointer on blob buffer
 * @blob_size: blob size in bytes
 * @copied_len: really copied length [out]
 *
 * This method tries to store blob into page cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - unable to allocate memory.
 * %-ERANGE     - internal error.
 * %-ENOSPC     - log is full.
 */
static
int __ssdfs_peb_copy_blob_into_page_cache(struct ssdfs_peb_info *pebi,
					  void *blob, size_t blob_size,
					  size_t *copied_len)
{
	struct ssdfs_fs_info *fsi;
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	struct ssdfs_peb_area *area;
	struct folio *folio;
	u32 offset;
	pgoff_t folio_index;
	u32 offset_inside_folio;
	size_t copy_len;
	int err = 0, res = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !blob || !copied_len);

	SSDFS_DBG("peb %llu, current_log.start_block %u, "
		  "blob_size %zu, copied_len %zu\n",
		  pebi->peb_id,
		  pebi->current_log.start_block,
		  blob_size, *copied_len);
#endif /* CONFIG_SSDFS_DEBUG */

	if (*copied_len >= blob_size) {
		SSDFS_ERR("copied_len %zu >= blob_size %zu\n",
			  *copied_len, blob_size);
		return -ERANGE;
	}

	fsi = pebi->pebc->parent_si->fsi;
	area = &pebi->current_log.area[area_type];

	offset = area->compressed_offset + *copied_len;
	folio_index = offset / area->array.folio_size;

	folio = ssdfs_peb_grab_area_folio(pebi, &area->array, area_type,
					  folio_index, blob_size);
	if (IS_ERR_OR_NULL(folio)) {
		err = (folio == NULL ? -ERANGE : PTR_ERR(folio));

		if (err == -EAGAIN) {
			res = -ENOSPC;

			folio = ssdfs_folio_array_grab_folio(&area->array,
							     folio_index);
			if (IS_ERR_OR_NULL(folio)) {
				SSDFS_ERR("fail to add folio %lu into area %#x space\n",
					  folio_index, area_type);
				return -ENOMEM;
			}

			__ssdfs_memzero_folio(folio, 0, folio_size(folio),
					      folio_size(folio));

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full: grab last folio %lu for area %#x: "
				  "blob_size %zu, copied_len %zu\n",
				  folio_index, area_type,
				  blob_size, *copied_len);
#endif /* CONFIG_SSDFS_DEBUG */
		} else {
			SSDFS_ERR("fail to grab folio %lu for area %#x: "
				  "blob_size %zu, copied_len %zu, err %d\n",
				  folio_index, area_type,
				  blob_size, *copied_len, err);
			return err;
		}
	}

	offset_inside_folio = offset % folio_size(folio);
	copy_len = folio_size(folio) - offset_inside_folio;
	copy_len = min_t(size_t, copy_len, blob_size - *copied_len);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("area->compressed_offset %u, offset %u, "
		  "folio_index %lu, offset_inside_folio %u, copy_len %zu\n",
		  area->compressed_offset, offset, folio_index,
		  offset_inside_folio, copy_len);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_memcpy_to_folio(folio,
				      offset_inside_folio,
				      folio_size(folio),
				      blob, *copied_len, PAGE_SIZE,
				      copy_len);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: err %d\n", err);
		goto unlock_grabbed_folio;
	}

	folio_mark_uptodate(folio);

	err = ssdfs_folio_array_set_folio_dirty(&area->array,
						folio_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set folio %lu dirty: "
			  "err %d\n",
			  folio_index, err);
		goto unlock_grabbed_folio;
	}

	*copied_len += copy_len;

	if (*copied_len != blob_size) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("not full blob has been copied: "
			  "*copied_len %zu, blob_size %zu\n",
			  *copied_len, blob_size);
#endif /* CONFIG_SSDFS_DEBUG */
		if (res == -ENOSPC) {
			res = -ERANGE;
			SSDFS_ERR("fail to copy blob: log is full\n");
		} else
			err = -EAGAIN;
	}

unlock_grabbed_folio:
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return res == 0 ? err : res;
}

/*
 * ssdfs_peb_copy_blob_into_page_cache() - copy blob into page cache
 * @pebi: pointer on PEB object
 * @blob: pointer on blob buffer
 * @blob_size: blob size in bytes
 *
 * This method tries to store blob into page cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - unable to allocate memory.
 * %-ERANGE     - internal error.
 * %-ENOSPC     - log is full.
 */
static
int ssdfs_peb_copy_blob_into_page_cache(struct ssdfs_peb_info *pebi,
					void *blob, size_t blob_size)
{
	size_t copied_len = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !blob);

	SSDFS_DBG("peb %llu, current_log.start_block %u, "
		  "blob_size %zu\n",
		  pebi->peb_id,
		  pebi->current_log.start_block,
		  blob_size);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_peb_copy_blob_into_page_cache(pebi,
						    blob,
						    blob_size,
						    &copied_len);
	if (err == -EAGAIN) {
		if (copied_len >= blob_size) {
			SSDFS_ERR("invalid result: "
				  "copied_len %zu >= blob_size %zu\n",
				  copied_len, blob_size);
			return -ERANGE;
		}

		err = __ssdfs_peb_copy_blob_into_page_cache(pebi,
							    blob,
							    blob_size,
							    &copied_len);
		if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full\n");
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to copy blob into page cache: "
				  "err %d\n", err);
			return err;
		}
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to copy blob into page cache: "
			  "err %d\n", err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_peb_compress_blk_desc_fragment_in_buffer() - compress fragment in buffer
 * @pebi: pointer on PEB object
 * @uncompr_size: uncompressed size
 * @compr_size: compressed size of data [out]
 *
 * This method allocates temporary buffer, compress data into
 * the buffer, and store the compressed data memory pages.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - unable to allocate memory.
 * %-ERANGE     - internal error.
 * %-E2BIG      - fragment is stored uncompressed.
 * %-ENOSPC     - log is full.
 */
static
int ssdfs_peb_compress_blk_desc_fragment_in_buffer(struct ssdfs_peb_info *pebi,
						   size_t uncompr_size,
						   size_t *compr_size)
{
	struct ssdfs_fs_info *fsi;
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	struct ssdfs_peb_area *area;
	struct ssdfs_peb_temp_buffer *buf;
	u8 compr_type;
	void *compr_buf = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(!uncompr_size || !compr_size);

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "uncompr_size %zu\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  pebi->current_log.start_block,
		  uncompr_size);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	area = &pebi->current_log.area[area_type];
	buf = &area->metadata.area.blk_desc.flush_buf;

	if (uncompr_size <= SSDFS_UNCOMPR_BLOB_UPPER_THRESHOLD) {
		err = ssdfs_peb_copy_blob_into_page_cache(pebi,
							  buf->ptr,
							  uncompr_size);
		if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("blob has been stored uncompressed: "
				  "size %zu\n", uncompr_size);
			SSDFS_DBG("log is full\n");
#endif /* CONFIG_SSDFS_DEBUG */
			*compr_size = uncompr_size;
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to copy blob into page cache: "
				  "err %d\n", err);
			return err;
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("blob has been stored uncompressed: "
				  "size %zu\n", uncompr_size);
#endif /* CONFIG_SSDFS_DEBUG */
			*compr_size = uncompr_size;
			return -E2BIG;
		}
	}

	switch (pebi->current_log.blk2off_compression) {
	case SSDFS_BLK2OFF_TBL_NOCOMPR_TYPE:
		compr_type = SSDFS_COMPR_NONE;
		break;
	case SSDFS_BLK2OFF_TBL_ZLIB_COMPR_TYPE:
		compr_type = SSDFS_COMPR_ZLIB;
		break;
	case SSDFS_BLK2OFF_TBL_LZO_COMPR_TYPE:
		compr_type = SSDFS_COMPR_LZO;
		break;
	case SSDFS_BLK2OFF_TBL_LZ4_COMPR_TYPE:
		compr_type = SSDFS_COMPR_LZ4;
		break;
	case SSDFS_BLK2OFF_TBL_ZSTD_COMPR_TYPE:
		compr_type = SSDFS_COMPR_ZSTD;
		break;
	default:
		BUG();
	}

	compr_buf = ssdfs_flush_kzalloc(PAGE_SIZE, GFP_KERNEL);
	if (!compr_buf) {
		SSDFS_ERR("fail to allocate buffer\n");
		return -ENOMEM;
	}

	*compr_size = PAGE_SIZE;
	err = ssdfs_compress(compr_type,
			     buf->ptr, compr_buf,
			     &uncompr_size, compr_size);
	if (err == -E2BIG || err == -EOPNOTSUPP) {
		*compr_size = uncompr_size;
		err = ssdfs_peb_copy_blob_into_page_cache(pebi,
							  buf->ptr,
							  uncompr_size);
		if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full\n");
#endif /* CONFIG_SSDFS_DEBUG */
			goto free_compr_buf;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to copy blob into page cache: "
				  "err %d\n", err);
			goto free_compr_buf;
		} else {
			err = -E2BIG;
			*compr_size = uncompr_size;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("blob has been stored uncompressed: "
				  "seg %llu, peb %llu, "
				  "current_log.start_block %u, size %zu\n",
				  pebi->pebc->parent_si->seg_id,
				  pebi->peb_id,
				  pebi->current_log.start_block,
				  uncompr_size);
#endif /* CONFIG_SSDFS_DEBUG */
			goto free_compr_buf;
		}
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to compress fragment in buffer: "
			  "uncompr_size %zu, err %d\n",
			  uncompr_size, err);
		goto free_compr_buf;
	} else {
		err = ssdfs_peb_copy_blob_into_page_cache(pebi,
							  compr_buf,
							  *compr_size);
		if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full\n");
#endif /* CONFIG_SSDFS_DEBUG */
			goto free_compr_buf;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to copy blob into page cache: "
				  "err %d\n", err);
			goto free_compr_buf;
		}
	}

free_compr_buf:
	ssdfs_flush_kfree(compr_buf);

	return err;
}

/*
 * ssdfs_peb_compress_blk_descs_fragment() - compress block descriptor fragment
 * @pebi: pointer on PEB object
 * @uncompr_size: size of uncompressed fragment
 * @compr_size: size of compressed fragment [out]
 *
 * This function tries to compress block descriptor fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to get fragment descriptor.
 * %-E2BIG      - fragment is stored uncompressed.
 * %-ENOSPC     - log is full.
 */
static
int ssdfs_peb_compress_blk_descs_fragment(struct ssdfs_peb_info *pebi,
					  size_t uncompr_size,
					  size_t *compr_size)
{
	struct ssdfs_fs_info *fsi;
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	struct ssdfs_peb_area *area;
	struct ssdfs_peb_temp_buffer *buf;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !compr_size);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	area = &pebi->current_log.area[area_type];
	buf = &area->metadata.area.blk_desc.flush_buf;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, "
		  "compressed_offset %u, write_offset %u, "
		  "uncompr_size %zu\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  area->compressed_offset,
		  area->write_offset,
		  uncompr_size);
#endif /* CONFIG_SSDFS_DEBUG */

	if (uncompr_size > buf->size) {
		SSDFS_ERR("uncompr_size %zu > buf->size %zu\n",
			  uncompr_size, buf->size);
		return -ERANGE;
	}

	err = ssdfs_peb_compress_blk_desc_fragment_in_place(pebi,
							    uncompr_size,
							    compr_size);
	if (err == -E2BIG) {
		err = ssdfs_peb_compress_blk_desc_fragment_in_buffer(pebi,
							    uncompr_size,
							    compr_size);
		if (err == -E2BIG) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment has been stored uncompressed: "
				  "size %zu\n", uncompr_size);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_fragment_compress;
		} else if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full\n");
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_fragment_compress;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to compress fragment: "
				  "uncompr_size %zu, "
				  "err %d\n",
				  uncompr_size,
				  err);
			goto finish_fragment_compress;
		}
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to compress fragment: "
			  "uncompr_size %zu, compr_size %zu, err %d\n",
			  uncompr_size, *compr_size, err);
		goto finish_fragment_compress;
	}

finish_fragment_compress:
	memset(buf->ptr, 0, buf->size);
	buf->write_offset = 0;

	return err;
}

/*
 * ssdfs_initialize_next_free_fragment_descriptor() - initialize free descriptor
 * @pebi: pointer on PEB object
 * @area_type: type of area
 * @fragment_type: type of fragment
 * @sequence_id: fragment's sequence ID
 * @offset: fragment offset in bytes
 */
static inline
int ssdfs_initialize_next_free_fragment_descriptor(struct ssdfs_peb_info *pebi,
						   int area_type,
						   u8 fragment_type,
						   u8 sequence_id,
						   u8 flags,
						   u32 offset)
{
	struct ssdfs_fragment_desc *meta_desc;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);

	SSDFS_DBG("seg %llu, peb %llu, "
		  "area_type %#x, fragment_type %#x, "
		  "sequence_id %u, flags %#x, offset %u\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id, area_type, fragment_type,
		  sequence_id, flags, offset);
#endif /* CONFIG_SSDFS_DEBUG */

	meta_desc = ssdfs_peb_get_area_free_frag_desc(pebi, area_type);
	if (IS_ERR(meta_desc)) {
		SSDFS_ERR("fail to get current fragment descriptor: "
			  "err %d\n",
			  (int)PTR_ERR(meta_desc));
		return PTR_ERR(meta_desc);
	} else if (!meta_desc) {
		err = -ERANGE;
		SSDFS_ERR("fail to get current fragment descriptor: "
			  "err %d\n",
			  err);
		return err;
	}

	meta_desc->magic = SSDFS_FRAGMENT_DESC_MAGIC;
	meta_desc->type = fragment_type;
	meta_desc->flags = flags;
	meta_desc->sequence_id = sequence_id;
	meta_desc->offset = cpu_to_le32(offset);
	meta_desc->compr_size = cpu_to_le16(0);
	meta_desc->uncompr_size = cpu_to_le16(0);
	meta_desc->checksum = 0;

	return 0;
}

/*
 * ssdfs_peb_store_compressed_block_descriptor() - store block descriptor
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @blk_desc: block descriptor
 * @data_off: offset to data in PEB [in]
 * @desc_off: offset to block descriptor in PEB [out]
 *
 * This function tries to compress and to store block descriptor
 * into dedicated area.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to get fragment descriptor.
 * %-ENOSPC     - log is full.
 */
static
int ssdfs_peb_store_compressed_block_descriptor(struct ssdfs_peb_info *pebi,
					struct ssdfs_segment_request *req,
					struct ssdfs_block_descriptor *blk_desc,
					struct ssdfs_peb_phys_offset *data_off,
					struct ssdfs_peb_phys_offset *desc_off)
{
	struct ssdfs_fs_info *fsi;
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	struct ssdfs_peb_area *area;
	struct ssdfs_peb_temp_buffer *buf;
	struct ssdfs_fragments_chain_header *chain_hdr;
	struct ssdfs_fragment_desc *meta_desc;
	size_t blk_desc_size = sizeof(struct ssdfs_block_descriptor);
	u32 write_offset = 0;
	u32 old_offset;
	u16 bytes_count;
	u16 fragments_count;
	size_t compr_size = 0;
	u8 fragment_type = SSDFS_DATA_BLK_DESC;
	int err, res = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !req || !blk_desc || !data_off || !desc_off);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, ino %llu, "
		  "logical_offset %llu, processed_blks %d\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  req->extent.ino, req->extent.logical_offset,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	area = &pebi->current_log.area[area_type];
	buf = &area->metadata.area.blk_desc.flush_buf;
	chain_hdr = &area->metadata.area.blk_desc.table.chain_hdr;
	fragments_count = le16_to_cpu(chain_hdr->fragments_count);

	switch (pebi->current_log.blk2off_compression) {
	case SSDFS_BLK2OFF_TBL_NOCOMPR_TYPE:
		fragment_type = SSDFS_DATA_BLK_DESC;
		break;
	case SSDFS_BLK2OFF_TBL_ZLIB_COMPR_TYPE:
		fragment_type = SSDFS_DATA_BLK_DESC_ZLIB;
		break;
	case SSDFS_BLK2OFF_TBL_LZO_COMPR_TYPE:
		fragment_type = SSDFS_DATA_BLK_DESC_LZO;
		break;
	case SSDFS_BLK2OFF_TBL_LZ4_COMPR_TYPE:
		fragment_type = SSDFS_DATA_BLK_DESC_LZ4;
		break;
	case SSDFS_BLK2OFF_TBL_ZSTD_COMPR_TYPE:
		fragment_type = SSDFS_DATA_BLK_DESC_ZSTD;
		break;
	default:
		BUG();
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fragments_count %u, fragment_type %#x\n",
		  fragments_count, fragment_type);
#endif /* CONFIG_SSDFS_DEBUG */

	if (fragments_count == 0) {
		err = ssdfs_initialize_next_free_fragment_descriptor(pebi,
						area_type, fragment_type,
						0, SSDFS_FRAGMENT_HAS_CSUM,
						area->compressed_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to initialize next free fragment: "
				  "err %d\n", err);
			return err;
		}
	} else if (fragments_count == SSDFS_BLK_TABLE_MAX) {
		err = ssdfs_peb_store_area_block_table(pebi, area_type,
						SSDFS_MULTIPLE_HDR_CHAIN);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store area's block table: "
				  "area %#x, err %d\n",
				  area_type, err);
			return err;
		}

		err = ssdfs_peb_allocate_area_block_table(pebi, area_type);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full, "
				  "unable to add next fragments chain: "
				  "area %#x\n",
				  area_type);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to add next fragments chain: "
				  "area %#x\n",
				  area_type);
			return err;
		}

		if (area->metadata.sequence_id == U8_MAX)
			area->metadata.sequence_id = 0;
		else
			area->metadata.sequence_id++;

		err = ssdfs_initialize_next_free_fragment_descriptor(pebi,
						area_type, fragment_type,
						area->metadata.sequence_id,
						SSDFS_FRAGMENT_HAS_CSUM,
						area->compressed_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to initialize next free fragment: "
				  "err %d\n", err);
			return err;
		}
	}

	meta_desc = ssdfs_peb_get_area_cur_frag_desc(pebi, area_type);
	if (IS_ERR(meta_desc)) {
		SSDFS_ERR("fail to get current fragment descriptor: "
			  "err %d\n",
			  (int)PTR_ERR(meta_desc));
		return PTR_ERR(meta_desc);
	} else if (!meta_desc) {
		err = -ERANGE;
		SSDFS_ERR("fail to get current fragment descriptor: "
			  "err %d\n",
			  err);
		return err;
	}

	old_offset = le32_to_cpu(meta_desc->offset);
	bytes_count = le16_to_cpu(meta_desc->uncompr_size);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("old_offset %u, bytes_count %u\n",
		  old_offset, bytes_count);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_prepare_block_descriptor(pebi, req, data_off,
						 blk_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to prepare block descriptor: "
			  "ino %llu, logical_offset %llu, "
			  "processed_blks %d, err %d\n",
			  req->extent.ino, req->extent.logical_offset,
			  req->result.processed_blks, err);
		return err;
	}

	err = ssdfs_peb_write_block_descriptor(pebi, req, blk_desc,
						data_off, desc_off,
						&write_offset);
	if (err == -E2BIG) {
		/*
		 * continue logic
		 */
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to write block descriptor: "
			  "ino %llu, logical_offset %llu, "
			  "processed_blks %d, err %d\n",
			  req->extent.ino, req->extent.logical_offset,
			  req->result.processed_blks, err);
		return err;
	}

	bytes_count += blk_desc_size;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("bytes_count %u\n",
		  bytes_count);
#endif /* CONFIG_SSDFS_DEBUG */

	if (err == -E2BIG) {
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!buf->ptr);

		if (buf->write_offset != buf->size) {
			SSDFS_ERR("invalid request: "
				  "buf->write_offset %u, buf->size %zu\n",
				  buf->write_offset, buf->size);
			return -ERANGE;
		}
#endif /* CONFIG_SSDFS_DEBUG */

		if (bytes_count > buf->size) {
			SSDFS_ERR("invalid size: "
				  "bytes_count %u > buf->size %zu\n",
				  bytes_count, buf->size);
			return -ERANGE;
		}

		meta_desc->checksum = ssdfs_crc32_le(buf->ptr, bytes_count);

		if (le32_to_cpu(meta_desc->checksum) == 0) {
			SSDFS_WARN("checksum is invalid: "
				   "seg %llu, peb %llu, ino %llu, "
				   "logical_offset %llu, processed_blks %d, "
				   "bytes_count %u\n",
				   pebi->pebc->parent_si->seg_id,
				   pebi->peb_id,
				   req->extent.ino,
				   req->extent.logical_offset,
				   req->result.processed_blks,
				   bytes_count);
			return -ERANGE;
		}

		err = ssdfs_peb_compress_blk_descs_fragment(pebi,
							    bytes_count,
							    &compr_size);
		if (err == -E2BIG) {
			err = 0;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment has been stored uncompressed: "
				  "size %zu\n", compr_size);
#endif /* CONFIG_SSDFS_DEBUG */
			compr_size = bytes_count;
			meta_desc->type = SSDFS_DATA_BLK_DESC;
		} else if (err == -ENOSPC) {
			err = 0;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full\n");
#endif /* CONFIG_SSDFS_DEBUG */
			res = -ENOSPC;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to compress blk desc fragment: "
				  "err %d\n", err);
			return err;
		}

		meta_desc->offset = cpu_to_le32(area->compressed_offset);

#ifdef CONFIG_SSDFS_DEBUG
		WARN_ON(compr_size > U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
		meta_desc->compr_size = cpu_to_le16((u16)compr_size);

#ifdef CONFIG_SSDFS_DEBUG
		WARN_ON(bytes_count > U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
		meta_desc->uncompr_size = cpu_to_le16((u16)bytes_count);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("offset %u, compr_size %u, "
			  "uncompr_size %u, checksum %#x\n",
			  le32_to_cpu(meta_desc->offset),
			  le16_to_cpu(meta_desc->compr_size),
			  le16_to_cpu(meta_desc->uncompr_size),
			  le32_to_cpu(meta_desc->checksum));
#endif /* CONFIG_SSDFS_DEBUG */

		area->compressed_offset += compr_size;
		le32_add_cpu(&chain_hdr->compr_bytes, compr_size);

		if (area->metadata.sequence_id == U8_MAX)
			area->metadata.sequence_id = 0;
		else
			area->metadata.sequence_id++;

		if (!err) {
			err =
			    ssdfs_initialize_next_free_fragment_descriptor(pebi,
						    area_type, fragment_type,
						    area->metadata.sequence_id,
						    SSDFS_FRAGMENT_HAS_CSUM,
						    area->compressed_offset);
			if (unlikely(err)) {
				SSDFS_ERR("fail to initialize next free fragment: "
					  "err %d\n", err);
				return err;
			}
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("old_offset %u, write_offset %u, bytes_count %u\n",
			  old_offset, area->compressed_offset, bytes_count);
		SSDFS_DBG("fragments_count %u, fragment (offset %u, "
			  "compr_size %u, sequence_id %u, type %#x)\n",
			  le16_to_cpu(chain_hdr->fragments_count),
			  le32_to_cpu(meta_desc->offset),
			  le16_to_cpu(meta_desc->compr_size),
			  meta_desc->sequence_id,
			  meta_desc->type);
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
		BUG_ON(bytes_count >= U16_MAX);

		meta_desc->uncompr_size = cpu_to_le16((u16)bytes_count);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("old_offset %u, write_offset %u, bytes_count %u\n",
			  old_offset, write_offset, bytes_count);
		SSDFS_DBG("fragments_count %u, fragment (offset %u, "
			  "uncompr_size %u, sequence_id %u, type %#x)\n",
			  le16_to_cpu(chain_hdr->fragments_count),
			  le32_to_cpu(meta_desc->offset),
			  le16_to_cpu(meta_desc->uncompr_size),
			  meta_desc->sequence_id,
			  meta_desc->type);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	le32_add_cpu(&chain_hdr->uncompr_bytes, (u32)blk_desc_size);

	return res;
}

/*
 * __ssdfs_peb_store_block_descriptor() - store block descriptor into area
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @blk_desc: block descriptor
 * @data_off: offset to data in PEB [in]
 * @desc_off: offset to block descriptor in PEB [out]
 *
 * This function tries to store block descriptor into dedicated area.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to get fragment descriptor.
 */
static
int __ssdfs_peb_store_block_descriptor(struct ssdfs_peb_info *pebi,
					struct ssdfs_segment_request *req,
					struct ssdfs_block_descriptor *blk_desc,
					struct ssdfs_peb_phys_offset *data_off,
					struct ssdfs_peb_phys_offset *desc_off)
{
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	struct ssdfs_peb_area *area;
	struct ssdfs_fragments_chain_header *chain_hdr;
	struct ssdfs_fragment_desc *meta_desc;
	u32 write_offset, old_offset;
	u32 old_page_index, new_page_index;
	size_t blk_desc_size = sizeof(struct ssdfs_block_descriptor);
	u16 bytes_count;
	u16 fragments_count;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !req || !blk_desc || !data_off || !desc_off);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, ino %llu, "
		  "logical_offset %llu, processed_blks %d\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  req->extent.ino, req->extent.logical_offset,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	area = &pebi->current_log.area[area_type];
	chain_hdr = &area->metadata.area.blk_desc.table.chain_hdr;
	fragments_count = le16_to_cpu(chain_hdr->fragments_count);

	if (fragments_count == 0) {
		err = ssdfs_initialize_next_free_fragment_descriptor(pebi,
						area_type, SSDFS_DATA_BLK_DESC,
						0, 0, area->write_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to initialize next free fragment: "
				  "err %d\n", err);
			return err;
		}
	}

	meta_desc = ssdfs_peb_get_area_cur_frag_desc(pebi, area_type);
	if (IS_ERR(meta_desc)) {
		SSDFS_ERR("fail to get current fragment descriptor: "
			  "err %d\n",
			  (int)PTR_ERR(meta_desc));
		return PTR_ERR(meta_desc);
	} else if (!meta_desc) {
		err = -ERANGE;
		SSDFS_ERR("fail to get current fragment descriptor: "
			  "err %d\n",
			  err);
		return err;
	}

	old_offset = le32_to_cpu(meta_desc->offset);
	old_page_index = old_offset / PAGE_SIZE;
	new_page_index = area->write_offset / PAGE_SIZE;
	bytes_count = le16_to_cpu(meta_desc->compr_size);

	if (old_page_index != new_page_index &&
	    fragments_count == SSDFS_NEXT_BLK_TABLE_INDEX) {
		err = ssdfs_peb_store_area_block_table(pebi, area_type,
						SSDFS_MULTIPLE_HDR_CHAIN);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store area's block table: "
				  "area %#x, err %d\n",
				  area_type, err);
			return err;
		}

		err = ssdfs_peb_allocate_area_block_table(pebi,
							  area_type);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full, "
				  "unable to add next fragments chain: "
				  "area %#x\n",
				  area_type);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to add next fragments chain: "
				  "area %#x\n",
				  area_type);
			return err;
		}
	}

	err = ssdfs_peb_prepare_block_descriptor(pebi, req, data_off,
						 blk_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to prepare block descriptor: "
			  "ino %llu, logical_offset %llu, "
			  "processed_blks %d, err %d\n",
			  req->extent.ino, req->extent.logical_offset,
			  req->result.processed_blks, err);
		return err;
	}

	err = ssdfs_peb_write_block_descriptor(pebi, req, blk_desc,
						data_off, desc_off,
						&write_offset);
	if (unlikely(err)) {
		SSDFS_ERR("fail to write block descriptor: "
			  "ino %llu, logical_offset %llu, "
			  "processed_blks %d, err %d\n",
			  req->extent.ino, req->extent.logical_offset,
			  req->result.processed_blks, err);
		return err;
	}

	new_page_index = write_offset / PAGE_SIZE;

	if (old_page_index == new_page_index) {
		bytes_count += blk_desc_size;

		BUG_ON(bytes_count >= U16_MAX);

		meta_desc->compr_size = cpu_to_le16((u16)bytes_count);
		meta_desc->uncompr_size = cpu_to_le16((u16)bytes_count);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("old_offset %u, write_offset %u, bytes_count %u\n",
			  old_offset, write_offset, bytes_count);
		SSDFS_DBG("fragments_count %u, fragment (offset %u, "
			  "compr_size %u, sequence_id %u, type %#x)\n",
			  le16_to_cpu(chain_hdr->fragments_count),
			  le32_to_cpu(meta_desc->offset),
			  le16_to_cpu(meta_desc->compr_size),
			  meta_desc->sequence_id,
			  meta_desc->type);
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
		meta_desc = ssdfs_peb_get_area_free_frag_desc(pebi, area_type);
		if (IS_ERR(meta_desc)) {
			SSDFS_ERR("fail to get vacant fragment descriptor: "
				  "err %d\n",
				  (int)PTR_ERR(meta_desc));
			return PTR_ERR(meta_desc);
		} else if (!meta_desc) {
			SSDFS_ERR("fail to get fragment descriptor: "
				  "area_type %#x\n",
				  area_type);
			return -ERANGE;
		}

		meta_desc->offset = cpu_to_le32(write_offset);
		meta_desc->compr_size = cpu_to_le16(blk_desc_size);
		meta_desc->uncompr_size = cpu_to_le16(blk_desc_size);
		meta_desc->checksum = 0;

		if (area->metadata.sequence_id == U8_MAX)
			area->metadata.sequence_id = 0;

		meta_desc->sequence_id = area->metadata.sequence_id++;

		meta_desc->magic = SSDFS_FRAGMENT_DESC_MAGIC;
		meta_desc->type = SSDFS_DATA_BLK_DESC;
		meta_desc->flags = 0;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("old_offset %u, write_offset %u, bytes_count %u\n",
			  old_offset, write_offset, bytes_count);
		SSDFS_DBG("fragments_count %u, fragment (offset %u, "
			  "compr_size %u, sequence_id %u, type %#x)\n",
			  le16_to_cpu(chain_hdr->fragments_count),
			  le32_to_cpu(meta_desc->offset),
			  le16_to_cpu(meta_desc->compr_size),
			  meta_desc->sequence_id,
			  meta_desc->type);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	le32_add_cpu(&chain_hdr->compr_bytes, (u32)blk_desc_size);
	le32_add_cpu(&chain_hdr->uncompr_bytes, (u32)blk_desc_size);

	return 0;
}

/*
 * ssdfs_peb_store_block_descriptor() - store block descriptor into area
 * @pebi: pointer on PEB object
 * @req: I/O request
 * @blk_desc: block descriptor
 * @data_off: offset to data in PEB [in]
 * @desc_off: offset to block descriptor in PEB [out]
 *
 * This function tries to store block descriptor into dedicated area.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - unable to get fragment descriptor.
 * %-ENOSPC     - log is full.
 */
static
int ssdfs_peb_store_block_descriptor(struct ssdfs_peb_info *pebi,
				struct ssdfs_segment_request *req,
				struct ssdfs_block_descriptor *blk_desc,
				struct ssdfs_peb_phys_offset *data_off,
				struct ssdfs_peb_phys_offset *desc_off)
{
	struct ssdfs_fs_info *fsi;
	u16 flags;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !req || !blk_desc || !data_off || !desc_off);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, ino %llu, "
		  "logical_offset %llu, processed_blks %d\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  req->extent.ino, req->extent.logical_offset,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	flags = pebi->current_log.blk2off_flags;

	if (flags & SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION) {
		err = ssdfs_peb_store_compressed_block_descriptor(pebi, req,
								  blk_desc,
								  data_off,
								  desc_off);
	} else {
		err = __ssdfs_peb_store_block_descriptor(pebi, req,
							  blk_desc,
							  data_off,
							  desc_off);
	}

	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to store block descriptor: "
			  "seg %llu, peb %llu, ino %llu, "
			  "logical_offset %llu, processed_blks %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  req->extent.ino,
			  req->extent.logical_offset,
			  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */
	} else if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("log is full: "
			  "seg %llu, peb %llu, ino %llu, "
			  "logical_offset %llu, processed_blks %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  req->extent.ino,
			  req->extent.logical_offset,
			  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to store block descriptor: "
			  "seg %llu, peb %llu, ino %llu, "
			  "logical_offset %llu, processed_blks %d, "
			  "err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  req->extent.ino,
			  req->extent.logical_offset,
			  req->result.processed_blks,
			  err);
	}

	return err;
}

/*
 * ssdfs_peb_store_block_descriptor_offset() - store offset in blk2off table
 * @pebi: pointer on PEB object
 * @logical_offset: offset in pages from file's begin
 * @logical_blk: segment's logical block
 * @blk_desc: block descriptor
 * @off: pointer on block descriptor offset
 */
static
int ssdfs_peb_store_block_descriptor_offset(struct ssdfs_peb_info *pebi,
					u32 logical_offset,
					u16 logical_blk,
					struct ssdfs_block_descriptor *blk_desc,
					struct ssdfs_peb_phys_offset *off)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_phys_offset_descriptor blk_desc_off;
	struct ssdfs_blk2off_table *table;
#ifdef CONFIG_SSDFS_DEBUG
	struct ssdfs_phys_offset_descriptor *desc_off_ptr;
	struct ssdfs_offset_position pos = {0};
	int migration_state = SSDFS_LBLOCK_UNKNOWN_STATE;
	u16 peb_index;
#endif /* CONFIG_SSDFS_DEBUG */
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !pebi->pebc->parent_si);
	BUG_ON(!pebi->pebc->parent_si->fsi);
	BUG_ON(!off);
	BUG_ON(logical_blk == U16_MAX);

	SSDFS_DBG("seg %llu, peb %llu, logical_offset %u, "
		  "logical_blk %u, area_type %#x,"
		  "peb_index %u, peb_page %u, byte_offset %u\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id, logical_offset, logical_blk,
		  off->log_area, off->peb_index,
		  off->peb_page, off->byte_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	blk_desc_off.page_desc.logical_offset = cpu_to_le32(logical_offset);
	blk_desc_off.page_desc.logical_blk = cpu_to_le16(logical_blk);
	blk_desc_off.page_desc.peb_page = cpu_to_le16(off->peb_page);

	blk_desc_off.blk_state.log_start_page =
		cpu_to_le16(pebi->current_log.start_block);
	blk_desc_off.blk_state.log_area = off->log_area;
	blk_desc_off.blk_state.peb_migration_id = off->peb_migration_id;
	blk_desc_off.blk_state.byte_offset = cpu_to_le32(off->byte_offset);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("PHYS OFFSET: logical_offset %u, logical_blk %u, "
		  "peb_page %u, log_start_block %u, "
		  "log_area %u, peb_migration_id %u, "
		  "byte_offset %u\n",
		  logical_offset, logical_blk,
		  off->peb_page, pebi->current_log.start_block,
		  off->log_area, off->peb_migration_id,
		  off->byte_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	table = pebi->pebc->parent_si->blk2off_table;

	err = ssdfs_blk2off_table_change_offset(table, logical_blk,
						off->peb_index,
						pebi->peb_id,
						blk_desc,
						&blk_desc_off);
	if (unlikely(err)) {
		struct ssdfs_segment_info *si;
		struct completion *end;
		struct ssdfs_maptbl_peb_relation pebr;
		u64 leb_id;

		SSDFS_ERR("fail to change offset: "
			  "logical_blk %u, err %d\n",
			  logical_blk, err);

		si = pebi->pebc->parent_si;
		leb_id = ssdfs_get_leb_id_for_peb_index(fsi, si->seg_id,
							pebi->peb_index);
		ssdfs_maptbl_convert_leb2peb(fsi, leb_id,
					     pebi->pebc->peb_type,
					     &pebr, &end);

		SSDFS_ERR("MAIN_INDEX: peb_id %llu, type %#x, "
			  "state %#x, consistency %#x; "
			  "RELATION_INDEX: peb_id %llu, type %#x, "
			  "state %#x, consistency %#x\n",
			  pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id,
			  pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].type,
			  pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].state,
			  pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].consistency,
			  pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].peb_id,
			  pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].type,
			  pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].state,
			  pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].consistency);

		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	desc_off_ptr = ssdfs_blk2off_table_convert(table, logical_blk,
						   &peb_index,
						   &migration_state,
						   &pos);
	if (IS_ERR_OR_NULL(desc_off_ptr)) {
		err = (desc_off_ptr == NULL ? -ERANGE : PTR_ERR(desc_off_ptr));
		SSDFS_ERR("fail to convert: "
			  "logical_blk %u, err %d\n",
			  logical_blk, err);
		return err;
	}

	if (blk_desc) {
		if (pos.blk_desc.buf.ino != blk_desc->ino ||
		    pos.blk_desc.buf.logical_offset !=
						blk_desc->logical_offset ||
		    pos.blk_desc.buf.peb_page != cpu_to_le16(off->peb_page)) {
			SSDFS_ERR("REQUEST (ino %llu, logical_offset %u, peb_page %u), "
				  "RESULT (ino %llu, logical_offset %u, peb_page %u)\n",
				  le64_to_cpu(blk_desc->ino),
				  le32_to_cpu(blk_desc->logical_offset),
				  off->peb_page,
				  le64_to_cpu(pos.blk_desc.buf.ino),
				  le32_to_cpu(pos.blk_desc.buf.logical_offset),
				  le16_to_cpu(pos.blk_desc.buf.peb_page));
			BUG();
		}
	}
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * __ssdfs_peb_create_block() - create data block
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to create data block in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EEXIST     - block has been created by log is full.
 * %-EAGAIN     - try again to add block.
 */
static
int __ssdfs_peb_create_block(struct ssdfs_peb_info *pebi,
			     struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_info *si;
	struct ssdfs_phys_offset_descriptor *blk_desc_off = NULL;
	struct ssdfs_block_descriptor blk_desc = {0};
	struct ssdfs_peb_phys_offset data_off = {0};
	struct ssdfs_peb_phys_offset desc_off = {0};
	struct ssdfs_offset_position pos = {0};
	struct ssdfs_block_bmap_range range;
	u16 logical_block;
	int processed_blks;
	u64 logical_offset;
	u32 rest_bytes;
	u32 written_bytes = 0;
	u32 len;
#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
	struct ssdfs_fingerprint_pair pair;
	bool is_block_duplicated = false;
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */
	int err, res = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->extent.data_bytes <
		(req->result.processed_blks *
			pebi->pebc->parent_si->fsi->pagesize));
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);
	BUG_ON(req->place.len >= U16_MAX);
	BUG_ON(req->result.processed_blks > req->place.len);

	SSDFS_DBG("ino %llu, seg %llu, peb %llu, "
		  "peb_index %u, logical_offset %llu, "
		  "processed_blks %d, logical_block %u, data_bytes %u, "
		  "cno %llu, parent_snapshot %llu, cmd %#x, type %#x\n",
		  req->extent.ino, req->place.start.seg_id,
		  pebi->peb_id, pebi->peb_index,
		  req->extent.logical_offset, req->result.processed_blks,
		  req->place.start.blk_index,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->private.cmd, req->private.type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	si = pebi->pebc->parent_si;
	processed_blks = req->result.processed_blks;
	logical_block = req->place.start.blk_index + processed_blks;
	rest_bytes = ssdfs_request_rest_bytes(pebi, req);
	logical_offset = req->extent.logical_offset +
				((u64)processed_blks * fsi->pagesize);
	logical_offset /= fsi->pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, peb_index %u, "
		  "logical_block %u, logical_offset %llu, "
		  "processed_blks %d, rest_size %u\n",
		  req->place.start.seg_id,
		  pebi->peb_id, pebi->peb_index,
		  logical_block, logical_offset,
		  processed_blks, rest_bytes);

	BUG_ON(logical_offset >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_reserve_block_descriptor(pebi, req);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to add block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, logical_block,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to reserve block descriptor: "
			  "seg %llu, logical_block %u, peb %llu, err %d\n",
			  req->place.start.seg_id, logical_block,
			  pebi->peb_id, err);
		return err;
	}

#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
	is_block_duplicated = is_ssdfs_block_duplicated(pebi, req, &pair);
	if (!is_block_duplicated) {
		data_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
		desc_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
		err = ssdfs_peb_add_block_into_data_area(pebi, req,
							 blk_desc_off, &pos,
							 &data_off,
							 &written_bytes);
	} else {
		data_off.state = SSDFS_PHYS_OFFSET_DEDUPLICATED_OFFSET;
		data_off.peb_index = pebi->peb_index;
		desc_off.state = SSDFS_PHYS_OFFSET_DEDUPLICATED_OFFSET;
		written_bytes += fsi->pagesize;
	}
#else  /* CONFIG_SSDFS_PEB_DEDUPLICATION */
	data_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
	desc_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
	err = ssdfs_peb_add_block_into_data_area(pebi, req,
						 blk_desc_off, &pos,
						 &data_off,
						 &written_bytes);
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */

	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to add block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, logical_block,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to add block: "
			  "seg %llu, logical_block %u, peb %llu, err %d\n",
			  req->place.start.seg_id, logical_block,
			  pebi->peb_id, err);
		return err;
	}

	len = (written_bytes + fsi->pagesize - 1) >> fsi->log_pagesize;

	range.start = logical_block;
	range.len = len;

	if (req->result.err == -EAGAIN) {
		int blk_state;

		req->result.err = 0;

		blk_state = ssdfs_segment_blk_bmap_get_block_state(&si->blk_bmap,
								   pebi,
								   logical_block);
		if (blk_state < 0) {
			SSDFS_ERR("fail to detect block %u state: "
				  "err %d\n",
				  logical_block, err);
			return err;
		}

		switch (blk_state) {
		case SSDFS_BLK_PRE_ALLOCATED:
		case SSDFS_BLK_VALID:
			/* expected state */
			break;

		default:
			SSDFS_ERR("logical block hasn't been allocated: "
				  "seg %llu, logical_block %u, peb %llu\n",
				  req->place.start.seg_id, logical_block,
				  pebi->peb_id);
			return -ERANGE;
		}
	} else if (!is_ssdfs_block_full(fsi->pagesize, written_bytes)) {
		err = ssdfs_segment_blk_bmap_pre_allocate(&si->blk_bmap,
							  pebi, &range);
	} else {
		err = ssdfs_segment_blk_bmap_allocate(&si->blk_bmap,
							pebi, &range);
	}

	if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to add block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, logical_block,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	} else if (unlikely(err || (len != range.len))) {
		SSDFS_ERR("fail to allocate range: "
			  "seg %llu, peb %llu, "
			  "range (start %u, len %u), err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  range.start, range.len, err);
		return err;
	}

	data_off.peb_page = (u16)range.start;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("logical_blk %u, peb_page %u\n",
		  logical_block, range.start);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
	if (is_block_duplicated) {
		err = ssdfs_peb_deduplicate_logical_block(pebi, req, &pair,
							  &blk_desc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to deduplicate logical block: "
				  "seg %llu, logical_block %u, "
				  "peb %llu, err %d\n",
				  req->place.start.seg_id, logical_block,
				  pebi->peb_id, err);
			return err;
		}
	} else {
		SSDFS_BLK_DESC_INIT(&blk_desc);
	}
#else  /* CONFIG_SSDFS_PEB_DEDUPLICATION */
	SSDFS_BLK_DESC_INIT(&blk_desc);
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */

	err = ssdfs_peb_store_block_descriptor(pebi, req,
						&blk_desc, &data_off,
						&desc_off);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to add block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, logical_block,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		req->result.err = -EAGAIN;
		return err;
	} else if (err == -ENOSPC) {
		res = -EEXIST;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("log is full: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, logical_block,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to store block descriptor: "
			  "seg %llu, logical_block %u, peb %llu, err %d\n",
			  req->place.start.seg_id, logical_block,
			  pebi->peb_id, err);
		return err;
	}

	err = ssdfs_peb_store_block_descriptor_offset(pebi, (u32)logical_offset,
						      logical_block,
						      &blk_desc, &desc_off);
	if (unlikely(err)) {
		SSDFS_ERR("fail to store block descriptor offset: "
			  "err %d\n",
			  err);
		return err;
	}

#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
	if (!is_block_duplicated && should_ssdfs_save_fingerprint(pebi, req)) {
		err = ssdfs_peb_save_fingerprint(pebi, req, &blk_desc, &pair);
		if (unlikely(err)) {
			SSDFS_ERR("fail to save fingeprint: "
				  "seg %llu, logical_block %u, "
				  "peb %llu, err %d\n",
				  req->place.start.seg_id, logical_block,
				  pebi->peb_id, err);
			return err;
		}
	}
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */

	req->result.processed_blks += range.len;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("req->result.processed_blks %u\n",
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	return res;
}

/*
 * ssdfs_peb_create_block() - create data block
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to create data block in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EEXIST     - block has been created by log is full.
 * %-EAGAIN     - try again to add block.
 * %-ENOSPC     - block bitmap hasn't free space.
 */
static
int ssdfs_peb_create_block(struct ssdfs_peb_info *pebi,
			   struct ssdfs_segment_request *req)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);
	switch (req->private.class) {
	case SSDFS_PEB_CREATE_DATA_REQ:
	case SSDFS_PEB_CREATE_LNODE_REQ:
	case SSDFS_PEB_CREATE_HNODE_REQ:
	case SSDFS_PEB_CREATE_IDXNODE_REQ:
		/* expected state */
		break;
	default:
		BUG();
	};
	BUG_ON(req->private.cmd != SSDFS_CREATE_BLOCK);
	BUG_ON(req->private.type >= SSDFS_REQ_TYPE_MAX);
	if (atomic_read(&req->private.refs_count) == 0) {
		SSDFS_ERR("seg %llu, peb %llu, ino %llu, "
			  "cmd %#x, type %#x\n",
			  req->place.start.seg_id,
			  pebi->peb_id, req->extent.ino,
			  req->private.cmd, req->private.type);
		BUG();
	}
	BUG_ON(req->extent.data_bytes > pebi->pebc->parent_si->fsi->pagesize);
	BUG_ON(req->result.processed_blks > 0);

	SSDFS_DBG("ino %llu, seg %llu, peb %llu, logical_offset %llu, "
		  "logical_block %u, data_bytes %u, cno %llu, "
		  "parent_snapshot %llu, cmd %#x, type %#x\n",
		  req->extent.ino, req->place.start.seg_id, pebi->peb_id,
		  req->extent.logical_offset, req->place.start.blk_index,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->private.cmd, req->private.type);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_peb_create_block(pebi, req);
	if (err == -ENOSPC) {
		SSDFS_DBG("block bitmap hasn't free space\n");
		return err;
	} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to create block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (err == -EEXIST) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("log is full: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to create block: "
			  "seg %llu, logical_block %u, peb %llu, err %d\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  pebi->peb_id, err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_peb_create_extent() - create extent
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to create extent of data blocks in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EEXIST     - block has been created by log is full.
 * %-EAGAIN     - try again to add block.
 * %-ENOSPC     - block bitmap hasn't free space.
 */
static
int ssdfs_peb_create_extent(struct ssdfs_peb_info *pebi,
			    struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	u32 rest_bytes;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);
	switch (req->private.class) {
	case SSDFS_PEB_CREATE_DATA_REQ:
	case SSDFS_PEB_CREATE_LNODE_REQ:
	case SSDFS_PEB_CREATE_HNODE_REQ:
	case SSDFS_PEB_CREATE_IDXNODE_REQ:
	case SSDFS_PEB_USER_DATA_MOVE_REQ:
		/* expected state */
		break;
	default:
		BUG();
	};
	switch (req->private.cmd) {
	case SSDFS_CREATE_EXTENT:
	case SSDFS_MOVE_PEB_USER_EXTENT:
		/* expected state */
		break;
	default:
		BUG();
	};
	BUG_ON(req->private.type >= SSDFS_REQ_TYPE_MAX);
	if (atomic_read(&req->private.refs_count) == 0) {
		SSDFS_ERR("seg %llu, peb %llu, ino %llu, "
			  "cmd %#x, type %#x\n",
			  req->place.start.seg_id,
			  pebi->peb_id, req->extent.ino,
			  req->private.cmd, req->private.type);
		BUG();
	}
	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, req->extent.ino, req->extent.logical_offset,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->place.start.seg_id, req->place.start.blk_index,
		  req->private.cmd, req->private.type,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	rest_bytes = ssdfs_request_rest_bytes(pebi, req);

	while (rest_bytes > 0) {
		u32 logical_block = req->place.start.blk_index +
					req->result.processed_blks;

		err = __ssdfs_peb_create_block(pebi, req);
		if (err == -ENOSPC) {
			SSDFS_DBG("block bitmap hasn't free space\n");
			return err;
		} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("try again to create block: "
				  "seg %llu, logical_block %u, peb %llu\n",
				  req->place.start.seg_id, logical_block,
				  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (err == -EEXIST) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full: "
				  "seg %llu, logical_block %u, peb %llu\n",
				  req->place.start.seg_id,
				  req->place.start.blk_index,
				  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to create block: "
				  "seg %llu, logical_block %u, "
				  "peb %llu, processed_blks %u, "
				  "rest_bytes %u, err %d\n",
				  req->place.start.seg_id, logical_block,
				  pebi->peb_id, req->result.processed_blks,
				  rest_bytes, err);
			return err;
		}

		rest_bytes = ssdfs_request_rest_bytes(pebi, req);
	};

	return 0;
}

/*
 * __ssdfs_peb_pre_allocate_extent() - pre-allocate extent
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to pre-allocate an extent of blocks in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_peb_pre_allocate_extent(struct ssdfs_peb_info *pebi,
				 struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_info *si;
	struct ssdfs_peb_phys_offset desc_off = {0};
	struct ssdfs_block_bmap_range range;
	u16 logical_block;
	int processed_blks;
	u64 logical_offset;
	u32 rest_bytes;
	u32 len;
	u8 id;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->extent.data_bytes <
		(req->result.processed_blks *
			pebi->pebc->parent_si->fsi->pagesize));
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);
	BUG_ON(req->place.len >= U16_MAX);
	BUG_ON(req->result.processed_blks > req->place.len);
	WARN_ON(req->result.content.count != 0);

	SSDFS_DBG("ino %llu, seg %llu, peb %llu, logical_offset %llu, "
		  "processed_blks %d, logical_block %u, data_bytes %u, "
		  "cno %llu, parent_snapshot %llu, cmd %#x, type %#x\n",
		  req->extent.ino, req->place.start.seg_id, pebi->peb_id,
		  req->extent.logical_offset, req->result.processed_blks,
		  req->place.start.blk_index,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->private.cmd, req->private.type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	si = pebi->pebc->parent_si;
	processed_blks = req->result.processed_blks;
	logical_block = req->place.start.blk_index + processed_blks;
	rest_bytes = ssdfs_request_rest_bytes(pebi, req);
	logical_offset = req->extent.logical_offset +
				((u64)processed_blks * fsi->pagesize);
	logical_offset /= fsi->pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, logical_block %u, "
		  "logical_offset %llu, "
		  "processed_blks %d, rest_size %u\n",
		  req->place.start.seg_id, pebi->peb_id,
		  logical_block, logical_offset,
		  processed_blks, rest_bytes);

	if (req->extent.logical_offset >= U64_MAX) {
		SSDFS_ERR("seg %llu, peb %llu, logical_block %u, "
			  "logical_offset %llu, "
			  "processed_blks %d, rest_size %u\n",
			  req->place.start.seg_id, pebi->peb_id,
			  logical_block, logical_offset,
			  processed_blks, rest_bytes);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	len = req->extent.data_bytes;
	len -= req->result.processed_blks * si->fsi->pagesize;
	len >>= fsi->log_pagesize;

	range.start = logical_block;
	range.len = len;

	err = ssdfs_segment_blk_bmap_pre_allocate(&si->blk_bmap,
						  pebi, &range);
	if (err == -ENOSPC) {
		SSDFS_DBG("block bitmap hasn't free space\n");
		return err;
	} else if (unlikely(err || (len != range.len))) {
		SSDFS_ERR("fail to allocate range: "
			  "seg %llu, peb %llu, "
			  "range (start %u, len %u), err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  range.start, range.len, err);
		return err;
	}

	id = ssdfs_get_peb_migration_id_checked(pebi);
	if (unlikely(id < 0)) {
		SSDFS_ERR("invalid peb_migration_id: "
			  "seg %llu, peb_id %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, id);
		return id;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(id > U8_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < range.len; i++) {
		desc_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
		desc_off.peb_index = pebi->peb_index;
		desc_off.peb_migration_id = id;
		desc_off.peb_page = (u16)(range.start + i);
		desc_off.log_area = SSDFS_LOG_AREA_MAX;
		desc_off.byte_offset = U32_MAX;

		logical_block += i;
		logical_offset += i;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("logical_blk %u, peb_page %u\n",
			  logical_block, range.start + i);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_peb_store_block_descriptor_offset(pebi,
							(u32)logical_offset,
							logical_block,
							NULL,
							&desc_off);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store block descriptor offset: "
				  "logical_block %u, logical_offset %llu, "
				  "err %d\n",
				  logical_block, logical_offset, err);
			return err;
		}
	}

	req->result.processed_blks += range.len;
	return 0;
}

/*
 * ssdfs_peb_pre_allocate_block() - pre-allocate block
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to pre-allocate a block in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - try again to pre-allocate block.
 * %-ENOSPC     - block bitmap hasn't free space.
 */
static
int ssdfs_peb_pre_allocate_block(struct ssdfs_peb_info *pebi,
				 struct ssdfs_segment_request *req)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);

	switch (req->private.class) {
	case SSDFS_PEB_PRE_ALLOCATE_DATA_REQ:
	case SSDFS_PEB_PRE_ALLOCATE_LNODE_REQ:
	case SSDFS_PEB_PRE_ALLOCATE_HNODE_REQ:
	case SSDFS_PEB_PRE_ALLOCATE_IDXNODE_REQ:
		/* expected state */
		break;
	default:
		SSDFS_ERR("unexpected request: "
			  "req->private.class %#x\n",
			  req->private.class);
		BUG();
	};

	switch (req->private.cmd) {
	case SSDFS_CREATE_BLOCK:
		/* expected state */
		break;

	default:
		SSDFS_ERR("unexpected request: "
			  "req->private.cmd %#x\n",
			  req->private.cmd);
		BUG();
	};

	BUG_ON(req->private.type >= SSDFS_REQ_TYPE_MAX);
	if (atomic_read(&req->private.refs_count) == 0) {
		SSDFS_ERR("seg %llu, peb %llu, ino %llu, "
			  "cmd %#x, type %#x\n",
			  req->place.start.seg_id,
			  pebi->peb_id, req->extent.ino,
			  req->private.cmd, req->private.type);
		BUG();
	}
	BUG_ON(req->extent.data_bytes > pebi->pebc->parent_si->fsi->pagesize);
	BUG_ON(req->result.processed_blks > 0);

	SSDFS_DBG("ino %llu, seg %llu, peb %llu, logical_offset %llu, "
		  "logical_block %u, data_bytes %u, cno %llu, "
		  "parent_snapshot %llu, cmd %#x, type %#x\n",
		  req->extent.ino, req->place.start.seg_id, pebi->peb_id,
		  req->extent.logical_offset, req->place.start.blk_index,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->private.cmd, req->private.type);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_peb_pre_allocate_extent(pebi, req);
	if (err == -ENOSPC) {
		SSDFS_DBG("block bitmap hasn't free space\n");
		return err;
	} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to pre-allocate block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to pre-allocate block: "
			  "seg %llu, logical_block %u, peb %llu, err %d\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  pebi->peb_id, err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_peb_pre_allocate_extent() - pre-allocate extent
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to pre-allocate an extent of blocks in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - try again to pre-allocate extent.
 * %-ENOSPC     - block bitmap hasn't free space.
 */
static
int ssdfs_peb_pre_allocate_extent(struct ssdfs_peb_info *pebi,
				  struct ssdfs_segment_request *req)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);

	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, req->extent.ino, req->extent.logical_offset,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->place.start.seg_id, req->place.start.blk_index,
		  req->private.cmd, req->private.type,
		  req->result.processed_blks);

	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);

	switch (req->private.class) {
	case SSDFS_PEB_PRE_ALLOCATE_DATA_REQ:
	case SSDFS_PEB_PRE_ALLOCATE_LNODE_REQ:
	case SSDFS_PEB_PRE_ALLOCATE_HNODE_REQ:
	case SSDFS_PEB_PRE_ALLOCATE_IDXNODE_REQ:
		/* expected state */
		break;
	default:
		SSDFS_ERR("unexpected request: "
			  "req->private.class %#x\n",
			  req->private.class);
		BUG();
	};

	switch (req->private.cmd) {
	case SSDFS_CREATE_EXTENT:
		/* expected state */
		break;

	default:
		SSDFS_ERR("unexpected request: "
			  "req->private.cmd %#x\n",
			  req->private.cmd);
		BUG();
	};

	BUG_ON(req->private.type >= SSDFS_REQ_TYPE_MAX);
	if (atomic_read(&req->private.refs_count) == 0) {
		SSDFS_ERR("seg %llu, peb %llu, ino %llu, "
			  "cmd %#x, type %#x\n",
			  req->place.start.seg_id,
			  pebi->peb_id, req->extent.ino,
			  req->private.cmd, req->private.type);
		BUG();
	}
	BUG_ON((req->extent.data_bytes /
		pebi->pebc->parent_si->fsi->pagesize) < 1);

	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, req->extent.ino, req->extent.logical_offset,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->place.start.seg_id, req->place.start.blk_index,
		  req->private.cmd, req->private.type,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_peb_pre_allocate_extent(pebi, req);
	if (err == -ENOSPC) {
		SSDFS_DBG("block bitmap hasn't free space\n");
		return err;
	} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to pre-allocate extent: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to pre-allocate extent: "
			  "seg %llu, logical_block %u, peb %llu, "
			  "ino %llu, logical_offset %llu, err %d\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  pebi->peb_id, req->extent.ino,
			  req->extent.logical_offset, err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_process_create_request() - process create request
 * @pebi: pointer on PEB object
 * @req: request
 *
 * This function detects command of request and
 * to call a proper function for request processing.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EEXIST     - block has been created by log is full.
 * %-EAGAIN     - try again to add block.
 * %-ENOSPC     - block bitmap hasn't free space.
 */
static
int ssdfs_process_create_request(struct ssdfs_peb_info *pebi,
				 struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_info *si;
	u32 page_size;
	u32 rest_bytes;
	u32 free_data_blocks;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !req);

	SSDFS_DBG("req %p, cmd %#x, type %#x\n",
		  req, req->private.cmd, req->private.type);
#endif /* CONFIG_SSDFS_DEBUG */

	if (req->private.cmd <= SSDFS_READ_CMD_MAX ||
	    req->private.cmd >= SSDFS_CREATE_CMD_MAX) {
		SSDFS_ERR("unknown create command %d, seg %llu, peb %llu\n",
			  req->private.cmd,
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id);
		req->result.err = -EINVAL;
		atomic_set(&req->result.state, SSDFS_REQ_FAILED);
		return -EINVAL;
	}

	fsi = pebi->pebc->parent_si->fsi;

	page_size = fsi->pagesize;
	rest_bytes = ssdfs_request_rest_bytes(pebi, req);
	free_data_blocks = fsi->pages_per_peb - pebi->current_log.start_block;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(rest_bytes == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	if (free_data_blocks < ((rest_bytes + page_size - 1) / page_size)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to create block/extent: "
			  "seg %llu, peb %llu, free_data_blocks %u, "
			  "rest_bytes %u, page_size %u\n",
			  req->place.start.seg_id, pebi->peb_id,
			  free_data_blocks, rest_bytes,
			  page_size);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	atomic_set(&req->result.state, SSDFS_REQ_STARTED);

	switch (req->private.cmd) {
	case SSDFS_CREATE_BLOCK:
		switch (req->private.class) {
		case SSDFS_PEB_CREATE_DATA_REQ:
		case SSDFS_PEB_CREATE_LNODE_REQ:
		case SSDFS_PEB_CREATE_HNODE_REQ:
		case SSDFS_PEB_CREATE_IDXNODE_REQ:
			err = ssdfs_peb_create_block(pebi, req);
			break;

		case SSDFS_PEB_PRE_ALLOCATE_DATA_REQ:
		case SSDFS_PEB_PRE_ALLOCATE_LNODE_REQ:
		case SSDFS_PEB_PRE_ALLOCATE_HNODE_REQ:
		case SSDFS_PEB_PRE_ALLOCATE_IDXNODE_REQ:
			err = ssdfs_peb_pre_allocate_block(pebi, req);
			break;

		default:
			BUG();
		}

		if (err == -ENOSPC) {
			SSDFS_DBG("block bitmap hasn't free space\n");
			return err;
		} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("try again to create block: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (err == -EEXIST) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full: "
				  "seg %llu, logical_block %u, peb %llu\n",
				  req->place.start.seg_id,
				  req->place.start.blk_index,
				  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to create block: "
				"seg %llu, peb %llu, err %d\n",
				pebi->pebc->parent_si->seg_id,
				pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	case SSDFS_CREATE_EXTENT:
		switch (req->private.class) {
		case SSDFS_PEB_CREATE_DATA_REQ:
		case SSDFS_PEB_CREATE_LNODE_REQ:
		case SSDFS_PEB_CREATE_HNODE_REQ:
		case SSDFS_PEB_CREATE_IDXNODE_REQ:
			err = ssdfs_peb_create_extent(pebi, req);
			break;

		case SSDFS_PEB_PRE_ALLOCATE_DATA_REQ:
		case SSDFS_PEB_PRE_ALLOCATE_LNODE_REQ:
		case SSDFS_PEB_PRE_ALLOCATE_HNODE_REQ:
		case SSDFS_PEB_PRE_ALLOCATE_IDXNODE_REQ:
			err = ssdfs_peb_pre_allocate_extent(pebi, req);
			break;

		default:
			BUG();
		}

		if (err == -ENOSPC) {
			SSDFS_DBG("block bitmap hasn't free space\n");
			return err;
		} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("try again to create extent: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (err == -EEXIST) {
			if (ssdfs_request_rest_bytes(pebi, req) > 0) {
				err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("try again to create extent: "
					  "seg %llu, peb %llu\n",
					  req->place.start.seg_id,
					  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("log is full: "
					  "seg %llu, logical_block %u, peb %llu\n",
					  req->place.start.seg_id,
					  req->place.start.blk_index,
					  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			}

			return err;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to create extent: "
				"seg %llu, peb %llu, err %d\n",
				pebi->pebc->parent_si->seg_id,
				pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	case SSDFS_MIGRATE_ZONE_USER_BLOCK:
		switch (req->private.class) {
		case SSDFS_ZONE_USER_DATA_MIGRATE_REQ:
			err = ssdfs_peb_create_block(pebi, req);
			break;

		default:
			BUG();
		}

		if (err == -ENOSPC) {
			SSDFS_DBG("block bitmap hasn't free space\n");
			return err;
		} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("try again to migrate block: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to migrate block: "
				"seg %llu, peb %llu, err %d\n",
				pebi->pebc->parent_si->seg_id,
				pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	case SSDFS_MIGRATE_ZONE_USER_EXTENT:
		switch (req->private.class) {
		case SSDFS_ZONE_USER_DATA_MIGRATE_REQ:
			err = ssdfs_peb_create_extent(pebi, req);
			break;

		default:
			BUG();
		}

		if (err == -ENOSPC) {
			SSDFS_DBG("block bitmap hasn't free space\n");
			return err;
		} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("try again to migrate extent: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to migrate extent: "
				"seg %llu, peb %llu, err %d\n",
				pebi->pebc->parent_si->seg_id,
				pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	case SSDFS_MOVE_PEB_USER_EXTENT:
		switch (req->private.class) {
		case SSDFS_PEB_USER_DATA_MOVE_REQ:
			err = ssdfs_peb_create_extent(pebi, req);
			break;

		default:
			BUG();
		}

		if (err == -ENOSPC) {
			SSDFS_DBG("block bitmap hasn't free space\n");
			return err;
		} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("try again to move extent: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to move extent: "
				"seg %llu, peb %llu, err %d\n",
				pebi->pebc->parent_si->seg_id,
				pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	default:
		BUG();
	}

	if (unlikely(err)) {
		/* request failed */
		atomic_set(&req->result.state, SSDFS_REQ_FAILED);
	} else if ((req->private.class == SSDFS_PEB_CREATE_DATA_REQ ||
		    req->private.class == SSDFS_ZONE_USER_DATA_MIGRATE_REQ ||
		    req->private.class == SSDFS_PEB_USER_DATA_MOVE_REQ) &&
		   is_ssdfs_peb_containing_user_data(pebi->pebc)) {
		int processed_blks = req->result.processed_blks;
		u32 pending = 0;
		u32 mem_pages;

		si = pebi->pebc->parent_si;

		mem_pages = SSDFS_MEM_PAGES_PER_LOGICAL_BLOCK(si->fsi);
		mem_pages *= processed_blks;

		spin_lock(&si->pending_lock);
		pending = si->pending_new_user_data_pages;
		if (si->pending_new_user_data_pages >= mem_pages) {
			si->pending_new_user_data_pages -= mem_pages;
			pending = si->pending_new_user_data_pages;
		} else {
			/* wrong accounting */
			err = -ERANGE;
		}
		spin_unlock(&si->pending_lock);

		if (unlikely(err)) {
			SSDFS_ERR("pending %u < processed %u\n",
				  pending, mem_pages);
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("seg %llu, pending %u, processed %u\n",
				  si->seg_id, pending, mem_pages);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

	return err;
}

static inline
bool does_user_data_block_contain_diff(struct ssdfs_peb_info *pebi,
					struct ssdfs_segment_request *req)
{
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *folio;
	int blk_index;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_peb_containing_user_data(pebi->pebc))
		return false;

	blk_index = req->result.processed_blks;

	block = &req->result.content.blocks[blk_index];
	blk_state = &block->new_state;

	if (folio_batch_count(&blk_state->batch) == 0)
		return false;

	folio = blk_state->batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	return is_diff_folio(folio);
}

/*
 * does_peb_require_move_data_out() - check that inflated data needs to be moved out
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to check that the size of updated data requires
 * of moving data out of updated erase block.
 */
static
bool does_peb_require_move_data_out(struct ssdfs_peb_info *pebi,
				    struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_info *si;
	struct ssdfs_segment_blk_bmap *seg_blkbmap;
	struct ssdfs_peb_blk_bmap *peb_blkbmap;
	int peb_valid_blks;
	int peb_blks_capacity;
	u32 pages_per_peb;
	u32 start_block;
	u32 valid_blks_per_page;
	bool is_peb_migrating = false;
	bool is_peb_inflated = false;
	int src_valid_blks;
	int src_invalid_blks;
	int dst_valid_blks;
	int dst_invalid_blks;
	u32 free_data_blocks;
	u32 used_phys_pages;
	u32 migrated_blks_per_page;
	u32 predicted_blks_per_page;
	u32 threshold = SSDFS_RESERVED_FREE_PAGE_THRESHOLD_PER_PEB;
	u32 free_space_40_percentage;
	bool need_move_out = false;
	u32 i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("peb %llu\n", pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebi->pebc->parent_si;
	fsi = si->fsi;

	seg_blkbmap = &pebi->pebc->parent_si->blk_bmap;
	peb_blkbmap = &seg_blkbmap->peb[pebi->pebc->peb_index];

	if(!is_ssdfs_peb_containing_user_data(pebi->pebc)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("DON'T MOVE DATA OUT: "
			  "peb %llu contains metadata\n",
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		need_move_out = false;
		goto finish_make_decision;
	}

	switch (atomic_read(&pebi->pebc->parent_si->obj_state)) {
	case SSDFS_CURRENT_SEG_OBJECT:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("DON'T MOVE DATA OUT: "
			  "seg %llu is current\n",
			  si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */
		need_move_out = false;
		goto finish_make_decision;

	default:
		/* continue logic */
		break;
	}

	is_peb_migrating = is_peb_under_migration(pebi->pebc);

	if (!is_peb_migrating) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("DON'T MOVE DATA OUT: "
			  "peb %llu is not migrating\n",
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		need_move_out = false;
		goto finish_make_decision;
	}

	pages_per_peb = fsi->pages_per_peb;
	peb_blks_capacity = atomic_read(&peb_blkbmap->peb_blks_capacity);

	is_peb_inflated = peb_blks_capacity > pages_per_peb;

	if (!is_peb_inflated) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("DON'T MOVE DATA OUT: "
			  "peb %llu is not inflated\n",
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		need_move_out = false;
		goto finish_make_decision;
	}

	switch (req->private.cmd) {
	case SSDFS_MIGRATE_RANGE:
	case SSDFS_MIGRATE_FRAGMENT:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("DON'T MOVE DATA OUT: "
			  "migration stimulation is working for peb %llu\n",
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		need_move_out = false;
		goto finish_make_decision;

	default:
		/* continue logic */
		break;
	}

	start_block = pebi->current_log.start_block;
	start_block += pebi->log_blocks;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(start_block < pebi->current_log.free_data_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	start_block -= pebi->current_log.free_data_blocks;

	if (start_block > fsi->pages_per_peb)
		free_data_blocks = 0;
	else
		free_data_blocks = fsi->pages_per_peb - start_block;

	free_space_40_percentage = (fsi->pages_per_peb * 40) / 100;

	if (free_data_blocks > free_space_40_percentage) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("DON'T MOVE DATA OUT: "
			  "peb %llu, current_log.start_block %u, "
			  "current_log.free_data_blocks %u, "
			  "pages_per_peb %u, start_block %u, "
			  "free_data_blocks %u, "
			  "free_space_40_percentage %u\n",
			  pebi->peb_id,
			  pebi->current_log.start_block,
			  pebi->current_log.free_data_blocks,
			  fsi->pages_per_peb, start_block,
			  free_data_blocks,
			  free_space_40_percentage);
#endif /* CONFIG_SSDFS_DEBUG */
		need_move_out = false;
		goto finish_make_decision;
	}

	peb_valid_blks = atomic_read(&peb_blkbmap->peb_valid_blks);
	peb_valid_blks = max_t(int, peb_valid_blks, (int)pages_per_peb);

	valid_blks_per_page = peb_valid_blks / pages_per_peb;

	src_valid_blks = ssdfs_src_blk_bmap_get_used_pages(peb_blkbmap);
	if (src_valid_blks < 0) {
		err = src_valid_blks;
		SSDFS_ERR("fail to get source's valid blocks: err %d\n",
			  err);
		need_move_out = false;
		goto finish_make_decision;
	}

	src_invalid_blks = ssdfs_src_blk_bmap_get_invalid_pages(peb_blkbmap);
	if (src_invalid_blks < 0) {
		err = src_invalid_blks;
		SSDFS_ERR("fail to get source's invalid blocks: err %d\n",
			  err);
		need_move_out = false;
		goto finish_make_decision;
	}

	dst_valid_blks = ssdfs_dst_blk_bmap_get_used_pages(peb_blkbmap);
	if (dst_valid_blks < 0) {
		err = dst_valid_blks;
		SSDFS_ERR("fail to get destination's valid blocks: err %d\n",
			  err);
		need_move_out = false;
		goto finish_make_decision;
	}

	dst_invalid_blks = ssdfs_dst_blk_bmap_get_invalid_pages(peb_blkbmap);
	if (dst_invalid_blks < 0) {
		err = dst_invalid_blks;
		SSDFS_ERR("fail to get destination's invalid blocks: err %d\n",
			  err);
		need_move_out = false;
		goto finish_make_decision;
	}

	used_phys_pages = fsi->pages_per_peb - free_data_blocks;

	if (used_phys_pages == 0) {
		migrated_blks_per_page = 1;
	} else {
		migrated_blks_per_page = dst_valid_blks;
		migrated_blks_per_page += src_invalid_blks;
		migrated_blks_per_page += dst_invalid_blks;
		migrated_blks_per_page /= used_phys_pages;
		if (migrated_blks_per_page == 0)
			migrated_blks_per_page = 1;
	}

	if (free_data_blocks == 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("Data needs to be move out: "
			  "peb %llu, free_data_blocks %u\n",
			  pebi->peb_id, free_data_blocks);
#endif /* CONFIG_SSDFS_DEBUG */
		need_move_out = true;
		goto check_block_state;
	} else {
		predicted_blks_per_page = src_valid_blks / free_data_blocks;
		if (predicted_blks_per_page == 0)
			predicted_blks_per_page = 1;
	}

	if (free_data_blocks <= (threshold + 1) &&
	    src_valid_blks > migrated_blks_per_page) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("Data needs to be move out: "
			  "peb %llu, free_data_blocks %u, "
			  "src_valid_blks %d, migrated_blks_per_page %u\n",
			  pebi->peb_id, free_data_blocks,
			  src_valid_blks, migrated_blks_per_page);
#endif /* CONFIG_SSDFS_DEBUG */
		need_move_out = true;
		goto check_block_state;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb %llu, pages_per_peb %u, "
		  "peb_blks_capacity %d, peb_valid_blks %d, "
		  "valid_blks_per_page %u, src_valid_blks %d, "
		  "src_invalid_blks %d, dst_valid_blks %d, "
		  "dst_invalid_blks %d, free_data_blocks %u, "
		  "used_phys_pages %u, migrated_blks_per_page %u, "
		  "predicted_blks_per_page %u\n",
		  pebi->peb_id, fsi->pages_per_peb,
		  peb_blks_capacity, peb_valid_blks,
		  valid_blks_per_page, src_valid_blks,
		  src_invalid_blks, dst_valid_blks,
		  dst_invalid_blks, free_data_blocks,
		  used_phys_pages, migrated_blks_per_page,
		  predicted_blks_per_page);
#endif /* CONFIG_SSDFS_DEBUG */

	if (dst_valid_blks < valid_blks_per_page) {
		if (req->place.len > valid_blks_per_page) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("Check the need to move out: "
				  "peb %llu, req->place.len %u, "
				  "valid_blks_per_page %u\n",
				  pebi->peb_id, req->place.len,
				  valid_blks_per_page);
#endif /* CONFIG_SSDFS_DEBUG */
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("DON'T MOVE DATA OUT: "
				  "peb %llu, dst_valid_blks %d, "
				  "valid_blks_per_page %u\n",
				  pebi->peb_id, dst_valid_blks,
				  valid_blks_per_page);
#endif /* CONFIG_SSDFS_DEBUG */
			need_move_out = false;
			goto finish_make_decision;
		}
	}

	if (predicted_blks_per_page > (migrated_blks_per_page * 2) &&
	    predicted_blks_per_page > (valid_blks_per_page * 2)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("Data needs to be move out: "
			  "peb %llu, predicted_blks_per_page %u, "
			  "migrated_blks_per_page %u, "
			  "valid_blks_per_page %u\n",
			  pebi->peb_id,
			  predicted_blks_per_page,
			  migrated_blks_per_page,
			  valid_blks_per_page);
#endif /* CONFIG_SSDFS_DEBUG */
		need_move_out = true;
		goto check_block_state;
	}

check_block_state:
	i = req->result.processed_blks;
	for (; i < req->result.content.count; i++) {
		u32 blk = req->place.start.blk_index + i;
		int state;

		state = ssdfs_peb_blk_bmap_get_block_state(peb_blkbmap,
						SSDFS_PEB_BLK_BMAP_SOURCE,
						blk);
		if (state == -ENODATA) {
			need_move_out = false;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to get block state: "
				  "blk %u, err %d\n",
				  blk, err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_make_decision;
		} else if (state < 0) {
			err = state;
			need_move_out = false;
			SSDFS_ERR("fail to get block state: "
				  "blk %u, err %d\n",
				  blk, err);
			goto finish_make_decision;
		}

		switch (state) {
		case SSDFS_BLK_PRE_ALLOCATED:
		case SSDFS_BLK_VALID:
			/* continue check */
			break;

		case SSDFS_BLK_INVALID:
		case SSDFS_BLK_FREE:
			need_move_out = false;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("DON'T MOVE DATA OUT: "
				  "block is already migrated: "
				  "peb %llu, blk %u\n",
				  pebi->peb_id, blk);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_make_decision;

		default:
			need_move_out = false;
			SSDFS_ERR("unexpected block state: "
				  "blk %u, state %#x\n",
				  blk, state);
			goto finish_make_decision;
		}
	}

finish_make_decision:
#ifdef CONFIG_SSDFS_DEBUG
	if (need_move_out) {
		SSDFS_DBG("Data needs to be move out: "
			  "peb %llu\n", pebi->peb_id);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	return need_move_out;
}

/*
 * __ssdfs_peb_update_block() - update data block
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to update data block in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - try again to update data block.
 * %-ENOENT     - need migrate base state before storing diff.
 * %-EEXIST     - block has been updated by log is full.
 */
static
int __ssdfs_peb_update_block(struct ssdfs_peb_info *pebi,
			     struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_info *si;
	struct ssdfs_blk2off_table *table;
	struct ssdfs_segment_blk_bmap *seg_blkbmap;
	struct ssdfs_peb_blk_bmap *peb_blkbmap;
	struct ssdfs_phys_offset_descriptor *blk_desc_off;
	struct ssdfs_peb_phys_offset data_off = {0};
	struct ssdfs_peb_phys_offset desc_off = {0};
	u16 blk;
	u16 old_blk;
	u64 logical_offset;
	u32 old_logical_offset;
	struct ssdfs_block_bmap_range range;
	int range_state;
	u32 written_bytes = 0;
	u16 peb_index;
	int migration_state = SSDFS_LBLOCK_UNKNOWN_STATE;
	struct ssdfs_offset_position pos = {0};
	u8 migration_id1;
	int migration_id2;
#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
	struct ssdfs_fingerprint_pair pair;
	bool is_block_duplicated = false;
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */
#ifdef CONFIG_SSDFS_DEBUG
	int i;
#endif /* CONFIG_SSDFS_DEBUG */
	int err, res = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);
	switch (req->private.class) {
	case SSDFS_PEB_UPDATE_REQ:
	case SSDFS_PEB_PRE_ALLOC_UPDATE_REQ:
	case SSDFS_PEB_DIFF_ON_WRITE_REQ:
	case SSDFS_PEB_COLLECT_GARBAGE_REQ:
		/* expected case */
		break;
	default:
		BUG();
		break;
	}
	BUG_ON(req->private.type >= SSDFS_REQ_TYPE_MAX);
	if (atomic_read(&req->private.refs_count) == 0) {
		SSDFS_ERR("seg %llu, peb %llu, ino %llu, "
			  "cmd %#x, type %#x\n",
			  req->place.start.seg_id,
			  pebi->peb_id, req->extent.ino,
			  req->private.cmd, req->private.type);
		BUG();
	}
	SSDFS_DBG("ino %llu, seg %llu, peb %llu, logical_offset %llu, "
		  "processed_blks %d, logical_block %u, data_bytes %u, "
		  "cno %llu, parent_snapshot %llu, cmd %#x, type %#x\n",
		  req->extent.ino, req->place.start.seg_id, pebi->peb_id,
		  req->extent.logical_offset, req->result.processed_blks,
		  req->place.start.blk_index,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->private.cmd, req->private.type);

	REMEMBER_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebi->pebc->parent_si;
	fsi = si->fsi;
	table = pebi->pebc->parent_si->blk2off_table;
	seg_blkbmap = &pebi->pebc->parent_si->blk_bmap;
	peb_blkbmap = &seg_blkbmap->peb[pebi->pebc->peb_index];

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			goto finish_update_block;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	if (req->extent.logical_offset >= U64_MAX) {
		SSDFS_ERR("seg %llu, peb %llu, logical_block %u, "
			  "logical_offset %llu, "
			  "processed_blks %d\n",
			  req->place.start.seg_id, pebi->peb_id,
			  req->place.start.blk_index,
			  req->extent.logical_offset,
			  req->result.processed_blks);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	blk = req->place.start.blk_index + req->result.processed_blks;
	logical_offset = req->extent.logical_offset +
			    ((u64)req->result.processed_blks * fsi->pagesize);
	logical_offset = div64_u64(logical_offset, fsi->pagesize);

	if (req->private.class == SSDFS_PEB_DIFF_ON_WRITE_REQ) {
		struct ssdfs_request_content_block *content_blk;
		struct ssdfs_content_block *blk_state;
		u32 batch_size = req->result.content.count;
		u32 cur_index = req->result.processed_blks;

		if (cur_index >= batch_size) {
			SSDFS_ERR("processed_blks %u > batch_size %u\n",
				  cur_index, batch_size);
			res = -ERANGE;
			goto finish_update_block;
		}

		content_blk = &req->result.content.blocks[cur_index];
		blk_state = &content_blk->new_state;

		if (blk_state->batch.folios[0] == NULL) {
			req->result.processed_blks++;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("block %u hasn't diff\n",
				  blk);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_update_block;
		}
	}

	blk_desc_off = ssdfs_blk2off_table_convert(table, blk,
						   &peb_index,
						   &migration_state,
						   &pos);
	if (IS_ERR_OR_NULL(blk_desc_off)) {
		err = (blk_desc_off == NULL ? -ERANGE : PTR_ERR(blk_desc_off));
		SSDFS_ERR("fail to convert: "
			  "logical_blk %u, err %d\n",
			  blk, err);
		res = err;
		goto finish_update_block;
	}

	old_logical_offset = le32_to_cpu(blk_desc_off->page_desc.logical_offset);
	old_blk = le16_to_cpu(blk_desc_off->page_desc.logical_blk);

	if (old_logical_offset != logical_offset || old_blk != blk) {
		SSDFS_ERR("invalid request: "
			  "seg %llu, peb %llu, "
			  "old_logical_offset %u, "
			  "logical_offset %llu, "
			  "old_blk %u, blk %u\n",
			  req->place.start.seg_id,
			  pebi->peb_id,
			  old_logical_offset,
			  logical_offset,
			  old_blk, blk);

#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */

		res = -ERANGE;
		goto finish_update_block;
	}

	if (req->private.class == SSDFS_PEB_DIFF_ON_WRITE_REQ) {
		migration_id1 =
			SSDFS_GET_BLK_DESC_MIGRATION_ID(&pos.blk_desc.buf);
		migration_id2 = ssdfs_get_peb_migration_id_checked(pebi);

		if (migration_id1 < U8_MAX && migration_id1 != migration_id2) {
			/*
			 * Base state and diff in different PEBs
			 */

			range.start = blk;
			range.len = 1;

			ssdfs_requests_queue_add_head(&pebi->pebc->update_rq,
							req);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("range: (start %u, len %u)\n",
				  range.start, range.len);
#endif /* CONFIG_SSDFS_DEBUG */

			if (is_ssdfs_peb_containing_user_data(pebi->pebc)) {
				u32 mem_pages;

				mem_pages =
				    SSDFS_MEM_PAGES_PER_LOGICAL_BLOCK(fsi);
				mem_pages *= range.len;

				ssdfs_account_updated_user_data_pages(fsi,
								    mem_pages);
			}

			mutex_unlock(&pebi->current_log.lock);
			err = ssdfs_peb_migrate_valid_blocks_range(si,
								   pebi->pebc,
								   peb_blkbmap,
								   &range);
			mutex_lock(&pebi->current_log.lock);

			if (unlikely(err)) {
				SSDFS_ERR("fail to migrate valid blocks: "
					  "range (start %u, len %u), err %d\n",
					  range.start, range.len, err);
				res = err;
				goto finish_update_block;
			}

			res = -ENOENT;
			goto finish_update_block;
		}
	}

	down_write(&table->translation_lock);

	migration_state = ssdfs_blk2off_table_get_block_migration(table, blk,
								  peb_index);
	switch (migration_state) {
	case SSDFS_LBLOCK_UNKNOWN_STATE:
		err = -ENOENT;
		/* logical block is not migrating */
		break;

	case SSDFS_LBLOCK_UNDER_MIGRATION:
		switch (req->private.cmd) {
		case SSDFS_MIGRATE_RANGE:
		case SSDFS_MIGRATE_FRAGMENT:
			err = 0;
			/* continue logic */
			break;

		default:
			err = ssdfs_blk2off_table_update_block_state(table,
								     req);
			if (unlikely(err)) {
				SSDFS_ERR("fail to update block's state: "
					  "seg %llu, logical_block %u, "
					  "peb %llu, err %d\n",
					  req->place.start.seg_id, blk,
					  pebi->peb_id, err);
			} else
				err = -EEXIST;
			break;
		}
		break;

	case SSDFS_LBLOCK_UNDER_COMMIT:
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to update block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, blk, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("unexpected migration state: "
			  "seg %llu, logical_block %u, "
			  "peb %llu, migration_state %#x\n",
			  req->place.start.seg_id, blk,
			  pebi->peb_id, migration_state);
		break;
	}

	up_write(&table->translation_lock);

	if (err == -ENOENT) {
		/* logical block is not migrating */
		err = 0;
	} else if (err == -EEXIST) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("migrating block has been updated in buffer: "
			  "seg %llu, peb %llu, logical_block %u\n",
			  req->place.start.seg_id, pebi->peb_id,
			  blk);
#endif /* CONFIG_SSDFS_DEBUG */
		res = 0;
		goto finish_update_block;
	} else if (unlikely(err)) {
		res = err;
		goto finish_update_block;
	}

	err = ssdfs_peb_reserve_block_descriptor(pebi, req);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to add block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, blk, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		res = err;
		goto finish_update_block;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to reserve block descriptor: "
			  "seg %llu, logical_block %u, peb %llu, err %d\n",
			  req->place.start.seg_id, blk, pebi->peb_id, err);
		res = err;
		goto finish_update_block;
	}

#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
	is_block_duplicated = is_ssdfs_block_duplicated(pebi, req, &pair);
	if (!is_block_duplicated) {
		data_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
		desc_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
		err = ssdfs_peb_add_block_into_data_area(pebi, req,
							 blk_desc_off, &pos,
							 &data_off,
							 &written_bytes);
	} else {
		data_off.state = SSDFS_PHYS_OFFSET_DEDUPLICATED_OFFSET;
		data_off.peb_index = pebi->peb_index;
		desc_off.state = SSDFS_PHYS_OFFSET_DEDUPLICATED_OFFSET;
		written_bytes += fsi->pagesize;
	}
#else  /* CONFIG_SSDFS_PEB_DEDUPLICATION */
	data_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
	desc_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
	err = ssdfs_peb_add_block_into_data_area(pebi, req,
						 blk_desc_off, &pos,
						 &data_off,
						 &written_bytes);
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */

	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to add block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, blk, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		res = err;
		goto finish_update_block;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to add block: "
			  "seg %llu, logical_block %u, peb %llu, err %d\n",
			  req->place.start.seg_id, blk, pebi->peb_id, err);
		res = err;
		goto finish_update_block;
	}

	range.start = blk;
	range.len = (written_bytes + fsi->pagesize - 1) >> fsi->log_pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("written_bytes %u, range (start %u, len %u)\n",
		  written_bytes, range.start, range.len);
#endif /* CONFIG_SSDFS_DEBUG */

	if (req->private.class == SSDFS_PEB_DIFF_ON_WRITE_REQ)
		range_state = SSDFS_BLK_VALID;
	else if (is_ssdfs_block_full(fsi->pagesize, written_bytes))
		range_state = SSDFS_BLK_VALID;
	else {
		int blk_state;

		blk_state = ssdfs_segment_blk_bmap_get_block_state(seg_blkbmap,
								   pebi, blk);
		if (blk_state < 0) {
			err = blk_state;
			SSDFS_ERR("fail to detect block %u state: "
				  "err %d\n", blk, err);
			res = err;
			goto finish_update_block;
		}

		switch (blk_state) {
		case SSDFS_BLK_PRE_ALLOCATED:
			range_state = SSDFS_BLK_PRE_ALLOCATED;
			break;

		default:
			range_state = SSDFS_BLK_VALID;
			break;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("logical_blk %u, blk_state %#x, "
			  "range_state %#x\n",
			  blk, blk_state,
			  range_state);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("logical_blk %u, peb_page %u\n",
		  blk, range.start);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_segment_blk_bmap_update_range(seg_blkbmap, pebi,
				blk_desc_off->blk_state.peb_migration_id,
				range_state, &range);
	if (unlikely(err)) {
		SSDFS_ERR("fail to update range: "
			  "seg %llu, peb %llu, "
			  "range (start %u, len %u), err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, range.start, range.len,
			  err);
		res = err;
		goto finish_update_block;
	}

	data_off.peb_page = (u16)range.start;

	if (req->private.class != SSDFS_PEB_DIFF_ON_WRITE_REQ &&
	    !does_user_data_block_contain_diff(pebi, req))
#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
		if (is_block_duplicated) {
			err = ssdfs_peb_deduplicate_logical_block(pebi, req,
							    &pair,
							    &pos.blk_desc.buf);
			if (unlikely(err)) {
				SSDFS_ERR("fail to deduplicate logical block: "
					  "seg %llu, logical_block %u, "
					  "peb %llu, err %d\n",
					  req->place.start.seg_id,
					  blk, pebi->peb_id, err);
				res = err;
				goto finish_update_block;
			}
		} else {
			SSDFS_BLK_DESC_INIT(&pos.blk_desc.buf);
		}
#else  /* CONFIG_SSDFS_PEB_DEDUPLICATION */
		SSDFS_BLK_DESC_INIT(&pos.blk_desc.buf);
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */
	else {
#ifdef CONFIG_SSDFS_DEBUG
		migration_id1 =
			SSDFS_GET_BLK_DESC_MIGRATION_ID(&pos.blk_desc.buf);
		if (migration_id1 >= U8_MAX) {
			/*
			 * continue logic
			 */
		} else {
			migration_id2 =
				ssdfs_get_peb_migration_id_checked(pebi);

			if (migration_id1 != migration_id2) {
				struct ssdfs_block_descriptor *blk_desc;

				SSDFS_WARN("invalid request: "
					   "migration_id1 %u, "
					   "migration_id2 %d\n",
					   migration_id1, migration_id2);

				blk_desc = &pos.blk_desc.buf;

				SSDFS_ERR("seg_id %llu, peb_id %llu, "
					  "ino %llu, logical_offset %u, "
					  "peb_index %u, peb_page %u\n",
					  req->place.start.seg_id,
					  pebi->peb_id,
					  le64_to_cpu(blk_desc->ino),
					  le32_to_cpu(blk_desc->logical_offset),
					  le16_to_cpu(blk_desc->peb_index),
					  le16_to_cpu(blk_desc->peb_page));

				for (i = 0; i < SSDFS_BLK_STATE_OFF_MAX; i++) {
					struct ssdfs_blk_state_offset *state;

					state = &blk_desc->state[i];

					SSDFS_ERR("BLK STATE OFFSET %d: "
						  "log_start_page %u, "
						  "log_area %#x, "
						  "byte_offset %u, "
						  "peb_migration_id %u\n",
					  i,
					  le16_to_cpu(state->log_start_page),
					  state->log_area,
					  le32_to_cpu(state->byte_offset),
					  state->peb_migration_id);
				}

				BUG();
			}
		}
#endif /* CONFIG_SSDFS_DEBUG */
	}

	err = ssdfs_peb_store_block_descriptor(pebi, req,
						&pos.blk_desc.buf,
						&data_off, &desc_off);
	if (err == -ENOSPC) {
		res = -EEXIST;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("log is full: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, blk,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to store block descriptor: "
			  "seg %llu, logical_block %u, peb %llu, err %d\n",
			  req->place.start.seg_id, blk,
			  pebi->peb_id, err);
		res = err;
		goto finish_update_block;
	}

	err = ssdfs_peb_store_block_descriptor_offset(pebi,
							(u32)logical_offset,
							blk,
							&pos.blk_desc.buf,
							&desc_off);
	if (unlikely(err)) {
		SSDFS_ERR("fail to store block descriptor offset: "
			  "err %d\n",
			  err);
		res = err;
		goto finish_update_block;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, seg %llu, peb %llu, logical_block %u, "
		  "migration_state %#x\n",
		  req->extent.ino, req->place.start.seg_id, pebi->peb_id,
		  req->place.start.blk_index, migration_state);
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_ssdfs_logical_block_migrating(migration_state)) {
		err = ssdfs_blk2off_table_set_block_commit(table, blk,
							   peb_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set block commit: "
				  "logical_blk %u, peb_index %u, err %d\n",
				  blk, peb_index, err);
			res = err;
			goto finish_update_block;
		}
	}

#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
	if (!is_block_duplicated && should_ssdfs_save_fingerprint(pebi, req)) {
		err = ssdfs_peb_save_fingerprint(pebi, req,
						 &pos.blk_desc.buf,
						 &pair);
		if (unlikely(err)) {
			SSDFS_ERR("fail to save fingeprint: "
				  "seg %llu, logical_block %u, "
				  "peb %llu, err %d\n",
				  req->place.start.seg_id, blk,
				  pebi->peb_id, err);
			res = err;
			goto finish_update_block;
		}
	}
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */

	req->result.processed_blks += range.len;

finish_update_block:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finish update block: "
		  "ino %llu, seg %llu, peb %llu, logical_block %u, "
		  "req->result.processed_blks %d\n",
		  req->extent.ino, req->place.start.seg_id, pebi->peb_id,
		  req->place.start.blk_index,
		  req->result.processed_blks);
	FORGET_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	return res;
}

/*
 * ssdfs_check_move_request() - check request
 * @si: pointer on segment object
 * @req: segment request
 *
 * This method tries to check the state of request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_check_move_request(struct ssdfs_segment_info *si,
			     struct ssdfs_segment_request *req)
{
	wait_queue_head_t *wq = NULL;
	int res;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req);

	SSDFS_DBG("req %p\n", req);
#endif /* CONFIG_SSDFS_DEBUG */

check_req_state:
	switch (atomic_read(&req->result.state)) {
	case SSDFS_REQ_CREATED:
	case SSDFS_REQ_STARTED:
		wq = &req->private.wait_queue;

		res = wait_event_killable_timeout(*wq,
					has_request_been_executed(req),
					SSDFS_DEFAULT_TIMEOUT);
		if (res < 0) {
			err = res;
			WARN_ON(1);
		} else if (res > 1) {
			/*
			 * Condition changed before timeout
			 */
			goto check_req_state;
		} else {
			struct ssdfs_request_internal_data *ptr;

			/* timeout is elapsed */
			err = -ERANGE;
			ptr = &req->private;

			SSDFS_ERR("seg %llu, ino %llu, "
				  "logical_offset %llu, "
				  "cmd %#x, type %#x, "
				  "result.state %#x, "
				  "refs_count %#x\n",
				si->seg_id,
				req->extent.ino,
				req->extent.logical_offset,
				req->private.cmd,
				req->private.type,
				atomic_read(&req->result.state),
				atomic_read(&ptr->refs_count));
			WARN_ON(1);
		}
		break;

	case SSDFS_REQ_FINISHED:
		wq = &si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

		if (request_not_referenced(req))
			goto finish_check;

		res = wait_event_killable_timeout(*wq,
					    request_not_referenced(req),
					    SSDFS_DEFAULT_TIMEOUT);
		if (res < 0) {
			err = res;
			WARN_ON(1);
		} else if (res > 1) {
			/*
			 * Condition changed before timeout
			 */
		} else {
			struct ssdfs_request_internal_data *ptr;

			/* timeout is elapsed */
			err = -ERANGE;
			ptr = &req->private;

			SSDFS_ERR("seg %llu, ino %llu, "
				  "logical_offset %llu, "
				  "cmd %#x, type %#x, "
				  "result.state %#x, "
				  "refs_count %#x\n",
				si->seg_id,
				req->extent.ino,
				req->extent.logical_offset,
				req->private.cmd,
				req->private.type,
				atomic_read(&req->result.state),
				atomic_read(&ptr->refs_count));
			WARN_ON(1);
		}
		break;

	case SSDFS_REQ_FAILED:
		err = req->result.err;

		if (!err) {
			SSDFS_ERR("error code is absent: "
				  "req %p, err %d\n",
				  req, err);
			err = -ERANGE;
		}

		SSDFS_ERR("flush request is failed: "
			  "err %d\n", err);
		goto finish_check;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid result's state %#x\n",
			  atomic_read(&req->result.state));
		goto finish_check;
	}

finish_check:
	return err;
}

/*
 * ssdfs_extract_left_extent() - extract left extent
 * @req: I/O request
 * @migration: recommended migration extent
 * @left_fragment: difference between recommended and requested extents [out]
 *
 * This function tries to extract difference between recommended
 * and requested extents from the left.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static inline
int ssdfs_extract_left_extent(struct ssdfs_segment_request *req,
			      struct ssdfs_zone_fragment *migration,
			      struct ssdfs_zone_fragment *left_fragment)
{
	u64 seg_id;
	u32 start_blk;
	u32 len;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req || !migration || !left_fragment);

	SSDFS_DBG("ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, len %u, "
		  "cmd %#x, type %#x, processed_blks %d\n",
		  req->extent.ino, req->extent.logical_offset,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->place.start.seg_id,
		  req->place.start.blk_index,
		  req->place.len,
		  req->private.cmd, req->private.type,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	seg_id = le64_to_cpu(migration->extent.seg_id);
	start_blk = le32_to_cpu(migration->extent.logical_blk);
	len = le32_to_cpu(migration->extent.len);

	if (req->extent.ino != migration->ino) {
		SSDFS_ERR("invalid input: "
			  "ino1 %llu != ino2 %llu\n",
			  req->extent.ino, migration->ino);
		return -ERANGE;
	}

	if (req->place.start.seg_id != seg_id) {
		SSDFS_ERR("invalid input: "
			  "seg_id1 %llu != seg_id2 %llu\n",
			  req->place.start.seg_id, seg_id);
		return -ERANGE;
	}

	if (req->place.start.blk_index < start_blk) {
		SSDFS_ERR("invalid input: "
			  "request (seg_id %llu, logical_blk %u, len %u), "
			  "migration (seg_id %llu, logical_blk %u, len %u)\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  req->place.len,
			  seg_id, start_blk, len);
		return -ERANGE;
	}

	if (req->place.start.blk_index == start_blk) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("no extent from the left: "
			  "request (seg_id %llu, logical_blk %u, len %u), "
			  "migration (seg_id %llu, logical_blk %u, len %u)\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  req->place.len,
			  seg_id, start_blk, len);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	left_fragment->ino = migration->ino;
	left_fragment->logical_blk_offset = migration->logical_blk_offset;
	left_fragment->extent.seg_id = migration->extent.seg_id;
	left_fragment->extent.logical_blk = migration->extent.logical_blk;
	left_fragment->extent.len =
			cpu_to_le32(req->place.start.blk_index - start_blk);

	return 0;
}

/*
 * ssdfs_extract_right_extent() - extract right extent
 * @req: I/O request
 * @migration: recommended migration extent
 * @right_fragment: difference between recommended and requested extents [out]
 *
 * This function tries to extract difference between recommended
 * and requested extents from the right.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static inline
int ssdfs_extract_right_extent(struct ssdfs_segment_request *req,
			       struct ssdfs_zone_fragment *migration,
			       struct ssdfs_zone_fragment *right_fragment)
{
	u64 seg_id;
	u32 start_blk;
	u32 len;
	u32 upper_bound1, upper_bound2;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req || !migration || !right_fragment);

	SSDFS_DBG("ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, len %u, "
		  "cmd %#x, type %#x, processed_blks %d\n",
		  req->extent.ino, req->extent.logical_offset,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->place.start.seg_id,
		  req->place.start.blk_index,
		  req->place.len,
		  req->private.cmd, req->private.type,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	seg_id = le64_to_cpu(migration->extent.seg_id);
	start_blk = le32_to_cpu(migration->extent.logical_blk);
	len = le32_to_cpu(migration->extent.len);

	if (req->extent.ino != migration->ino) {
		SSDFS_ERR("invalid input: "
			  "ino1 %llu != ino2 %llu\n",
			  req->extent.ino, migration->ino);
		return -ERANGE;
	}

	if (req->place.start.seg_id != seg_id) {
		SSDFS_ERR("invalid input: "
			  "seg_id1 %llu != seg_id2 %llu\n",
			  req->place.start.seg_id, seg_id);
		return -ERANGE;
	}

	upper_bound1 = req->place.start.blk_index + req->place.len;
	upper_bound2 = start_blk + len;

	if (upper_bound1 > upper_bound2) {
		SSDFS_ERR("invalid input: "
			  "request (seg_id %llu, logical_blk %u, len %u), "
			  "migration (seg_id %llu, logical_blk %u, len %u)\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  req->place.len,
			  seg_id, start_blk, len);
		return -ERANGE;
	}

	if (upper_bound1 == upper_bound2) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("no extent from the right: "
			  "request (seg_id %llu, logical_blk %u, len %u), "
			  "migration (seg_id %llu, logical_blk %u, len %u)\n",
			  req->place.start.seg_id,
			  req->place.start.blk_index,
			  req->place.len,
			  seg_id, start_blk, len);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	right_fragment->ino = migration->ino;
	right_fragment->logical_blk_offset =
			migration->logical_blk_offset + upper_bound1;
	right_fragment->extent.seg_id = migration->extent.seg_id;
	right_fragment->extent.logical_blk = cpu_to_le32(upper_bound1);
	right_fragment->extent.len = cpu_to_le32(upper_bound2 - upper_bound1);

	return 0;
}

/*
 * __ssdfs_zone_issue_move_request() - issue move request
 * @pebi: pointer on PEB object
 * @fragment: zone fragment
 * @req_type: request type
 * @req: I/O request
 *
 * This function tries to issue move request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_zone_issue_move_request(struct ssdfs_peb_info *pebi,
				    struct ssdfs_zone_fragment *fragment,
				    int req_type,
				    struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct inode *inode;
	struct ssdfs_inode_info *ii;
	struct ssdfs_extents_btree_info *etree;
	struct ssdfs_btree_search *search;
	struct ssdfs_blk2off_range new_extent;
	struct ssdfs_raw_extent new_raw_extent;
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *folio;
	u64 seg_id;
	u32 logical_blk;
	u32 len;
	u64 logical_offset;
	int i, j;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !fragment);
	BUG_ON(!mutex_is_locked(&pebi->pebc->migration_lock));

	SSDFS_DBG("peb %llu, ino %llu, logical_blk_offset %llu, "
		  "extent (seg_id %llu, logical_blk %u, len %u)\n",
		  pebi->peb_id,
		  fragment->ino,
		  fragment->logical_blk_offset,
		  le64_to_cpu(fragment->extent.seg_id),
		  le32_to_cpu(fragment->extent.logical_blk),
		  le32_to_cpu(fragment->extent.len));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	seg_id = le64_to_cpu(fragment->extent.seg_id);
	logical_blk = le32_to_cpu(fragment->extent.logical_blk);
	len = le32_to_cpu(fragment->extent.len);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(seg_id != pebi->pebc->parent_si->seg_id);
	BUG_ON(len > SSDFS_EXTENT_LEN_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_request_init(req, fsi->pagesize);
	ssdfs_get_request(req);

	req->private.flags |= SSDFS_REQ_DONT_FREE_FOLIOS;

	logical_offset = fragment->logical_blk_offset << fsi->log_pagesize;
	ssdfs_request_prepare_logical_extent(fragment->ino, logical_offset,
					     len, 0, 0, req);

	req->place.start.seg_id = seg_id;
	req->place.start.blk_index = logical_blk;
	req->place.len = 0;

	req->result.processed_blks = 0;

	for (i = 0; i < len; i++) {
		logical_blk += i;
		req->place.len++;

		mutex_unlock(&pebi->current_log.lock);
		err = ssdfs_peb_copy_block(pebi->pebc, logical_blk, req);
		mutex_lock(&pebi->current_log.lock);

		if (err == -EAGAIN) {
			req->place.len = req->result.processed_blks;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to copy the whole range: "
				  "seg %llu, logical_blk %u, len %u\n",
				  pebi->pebc->parent_si->seg_id,
				  logical_blk, req->place.len);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to copy page: "
				  "seg %llu, logical_blk %u, err %d\n",
				  pebi->pebc->parent_si->seg_id,
				  logical_blk, err);
			return err;
		}
	}

	for (i = 0; i < req->result.processed_blks; i++)
		ssdfs_peb_mark_request_block_uptodate(pebi->pebc, req, i);

	for (i = 0; i < req->result.content.count; i++) {
		block = &req->result.content.blocks[i];
		blk_state = &block->new_state;

		for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
			folio = blk_state->batch.folios[j];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_folio_start_writeback(fsi,
						pebi->pebc->parent_si->seg_id,
						logical_offset,
						folio);
			ssdfs_request_writeback_folios_inc(req);
			logical_offset += folio_size(folio);
		}
	}

	req->result.err = 0;
	req->result.processed_blks = 0;
	atomic_set(&req->result.state, SSDFS_REQ_CREATED);

	err = ssdfs_segment_migrate_zone_extent_async(fsi,
						      req_type,
						      req,
						      &seg_id,
						      &new_extent);
	if (unlikely(err)) {
		SSDFS_ERR("fail to migrate zone extent: "
			  "peb %llu, ino %llu, logical_blk_offset %llu, "
			  "extent (seg_id %llu, logical_blk %u, len %u)\n",
			  pebi->peb_id,
			  fragment->ino,
			  fragment->logical_blk_offset,
			  le64_to_cpu(fragment->extent.seg_id),
			  le32_to_cpu(fragment->extent.logical_blk),
			  le32_to_cpu(fragment->extent.len));
		goto fail_issue_move_request;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(seg_id >= U64_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	new_raw_extent.seg_id = cpu_to_le64(seg_id);
	new_raw_extent.logical_blk = cpu_to_le32(new_extent.start_lblk);
	new_raw_extent.len = cpu_to_le32(new_extent.len);

	block = &req->result.content.blocks[0];
	blk_state = &block->new_state;
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(folio_batch_count(&blk_state->batch) == 0);
#endif /* CONFIG_SSDFS_DEBUG */
	folio = blk_state->batch.folios[0];
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */
	inode = folio->mapping->host;
	ii = SSDFS_I(inode);

	etree = SSDFS_EXTREE(ii);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!etree);
#endif /* CONFIG_SSDFS_DEBUG */

	search = ssdfs_btree_search_alloc();
	if (!search) {
		err = -ENOMEM;
		SSDFS_ERR("fail to allocate btree search object\n");
		goto fail_issue_move_request;
	}

	ssdfs_btree_search_init(search);
	err = ssdfs_extents_tree_move_extent(etree,
					     fragment->logical_blk_offset, len,
					     &new_raw_extent, search);
	ssdfs_btree_search_free(search);

	if (unlikely(err)) {
		SSDFS_ERR("fail to move extent: "
			  "new_extent (seg_id %llu, logical_blk %u, len %u), "
			  "err %d\n",
			  le64_to_cpu(new_raw_extent.seg_id),
			  le32_to_cpu(new_raw_extent.logical_blk),
			  le32_to_cpu(new_raw_extent.len),
			  err);
		goto fail_issue_move_request;
	}

	return 0;

fail_issue_move_request:
	ssdfs_request_unlock_and_remove_folios(req);
	ssdfs_put_request(req);

	return err;
}

/*
 * ssdfs_zone_issue_async_move_request() - issue async move request
 * @pebi: pointer on PEB object
 * @fragment: zone fragment
 *
 * This function tries to issue async move request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_zone_issue_async_move_request(struct ssdfs_peb_info *pebi,
					struct ssdfs_zone_fragment *fragment)
{
	struct ssdfs_segment_request *req;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !fragment);

	SSDFS_DBG("peb %llu, ino %llu, logical_blk_offset %llu, "
		  "extent (seg_id %llu, logical_blk %u, len %u)\n",
		  pebi->peb_id,
		  fragment->ino,
		  fragment->logical_blk_offset,
		  le64_to_cpu(fragment->extent.seg_id),
		  le32_to_cpu(fragment->extent.logical_blk),
		  le32_to_cpu(fragment->extent.len));
#endif /* CONFIG_SSDFS_DEBUG */

	req = ssdfs_request_alloc();
	if (IS_ERR_OR_NULL(req)) {
		err = (req == NULL ? -ENOMEM : PTR_ERR(req));
		SSDFS_ERR("fail to allocate segment request: err %d\n",
			  err);
		return err;
	}

	err = __ssdfs_zone_issue_move_request(pebi, fragment,
					      SSDFS_REQ_ASYNC,
					      req);
	if (unlikely(err)) {
		SSDFS_ERR("fail to issue move request: "
			  "peb %llu, ino %llu, logical_blk_offset %llu, "
			  "extent (seg_id %llu, logical_blk %u, len %u)\n",
			  pebi->peb_id,
			  fragment->ino,
			  fragment->logical_blk_offset,
			  le64_to_cpu(fragment->extent.seg_id),
			  le32_to_cpu(fragment->extent.logical_blk),
			  le32_to_cpu(fragment->extent.len));
		goto fail_issue_move_request;
	}

	return 0;

fail_issue_move_request:
	ssdfs_request_free(req, pebi->pebc->parent_si);
	return err;
}

/*
 * ssdfs_zone_issue_move_request() - issue move request
 * @pebi: pointer on PEB object
 * @fragment: zone fragment
 * @req: I/O request
 *
 * This function tries to issue move request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_zone_issue_move_request(struct ssdfs_peb_info *pebi,
				  struct ssdfs_zone_fragment *fragment,
				  struct ssdfs_segment_request *req)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !fragment);

	SSDFS_DBG("peb %llu, ino %llu, logical_blk_offset %llu, "
		  "extent (seg_id %llu, logical_blk %u, len %u)\n",
		  pebi->peb_id,
		  fragment->ino,
		  fragment->logical_blk_offset,
		  le64_to_cpu(fragment->extent.seg_id),
		  le32_to_cpu(fragment->extent.logical_blk),
		  le32_to_cpu(fragment->extent.len));
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_zone_issue_move_request(pebi, fragment,
					      SSDFS_REQ_ASYNC_NO_FREE,
					      req);
	if (unlikely(err)) {
		SSDFS_ERR("fail to issue move request: "
			  "peb %llu, ino %llu, logical_blk_offset %llu, "
			  "extent (seg_id %llu, logical_blk %u, len %u)\n",
			  pebi->peb_id,
			  fragment->ino,
			  fragment->logical_blk_offset,
			  le64_to_cpu(fragment->extent.seg_id),
			  le32_to_cpu(fragment->extent.logical_blk),
			  le32_to_cpu(fragment->extent.len));
		goto fail_issue_move_request;
	}

fail_issue_move_request:
	return err;
}

/*
 * ssdfs_zone_prepare_migration_request() - stimulate migration
 * @pebi: pointer on PEB object
 * @fragment: zone fragment
 * @req: I/O request
 *
 * This function tries to prepare migration stimulation request
 * during moving updated data from exhausted zone into current zone
 * for updates.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_zone_prepare_migration_request(struct ssdfs_peb_info *pebi,
					 struct ssdfs_zone_fragment *fragment,
					 struct ssdfs_segment_request *req)
{
	struct ssdfs_zone_fragment sub_fragment;
	u64 seg_id;
	u32 logical_blk;
	u32 len;
	u32 offset = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !fragment || !req);

	SSDFS_DBG("peb %llu, logical_blk_offset %llu, "
		  "extent (seg_id %llu, logical_blk %u, len %u)\n",
		  pebi->peb_id,
		  fragment->logical_blk_offset,
		  le64_to_cpu(fragment->extent.seg_id),
		  le32_to_cpu(fragment->extent.logical_blk),
		  le32_to_cpu(fragment->extent.len));
#endif /* CONFIG_SSDFS_DEBUG */

	seg_id = le64_to_cpu(fragment->extent.seg_id);
	logical_blk = le32_to_cpu(fragment->extent.logical_blk);
	len = le32_to_cpu(fragment->extent.len);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(seg_id != pebi->pebc->parent_si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */

	while (len > SSDFS_EXTENT_LEN_MAX) {
		sub_fragment.ino = fragment->ino;
		sub_fragment.logical_blk_offset =
				fragment->logical_blk_offset + offset;
		sub_fragment.extent.seg_id = fragment->extent.seg_id;
		sub_fragment.extent.logical_blk =
					cpu_to_le32(logical_blk + offset);
		sub_fragment.extent.len = cpu_to_le32(SSDFS_EXTENT_LEN_MAX);

		err = ssdfs_zone_issue_async_move_request(pebi, &sub_fragment);
		if (unlikely(err)) {
			SSDFS_ERR("fail to issue zone async move request: "
				  "peb %llu, logical_blk_offset %llu, "
				  "sub_extent (seg_id %llu, "
				  "logical_blk %u, len %u), err %d\n",
				  pebi->peb_id,
				  sub_fragment.logical_blk_offset,
				  le64_to_cpu(sub_fragment.extent.seg_id),
				  le32_to_cpu(sub_fragment.extent.logical_blk),
				  le32_to_cpu(sub_fragment.extent.len),
				  err);
			return err;
		}

		offset += SSDFS_EXTENT_LEN_MAX;
		len -= SSDFS_EXTENT_LEN_MAX;
	}

	sub_fragment.ino = fragment->ino;
	sub_fragment.logical_blk_offset =
			fragment->logical_blk_offset + offset;
	sub_fragment.extent.seg_id = fragment->extent.seg_id;
	sub_fragment.extent.logical_blk = cpu_to_le32(logical_blk + offset);
	sub_fragment.extent.len = cpu_to_le32(len);

	err = ssdfs_zone_issue_move_request(pebi, &sub_fragment, req);
	if (unlikely(err)) {
		SSDFS_ERR("fail to issue zone move request: "
			  "peb %llu, logical_blk_offset %llu, "
			  "sub_extent (seg_id %llu, "
			  "logical_blk %u, len %u), err %d\n",
			  pebi->peb_id,
			  sub_fragment.logical_blk_offset,
			  le64_to_cpu(sub_fragment.extent.seg_id),
			  le32_to_cpu(sub_fragment.extent.logical_blk),
			  le32_to_cpu(sub_fragment.extent.len),
			  err);
		return err;
	}

	return 0;
}

/* prepare_move_request function prototype */
typedef int (*ssdfs_prepare_move_request_fn)(struct ssdfs_fs_info *fsi,
					     int req_type,
					     struct ssdfs_segment_request *req,
					     u64 *seg_id,
					     struct ssdfs_blk2off_range *extent);

/*
 * __ssdfs_prepare_move_flush_request() - convert update into move request
 * @pebi: pointer on PEB object
 * @src: source I/O request
 * @dst: destination I/O request
 * @do_prepare: function of move request preparation
 *
 * This function tries to convert update request into
 * move request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_prepare_move_flush_request(struct ssdfs_peb_info *pebi,
					struct ssdfs_segment_request *src,
					struct ssdfs_segment_request *dst,
					ssdfs_prepare_move_request_fn do_prepare)
{
	struct ssdfs_fs_info *fsi;
	struct inode *inode;
	struct ssdfs_inode_info *ii;
	struct ssdfs_extents_btree_info *etree;
	struct ssdfs_btree_search *search;
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *folio;
	struct ssdfs_blk2off_range new_extent;
	struct ssdfs_raw_extent new_raw_extent;
	u64 seg_id;
	u32 logical_blk;
	u32 len;
	int processed_blks;
	u64 logical_offset;
	u32 processed_bytes;
	u32 data_bytes;
	u64 requested_blk;
	u32 mem_pages;
	u64 reserved_mem_pages;
	int i, j;
	int err = 0;
	int res = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !src || !dst || !do_prepare);

	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, src->extent.ino, src->extent.logical_offset,
		  src->extent.data_bytes, src->extent.cno,
		  src->extent.parent_snapshot,
		  src->place.start.seg_id, src->place.start.blk_index,
		  src->private.cmd, src->private.type,
		  src->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	seg_id = src->place.start.seg_id;

	processed_blks = src->result.processed_blks;
	logical_blk = src->place.start.blk_index + processed_blks;

	if (processed_blks >= src->place.len) {
		SSDFS_ERR("invalid number of processed blocks: "
			  "processed_blks %d, len %u\n",
			  processed_blks,
			  src->place.len);
		return -ERANGE;
	}

	len = src->place.len - processed_blks;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(seg_id != pebi->pebc->parent_si->seg_id);
	BUG_ON(len > SSDFS_EXTENT_LEN_MAX);
	BUG_ON(src->result.content.count == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	block = &src->result.content.blocks[0];
	blk_state = &block->new_state;
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(folio_batch_count(&blk_state->batch) == 0);
#endif /* CONFIG_SSDFS_DEBUG */
	folio = blk_state->batch.folios[0];
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	inode = folio->mapping->host;
	ii = SSDFS_I(inode);
	etree = SSDFS_EXTREE(ii);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!etree);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_request_init(dst, fsi->pagesize);
	ssdfs_get_request(dst);

	dst->private.flags |= SSDFS_REQ_DONT_FREE_FOLIOS;

	processed_bytes = processed_blks * fsi->pagesize;

	logical_offset = src->extent.logical_offset;
	logical_offset += processed_bytes;

	if (processed_bytes >= src->extent.data_bytes) {
		SSDFS_ERR("invalid number of processed bytes: "
			  "processed_bytes %u, data_bytes %u\n",
			  processed_bytes,
			  src->extent.data_bytes);
		return -ERANGE;
	}

	data_bytes = src->extent.data_bytes - processed_bytes;

	ssdfs_request_prepare_logical_extent(src->extent.ino,
					     logical_offset, data_bytes,
					     0, 0, dst);

	dst->place.start.seg_id = seg_id;
	dst->place.start.blk_index = logical_blk;
	dst->place.len = len;

	dst->result.processed_blks = 0;

	for (i = processed_blks; i < src->result.content.count; i++) {
		int blk_index = i - processed_blks;

		block = &src->result.content.blocks[i];
		blk_state = &block->new_state;

		for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
			folio = blk_state->batch.folios[j];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_request_add_folio(folio, blk_index, dst);
			if (unlikely(err)) {
				SSDFS_ERR("fail to add folio into request: "
					  "blk_index %d, err %d\n",
					  blk_index, err);
				return err;
			}

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio_test_writeback(folio));
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_request_writeback_folios_inc(dst);
		}
	}

	dst->result.err = 0;
	dst->result.processed_blks = 0;
	atomic_set(&dst->result.state, SSDFS_REQ_CREATED);

	if (is_ssdfs_peb_containing_user_data(pebi->pebc)) {
		spin_lock(&fsi->volume_state_lock);
		mem_pages = SSDFS_MEM_PAGES_PER_LOGICAL_BLOCK(fsi);
		mem_pages *= len;
		fsi->reserved_new_user_data_pages += mem_pages;
		reserved_mem_pages = fsi->reserved_new_user_data_pages;
		spin_unlock(&fsi->volume_state_lock);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("mem_pages %u, reserved_mem_pages %llu\n",
			  mem_pages, reserved_mem_pages);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	res = do_prepare(fsi, SSDFS_REQ_SYNC, dst,
			  &seg_id, &new_extent);
	if (res == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("extent processed partially: "
			  "peb %llu, ino %llu, logical_offset %llu, "
			  "extent (seg_id %llu, logical_blk %u, len %u)\n",
			  pebi->peb_id, src->extent.ino,
			  logical_offset,
			  src->place.start.seg_id,
			  logical_blk, len);
#endif /* CONFIG_SSDFS_DEBUG */
	} else if (unlikely(res)) {
		err = res;
		SSDFS_ERR("fail to migrate extent: "
			  "peb %llu, ino %llu, logical_offset %llu, "
			  "extent (seg_id %llu, logical_blk %u, len %u), "
			  "err %d\n",
			  pebi->peb_id,
			  src->extent.ino, logical_offset,
			  src->place.start.seg_id,
			  logical_blk, len, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(seg_id >= U64_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	requested_blk = logical_offset >> fsi->log_pagesize;

	if (res == -EAGAIN) {
		if (is_ssdfs_peb_containing_user_data(pebi->pebc)) {
			u64 diff;

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(len <= new_extent.len);
			SSDFS_DBG("len1 %u, len2 %u\n",
				  len, new_extent.len);
#endif /* CONFIG_SSDFS_DEBUG */

			diff = len - new_extent.len;

			spin_lock(&fsi->volume_state_lock);
			mem_pages = SSDFS_MEM_PAGES_PER_LOGICAL_BLOCK(fsi);
			mem_pages *= diff;
			if (fsi->reserved_new_user_data_pages < mem_pages)
				err = -ERANGE;
			else
				fsi->reserved_new_user_data_pages -= mem_pages;
			reserved_mem_pages = fsi->reserved_new_user_data_pages;
			spin_unlock(&fsi->volume_state_lock);

			if (unlikely(err)) {
				SSDFS_ERR("invalid reserved memory pages state: "
					  "diff %llu, reserved_mem_pages %llu\n",
					  diff, reserved_mem_pages);
				return err;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("diff %llu, reserved_mem_pages %llu\n",
				  diff, reserved_mem_pages);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

	new_raw_extent.seg_id = cpu_to_le64(seg_id);
	new_raw_extent.logical_blk = cpu_to_le32(new_extent.start_lblk);
	new_raw_extent.len = cpu_to_le32(new_extent.len);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, requested_blk %llu, len %u, "
		  "new extent (seg_id %llu, logical_blk %u, len %u)\n",
		  seg_id, requested_blk, len,
		  le64_to_cpu(new_raw_extent.seg_id),
		  le32_to_cpu(new_raw_extent.logical_blk),
		  le32_to_cpu(new_raw_extent.len));
#endif /* CONFIG_SSDFS_DEBUG */

	search = ssdfs_btree_search_alloc();
	if (!search) {
		SSDFS_ERR("fail to allocate btree search object\n");
		return -ENOMEM;
	}

	ssdfs_btree_search_init(search);
	err = ssdfs_extents_tree_move_extent(etree,
					     requested_blk,
					     new_extent.len,
					     &new_raw_extent,
					     search);
	ssdfs_btree_search_free(search);

	if (unlikely(err)) {
		SSDFS_ERR("fail to move extent: "
			  "seg_id %llu, requested_blk %llu, len %u, "
			  "new_extent (seg_id %llu, logical_blk %u, len %u), "
			  "err %d\n",
			  seg_id, requested_blk, len,
			  le64_to_cpu(new_raw_extent.seg_id),
			  le32_to_cpu(new_raw_extent.logical_blk),
			  le32_to_cpu(new_raw_extent.len),
			  err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return res;
}

/*
 * ssdfs_zone_prepare_move_flush_request() - convert update into move request
 * @pebi: pointer on PEB object
 * @src: source I/O request
 * @dst: destination I/O request
 *
 * This function tries to convert update request into
 * move request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_zone_prepare_move_flush_request(struct ssdfs_peb_info *pebi,
					  struct ssdfs_segment_request *src,
					  struct ssdfs_segment_request *dst)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !src || !dst);

	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, src->extent.ino, src->extent.logical_offset,
		  src->extent.data_bytes, src->extent.cno,
		  src->extent.parent_snapshot,
		  src->place.start.seg_id, src->place.start.blk_index,
		  src->private.cmd, src->private.type,
		  src->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	return __ssdfs_prepare_move_flush_request(pebi, src, dst,
				ssdfs_segment_migrate_zone_extent_sync);
}

enum {
	SSDFS_ZONE_LEFT_EXTENT,
	SSDFS_ZONE_MAIN_EXTENT,
	SSDFS_ZONE_RIGHT_EXTENT,
	SSDFS_ZONE_MIGRATING_EXTENTS
};

/*
 * ssdfs_zone_move_extent() - move extent (ZNS SSD case)
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to move extent from exhausted zone
 * into current zone for updates.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_zone_move_extent(struct ssdfs_peb_info *pebi,
			   struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_invextree_info *invextree;
	struct ssdfs_btree_search *search;
	struct ssdfs_raw_extent extent;
	struct ssdfs_segment_request *queue[SSDFS_ZONE_MIGRATING_EXTENTS] = {0};
	struct ssdfs_zone_fragment migration;
	struct ssdfs_zone_fragment left_fragment;
	struct ssdfs_zone_fragment *left_fragment_ptr;
	struct ssdfs_zone_fragment right_fragment;
	struct ssdfs_zone_fragment *right_fragment_ptr;
	size_t desc_size = sizeof(struct ssdfs_zone_fragment);
	u32 rest_bytes;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);

	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, req->extent.ino, req->extent.logical_offset,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->place.start.seg_id, req->place.start.blk_index,
		  req->private.cmd, req->private.type,
		  req->result.processed_blks);

	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);
	switch (req->private.class) {
	case SSDFS_PEB_UPDATE_REQ:
	case SSDFS_PEB_PRE_ALLOC_UPDATE_REQ:
	case SSDFS_PEB_DIFF_ON_WRITE_REQ:
	case SSDFS_PEB_COLLECT_GARBAGE_REQ:
		/* expected case */
		break;
	default:
		BUG();
		break;
	}
	BUG_ON(req->private.type >= SSDFS_REQ_TYPE_MAX);
	if (atomic_read(&req->private.refs_count) == 0) {
		SSDFS_ERR("seg %llu, peb %llu, ino %llu, "
			  "cmd %#x, type %#x\n",
			  req->place.start.seg_id,
			  pebi->peb_id, req->extent.ino,
			  req->private.cmd, req->private.type);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	rest_bytes = ssdfs_request_rest_bytes(pebi, req);

	memset(&migration, 0xFF, desc_size);
	memset(&left_fragment, 0xFF, desc_size);
	memset(&right_fragment, 0xFF, desc_size);

	err = ssdfs_recommend_migration_extent(fsi, req,
						&migration);
	if (err == -ENODATA) {
		err = 0;
		/* do nothing */
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to recommend migration extent: "
			  "err %d\n", err);
		goto finish_zone_move_extent;
	} else {
		err = ssdfs_extract_left_extent(req, &migration,
						&left_fragment);
		if (err == -ENODATA) {
			err = 0;
			SSDFS_DBG("no extent from the left\n");
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to extract left extent: "
				  "seg_id %llu, peb_id %llu, "
				  "logical_block %u, err %d\n",
				  req->place.start.seg_id,
				  pebi->peb_id,
				  req->place.start.blk_index,
				  err);
			goto finish_zone_move_extent;
		} else
			left_fragment_ptr = &left_fragment;

		err = ssdfs_extract_right_extent(req, &migration,
						 &right_fragment);
		if (err == -ENODATA) {
			err = 0;
			SSDFS_DBG("no extent from the right\n");
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to extract right extent: "
				  "seg_id %llu, peb_id %llu, "
				  "logical_block %u, err %d\n",
				  req->place.start.seg_id,
				  pebi->peb_id,
				  req->place.start.blk_index,
				  err);
			goto finish_zone_move_extent;
		} else
			right_fragment_ptr = &right_fragment;
	}

	if (left_fragment_ptr) {
		queue[SSDFS_ZONE_LEFT_EXTENT] = ssdfs_request_alloc();
		if (IS_ERR_OR_NULL(queue[SSDFS_ZONE_LEFT_EXTENT])) {
			SSDFS_ERR("fail to allocate segment request\n");
			goto free_moving_requests;
		}
	}

	queue[SSDFS_ZONE_MAIN_EXTENT] = ssdfs_request_alloc();
	if (IS_ERR_OR_NULL(queue[SSDFS_ZONE_MAIN_EXTENT])) {
		SSDFS_ERR("fail to allocate segment request\n");
		goto free_moving_requests;
	}

	if (right_fragment_ptr) {
		queue[SSDFS_ZONE_RIGHT_EXTENT] = ssdfs_request_alloc();
		if (IS_ERR_OR_NULL(queue[SSDFS_ZONE_RIGHT_EXTENT])) {
			SSDFS_ERR("fail to allocate segment request\n");
			goto free_moving_requests;
		}
	}

	if (left_fragment_ptr) {
		err = ssdfs_zone_prepare_migration_request(pebi,
					   left_fragment_ptr,
					   queue[SSDFS_ZONE_LEFT_EXTENT]);
		if (unlikely(err)) {
			SSDFS_ERR("fail to prepare zone migration request: "
				  "err %d\n", err);
			goto free_moving_requests;
		}
	}

	err = ssdfs_zone_prepare_move_flush_request(pebi, req,
					queue[SSDFS_ZONE_MAIN_EXTENT]);
	if (unlikely(err)) {
		SSDFS_ERR("fail to prepare zone move request: "
			  "err %d\n", err);
		goto free_moving_requests;
	}

	if (right_fragment_ptr) {
		err = ssdfs_zone_prepare_migration_request(pebi,
					   left_fragment_ptr,
					   queue[SSDFS_ZONE_RIGHT_EXTENT]);
		if (unlikely(err)) {
			SSDFS_ERR("fail to prepare zone migration request: "
				  "err %d\n", err);
			goto free_moving_requests;
		}
	}

	for (i = 0; i < SSDFS_ZONE_MIGRATING_EXTENTS; i++) {
		if (queue[i] == NULL)
			continue;

		err = ssdfs_check_move_request(pebi->pebc->parent_si,
						queue[i]);
		if (unlikely(err)) {
			SSDFS_ERR("flush request failed: "
				  "index %d, err %d\n",
				  i, err);
		}

		ssdfs_put_request(queue[i]);
		ssdfs_request_free(queue[i], pebi->pebc->parent_si);
	}

	invextree = fsi->invextree;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!invextree);
#endif /* CONFIG_SSDFS_DEBUG */

	search = ssdfs_btree_search_alloc();
	if (!search) {
		SSDFS_ERR("fail to allocate btree search object\n");
		return -ENOMEM;
	}

	extent.seg_id = migration.extent.seg_id;
	extent.logical_blk = migration.extent.logical_blk;
	extent.len = migration.extent.len;

	ssdfs_btree_search_init(search);
	err = ssdfs_invextree_add(invextree, &extent, search);
	ssdfs_btree_search_free(search);

	if (unlikely(err)) {
		SSDFS_ERR("fail to add invalidated extent: "
			  "seg_id %llu, logical_blk %u, "
			  "len %u, err %d\n",
			  le64_to_cpu(extent.seg_id),
			  le32_to_cpu(extent.logical_blk),
			  le32_to_cpu(extent.len),
			  err);
		return err;
	}

	req->result.processed_blks += le32_to_cpu(migration.extent.len);

	return 0;

free_moving_requests:
	for (i = 0; i < SSDFS_ZONE_MIGRATING_EXTENTS; i++) {
		if (queue[i] == NULL)
			continue;

		ssdfs_put_request(queue[i]);
		ssdfs_request_free(queue[i], pebi->pebc->parent_si);
	}

finish_zone_move_extent:
	return err;
}

/*
 * ssdfs_peb_prepare_move_flush_request() - convert update into move request
 * @pebi: pointer on PEB object
 * @src: source I/O request
 * @dst: destination I/O request
 *
 * This function tries to convert update request into
 * move request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_prepare_move_flush_request(struct ssdfs_peb_info *pebi,
					 struct ssdfs_segment_request *src,
					 struct ssdfs_segment_request *dst)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !src || !dst);

	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, src->extent.ino, src->extent.logical_offset,
		  src->extent.data_bytes, src->extent.cno,
		  src->extent.parent_snapshot,
		  src->place.start.seg_id, src->place.start.blk_index,
		  src->private.cmd, src->private.type,
		  src->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	return __ssdfs_prepare_move_flush_request(pebi, src, dst,
				ssdfs_segment_move_peb_extent_sync);
}

/*
 * __ssdfs_segment_free_logical_block() - free logical block
 * @si: segment info
 * @blk: logical block
 * @peb_id: PEB ID number
 * @peb_index: PEB's index in segment [out]
 * @old_desc: old logical block's descriptor [out]
 *
 * This function tries to free the logical block
 * in offset translation table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_segment_free_logical_block(struct ssdfs_segment_info *si,
				u32 blk, u64 peb_id, u16 *peb_index,
				struct ssdfs_phys_offset_descriptor *old_desc)
{
	struct ssdfs_blk2off_table *blk2off_tbl;
	struct ssdfs_phys_offset_descriptor *off_desc = NULL;
	size_t desc_size = sizeof(struct ssdfs_phys_offset_descriptor);
	struct ssdfs_offset_position pos = {0};
	u16 peb_page;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!si || !peb_index || !old_desc);

	SSDFS_DBG("si %p, seg %llu, peb_id %llu, blk %u, old_desc %p\n",
		  si, si->seg_id, peb_id, blk, old_desc);
#endif /* CONFIG_SSDFS_DEBUG */

	blk2off_tbl = si->blk2off_table;
	*peb_index = U16_MAX;

	if (blk >= U16_MAX) {
		SSDFS_ERR("invalid logical block number: %u\n",
			  blk);
		return -ERANGE;
	}

	off_desc = ssdfs_blk2off_table_convert(blk2off_tbl,
						(u16)blk,
						peb_index,
						NULL, &pos);
	if (IS_ERR_OR_NULL(off_desc)) {
		err = !off_desc ? -ERANGE : PTR_ERR(off_desc);

		if (err == -ENODATA) {
			SSDFS_DBG("unable to convert logical block: "
				  "blk %u, err %d\n",
				  blk, err);
		} else {
			SSDFS_ERR("fail to convert logical block: "
				  "blk %u, err %d\n",
				  blk, err);
		}

		return err;
	}

	ssdfs_memcpy(old_desc, 0, desc_size,
		     off_desc, 0, desc_size,
		     desc_size);

	peb_page = le16_to_cpu(old_desc->page_desc.peb_page);

	if (*peb_index >= si->pebs_count) {
		SSDFS_ERR("peb_index %u >= pebs_count %u\n",
			  *peb_index, si->pebs_count);
		return -ERANGE;
	}

	err = ssdfs_blk2off_table_free_block(blk2off_tbl,
					     *peb_index,
					     peb_id,
					     (u16)blk);
	if (unlikely(err)) {
		SSDFS_ERR("fail to free logical block: "
			  "blk %u, err %d\n",
			  blk, err);
		return err;
	}

	return 0;
}

/*
 * __ssdfs_segment_invalidate_block_nolock() - invalidate logical block
 * @si: segment info
 * @blk: logical block
 * @peb_index: PEB's index in segment
 * @old_desc: old logical block's descriptor
 *
 * This function tries to invalidate logical block.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_segment_invalidate_block_nolock(struct ssdfs_segment_info *si,
				u32 blk, u16 peb_index,
				struct ssdfs_phys_offset_descriptor *old_desc)
{
	struct ssdfs_peb_container *pebc;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!si || !old_desc);

	SSDFS_DBG("si %p, seg %llu, blk %u, old_desc %p\n",
		  si, si->seg_id, blk, old_desc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (peb_index >= si->pebs_count) {
		SSDFS_ERR("peb_index %u >= pebs_count %u\n",
			  peb_index, si->pebs_count);
		return -ERANGE;
	}

	pebc = SEG2PEBC(si, peb_index);

	if (!pebc) {
		SSDFS_ERR("fail to invalidate: "
			  "logical_blk %u, peb_index %u, "
			  "err %d\n",
			  blk, peb_index, err);
		return -ENOENT;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!is_ssdfs_peb_container_locked(pebc));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_container_invalidate_block(pebc, old_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to invalidate: "
			  "logical_blk %u, peb_index %u, "
			  "err %d\n",
			  blk, peb_index, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("valid_blks %d, invalid_blks %d\n",
		  atomic_read(&si->blk_bmap.seg_valid_blks),
		  atomic_read(&si->blk_bmap.seg_invalid_blks));

	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_peb_invalidate_moved_extent() - invalidate moved extent
 * @pebi: pointer on PEB object
 * @extent: extent of logical blocks
 *
 * This function tries to invalidate an extent of moved logical blocks.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_invalidate_moved_extent(struct ssdfs_peb_info *pebi,
				      struct ssdfs_raw_extent *extent)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_info *si;
	struct ssdfs_phys_offset_descriptor old_desc;
	u32 start_blk;
	u32 blks_count;
	u32 blk;
	u32 upper_blk;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !extent);
	BUG_ON(!is_ssdfs_peb_container_locked(pebi->pebc));
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("peb %llu, extent (seg_id %llu, blk %u, len %u)\n",
		  pebi->peb_id,
		  le64_to_cpu(extent->seg_id),
		  le32_to_cpu(extent->logical_blk),
		  le32_to_cpu(extent->len));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	si = pebi->pebc->parent_si;

	start_blk = le32_to_cpu(extent->logical_blk);
	blks_count = le32_to_cpu(extent->len);
	upper_blk = start_blk + blks_count;

	for (blk = start_blk; blk < upper_blk; blk++) {
		u16 peb_index = U16_MAX;

		if (blk >= U16_MAX) {
			SSDFS_ERR("invalid logical block number: %u\n",
				  blk);
			return -ERANGE;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("free logical block %u\n", blk);
#endif /* CONFIG_SSDFS_DEBUG */

		err = __ssdfs_segment_free_logical_block(si, blk,
							 pebi->peb_id,
							 &peb_index,
							 &old_desc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to free the logical block: "
				  "seg %llu, peb_id %llu, blk %u\n",
				  si->seg_id, pebi->peb_id, blk);
			return err;
		}

		if (pebi->peb_index != peb_index) {
			SSDFS_ERR("invalid PEB index: "
				  "peb_index1 %u, peb_index2 %u\n",
				  pebi->peb_index, peb_index);
			return -ERANGE;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("invalidate logical block %u\n", blk);
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_peb_current_log_unlock(pebi);
		err = __ssdfs_segment_invalidate_block_nolock(si,
							      blk,
							      peb_index,
							      &old_desc);
		ssdfs_peb_current_log_lock(pebi);

		if (unlikely(err)) {
			SSDFS_ERR("fail to invalidate the block: "
				  "seg %llu, peb_id %llu, blk %u\n",
				  si->seg_id, pebi->peb_id, blk);
			return err;
		}
	}

	ssdfs_peb_current_log_unlock(pebi);
	err = ssdfs_peb_container_change_state(pebi->pebc);
	ssdfs_peb_current_log_lock(pebi);

	if (unlikely(err)) {
		SSDFS_ERR("fail to change peb state: "
			  "err %d\n", err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_check_sync_move_request() - check sync move request
 * @fsi: shared file system info
 * @req: segment request
 *
 * This method tries to check the state of request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_check_sync_move_request(struct ssdfs_fs_info *fsi,
				  struct ssdfs_segment_request *req)
{
	int i, j;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req);

	SSDFS_DBG("req %p\n", req);
#endif /* CONFIG_SSDFS_DEBUG */

	err = SSDFS_WAIT_COMPLETION(&req->result.wait);
	if (unlikely(err)) {
		SSDFS_ERR("write request failed: "
			  "result.state %#x, err %d\n",
			  atomic_read(&req->result.state),
			  err);
		return err;
	}

	SSDFS_DBG("req->result.state %#x\n",
		  atomic_read(&req->result.state));

	switch (atomic_read(&req->result.state)) {
	case SSDFS_REQ_FINISHED:
		/* do nothing */
		break;

	case SSDFS_REQ_FAILED:
		err = req->result.err;

		if (!err) {
			SSDFS_ERR("error code is absent: "
				  "req %p, err %d\n",
				  req, err);
			err = -ERANGE;
		}

		SSDFS_ERR("write request is failed: "
			  "err %d\n", err);
		return err;

	default:
		SSDFS_ERR("unexpected result state %#x\n",
			  atomic_read(&req->result.state));
		return -ERANGE;
	}

	if (req->result.err) {
		err = req->result.err;
		SSDFS_ERR("write request failed: err %d\n",
			  req->result.err);
		return req->result.err;
	}

	for (i = 0; i < req->result.content.count; i++) {
		struct ssdfs_request_content_block *block;
		struct ssdfs_content_block *blk_state;

		block = &req->result.content.blocks[i];
		blk_state = &block->new_state;

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(folio_batch_count(&blk_state->batch) == 0);
#endif /* CONFIG_SSDFS_DEBUG */

		for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
			struct folio *folio = blk_state->batch.folios[j];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			clear_folio_new(folio);
			folio_mark_uptodate(folio);
			ssdfs_clear_dirty_folio(folio);

			ssdfs_folio_unlock(folio);
			ssdfs_folio_end_writeback(fsi, U64_MAX, 0, folio);
			ssdfs_request_writeback_folios_dec(req);
		}
	}

	return 0;
}

/*
 * ssdfs_peb_forget_move_request_folios() - forget folios of move request
 * @req: move request that has not been issued
 *
 * The move request contains the folios of the source request. The folios
 * have been added into the move request without taking the references.
 * If the move request has not been issued, then nobody finishes
 * the writeback of these folios on behalf of the move request.
 * The source request still owns the folios and finishes the writeback.
 * So, the move request simply needs to forget the folios before freeing.
 */
static
void ssdfs_peb_forget_move_request_folios(struct ssdfs_segment_request *req)
{
	struct ssdfs_content_block *blk_state;
	int i, j;

	for (i = 0; i < req->result.content.count; i++) {
		blk_state = &req->result.content.blocks[i].new_state;

		for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
			ssdfs_request_writeback_folios_dec(req);
			blk_state->batch.folios[j] = NULL;
		}

		folio_batch_reinit(&blk_state->batch);
	}

	req->result.content.count = 0;
}

/*
 * ssdfs_peb_move_extent() - move inflated user data's extent
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to move inflated user data's extent
 * into another erase block.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_move_extent(struct ssdfs_peb_info *pebi,
			  struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *folio;
	struct ssdfs_raw_extent extent;
	struct ssdfs_segment_request *move_req = NULL;
	struct ssdfs_segment_request *commit_req = NULL;
	bool need_repeat = false;
	int i, j;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);

	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, req->extent.ino, req->extent.logical_offset,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->place.start.seg_id, req->place.start.blk_index,
		  req->private.cmd, req->private.type,
		  req->result.processed_blks);

	BUG_ON(req->result.processed_blks > 0);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);
	switch (req->private.class) {
	case SSDFS_PEB_UPDATE_REQ:
	case SSDFS_PEB_COLLECT_GARBAGE_REQ:
		/* expected case */
		break;
	default:
		BUG();
		break;
	}
	BUG_ON(req->private.type >= SSDFS_REQ_TYPE_MAX);
	BUG_ON(atomic_read(&req->private.refs_count) == 0);

	REMEMBER_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	move_req = ssdfs_request_alloc();
	if (IS_ERR_OR_NULL(move_req)) {
		SSDFS_ERR("fail to allocate segment request\n");
		goto finish_peb_move_extent;
	}

#ifdef CONFIG_SSDFS_DEBUG
	for (i = 0; i < req->result.content.count; i++) {
		u32 folios_count;

		block = &req->result.content.blocks[i];
		blk_state = &block->new_state;
		folios_count = folio_batch_count(&blk_state->batch);

		for (j = 0; j < folios_count; j++) {
			folio = blk_state->batch.folios[j];

			SSDFS_DBG("logical_blk %d, folio_index %d, folio %px\n",
				  i, j, folio);
		}
	}
#endif /* CONFIG_SSDFS_DEBUG */

	do {
		need_repeat = false;
		ssdfs_request_init(move_req, fsi->pagesize);

		err = ssdfs_peb_prepare_move_flush_request(pebi, req, move_req);
		if (err == -EAGAIN) {
			err = 0;
			need_repeat = true;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("extent processed partially: "
				  "seg %llu, peb %llu, processed_blks %d\n",
				  req->place.start.seg_id,
				  pebi->peb_id,
				  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to prepare PEB move request: "
				  "seg %llu, peb %llu, err %d\n",
				  req->place.start.seg_id,
				  pebi->peb_id,
				  err);
			ssdfs_peb_forget_move_request_folios(move_req);
			goto free_peb_moving_request;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb %llu, "
			  "ino %llu, processed_blks %u\n",
			  req->place.start.seg_id, pebi->peb_id,
			  req->extent.ino, req->result.processed_blks);

		BUG_ON(req->place.start.seg_id == move_req->place.start.seg_id);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_check_sync_move_request(fsi, move_req);
		if (unlikely(err)) {
			SSDFS_ERR("flush request failed: "
				  "seg %llu, peb %llu, "
				  "move_req (seg_id %llu), err %d\n",
				  req->place.start.seg_id,
				  pebi->peb_id,
				  move_req->place.start.seg_id,
				  err);
			goto free_peb_moving_request;
		}

		req->result.processed_blks += move_req->result.processed_blks;

		if (req->result.processed_blks < req->result.content.count) {
			need_repeat = true;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("Not all blocks have been processed: "
				  "seg %llu, peb %llu, "
				  "blks_count %u, processed_blks %d\n",
				  req->place.start.seg_id,
				  pebi->peb_id,
				  req->result.content.count,
				  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */
		}

		if (need_repeat) {
			u32 processed_blks = req->result.processed_blks;
			u32 blks_count = req->result.content.count;
			u64 logical_offset;

			logical_offset = req->extent.logical_offset;
			logical_offset += processed_blks * fsi->pagesize;

			for (i = processed_blks; i < blks_count; i++) {
				u32 folios_count;

				block = &req->result.content.blocks[i];
				blk_state = &block->new_state;
				folios_count =
					folio_batch_count(&blk_state->batch);

				for (j = 0; j < folios_count; j++) {
					folio = blk_state->batch.folios[j];

#ifdef CONFIG_SSDFS_DEBUG
					SSDFS_DBG("logical_blk %d, folio_index %d, "
						  "folio %p\n",
						  i, j, folio);

					BUG_ON(!folio);
					BUG_ON(folio_test_locked(folio));
					BUG_ON(folio_test_writeback(folio));
#endif /* CONFIG_SSDFS_DEBUG */

					ssdfs_folio_lock(folio);
					ssdfs_folio_start_writeback(fsi,
							req->place.start.seg_id,
							logical_offset,
							folio);
					logical_offset += folio_size(folio);
				}
			}
		}
	} while (need_repeat);

	for (i = 0; i < req->result.content.count; i++) {
		block = &req->result.content.blocks[i];
		blk_state = &block->new_state;

		for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
			folio = blk_state->batch.folios[j];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_request_writeback_folios_dec(req);
			blk_state->batch.folios[j] = NULL;
		}

		folio_batch_reinit(&blk_state->batch);
	}

	req->result.content.count = 0;

	ssdfs_put_request(move_req);
	ssdfs_request_free(move_req, pebi->pebc->parent_si);
	move_req = NULL;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */

	extent.seg_id = cpu_to_le64(req->place.start.seg_id);
	extent.logical_blk = cpu_to_le32(req->place.start.blk_index);
	extent.len = cpu_to_le32(req->place.len);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("invalidate the extent: "
		  "(seg_id %llu, blk %u, len %u)\n",
		  le64_to_cpu(extent.seg_id),
		  le32_to_cpu(extent.logical_blk),
		  le32_to_cpu(extent.len));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_invalidate_moved_extent(pebi, &extent);
	if (unlikely(err)) {
		SSDFS_ERR("fail to invalidate the extent: "
			  "(seg_id %llu, blk %u, "
			  "len %u), err %d\n",
			  le64_to_cpu(extent.seg_id),
			  le32_to_cpu(extent.logical_blk),
			  le32_to_cpu(extent.len),
			  err);
		goto finish_peb_move_extent;
	}

	commit_req = ssdfs_request_alloc();
	if (IS_ERR_OR_NULL(commit_req)) {
		err = (commit_req == NULL ? -ENOMEM : PTR_ERR(commit_req));
		SSDFS_ERR("fail to allocate request: "
			  "err %d\n", err);
		goto finish_peb_move_extent;
	}

	ssdfs_request_init(commit_req, fsi->pagesize);
	ssdfs_get_request(commit_req);

	err = ssdfs_segment_commit_log_async2(pebi->pebc->parent_si,
						SSDFS_REQ_ASYNC,
						pebi->pebc->peb_index,
						commit_req);
	if (unlikely(err)) {
		SSDFS_ERR("commit log request failed: "
			  "err %d\n", err);
		ssdfs_put_request(commit_req);
		ssdfs_request_free(commit_req, pebi->pebc->parent_si);
		goto finish_peb_move_extent;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
	FORGET_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;

free_peb_moving_request:
	if (move_req) {
		ssdfs_put_request(move_req);
		ssdfs_request_free(move_req, pebi->pebc->parent_si);
	}

finish_peb_move_extent:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_peb_update_block() - update data block
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to update data block in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - try again to update data block.
 * %-ENOENT     - need migrate base state before storing diff.
 * %-EEXIST     - block has been updated by log is full.
 */
static
int ssdfs_peb_update_block(struct ssdfs_peb_info *pebi,
			   struct ssdfs_segment_request *req)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);

	SSDFS_DBG("ino %llu, seg %llu, peb %llu, logical_offset %llu, "
		  "processed_blks %d, logical_block %u, data_bytes %u, "
		  "cno %llu, parent_snapshot %llu, cmd %#x, type %#x\n",
		  req->extent.ino, req->place.start.seg_id, pebi->peb_id,
		  req->extent.logical_offset, req->result.processed_blks,
		  req->place.start.blk_index,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->private.cmd, req->private.type);

	REMEMBER_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (atomic_read(&pebi->pebc->migration_phase)) {
	case SSDFS_SHARED_ZONE_RECEIVES_DATA:
		err = ssdfs_zone_move_extent(pebi, req);
		break;

	default:
		if (does_peb_require_move_data_out(pebi, req)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("PEB requires of moving data out: "
				  "ino %llu, seg %llu, peb %llu\n",
				  req->extent.ino, req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_peb_move_extent(pebi, req);
		} else
			err = __ssdfs_peb_update_block(pebi, req);
		break;
	}

#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * __ssdfs_peb_update_extent() - update extent of blocks
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to update extent of blocks in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - try again to update data extent.
 * %-EEXIST     - block has been updated by log is full.
 */
static
int __ssdfs_peb_update_extent(struct ssdfs_peb_info *pebi,
			      struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	u32 blk;
	u32 rest_bytes;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);

	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, req->extent.ino, req->extent.logical_offset,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->place.start.seg_id, req->place.start.blk_index,
		  req->private.cmd, req->private.type,
		  req->result.processed_blks);

	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);
	switch (req->private.class) {
	case SSDFS_PEB_UPDATE_REQ:
	case SSDFS_PEB_PRE_ALLOC_UPDATE_REQ:
	case SSDFS_PEB_DIFF_ON_WRITE_REQ:
	case SSDFS_PEB_COLLECT_GARBAGE_REQ:
		/* expected case */
		break;
	default:
		BUG();
		break;
	}
	BUG_ON(req->private.type >= SSDFS_REQ_TYPE_MAX);
	if (atomic_read(&req->private.refs_count) == 0) {
		SSDFS_ERR("seg %llu, peb %llu, ino %llu, "
			  "cmd %#x, type %#x\n",
			  req->place.start.seg_id,
			  pebi->peb_id, req->extent.ino,
			  req->private.cmd, req->private.type);
		BUG();
	}

	REMEMBER_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	rest_bytes = ssdfs_request_rest_bytes(pebi, req);

	while (rest_bytes > 0) {
		blk = req->place.start.blk_index +
				req->result.processed_blks;

		err = __ssdfs_peb_update_block(pebi, req);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to update block: "
				  "seg %llu, logical_block %u, "
				  "peb %llu, processed_blks %d\n",
				  req->place.start.seg_id, blk,
				  pebi->peb_id,
				  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_update_extent;
		} else if (err == -EEXIST) {
			if (ssdfs_request_rest_bytes(pebi, req) > 0) {
				err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("try again to update extent: "
					  "seg %llu, peb %llu\n",
					  req->place.start.seg_id,
					  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("log is full: "
					  "seg %llu, logical_block %u, peb %llu\n",
					  req->place.start.seg_id,
					  req->place.start.blk_index,
					  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			}

			goto finish_update_extent;
		} else if (err == -ENOENT) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("need to migrate base state for diff: "
				  "seg %llu, logical_block %u, "
				  "peb %llu\n",
				  req->place.start.seg_id, blk,
				  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_update_extent;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to update block: "
				  "seg %llu, logical_block %u, "
				  "peb %llu, err %d\n",
				  req->place.start.seg_id, blk,
				  pebi->peb_id, err);
			goto finish_update_extent;
		}

		rest_bytes = ssdfs_request_rest_bytes(pebi, req);
	};

finish_update_extent:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_peb_update_extent() - update extent of blocks
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to update extent of blocks in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - try again to update data extent.
 * %-EEXIST     - block has been updated by log is full.
 */
static
int ssdfs_peb_update_extent(struct ssdfs_peb_info *pebi,
			    struct ssdfs_segment_request *req)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);

	SSDFS_DBG("peb %llu, ino %llu, logical_offset %llu, "
		  "data_bytes %u, cno %llu, parent_snapshot %llu, "
		  "seg %llu, logical_block %u, cmd %#x, type %#x, "
		  "processed_blks %d\n",
		  pebi->peb_id, req->extent.ino, req->extent.logical_offset,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->place.start.seg_id, req->place.start.blk_index,
		  req->private.cmd, req->private.type,
		  req->result.processed_blks);

	REMEMBER_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (atomic_read(&pebi->pebc->migration_phase)) {
	case SSDFS_SHARED_ZONE_RECEIVES_DATA:
		err = ssdfs_zone_move_extent(pebi, req);
		break;

	default:
		if (does_peb_require_move_data_out(pebi, req)) {
			if (req->result.processed_blks > 0) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("Continue to update: "
					  "ino %llu, seg %llu, "
					  "peb %llu, processed_blks %d\n",
					  req->extent.ino,
					  req->place.start.seg_id,
					  pebi->peb_id,
					  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

				err = __ssdfs_peb_update_extent(pebi, req);
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("PEB requires of moving data out: "
					  "ino %llu, seg %llu, peb %llu\n",
					  req->extent.ino,
					  req->place.start.seg_id,
					  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

				err = ssdfs_peb_move_extent(pebi, req);
			}
		} else {
			err = __ssdfs_peb_update_extent(pebi, req);
		}
		break;
	}

#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_peb_migrate_pre_allocated_block() - migrate pre-allocated block
 * @pebi: pointer on PEB object
 * @req: I/O request
 *
 * This function tries to update data block in PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_migrate_pre_allocated_block(struct ssdfs_peb_info *pebi,
					  struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_info *si;
	struct ssdfs_blk2off_table *table;
	struct ssdfs_segment_blk_bmap *seg_blkbmap;
	struct ssdfs_phys_offset_descriptor *blk_desc_off;
	struct ssdfs_peb_phys_offset desc_off = {0};
	u16 peb_index;
	u16 logical_block;
	int processed_blks;
	u64 logical_offset;
	struct ssdfs_block_bmap_range range;
	int range_state;
	int migration_state = SSDFS_LBLOCK_UNKNOWN_STATE;
	struct ssdfs_offset_position pos = {0};
	u32 len;
	u8 id;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !req);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(req->place.start.seg_id != pebi->pebc->parent_si->seg_id);

	switch (req->private.class) {
	case SSDFS_PEB_COLLECT_GARBAGE_REQ:
		/* expected state */
		break;
	default:
		SSDFS_ERR("unexpected request: "
			  "req->private.class %#x\n",
			  req->private.class);
		BUG();
	};

	switch (req->private.cmd) {
	case SSDFS_MIGRATE_PRE_ALLOC_PAGE:
		/* expected state */
		break;

	default:
		SSDFS_ERR("unexpected request: "
			  "req->private.cmd %#x\n",
			  req->private.cmd);
		BUG();
	};

	BUG_ON(req->private.type >= SSDFS_REQ_TYPE_MAX);
	if (atomic_read(&req->private.refs_count) == 0) {
		SSDFS_ERR("seg %llu, peb %llu, ino %llu, "
			  "cmd %#x, type %#x\n",
			  req->place.start.seg_id,
			  pebi->peb_id, req->extent.ino,
			  req->private.cmd, req->private.type);
		BUG();
	}
	BUG_ON(req->extent.data_bytes > pebi->pebc->parent_si->fsi->pagesize);
	BUG_ON(req->result.processed_blks > 0);

	SSDFS_DBG("ino %llu, seg %llu, peb %llu, logical_offset %llu, "
		  "processed_blks %d, logical_block %u, data_bytes %u, "
		  "cno %llu, parent_snapshot %llu, cmd %#x, type %#x\n",
		  req->extent.ino, req->place.start.seg_id, pebi->peb_id,
		  req->extent.logical_offset, req->result.processed_blks,
		  req->place.start.blk_index,
		  req->extent.data_bytes, req->extent.cno,
		  req->extent.parent_snapshot,
		  req->private.cmd, req->private.type);

	REMEMBER_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	si = pebi->pebc->parent_si;
	table = pebi->pebc->parent_si->blk2off_table;
	seg_blkbmap = &pebi->pebc->parent_si->blk_bmap;
	processed_blks = req->result.processed_blks;
	logical_block = req->place.start.blk_index + processed_blks;
	logical_offset = req->extent.logical_offset +
				((u64)processed_blks * fsi->pagesize);
	logical_offset /= fsi->pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, logical_block %u, "
		  "logical_offset %llu, "
		  "processed_blks %d\n",
		  req->place.start.seg_id, pebi->peb_id,
		  logical_block, logical_offset,
		  processed_blks);

	if (req->extent.logical_offset >= U64_MAX) {
		SSDFS_ERR("seg %llu, peb %llu, logical_block %u, "
			  "logical_offset %llu, "
			  "processed_blks %d\n",
			  req->place.start.seg_id, pebi->peb_id,
			  logical_block, logical_offset,
			  processed_blks);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	len = req->extent.data_bytes;
	len -= req->result.processed_blks * si->fsi->pagesize;
	len >>= fsi->log_pagesize;

	blk_desc_off = ssdfs_blk2off_table_convert(table,
						   logical_block,
						   &peb_index,
						   &migration_state,
						   &pos);
	if (IS_ERR_OR_NULL(blk_desc_off)) {
		err = (blk_desc_off == NULL ? -ERANGE : PTR_ERR(blk_desc_off));
		SSDFS_ERR("fail to convert: "
			  "logical_blk %u, err %d\n",
			  logical_block, err);
		goto finish_migrate_pre_allocated_block;
	}

	if (migration_state == SSDFS_LBLOCK_UNDER_COMMIT) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("try again to add block: "
			  "seg %llu, logical_block %u, peb %llu\n",
			  req->place.start.seg_id, logical_block,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		err = -EAGAIN;
		goto finish_migrate_pre_allocated_block;
	}

	range.start = le16_to_cpu(blk_desc_off->page_desc.peb_page);
	range.len = len;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("logical_blk %u, peb_page %u\n",
		  logical_block, range.start);
	SSDFS_DBG("range (start %u, len %u)\n",
		  range.start, range.len);
#endif /* CONFIG_SSDFS_DEBUG */

	range_state = SSDFS_BLK_PRE_ALLOCATED;

	err = ssdfs_segment_blk_bmap_update_range(seg_blkbmap, pebi,
				blk_desc_off->blk_state.peb_migration_id,
				range_state, &range);
	if (unlikely(err)) {
		SSDFS_ERR("fail to update range: "
			  "seg %llu, peb %llu, "
			  "range (start %u, len %u), err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, range.start, range.len,
			  err);
		goto finish_migrate_pre_allocated_block;
	}

	id = ssdfs_get_peb_migration_id_checked(pebi);
	if (unlikely(id < 0)) {
		SSDFS_ERR("invalid peb_migration_id: "
			  "seg %llu, peb_id %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, id);
		err = id;
		goto finish_migrate_pre_allocated_block;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(id > U8_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	desc_off.state = SSDFS_PHYS_OFFSET_REGULAR_OFFSET;
	desc_off.peb_index = pebi->peb_index;
	desc_off.peb_migration_id = id;
	desc_off.peb_page = (u16)range.start;
	desc_off.log_area = SSDFS_LOG_AREA_MAX;
	desc_off.byte_offset = U32_MAX;

	err = ssdfs_peb_store_block_descriptor_offset(pebi,
						(u32)logical_offset,
						logical_block,
						NULL,
						&desc_off);
	if (unlikely(err)) {
		SSDFS_ERR("fail to store block descriptor offset: "
			  "logical_block %u, logical_offset %llu, "
			  "err %d\n",
			  logical_block, logical_offset, err);
		goto finish_migrate_pre_allocated_block;
	}

	req->result.processed_blks += range.len;

finish_migrate_pre_allocated_block:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_process_update_request() - process update request
 * @pebi: pointer on PEB object
 * @req: request
 *
 * This function detects command of request and
 * to call a proper function for request processing.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EAGAIN     - unable to update block.
 * %-EEXIST     - block has been updated by log is full.
 */
static
int ssdfs_process_update_request(struct ssdfs_peb_info *pebi,
				 struct ssdfs_segment_request *req)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_info *si;
	u32 page_size;
	u32 rest_bytes;
	u32 free_data_blocks;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !req);

	SSDFS_DBG("req %p, cmd %#x, type %#x\n",
		  req, req->private.cmd, req->private.type);

	REMEMBER_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	si = pebi->pebc->parent_si;

	if (req->private.cmd <= SSDFS_CREATE_CMD_MAX ||
	    req->private.cmd >= SSDFS_COLLECT_GARBAGE_CMD_MAX) {
		err = -EINVAL;
		SSDFS_ERR("unknown update command %d, seg %llu, peb %llu\n",
			  req->private.cmd, si->seg_id, pebi->peb_id);
		req->result.err = -EINVAL;
		atomic_set(&req->result.state, SSDFS_REQ_FAILED);
		goto finish_process_update_request;
	}

	switch (req->private.cmd) {
	case SSDFS_UPDATE_BLOCK:
	case SSDFS_UPDATE_PRE_ALLOC_BLOCK:
	case SSDFS_UPDATE_EXTENT:
	case SSDFS_UPDATE_PRE_ALLOC_EXTENT:
		page_size = fsi->pagesize;
		rest_bytes = ssdfs_request_rest_bytes(pebi, req);
		free_data_blocks = fsi->pages_per_peb -
					pebi->current_log.start_block;

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(rest_bytes == 0);
#endif /* CONFIG_SSDFS_DEBUG */

		if (free_data_blocks <
				((rest_bytes + page_size - 1) / page_size)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("try partially update block/extent: "
				  "seg %llu, peb %llu, free_data_blocks %u, "
				  "rest_bytes %u, page_size %u\n",
				  req->place.start.seg_id, pebi->peb_id,
				  free_data_blocks, rest_bytes,
				  page_size);
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	default:
		/* continue logic */
		break;
	}

	atomic_set(&req->result.state, SSDFS_REQ_STARTED);

	switch (req->private.cmd) {
	case SSDFS_UPDATE_BLOCK:
	case SSDFS_UPDATE_PRE_ALLOC_BLOCK:
		err = ssdfs_peb_update_block(pebi, req);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to update block: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (err == -EEXIST) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to update block: "
				"seg %llu, peb %llu, err %d\n",
				si->seg_id,
				pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	case SSDFS_UPDATE_EXTENT:
	case SSDFS_UPDATE_PRE_ALLOC_EXTENT:
		err = ssdfs_peb_update_extent(pebi, req);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to update block: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (err == -EEXIST) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("log is full: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to update extent: "
				"seg %llu, peb %llu, err %d\n",
				si->seg_id, pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	case SSDFS_BTREE_NODE_DIFF:
		err = ssdfs_peb_update_extent(pebi, req);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to update extent: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (err == -ENOENT) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("need to migrate base state for diff: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id,
				  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to update extent: "
				"seg %llu, peb %llu, err %d\n",
				si->seg_id, pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	case SSDFS_USER_DATA_DIFF:
		err = ssdfs_peb_update_block(pebi, req);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to update block: "
				  "seg %llu, peb %llu\n",
				  req->place.start.seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to update block: "
				"seg %llu, peb %llu, err %d\n",
				si->seg_id, pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	case SSDFS_COMMIT_LOG_NOW:
	case SSDFS_START_MIGRATION_NOW:
	case SSDFS_INVALIDATE_EXTENT:
	case SSDFS_SYNC_FS:
	case SSDFS_FSYNC:
		/* simply continue logic */
		break;

	case SSDFS_MIGRATE_RANGE:
		err = ssdfs_peb_update_extent(pebi, req);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to migrate extent: "
				  "seg %llu, peb %llu\n",
				  pebi->pebc->parent_si->seg_id,
				  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to migrate extent: "
				"seg %llu, peb %llu, "
				"activity_type %#x, err %d\n",
				si->seg_id, pebi->peb_id,
				atomic_read(&si->activity_type),
				err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}

		/* the request will not be returned into the queue */
		ssdfs_peb_forget_migration_request(pebi->pebc);
		break;

	case SSDFS_MIGRATE_PRE_ALLOC_PAGE:
		err = ssdfs_peb_migrate_pre_allocated_block(pebi, req);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to migrate pre-alloc page: "
				  "seg %llu, peb %llu\n",
				  si->seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to migrate pre-alloc page: "
				"seg %llu, peb %llu, err %d\n",
				si->seg_id, pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}

		/* the request will not be returned into the queue */
		ssdfs_peb_forget_migration_request(pebi->pebc);
		break;

	case SSDFS_MIGRATE_FRAGMENT:
		err = ssdfs_peb_update_block(pebi, req);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to migrate fragment: "
				  "seg %llu, peb %llu\n",
				  si->seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_process_update_request;
		} else if (unlikely(err)) {
			ssdfs_fs_error(pebi->pebc->parent_si->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to migrate fragment: "
				"seg %llu, peb %llu, err %d\n",
				si->seg_id, pebi->peb_id, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}

		/* the request will not be returned into the queue */
		ssdfs_peb_forget_migration_request(pebi->pebc);
		break;

	default:
		BUG();
	}

	if (unlikely(err)) {
		/* request failed */
		atomic_set(&req->result.state, SSDFS_REQ_FAILED);
	} else if (is_ssdfs_peb_containing_user_data(pebi->pebc)) {
		struct ssdfs_peb_container *pebc = pebi->pebc;
		int processed_blks = req->result.processed_blks;
		u32 pending = 0;
		u32 mem_pages;

		switch (req->private.cmd) {
		case SSDFS_UPDATE_BLOCK:
		case SSDFS_UPDATE_PRE_ALLOC_BLOCK:
		case SSDFS_UPDATE_EXTENT:
		case SSDFS_UPDATE_PRE_ALLOC_EXTENT:
		case SSDFS_BTREE_NODE_DIFF:
		case SSDFS_USER_DATA_DIFF:
		case SSDFS_MIGRATE_RANGE:
		case SSDFS_MIGRATE_PRE_ALLOC_PAGE:
		case SSDFS_MIGRATE_FRAGMENT:
			mem_pages = SSDFS_MEM_PAGES_PER_LOGICAL_BLOCK(fsi);
			mem_pages *= processed_blks;

			spin_lock(&pebc->pending_lock);
			pending = pebc->pending_updated_user_data_pages;
			if (pending >= processed_blks) {
				pebc->pending_updated_user_data_pages -=
								mem_pages;
				pending = pebc->pending_updated_user_data_pages;
			} else {
				/* wrong accounting */
				err = -ERANGE;
			}
			spin_unlock(&pebc->pending_lock);
			break;

		default:
			/* do nothing */
			break;
		}

		if (unlikely(err)) {
			SSDFS_ERR("pending %u < processed_blks %d\n",
				  pending, processed_blks);
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("seg_id %llu, peb_index %u, pending %u\n",
				  si->seg_id, pebi->pebc->peb_index,
				  pending);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

finish_process_update_request:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished: err %d\n", err);
	FORGET_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_peb_has_dirty_folios() - check that PEB has dirty folios
 * @pebi: pointer on PEB object
 */
bool ssdfs_peb_has_dirty_folios(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_folio_array *area_folios;
	bool is_peb_dirty = false;
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < SSDFS_LOG_AREA_MAX; i++) {
		area_folios = &pebi->current_log.area[i].array;

		if (atomic_read(&area_folios->state) ==
						SSDFS_FOLIO_ARRAY_DIRTY) {
			is_peb_dirty = true;
			break;
		}
	}

	return is_peb_dirty;
}

/*
 * is_full_log_ready() - check that full log is ready
 * @pebi: pointer on PEB object
 */
static inline
bool is_full_log_ready(struct ssdfs_peb_info *pebi)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, free_data_blocks %u\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  pebi->current_log.free_data_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	return pebi->current_log.free_data_blocks == 0;
}

/*
 * should_partial_log_being_commited() - check that it's time to commit
 * @pebi: pointer on PEB object
 */
static inline
bool should_partial_log_being_commited(struct ssdfs_peb_info *pebi)
{
	u16 free_data_blocks;
	u16 min_partial_log_blocks;
	int log_strategy;
	bool time_to_commit = false;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	free_data_blocks = pebi->current_log.free_data_blocks;
	min_partial_log_blocks = ssdfs_peb_estimate_min_partial_log_pages(pebi);

	log_strategy = is_log_partial(pebi);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, log_strategy %#x, "
		  "free_data_blocks %u, min_partial_log_blocks %u\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id, log_strategy,
		  free_data_blocks, min_partial_log_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (log_strategy) {
	case SSDFS_START_FULL_LOG:
	case SSDFS_START_PARTIAL_LOG:
		if (free_data_blocks <= min_partial_log_blocks) {
			time_to_commit = true;
		} else {
			time_to_commit = false;
		}
		break;

	case SSDFS_CONTINUE_PARTIAL_LOG:
	case SSDFS_FINISH_PARTIAL_LOG:
	case SSDFS_FINISH_FULL_LOG:
		/* do nothing */
		time_to_commit = false;
		break;

	default:
		SSDFS_CRIT("unexpected log strategy %#x\n",
			   log_strategy);
		time_to_commit = false;
		break;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("time_to_commit %#x\n", time_to_commit);
#endif /* CONFIG_SSDFS_DEBUG */

	return time_to_commit;
}

/*
 * ssdfs_reserve_segment_header() - reserve space for segment header
 * @pebi: pointer on PEB object
 * @log_offset: current log offset [in|out]
 *
 * This function reserves space for segment header in PEB's cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ENOMEM     - fail to allocate folio.
 */
static
int ssdfs_reserve_segment_header(struct ssdfs_peb_info *pebi,
				 struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct folio *folio;
	pgoff_t folio_index;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!log_offset);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));

	if (log_offset->cur_block != pebi->current_log.start_block) {
		SSDFS_ERR("cur_block %lu != start_block %u\n",
			  log_offset->cur_block,
			  pebi->current_log.start_block);
		return -EINVAL;
	}

	if (SSDFS_LOCAL_LOG_OFFSET(log_offset) != 0) {
		SSDFS_ERR("write_offset %u != 0\n",
			  SSDFS_LOCAL_LOG_OFFSET(log_offset));
		return -EINVAL;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	folio_index = log_offset->cur_block << fsi->log_pagesize;
	folio_index /= pebi->cache.folio_size;

	folio = ssdfs_folio_array_grab_folio(&pebi->cache, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		SSDFS_ERR("fail to grab cache folio: index %lu\n",
			  folio_index);
		return -ENOMEM;
	}

	/* prepare header space */
	__ssdfs_memset_folio(folio, 0, folio_size(folio),
			     0xFF, folio_size(folio));

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	err = SSDFS_SHIFT_LOG_OFFSET(log_offset,
			offsetof(struct ssdfs_segment_header, payload));
	if (unlikely(err)) {
		SSDFS_ERR("fail to shift log offset: "
			  "err %d\n", err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_reserve_partial_log_header() - reserve space for partial log's header
 * @pebi: pointer on PEB object
 * @log_offset: current log offset [in|out]
 *
 * This function reserves space for partial log's header in PEB's cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ENOMEM     - fail to allocate folio.
 */
static
int ssdfs_reserve_partial_log_header(struct ssdfs_peb_info *pebi,
				     struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct folio *folio;
	pgoff_t folio_index;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!log_offset);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));

	if (log_offset->cur_block != pebi->current_log.start_block) {
		SSDFS_ERR("cur_block %lu != start_block %u\n",
			  log_offset->cur_block,
			  pebi->current_log.start_block);
		return -EINVAL;
	}

	if (SSDFS_LOCAL_LOG_OFFSET(log_offset) != 0) {
		SSDFS_ERR("write_offset %u != 0\n",
			  SSDFS_LOCAL_LOG_OFFSET(log_offset));
		return -EINVAL;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	folio_index = log_offset->cur_block << fsi->log_pagesize;
	folio_index /= pebi->cache.folio_size;

	folio = ssdfs_folio_array_grab_folio(&pebi->cache, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		SSDFS_ERR("fail to grab cache folio: index %lu\n",
			  folio_index);
		return -ENOMEM;
	}

	/* prepare header space */
	__ssdfs_memset_folio(folio, 0, folio_size(folio),
			     0xFF, folio_size(folio));

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	err = SSDFS_SHIFT_LOG_OFFSET(log_offset,
			offsetof(struct ssdfs_partial_log_header, payload));
	if (unlikely(err)) {
		SSDFS_ERR("fail to shift log offset: "
			  "err %d\n", err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_peb_store_batch() - store batch into log
 * @desc: descriptor of batch environment
 *
 * This function tries to store batch into log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_batch(struct ssdfs_batch_descriptor *desc)
{
	struct ssdfs_fs_info *fsi;
	struct folio *src_folio;
	struct folio *dst_folio;
	unsigned char *kaddr;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!desc);
	BUG_ON(!desc->pebi || !desc->pebi->pebc->parent_si);
	BUG_ON(!desc->pebi->pebc->parent_si->fsi);
	BUG_ON(!desc->batch || !desc->desc_array);
	BUG_ON(!desc->log_offset);

	switch (desc->compression_type) {
	case SSDFS_FRAGMENT_UNCOMPR_BLOB:
	case SSDFS_FRAGMENT_ZLIB_BLOB:
	case SSDFS_FRAGMENT_LZO_BLOB:
	case SSDFS_FRAGMENT_LZ4_BLOB:
	case SSDFS_FRAGMENT_ZSTD_BLOB:
		/* valid type */
		break;

	default:
		SSDFS_WARN("invalid compression %#x\n",
			   desc->compression_type);
		return -EINVAL;
	}

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u\n",
		  desc->pebi->pebc->parent_si->seg_id,
		  desc->pebi->peb_id,
		  desc->pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = desc->pebi->pebc->parent_si->fsi;
	desc->compr_size = 0;
	desc->uncompr_size = 0;
	desc->fragments_count = 0;

	for (i = 0; i < ssdfs_folio_vector_count(desc->batch); i++) {
		struct ssdfs_fragment_source from;
		struct ssdfs_fragment_destination to;
		size_t iter_bytes;
		pgoff_t folio_index;
		size_t dst_offset_into_folio;
		size_t dst_free_space;
		u32 processed_bytes = 0;
		int src_page_index = 0;
		u32 sequence_id;

		BUG_ON(i >= desc->array_capacity);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio_index %d, desc->uncompr_size %u, "
			  "desc->bytes_count %zu, processed_bytes %u, "
			  "src_page_index %d\n",
			  i, desc->uncompr_size,
			  desc->bytes_count,
			  processed_bytes,
			  src_page_index);
#endif /* CONFIG_SSDFS_DEBUG */

		if (desc->uncompr_size > desc->bytes_count) {
			SSDFS_WARN("uncompr_size %u > bytes_count %zu\n",
				   desc->uncompr_size,
				   desc->bytes_count);
			break;
		} else if (desc->uncompr_size == desc->bytes_count)
			break;

		src_folio = ssdfs_folio_vector_get(desc->batch, i);

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!src_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		do {
			iter_bytes = min_t(size_t, PAGE_SIZE,
					   desc->bytes_count -
						desc->uncompr_size);

try_get_next_folio:
			folio_index =
				desc->log_offset->cur_block <<
						fsi->log_pagesize;
			folio_index += desc->log_offset->offset_into_block;
			folio_index /= desc->pebi->cache.folio_size;

			dst_folio =
				ssdfs_folio_array_grab_folio(&desc->pebi->cache,
							     folio_index);
			if (IS_ERR_OR_NULL(dst_folio)) {
				SSDFS_ERR("fail to grab cache folio: "
					  "index %lu\n",
					  folio_index);
				return -ENOMEM;
			}

			dst_offset_into_folio =
				desc->log_offset->offset_into_block %
					folio_size(dst_folio);
			dst_free_space = folio_size(dst_folio) -
						dst_offset_into_folio;

			kaddr = kmap_local_folio(dst_folio,
						 dst_offset_into_folio);

			sequence_id = desc->start_sequence_id +
							i + src_page_index;

			from.page = folio_page(src_folio, src_page_index);
			from.start_offset = 0;
			from.data_bytes = iter_bytes;
			from.sequence_id = sequence_id;
			from.fragment_type = desc->compression_type;
			from.fragment_flags = SSDFS_FRAGMENT_HAS_CSUM;

			to.area_offset = desc->area_offset;
			to.write_offset =
				SSDFS_LOCAL_LOG_OFFSET(desc->log_offset);
			to.store = kaddr;
			to.free_space = dst_free_space;
			to.compr_size = 0;
			to.desc = &desc->desc_array[i];

			err = ssdfs_peb_store_fragment(&from, &to);
			kunmap_local(kaddr);

			if (!err) {
				flush_dcache_folio(dst_folio);
				folio_mark_uptodate(dst_folio);

				err =
				    ssdfs_folio_array_set_folio_dirty(&desc->pebi->cache,
									folio_index);
				if (unlikely(err)) {
					SSDFS_ERR("fail to set folio %lu dirty: "
						  "err %d\n",
						  folio_index, err);
				}
			}

			ssdfs_folio_unlock(dst_folio);
			ssdfs_folio_put(dst_folio);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  dst_folio, folio_ref_count(dst_folio));
#endif /* CONFIG_SSDFS_DEBUG */

			if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("try to get next folio: "
					  "write_offset %u, "
					  "dst_free_space %zu\n",
					SSDFS_LOCAL_LOG_OFFSET(desc->log_offset),
					dst_free_space);
#endif /* CONFIG_SSDFS_DEBUG */

				err = SSDFS_SHIFT_LOG_OFFSET(desc->log_offset,
							     dst_free_space);
				if (unlikely(err)) {
					SSDFS_ERR("fail to shift log offset: "
						  "err %d\n", err);
					return err;
				}

				goto try_get_next_folio;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to store fragment: "
					  "sequence_id %u, write_offset %u, "
					  "err %d\n",
					sequence_id,
					SSDFS_LOCAL_LOG_OFFSET(desc->log_offset),
					err);
				return err;
			}

			err = SSDFS_SHIFT_LOG_OFFSET(desc->log_offset,
						     to.compr_size);
			if (unlikely(err)) {
				SSDFS_ERR("fail to shift log offset: "
					  "err %d\n", err);
				return err;
			}

			desc->uncompr_size += iter_bytes;
			desc->compr_size += to.compr_size;
			desc->fragments_count++;

			processed_bytes += PAGE_SIZE;
			src_page_index++;
		} while (processed_bytes < folio_size(src_folio));
	}

	return 0;
}

/*
 * ssdfs_peb_store_blk_bmap_fragment() - store fragment of block bitmap
 * @desc: descriptor of block bitmap fragment environment
 * @bmap_hdr_offset: offset of header from log's beginning
 *
 * This function tries to store block bitmap fragment
 * into PEB's log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_blk_bmap_fragment(struct ssdfs_bmap_descriptor *desc,
				      u32 bmap_hdr_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_block_bitmap_fragment *frag_hdr = NULL;
	struct ssdfs_fragment_desc *frag_desc_array = NULL;
	struct folio *folio;
	struct ssdfs_batch_descriptor batch_desc;
	size_t frag_hdr_size = sizeof(struct ssdfs_block_bitmap_fragment);
	size_t frag_desc_size = sizeof(struct ssdfs_fragment_desc);
	size_t allocation_size = 0;
	u32 folios_count;
	u32 frag_hdr_off;
	u32 folio_index;
	u32 offset_inside_folio;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!desc);
	BUG_ON(!desc->pebi || !desc->log_offset);
	BUG_ON(ssdfs_folio_vector_count(desc->snapshot) == 0);

	switch (desc->compression_type) {
	case SSDFS_BLK_BMAP_NOCOMPR_TYPE:
	case SSDFS_BLK_BMAP_ZLIB_COMPR_TYPE:
	case SSDFS_BLK_BMAP_LZO_COMPR_TYPE:
	case SSDFS_BLK_BMAP_LZ4_COMPR_TYPE:
	case SSDFS_BLK_BMAP_ZSTD_COMPR_TYPE:
		/* valid type */
		break;

	default:
		SSDFS_WARN("invalid compression %#x\n",
			   desc->compression_type);
		return -EINVAL;
	}

	SSDFS_DBG("peb_id %llu, peb_index %u, "
		  "cur_block %lu, write_offset %u, "
		  "desc->compression_type %#x\n",
		  desc->pebi->peb_id,
		  desc->pebi->peb_index,
		  desc->log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(desc->log_offset),
		  desc->compression_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = desc->pebi->pebc->parent_si->fsi;

	folios_count = ssdfs_folio_vector_count(desc->snapshot);

	if (folios_count == 0) {
		SSDFS_ERR("folio vector is empty in snapshot\n");
		return -EINVAL;
	}

	folio = ssdfs_folio_vector_get(desc->snapshot, 0);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	folios_count = min_t(u32, folios_count,
				(desc->bytes_count + folio_size(folio) - 1) /
					folio_size(folio));
	if (folios_count == 0)
		folios_count = 1;

	if (folios_count != ssdfs_folio_vector_count(desc->snapshot)) {
		SSDFS_WARN("invalid count of folios: "
			   "bytes_count %zu, folios_count %u\n",
			   desc->bytes_count,
			   ssdfs_folio_vector_count(desc->snapshot));
#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */
	}

	allocation_size = frag_hdr_size;
	allocation_size += folios_count * frag_desc_size;

	frag_hdr = ssdfs_flush_kzalloc(allocation_size, GFP_KERNEL);
	if (!frag_hdr) {
		SSDFS_ERR("unable to allocate block bmap header\n");
		return -ENOMEM;
	}

	frag_hdr_off = SSDFS_LOCAL_LOG_OFFSET(desc->log_offset);

	err = SSDFS_SHIFT_LOG_OFFSET(desc->log_offset, allocation_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to shift log offset: "
			  "err %d\n", err);
		return err;
	}

	frag_desc_array = (struct ssdfs_fragment_desc *)((u8 *)frag_hdr +
							  frag_hdr_size);

	switch (desc->compression_type) {
	case SSDFS_BLK_BMAP_NOCOMPR_TYPE:
		batch_desc.compression_type = SSDFS_FRAGMENT_UNCOMPR_BLOB;
		break;

	case SSDFS_BLK_BMAP_ZLIB_COMPR_TYPE:
		batch_desc.compression_type = SSDFS_FRAGMENT_ZLIB_BLOB;
		break;

	case SSDFS_BLK_BMAP_LZO_COMPR_TYPE:
		batch_desc.compression_type = SSDFS_FRAGMENT_LZO_BLOB;
		break;

	case SSDFS_BLK_BMAP_LZ4_COMPR_TYPE:
		batch_desc.compression_type = SSDFS_FRAGMENT_LZ4_BLOB;
		break;

	case SSDFS_BLK_BMAP_ZSTD_COMPR_TYPE:
		batch_desc.compression_type = SSDFS_FRAGMENT_ZSTD_BLOB;
		break;

	default:
		SSDFS_WARN("invalid compression %#x\n",
			   desc->compression_type);
		return -EINVAL;
	}

	batch_desc.pebi = desc->pebi;
	batch_desc.start_sequence_id = 0;
	batch_desc.area_offset = bmap_hdr_offset;
	batch_desc.batch = desc->snapshot;
	batch_desc.bytes_count = desc->bytes_count;
	batch_desc.desc_array = frag_desc_array;
	batch_desc.array_capacity = SSDFS_BLK_BMAP_FRAGMENTS_CHAIN_MAX;
	batch_desc.log_offset = desc->log_offset;

	err = ssdfs_peb_store_batch(&batch_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to store block bitmap in the log: "
			  "seg %llu, peb %llu, write_offset %u, "
			  "err %d\n",
			  desc->pebi->pebc->parent_si->seg_id,
			  desc->pebi->peb_id,
			  SSDFS_LOCAL_LOG_OFFSET(desc->log_offset),
			  err);
		goto fail_store_bmap_fragment;
	}

	frag_hdr->peb_index = cpu_to_le16(desc->peb_index);
	frag_hdr->sequence_id = *(desc->frag_id);
	*(desc->frag_id) += 1;
	frag_hdr->flags = desc->flags;
	frag_hdr->type = desc->type;

	if (desc->last_free_blk > desc->items_capacity) {
		SSDFS_ERR("last_free_page %u > desc->items_capacity %zu\n",
			  desc->last_free_blk, desc->items_capacity);
		err = -ERANGE;
		goto fail_store_bmap_fragment;
	}

	frag_hdr->last_free_blk = cpu_to_le32(desc->last_free_blk);
	frag_hdr->metadata_blks = cpu_to_le32(desc->metadata_blks);
	frag_hdr->invalid_blks = cpu_to_le32(desc->invalid_blks);

#ifdef CONFIG_SSDFS_DEBUG
	WARN_ON(batch_desc.compr_size > batch_desc.uncompr_size);
	WARN_ON(batch_desc.compr_size >
			desc->pebi->pebc->parent_si->fsi->segsize);
#endif /* CONFIG_SSDFS_DEBUG */
	frag_hdr->chain_hdr.compr_bytes = cpu_to_le32(batch_desc.compr_size);

#ifdef CONFIG_SSDFS_DEBUG
	WARN_ON(batch_desc.uncompr_size >
			desc->pebi->pebc->parent_si->fsi->segsize);
#endif /* CONFIG_SSDFS_DEBUG */
	frag_hdr->chain_hdr.uncompr_bytes = cpu_to_le32(batch_desc.uncompr_size);

#ifdef CONFIG_SSDFS_DEBUG
	WARN_ON(batch_desc.fragments_count > SSDFS_BLK_BMAP_FRAGMENTS_CHAIN_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
	frag_hdr->chain_hdr.fragments_count =
			cpu_to_le16(batch_desc.fragments_count);

	frag_hdr->chain_hdr.desc_size = cpu_to_le16(frag_desc_size);
	frag_hdr->chain_hdr.magic = SSDFS_CHAIN_HDR_MAGIC;
	frag_hdr->chain_hdr.type = SSDFS_BLK_BMAP_CHAIN_HDR;
	frag_hdr->chain_hdr.flags = 0;

	folio_index = frag_hdr_off >> fsi->log_pagesize;
	folio_index += desc->pebi->current_log.start_block;
	folio_index <<= fsi->log_pagesize;
	folio_index /= desc->pebi->cache.folio_size;

	folio = ssdfs_folio_array_get_folio_locked(&desc->pebi->cache,
						   folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		SSDFS_ERR("fail to get cache folio: index %u\n",
			  folio_index);
		err = -ENOMEM;
		goto fail_store_bmap_fragment;
	}

	offset_inside_folio = frag_hdr_off % folio_size(folio);

	err = __ssdfs_memcpy_to_folio(folio,
				      offset_inside_folio,
				      folio_size(folio),
				      frag_hdr, 0, allocation_size,
				      allocation_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: "
			  "offset_inside_folio %u, allocation_size %zu, "
			  "err %d\n",
			  offset_inside_folio, allocation_size, err);
		goto finish_copy;
	}

	folio_mark_uptodate(folio);

	err = ssdfs_folio_array_set_folio_dirty(&desc->pebi->cache,
						folio_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set folio %u dirty: "
			  "err %d\n",
			  folio_index, err);
	}

finish_copy:
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

fail_store_bmap_fragment:
	ssdfs_block_bmap_forget_snapshot(desc->snapshot);
	ssdfs_flush_kfree(frag_hdr);
	return err;
}

/*
 * ssdfs_peb_store_dst_blk_bmap() - store destination block bitmap
 * @pebi: pointer on PEB object
 * @items_state: PEB container's items state
 * @compression: compression type
 * @bmap_hdr_off: offset from log's beginning to bitmap header
 * @frag_id: pointer on fragments counter [in|out]
 * @log_offset: current log offset [in|out]
 *
 * This function tries to store destination block bitmap
 * into destination PEB's log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_dst_blk_bmap(struct ssdfs_peb_info *pebi,
				 int items_state,
				 u8 compression,
				 u32 bmap_hdr_off,
				 u8 *frag_id,
				 struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_segment_blk_bmap *seg_blkbmap;
	struct ssdfs_peb_blk_bmap *peb_blkbmap;
	struct ssdfs_block_bmap *bmap;
	struct ssdfs_bmap_descriptor desc;
	int buffers_state;
	u32 pages_per_peb;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!frag_id || !log_offset);
	BUG_ON(!rwsem_is_locked(&pebi->pebc->lock));
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	switch (items_state) {
	case SSDFS_PEB1_SRC_PEB2_DST_CONTAINER:
	case SSDFS_PEB2_SRC_PEB1_DST_CONTAINER:
		/* valid state */
		break;

	default:
		SSDFS_WARN("invalid items_state %#x\n",
			   items_state);
		return -EINVAL;
	}

	switch (compression) {
	case SSDFS_BLK_BMAP_NOCOMPR_TYPE:
	case SSDFS_BLK_BMAP_ZLIB_COMPR_TYPE:
	case SSDFS_BLK_BMAP_LZO_COMPR_TYPE:
	case SSDFS_BLK_BMAP_LZ4_COMPR_TYPE:
	case SSDFS_BLK_BMAP_ZSTD_COMPR_TYPE:
		/* valid type */
		break;

	default:
		SSDFS_WARN("invalid compression %#x\n",
			   compression);
		return -EINVAL;
	}

	SSDFS_DBG("seg %llu, peb_index %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_index,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	desc.compression_type = compression;
	desc.flags = SSDFS_PEB_HAS_RELATION | SSDFS_MIGRATING_BLK_BMAP;
	desc.type = SSDFS_DST_BLK_BMAP;
	desc.frag_id = frag_id;
	desc.log_offset = log_offset;

	desc.snapshot = &pebi->current_log.bmap_snapshot;

	if (!pebi->pebc->src_peb || !pebi->pebc->dst_peb) {
		SSDFS_WARN("empty src or dst PEB pointer\n");
		return -ERANGE;
	}

	if (pebi == pebi->pebc->src_peb)
		desc.pebi = pebi->pebc->src_peb;
	else
		desc.pebi = pebi->pebc->dst_peb;

	if (!desc.pebi) {
		SSDFS_WARN("destination PEB doesn't exist\n");
		return -ERANGE;
	}

	desc.peb_index = desc.pebi->peb_index;

	seg_blkbmap = &pebi->pebc->parent_si->blk_bmap;
	peb_blkbmap = &seg_blkbmap->peb[pebi->pebc->peb_index];

	err = ssdfs_folio_vector_init(desc.snapshot);
	if (unlikely(err)) {
		SSDFS_ERR("fail to init folio vector: "
			  "err %d\n", err);
		return err;
	}

	if (!ssdfs_peb_blk_bmap_initialized(peb_blkbmap)) {
		SSDFS_ERR("PEB's block bitmap isn't initialized\n");
		return -ERANGE;
	}

	down_read(&peb_blkbmap->lock);

	buffers_state = atomic_read(&peb_blkbmap->buffers_state);
	switch (buffers_state) {
	case SSDFS_PEB_BMAP1_SRC_PEB_BMAP2_DST:
	case SSDFS_PEB_BMAP2_SRC_PEB_BMAP1_DST:
		/* valid state */
		break;

	default:
		err = -ERANGE;
		SSDFS_WARN("invalid buffers_state %#x\n",
			   buffers_state);
		goto finish_store_dst_blk_bmap;
	}

	bmap = peb_blkbmap->dst;
	if (!bmap) {
		err = -ERANGE;
		SSDFS_WARN("destination bitmap doesn't exist\n");
		goto finish_store_dst_blk_bmap;
	}

	err = ssdfs_block_bmap_lock(bmap);
	if (unlikely(err)) {
		SSDFS_ERR("fail to lock block bitmap: err %d\n", err);
		goto finish_store_dst_blk_bmap;
	}

	err = ssdfs_block_bmap_snapshot(bmap, desc.snapshot,
					&desc.last_free_blk,
					&desc.metadata_blks,
					&desc.invalid_blks,
					&desc.items_capacity,
					&desc.bytes_count);

	ssdfs_block_bmap_unlock(bmap);

	if (unlikely(err)) {
		SSDFS_ERR("fail to snapshot block bitmap: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->pebc->peb_index, err);
		goto finish_store_dst_blk_bmap;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, DST: last_free_blk %u, "
		  "metadata_blks %u, invalid_blks %u\n",
		  pebi->peb_id, desc.last_free_blk,
		  desc.metadata_blks, desc.invalid_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	if (ssdfs_folio_vector_count(desc.snapshot) == 0) {
		err = -ERANGE;
		SSDFS_ERR("empty block bitmap\n");
		goto finish_store_dst_blk_bmap;
	}

	pages_per_peb = seg_blkbmap->pages_per_peb;

	if (desc.items_capacity < pages_per_peb) {
		err = -ERANGE;
		SSDFS_ERR("corrupted block bitmap: "
			  "items_count %zu < pages_per_peb %u\n",
			  desc.items_capacity, pages_per_peb);
		goto finish_store_dst_blk_bmap;
	}

	/*
	 * Block bitmap describes all logical blocks of segment.
	 * It is inflated only if it describes more blocks.
	 */
	if (desc.items_capacity > seg_blkbmap->pages_per_seg)
		desc.flags |= SSDFS_INFLATED_BLK_BMAP;

finish_store_dst_blk_bmap:
	up_read(&peb_blkbmap->lock);

	if (unlikely(err))
		return err;

	return ssdfs_peb_store_blk_bmap_fragment(&desc, bmap_hdr_off);
}

/*
 * ssdfs_peb_store_source_blk_bmap() - store source block bitmap
 * @pebi: pointer on PEB object
 * @items_state: PEB container's items state
 * @compression: compression type
 * @bmap_hdr_off: offset from log's beginning to bitmap header
 * @frag_id: pointer on fragments counter [in|out]
 * @log_offset: current log offset [in|out]
 *
 * This function tries to store source block bitmap
 * into destination PEB's log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_source_blk_bmap(struct ssdfs_peb_info *pebi,
				    int items_state,
				    u8 compression,
				    u32 bmap_hdr_off,
				    u8 *frag_id,
				    struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_blk_bmap *seg_blkbmap;
	struct ssdfs_peb_blk_bmap *peb_blkbmap;
	struct ssdfs_block_bmap *bmap;
	struct ssdfs_bmap_descriptor desc;
	int buffers_state;
	int used_pages;
	int pages_capacity;
	u32 pages_per_peb;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!frag_id || !log_offset);
	BUG_ON(!pebi);
	BUG_ON(!rwsem_is_locked(&pebi->pebc->lock));
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	switch (items_state) {
	case SSDFS_PEB1_SRC_CONTAINER:
	case SSDFS_PEB2_SRC_CONTAINER:
	case SSDFS_PEB1_SRC_PEB2_DST_CONTAINER:
	case SSDFS_PEB2_SRC_PEB1_DST_CONTAINER:
	case SSDFS_PEB1_DST_CONTAINER:
	case SSDFS_PEB2_DST_CONTAINER:
		/* valid state */
		break;

	default:
		SSDFS_WARN("invalid items_state %#x\n",
			   items_state);
		return -EINVAL;
	}

	switch (compression) {
	case SSDFS_BLK_BMAP_NOCOMPR_TYPE:
	case SSDFS_BLK_BMAP_ZLIB_COMPR_TYPE:
	case SSDFS_BLK_BMAP_LZO_COMPR_TYPE:
	case SSDFS_BLK_BMAP_LZ4_COMPR_TYPE:
	case SSDFS_BLK_BMAP_ZSTD_COMPR_TYPE:
		/* valid type */
		break;

	default:
		SSDFS_WARN("invalid compression %#x\n",
			   compression);
		return -EINVAL;
	}

	SSDFS_DBG("seg %llu, peb_index %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_index,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	pages_per_peb = min_t(u32, fsi->leb_pages_capacity,
				   fsi->peb_pages_capacity);

	desc.compression_type = compression;
	desc.frag_id = frag_id;
	desc.log_offset = log_offset;

	desc.snapshot = &pebi->current_log.bmap_snapshot;

	switch (items_state) {
	case SSDFS_PEB1_SRC_CONTAINER:
	case SSDFS_PEB2_SRC_CONTAINER:
		desc.flags = 0;
		desc.type = SSDFS_SRC_BLK_BMAP;
		desc.pebi = pebi->pebc->src_peb;
		break;

	case SSDFS_PEB1_SRC_PEB2_DST_CONTAINER:
	case SSDFS_PEB2_SRC_PEB1_DST_CONTAINER:
		if (!pebi->pebc->src_peb || !pebi->pebc->dst_peb) {
			SSDFS_WARN("empty src or dst PEB pointer\n");
			return -ERANGE;
		}

		desc.flags = SSDFS_PEB_HAS_RELATION |
				SSDFS_MIGRATING_BLK_BMAP;
		desc.type = SSDFS_SRC_BLK_BMAP;

		if (pebi == pebi->pebc->src_peb)
			desc.pebi = pebi->pebc->src_peb;
		else
			desc.pebi = pebi->pebc->dst_peb;
		break;

	case SSDFS_PEB1_DST_CONTAINER:
	case SSDFS_PEB2_DST_CONTAINER:
		desc.flags = SSDFS_MIGRATING_BLK_BMAP;
		desc.type = SSDFS_DST_BLK_BMAP;
		/* log could be created in destintaion PEB only */
		desc.pebi = pebi->pebc->dst_peb;
		break;

	default:
		BUG();
	}

	if (!desc.pebi) {
		SSDFS_WARN("destination PEB doesn't exist\n");
		return -ERANGE;
	}

	desc.peb_index = desc.pebi->peb_index;

	seg_blkbmap = &pebi->pebc->parent_si->blk_bmap;
	peb_blkbmap = &seg_blkbmap->peb[pebi->peb_index];

	err = ssdfs_folio_vector_init(desc.snapshot);
	if (unlikely(err)) {
		SSDFS_ERR("fail to init folio vector: "
			  "err %d\n", err);
		return err;
	}

	if (!ssdfs_peb_blk_bmap_initialized(peb_blkbmap)) {
		SSDFS_ERR("PEB's block bitmap isn't initialized\n");
		return -ERANGE;
	}

	down_read(&peb_blkbmap->lock);

	buffers_state = atomic_read(&peb_blkbmap->buffers_state);
	switch (buffers_state) {
	case SSDFS_PEB_BMAP1_SRC:
	case SSDFS_PEB_BMAP2_SRC:
	case SSDFS_PEB_BMAP1_SRC_PEB_BMAP2_DST:
	case SSDFS_PEB_BMAP2_SRC_PEB_BMAP1_DST:
		/* valid state */
		break;

	default:
		err = -ERANGE;
		SSDFS_WARN("invalid buffers_state %#x\n",
			   buffers_state);
		goto finish_store_src_blk_bmap;
	}

	bmap = peb_blkbmap->src;
	if (!bmap) {
		err = -ERANGE;
		SSDFS_WARN("source bitmap doesn't exist\n");
		goto finish_store_src_blk_bmap;
	}

	err = ssdfs_block_bmap_lock(bmap);
	if (unlikely(err)) {
		SSDFS_ERR("fail to lock block bitmap: err %d\n", err);
		goto finish_store_src_blk_bmap;
	}

	used_pages = ssdfs_block_bmap_get_used_pages(bmap);
	if (unlikely(used_pages < 0)) {
		err = used_pages;
		SSDFS_ERR("fail to define valid blocks count: "
			  "err %d\n", err);
		goto unlock_block_bmap;
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(used_pages >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	pages_capacity = ssdfs_block_bmap_get_pages_capacity(bmap);
	if (unlikely(pages_capacity < 0)) {
		err = pages_capacity;
		SSDFS_ERR("fail to define blocks capacity: "
			  "err %d\n", err);
		goto unlock_block_bmap;
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		if (pages_capacity > U16_MAX) {
			SSDFS_ERR("pages_capacity %d\n", pages_capacity);
			BUG();
		}
#endif /* CONFIG_SSDFS_DEBUG */
	}

	err = ssdfs_block_bmap_snapshot(bmap, desc.snapshot,
					&desc.last_free_blk,
					&desc.metadata_blks,
					&desc.invalid_blks,
					&desc.items_capacity,
					&desc.bytes_count);

unlock_block_bmap:
	ssdfs_block_bmap_unlock(bmap);

	if (unlikely(err)) {
		SSDFS_ERR("fail to snapshot block bitmap: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->pebc->peb_index, err);
		goto finish_store_src_blk_bmap;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, SRC: last_free_blk %u, "
		  "metadata_blks %u, invalid_blks %u, "
		  "used_pages %d, pages_capacity %d\n",
		  pebi->peb_id, desc.last_free_blk,
		  desc.metadata_blks, desc.invalid_blks,
		  used_pages, pages_capacity);
#endif /* CONFIG_SSDFS_DEBUG */

	if (desc.metadata_blks == 0 &&
	    used_pages == 0 &&
	    desc.invalid_blks == 0) {
		SSDFS_WARN("peb_id %llu, SRC: last_free_blk %u, "
			   "metadata_blks %u, invalid_blks %u, "
			   "used_pages %d, pages_per_peb %u, "
			   "pages_capacity %d\n",
			   pebi->peb_id,
			   desc.last_free_blk,
			   desc.metadata_blks,
			   desc.invalid_blks,
			   used_pages,
			   pages_per_peb,
			   pages_capacity);
#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#else
		err = -ERANGE;
		goto finish_store_src_blk_bmap;
#endif /* CONFIG_SSDFS_DEBUG */
	}

	if (ssdfs_folio_vector_count(desc.snapshot) == 0) {
		err = -ERANGE;
		SSDFS_ERR("empty block bitmap\n");
		goto finish_store_src_blk_bmap;
	}

	pages_per_peb = seg_blkbmap->pages_per_peb;

	if (desc.items_capacity < pages_per_peb) {
		err = -ERANGE;
		SSDFS_ERR("corrupted block bitmap: "
			  "items_count %zu < pages_per_peb %u\n",
			  desc.items_capacity, pages_per_peb);
		goto finish_store_src_blk_bmap;
	}

	/*
	 * Block bitmap describes all logical blocks of segment.
	 * It is inflated only if it describes more blocks.
	 */
	if (desc.items_capacity > seg_blkbmap->pages_per_seg)
		desc.flags |= SSDFS_INFLATED_BLK_BMAP;

finish_store_src_blk_bmap:
	up_read(&peb_blkbmap->lock);

	if (unlikely(err))
		return err;

	return ssdfs_peb_store_blk_bmap_fragment(&desc, bmap_hdr_off);
}

/*
 * ssdfs_peb_store_dependent_blk_bmap() - store dependent source bitmaps
 * @pebi: pointer on PEB object
 * @items_state: PEB container's items state
 * @compression: compression type
 * @bmap_hdr_off: offset from log's beginning to bitmap header
 * @frag_id: pointer on fragments counter [in|out]
 * @log_offset: current log offset [in|out]
 *
 * This function tries to store dependent source block bitmaps
 * of migrating PEBs into destination PEB's log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_dependent_blk_bmap(struct ssdfs_peb_info *pebi,
					int items_state,
					u8 compression,
					u32 bmap_hdr_off,
					u8 *frag_id,
					struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_segment_blk_bmap *seg_blkbmap;
	struct ssdfs_peb_blk_bmap *peb_blkbmap;
	struct ssdfs_block_bmap *bmap;
	struct ssdfs_bmap_descriptor desc;
	u32 pages_per_peb;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!frag_id || !log_offset);
	BUG_ON(!rwsem_is_locked(&pebi->pebc->lock));
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	switch (items_state) {
	case SSDFS_PEB1_SRC_PEB2_DST_CONTAINER:
	case SSDFS_PEB2_SRC_PEB1_DST_CONTAINER:
	case SSDFS_PEB1_DST_CONTAINER:
	case SSDFS_PEB2_DST_CONTAINER:
		/* valid state */
		break;

	default:
		SSDFS_WARN("invalid items_state %#x\n",
			   items_state);
		return -EINVAL;
	}

	switch (compression) {
	case SSDFS_BLK_BMAP_NOCOMPR_TYPE:
	case SSDFS_BLK_BMAP_ZLIB_COMPR_TYPE:
	case SSDFS_BLK_BMAP_LZO_COMPR_TYPE:
	case SSDFS_BLK_BMAP_LZ4_COMPR_TYPE:
	case SSDFS_BLK_BMAP_ZSTD_COMPR_TYPE:
		/* valid type */
		break;

	default:
		SSDFS_WARN("invalid compression %#x\n",
			   compression);
		return -EINVAL;
	}

	SSDFS_DBG("seg %llu, peb_index %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_index,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	desc.compression_type = compression;
	desc.frag_id = frag_id;
	desc.log_offset = log_offset;

	desc.snapshot = &pebi->current_log.bmap_snapshot;

	switch (items_state) {
	case SSDFS_PEB1_SRC_PEB2_DST_CONTAINER:
	case SSDFS_PEB2_SRC_PEB1_DST_CONTAINER:
	case SSDFS_PEB1_DST_CONTAINER:
	case SSDFS_PEB2_DST_CONTAINER:
		desc.flags = SSDFS_PEB_HAS_EXT_PTR | SSDFS_MIGRATING_BLK_BMAP;
		desc.type = SSDFS_SRC_BLK_BMAP;
		desc.pebi = pebi->pebc->dst_peb;
		break;

	default:
		BUG();
	}

	if (!desc.pebi) {
		SSDFS_WARN("destination PEB doesn't exist\n");
		return -ERANGE;
	}

	seg_blkbmap = &pebi->pebc->parent_si->blk_bmap;
	pages_per_peb = seg_blkbmap->pages_per_peb;

	for (i = 0; i < pebi->pebc->parent_si->pebs_count; i++) {
		struct ssdfs_peb_container *cur_pebc;
		struct ssdfs_peb_info *dst_peb;
		int buffers_state;

		cur_pebc = SEG2PEBC(pebi->pebc->parent_si, i);

		if (!cur_pebc)
			continue;

		switch (atomic_read(&cur_pebc->items_state)) {
		case SSDFS_PEB1_SRC_EXT_PTR_DST_CONTAINER:
		case SSDFS_PEB2_SRC_EXT_PTR_DST_CONTAINER:
			/* do nothing here */
			break;

		default:
			continue;
		};

		down_read(&cur_pebc->lock);
		dst_peb = cur_pebc->dst_peb;
		up_read(&cur_pebc->lock);

		if (dst_peb == NULL) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("dst_peb is NULL: "
				  "peb_index %u\n",
				  i);
#endif /* CONFIG_SSDFS_DEBUG */
			continue;
		} else if (dst_peb != pebi->pebc->dst_peb)
			continue;

		peb_blkbmap = &seg_blkbmap->peb[i];

		err = ssdfs_folio_vector_init(desc.snapshot);
		if (unlikely(err)) {
			SSDFS_ERR("fail to init folio vector: "
				  "err %d\n", err);
			return err;
		}

		desc.peb_index = (u16)i;

		if (!ssdfs_peb_blk_bmap_initialized(peb_blkbmap)) {
			SSDFS_ERR("PEB's block bitmap isn't initialized\n");
			return -ERANGE;
		}

		down_read(&peb_blkbmap->lock);

		buffers_state = atomic_read(&peb_blkbmap->buffers_state);
		switch (buffers_state) {
		case SSDFS_PEB_BMAP1_SRC:
		case SSDFS_PEB_BMAP2_SRC:
			/* valid state */
			break;

		default:
			err = -ERANGE;
			SSDFS_WARN("invalid buffers_state %#x\n",
				   buffers_state);
			goto finish_store_dependent_blk_bmap;
		}

		bmap = peb_blkbmap->src;
		if (!bmap) {
			err = -ERANGE;
			SSDFS_WARN("source bitmap doesn't exist\n");
			goto finish_store_dependent_blk_bmap;
		}

		err = ssdfs_block_bmap_lock(bmap);
		if (unlikely(err)) {
			SSDFS_ERR("fail to lock block bitmap: err %d\n", err);
			goto finish_store_dependent_blk_bmap;
		}

		err = ssdfs_block_bmap_snapshot(bmap, desc.snapshot,
						&desc.last_free_blk,
						&desc.metadata_blks,
						&desc.invalid_blks,
						&desc.items_capacity,
						&desc.bytes_count);

		ssdfs_block_bmap_unlock(bmap);

		if (unlikely(err)) {
			SSDFS_ERR("fail to snapshot block bitmap: "
				  "seg %llu, peb_index %u, err %d\n",
				  cur_pebc->parent_si->seg_id,
				  cur_pebc->peb_index, err);
			goto finish_store_dependent_blk_bmap;
		}

		if (ssdfs_folio_vector_count(desc.snapshot) == 0) {
			err = -ERANGE;
			SSDFS_ERR("empty block bitmap\n");
			goto finish_store_dependent_blk_bmap;
		}

		if (desc.items_capacity < pages_per_peb) {
			err = -ERANGE;
			SSDFS_ERR("corrupted block bitmap: "
				  "items_count %zu < pages_per_peb %u\n",
				  desc.items_capacity, pages_per_peb);
			goto finish_store_dependent_blk_bmap;
		}

		/*
		 * Block bitmap describes all logical blocks of segment.
		 * It is inflated only if it describes more blocks.
		 */
		if (desc.items_capacity > seg_blkbmap->pages_per_seg)
			desc.flags |= SSDFS_INFLATED_BLK_BMAP;

finish_store_dependent_blk_bmap:
		up_read(&peb_blkbmap->lock);

		if (unlikely(err))
			return err;

		err = ssdfs_peb_store_blk_bmap_fragment(&desc, bmap_hdr_off);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store block bitmap fragment: "
				  "peb_index %u, err %d\n",
				  i, err);
			return err;
		}

		ssdfs_block_bmap_forget_snapshot(desc.snapshot);
	}

	return 0;
}

static inline
void ssdfs_prepare_blk_bmap_options(struct ssdfs_fs_info *fsi,
				    u16 *flags, u8 *compression)
{
	u8 type;

	*flags = fsi->metadata_options.blk_bmap.flags;
	type = fsi->metadata_options.blk_bmap.compression;

	*compression = SSDFS_BLK_BMAP_UNCOMPRESSED_BLOB;

	if (*flags & SSDFS_BLK_BMAP_MAKE_COMPRESSION) {
		switch (type) {
		case SSDFS_BLK_BMAP_NOCOMPR_TYPE:
			*compression = SSDFS_BLK_BMAP_UNCOMPRESSED_BLOB;
			break;

		case SSDFS_BLK_BMAP_ZLIB_COMPR_TYPE:
			*compression = SSDFS_BLK_BMAP_ZLIB_BLOB;
			break;

		case SSDFS_BLK_BMAP_LZO_COMPR_TYPE:
			*compression = SSDFS_BLK_BMAP_LZO_BLOB;
			break;

		case SSDFS_BLK_BMAP_LZ4_COMPR_TYPE:
			*compression = SSDFS_BLK_BMAP_LZ4_BLOB;
			break;

		case SSDFS_BLK_BMAP_ZSTD_COMPR_TYPE:
			*compression = SSDFS_BLK_BMAP_ZSTD_BLOB;
			break;
		}
	}
}

/*
 * ssdfs_prepare_block_bitmap_header() - prepare block bitmap header
 */
static inline
void ssdfs_prepare_block_bitmap_header(struct ssdfs_block_bitmap_header *bmap_hdr,
					u32 bytes_count, u16 fragments_count,
					u8 flags, u8 compression)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!bmap_hdr);

	SSDFS_DBG("bytes_count %u, fragments_count %u, "
		  "flags %#x, compression %#x\n",
		  bytes_count, fragments_count,
		  flags, compression);
#endif /* CONFIG_SSDFS_DEBUG */

	bmap_hdr->magic.common = cpu_to_le32(SSDFS_SUPER_MAGIC);
	bmap_hdr->magic.key = cpu_to_le16(SSDFS_BLK_BMAP_MAGIC);
	bmap_hdr->magic.version.major = SSDFS_MAJOR_REVISION;
	bmap_hdr->magic.version.minor = SSDFS_MINOR_REVISION;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(fragments_count == 0);
#endif /* CONFIG_SSDFS_DEBUG */
	bmap_hdr->fragments_count = cpu_to_le16(fragments_count);

	bmap_hdr->bytes_count = cpu_to_le32(bytes_count);
	bmap_hdr->flags = flags;
	bmap_hdr->type = compression;
}

/*
 * ssdfs_peb_store_block_bmap() - store block bitmap into page cache
 * @pebi: pointer on PEB object
 * @desc: block bitmap descriptor [out]
 * @log_offset: current log offset [in|out]
 *
 * This function tries to store block bitmap into log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_block_bmap(struct ssdfs_peb_info *pebi,
				struct ssdfs_metadata_descriptor *desc,
				struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_blk_bmap *seg_blkbmap;
	struct ssdfs_block_bitmap_header *bmap_hdr = NULL;
	struct folio *folio;
	void *kaddr;
	size_t bmap_hdr_size = sizeof(struct ssdfs_block_bitmap_header);
	int items_state;
	u8 frag_id = 0;
	u32 bmap_hdr_off;
	u32 pages_per_peb;
	u16 flags = 0;
	u8 compression = SSDFS_BLK_BMAP_UNCOMPRESSED_BLOB;
	pgoff_t folio_index;
	u32 offset_inside_folio;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(flags & ~SSDFS_BLK_BMAP_FLAG_MASK);
	BUG_ON(!desc || !log_offset);

	SSDFS_DBG("seg %llu, peb_index %u, "
		  "cur_block %lu, write_offset %u, "
		  "items_state %#x\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_index,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset),
		  atomic_read(&pebi->pebc->items_state));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	seg_blkbmap = &pebi->pebc->parent_si->blk_bmap;

	pages_per_peb = min_t(u32, fsi->leb_pages_capacity,
				   fsi->peb_pages_capacity);

	ssdfs_prepare_blk_bmap_options(fsi, &flags, &compression);

	bmap_hdr_off = SSDFS_LOCAL_LOG_OFFSET(log_offset);

	err = SSDFS_SHIFT_LOG_OFFSET(log_offset, bmap_hdr_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to shift log offset: "
			  "err %d\n", err);
		return err;
	}

	items_state = atomic_read(&pebi->pebc->items_state);
	switch (items_state) {
	case SSDFS_PEB1_SRC_CONTAINER:
	case SSDFS_PEB2_SRC_CONTAINER:
		/* Prepare source bitmap only */
		err = ssdfs_peb_store_source_blk_bmap(pebi, items_state,
						      compression,
						      bmap_hdr_off,
						      &frag_id,
						      log_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store source bitmap: "
				  "cur_block %lu, write_offset %u, "
				  "err %d\n",
				  log_offset->cur_block,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  err);
			goto finish_store_block_bitmap;
		}
		break;

	case SSDFS_PEB1_SRC_PEB2_DST_CONTAINER:
	case SSDFS_PEB2_SRC_PEB1_DST_CONTAINER:
		if (!pebi->pebc->src_peb || !pebi->pebc->dst_peb) {
			err = -ERANGE;
			SSDFS_WARN("invalid src or dst PEB pointer\n");
			goto finish_store_block_bitmap;
		}

		/*
		 * Prepare
		 * (1) destination bitmap
		 * (2) source bitmap
		 * (3) all dependent bitmaps
		 */
		err = ssdfs_peb_store_dst_blk_bmap(pebi, items_state,
						   compression,
						   bmap_hdr_off,
						   &frag_id,
						   log_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store destination bitmap: "
				  "cur_block %lu, write_offset %u, "
				  "err %d\n",
				  log_offset->cur_block,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  err);
			goto finish_store_block_bitmap;
		}

		err = ssdfs_peb_store_source_blk_bmap(pebi, items_state,
						      compression,
						      bmap_hdr_off,
						      &frag_id,
						      log_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store source bitmap: "
				  "cur_block %lu, write_offset %u, "
				  "err %d\n",
				  log_offset->cur_block,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  err);
			goto finish_store_block_bitmap;
		}

		err = ssdfs_peb_store_dependent_blk_bmap(pebi, items_state,
							 compression,
							 bmap_hdr_off,
							 &frag_id,
							 log_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store dependent bitmaps: "
				  "cur_block %lu, write_offset %u, "
				  "err %d\n",
				  log_offset->cur_block,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  err);
			goto finish_store_block_bitmap;
		}
		break;

	case SSDFS_PEB1_DST_CONTAINER:
	case SSDFS_PEB2_DST_CONTAINER:
		/*
		 * Prepare
		 * (1) source bitmap
		 * (2) all dependent bitmaps
		 */
		err = ssdfs_peb_store_source_blk_bmap(pebi, items_state,
						      compression,
						      bmap_hdr_off,
						      &frag_id,
						      log_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store source bitmap: "
				  "cur_block %lu, write_offset %u, "
				  "err %d\n",
				  log_offset->cur_block,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  err);
			goto finish_store_block_bitmap;
		}

		err = ssdfs_peb_store_dependent_blk_bmap(pebi, items_state,
							 compression,
							 bmap_hdr_off,
							 &frag_id,
							 log_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store dependent bitmaps: "
				  "cur_block %lu, write_offset %u, "
				  "err %d\n",
				  log_offset->cur_block,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  err);
			goto finish_store_block_bitmap;
		}
		break;

	default:
		err = -ERANGE;
		SSDFS_WARN("invalid items_state %#x\n",
			   items_state);
		break;
	}

	if (pebi->current_log.start_block >= pages_per_peb) {
		err = -ERANGE;
		SSDFS_ERR("log_start_block %u >= pages_per_peb %u\n",
			  pebi->current_log.start_block,
			  pages_per_peb);
		goto finish_store_block_bitmap;
	}

	desc->offset = cpu_to_le32(bmap_hdr_off +
			    (pebi->current_log.start_block * fsi->pagesize));

	folio_index = bmap_hdr_off >> fsi->log_pagesize;
	folio_index += pebi->current_log.start_block;
	folio_index <<= fsi->log_pagesize;
	folio_index /= pebi->cache.folio_size;

	folio = ssdfs_folio_array_get_folio_locked(&pebi->cache, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		SSDFS_ERR("fail to get cache folio: index %lu\n",
			  folio_index);
		err = -ENOMEM;
		goto finish_store_block_bitmap;
	}

	offset_inside_folio = bmap_hdr_off % pebi->cache.folio_size;

	kaddr = kmap_local_folio(folio, offset_inside_folio);

	bmap_hdr = SSDFS_BLKBMP_HDR((u8 *)kaddr);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(frag_id == 0);
	BUG_ON(SSDFS_LOCAL_LOG_OFFSET(log_offset) <= bmap_hdr_off);
	BUG_ON(SSDFS_LOCAL_LOG_OFFSET(log_offset) <=
					(bmap_hdr_off + bmap_hdr_size));
#endif /* CONFIG_SSDFS_DEBUG */

	desc->size =
		cpu_to_le32(SSDFS_LOCAL_LOG_OFFSET(log_offset) - bmap_hdr_off);
	ssdfs_prepare_block_bitmap_header(bmap_hdr,
					  le32_to_cpu(desc->size), frag_id,
					  flags, compression);
	pebi->current_log.prev_log.bmap_bytes = le32_to_cpu(desc->size);

	desc->check.bytes = cpu_to_le16(bmap_hdr_size);

	switch (compression) {
	case SSDFS_BLK_BMAP_ZLIB_BLOB:
		desc->check.flags = cpu_to_le16(SSDFS_CRC32 |
						SSDFS_ZLIB_COMPRESSED);
		break;

	case SSDFS_BLK_BMAP_LZO_BLOB:
		desc->check.flags = cpu_to_le16(SSDFS_CRC32 |
						SSDFS_LZO_COMPRESSED);
		break;

	case SSDFS_BLK_BMAP_LZ4_BLOB:
		desc->check.flags = cpu_to_le16(SSDFS_CRC32 |
						SSDFS_LZ4_COMPRESSED);
		break;

	case SSDFS_BLK_BMAP_ZSTD_BLOB:
		desc->check.flags = cpu_to_le16(SSDFS_CRC32 |
						SSDFS_ZSTD_COMPRESSED);
		break;

	default:
		desc->check.flags = cpu_to_le16(SSDFS_CRC32);
		break;
	}

	err = ssdfs_calculate_csum(&desc->check, bmap_hdr, bmap_hdr_size);
	if (unlikely(err)) {
		SSDFS_ERR("unable to calculate checksum: err %d\n", err);
		goto finish_bmap_hdr_preparation;
	}

	pebi->current_log.seg_flags |= SSDFS_SEG_HDR_HAS_BLK_BMAP;

finish_bmap_hdr_preparation:
	flush_dcache_folio(folio);
	kunmap_local(kaddr);

	folio_mark_uptodate(folio);

	err = ssdfs_folio_array_set_folio_dirty(&pebi->cache, folio_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set folio %lu dirty: "
			  "err %d\n",
			  folio_index, err);
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

finish_store_block_bitmap:
	return err;
}

/*
 * is_peb_area_empty() - check that PEB's area is empty
 * @pebi: pointer on PEB object
 * @area_type: type of area
 */
static inline
bool is_peb_area_empty(struct ssdfs_peb_info *pebi, int area_type)
{
	struct ssdfs_peb_area *area;
	size_t blk_table_size = sizeof(struct ssdfs_area_block_table);
	bool is_empty = false;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	area = &pebi->current_log.area[area_type];

	if (area->has_metadata)
		is_empty = area->write_offset == blk_table_size;
	else
		is_empty = area->write_offset == 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("area_type %#x, write_offset %u, is_empty %d\n",
		  area_type, area->write_offset, (int)is_empty);
#endif /* CONFIG_SSDFS_DEBUG */

	return is_empty;
}

/*
 * ssdfs_peb_copy_area_pages_into_cache() - copy area pages into cache
 * @pebi: pointer on PEB object
 * @area_type: type of area
 * @desc: descriptor of metadata area
 * @log_offset: current log offset [in|out]
 *
 * This function tries to copy area pages into log's page cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - area is empty.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_copy_area_pages_into_cache(struct ssdfs_peb_info *pebi,
					 int area_type,
					 struct ssdfs_metadata_descriptor *desc,
					 struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_area *area;
	struct folio_batch batch;
	struct ssdfs_folio_array *smap, *dmap;
	struct folio *folio;
	size_t blk_table_size = sizeof(struct ssdfs_area_block_table);
	pgoff_t folio_index, end;
	pgoff_t blocks_count;
	pgoff_t folios_count, range_len;
	u32 area_offset, area_size = 0;
	u16 log_start_block;
	u32 read_bytes = 0;
	u32 area_write_offset = 0;
	u16 flags;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!desc || !log_offset);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	area = &pebi->current_log.area[area_type];
	log_start_block = pebi->current_log.start_block;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "area_type %#x, area->write_offset %u, "
		  "area->compressed_offset %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  area_type, area->write_offset,
		  area->compressed_offset,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_peb_area_empty(pebi, area_type)) {
		SSDFS_DBG("area %#x is empty\n", area_type);
		return -ENODATA;
	}

	smap = &area->array;
	dmap = &pebi->cache;

	switch (area_type) {
	case SSDFS_LOG_BLK_DESC_AREA:
		flags = pebi->current_log.blk2off_flags;
		if (flags & SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION)
			area_write_offset = area->compressed_offset;
		else
			area_write_offset = area->write_offset;
		break;

	default:
		area_write_offset = area->write_offset;
		break;
	}

	area_offset = SSDFS_LOCAL_LOG_OFFSET(log_offset);
	area_size = area_write_offset;

	desc->offset = cpu_to_le32(area_offset +
					(log_start_block * fsi->pagesize));
	desc->size = cpu_to_le32(area_size);

	if (area->has_metadata) {
		void *kaddr;
		u8 compression = pebi->current_log.blk2off_compression;
		u16 metadata_flags = SSDFS_CRC32;

		switch (area_type) {
		case SSDFS_LOG_BLK_DESC_AREA:
			flags = pebi->current_log.blk2off_flags;
			if (flags & SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION) {
				switch (compression) {
				case SSDFS_BLK2OFF_TBL_ZLIB_COMPR_TYPE:
					metadata_flags |= SSDFS_ZLIB_COMPRESSED;
					break;

				case SSDFS_BLK2OFF_TBL_LZO_COMPR_TYPE:
					metadata_flags |= SSDFS_LZO_COMPRESSED;
					break;

				case SSDFS_BLK2OFF_TBL_LZ4_COMPR_TYPE:
					metadata_flags |= SSDFS_LZ4_COMPRESSED;
					break;

				case SSDFS_BLK2OFF_TBL_ZSTD_COMPR_TYPE:
					metadata_flags |= SSDFS_ZSTD_COMPRESSED;
					break;

				default:
					/* do nothing */
					break;
				}
			}
			break;

		default:
			/* do nothing */
			break;
		}

		folio = ssdfs_folio_array_get_folio_locked(smap, 0);
		if (IS_ERR_OR_NULL(folio)) {
			SSDFS_ERR("fail to get folio of area %#x\n",
				  area_type);
			return -ERANGE;
		}

		kaddr = kmap_local_folio(folio, 0);
		desc->check.bytes = cpu_to_le16(blk_table_size);
		desc->check.flags = cpu_to_le16(metadata_flags);
		err = ssdfs_calculate_csum(&desc->check, kaddr, blk_table_size);
		kunmap_local(kaddr);
		ssdfs_folio_unlock(folio);
		ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

		if (unlikely(err)) {
			SSDFS_ERR("unable to calculate checksum: err %d\n",
				  err);
			return err;
		}

		err = ssdfs_folio_array_set_folio_dirty(smap, 0);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio dirty: err %d\n",
				  err);
			return err;
		}
	}

	folio_batch_init(&batch);

	folio_index = 0;

	blocks_count = area_write_offset + fsi->pagesize - 1;
	blocks_count >>= fsi->log_pagesize;

	folios_count = blocks_count << fsi->log_pagesize;
	folios_count /= smap->folio_size;

	while (folio_index < folios_count) {
		int i;

		range_len = min_t(pgoff_t,
				  (pgoff_t)SSDFS_EXTENT_LEN_MAX,
				  (pgoff_t)(folios_count - folio_index));
		end = folio_index + range_len - 1;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio_index %lu, folios_count %lu\n",
			  folio_index, folios_count);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_folio_array_lookup_range(smap, &folio_index, end,
						     SSDFS_DIRTY_FOLIO_TAG,
						     SSDFS_EXTENT_LEN_MAX,
						     &batch);
		if (err == -ENOENT) {
			err = 0;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("NO MORE DIRTY FOLIOS: "
				  "start %lu, end %lu, "
				  "range_len %lu, folios_count %lu\n",
				  folio_index, end,
				  range_len, folios_count);
#endif /* CONFIG_SSDFS_DEBUG */

			goto finish_copy_area_pages;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find any dirty folios: err %d\n",
				  err);
			return err;
		}

		for (i = 0; i < folio_batch_count(&batch); i++) {
			struct folio *folio1 = batch.folios[i], *folio2;
			pgoff_t src_index = folio1->index;
			pgoff_t dst_index;
			u32 src_off, dst_off;
			u32 src_len, dst_len, copy_len;
			u32 rest_len = folio_size(folio1);

			if (read_bytes == area_size)
				goto finish_batch_copy;
			else if (read_bytes > area_size) {
				err = -E2BIG;
				SSDFS_ERR("too many folios: "
					  "folios_count %u, area_size %u\n",
					  folio_batch_count(&batch),
					  area_size);
				goto finish_current_copy;
			}

			src_off = 0;

try_copy_area_data:
			ssdfs_folio_lock(folio1);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  folio1, folio_ref_count(folio1));
#endif /* CONFIG_SSDFS_DEBUG */

			dst_off = log_offset->offset_into_block;
			dst_index = log_offset->cur_block << fsi->log_pagesize;
			dst_index += dst_off;
			dst_index /= dmap->folio_size;

			folio2 = ssdfs_folio_array_grab_folio(dmap, dst_index);
			if (unlikely(IS_ERR_OR_NULL(folio2))) {
				err = -ENOMEM;
				SSDFS_ERR("fail to grab folio: index %lu\n",
					  log_offset->cur_block);
				goto unlock_folio1;
			}

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(folio2->index != dst_index);
#endif /* CONFIG_SSDFS_DEBUG */

			dst_off %= dmap->folio_size;
			src_len = min_t(u32, area_size - read_bytes, rest_len);
			dst_len = min_t(u32, dmap->folio_size,
					dmap->folio_size - dst_off);
			copy_len = min_t(u32, src_len, dst_len);

			err = __ssdfs_memcpy_folio(folio2,
						   dst_off, folio_size(folio2),
						   folio1,
						   src_off, folio_size(folio1),
						   copy_len);
			if (unlikely(err)) {
				SSDFS_ERR("fail to copy: "
					  "src_off %u, dst_off %u, "
					  "copy_len %u\n",
					  src_off, dst_off, copy_len);
				goto unlock_folio2;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("src_off %u, dst_off %u, src_len %u, "
				  "dst_len %u, copy_len %u, "
				  "write_offset %u, cur_block %lu, "
				  "folio_index %d\n",
				  src_off, dst_off, src_len, dst_len, copy_len,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  log_offset->cur_block, i);
#endif /* CONFIG_SSDFS_DEBUG */

			if (folio_test_dirty(folio1)) {
				err = ssdfs_folio_array_set_folio_dirty(dmap,
								    dst_index);
				if (unlikely(err)) {
					SSDFS_ERR("fail to set folio dirty: "
						  "folio_index %lu, err %d\n",
						  dst_index, err);
					goto unlock_folio2;
				}
			} else {
				err = -ERANGE;
				SSDFS_ERR("folio %d is not dirty\n", i);
				goto unlock_folio2;
			}

unlock_folio2:
			ssdfs_folio_unlock(folio2);
			ssdfs_folio_put(folio2);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  folio2, folio_ref_count(folio2));
#endif /* CONFIG_SSDFS_DEBUG */

unlock_folio1:
			ssdfs_folio_unlock(folio1);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  folio1, folio_ref_count(folio1));
#endif /* CONFIG_SSDFS_DEBUG */

finish_current_copy:
			if (unlikely(err)) {
				SSDFS_ERR("fail to copy folio: "
					  "from %lu to %lu, err %d\n",
					  src_index, dst_index, err);
				goto fail_copy_area_folios;
			}

			read_bytes += copy_len;
			rest_len -= copy_len;

			err = SSDFS_SHIFT_LOG_OFFSET(log_offset, copy_len);
			if (unlikely(err)) {
				SSDFS_ERR("fail to shift log offset: "
					  "err %d\n", err);
				return err;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("read_bytes %u, area_size %u, "
				  "write_offset %u, copy_len %u, rest_len %u\n",
				  read_bytes, area_size,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  copy_len, rest_len);
#endif /* CONFIG_SSDFS_DEBUG */

			if (read_bytes == area_size) {
				err = ssdfs_folio_array_clear_dirty_folio(smap,
								folio_index + i);
				if (unlikely(err)) {
					SSDFS_ERR("fail to mark folio clean: "
						  "folio_index %lu\n",
						  folio_index + i);
					goto fail_copy_area_folios;
				} else
					goto finish_batch_copy;
			} else if ((src_off + copy_len) < folio_size(folio1)) {
				src_off += copy_len;
				goto try_copy_area_data;
			} else {
				err = ssdfs_folio_array_clear_dirty_folio(smap,
								folio_index + i);
				if (unlikely(err)) {
					SSDFS_ERR("fail to mark folio clean: "
						  "folio_index %lu\n",
						  folio_index + i);
					goto fail_copy_area_folios;
				}
			}
		}

finish_batch_copy:
		folio_index += SSDFS_EXTENT_LEN_MAX;

		for (i = 0; i < folio_batch_count(&batch); i++) {
			folio = batch.folios[i];
			ssdfs_folio_put(folio);
		}

		folio_batch_reinit(&batch);
		cond_resched();
	};

finish_copy_area_pages:
	err = ssdfs_folio_array_release_all_folios(smap);
	if (unlikely(err)) {
		SSDFS_ERR("fail to release area's folios: "
			  "err %d\n", err);
		goto finish_copy_area_folios;
	}

	pebi->current_log.seg_flags |= SSDFS_AREA_TYPE2FLAG(area_type);

	return 0;

fail_copy_area_folios:
	for (i = 0; i < folio_batch_count(&batch); i++) {
		folio = batch.folios[i];
		ssdfs_folio_put(folio);
	}

	folio_batch_reinit(&batch);

finish_copy_area_folios:
	return err;
}

/*
 * ssdfs_peb_move_area_pages_into_cache() - move area pages into cache
 * @pebi: pointer on PEB object
 * @area_type: type of area
 * @desc: descriptor of metadata area
 * @log_offset: current log offset [in|out]
 *
 * This function tries to move area pages into log's page cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - area is empty.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_move_area_pages_into_cache(struct ssdfs_peb_info *pebi,
					 int area_type,
					 struct ssdfs_metadata_descriptor *desc,
					 struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_area *area;
	struct folio_batch batch;
	struct ssdfs_folio_array *smap, *dmap;
	void *kaddr;
	size_t blk_table_size = sizeof(struct ssdfs_area_block_table);
	pgoff_t blocks_count;
	pgoff_t folio_index, end, folios_count, range_len;
	u32 area_offset, area_size;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(area_type >= SSDFS_LOG_AREA_MAX);
	BUG_ON(!desc || !log_offset);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	area = &pebi->current_log.area[area_type];

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "area_type %#x, area->write_offset %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  area_type, area->write_offset,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_peb_area_empty(pebi, area_type)) {
		SSDFS_DBG("area %#x is empty\n", area_type);
		return -ENODATA;
	}

	smap = &area->array;
	dmap = &pebi->cache;

	area_offset = SSDFS_LOCAL_LOG_OFFSET(log_offset);
	area_size = area->write_offset;

	desc->offset = cpu_to_le32(area_offset +
				(pebi->current_log.start_block * fsi->pagesize));

	desc->size = cpu_to_le32(area_size);

	if (area->has_metadata) {
		struct folio *folio;

		folio = ssdfs_folio_array_get_folio_locked(smap, 0);
		if (IS_ERR_OR_NULL(folio)) {
			SSDFS_ERR("fail to get folio of area %#x\n",
				  area_type);
			return -ERANGE;
		}

		kaddr = kmap_local_folio(folio, 0);
		desc->check.bytes = cpu_to_le16(blk_table_size);
		desc->check.flags = cpu_to_le16(SSDFS_CRC32);
		err = ssdfs_calculate_csum(&desc->check, kaddr, blk_table_size);
		kunmap_local(kaddr);
		ssdfs_folio_unlock(folio);
		ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

		if (unlikely(err)) {
			SSDFS_ERR("unable to calculate checksum: err %d\n",
				  err);
			return err;
		}

		err = ssdfs_folio_array_set_folio_dirty(smap, 0);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio dirty: err %d\n",
				  err);
			return err;
		}
	}

	folio_batch_init(&batch);

	folio_index = 0;

	blocks_count = area->write_offset + fsi->pagesize - 1;
	blocks_count >>= fsi->log_pagesize;

	folios_count = blocks_count << fsi->log_pagesize;
	folios_count /= smap->folio_size;

	while (folio_index < folios_count) {
		int i;

		range_len = min_t(pgoff_t,
				  (pgoff_t)SSDFS_EXTENT_LEN_MAX,
				  (pgoff_t)(folios_count - folio_index));
		end = folio_index + range_len - 1;

		err = ssdfs_folio_array_lookup_range(smap, &folio_index, end,
						     SSDFS_DIRTY_FOLIO_TAG,
						     SSDFS_EXTENT_LEN_MAX,
						     &batch);
		if (err == -ENOENT) {
			err = 0;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("NO MORE DIRTY FOLIOS: "
				  "start %lu, end %lu, "
				  "range_len %lu, folios_count %lu\n",
				  folio_index, end,
				  range_len, folios_count);
#endif /* CONFIG_SSDFS_DEBUG */

			goto finish_move_area_pages;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find any dirty folios: err %d\n",
				  err);
			return err;
		}

		for (i = 0; i < folio_batch_count(&batch); i++) {
			struct folio *folio1 = batch.folios[i], *folio2;
			pgoff_t src_index = folio1->index;
			pgoff_t dst_index;

			ssdfs_folio_lock(folio1);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  folio1, folio_ref_count(folio1));
#endif /* CONFIG_SSDFS_DEBUG */

			folio2 = ssdfs_folio_array_delete_folio(smap, src_index);
			if (IS_ERR_OR_NULL(folio2)) {
				err = !folio2 ? -ERANGE : PTR_ERR(folio2);
				SSDFS_ERR("fail to delete folio %lu: err %d\n",
					  src_index, err);
				goto finish_current_move;
			}

			WARN_ON(folio2 != folio1);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("cur_block %lu, write_offset %u, "
				  "i %d, batch_count %u\n",
				  log_offset->cur_block,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  i, folio_batch_count(&batch));
#endif /* CONFIG_SSDFS_DEBUG */

			dst_index = log_offset->cur_block << fsi->log_pagesize;
			dst_index += log_offset->offset_into_block;
			dst_index /= dmap->folio_size;

			folio1->index = dst_index;

			err = ssdfs_folio_array_add_folio(dmap, folio1,
							  dst_index);
			if (unlikely(err)) {
				SSDFS_ERR("fail to add folio %lu: err %d\n",
					  dst_index, err);
				goto finish_current_move;
			}

			if (folio_test_dirty(folio1)) {
				err = ssdfs_folio_array_set_folio_dirty(dmap,
								    dst_index);
				if (unlikely(err)) {
					SSDFS_ERR("fail to set folio dirty: "
						  "folio_index %lu, err %d\n",
						  dst_index, err);
					goto finish_current_move;
				}
			} else {
				err = -ERANGE;
				SSDFS_ERR("folio %d is not dirty\n", i);
				goto finish_current_move;
			}

			batch.folios[i] = NULL;

finish_current_move:
			ssdfs_folio_unlock(folio1);

			err = SSDFS_SHIFT_LOG_OFFSET(log_offset,
						     folio_size(folio1));
			if (unlikely(err)) {
				SSDFS_ERR("fail to shift log offset: "
					  "err %d\n", err);
				return err;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  folio1, folio_ref_count(folio1));
#endif /* CONFIG_SSDFS_DEBUG */

			if (unlikely(err)) {
				for (i = 0; i < folio_batch_count(&batch); i++) {
					struct folio *folio;

					folio = batch.folios[i];
					if (!folio)
						continue;
					ssdfs_folio_put(folio);
				}

				folio_batch_reinit(&batch);
				SSDFS_ERR("fail to move folio: "
					  "err %d\n", err);
				return err;
			}
		}

		folio_index += SSDFS_EXTENT_LEN_MAX;

		folio_batch_reinit(&batch);
		cond_resched();
	};

finish_move_area_pages:
	pebi->current_log.seg_flags |= SSDFS_AREA_TYPE2FLAG(area_type);

	return 0;
}

/*
 * ssdfs_peb_store_blk_desc_table() - try to store block descriptor table
 * @pebi: pointer on PEB object
 * @desc: descriptor of metadata area
 * @log_offset: current log offset [in|out]
 *
 * This function tries to store block descriptor into log's page cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - area is empty.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_blk_desc_table(struct ssdfs_peb_info *pebi,
				   struct ssdfs_metadata_descriptor *desc,
				   struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_area *area;
	struct ssdfs_fragment_desc *meta_desc;
	struct ssdfs_fragments_chain_header *chain_hdr;
	struct ssdfs_peb_temp_buffer *buf;
	int area_type = SSDFS_LOG_BLK_DESC_AREA;
	u16 flags;
	u16 fragments_count;
	size_t uncompr_size;
	size_t compr_size = 0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!desc || !log_offset);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	area = &pebi->current_log.area[area_type];
	chain_hdr = &area->metadata.area.blk_desc.table.chain_hdr;
	buf = &area->metadata.area.blk_desc.flush_buf;
	flags = pebi->current_log.blk2off_flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "area->write_offset %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  area->write_offset,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_peb_area_empty(pebi, area_type)) {
		SSDFS_DBG("area %#x is empty\n", area_type);
		return -ENODATA;
	}

	fragments_count = le16_to_cpu(chain_hdr->fragments_count);

	if (fragments_count == 0) {
		SSDFS_ERR("invalid fragments_count %u\n",
			  fragments_count);
		return -ERANGE;
	}

	meta_desc = ssdfs_peb_get_area_cur_frag_desc(pebi, area_type);
	if (IS_ERR(meta_desc)) {
		SSDFS_ERR("fail to get current fragment descriptor: "
			  "err %d\n",
			  (int)PTR_ERR(meta_desc));
		return PTR_ERR(meta_desc);
	} else if (!meta_desc) {
		err = -ERANGE;
		SSDFS_ERR("fail to get current fragment descriptor: "
			  "err %d\n",
			  err);
		return err;
	}

	uncompr_size = le16_to_cpu(meta_desc->uncompr_size);

	if (uncompr_size == 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("latest fragment of blk desc table is empty: "
			  "seg %llu, peb %llu, current_log.start_block %u, "
			  "area->write_offset %u, "
			  "cur_block %lu, write_offset %u\n",
			  pebi->pebc->parent_si->seg_id, pebi->peb_id,
			  pebi->current_log.start_block,
			  area->write_offset,
			  log_offset->cur_block,
			  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */
		fragments_count--;
		chain_hdr->fragments_count = cpu_to_le16(fragments_count);
		goto store_area_block_table;
	}

	if (flags & SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION) {
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!buf->ptr);

		if (buf->write_offset >= buf->size) {
			SSDFS_ERR("invalid request: "
				  "buf->write_offset %u, buf->size %zu\n",
				  buf->write_offset, buf->size);
			return -ERANGE;
		}
#endif /* CONFIG_SSDFS_DEBUG */

		meta_desc->flags = SSDFS_FRAGMENT_HAS_CSUM;

		if (uncompr_size > buf->size) {
			SSDFS_ERR("invalid state: "
				  "uncompr_size %zu > buf->size %zu\n",
				  uncompr_size, buf->size);
			return -ERANGE;
		}

		meta_desc->checksum = ssdfs_crc32_le(buf->ptr, uncompr_size);

		if (le32_to_cpu(meta_desc->checksum) == 0) {
			SSDFS_WARN("checksum is invalid: "
				   "seg %llu, peb %llu, bytes_count %zu\n",
				   pebi->pebc->parent_si->seg_id,
				   pebi->peb_id,
				   uncompr_size);
			return -ERANGE;
		}

		err = ssdfs_peb_compress_blk_descs_fragment(pebi,
							    uncompr_size,
							    &compr_size);
		if (err == -E2BIG) {
			err = 0;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment has been stored uncompressed: "
				  "size %zu\n", compr_size);
#endif /* CONFIG_SSDFS_DEBUG */
			meta_desc->type = SSDFS_DATA_BLK_DESC;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to compress blk desc fragment: "
				  "err %d\n", err);
			return err;
		}

		meta_desc->offset = cpu_to_le32(area->compressed_offset);

#ifdef CONFIG_SSDFS_DEBUG
		WARN_ON(compr_size > U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
		meta_desc->compr_size = cpu_to_le16((u16)compr_size);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("offset %u, compr_size %u, "
			  "uncompr_size %u, checksum %#x\n",
			  le32_to_cpu(meta_desc->offset),
			  le16_to_cpu(meta_desc->compr_size),
			  le16_to_cpu(meta_desc->uncompr_size),
			  le32_to_cpu(meta_desc->checksum));
#endif /* CONFIG_SSDFS_DEBUG */

		area->compressed_offset += compr_size;
		le32_add_cpu(&chain_hdr->compr_bytes, compr_size);
	}

store_area_block_table:
	err = ssdfs_peb_store_area_block_table(pebi, area_type, 0);
	if (unlikely(err)) {
		SSDFS_ERR("fail to store area's block table: "
			  "area %#x, err %d\n",
			  area_type, err);
		return err;
	}

	err = ssdfs_peb_copy_area_pages_into_cache(pebi, area_type,
						   desc, log_offset);
	if (unlikely(err)) {
		SSDFS_ERR("fail to move pages in the cache: err %d\n",
			  err);
		return err;
	}

	pebi->current_log.prev_log.blk_desc_bytes = le32_to_cpu(desc->size);
	return 0;
}

/*
 * ssdfs_make_dirty_rest_logical_block_space() - make dirty the whole logical block
 * @pebi: pointer on PEB object
 * @start_folio: index of starting folio
 */
static inline
int ssdfs_make_dirty_rest_logical_block_space(struct ssdfs_peb_info *pebi,
					      pgoff_t start_folio)
{
	struct ssdfs_fs_info *fsi;
	pgoff_t start_block, next_block;
	pgoff_t end_folio;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !pebi->pebc->parent_si);
	BUG_ON(!pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "start_folio %lu\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  start_folio);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	if (pebi->cache.folio_size < fsi->pagesize) {
		/*
		 * Continue logic
		 */
	} else if (pebi->cache.folio_size == fsi->pagesize) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("DO NOTHING: "
			  "folio_size %zu, page_size %u\n",
			  pebi->cache.folio_size,
			  fsi->pagesize);
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;
	} else
		BUG();

	start_block = start_folio * pebi->cache.folio_size;
	start_block >>= fsi->log_pagesize;
	next_block = start_block + 1;

	end_folio = next_block << fsi->log_pagesize;
	end_folio /= pebi->cache.folio_size;
	if (end_folio > 0)
		end_folio--;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_block %lu, next_block %lu, "
		  "start_folio %lu, end_folio %lu\n",
		  start_block, next_block,
		  start_folio, end_folio);
#endif /* CONFIG_SSDFS_DEBUG */

	while (start_folio <= end_folio) {
		struct folio *folio;

		folio = ssdfs_folio_array_grab_folio(&pebi->cache,
						     start_folio);
		if (IS_ERR_OR_NULL(folio)) {
			SSDFS_ERR("fail to get cache folio: index %lu\n",
				  start_folio);
			return -ENOMEM;
		}

		err = ssdfs_folio_array_set_folio_dirty(&pebi->cache,
							start_folio);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio dirty: "
				  "folio_index %lu, err %d\n",
				  start_folio, err);
			return err;
		}

		ssdfs_folio_unlock(folio);
		ssdfs_folio_put(folio);

		start_folio++;
	};

	return 0;
}

/*
 * ssdfs_peb_store_log_footer() - store log footer
 * @pebi: pointer on PEB object
 * @flags: log footer's flags
 * @hdr_desc: log footer's metadata descriptor in header
 * @lf_desc: log footer's metadata descriptors array
 * @array_size: count of items in array
 * @cur_segs: current segment IDs array
 * @cur_segs_size: size of segment IDs array size in bytes
 * @log_offset: current log offset [in|out]
 *
 * This function tries to store log footer into PEB's page cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - fail to allocate memory page.
 */
static
int ssdfs_peb_store_log_footer(struct ssdfs_peb_info *pebi,
				u32 flags,
				struct ssdfs_metadata_descriptor *hdr_desc,
				struct ssdfs_metadata_descriptor *lf_desc,
				size_t array_size,
				__le64 *cur_segs,
				size_t cur_segs_size,
				struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_log_footer *footer;
	struct folio *folio;
	size_t desc_size = sizeof(struct ssdfs_metadata_descriptor);
	size_t array_bytes = desc_size * array_size;
	pgoff_t start_block;
	pgoff_t lf_folio_index;
	int padding;
	u16 seg_type;
	u32 log_blocks;
	u32 area_offset, area_size;
	u64 last_log_time;
	u64 last_log_cno;
#ifdef CONFIG_SSDFS_DEBUG
	u16 prev_log_metadata_blocks;
#endif /* CONFIG_SSDFS_DEBUG */
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!hdr_desc || !lf_desc || !cur_segs);
	BUG_ON(!log_offset);
	BUG_ON(array_size != SSDFS_LOG_FOOTER_DESC_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	area_offset = SSDFS_LOCAL_LOG_OFFSET(log_offset);
	area_size = sizeof(struct ssdfs_log_footer);

	start_block = log_offset->cur_block;

	lf_folio_index = start_block << fsi->log_pagesize;
	lf_folio_index += log_offset->offset_into_block;
	lf_folio_index /= pebi->cache.folio_size;

	err = SSDFS_SHIFT_LOG_OFFSET(log_offset,
			max_t(u32, PAGE_SIZE, area_size));
	if (unlikely(err)) {
		SSDFS_ERR("fail to shift log offset: err %d\n", err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(flags & ~SSDFS_LOG_FOOTER_FLAG_MASK);
#endif /* CONFIG_SSDFS_DEBUG */

	log_blocks = (SSDFS_LOCAL_LOG_OFFSET(log_offset) + fsi->pagesize - 1);
	log_blocks /= fsi->pagesize;

	padding = start_block % pebi->log_blocks;
	padding = pebi->log_blocks - padding;
	padding--;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("area_offset %u, write_offset %u, "
		  "log_blocks %u, padding %d, "
		  "cur_block %lu, lf_folio_index %lu\n",
		  area_offset,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset),
		  log_blocks, padding,
		  start_block, lf_folio_index);

	prev_log_metadata_blocks = ssdfs_peb_prev_log_metadata_pages(pebi);

	if (padding > prev_log_metadata_blocks) {
		SSDFS_WARN("padding is big: "
			   "seg %llu, peb %llu, current_log.start_block %u, "
			   "folio_index %lu, write_offset %u, "
			   "prev_log (bmap_bytes %u, blk2off_bytes %u, "
			   "blk_desc_bytes %u), prev_log_metadata_blocks %u, "
			   "padding %d\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   pebi->current_log.start_block,
			   lf_folio_index,
			   SSDFS_LOCAL_LOG_OFFSET(log_offset),
			   pebi->current_log.prev_log.bmap_bytes,
			   pebi->current_log.prev_log.blk2off_bytes,
			   pebi->current_log.prev_log.blk_desc_bytes,
			   prev_log_metadata_blocks, padding);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	if (padding > 0) {
		u32 folios_count = padding *
				(fsi->pagesize / pebi->cache.folio_size);

		/*
		 * Align the log_pages.
		 */
		log_blocks += padding;
		area_offset = (log_blocks * fsi->pagesize) - fsi->pagesize;

		for (i = 0; i < folios_count; i++) {
			folio = ssdfs_folio_array_grab_folio(&pebi->cache,
							     lf_folio_index);
			if (IS_ERR_OR_NULL(folio)) {
				SSDFS_ERR("fail to get cache folio: index %lu\n",
					  lf_folio_index);
				return -ENOMEM;
			}

			__ssdfs_memset_folio(folio, 0, folio_size(folio),
					     0xFF, folio_size(folio));

			folio_mark_uptodate(folio);

			err = ssdfs_folio_array_set_folio_dirty(&pebi->cache,
								lf_folio_index);
			if (unlikely(err)) {
				SSDFS_ERR("fail to set folio dirty: "
					  "folio_index %lu, err %d\n",
					  lf_folio_index, err);
			}

			ssdfs_folio_unlock(folio);
			ssdfs_folio_put(folio);

			if (unlikely(err))
				return err;

			lf_folio_index++;
		}
	}

	folio = ssdfs_folio_array_grab_folio(&pebi->cache, lf_folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		SSDFS_ERR("fail to get cache folio: index %lu\n",
			  lf_folio_index);
		return -ENOMEM;
	}

	footer = kmap_local_folio(folio, 0);
	memset(footer, 0xFF, PAGE_SIZE);
	ssdfs_memcpy(footer->desc_array, 0, array_bytes,
		     lf_desc, 0, array_bytes,
		     array_bytes);

	last_log_time = pebi->current_log.last_log_time;
	last_log_cno = pebi->current_log.last_log_cno;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(pebi->peb_create_time > last_log_time);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_prepare_volume_state_info_for_commit(fsi, SSDFS_MOUNTED_FS,
							 cur_segs,
							 cur_segs_size,
							 last_log_time,
							 last_log_cno,
							 &footer->volume_state);

	if (!err) {
		seg_type = pebi->pebc->parent_si->seg_type;
		err = ssdfs_prepare_log_footer_for_commit(fsi,
							  seg_type,
							  fsi->pagesize,
							  log_blocks,
							  flags,
							  last_log_time,
							  last_log_cno,
							  footer);

		footer->peb_create_time = cpu_to_le64(pebi->peb_create_time);
	}

	if (!err) {
		hdr_desc->offset = cpu_to_le32(area_offset +
				(pebi->current_log.start_block * fsi->pagesize));
		hdr_desc->size = cpu_to_le32(area_size);

		ssdfs_memcpy(&hdr_desc->check,
			     0, sizeof(struct ssdfs_metadata_check),
			     &footer->volume_state.check,
			     0, sizeof(struct ssdfs_metadata_check),
			     sizeof(struct ssdfs_metadata_check));
	}

	flush_dcache_folio(folio);
	kunmap_local(footer);

	folio_mark_uptodate(folio);

	err = ssdfs_folio_array_set_folio_dirty(&pebi->cache, lf_folio_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set folio dirty: "
			  "folio_index %lu, err %d\n",
			  lf_folio_index, err);
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(err)) {
		SSDFS_CRIT("fail to store log footer: "
			   "seg %llu, peb %llu, current_log.start_block %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   pebi->current_log.start_block, err);
		return err;
	}

	pebi->current_log.seg_flags |= SSDFS_LOG_HAS_FOOTER;

	lf_folio_index++;

	err = ssdfs_make_dirty_rest_logical_block_space(pebi, lf_folio_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to make dirty the whole logical block: "
			  "err %d\n", err);
		return err;
	}

	start_block = lf_folio_index * pebi->cache.folio_size;
	start_block += fsi->pagesize - 1;
	start_block >>= fsi->log_pagesize;

	log_offset->cur_block = start_block;
	log_offset->offset_into_block = 0;

	return 0;
}

/*
 * ssdfs_extract_src_peb_migration_id() - prepare src PEB's migration_id
 * @pebi: pointer on PEB object
 * @prev_id: pointer on previous PEB's peb_migration_id [out]
 * @cur_id: pointer on current PEB's peb_migration_id [out]
 */
static inline
int ssdfs_extract_src_peb_migration_id(struct ssdfs_peb_info *pebi,
					u8 *prev_id, u8 *cur_id)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !pebi->pebc->src_peb);
	BUG_ON(!prev_id || !cur_id);
	BUG_ON(!rwsem_is_locked(&pebi->pebc->lock));
#endif /* CONFIG_SSDFS_DEBUG */

	*prev_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;
	*cur_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;

	if (pebi != pebi->pebc->src_peb) {
		SSDFS_ERR("pebi %p != src_peb %p\n",
			  pebi, pebi->pebc->src_peb);
		return -ERANGE;
	}

	*cur_id = ssdfs_get_peb_migration_id_checked(pebi);
	if (unlikely(*cur_id < 0)) {
		err = *cur_id;
		*cur_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;
		SSDFS_ERR("fail to get migration_id: "
			  "seg %llu, peb %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  err);
		return err;
	}

	*prev_id = ssdfs_define_prev_peb_migration_id(pebi);
	if (!is_peb_migration_id_valid(*prev_id)) {
		err = *prev_id;
		*prev_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;
		SSDFS_ERR("fail to define prev migration_id: "
			  "seg %llu, peb %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  err);
		return -ERANGE;
	}

	return 0;
}

/*
 * ssdfs_extract_dst_peb_migration_id() - prepare dst PEB's migration_id
 * @pebi: pointer on PEB object
 * @prev_id: pointer on previous PEB's peb_migration_id [out]
 * @cur_id: pointer on current PEB's peb_migration_id [out]
 */
static inline
int ssdfs_extract_dst_peb_migration_id(struct ssdfs_peb_info *pebi,
					u8 *prev_id, u8 *cur_id)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->src_peb || !pebi->pebc->dst_peb);
	BUG_ON(!prev_id || !cur_id);
	BUG_ON(!rwsem_is_locked(&pebi->pebc->lock));
#endif /* CONFIG_SSDFS_DEBUG */

	*prev_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;
	*cur_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;

	*cur_id = ssdfs_get_peb_migration_id_checked(pebi->pebc->dst_peb);
	if (unlikely(*cur_id < 0)) {
		err = *cur_id;
		*cur_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;
		SSDFS_ERR("fail to get migration_id: "
			  "seg %llu, peb %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  err);
		return err;
	}

	*prev_id = ssdfs_get_peb_migration_id_checked(pebi->pebc->src_peb);
	if (unlikely(*prev_id < 0)) {
		err = *prev_id;
		*prev_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;
		SSDFS_ERR("fail to get migration_id: "
			  "seg %llu, peb %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_store_peb_migration_id() - store peb_migration_id into header
 * @pebi: pointer on PEB object
 * @hdr: pointer on segment header [out]
 */
static
int ssdfs_store_peb_migration_id(struct ssdfs_peb_info *pebi,
				 struct ssdfs_segment_header *hdr)
{
	int items_state;
	u8 prev_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;
	u8 cur_id = SSDFS_PEB_UNKNOWN_MIGRATION_ID;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!rwsem_is_locked(&pebi->pebc->lock));

	SSDFS_DBG("seg %llu, peb %llu\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	items_state = atomic_read(&pebi->pebc->items_state);
	switch (items_state) {
	case SSDFS_PEB1_SRC_CONTAINER:
	case SSDFS_PEB2_SRC_CONTAINER:
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!pebi->pebc->src_peb || pebi->pebc->dst_peb);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_extract_src_peb_migration_id(pebi,
							 &prev_id,
							 &cur_id);
		if (unlikely(err)) {
			SSDFS_ERR("fail to extract peb_migration_id: "
				  "seg %llu, peb %llu, err %d\n",
				  pebi->pebc->parent_si->seg_id,
				  pebi->peb_id, err);
			return err;
		}
		break;

	case SSDFS_PEB1_DST_CONTAINER:
	case SSDFS_PEB2_DST_CONTAINER:
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(pebi->pebc->src_peb || !pebi->pebc->dst_peb);
#endif /* CONFIG_SSDFS_DEBUG */

		if (pebi != pebi->pebc->dst_peb) {
			SSDFS_ERR("pebi %p != dst_peb %p\n",
				  pebi, pebi->pebc->dst_peb);
			return -ERANGE;
		}

		cur_id = ssdfs_get_peb_migration_id_checked(pebi);
		if (unlikely(cur_id < 0)) {
			err = cur_id;
			SSDFS_ERR("fail to get migration_id: "
				  "seg %llu, peb %llu, err %d\n",
				  pebi->pebc->parent_si->seg_id,
				  pebi->peb_id,
				  err);
			return err;
		}
		break;

	case SSDFS_PEB1_SRC_PEB2_DST_CONTAINER:
	case SSDFS_PEB2_SRC_PEB1_DST_CONTAINER:
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!pebi->pebc->src_peb || !pebi->pebc->dst_peb);
#endif /* CONFIG_SSDFS_DEBUG */

		err = -ERANGE;

		if (pebi == pebi->pebc->src_peb) {
			err = ssdfs_extract_src_peb_migration_id(pebi,
								 &prev_id,
								 &cur_id);
		} else if (pebi == pebi->pebc->dst_peb) {
			err = ssdfs_extract_dst_peb_migration_id(pebi,
								 &prev_id,
								 &cur_id);
		}

		if (unlikely(err)) {
			SSDFS_ERR("fail to extract peb_migration_id: "
				  "seg %llu, peb %llu, err %d\n",
				  pebi->pebc->parent_si->seg_id,
				  pebi->peb_id, err);
			return err;
		}
		break;

	case SSDFS_PEB1_SRC_EXT_PTR_DST_CONTAINER:
	case SSDFS_PEB2_SRC_EXT_PTR_DST_CONTAINER:
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!pebi->pebc->src_peb || !pebi->pebc->dst_peb);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_extract_src_peb_migration_id(pebi,
							 &prev_id,
							 &cur_id);
		if (unlikely(err)) {
			SSDFS_ERR("fail to extract peb_migration_id: "
				  "seg %llu, peb %llu, err %d\n",
				  pebi->pebc->parent_si->seg_id,
				  pebi->peb_id, err);
			return err;
		}
		break;

	default:
		SSDFS_WARN("invalid items_state %#x\n",
			   items_state);
#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		return -ERANGE;
	}

	hdr->peb_migration_id[SSDFS_PREV_MIGRATING_PEB] = prev_id;
	hdr->peb_migration_id[SSDFS_CUR_MIGRATING_PEB] = cur_id;

	return 0;
}

/*
 * ssdfs_peb_store_log_header() - store log's header
 * @pebi: pointer on PEB object
 * @desc_array: pointer on descriptors array
 * @array_size: count of items in array
 * @write_offset: current write offset in log
 *
 * This function tries to store log's header in PEB's page cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_log_header(struct ssdfs_peb_info *pebi,
				struct ssdfs_metadata_descriptor *desc_array,
				size_t array_size,
				u32 write_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_header *hdr;
	struct folio *folio;
	size_t desc_size = sizeof(struct ssdfs_metadata_descriptor);
	size_t array_bytes = desc_size * array_size;
	u32 start_block;
	pgoff_t sg_folio_index;
	u32 seg_flags;
	u32 log_blocks;
	u16 seg_type;
	u64 last_log_time;
	u64 last_log_cno;
	u64 seg_id;
	u64 leb_id;
	u64 peb_id;
	u64 src_peb_id = U64_MAX;
	u64 dst_peb_id = U64_MAX;
	u64 relation_peb_id = U64_MAX;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!desc_array);
	BUG_ON(array_size != SSDFS_SEG_HDR_DESC_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  write_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(pebi->pebc->parent_si->seg_type > SSDFS_LAST_KNOWN_SEG_TYPE);
	BUG_ON(pebi->current_log.seg_flags & ~SSDFS_SEG_HDR_FLAG_MASK);
	BUG_ON(write_offset % PAGE_SIZE);
	BUG_ON((write_offset >> fsi->log_pagesize) > pebi->log_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	seg_type = pebi->pebc->parent_si->seg_type;
	log_blocks = pebi->log_blocks;
	seg_flags = pebi->current_log.seg_flags;

	start_block = pebi->current_log.start_block;

	sg_folio_index = start_block << fsi->log_pagesize;
	sg_folio_index /= pebi->cache.folio_size;

	folio = ssdfs_folio_array_get_folio_locked(&pebi->cache,
						   sg_folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		SSDFS_ERR("fail to get cache folio: index %lu\n",
			  sg_folio_index);
		return -ERANGE;
	}

	hdr = kmap_local_folio(folio, 0);

	ssdfs_memcpy(hdr->desc_array, 0, array_bytes,
		     desc_array, 0, array_bytes,
		     array_bytes);

	ssdfs_create_volume_header(fsi, &hdr->volume_hdr);

	err = ssdfs_prepare_volume_header_for_commit(fsi, &hdr->volume_hdr);
	if (unlikely(err))
		goto finish_segment_header_preparation;

	err = ssdfs_store_peb_migration_id(pebi, hdr);
	if (unlikely(err))
		goto finish_segment_header_preparation;

	hdr->peb_create_time = cpu_to_le64(pebi->peb_create_time);

	last_log_time = pebi->current_log.last_log_time;
	last_log_cno = pebi->current_log.last_log_cno;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, "
		  "peb_create_time %llx, last_log_time %llx\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  pebi->peb_create_time,
		  last_log_time);

	BUG_ON(pebi->peb_create_time > last_log_time);
#endif /* CONFIG_SSDFS_DEBUG */

	seg_id = pebi->pebc->parent_si->seg_id;
	leb_id = ssdfs_get_leb_id_for_peb_index(fsi, seg_id, pebi->peb_index);
	peb_id = pebi->peb_id;

	if (pebi->pebc->src_peb)
		src_peb_id = pebi->pebc->src_peb->peb_id;

	if (pebi->pebc->dst_peb)
		dst_peb_id = pebi->pebc->dst_peb->peb_id;

	if (dst_peb_id == peb_id)
		relation_peb_id = src_peb_id;

	err = ssdfs_prepare_segment_header_for_commit(fsi,
						      seg_id,
						      leb_id,
						      peb_id,
						      relation_peb_id,
						      log_blocks,
						      seg_type,
						      seg_flags,
						      last_log_time,
						      last_log_cno,
						      hdr);
	if (unlikely(err))
		goto finish_segment_header_preparation;

finish_segment_header_preparation:
	flush_dcache_folio(folio);
	kunmap_local(hdr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(err)) {
		SSDFS_CRIT("fail to store segment header: "
			   "seg %llu, peb %llu, current_log.start_block %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   pebi->current_log.start_block, err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_peb_flush_current_log_dirty_pages() - flush log's dirty pages
 * @pebi: pointer on PEB object
 * @write_offset: current write offset in log
 *
 * This function tries to flush the current log's dirty pages.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_flush_current_log_dirty_pages(struct ssdfs_peb_info *pebi,
					    u32 write_offset)
{
	struct ssdfs_fs_info *fsi;
	loff_t peb_offset;
	struct folio_batch batch;
	u32 log_bytes, written_bytes;
	u32 log_start_off;
	unsigned flushed_folios;
	u16 seg_type;
	u8 write_stream;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(write_offset == 0);
	BUG_ON(write_offset % PAGE_SIZE);
	BUG_ON(!pebi->pebc->parent_si->fsi->devops);
	BUG_ON(!pebi->pebc->parent_si->fsi->devops->write_blocks);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  write_offset);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	seg_type = pebi->pebc->parent_si->seg_type;
	write_stream = ssdfs_seg2fdp_stream(fsi, seg_type);
	folio_batch_init(&batch);

	peb_offset = (pebi->peb_id * fsi->pages_per_peb) << fsi->log_pagesize;

	log_bytes = write_offset;
	log_start_off = pebi->current_log.start_block << fsi->log_pagesize;
	written_bytes = 0;
	flushed_folios = 0;

	while (written_bytes < log_bytes) {
		pgoff_t index, end;
		unsigned i;
		u32 write_size;
		loff_t iter_write_offset;
		u32 batch_bytes;
		pgoff_t written_folios = 0;

		index = pebi->current_log.start_block << fsi->log_pagesize;
		index /= pebi->cache.folio_size;
		index += flushed_folios;

		end = (pgoff_t)pebi->current_log.start_block + pebi->log_blocks;
		end <<= fsi->log_pagesize;
		end /= pebi->cache.folio_size;
		end = min_t(pgoff_t, end, (pgoff_t)(index + SSDFS_EXTENT_LEN_MAX));

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("index %lu, end %lu\n",
			  index, end);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_folio_array_lookup_range(&pebi->cache,
						     &index, end,
						     SSDFS_DIRTY_FOLIO_TAG,
						     SSDFS_EXTENT_LEN_MAX,
						     &batch);
		if (unlikely(err)) {
			SSDFS_ERR("fail to find dirty folios: "
				  "index %lu, end %lu, err %d\n",
				  index, end, err);
			return -ERANGE;
		}

		batch_bytes = (u32)folio_batch_count(&batch) *
						pebi->cache.folio_size;

		write_size = min_t(u32, batch_bytes,
				   log_bytes - written_bytes);

		if ((written_bytes + write_size) > log_bytes) {
			folio_batch_reinit(&batch);
			SSDFS_ERR("written_bytes %u > log_bytes %u\n",
				  written_bytes + write_size,
				  log_bytes);
			return -ERANGE;
		}

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(write_size % PAGE_SIZE);
		BUG_ON(written_bytes % PAGE_SIZE);

		for (i = 1; i < folio_batch_count(&batch); i++) {
			struct folio *folio1, *folio2;
			u32 mem_pages_per_folio;

			folio1 = batch.folios[i - 1];
			folio2 = batch.folios[i];

			mem_pages_per_folio = folio_size(folio1) >> PAGE_SHIFT;

			if ((folio1->index + mem_pages_per_folio) !=
								folio2->index) {
				SSDFS_ERR("not contiguous log: "
					  "folio_index1 %lu, folio_index2 %lu\n",
					  folio1->index,
					  folio2->index);
			}
		}
#endif /* CONFIG_SSDFS_DEBUG */

		iter_write_offset = peb_offset + log_start_off;
		iter_write_offset += written_bytes;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("iter_write_offset %llu, write_size %u\n",
			  iter_write_offset, write_size);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_CHECK_LOGICAL_BLOCK_EMPTYNESS
		for (i = 0; i < folio_batch_count(&batch); i++) {
			u64 byte_offset;

			if (!fsi->devops->can_write_block) {
				SSDFS_DBG("can_write_block is not supported\n");
				break;
			}

			byte_offset = iter_write_offset;
			byte_offset += i * pebi->cache.folio_size;

			err = fsi->devops->can_write_block(fsi->sb,
							pebi->cache.folio_size,
							byte_offset, true);
			if (err) {
				ssdfs_fs_error(fsi->sb,
					__FILE__, __func__, __LINE__,
					"offset %llu err %d\n",
					byte_offset, err);
			}
		}
#endif /* CONFIG_SSDFS_CHECK_LOGICAL_BLOCK_EMPTYNESS */

		err = fsi->devops->write_blocks(fsi->sb, iter_write_offset,
						&batch, write_stream);
		if (unlikely(err)) {
			folio_batch_reinit(&batch);
			SSDFS_ERR("fail to flush folio batch: "
				  "iter_write_offset %llu, write_size %u, "
				  "err %d\n",
				  iter_write_offset, write_size, err);
			return err;
		}

		written_folios = (write_size + pebi->cache.folio_size - 1);
		written_folios /= pebi->cache.folio_size;

		for (i = 0; i < folio_batch_count(&batch); i++) {
			struct folio *folio = batch.folios[i];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			if (i < written_folios) {
				ssdfs_folio_lock(folio);
				folio_clear_uptodate(folio);
				batch.folios[i] = NULL;
				ssdfs_folio_unlock(folio);
			} else {
				ssdfs_folio_lock(folio);
				batch.folios[i] = NULL;
				ssdfs_folio_unlock(folio);
			}
		}

		end = index + written_folios - 1;
		err = ssdfs_folio_array_clear_dirty_range(&pebi->cache,
							  index,
							  end);
		if (unlikely(err)) {
			SSDFS_ERR("fail to clean dirty folios: "
				  "start %lu, end %lu, err %d\n",
				  index, end, err);
		}

		err = ssdfs_folio_array_release_folios(&pebi->cache,
							&index, end);
		if (unlikely(err)) {
			SSDFS_ERR("fail to release folios: "
				  "seg_id %llu, peb_id %llu, "
				  "start %lu, end %lu, err %d\n",
				  pebi->pebc->parent_si->seg_id,
				  pebi->peb_id, index, end, err);
		}

		written_bytes += write_size;
		flushed_folios += written_folios;

		folio_batch_reinit(&batch);
		cond_resched();
	};

#ifdef CONFIG_SSDFS_DEBUG
	if (atomic_read(&pebi->cache.state) == SSDFS_FOLIO_ARRAY_DIRTY) {
		SSDFS_DBG("seg %llu, peb_index %u, "
			  "peb_id %llu, peb_type %#x\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->pebc->peb_index,
			  pebi->peb_id,
			  pebi->pebc->peb_type);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_peb_commit_log_payload() - commit payload of the log
 * @pebi: pointer on PEB object
 * @hdr_desc: log header's metadata descriptors array
 * @log_has_data: does log contain data? [out]
 * @log_offset: current log offset [in|out]
 */
static
int ssdfs_peb_commit_log_payload(struct ssdfs_peb_info *pebi,
				 struct ssdfs_metadata_descriptor *hdr_desc,
				 bool *log_has_data,
				 struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_metadata_descriptor *cur_hdr_desc;
	int area_type;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!hdr_desc || !log_offset || !log_has_data);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	*log_has_data = false;

	cur_hdr_desc = &hdr_desc[SSDFS_BLK_BMAP_INDEX];
	err = ssdfs_peb_store_block_bmap(pebi, cur_hdr_desc,
					 log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to store block bitmap: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset->cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(log_offset),
			   err);
		goto finish_commit_payload;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0001-payload: cur_block %lu, write_offset %u\n",
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	cur_hdr_desc = &hdr_desc[SSDFS_OFF_TABLE_INDEX];
	err = ssdfs_peb_store_offsets_table(pebi, cur_hdr_desc,
					    log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to store offsets table: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset->cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(log_offset),
			   err);
		goto finish_commit_payload;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0002-payload: cur_block %lu, write_offset %u\n",
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	area_type = SSDFS_LOG_BLK_DESC_AREA;
	cur_hdr_desc = &hdr_desc[SSDFS_AREA_TYPE2INDEX(area_type)];
	err = ssdfs_peb_store_blk_desc_table(pebi, cur_hdr_desc,
					     log_offset);
	if (err == -ENODATA) {
		err = 0;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("block descriptor area is absent: "
			   "seg %llu, peb %llu, "
			   "cur_block %lu, write_offset %u\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset->cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */
	} else if (unlikely(err)) {
		SSDFS_CRIT("fail to store block descriptors table: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset->cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(log_offset),
			   err);
		goto finish_commit_payload;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0003-payload: cur_block %lu, write_offset %u\n",
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	area_type = SSDFS_LOG_DIFFS_AREA;
	cur_hdr_desc = &hdr_desc[SSDFS_AREA_TYPE2INDEX(area_type)];
	err = ssdfs_peb_copy_area_pages_into_cache(pebi,
						   area_type,
						   cur_hdr_desc,
						   log_offset);
	if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("Diff area has no data\n");
#endif /* CONFIG_SSDFS_DEBUG */
		err = 0;
	} else if (unlikely(err)) {
		SSDFS_CRIT("fail to move the area %d into PEB cache: "
			   "seg %llu, peb %llu, cur_block %lu, "
			   "write_offset %u, err %d\n",
			   area_type, pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset->cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(log_offset),
			   err);
		goto finish_commit_payload;
	} else
		*log_has_data = true;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0004-payload: cur_block %lu, write_offset %u\n",
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	area_type = SSDFS_LOG_JOURNAL_AREA;
	cur_hdr_desc = &hdr_desc[SSDFS_AREA_TYPE2INDEX(area_type)];
	err = ssdfs_peb_copy_area_pages_into_cache(pebi,
						   area_type,
						   cur_hdr_desc,
						   log_offset);
	if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("Journal area has no data\n");
#endif /* CONFIG_SSDFS_DEBUG */
		err = 0;
	} else if (unlikely(err)) {
		SSDFS_CRIT("fail to move the area %d into PEB cache: "
			   "seg %llu, peb %llu, cur_block %lu, "
			   "write_offset %u, err %d\n",
			   area_type, pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset->cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(log_offset),
			   err);
		goto finish_commit_payload;
	} else
		*log_has_data = true;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0005-payload: cur_block %lu, write_offset %u\n",
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	if (IS_SSDFS_LOG_OFFSET_UNALIGNED(log_offset)) {
		pgoff_t start_block;
		pgoff_t start_folio;

		start_block = log_offset->cur_block;

		start_folio = start_block << fsi->log_pagesize;
		start_folio += log_offset->offset_into_block;
		start_folio /= pebi->cache.folio_size;

		err = ssdfs_make_dirty_rest_logical_block_space(pebi,
								start_folio);
		if (unlikely(err)) {
			SSDFS_ERR("fail to make dirty the whole logical block: "
				  "cur_block %lu, write_offset %u, err %d\n",
				  log_offset->cur_block,
				  SSDFS_LOCAL_LOG_OFFSET(log_offset),
				  err);
				goto finish_commit_payload;
		}

		SSDFS_ALIGN_LOG_OFFSET(log_offset);
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0006-payload: cur_block %lu, write_offset %u\n",
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	area_type = SSDFS_LOG_MAIN_AREA;
	cur_hdr_desc = &hdr_desc[SSDFS_AREA_TYPE2INDEX(area_type)];
	err = ssdfs_peb_move_area_pages_into_cache(pebi,
						   area_type,
						   cur_hdr_desc,
						   log_offset);
	if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("Main area has no data\n");
#endif /* CONFIG_SSDFS_DEBUG */
		err = 0;
	} else if (unlikely(err)) {
		SSDFS_CRIT("fail to move the area %d into PEB cache: "
			   "seg %llu, peb %llu, cur_block %lu, "
			   "write_offset %u, err %d\n",
			   area_type, pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset->cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(log_offset),
			   err);
		goto finish_commit_payload;
	} else
		*log_has_data = true;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0007-payload: cur_block %lu, write_offset %u\n",
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

finish_commit_payload:
	return err;
}

/*
 * ssdfs_peb_check_log_end() - check that committed log is inside of its space
 * @pebi: pointer on PEB object
 * @log_strategy: strategy of committed log
 * @log_offset: offset after the last stored block of the log
 * @start_block: first block of the committed log
 * @blocks_per_peb: number of blocks in PEB
 *
 * The log cannot cross the boundary of the log_blocks window and
 * the end of the PEB. Otherwise, the log overwrites the space of
 * the next log or the next PEB.
 */
static inline
void ssdfs_peb_check_log_end(struct ssdfs_peb_info *pebi,
			     int log_strategy,
			     struct ssdfs_peb_log_offset *log_offset,
			     u32 start_block, u32 blocks_per_peb)
{
	u32 end_block;
	u32 window_end;

	if (pebi->log_blocks == 0)
		return;

	end_block = log_offset->cur_block;
	if (log_offset->offset_into_block)
		end_block++;

	window_end = (start_block / pebi->log_blocks + 1) * pebi->log_blocks;

	if (end_block <= window_end && end_block <= blocks_per_peb)
		return;

	SSDFS_ERR("log crosses the boundary: "
		  "seg %llu, peb %llu, log_strategy %#x, log_blocks %u, "
		  "start_block %u, end_block %u, window_end %u, "
		  "blocks_per_peb %u, sequence_id %d\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  log_strategy, pebi->log_blocks, start_block,
		  end_block, window_end, blocks_per_peb,
		  atomic_read(&pebi->current_log.sequence_id));
}

/*
 * ssdfs_peb_define_next_log_start() - define start of the next log
 * @pebi: pointer on PEB object
 * @log_strategy: strategy in log creation
 * @log_offset: current log offset [in|out]
 */
static
void ssdfs_peb_define_next_log_start(struct ssdfs_peb_info *pebi,
				     int log_strategy,
				     struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	u16 blocks_diff;
	u16 rest_free_blocks = 0;
	u32 blocks_per_peb;
	u32 old_start_block;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !log_offset);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, log_strategy %#x, "
		  "current_log.start_block %u, "
		  "cur_block %lu, write_offset %u, "
		  "current_log.free_data_blocks %u, "
		  "sequence_id %d\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  log_strategy,
		  pebi->current_log.start_block,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset),
		  pebi->current_log.free_data_blocks,
		  atomic_read(&pebi->current_log.sequence_id));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	old_start_block = pebi->current_log.start_block;

	blocks_per_peb = min_t(u32, fsi->leb_pages_capacity,
				   fsi->peb_pages_capacity);

	ssdfs_peb_check_log_end(pebi, log_strategy, log_offset,
				old_start_block, blocks_per_peb);

	switch (log_strategy) {
	case SSDFS_START_PARTIAL_LOG:
	case SSDFS_CONTINUE_PARTIAL_LOG:
		pebi->current_log.start_block = log_offset->cur_block;
		rest_free_blocks = pebi->log_blocks -
				(log_offset->cur_block % pebi->log_blocks);
		pebi->current_log.free_data_blocks = rest_free_blocks;
		atomic_inc(&pebi->current_log.sequence_id);
		WARN_ON(pebi->current_log.free_data_blocks == 0);

#ifdef CONFIG_SSDFS_CHECK_LOGICAL_BLOCK_EMPTYNESS
		if (fsi->devops->can_write_block) {
			loff_t peb_offset;
			u64 byte_offset;
			u32 log_start_off;
			int err;

			peb_offset = pebi->peb_id * fsi->pages_per_peb;
			peb_offset <<= fsi->log_pagesize;

			log_start_off = pebi->current_log.start_block;
			log_start_off <<= fsi->log_pagesize;

			byte_offset = peb_offset + log_start_off;

			err = fsi->devops->can_write_block(fsi->sb,
							   fsi->pagesize,
							   byte_offset,
							   true);
			if (err) {
				SSDFS_WARN("offset %llu err %d\n",
					   byte_offset, err);
			}
		}
#endif /* CONFIG_SSDFS_CHECK_LOGICAL_BLOCK_EMPTYNESS */
		break;

	case SSDFS_FINISH_PARTIAL_LOG:
	case SSDFS_FINISH_FULL_LOG:
		if (log_offset->cur_block % pebi->log_blocks) {
			log_offset->cur_block += pebi->log_blocks - 1;
			log_offset->cur_block =
				(log_offset->cur_block / pebi->log_blocks) *
					pebi->log_blocks;
			log_offset->offset_into_block = 0;
		}

		pebi->current_log.start_block = log_offset->cur_block;

		if (pebi->current_log.start_block >= blocks_per_peb) {
			pebi->current_log.free_data_blocks = 0;
		} else {
			blocks_diff = blocks_per_peb;
			blocks_diff -= pebi->current_log.start_block;

			pebi->current_log.free_data_blocks =
				min_t(u16, pebi->log_blocks, blocks_diff);
		}

		atomic_set(&pebi->current_log.sequence_id, 0);
		break;

	default:
		BUG();
		break;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebi->current_log.start_block %u, "
		  "current_log.free_data_blocks %u, "
		  "sequence_id %d\n",
		  pebi->current_log.start_block,
		  pebi->current_log.free_data_blocks,
		  atomic_read(&pebi->current_log.sequence_id));
#endif /* CONFIG_SSDFS_DEBUG */

	if (old_start_block >= pebi->current_log.start_block) {
		SSDFS_ERR("old_start_block %u >= current_log.start_block %u, "
			  "seg %llu, peb %llu, log_strategy %#x\n",
			  old_start_block,
			  pebi->current_log.start_block,
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  log_strategy);
		BUG();
	}
}

/*
 * ssdfs_peb_store_pl_header_like_footer() - store partial log's header
 * @pebi: pointer on PEB object
 * @flags: partial log header's flags
 * @hdr_desc: partial log header's metadata descriptor in segment header
 * @plh_desc: partial log header's metadata descriptors array
 * @array_size: count of items in array
 * @log_offset: current log offset [in|out]
 *
 * This function tries to store the partial log's header
 * in the end of the log (instead of footer).
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_pl_header_like_footer(struct ssdfs_peb_info *pebi,
				    u32 flags,
				    struct ssdfs_metadata_descriptor *hdr_desc,
				    struct ssdfs_metadata_descriptor *plh_desc,
				    size_t array_size,
				    struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_partial_log_header *pl_hdr;
	struct folio *folio;
	pgoff_t start_block;
	pgoff_t plh_folio_index;
	u32 log_blocks;
	size_t desc_size = sizeof(struct ssdfs_metadata_descriptor);
	size_t array_bytes = desc_size * array_size;
	u32 area_offset, area_size;
	u16 seg_type;
	int sequence_id;
	u64 last_log_time;
	u64 last_log_cno;
	u64 seg_id;
	u64 leb_id;
	u64 peb_id;
	u64 src_peb_id = U64_MAX;
	u64 dst_peb_id = U64_MAX;
	u64 relation_peb_id = U64_MAX;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!hdr_desc || !plh_desc || !log_offset);
	BUG_ON(array_size != SSDFS_SEG_HDR_DESC_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;
	seg_type = pebi->pebc->parent_si->seg_type;

	sequence_id = atomic_read(&pebi->current_log.sequence_id);
	if (sequence_id < 0 || sequence_id >= INT_MAX) {
		SSDFS_ERR("invalid sequence_id %d\n", sequence_id);
		return -ERANGE;
	}

	start_block = log_offset->cur_block;

	plh_folio_index = start_block << fsi->log_pagesize;
	plh_folio_index += log_offset->offset_into_block;
	plh_folio_index /= pebi->cache.folio_size;

	area_offset = SSDFS_LOCAL_LOG_OFFSET(log_offset);
	area_size = sizeof(struct ssdfs_partial_log_header);

	err = SSDFS_SHIFT_LOG_OFFSET(log_offset,
			max_t(u32, PAGE_SIZE, area_size));
	if (unlikely(err)) {
		SSDFS_ERR("fail to shift log offset: err %d\n", err);
		return err;
	}

	log_blocks = (SSDFS_LOCAL_LOG_OFFSET(log_offset) + fsi->pagesize - 1);
	log_blocks /= fsi->pagesize;

	folio = ssdfs_folio_array_grab_folio(&pebi->cache, plh_folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		SSDFS_ERR("fail to get cache folio: index %lu\n",
			  plh_folio_index);
		return -ENOMEM;
	}

	pl_hdr = kmap_local_folio(folio, 0);
	memset(pl_hdr, 0xFF, PAGE_SIZE);
	ssdfs_memcpy(pl_hdr->desc_array, 0, array_bytes,
		     plh_desc, 0, array_bytes,
		     array_bytes);

	pl_hdr->peb_create_time = cpu_to_le64(pebi->peb_create_time);

	last_log_time = pebi->current_log.last_log_time;
	last_log_cno = pebi->current_log.last_log_cno;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, "
		  "peb_create_time %llx, last_log_time %llx\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  pebi->peb_create_time,
		  last_log_time);

	if (pebi->peb_create_time > last_log_time) {
		SSDFS_ERR("seg %llu, peb %llu, "
			  "peb_create_time %llx, last_log_time %llx\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  pebi->peb_create_time,
			  last_log_time);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	seg_id = pebi->pebc->parent_si->seg_id;
	leb_id = ssdfs_get_leb_id_for_peb_index(fsi, seg_id, pebi->peb_index);
	peb_id = pebi->peb_id;

	if (pebi->pebc->src_peb)
		src_peb_id = pebi->pebc->src_peb->peb_id;

	if (pebi->pebc->dst_peb)
		dst_peb_id = pebi->pebc->dst_peb->peb_id;

	if (dst_peb_id == peb_id)
		relation_peb_id = src_peb_id;

	err = ssdfs_prepare_partial_log_header_for_commit(fsi,
							  sequence_id,
							  seg_id,
							  leb_id,
							  peb_id,
							  relation_peb_id,
							  log_blocks,
							  seg_type, flags,
							  last_log_time,
							  last_log_cno,
							  pl_hdr);

	if (!err) {
		hdr_desc->offset = cpu_to_le32(area_offset +
				(pebi->current_log.start_block * fsi->pagesize));
		hdr_desc->size = cpu_to_le32(area_size);

		ssdfs_memcpy(&hdr_desc->check,
			     0, sizeof(struct ssdfs_metadata_check),
			     &pl_hdr->check,
			     0, sizeof(struct ssdfs_metadata_check),
			     sizeof(struct ssdfs_metadata_check));
	}

	flush_dcache_folio(folio);
	kunmap_local(pl_hdr);

	folio_mark_uptodate(folio);

	err = ssdfs_folio_array_set_folio_dirty(&pebi->cache, plh_folio_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set folio dirty: "
			  "folio_index %lu, err %d\n",
			  plh_folio_index, err);
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(err)) {
		SSDFS_CRIT("fail to store partial log header: "
			   "seg %llu, peb %llu, current_log.start_block %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   pebi->current_log.start_block, err);
		return err;
	}

	plh_folio_index++;

	err = ssdfs_make_dirty_rest_logical_block_space(pebi, plh_folio_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to make dirty the whole logical block: "
			  "err %d\n", err);
		return err;
	}

	start_block = plh_folio_index * pebi->cache.folio_size;
	start_block += fsi->pagesize - 1;
	start_block >>= fsi->log_pagesize;

	log_offset->cur_block = start_block;
	log_offset->offset_into_block = 0;

	pebi->current_log.seg_flags |=
		SSDFS_LOG_IS_PARTIAL |
		SSDFS_LOG_HAS_PARTIAL_HEADER |
		SSDFS_PARTIAL_HEADER_INSTEAD_FOOTER;

	return 0;
}

/*
 * ssdfs_peb_store_pl_header_like_header() - store partial log's header
 * @pebi: pointer on PEB object
 * @flags: partial log header's flags
 * @plh_desc: partial log header's metadata descriptors array
 * @array_size: count of items in array
 * @log_offset: current log offset [in|out]
 *
 * This function tries to store the partial log's header
 * in the beginning of the log.
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_pl_header_like_header(struct ssdfs_peb_info *pebi,
				    u32 flags,
				    struct ssdfs_metadata_descriptor *plh_desc,
				    size_t array_size,
				    struct ssdfs_peb_log_offset *log_offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_partial_log_header *pl_hdr;
	struct folio *folio;
	size_t desc_size = sizeof(struct ssdfs_metadata_descriptor);
	size_t array_bytes = desc_size * array_size;
	pgoff_t start_block;
	pgoff_t plh_folio_index;
	u32 seg_flags;
	u32 log_blocks;
	u16 seg_type;
	int sequence_id;
	u64 last_log_time;
	u64 last_log_cno;
	u64 seg_id;
	u64 leb_id;
	u64 peb_id;
	u64 src_peb_id = U64_MAX;
	u64 dst_peb_id = U64_MAX;
	u64 relation_peb_id = U64_MAX;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!plh_desc || !log_offset);
	BUG_ON(array_size != SSDFS_SEG_HDR_DESC_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(pebi->pebc->parent_si->seg_type > SSDFS_LAST_KNOWN_SEG_TYPE);
	BUG_ON(SSDFS_LOCAL_LOG_OFFSET(log_offset) % PAGE_SIZE);
	BUG_ON((SSDFS_LOCAL_LOG_OFFSET(log_offset) >> fsi->log_pagesize) >
							    pebi->log_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	sequence_id = atomic_read(&pebi->current_log.sequence_id);
	if (sequence_id < 0 || sequence_id >= INT_MAX) {
		SSDFS_ERR("invalid sequence_id %d\n", sequence_id);
		return -ERANGE;
	}

	start_block = pebi->current_log.start_block;

	plh_folio_index = start_block << fsi->log_pagesize;
	plh_folio_index += log_offset->offset_into_block;
	plh_folio_index /= pebi->cache.folio_size;

	seg_type = pebi->pebc->parent_si->seg_type;
	seg_flags = pebi->current_log.seg_flags;

	log_blocks = (SSDFS_LOCAL_LOG_OFFSET(log_offset) + fsi->pagesize - 1);
	log_blocks /= fsi->pagesize;

	folio = ssdfs_folio_array_get_folio_locked(&pebi->cache,
						   plh_folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		SSDFS_ERR("fail to get cache folio: index %lu\n",
			  plh_folio_index);
		return -ERANGE;
	}

	pl_hdr = kmap_local_folio(folio, 0);

	ssdfs_memcpy(pl_hdr->desc_array, 0, array_bytes,
		     plh_desc, 0, array_bytes,
		     array_bytes);

	pl_hdr->peb_create_time = cpu_to_le64(pebi->peb_create_time);

	last_log_time = pebi->current_log.last_log_time;
	last_log_cno = pebi->current_log.last_log_cno;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb %llu, "
		  "peb_create_time %llx, last_log_time %llx\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  pebi->peb_create_time,
		  last_log_time);

	BUG_ON(pebi->peb_create_time > last_log_time);
#endif /* CONFIG_SSDFS_DEBUG */

	seg_id = pebi->pebc->parent_si->seg_id;
	leb_id = ssdfs_get_leb_id_for_peb_index(fsi, seg_id, pebi->peb_index);
	peb_id = pebi->peb_id;

	if (pebi->pebc->src_peb)
		src_peb_id = pebi->pebc->src_peb->peb_id;

	if (pebi->pebc->dst_peb)
		dst_peb_id = pebi->pebc->dst_peb->peb_id;

	if (dst_peb_id == peb_id)
		relation_peb_id = src_peb_id;

	err = ssdfs_prepare_partial_log_header_for_commit(fsi,
							  sequence_id,
							  seg_id,
							  leb_id,
							  peb_id,
							  relation_peb_id,
							  log_blocks,
							  seg_type,
							  flags | seg_flags,
							  last_log_time,
							  last_log_cno,
							  pl_hdr);
	if (unlikely(err))
		goto finish_pl_header_preparation;

finish_pl_header_preparation:
	flush_dcache_folio(folio);
	kunmap_local(pl_hdr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(err)) {
		SSDFS_CRIT("fail to store partial log header: "
			   "seg %llu, peb %llu, current_log.start_block %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   pebi->current_log.start_block, err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_peb_store_partial_log_header() - store partial log's header
 * @pebi: pointer on PEB object
 * @flags: partial log header's flags
 * @hdr_desc: partial log header's metadata descriptor in segment header
 * @plh_desc: partial log header's metadata descriptors array
 * @array_size: count of items in array
 * @log_offset: current log offset [in|out]
 *
 * This function tries to store the partial log's header.
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_store_partial_log_header(struct ssdfs_peb_info *pebi, u32 flags,
				    struct ssdfs_metadata_descriptor *hdr_desc,
				    struct ssdfs_metadata_descriptor *plh_desc,
				    size_t array_size,
				    struct ssdfs_peb_log_offset *log_offset)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!plh_desc || !log_offset);
	BUG_ON(array_size != SSDFS_SEG_HDR_DESC_MAX);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u, "
		  "cur_block %lu, write_offset %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block,
		  log_offset->cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	if (hdr_desc) {
		return ssdfs_peb_store_pl_header_like_footer(pebi, flags,
							     hdr_desc,
							     plh_desc,
							     array_size,
							     log_offset);
	} else {
		return ssdfs_peb_store_pl_header_like_header(pebi, flags,
							     plh_desc,
							     array_size,
							     log_offset);
	}
}

/*
 * ssdfs_peb_commit_first_partial_log() - commit first partial log
 * @pebi: pointer on PEB object
 *
 * This function tries to commit the first partial log.
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_commit_first_partial_log(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_metadata_descriptor hdr_desc[SSDFS_SEG_HDR_DESC_MAX];
	struct ssdfs_metadata_descriptor plh_desc[SSDFS_SEG_HDR_DESC_MAX];
	struct ssdfs_metadata_descriptor *cur_hdr_desc;
	u32 flags;
	size_t desc_size = sizeof(struct ssdfs_metadata_descriptor);
	struct ssdfs_peb_log_offset log_offset;
	bool log_has_data = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	memset(hdr_desc, 0, desc_size * SSDFS_SEG_HDR_DESC_MAX);
	memset(plh_desc, 0, desc_size * SSDFS_SEG_HDR_DESC_MAX);

	SSDFS_LOG_OFFSET_INIT(&log_offset, fsi->pagesize,
			      pebi->log_blocks,
			      pebi->current_log.start_block);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0001: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_reserve_segment_header(pebi, &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to reserve segment header: "
			   "seg %llu, peb %llu, err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id, err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0002: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_commit_log_payload(pebi, hdr_desc, &log_has_data,
					   &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to commit payload: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset.cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
			   err);
		goto finish_commit_log;
	}

	if (!log_has_data) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("current log hasn't data: start_block %u\n",
			  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0003: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	cur_hdr_desc = &hdr_desc[SSDFS_LOG_FOOTER_INDEX];
	flags = SSDFS_LOG_IS_PARTIAL |
		SSDFS_LOG_HAS_PARTIAL_HEADER |
		SSDFS_PARTIAL_HEADER_INSTEAD_FOOTER;
	err = ssdfs_peb_store_partial_log_header(pebi, flags, cur_hdr_desc,
						 plh_desc,
						 SSDFS_SEG_HDR_DESC_MAX,
						 &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to store log's partial header: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset.cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
			   err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0004: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_store_log_header(pebi, hdr_desc,
					 SSDFS_SEG_HDR_DESC_MAX,
					 SSDFS_LOCAL_LOG_OFFSET(&log_offset));
	if (unlikely(err)) {
		SSDFS_CRIT("fail to store log's header: "
			   "seg %llu, peb %llu, write_offset %u,"
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   SSDFS_LOCAL_LOG_OFFSET(&log_offset), err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0005: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_flush_current_log_dirty_pages(pebi,
					SSDFS_LOCAL_LOG_OFFSET(&log_offset));
	if (unlikely(err)) {
		SSDFS_CRIT("fail to flush current log: "
			   "seg %llu, peb %llu, current_log.start_block %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   pebi->current_log.start_block, err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0006: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_peb_define_next_log_start(pebi, SSDFS_START_PARTIAL_LOG,
					&log_offset);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0007: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	pebi->current_log.reserved_blocks = 0;
	pebi->current_log.seg_flags = 0;

	ssdfs_peb_set_current_log_state(pebi, SSDFS_LOG_COMMITTED);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("log commited: seg %llu, peb %llu\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

finish_commit_log:
	return err;
}

/*
 * ssdfs_peb_commit_next_partial_log() - commit next partial log
 * @pebi: pointer on PEB object
 *
 * This function tries to commit the next partial log.
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_commit_next_partial_log(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_metadata_descriptor plh_desc[SSDFS_SEG_HDR_DESC_MAX];
	u32 flags;
	size_t desc_size = sizeof(struct ssdfs_metadata_descriptor);
	struct ssdfs_peb_log_offset log_offset;
	bool log_has_data = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	memset(plh_desc, 0, desc_size * SSDFS_SEG_HDR_DESC_MAX);

	SSDFS_LOG_OFFSET_INIT(&log_offset, fsi->pagesize,
			      pebi->log_blocks,
			      pebi->current_log.start_block);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0001: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_reserve_partial_log_header(pebi, &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to reserve partial log's header: "
			   "seg %llu, peb %llu, err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id, err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0002: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_commit_log_payload(pebi, plh_desc, &log_has_data,
					   &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to commit payload: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset.cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
			   err);
		goto finish_commit_log;
	}

	if (!log_has_data) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("current log hasn't data: start_block %u\n",
			  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	flags = SSDFS_LOG_IS_PARTIAL |
		SSDFS_LOG_HAS_PARTIAL_HEADER;
	err = ssdfs_peb_store_partial_log_header(pebi, flags, NULL,
						 plh_desc,
						 SSDFS_SEG_HDR_DESC_MAX,
						 &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to store log's partial header: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset.cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
			   err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0003: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_flush_current_log_dirty_pages(pebi,
				SSDFS_LOCAL_LOG_OFFSET(&log_offset));
	if (unlikely(err)) {
		SSDFS_CRIT("fail to flush current log: "
			   "seg %llu, peb %llu, current_log.start_block %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   pebi->current_log.start_block, err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0004: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_peb_define_next_log_start(pebi, SSDFS_CONTINUE_PARTIAL_LOG,
					&log_offset);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0005: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	pebi->current_log.reserved_blocks = 0;
	pebi->current_log.seg_flags = 0;

	ssdfs_peb_set_current_log_state(pebi, SSDFS_LOG_COMMITTED);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("log commited: seg %llu, peb %llu\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

finish_commit_log:
	return err;
}

/*
 * can_peb_contain_another_full_log() - can PEB include another full log?
 * @pebi: pointer on PEB object
 * @cur_block: current block
 */
static inline
bool can_peb_contain_another_full_log(struct ssdfs_peb_info *pebi,
				      pgoff_t cur_block)
{
	struct ssdfs_fs_info *fsi;
	pgoff_t rest_blocks;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, cur_block %lu\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  cur_block);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(cur_block > fsi->pages_per_peb);
#endif /* CONFIG_SSDFS_DEBUG */

	rest_blocks = fsi->pages_per_peb - cur_block;
	return (rest_blocks / pebi->log_blocks) > 0;
}

/*
 * ssdfs_peb_commit_last_partial_log() - commit last partial log
 * @pebi: pointer on PEB object
 * @cur_segs: current segment IDs array
 * @cur_segs_size: size of segment IDs array size in bytes
 *
 * This function tries to commit the last partial log.
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_commit_last_partial_log(struct ssdfs_peb_info *pebi,
					__le64 *cur_segs,
					size_t cur_segs_size)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_metadata_descriptor plh_desc[SSDFS_SEG_HDR_DESC_MAX];
	struct ssdfs_metadata_descriptor lf_desc[SSDFS_LOG_FOOTER_DESC_MAX];
	struct ssdfs_metadata_descriptor *cur_hdr_desc;
	u32 flags;
	size_t desc_size = sizeof(struct ssdfs_metadata_descriptor);
	struct ssdfs_peb_log_offset log_offset;
	pgoff_t cur_block_offset;
	u16 prev_log_metadata_blocks;
	int threshold = SSDFS_RESERVED_FREE_PAGE_THRESHOLD_PER_PEB;
	bool log_has_data = false;
	int log_strategy = SSDFS_FINISH_PARTIAL_LOG;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	memset(plh_desc, 0, desc_size * SSDFS_SEG_HDR_DESC_MAX);
	memset(lf_desc, 0, desc_size * SSDFS_LOG_FOOTER_DESC_MAX);

	SSDFS_LOG_OFFSET_INIT(&log_offset, fsi->pagesize,
			      pebi->log_blocks,
			      pebi->current_log.start_block);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0001: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_reserve_partial_log_header(pebi, &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to reserve partial log's header: "
			   "seg %llu, peb %llu, err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id, err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0002: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_commit_log_payload(pebi, plh_desc,
					   &log_has_data,
					   &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to commit payload: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   log_offset.cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
			   err);
		goto finish_commit_log;
	}

	if (!log_has_data) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("current log hasn't data: start_block %u\n",
			  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0003: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	prev_log_metadata_blocks = ssdfs_peb_prev_log_metadata_pages(pebi);
	threshold = max_t(int, threshold, (int)prev_log_metadata_blocks);

	cur_block_offset = log_offset.cur_block % pebi->log_blocks;

	if (cur_block_offset == 0) {
		/*
		 * There is no space for log footer.
		 * So, full log will be without footer.
		 */
		SSDFS_DBG("There is no space for log footer.\n");

		flags = SSDFS_LOG_IS_PARTIAL |
			SSDFS_LOG_HAS_PARTIAL_HEADER;
		log_strategy = SSDFS_FINISH_PARTIAL_LOG;
	} else if ((pebi->log_blocks - cur_block_offset) <= threshold) {
		cur_hdr_desc = &plh_desc[SSDFS_LOG_FOOTER_INDEX];
		flags = SSDFS_PARTIAL_LOG_FOOTER | SSDFS_ENDING_LOG_FOOTER;
		err = ssdfs_peb_store_log_footer(pebi, flags, cur_hdr_desc,
						 lf_desc,
						 SSDFS_LOG_FOOTER_DESC_MAX,
						 cur_segs, cur_segs_size,
						 &log_offset);
		if (unlikely(err)) {
			SSDFS_CRIT("fail to store log's footer: "
				   "seg %llu, peb %llu, cur_block %lu, "
				   "write_offset %u, err %d\n",
				   pebi->pebc->parent_si->seg_id,
				   pebi->peb_id,
				   log_offset.cur_block,
				   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
				   err);
			goto finish_commit_log;
		}

		flags = SSDFS_LOG_IS_PARTIAL |
			SSDFS_LOG_HAS_PARTIAL_HEADER |
			SSDFS_LOG_HAS_FOOTER;
		log_strategy = SSDFS_FINISH_PARTIAL_LOG;
	} else {
		/*
		 * It is possible to add another log.
		 */
		flags = SSDFS_LOG_IS_PARTIAL |
			SSDFS_LOG_HAS_PARTIAL_HEADER;
		log_strategy = SSDFS_CONTINUE_PARTIAL_LOG;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0004: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_store_partial_log_header(pebi, flags, NULL,
						 plh_desc,
						 SSDFS_SEG_HDR_DESC_MAX,
						 &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to store log's partial header: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   log_offset.cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
			   err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0005: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_flush_current_log_dirty_pages(pebi,
				SSDFS_LOCAL_LOG_OFFSET(&log_offset));
	if (unlikely(err)) {
		SSDFS_CRIT("fail to flush current log: "
			   "seg %llu, peb %llu, current_log.start_block %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   pebi->current_log.start_block, err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0006: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_peb_define_next_log_start(pebi, log_strategy,
					&log_offset);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0007: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	pebi->current_log.reserved_blocks = 0;
	pebi->current_log.seg_flags = 0;

	ssdfs_peb_set_current_log_state(pebi, SSDFS_LOG_COMMITTED);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("log commited: seg %llu, peb %llu\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

finish_commit_log:
	return err;
}

/*
 * ssdfs_peb_commit_full_log() - commit full current log
 * @pebi: pointer on PEB object
 * @cur_segs: current segment IDs array
 * @cur_segs_size: size of segment IDs array size in bytes
 *
 * This function tries to commit the current log.
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_commit_full_log(struct ssdfs_peb_info *pebi,
				__le64 *cur_segs,
				size_t cur_segs_size)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_metadata_descriptor hdr_desc[SSDFS_SEG_HDR_DESC_MAX];
	struct ssdfs_metadata_descriptor plh_desc[SSDFS_SEG_HDR_DESC_MAX];
	struct ssdfs_metadata_descriptor lf_desc[SSDFS_LOG_FOOTER_DESC_MAX];
	struct ssdfs_metadata_descriptor *cur_hdr_desc;
	int log_strategy = SSDFS_FINISH_FULL_LOG;
	u32 flags;
	size_t desc_size = sizeof(struct ssdfs_metadata_descriptor);
	struct ssdfs_peb_log_offset log_offset;
	pgoff_t cur_block_offset;
	u16 prev_log_metadata_blocks;
	int threshold = SSDFS_RESERVED_FREE_PAGE_THRESHOLD_PER_PEB;
	bool log_has_data = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	memset(hdr_desc, 0, desc_size * SSDFS_SEG_HDR_DESC_MAX);
	memset(lf_desc, 0, desc_size * SSDFS_LOG_FOOTER_DESC_MAX);

	prev_log_metadata_blocks = ssdfs_peb_prev_log_metadata_pages(pebi);
	threshold = max_t(int, threshold, (int)prev_log_metadata_blocks);

	SSDFS_LOG_OFFSET_INIT(&log_offset, fsi->pagesize,
			      pebi->log_blocks,
			      pebi->current_log.start_block);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0001: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_reserve_segment_header(pebi, &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to reserve segment header: "
			   "seg %llu, peb %llu, err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id, err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0002: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_commit_log_payload(pebi, hdr_desc,
					   &log_has_data,
					   &log_offset);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to commit payload: "
			   "seg %llu, peb %llu, cur_block %lu, write_offset %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   log_offset.cur_block,
			   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
			   err);
		goto finish_commit_log;
	}

	if (!log_has_data) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("current log hasn't data: start_block %u\n",
			  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0003: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	cur_block_offset = log_offset.cur_block % pebi->log_blocks;
	if (cur_block_offset == 0) {
		SSDFS_WARN("There is no space for log footer.\n");
	}

	if ((pebi->log_blocks - cur_block_offset) > threshold) {
		log_strategy = SSDFS_START_PARTIAL_LOG;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start partial log: "
			  "cur_block_offset %lu, pebi->log_blocks %u\n",
			  cur_block_offset, pebi->log_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

		cur_hdr_desc = &hdr_desc[SSDFS_LOG_FOOTER_INDEX];
		flags = SSDFS_LOG_IS_PARTIAL |
			SSDFS_LOG_HAS_PARTIAL_HEADER |
			SSDFS_PARTIAL_HEADER_INSTEAD_FOOTER;
		err = ssdfs_peb_store_partial_log_header(pebi, flags,
							 cur_hdr_desc,
							 plh_desc,
							 SSDFS_SEG_HDR_DESC_MAX,
							 &log_offset);
		if (unlikely(err)) {
			SSDFS_CRIT("fail to store log's partial header: "
				   "seg %llu, peb %llu, cur_block %lu, "
				   "write_offset %u, err %d\n",
				   pebi->pebc->parent_si->seg_id,
				   pebi->peb_id,
				   log_offset.cur_block,
				   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
				   err);
			goto finish_commit_log;
		}
	} else {
		log_strategy = SSDFS_FINISH_FULL_LOG;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("finish full log: "
			  "cur_block_offset %lu, pebi->log_blocks %u\n",
			  cur_block_offset, pebi->log_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

		cur_hdr_desc = &hdr_desc[SSDFS_LOG_FOOTER_INDEX];
		flags = 0;
		err = ssdfs_peb_store_log_footer(pebi, flags, cur_hdr_desc,
						 lf_desc,
						 SSDFS_LOG_FOOTER_DESC_MAX,
						 cur_segs, cur_segs_size,
						 &log_offset);
		if (unlikely(err)) {
			SSDFS_CRIT("fail to store log's footer: "
				   "seg %llu, peb %llu, cur_block %lu, "
				   "write_offset %u, err %d\n",
				   pebi->pebc->parent_si->seg_id,
				   pebi->peb_id,
				   log_offset.cur_block,
				   SSDFS_LOCAL_LOG_OFFSET(&log_offset),
				   err);
			goto finish_commit_log;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0004: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_store_log_header(pebi, hdr_desc,
					 SSDFS_SEG_HDR_DESC_MAX,
					 SSDFS_LOCAL_LOG_OFFSET(&log_offset));
	if (unlikely(err)) {
		SSDFS_CRIT("fail to store log's header: "
			   "seg %llu, peb %llu, write_offset %u,"
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   SSDFS_LOCAL_LOG_OFFSET(&log_offset), err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0005: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_peb_flush_current_log_dirty_pages(pebi,
				SSDFS_LOCAL_LOG_OFFSET(&log_offset));
	if (unlikely(err)) {
		SSDFS_CRIT("fail to flush current log: "
			   "seg %llu, peb %llu, current_log.start_block %u, "
			   "err %d\n",
			   pebi->pebc->parent_si->seg_id, pebi->peb_id,
			   pebi->current_log.start_block, err);
		goto finish_commit_log;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0006: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_peb_define_next_log_start(pebi, log_strategy,
					&log_offset);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("0007: cur_block %lu, write_offset %u\n",
		  log_offset.cur_block,
		  SSDFS_LOCAL_LOG_OFFSET(&log_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	pebi->current_log.reserved_blocks = 0;
	pebi->current_log.seg_flags = 0;

	ssdfs_peb_set_current_log_state(pebi, SSDFS_LOG_COMMITTED);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("log commited: seg %llu, peb %llu\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

finish_commit_log:
	return err;
}

/*
 * ssdfs_peb_calculate_reserved_metapages() - calculate reserved metapages
 * @block_size: size of logical block in bytes
 * @data_blocks: number of allocated data blocks
 * @pebs_per_seg: number of PEBs in one segment
 * @log_strategy: stategy of log commiting
 */
static
u16 ssdfs_peb_calculate_reserved_metapages(u32 block_size,
					   u32 data_blocks,
					   u32 pebs_per_seg,
					   int log_strategy)
{
	size_t seg_hdr_size = sizeof(struct ssdfs_segment_header);
	size_t lf_hdr_size = sizeof(struct ssdfs_log_footer);
	u32 blk_bmap_bytes = 0;
	u32 blk2off_tbl_bytes = 0;
	u32 blk_desc_tbl_bytes = 0;
	u32 reserved_bytes = 0;
	u32 reserved_blocks = 0;

	/* segment header */
	reserved_bytes += seg_hdr_size;

	/* block bitmap */
	blk_bmap_bytes = __ssdfs_peb_estimate_blk_bmap_bytes(data_blocks, true);
	reserved_bytes += blk_bmap_bytes;

	/* blk2off table */
	blk2off_tbl_bytes = __ssdfs_peb_estimate_blk2off_bytes(data_blocks,
								pebs_per_seg);
	reserved_bytes += blk2off_tbl_bytes;

	/* block descriptor table */
	blk_desc_tbl_bytes =
		__ssdfs_peb_estimate_blk_desc_tbl_bytes(data_blocks);
	reserved_bytes += blk_desc_tbl_bytes;

	reserved_bytes += block_size - 1;
	reserved_bytes /= block_size;
	reserved_bytes *= block_size;

	switch (log_strategy) {
	case SSDFS_START_FULL_LOG:
	case SSDFS_FINISH_PARTIAL_LOG:
	case SSDFS_FINISH_FULL_LOG:
		/* log footer header */
		reserved_bytes += lf_hdr_size;

		/* block bitmap */
		reserved_bytes += blk_bmap_bytes;

		/* blk2off table */
		reserved_bytes += blk2off_tbl_bytes;

		reserved_bytes += block_size - 1;
		reserved_bytes /= block_size;
		reserved_bytes *= block_size;

		reserved_blocks = reserved_bytes / block_size;
		break;

	case SSDFS_START_PARTIAL_LOG:
	case SSDFS_CONTINUE_PARTIAL_LOG:
		/* do nothing */
		break;

	default:
		SSDFS_CRIT("unexpected log strategy %#x\n",
			   log_strategy);
		return U16_MAX;
	}

	reserved_blocks = reserved_bytes / block_size;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("data_blocks %u, log_strategy %#x, "
		  "blk_bmap_bytes %u, blk2off_tbl_bytes %u, "
		  "blk_desc_tbl_bytes %u, reserved_bytes %u, "
		  "reserved_blocks %u\n",
		  data_blocks, log_strategy,
		  blk_bmap_bytes, blk2off_tbl_bytes,
		  blk_desc_tbl_bytes, reserved_bytes,
		  reserved_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	BUG_ON(reserved_blocks >= U16_MAX);

	return (u16)reserved_blocks;
}

/*
 * ssdfs_peb_commit_log() - commit current log
 * @pebi: pointer on PEB object
 * @cur_segs: current segment IDs array
 * @cur_segs_size: size of segment IDs array size in bytes
 *
 * This function tries to commit the current log.
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_commit_log(struct ssdfs_peb_info *pebi,
			 __le64 *cur_segs, size_t cur_segs_size)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_blk2off_table *table;
	int log_state;
	int log_strategy;
	u32 block_size;
	u32 pebs_per_seg;
	u32 blocks_per_peb;
	int used_blocks;
	int invalid_blocks;
	u32 data_blocks;
	u16 reserved_blocks;
	u16 diff;
	u32 rest_blocks;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc);
	BUG_ON(!pebi->pebc->parent_si || !pebi->pebc->parent_si->fsi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebi->pebc->parent_si;
	log_state = atomic_read(&pebi->current_log.state);

	switch (log_state) {
	case SSDFS_LOG_UNKNOWN:
	case SSDFS_LOG_PREPARED:
	case SSDFS_LOG_INITIALIZED:
		SSDFS_WARN("peb %llu current log can't be commited\n",
			   pebi->peb_id);
		return -EINVAL;

	case SSDFS_LOG_CREATED:
		/* do function's work */
		break;

	case SSDFS_LOG_COMMITTED:
		SSDFS_ERR("has_dirty_blocks %#x, "
			  "have_flush_requests %#x, "
			  "blk_bmap_dirty %#x, "
			  "kthread_should_stop %#x\n",
			  ssdfs_peb_has_dirty_folios(pebi),
			  have_flush_requests(pebi->pebc),
			  is_ssdfs_segment_blk_bmap_dirty(&si->blk_bmap,
						pebi->pebc->peb_index),
			  ssdfs_peb_thread_should_stop(pebi->pebc,
						SSDFS_PEB_FLUSH_THREAD));
		SSDFS_WARN("peb %llu current log has been commited\n",
			   pebi->peb_id);
		return 0;

	default:
		BUG();
	};

#ifdef CONFIG_SSDFS_DEBUG
	REMEMBER_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("seg %llu, peb %llu, current_log.start_block %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block);
#else
	SSDFS_DBG("seg %llu, peb %llu, current_log.start_block %u\n",
		  pebi->pebc->parent_si->seg_id, pebi->peb_id,
		  pebi->current_log.start_block);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	ssdfs_peb_check_log_space(pebi);

	log_strategy = is_log_partial(pebi);
	block_size = pebi->pebc->parent_si->fsi->pagesize;
	pebs_per_seg = pebi->pebc->parent_si->fsi->pebs_per_seg;
	blocks_per_peb = pebi->pebc->parent_si->fsi->pages_per_peb;

	used_blocks = ssdfs_peb_get_used_data_pages(pebi->pebc);
	if (used_blocks < 0) {
		err = used_blocks;
		SSDFS_ERR("fail to get used data blocks count: "
			  "seg %llu, peb %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, err);
		goto finish_method;
	}

	invalid_blocks = ssdfs_peb_get_invalid_pages(pebi->pebc);
	if (invalid_blocks < 0) {
		err = invalid_blocks;
		SSDFS_ERR("fail to get invalid blocks count: "
			  "seg %llu, peb %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, err);
		goto finish_method;
	}

	data_blocks = used_blocks + invalid_blocks;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("used_blocks %d, invalid_blocks %d, "
		  "data_blocks %u, blocks_per_peb %u\n",
		  used_blocks, invalid_blocks,
		  data_blocks, blocks_per_peb);
#endif /* CONFIG_SSDFS_DEBUG */

	if (data_blocks == 0) {
		bool has_dirty_blocks = ssdfs_peb_has_dirty_folios(pebi);

		if (!has_dirty_blocks) {
			data_blocks = blocks_per_peb;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("correct data blocks count: "
				  "used_blocks %d, invalid_blocks %d, "
				  "data_blocks %u, has_dirty_blocks %#x\n",
				  used_blocks, invalid_blocks,
				  data_blocks, has_dirty_blocks);
#endif /* CONFIG_SSDFS_DEBUG */
		} else {
			err = -ERANGE;
			SSDFS_ERR("invalid data blocks count: "
				  "used_blocks %d, invalid_blocks %d, "
				  "data_blocks %u\n",
				  used_blocks, invalid_blocks, data_blocks);
			goto finish_method;
		}
	}

	reserved_blocks = ssdfs_peb_calculate_reserved_metapages(block_size,
								data_blocks,
								pebs_per_seg,
								log_strategy);
	if (reserved_blocks > blocks_per_peb) {
		err = -ERANGE;
		SSDFS_ERR("reserved_blocks %u > blocks_per_peb %u\n",
			  reserved_blocks, blocks_per_peb);
		goto finish_method;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_blocks %u, "
		  "pebi->current_log.reserved_blocks %u\n",
		  reserved_blocks,
		  pebi->current_log.reserved_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	if (reserved_blocks > pebi->current_log.reserved_blocks) {
		diff = reserved_blocks - pebi->current_log.reserved_blocks;

		err = ssdfs_segment_blk_bmap_reserve_metapages(&si->blk_bmap,
								pebi, diff);
		if (err == -ENOSPC) {
			/* ignore error */
			err = 0;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to reserve metadata blocks: "
				  "count %u, err %d\n",
				  diff, err);
			goto finish_method;
		}

		pebi->current_log.reserved_blocks += diff;
		if (diff > pebi->current_log.free_data_blocks)
			pebi->current_log.free_data_blocks = 0;
		else
			pebi->current_log.free_data_blocks -= diff;
	} else if (reserved_blocks < pebi->current_log.reserved_blocks) {
		diff = pebi->current_log.reserved_blocks - reserved_blocks;

		err = ssdfs_segment_blk_bmap_free_metapages(&si->blk_bmap,
							    pebi, diff);
		if (unlikely(err)) {
			SSDFS_ERR("fail to free metadata blocks: "
				  "count %u, err %d\n",
				  diff, err);
			goto finish_method;
		}

		pebi->current_log.reserved_blocks -= diff;
		pebi->current_log.free_data_blocks += diff;

		/*
		 * The released metadata blocks can be used for data
		 * only inside of the current log. Otherwise,
		 * free_data_blocks can reach log_blocks and the log
		 * is treated as empty (SSDFS_START_FULL_LOG).
		 */
		rest_blocks = ssdfs_peb_log_rest_blocks(pebi);
		if (rest_blocks < pebi->current_log.reserved_blocks)
			pebi->current_log.free_data_blocks = 0;
		else {
			rest_blocks -= pebi->current_log.reserved_blocks;
			pebi->current_log.free_data_blocks =
				min_t(u32, rest_blocks,
				      pebi->current_log.free_data_blocks);
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("data_blocks %u, "
		  "current_log (reserved_blocks %u, free_data_blocks %u)\n",
		  data_blocks,
		  pebi->current_log.reserved_blocks,
		  pebi->current_log.free_data_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	pebi->current_log.last_log_time = ssdfs_current_timestamp();
	pebi->current_log.last_log_cno = ssdfs_current_cno(si->fsi->sb);

	log_strategy = is_log_partial(pebi);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("log_strategy %#x\n",
		  log_strategy);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (log_strategy) {
	case SSDFS_START_FULL_LOG:
		err = -ERANGE;
		SSDFS_CRIT("log contains nothing: "
			   "seg %llu, peb %llu, "
			   "free_data_blocks %u\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id,
			   pebi->current_log.free_data_blocks);
		goto finish_method;

	case SSDFS_START_PARTIAL_LOG:
		err = ssdfs_peb_commit_first_partial_log(pebi);
		if (unlikely(err)) {
			SSDFS_CRIT("fail to commit first partial log: "
				   "err %d\n", err);
			goto finish_method;
		}
		break;

	case SSDFS_CONTINUE_PARTIAL_LOG:
		err = ssdfs_peb_commit_next_partial_log(pebi);
		if (unlikely(err)) {
			SSDFS_CRIT("fail to commit next partial log: "
				   "err %d\n", err);
			goto finish_method;
		}
		break;

	case SSDFS_FINISH_PARTIAL_LOG:
		err = ssdfs_peb_commit_last_partial_log(pebi, cur_segs,
							cur_segs_size);
		if (unlikely(err)) {
			SSDFS_CRIT("fail to commit last partial log: "
				   "err %d\n", err);
			goto finish_method;
		}
		break;

	case SSDFS_FINISH_FULL_LOG:
		err = ssdfs_peb_commit_full_log(pebi, cur_segs,
						cur_segs_size);
		if (unlikely(err)) {
			SSDFS_CRIT("fail to commit full log: "
				   "err %d\n", err);
			goto finish_method;
		}
		break;

	default:
		err = -ERANGE;
		SSDFS_CRIT("unexpected log strategy %#x\n",
			   log_strategy);
		goto finish_method;
	}

	table = pebi->pebc->parent_si->blk2off_table;

	err = ssdfs_blk2off_table_revert_migration_state(table,
							 pebi->peb_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to revert migration state: "
			  "seg %llu, peb %llu, peb_index %u, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  pebi->peb_index,
			  err);
		goto finish_method;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebi->pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_peb_remain_log_creation_thread() - remain as log creation thread
 * @pebc: pointer on PEB container
 *
 * This function check that PEB's flush thread can work
 * as thread that creates logs.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOSPC     - PEB hasn't free space.
 */
static
int ssdfs_peb_remain_log_creation_thread(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_info *si;
	int peb_free_blocks;
	int peb_used_pages;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si);

	SSDFS_DBG("seg %llu, peb_index %d\n",
		  pebc->parent_si->seg_id, pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;

	peb_free_blocks = ssdfs_peb_get_free_pages(pebc);
	if (unlikely(peb_free_blocks < 0)) {
		err = peb_free_blocks;
		SSDFS_ERR("fail to calculate PEB's free blocks: "
			  "seg %llu, peb index %d, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		return err;
	}

	peb_used_pages = ssdfs_peb_get_used_data_pages(pebc);
	if (unlikely(peb_used_pages < 0)) {
		err = peb_used_pages;
		SSDFS_ERR("fail to calculate PEB's used pages: "
			  "pebc %p, seg %llu, err %d\n",
			  pebc, si->seg_id, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_free_blocks %d, peb_used_pages %d\n",
		  peb_free_blocks, peb_used_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!can_peb_receive_new_blocks(si->fsi, pebc, peb_used_pages)) {
		SSDFS_DBG("PEB cannot receive new blocks: "
			  "seg %llu, peb_index %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
		return -ENOSPC;
	}

	if (peb_free_blocks == 0) {
		SSDFS_DBG("PEB hasn't free space: "
			  "seg %llu, peb_index %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
		return -ENOSPC;
	}

	if (!is_peb_joined_into_create_requests_queue(pebc)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_WARN("peb_index %u hasn't creation role\n",
			    pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_peb_join_create_requests_queue(pebc,
							   &si->create_rq);
		if (unlikely(err)) {
			SSDFS_ERR("fail to join create requests queue: "
				  "seg %llu, peb_index %d, err %d\n",
				  si->seg_id, pebc->peb_index, err);
			return err;
		}
	}

	return 0;
}

/*
 * ssdfs_peb_delegate_log_creation_role() - try to delegate log creation role
 * @pebc: pointer on PEB container
 * @found_peb_index: index of PEB candidate
 *
 * This function tries to delegate the role of logs creation to
 * PEB with @found_peb_index.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EAGAIN     - it needs to search another candidate.
 */
static
int ssdfs_peb_delegate_log_creation_role(struct ssdfs_peb_container *pebc,
					 int found_peb_index)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_peb_container *found_pebc;
	int peb_free_blocks;
	int peb_used_pages;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si);
	BUG_ON(found_peb_index >= pebc->parent_si->pebs_count);

	SSDFS_DBG("seg %llu, peb_index %d, found_peb_index %d\n",
		  pebc->parent_si->seg_id, pebc->peb_index,
		  found_peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;

	if (found_peb_index == pebc->peb_index) {
		err = ssdfs_peb_remain_log_creation_thread(pebc);
		if (err == -ENOSPC) {
			SSDFS_DBG("PEB hasn't free space: "
				  "seg %llu, peb_index %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to remain log creation thread: "
				  "seg %llu, peb_index %d, "
				  "err %d\n",
				  si->seg_id, pebc->peb_index, err);
			return err;
		}

		return 0;
	}

	found_pebc = SEG2PEBC(si, found_peb_index);

	if (!found_pebc) {
		SSDFS_ERR("PEB container is not allocated: "
			  "seg %llu, peb_index %d, "
			  "err %d\n",
			  si->seg_id, pebc->peb_index, err);
		return -ENOENT;
	}

	peb_free_blocks = ssdfs_peb_get_free_pages(found_pebc);
	if (unlikely(peb_free_blocks < 0)) {
		err = peb_free_blocks;
		SSDFS_ERR("fail to calculate PEB's free pages: "
			  "seg %llu, peb index %d, err %d\n",
			  found_pebc->parent_si->seg_id,
			  found_pebc->peb_index, err);
		return err;
	}

	/* check the candidate PEB but not the current one */
	peb_used_pages = ssdfs_peb_get_used_data_pages(found_pebc);
	if (unlikely(peb_used_pages < 0)) {
		err = peb_used_pages;
		SSDFS_ERR("fail to calculate PEB's used pages: "
			  "pebc %p, seg %llu, err %d\n",
			  found_pebc, si->seg_id, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb_index %d, "
		  "peb_free_blocks %d, peb_used_pages %d\n",
		  found_pebc->parent_si->seg_id,
		  found_pebc->peb_index,
		  peb_free_blocks, peb_used_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!can_peb_receive_new_blocks(si->fsi, found_pebc, peb_used_pages) ||
	    peb_free_blocks == 0)
		return -EAGAIN;

	if (is_peb_joined_into_create_requests_queue(found_pebc)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("PEB has joined create requests queue already: "
			   "seg %llu, peb_index %d\n",
			   found_pebc->parent_si->seg_id,
			   found_pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	ssdfs_peb_forget_create_requests_queue(pebc);

	err = ssdfs_peb_join_create_requests_queue(found_pebc,
						   &si->create_rq);
	if (unlikely(err)) {
		SSDFS_ERR("fail to join create requests queue: "
			  "seg %llu, peb_index %d, err %d\n",
			  si->seg_id, found_pebc->peb_index, err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_peb_find_next_log_creation_thread() - search PEB for logs creation
 * @pebc: pointer on PEB container
 *
 * This function tries to find and to delegate the role of logs creation
 * to another PEB's flush thread.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - fail to find another PEB.
 */
static
int ssdfs_peb_find_next_log_creation_thread(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_info *si;
	int start_pos;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si);

	SSDFS_DBG("seg %llu, peb_index %d\n",
		  pebc->parent_si->seg_id, pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;

	if (!is_peb_joined_into_create_requests_queue(pebc)) {
		SSDFS_WARN("peb_index %u hasn't creation role\n",
			    pebc->peb_index);
		return -EINVAL;
	}

	start_pos = pebc->peb_index + si->create_threads;

	if (start_pos >= si->pebs_count)
		start_pos = pebc->peb_index % si->create_threads;

	if (start_pos == pebc->peb_index) {
		err = ssdfs_peb_remain_log_creation_thread(pebc);
		if (err == -ENOSPC) {
			SSDFS_DBG("PEB hasn't free space: "
				  "seg %llu, peb_index %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to remain log creation thread: "
				  "seg %llu, peb_index %d, "
				  "err %d\n",
				  si->seg_id, pebc->peb_index, err);
			return err;
		} else
			return 0;
	}

	if (start_pos < pebc->peb_index)
		goto search_from_begin;

	for (i = start_pos; i < si->pebs_count; i += si->create_threads) {
		err = ssdfs_peb_delegate_log_creation_role(pebc, i);
		if (err == -EAGAIN)
			continue;
		else if (err == -ENOSPC) {
			SSDFS_DBG("PEB hasn't free space: "
				  "seg %llu, peb_index %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to delegate log creation role: "
				  "seg %llu, peb_index %d, "
				  "found_peb_index %d, err %d\n",
				  si->seg_id, pebc->peb_index,
				  i, err);
			return err;
		} else
			return 0;
	}

	start_pos = pebc->peb_index % si->create_threads;

search_from_begin:
	for (i = start_pos; i <= pebc->peb_index; i += si->create_threads) {
		err = ssdfs_peb_delegate_log_creation_role(pebc, i);
		if (err == -EAGAIN)
			continue;
		else if (err == -ENOSPC) {
			SSDFS_DBG("PEB hasn't free space: "
				  "seg %llu, peb_index %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to delegate log creation role: "
				  "seg %llu, peb_index %d, "
				  "found_peb_index %d, err %d\n",
				  si->seg_id, pebc->peb_index,
				  i, err);
			return err;
		} else
			return 0;
	}

	if (err == -EAGAIN) {
		err = -ENOSPC;
		SSDFS_DBG("unable to delegate log creation role: "
			  "seg %llu, peb_index %d\n",
			  si->seg_id, pebc->peb_index);
	} else {
		err = -ERANGE;
		SSDFS_ERR("fail to delegate log creation role: "
			  "seg %llu, peb_index %d\n",
			  si->seg_id, pebc->peb_index);
	}

	return err;
}

/*
 * __ssdfs_finish_request() - common logic of request's finishing
 * @pebc: pointer on PEB container
 * @req: request
 * @wait: wait queue head
 * @err: error of processing request
 */
static
void __ssdfs_finish_request(struct ssdfs_peb_container *pebc,
			    struct ssdfs_segment_request *req,
			    wait_queue_head_t *wait,
			    int err)
{
#ifdef CONFIG_SSDFS_DEBUG
	struct ssdfs_thread_state *thread_state = NULL;
#endif /* CONFIG_SSDFS_DEBUG */
	u32 pagesize;
	u32 processed_bytes_max;
	int res;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si || !pebc->parent_si->fsi);
	BUG_ON(!req);

	SSDFS_DBG("req %p, cmd %#x, type %#x, err %d\n",
		  req, req->private.cmd, req->private.type, err);

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
#endif /* CONFIG_SSDFS_DEBUG */

	pagesize = pebc->parent_si->fsi->pagesize;
	processed_bytes_max = req->result.processed_blks * pagesize;

	if (req->extent.data_bytes > processed_bytes_max) {
		SSDFS_WARN("data_bytes %u > processed_bytes_max %u, "
			   "class %#x, cmd %#x, type %#x\n",
			   req->extent.data_bytes,
			   processed_bytes_max,
			   req->private.class,
			   req->private.cmd,
			   req->private.type);
	}

	req->result.err = err;

	switch (req->private.type) {
	case SSDFS_REQ_SYNC:
		/* do nothing */
		break;

	case SSDFS_REQ_ASYNC:
		ssdfs_free_flush_request_folios(pebc->parent_si->fsi, req);
		ssdfs_reinit_request_content(req);
		break;

	case SSDFS_REQ_ASYNC_NO_FREE:
		ssdfs_free_flush_request_folios(pebc->parent_si->fsi, req);
		ssdfs_reinit_request_content(req);
		break;

	default:
		BUG();
	};

	switch (req->private.type) {
	case SSDFS_REQ_SYNC:
		if (err) {
			SSDFS_DBG("failure: req %p, err %d\n", req, err);
			atomic_set(&req->result.state, SSDFS_REQ_FAILED);
		} else
			atomic_set(&req->result.state, SSDFS_REQ_FINISHED);

#ifdef CONFIG_SSDFS_DEBUG
		thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */

		complete(&req->result.wait);
		wake_up_all(wait);
		break;

	case SSDFS_REQ_ASYNC:
		if (err) {
			SSDFS_DBG("failure: req %p, err %d\n", req, err);
			atomic_set(&req->result.state, SSDFS_REQ_FAILED);
		} else
			atomic_set(&req->result.state, SSDFS_REQ_FINISHED);

#ifdef CONFIG_SSDFS_DEBUG
		thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */

		complete(&req->result.wait);
		wake_up_all(&req->private.wait_queue);
		wake_up_all(wait);

		ssdfs_put_request(req);
		if (atomic_read(&req->private.refs_count) != 0) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("start waiting: refs_count %d\n",
				   atomic_read(&req->private.refs_count));
#endif /* CONFIG_SSDFS_DEBUG */

			res = wait_event_killable_timeout(*wait,
			    atomic_read(&req->private.refs_count) == 0,
			    SSDFS_DEFAULT_TIMEOUT);
			if (res < 0) {
				WARN_ON(1);
			} else if (res > 1) {
				/*
				 * Condition changed before timeout
				 */
			} else {
				/* timeout is elapsed */
				WARN_ON(1);
			}
		}

		ssdfs_request_free(req, pebc->parent_si);
		break;

	case SSDFS_REQ_ASYNC_NO_FREE:
		if (err) {
			SSDFS_DBG("failure: req %p, err %d\n", req, err);
			atomic_set(&req->result.state, SSDFS_REQ_FAILED);
		} else
			atomic_set(&req->result.state, SSDFS_REQ_FINISHED);

#ifdef CONFIG_SSDFS_DEBUG
		thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */

		complete(&req->result.wait);
		wake_up_all(&req->private.wait_queue);
		ssdfs_put_request(req);
		/*
		 * The owner of request can wait the moment
		 * when the request is not referenced anymore.
		 * So, wake up the waiters after dropping
		 * the reference. The request cannot be accessed
		 * after this point because the owner can free it.
		 */
		wake_up_all(wait);
		break;

	default:
		atomic_set(&req->result.state, SSDFS_REQ_FAILED);
		BUG();
	};

#ifdef CONFIG_SSDFS_DEBUG
	if (thread_state->unfinished_reqs > 0 ||
	    thread_state->unfinished_reqs < 0) {
		SSDFS_ERR("invalid state: seg %llu, peb_index %d, "
			  "unfinished_reqs %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  thread_state->unfinished_reqs);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * ssdfs_finish_pre_allocate_request() - finish pre-allocate request
 * @pebc: pointer on PEB container
 * @req: request
 * @wait: wait queue head
 * @err: error of processing request
 *
 * This function finishes pre-allocate request processing. If attempt of
 * pre-allocate an extent has been resulted with %-EAGAIN error then
 * function returns request into create queue for final
 * processing.
 */
static
void ssdfs_finish_pre_allocate_request(struct ssdfs_peb_container *pebc,
					struct ssdfs_segment_request *req,
					wait_queue_head_t *wait,
					int err)
{
#ifdef CONFIG_SSDFS_DEBUG
	struct ssdfs_thread_state *thread_state = NULL;
#endif /* CONFIG_SSDFS_DEBUG */
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si || !pebc->parent_si->fsi);
	BUG_ON(!req);

	SSDFS_DBG("req %p, cmd %#x, type %#x, err %d\n",
		  req, req->private.cmd, req->private.type, err);

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
#endif /* CONFIG_SSDFS_DEBUG */

	if (!err) {
		WARN_ON(req->result.content.count != 0);

		for (i = 0; i < req->result.content.count; i++) {
			block = &req->result.content.blocks[i];

			blk_state = &block->new_state;
			ssdfs_flush_folio_batch_release(&blk_state->batch);

			blk_state = &block->old_state;
			ssdfs_flush_folio_batch_release(&blk_state->batch);
		}
	}

	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("return request into queue: "
			  "seg %llu, peb_index %u, "
			  "ino %llu, logical_offset %llu, "
			  "data_bytes %u, cno %llu, parent_snapshot %llu"
			  "seg %llu, logical_block %u, cmd %#x, type %#x, "
			  "processed_blks %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  req->extent.ino, req->extent.logical_offset,
			  req->extent.data_bytes, req->extent.cno,
			  req->extent.parent_snapshot,
			  req->place.start.seg_id, req->place.start.blk_index,
			  req->private.cmd, req->private.type,
			  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

		atomic_set(&req->result.state, SSDFS_REQ_CREATED);

		spin_lock(&pebc->crq_ptr_lock);
		ssdfs_requests_queue_add_head(pebc->create_rq, req);
		spin_unlock(&pebc->crq_ptr_lock);

#ifdef CONFIG_SSDFS_DEBUG
		thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
		ssdfs_forget_user_data_flush_request(pebc->parent_si, req);
		__ssdfs_finish_request(pebc, req, wait, err);
	}
}

/*
 * ssdfs_finish_create_request() - finish create request
 * @pebc: pointer on PEB container
 * @req: request
 * @wait: wait queue head
 * @err: error of processing request
 *
 * This function finishes create request processing. If attempt of
 * adding data block has been resulted with %-EAGAIN error then
 * function returns request into create queue for final
 * processing.
 */
static
void ssdfs_finish_create_request(struct ssdfs_peb_container *pebc,
				 struct ssdfs_segment_request *req,
				 wait_queue_head_t *wait,
				 int err)
{
#ifdef CONFIG_SSDFS_DEBUG
	struct ssdfs_thread_state *thread_state = NULL;
#endif /* CONFIG_SSDFS_DEBUG */
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si || !pebc->parent_si->fsi);
	BUG_ON(!req);

	SSDFS_DBG("req %p, cmd %#x, type %#x, err %d\n",
		  req, req->private.cmd, req->private.type, err);

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
#endif /* CONFIG_SSDFS_DEBUG */

	if (!err) {
		for (i = 0; i < req->result.processed_blks; i++)
			ssdfs_peb_mark_request_block_uptodate(pebc, req, i);
	}

	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("return request into queue: "
			  "seg %llu, peb_index %u, "
			  "ino %llu, logical_offset %llu, "
			  "data_bytes %u, cno %llu, parent_snapshot %llu"
			  "seg %llu, logical_block %u, cmd %#x, type %#x, "
			  "processed_blks %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  req->extent.ino, req->extent.logical_offset,
			  req->extent.data_bytes, req->extent.cno,
			  req->extent.parent_snapshot,
			  req->place.start.seg_id, req->place.start.blk_index,
			  req->private.cmd, req->private.type,
			  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

		atomic_set(&req->result.state, SSDFS_REQ_CREATED);

		spin_lock(&pebc->crq_ptr_lock);
		ssdfs_requests_queue_add_head(pebc->create_rq, req);
		spin_unlock(&pebc->crq_ptr_lock);

#ifdef CONFIG_SSDFS_DEBUG
		thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
		ssdfs_forget_user_data_flush_request(pebc->parent_si, req);
		__ssdfs_finish_request(pebc, req, wait, err);
	}
}

/*
 * ssdfs_finish_update_request() - finish update request
 * @pebc: pointer on PEB container
 * @req: request
 * @wait: wait queue head
 * @err: error of processing request
 *
 * This function finishes update request processing.
 */
static
void ssdfs_finish_update_request(struct ssdfs_peb_container *pebc,
				 struct ssdfs_segment_request *req,
				 wait_queue_head_t *wait,
				 int err)
{
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si || !pebc->parent_si->fsi);
	BUG_ON(!req);

	SSDFS_DBG("req %p, cmd %#x, type %#x, err %d\n",
		  req, req->private.cmd, req->private.type, err);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!err) {
		for (i = 0; i < req->result.processed_blks; i++)
			ssdfs_peb_mark_request_block_uptodate(pebc, req, i);
	}

	switch (req->private.cmd) {
	case SSDFS_COMMIT_LOG_NOW:
		ssdfs_forget_commit_log_request(pebc->parent_si->fsi,
						pebc->parent_si->seg_id);
		break;

	case SSDFS_SYNC_FS:
	case SSDFS_FSYNC:
		ssdfs_forget_sync_request(pebc->parent_si->fsi, req);
		break;

	default:
		ssdfs_forget_user_data_flush_request(pebc->parent_si, req);
		break;
	};

	__ssdfs_finish_request(pebc, req, wait, err);
}

/*
 * ssdfs_finish_flush_request() - finish flush request
 * @pebc: pointer on PEB container
 * @req: request
 * @wait: wait queue head
 * @err: error of processing request
 */
static inline
void ssdfs_finish_flush_request(struct ssdfs_peb_container *pebc,
				struct ssdfs_segment_request *req,
				wait_queue_head_t *wait,
				int err)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si || !pebc->parent_si->fsi);
	BUG_ON(!req);

	SSDFS_DBG("req %p, cmd %#x, type %#x, err %d\n",
		  req, req->private.cmd, req->private.type, err);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (req->private.class) {
	case SSDFS_PEB_PRE_ALLOCATE_DATA_REQ:
	case SSDFS_PEB_PRE_ALLOCATE_LNODE_REQ:
	case SSDFS_PEB_PRE_ALLOCATE_HNODE_REQ:
	case SSDFS_PEB_PRE_ALLOCATE_IDXNODE_REQ:
		ssdfs_finish_pre_allocate_request(pebc, req, wait, err);
		break;

	case SSDFS_PEB_CREATE_DATA_REQ:
	case SSDFS_PEB_CREATE_LNODE_REQ:
	case SSDFS_PEB_CREATE_HNODE_REQ:
	case SSDFS_PEB_CREATE_IDXNODE_REQ:
	case SSDFS_PEB_USER_DATA_MOVE_REQ:
		ssdfs_finish_create_request(pebc, req, wait, err);
		break;

	case SSDFS_PEB_UPDATE_REQ:
	case SSDFS_PEB_PRE_ALLOC_UPDATE_REQ:
	case SSDFS_PEB_DIFF_ON_WRITE_REQ:
	case SSDFS_PEB_COLLECT_GARBAGE_REQ:
	case SSDFS_ZONE_USER_DATA_MIGRATE_REQ:
		ssdfs_finish_update_request(pebc, req, wait, err);
		break;

	default:
		SSDFS_ERR("req %p, class %#x, cmd %#x, type %#x, err %d\n",
			  req, req->private.class, req->private.cmd,
			  req->private.type, err);
		BUG();
	};

	ssdfs_segment_finish_request_cno(pebc->parent_si);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("flush_reqs %lld\n",
		  atomic64_read(&pebc->parent_si->fsi->flush_reqs));
#endif /* CONFIG_SSDFS_DEBUG */

	WARN_ON(atomic64_dec_return(&pebc->parent_si->fsi->flush_reqs) < 0);
}

/*
 * ssdfs_add_request_to_commit_wait_list() - add request into
 *                                           commit waiting list
 * @pebc: pointer on PEB container
 * @req: processed request
 *
 * The request has been processed already (its content is in the current
 * log) but it can be finished only after the log commit. The flush thread
 * needs to process other requests before the commit (for example,
 * migration stimulation). So, the request is kept in the commit waiting
 * list instead of thread_state->req. The request MUST NOT be returned
 * into the queue because it would be processed twice.
 */
static inline
void ssdfs_add_request_to_commit_wait_list(struct ssdfs_peb_container *pebc,
					   struct ssdfs_segment_request *req)
{
	struct ssdfs_thread_state *thread_state;

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	list_add_tail(&req->list, &thread_state->commit_wait_reqs);

#ifdef CONFIG_SSDFS_DEBUG
	thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * has_commit_waiting_requests() - check that requests wait the log commit
 * @pebc: pointer on PEB container
 *
 * The requests in the commit waiting list have been processed already
 * but they are finished only after the log commit.
 */
static inline
bool has_commit_waiting_requests(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state;

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	return !list_empty(&thread_state->commit_wait_reqs);
}

/*
 * ssdfs_finish_commit_waiting_requests() - finish requests waiting commit
 * @pebc: pointer on PEB container
 * @wait: wait queue head
 * @err: error code (success or failure)
 */
static
void ssdfs_finish_commit_waiting_requests(struct ssdfs_peb_container *pebc,
					  wait_queue_head_t *wait,
					  int err)
{
	struct ssdfs_thread_state *thread_state;
	struct ssdfs_segment_request *req, *tmp;
	LIST_HEAD(reqs);

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	list_splice_init(&thread_state->commit_wait_reqs, &reqs);

	list_for_each_entry_safe(req, tmp, &reqs, list) {
		list_del_init(&req->list);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, "
			  "req->private.class %#x, req->private.cmd %#x\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  req->private.class, req->private.cmd);
		thread_state->unfinished_reqs++;
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_finish_flush_request(pebc, req, wait, err);
	}
}

/*
 * ssdfs_peb_clear_current_log_pages() - clear dirty pages of current log
 * @pebi: pointer on PEB object
 */
static inline
void ssdfs_peb_clear_current_log_pages(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_folio_array *area_folios;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < SSDFS_LOG_AREA_MAX; i++) {
		area_folios = &pebi->current_log.area[i].array;
		err = ssdfs_folio_array_clear_all_dirty_folios(area_folios);
		if (unlikely(err)) {
			SSDFS_ERR("fail to clear dirty folios: "
				  "area_type %#x, err %d\n",
				  i, err);
		}
	}
}

/*
 * ssdfs_peb_clear_current_log_pages() - clear dirty pages of PEB's cache
 * @pebi: pointer on PEB object
 */
static inline
void ssdfs_peb_clear_cache_dirty_pages(struct ssdfs_peb_info *pebi)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb %llu\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_folio_array_clear_all_dirty_folios(&pebi->cache);
	if (unlikely(err)) {
		SSDFS_ERR("fail to clear dirty folios: "
			  "err %d\n",
			  err);
	}
}

/*
 * ssdfs_peb_commit_log_on_thread_stop() - commit log on thread stopping
 * @pebi: pointer on PEB object
 * @cur_segs: current segment IDs array
 * @size: size of segment IDs array size in bytes
 */
static
int ssdfs_peb_commit_log_on_thread_stop(struct ssdfs_peb_info *pebi,
					__le64 *cur_segs, size_t size)
{
	struct ssdfs_fs_info *fsi;
	u64 reserved_new_user_data_pages;
	u64 updated_user_data_pages;
	u64 flushing_user_data_requests;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);
	BUG_ON(!is_ssdfs_peb_current_log_locked(pebi));

	SSDFS_DBG("seg %llu, peb_index %u\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	if (ssdfs_peb_has_dirty_folios(pebi)) {
		/*
		 * Unexpected situation.
		 * Try to commit anyway.
		 */

		spin_lock(&fsi->volume_state_lock);
		reserved_new_user_data_pages =
			fsi->reserved_new_user_data_pages;
		updated_user_data_pages =
			fsi->updated_user_data_pages;
		flushing_user_data_requests =
			atomic64_read(&fsi->flushing_user_data_requests);
		spin_unlock(&fsi->volume_state_lock);

		SSDFS_WARN("PEB has dirty pages: "
			   "seg %llu, peb %llu, peb_type %#x, "
			   "global_fs_state %#x, "
			   "reserved_new_user_data_pages %llu, "
			   "updated_user_data_pages %llu, "
			   "flushing_user_data_requests %llu\n",
			   pebi->pebc->parent_si->seg_id,
			   pebi->peb_id, pebi->pebc->peb_type,
			   atomic_read(&fsi->global_fs_state),
			   reserved_new_user_data_pages,
			   updated_user_data_pages,
			   flushing_user_data_requests);

		err = ssdfs_peb_commit_log(pebi, cur_segs, size);
		if (unlikely(err)) {
			SSDFS_CRIT("fail to commit log: "
				   "seg %llu, peb_index %u, err %d\n",
				   pebi->pebc->parent_si->seg_id,
				   pebi->peb_index, err);

			ssdfs_peb_clear_current_log_pages(pebi);
			ssdfs_peb_clear_cache_dirty_pages(pebi);
		}
	}

	return err;
}

/*
 * ssdfs_peb_get_current_log_state() - get state of PEB's current log
 * @pebc: pointer on PEB container
 */
static
int ssdfs_peb_get_current_log_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_info *pebi = NULL;
	bool is_peb_exhausted;
	int state;
	int err = 0;

	fsi = pebc->parent_si->fsi;

try_get_current_state:
	ssdfs_peb_container_lock(pebc);

	switch (atomic_read(&pebc->migration_state)) {
	case SSDFS_PEB_NOT_MIGRATING:
		pebi = pebc->src_peb;
		if (!pebi) {
			err = -ERANGE;
			SSDFS_WARN("source PEB is NULL\n");
			goto finish_get_current_log_state;
		}
		state = atomic_read(&pebi->current_log.state);
		break;

	case SSDFS_PEB_UNDER_MIGRATION:
		pebi = pebc->src_peb;
		if (!pebi) {
			err = -ERANGE;
			SSDFS_WARN("source PEB is NULL\n");
			goto finish_get_current_log_state;
		}

		ssdfs_peb_current_log_lock(pebi);
		is_peb_exhausted = is_ssdfs_peb_exhausted(fsi, pebi);
		ssdfs_peb_current_log_unlock(pebi);

		if (is_peb_exhausted) {
			pebi = pebc->dst_peb;
			if (!pebi) {
				err = -ERANGE;
				SSDFS_WARN("destination PEB is NULL\n");
				goto finish_get_current_log_state;
			}
		}

		state = atomic_read(&pebi->current_log.state);
		break;

	case SSDFS_PEB_MIGRATION_PREPARATION:
	case SSDFS_PEB_RELATION_PREPARATION:
	case SSDFS_PEB_FINISHING_MIGRATION:
		err = -EAGAIN;
		break;

	default:
		err = -ERANGE;
		SSDFS_WARN("invalid state: %#x\n",
			   atomic_read(&pebc->migration_state));
		goto finish_get_current_log_state;
		break;
	}

finish_get_current_log_state:
	ssdfs_peb_container_unlock(pebc);

	if (err == -EAGAIN) {
		ktime_t timeout = KTIME_MAX;
		DEFINE_WAIT(wait);

		err = 0;

		timeout = ktime_add_ns(ktime_get(), jiffies_to_nsecs(HZ));
		prepare_to_wait(&pebc->migration_wq, &wait,
				TASK_INTERRUPTIBLE);
		if (is_peb_preparing_migration(pebc))
			schedule_hrtimeout(&timeout, HRTIMER_MODE_ABS);
		finish_wait(&pebc->migration_wq, &wait);
		goto try_get_current_state;
	} else if (unlikely(err))
		state = SSDFS_LOG_UNKNOWN;

	return state;
}

bool is_ssdfs_peb_exhausted(struct ssdfs_fs_info *fsi,
			    struct ssdfs_peb_info *pebi)
{
	bool is_exhausted = false;
	u16 start_block;
	u32 pages_per_peb;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !pebi);
	BUG_ON(!mutex_is_locked(&pebi->current_log.lock));
#endif /* CONFIG_SSDFS_DEBUG */

	start_block = pebi->current_log.start_block;
	pages_per_peb = min_t(u32, fsi->leb_pages_capacity,
				   fsi->peb_pages_capacity);

	switch (atomic_read(&pebi->current_log.state)) {
	case SSDFS_LOG_INITIALIZED:
	case SSDFS_LOG_COMMITTED:
	case SSDFS_LOG_CREATED:
		is_exhausted = start_block >= pages_per_peb;
		break;

	default:
		is_exhausted = false;
		break;
	};

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, peb_id %llu, start_block %u, "
		  "pages_per_peb %u, is_exhausted %#x\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id, start_block,
		  pages_per_peb, is_exhausted);
#endif /* CONFIG_SSDFS_DEBUG */

	return is_exhausted;
}

/*
 * is_ssdfs_peb_ready_to_exhaust() - check that PEB is ready to be exhausted
 * @fsi: file system info object
 * @pebi: pointer on PEB object
 * @flush_blocks: expected size of the next flush in logical blocks (0 - unknown)
 *
 * The @flush_blocks is delivered by the START_MIGRATION_NOW request
 * of mapping table. If the expected flush cannot fit into the PEB,
 * then the PEB is ready to be exhausted and the migration should
 * start before the flush.
 */
bool is_ssdfs_peb_ready_to_exhaust(struct ssdfs_fs_info *fsi,
				   struct ssdfs_peb_info *pebi,
				   u32 flush_blocks)
{
	bool is_ready_to_exhaust = false;
	u16 start_block;
	u32 blocks_per_peb;
	u16 free_data_blocks;
	u16 reserved_blocks;
	u16 min_partial_log_blocks;
	int empty_blocks;
	int available_for_data_blocks;
	int migration_state;
	int migration_phase;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !pebi || !pebi->pebc);
	BUG_ON(!mutex_is_locked(&pebi->current_log.lock));
#endif /* CONFIG_SSDFS_DEBUG */

	migration_state = atomic_read(&pebi->pebc->migration_state);
	migration_phase = atomic_read(&pebi->pebc->migration_phase);

	switch (migration_state) {
	case SSDFS_PEB_NOT_MIGRATING:
		/* continue logic */
		break;

	case SSDFS_PEB_UNDER_MIGRATION:
		switch (migration_phase) {
		case SSDFS_SRC_PEB_NOT_EXHAUSTED:
			is_ready_to_exhaust = false;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("peb under migration: "
				  "src_peb %llu is not exhausted\n",
				  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return is_ready_to_exhaust;

		default:
			/* continue logic */
			break;
		}
		break;

	case SSDFS_PEB_MIGRATION_PREPARATION:
	case SSDFS_PEB_RELATION_PREPARATION:
	case SSDFS_PEB_FINISHING_MIGRATION:
		is_ready_to_exhaust = true;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("peb is going to migrate: "
			  "src_peb %llu is exhausted\n",
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return is_ready_to_exhaust;

	default:
		SSDFS_WARN("migration_state %#x, migration_phase %#x\n",
			   migration_state, migration_phase);
		BUG();
		break;
	}

	start_block = pebi->current_log.start_block;
	blocks_per_peb = min_t(u32, fsi->leb_pages_capacity,
				    fsi->peb_pages_capacity);
	empty_blocks = blocks_per_peb - start_block;
	free_data_blocks = pebi->current_log.free_data_blocks;
	reserved_blocks = pebi->current_log.reserved_blocks;
	min_partial_log_blocks = ssdfs_peb_estimate_min_partial_log_pages(pebi);

	available_for_data_blocks = max_t(int, empty_blocks, free_data_blocks);
	reserved_blocks = max_t(u16, reserved_blocks, min_partial_log_blocks);

	switch (atomic_read(&pebi->current_log.state)) {
	case SSDFS_LOG_INITIALIZED:
	case SSDFS_LOG_COMMITTED:
	case SSDFS_LOG_CREATED:
		if (available_for_data_blocks <= reserved_blocks) {
			is_ready_to_exhaust = true;
		} else {
			u32 threshold = (u32)reserved_blocks * 2;

			if (flush_blocks > 0) {
				threshold = max_t(u32, threshold,
						  flush_blocks +
						  min_partial_log_blocks);
			}

			available_for_data_blocks -= reserved_blocks;

			if ((u32)available_for_data_blocks < threshold)
				is_ready_to_exhaust = true;
			else
				is_ready_to_exhaust = false;
		}
		break;

	default:
		is_ready_to_exhaust = false;
		break;
	};

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, peb_id %llu, free_data_blocks %u, "
		  "reserved_blocks %u, min_partial_log_blocks %u, "
		  "blocks_per_peb %u, empty_blocks %d, "
		  "flush_blocks %u, is_ready_to_exhaust %#x\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id, free_data_blocks,
		  reserved_blocks, min_partial_log_blocks,
		  blocks_per_peb, empty_blocks,
		  flush_blocks, is_ready_to_exhaust);
#endif /* CONFIG_SSDFS_DEBUG */

	return is_ready_to_exhaust;
}

static inline
bool ssdfs_peb_has_partial_empty_log(struct ssdfs_fs_info *fsi,
				     struct ssdfs_peb_info *pebi)
{
	bool has_partial_empty_log = false;
	u16 start_block;
	u32 blocks_per_peb;
	u16 log_blocks;
	int empty_blocks;
	u16 min_partial_log_blocks;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !pebi);
	BUG_ON(!mutex_is_locked(&pebi->current_log.lock));
#endif /* CONFIG_SSDFS_DEBUG */

	start_block = pebi->current_log.start_block;
	blocks_per_peb = min_t(u32, fsi->leb_pages_capacity,
				    fsi->peb_pages_capacity);
	log_blocks = pebi->log_blocks;
	min_partial_log_blocks = ssdfs_peb_estimate_min_partial_log_pages(pebi);

	switch (atomic_read(&pebi->current_log.state)) {
	case SSDFS_LOG_INITIALIZED:
	case SSDFS_LOG_COMMITTED:
	case SSDFS_LOG_CREATED:
		empty_blocks = blocks_per_peb - start_block;
		if (empty_blocks < 0)
			has_partial_empty_log = false;
		else if (empty_blocks < min_partial_log_blocks)
			has_partial_empty_log = true;
		else
			has_partial_empty_log = false;
		break;

	default:
		has_partial_empty_log = false;
		break;
	};

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, peb_id %llu, start_block %u, "
		  "blocks_per_peb %u, log_blocks %u, "
		  "min_partial_log_blocks %u, "
		  "has_partial_empty_log %#x\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id, start_block,
		  blocks_per_peb, log_blocks,
		  min_partial_log_blocks,
		  has_partial_empty_log);
#endif /* CONFIG_SSDFS_DEBUG */

	return has_partial_empty_log;
}

static inline
bool has_commit_log_now_requested(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_request *req = NULL;
	bool commit_log_now = false;
	int err;

	if (is_ssdfs_requests_queue_empty(&pebc->update_rq))
		return false;

	err = ssdfs_requests_queue_remove_first(&pebc->update_rq, &req);
	if (err || !req)
		return false;

	commit_log_now = req->private.cmd == SSDFS_COMMIT_LOG_NOW;
	ssdfs_requests_queue_add_head(&pebc->update_rq, req);
	return commit_log_now;
}

static inline
bool has_start_migration_now_requested(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_request *req = NULL;
	bool start_migration_now = false;
	int err;

	if (is_ssdfs_requests_queue_empty(&pebc->update_rq))
		return false;

	err = ssdfs_requests_queue_remove_first(&pebc->update_rq, &req);
	if (err || !req)
		return false;

	start_migration_now = req->private.cmd == SSDFS_START_MIGRATION_NOW;
	ssdfs_requests_queue_add_head(&pebc->update_rq, req);
	return start_migration_now;
}

static inline
void ssdfs_peb_check_update_queue(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_request *req = NULL;
	int err;

	if (is_ssdfs_requests_queue_empty(&pebc->update_rq)) {
		SSDFS_DBG("update request queue is empty\n");
		return;
	}

	err = ssdfs_requests_queue_remove_first(&pebc->update_rq, &req);
	if (err || !req)
		return;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);
	SSDFS_DBG("req->private.class %#x, req->private.cmd %#x\n",
		  req->private.class, req->private.cmd);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_requests_queue_add_head(&pebc->update_rq, req);
	return;
}

static inline
bool is_segment_under_regular_activity(struct ssdfs_segment_info *si)
{
	return atomic_read(&si->activity_type) ==
				SSDFS_SEG_OBJECT_REGULAR_ACTIVITY;
}

static inline
int ssdfs_mark_segment_under_finishing_migration(struct ssdfs_segment_info *si)
{
	wait_queue_head_t *wait_queue;
	int activity_type;
	int number_of_tries = 0;

	wait_queue = &si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

try_change_activity_type:
	activity_type = atomic_cmpxchg(&si->activity_type,
				SSDFS_SEG_OBJECT_REGULAR_ACTIVITY,
				SSDFS_SEG_UNDER_FINISHING_MIGRATION);

	switch (activity_type) {
	case SSDFS_SEG_OBJECT_REGULAR_ACTIVITY:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("segment %llu is under finishing migration activity\n",
			  si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */
		break;

	case SSDFS_SEG_UNDER_GC_ACTIVITY:
		/*
		 * GC requests could initiate the migration finishing.
		 */
		activity_type = atomic_cmpxchg(&si->activity_type,
					SSDFS_SEG_UNDER_GC_ACTIVITY,
					SSDFS_SEG_UNDER_GC_FINISHING_MIGRATION);

		switch (activity_type) {
		case SSDFS_SEG_UNDER_GC_ACTIVITY:
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("segment %llu is under GC + finishing migration\n",
				  si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */
			break;

		default:
			goto try_wait_regular_activity;
		}
		break;

	default:
try_wait_regular_activity:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("segment %llu is busy under activity %#x\n",
			   si->seg_id, activity_type);
#endif /* CONFIG_SSDFS_DEBUG */

		wait_event_killable_timeout(*wait_queue,
				is_segment_under_regular_activity(si),
				HZ);

		if (number_of_tries < SSDFS_MAX_NUMBER_OF_TRIES) {
			number_of_tries++;
			goto try_change_activity_type;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("segment %llu is busy under activity %#x\n",
			   si->seg_id, activity_type);
#endif /* CONFIG_SSDFS_DEBUG */

		return -EBUSY;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("segment %llu is under finishing migration activity\n",
		  si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

static inline
int ssdfs_revert_segment_to_regular_activity(struct ssdfs_segment_info *si)
{
	int activity_type;

	activity_type = atomic_cmpxchg(&si->activity_type,
				SSDFS_SEG_UNDER_FINISHING_MIGRATION,
				SSDFS_SEG_OBJECT_REGULAR_ACTIVITY);

	switch (activity_type) {
	case SSDFS_SEG_UNDER_FINISHING_MIGRATION:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("segment %llu has been reverted "
			  "from finishing migration activity\n",
			  si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */
		break;

	case SSDFS_SEG_UNDER_GC_FINISHING_MIGRATION:
		/*
		 * GC requests could initiate the migration finishing.
		 */
		activity_type = atomic_cmpxchg(&si->activity_type,
					SSDFS_SEG_UNDER_GC_FINISHING_MIGRATION,
					SSDFS_SEG_UNDER_GC_ACTIVITY);

		switch (activity_type) {
		case SSDFS_SEG_UNDER_GC_FINISHING_MIGRATION:
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("segment %llu remains under GC activity\n",
				  si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */
			wake_up_all(&si->wait_queue[SSDFS_PEB_FLUSH_THREAD]);
			break;

		default:
			goto report_failure;
		}
		break;

	default:
report_failure:
		SSDFS_WARN("segment %llu is under activity %#x\n",
			   si->seg_id, activity_type);
		return -EFAULT;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("segment %llu has been reverted "
		  "from finishing migration activity\n",
		  si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

static inline
int __ssdfs_peb_finish_migration(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_peb_info *pebi;
	struct ssdfs_peb_mapping_table *maptbl;
	struct ssdfs_segment_request *req;
	int err1;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb_index %u\n",
		  pebc->parent_si->seg_id, pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	maptbl = si->fsi->maptbl;

	err = ssdfs_mark_segment_under_finishing_migration(si);
	if (unlikely(err)) {
		SSDFS_ERR("fail to mark segment under finishing migration: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  err);
		goto finish_method;
	}

	err = ssdfs_peb_finish_migration(pebc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to finish migration: "
			  "seg %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
		goto revert_activity;
	}

	/*
	 * The responsibility of finish migration code
	 * is to copy the state of valid blocks of
	 * source erase block into the buffers.
	 * So, this buffered state of valid blocks
	 * should be commited ASAP. It needs to send
	 * the COMMIT_LOG_NOW command to guarantee
	 * that valid blocks will be flushed on the volume.
	 */

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			goto revert_activity;
		}
	}

	req = ssdfs_request_alloc();
	if (IS_ERR_OR_NULL(req)) {
		err = (req == NULL ? -ENOMEM : PTR_ERR(req));
		SSDFS_ERR("fail to allocate request: "
			  "err %d\n", err);
		goto revert_activity;
	}

	ssdfs_request_init(req, si->fsi->pagesize);
	ssdfs_get_request(req);

	err = ssdfs_segment_commit_log_async2(si, SSDFS_REQ_ASYNC,
						pebc->peb_index, req);
	if (unlikely(err)) {
		SSDFS_ERR("commit log request failed: "
			  "err %d\n", err);
		ssdfs_put_request(req);
		ssdfs_request_free(req, si);
		goto revert_activity;
	}

	err = ssdfs_revert_segment_to_regular_activity(si);
	if (unlikely(err)) {
		SSDFS_ERR("fail to revert segment to regular activity: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  err);
		goto finish_method;
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		goto finish_method;
	}

	if (is_ssdfs_maptbl_going_to_be_destroyed(maptbl)) {
		SSDFS_WARN("seg %llu, peb_index %u\n",
			   pebc->parent_si->seg_id,
			   pebc->peb_index);
	}

	err = ssdfs_peb_container_change_state(pebc);
	ssdfs_unlock_current_peb(pebc);

	if (unlikely(err)) {
		SSDFS_ERR("fail to change peb state: "
			  "err %d\n", err);
		goto finish_method;
	}

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;

revert_activity:
	/*
	 * The segment cannot remain under finishing migration
	 * activity. Otherwise, the GC thread waits the end of
	 * migration finishing forever and nobody is able to
	 * finish the migration of the segment's PEBs.
	 */
	err1 = ssdfs_revert_segment_to_regular_activity(si);
	if (unlikely(err1)) {
		SSDFS_ERR("fail to revert segment to regular activity: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  err1);
	}

	goto finish_method;
}

static inline
bool need_wait_next_create_data_request(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_segment_info *si = pebi->pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	bool has_pending_blocks = false;
	bool has_reserved_blocks = false;
	int state;
	bool is_current_seg = false;
	u64 reserved_blocks = 0;
	u64 pending_blocks = 0;
	bool need_wait = false;

	if (!is_ssdfs_peb_containing_user_data(pebi->pebc))
		goto finish_check;

	if (is_unmount_in_progress(si->fsi))
		goto finish_check;

	spin_lock(&si->pending_lock);
	pending_blocks = si->pending_new_user_data_pages;
	has_pending_blocks = si->pending_new_user_data_pages > 0;
	spin_unlock(&si->pending_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pending_blocks %llu\n", pending_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	if (has_pending_blocks) {
		need_wait = true;
		goto finish_check;
	}

	spin_lock(&fsi->volume_state_lock);
	reserved_blocks = fsi->reserved_new_user_data_pages;
	has_reserved_blocks = fsi->reserved_new_user_data_pages > 0;
	spin_unlock(&fsi->volume_state_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_blocks %llu\n", reserved_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	state = atomic_read(&si->obj_state);
	is_current_seg = (state == SSDFS_CURRENT_SEG_OBJECT);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("is_current_seg %#x, has_reserved_blocks %#x\n",
		  is_current_seg, has_reserved_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	need_wait = is_current_seg && has_reserved_blocks;

finish_check:
	return need_wait;
}

static inline
bool need_wait_next_update_request(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_segment_info *si = pebi->pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	bool has_pending_blocks = false;
	bool has_updated_blocks = false;
	u64 updated_blocks = 0;
	u64 pending_blocks = 0;
	bool need_wait = false;

	if (!is_ssdfs_peb_containing_user_data(pebi->pebc))
		goto finish_check;

	if (is_unmount_in_progress(si->fsi))
		goto finish_check;

	spin_lock(&pebi->pebc->pending_lock);
	pending_blocks = pebi->pebc->pending_updated_user_data_pages;
	has_pending_blocks = pending_blocks > 0;
	spin_unlock(&pebi->pebc->pending_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pending_blocks %llu\n", pending_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	if (has_pending_blocks) {
		need_wait = true;
		goto finish_check;
	}

	spin_lock(&fsi->volume_state_lock);
	updated_blocks = fsi->updated_user_data_pages;
	has_updated_blocks = fsi->updated_user_data_pages > 0;
	spin_unlock(&fsi->volume_state_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("updated_blocks %llu\n", updated_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	need_wait = has_updated_blocks;

finish_check:
	return need_wait;
}

static inline
bool no_more_updated_pages(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	bool has_updated_pages = false;

	if (!is_ssdfs_peb_containing_user_data(pebc))
		return true;

	spin_lock(&fsi->volume_state_lock);
	has_updated_pages = fsi->updated_user_data_pages > 0;
	spin_unlock(&fsi->volume_state_lock);

	return !has_updated_pages;
}

static inline
bool should_wake_up_for_fs_state(struct ssdfs_peb_container *pebc)
{
	if (is_regular_fs_operations(pebc->parent_si))
		return false;
	else if (is_unmount_in_progress(pebc->parent_si->fsi))
		return true;
	else if (is_ssdfs_peb_containing_user_data(pebc))
		return false;
	else
		return true;
}

/* Flush thread possible states */
enum {
	SSDFS_FLUSH_THREAD_ERROR,				/* 0x00 */
	SSDFS_FLUSH_THREAD_FREE_SPACE_ABSENT,			/* 0x01 */
	SSDFS_FLUSH_THREAD_RO_STATE,				/* 0x02 */
	SSDFS_FLUSH_THREAD_NEED_CREATE_LOG,			/* 0x03 */
	SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION,		/* 0x04 */
	SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST,			/* 0x05 */
	SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST,			/* 0x06 */
	SSDFS_FLUSH_THREAD_PROCESS_CREATE_REQUEST,		/* 0x07 */
	SSDFS_FLUSH_THREAD_WAIT_NEXT_CREATE,			/* 0x08 */
	SSDFS_FLUSH_THREAD_RESTART_CREATE_PROCESSING,		/* 0x09 */
	SSDFS_FLUSH_THREAD_PROCESS_UPDATE_REQUEST,		/* 0x0A */
	SSDFS_FLUSH_THREAD_WAIT_NEXT_UPDATE,			/* 0x0B */
	SSDFS_FLUSH_THREAD_RESTART_UPDATE_PROCESSING,		/* 0x0C */
	SSDFS_FLUSH_THREAD_PROCESS_EXTENT_INVALIDATE,		/* 0x0D */
	SSDFS_FLUSH_THREAD_WAIT_NEXT_INVALIDATE,		/* 0x0E */
	SSDFS_FLUSH_THREAD_RESTART_INVALIDATE_PROCESSING,	/* 0x0F */
	SSDFS_FLUSH_THREAD_CHECK_MIGRATION_NEED,		/* 0x10 */
	SSDFS_FLUSH_THREAD_START_MIGRATION_NOW,			/* 0x11 */
	SSDFS_FLUSH_THREAD_COMMIT_LOG,				/* 0x12 */
	SSDFS_FLUSH_THREAD_PROCESS_SYNCFS,			/* 0x13 */
	SSDFS_FLUSH_THREAD_PROCESS_FSYNC,			/* 0x14 */
	SSDFS_FLUSH_THREAD_DELEGATE_CREATE_ROLE,		/* 0x15 */
	SSDFS_FLUSH_THREAD_MUST_STOP_NOW,			/* 0x16 */
};

/*
 * is_segment_create_queue_orphaned() - check that nobody processes
 *                                      segment's create queue
 * @si: segment object
 */
static inline
bool is_segment_create_queue_orphaned(struct ssdfs_segment_info *si)
{
	int i;

	for (i = 0; i < si->pebs_count; i++) {
		struct ssdfs_peb_container *pebc = SEG2PEBC(si, i);

		if (pebc && is_peb_joined_into_create_requests_queue(pebc))
			return false;
	}

	return true;
}

/*
 * ssdfs_failed_flush_thread_has_requests() - check requests for failed thread
 * @pebc: pointer on PEB container
 *
 * The failed flush thread never processes requests again. But other
 * threads can still add requests into the PEB's update queue (and
 * into segment's create queue if nobody has taken the create role).
 * Such requests have to be failed. Otherwise, their waiters
 * (writeback, fsync, sync_fs, umount) will wait forever.
 */
static inline
bool ssdfs_failed_flush_thread_has_requests(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_info *si = pebc->parent_si;

	if (!is_ssdfs_requests_queue_empty(&pebc->update_rq))
		return true;

	return !is_ssdfs_requests_queue_empty(&si->create_rq) &&
		is_segment_create_queue_orphaned(si);
}

/*
 * ssdfs_failed_flush_thread_reject_requests() - fail requests of failed thread
 * @pebc: pointer on PEB container
 */
static inline
void ssdfs_failed_flush_thread_reject_requests(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;

	if (!is_ssdfs_requests_queue_empty(&pebc->update_rq)) {
		ssdfs_requests_queue_remove_all(fsi, &pebc->update_rq,
						-EROFS);
	}

	if (!is_ssdfs_requests_queue_empty(&si->create_rq) &&
	    is_segment_create_queue_orphaned(si)) {
		ssdfs_requests_queue_remove_all(fsi, &si->create_rq,
						-EROFS);
	}
}

#define FLUSH_THREAD_SHOULD_STOP(pebc) \
	(ssdfs_peb_thread_should_stop(pebc, SSDFS_PEB_FLUSH_THREAD))
#define FLUSH_THREAD_MOUNT_WAIT_TIMEOUT	(msecs_to_jiffies(100))
#define FLUSH_THREAD_WAKE_CONDITION(pebc) \
	(FLUSH_THREAD_SHOULD_STOP(pebc) || have_flush_requests(pebc))
#define FLUSH_FAILED_THREAD_WAKE_CONDITION(pebc) \
	(FLUSH_THREAD_SHOULD_STOP(pebc) || \
	 ssdfs_failed_flush_thread_has_requests(pebc))
#define FLUSH_THREAD_CUR_SEG_WAKE_CONDITION(pebc) \
	(FLUSH_THREAD_SHOULD_STOP(pebc) || have_flush_requests(pebc) || \
	 is_unmount_in_progress(pebc->parent_si->fsi) || \
	 atomic_read(&pebc->parent_si->obj_state) != SSDFS_CURRENT_SEG_OBJECT || \
	 should_wake_up_for_fs_state(pebc))
#define FLUSH_THREAD_UPDATE_WAKE_CONDITION(pebc) \
	(FLUSH_THREAD_SHOULD_STOP(pebc) || have_flush_requests(pebc) || \
	 is_unmount_in_progress(pebc->parent_si->fsi) || \
	 no_more_updated_pages(pebc) || \
	 should_wake_up_for_fs_state(pebc))
#define FLUSH_THREAD_INVALIDATE_WAKE_CONDITION(pebc) \
	(FLUSH_THREAD_SHOULD_STOP(pebc) || have_flush_requests(pebc) || \
	 should_wake_up_for_fs_state(pebc))

static inline
int ssdfs_check_peb_init_state(u64 seg_id, u64 peb_id, int state,
				struct completion *init_end)
{
	int res;

	if (peb_id >= U64_MAX ||
	    state == SSDFS_PEB_OBJECT_INITIALIZED ||
	    !init_end) {
		/* do nothing */
		return 0;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("WAIT PEB INIT END: "
		  "seg_id %llu, peb_id %llu, "
		  "state %#x, init_end %p\n",
		  seg_id, peb_id, state, init_end);
#endif /* CONFIG_SSDFS_DEBUG */

	res = wait_for_completion_timeout(init_end, SSDFS_DEFAULT_TIMEOUT);
	if (res == 0) {
		SSDFS_ERR("PEB init failed: "
			  "seg %llu, peb %llu\n",
			  seg_id, peb_id);
		return -ERANGE;
	}

	return 0;
}

static inline
int ssdfs_check_src_peb_init_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_peb_info *pebi = NULL;
	struct completion *init_end = NULL;
	u64 peb_id = U64_MAX;
	int state = SSDFS_PEB_OBJECT_UNKNOWN_STATE;

	ssdfs_peb_container_lock(pebc);
	pebi = pebc->src_peb;
	if (pebi) {
		init_end = &pebi->init_end;
		peb_id = pebi->peb_id;
		state = atomic_read(&pebi->state);
	}
	ssdfs_peb_container_unlock(pebc);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, state %#x, init_end %p\n",
		  peb_id, state, init_end);
#endif /* CONFIG_SSDFS_DEBUG */

	return ssdfs_check_peb_init_state(pebc->parent_si->seg_id,
					  peb_id, state, init_end);
}

static inline
int ssdfs_check_dst_peb_init_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_peb_info *pebi = NULL;
	struct completion *init_end = NULL;
	u64 peb_id = U64_MAX;
	int state = SSDFS_PEB_OBJECT_UNKNOWN_STATE;

	ssdfs_peb_container_lock(pebc);
	pebi = pebc->dst_peb;
	if (pebi) {
		init_end = &pebi->init_end;
		peb_id = pebi->peb_id;
		state = atomic_read(&pebi->state);
	}
	ssdfs_peb_container_unlock(pebc);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, state %#x, init_end %p\n",
		  peb_id, state, init_end);
#endif /* CONFIG_SSDFS_DEBUG */

	return ssdfs_check_peb_init_state(pebc->parent_si->seg_id,
					  peb_id, state, init_end);
}

static inline
int ssdfs_check_peb_container_init_state(struct ssdfs_peb_container *pebc)
{
	int err;

	err = ssdfs_check_src_peb_init_state(pebc);
	if (!err)
		err = ssdfs_check_dst_peb_init_state(pebc);

	return err;
}

/*
 * ssdfs_process_error_state() - process error state
 * @pebc: pointer on PEB container
 *
 * This function tries to process the erroneous state.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - failed thread goes to sleep.
 */
static
int ssdfs_process_error_state(struct ssdfs_peb_container *pebc,
			       int err)
{
	struct ssdfs_thread_state *thread_state = NULL;
	wait_queue_head_t *wait_queue;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	wait_queue = &pebc->parent_si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(err == 0);
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_ERROR);

	SSDFS_DBG("[FLUSH THREAD STATE] ERROR\n");
	SSDFS_DBG("thread after-error state: "
		  "seg %llu, peb_index %u, err %d\n",
		  pebc->parent_si->seg_id, pebc->peb_index, err);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	SSDFS_ERR("seg %llu, peb_index %u, err %d\n",
		  pebc->parent_si->seg_id, pebc->peb_index, err);

	thread_state->err = err;

	/* log will be never committed: don't keep waiters forever */
	ssdfs_finish_commit_waiting_requests(pebc, wait_queue, -EROFS);
	atomic_set(&pebc->migration_reqs, 0);
	thread_state->has_migration_check_requested = false;

	if (have_flush_requests(pebc)) {
		ssdfs_requests_queue_remove_all(pebc->parent_si->fsi,
						&pebc->update_rq,
						-EROFS);
	}

	if (is_peb_joined_into_create_requests_queue(pebc))
		ssdfs_peb_find_next_log_creation_thread(pebc);

	/*
	 * Check that we've delegated log creation role.
	 * Otherwise, simply forget about creation queue.
	 */
	if (is_peb_joined_into_create_requests_queue(pebc)) {
		spin_lock(&pebc->crq_ptr_lock);
		ssdfs_requests_queue_remove_all(pebc->parent_si->fsi,
						pebc->create_rq,
						-EROFS);
		spin_unlock(&pebc->crq_ptr_lock);

		ssdfs_peb_forget_create_requests_queue(pebc);
	}

	thread_state->state = SSDFS_FLUSH_THREAD_MUST_STOP_NOW;

	if (FLUSH_THREAD_SHOULD_STOP(pebc)) {
		err = 0;
	} else {
		/* failed thread goes to sleep */
		err = -EFAULT;
	}

#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_process_free_space_absent_state() - process absence of free space
 * @pebc: pointer on PEB container
 *
 * This function tries to process the absence of free space.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENOSPC     - free space is absent.
 */
static
int ssdfs_process_free_space_absent_state(struct ssdfs_peb_container *pebc,
					  int err)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_mapping_table *maptbl;
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_peb_info *pebi = NULL;
	int res = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_FREE_SPACE_ABSENT);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;
	fsi = si->fsi;
	maptbl = fsi->maptbl;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("[FLUSH THREAD STATE] FREE SPACE ABSENT: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			res = err;
			goto finish_method;
		}
	}

	if (is_peb_joined_into_create_requests_queue(pebc)) {
		res = ssdfs_peb_find_next_log_creation_thread(pebc);
		if (res == -ENOSPC) {
			res = 0;
			thread_state->err = -ENOSPC;
		} else if (unlikely(res)) {
			SSDFS_WARN("fail to delegate log creation role:"
				   " seg %llu, peb_index %u, err %d\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index, res);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = res;
			goto finish_method;
		}
	}

	/*
	 * Check that we've delegated log creation role.
	 * Otherwise, simply forget about creation queue.
	 */
	if (is_peb_joined_into_create_requests_queue(pebc)) {
		spin_lock(&pebc->crq_ptr_lock);
		ssdfs_requests_queue_remove_all(pebc->parent_si->fsi,
						pebc->create_rq,
						-EROFS);
		spin_unlock(&pebc->crq_ptr_lock);

		ssdfs_peb_forget_create_requests_queue(pebc);
	}

	if (err == -ENOSPC && have_flush_requests(pebc)) {
		thread_state->err = -ENOSPC;

		if (is_peb_under_migration(pebc)) {
			res = __ssdfs_peb_finish_migration(pebc);
			if (unlikely(res))
				goto finish_process_free_space_absence;
		}

		res = ssdfs_peb_start_migration(pebc);
		if (unlikely(res))
			goto finish_process_free_space_absence;

		pebi = ssdfs_get_current_peb_locked(pebc);
		if (IS_ERR_OR_NULL(pebi)) {
			res = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
			SSDFS_ERR("fail to get PEB object: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, res);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = res;
			goto finish_process_free_space_absence;
		}

		if (is_ssdfs_maptbl_going_to_be_destroyed(maptbl)) {
			SSDFS_WARN("seg %llu, peb_index %u\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index);
		}

		res = ssdfs_peb_container_change_state(pebc);
		ssdfs_unlock_current_peb(pebc);

finish_process_free_space_absence:
		if (unlikely(res)) {
			SSDFS_WARN("fail to start PEB's migration: "
				   "seg %llu, peb_index %u, err %d\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index, res);
			ssdfs_requests_queue_remove_all(pebc->parent_si->fsi,
							&pebc->update_rq,
							-ENOSPC);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = res;
			goto finish_method;
		}

		res = 0;
		thread_state->state = SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
		goto finish_method;
	} else if (have_flush_requests(pebc)) {
		ssdfs_requests_queue_remove_all(pebc->parent_si->fsi,
						&pebc->update_rq,
						-ENOSPC);
	}

	res = -ENOSPC;
	thread_state->state = SSDFS_FLUSH_THREAD_FREE_SPACE_ABSENT;
	thread_state->err = -ENOSPC;

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return res;
}

/*
 * ssdfs_process_read_only_state() - process READ-ONLY state
 * @pebc: pointer on PEB container
 *
 * This function tries to process the READ-ONLY state.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EFAULT     - file system is inconsistent.
 * %-EROFS      - file system in RO state -> go to sleep
 */
static
int ssdfs_process_read_only_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_mapping_table *maptbl;
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_peb_info *pebi = NULL;
	__le64 cur_segs[SSDFS_CUR_SEGS_COUNT];
	size_t size = sizeof(__le64) * SSDFS_CUR_SEGS_COUNT;
	int state;
	bool log_has_been_commited = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_RO_STATE);

	SSDFS_DBG("[FLUSH THREAD STATE] READ-ONLY STATE: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;
	fsi = si->fsi;
	maptbl = fsi->maptbl;

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	if (!(fsi->sb->s_flags & SB_RDONLY)) {
		/*
		 * File system state was changed.
		 * Now file system has RW state.
		 */
		if (fsi->fs_state == SSDFS_ERROR_FS) {
			err = -ERANGE;
			ssdfs_peb_current_log_lock(pebi);
			if (ssdfs_peb_has_dirty_folios(pebi))
				ssdfs_peb_clear_current_log_pages(pebi);
			ssdfs_peb_current_log_unlock(pebi);
			ssdfs_unlock_current_peb(pebc);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			err = -EFAULT;
			goto finish_method;
		} else {
			/*
			 * PEB container is locked already and @pebi
			 * is the current PEB. Don't use
			 * ssdfs_peb_get_current_log_state() here
			 * because it tries to lock the PEB container
			 * again (deadlock on migration_lock).
			 */
			state = atomic_read(&pebi->current_log.state);
			if (state <= SSDFS_LOG_UNKNOWN ||
			    state >= SSDFS_LOG_STATE_MAX) {
				err = -ERANGE;
				SSDFS_WARN("invalid log state: "
					   "state %#x\n",
					   state);
				ssdfs_unlock_current_peb(pebc);
				thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
				thread_state->err = err;
				goto finish_method;
			}

			thread_state->err = 0;

			if (state != SSDFS_LOG_CREATED) {
				err = 0;
				thread_state->state =
					SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
				ssdfs_unlock_current_peb(pebc);
				goto finish_method;
			}

			err = 0;
			thread_state->state =
				SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
			ssdfs_unlock_current_peb(pebc);
			goto finish_method;
		}
	} else if (have_flush_requests(pebc)) {
		ssdfs_requests_queue_remove_all(pebc->parent_si->fsi,
						&pebc->update_rq,
						-EROFS);

		if (is_peb_joined_into_create_requests_queue(pebc)) {
			spin_lock(&pebc->crq_ptr_lock);
			ssdfs_requests_queue_remove_all(pebc->parent_si->fsi,
							pebc->create_rq,
							-EROFS);
			spin_unlock(&pebc->crq_ptr_lock);
		}
	}

	ssdfs_peb_current_log_lock(pebi);
	if (ssdfs_peb_has_dirty_folios(pebi)) {
		if (fsi->fs_state == SSDFS_ERROR_FS) {
			err = -ERANGE;
			ssdfs_peb_clear_current_log_pages(pebi);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
		} else {
			ssdfs_peb_current_log_unlock(pebi);
			err = ssdfs_prepare_current_segment_ids(fsi,
								cur_segs,
								size);
			if (unlikely(err)) {
				SSDFS_ERR("fail to prepare current segments IDs: "
					  "err %d\n", err);
				ssdfs_peb_current_log_lock(pebi);
				ssdfs_peb_clear_current_log_pages(pebi);
				ssdfs_peb_clear_cache_dirty_pages(pebi);
				ssdfs_peb_current_log_unlock(pebi);
				thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
				thread_state->err = err;
				ssdfs_unlock_current_peb(pebc);
				goto finish_method;
			}
			ssdfs_peb_current_log_lock(pebi);

			err = ssdfs_peb_commit_log(pebi, cur_segs, size);
			if (unlikely(err)) {
				SSDFS_CRIT("fail to commit log: "
					   "seg %llu, peb_index %u, "
					   "err %d\n",
					   pebc->parent_si->seg_id,
					   pebc->peb_index,
					   err);
				ssdfs_peb_clear_current_log_pages(pebi);
				ssdfs_peb_clear_cache_dirty_pages(pebi);
				thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
				thread_state->err = err;
			} else
				log_has_been_commited = true;
		}
	}
	ssdfs_peb_current_log_unlock(pebi);

	if (!err) {
		if (log_has_been_commited) {
			if (is_ssdfs_maptbl_going_to_be_destroyed(maptbl)) {
				SSDFS_WARN("seg %llu, peb_index %u\n",
					   pebc->parent_si->seg_id,
					   pebc->peb_index);
			}

			err = ssdfs_peb_container_change_state(pebc);
			if (unlikely(err)) {
				SSDFS_CRIT("fail to change peb state: "
					  "err %d\n", err);
				thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
				thread_state->err = err;
			}
		}

		if (FLUSH_THREAD_SHOULD_STOP(pebc)) {
			err = 0;
			thread_state->err = err;
			thread_state->state =
				SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
		} else {
			err = -EROFS;
			thread_state->err = err;
			thread_state->state = SSDFS_FLUSH_THREAD_RO_STATE;
		}
	}

	ssdfs_unlock_current_peb(pebc);

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

static inline
bool is_ssdfs_commit_only_request(struct ssdfs_segment_request *req);

/*
 * can_exhausted_peb_be_released() - check that exhausted PEB can be released
 * @pebc: pointer on PEB container
 * @peb_has_dirty_folios: does PEB have dirty folios?
 *
 * The exhausted PEB without any valid block doesn't need
 * in migration. Nothing should be moved into a new PEB and
 * the creation of new log has no sense because there is
 * nothing to write. Such PEB (and segment) needs to be cleaned
 * by GC logic (erased and unmapped from the LEB).
 *
 * RETURN: true if PEB can be released without migration.
 */
static
bool can_exhausted_peb_be_released(struct ssdfs_peb_container *pebc,
				   bool peb_has_dirty_folios)
{
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_peb_blk_bmap *peb_blkbmap;
	int used_pages;
	int invalid_pages;

	if (peb_has_dirty_folios)
		return false;

	if (is_peb_under_migration(pebc))
		return false;

	if (is_peb_joined_into_create_requests_queue(pebc) &&
	    !is_create_requests_queue_empty(pebc))
		return false;

	if (pebc->peb_index >= si->blk_bmap.pebs_count)
		return false;

	peb_blkbmap = &si->blk_bmap.peb[pebc->peb_index];

	used_pages = ssdfs_src_blk_bmap_get_used_pages(peb_blkbmap);
	if (used_pages != 0)
		return false;

	if (atomic_read(&pebc->peb_state) == SSDFS_MAPTBL_DIRTY_PEB_STATE)
		return true;

	invalid_pages = ssdfs_src_blk_bmap_get_invalid_pages(peb_blkbmap);
	if (invalid_pages <= 0)
		return false;

	return true;
}

/*
 * ssdfs_release_exhausted_peb_without_migration() - release exhausted PEB
 * @pebc: pointer on PEB container
 *
 * The exhausted PEB has no valid blocks. This function marks
 * the PEB as dirty (if it is not dirty yet), forgets the dirty
 * state of the block bitmap (there is nothing to store), and
 * finishes the requests in the update queue without the log
 * creation. The commit-only requests (COMMIT_LOG_NOW, SYNC_FS,
 * FSYNC) and START_MIGRATION_NOW request have nothing to write,
 * so, they are finished successfully. Any other request is
 * unexpected for the PEB without valid blocks.
 *
 * The caller has to hold the current PEB locked.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_release_exhausted_peb_without_migration(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_thread_state *thread_state;
	struct ssdfs_peb_blk_bmap *peb_blkbmap;
	struct ssdfs_segment_request *req = NULL;
	wait_queue_head_t *wait_queue;
	int res;
	int err = 0;

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	wait_queue = &si->wait_queue[SSDFS_PEB_FLUSH_THREAD];
	peb_blkbmap = &si->blk_bmap.peb[pebc->peb_index];

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("release exhausted PEB without migration: "
		  "seg %llu, peb_index %u, peb_state %#x\n",
		  si->seg_id, pebc->peb_index,
		  atomic_read(&pebc->peb_state));
#endif /* CONFIG_SSDFS_DEBUG */

	if (atomic_read(&pebc->peb_state) != SSDFS_MAPTBL_DIRTY_PEB_STATE) {
		err = ssdfs_peb_container_change_state(pebc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to change PEB state: "
				  "seg %llu, peb_index %u, err %d\n",
				  si->seg_id, pebc->peb_index, err);
			return err;
		}
	}

	down_read(&peb_blkbmap->lock);
	if (peb_blkbmap->src != NULL) {
		res = ssdfs_block_bmap_lock(peb_blkbmap->src);
		if (unlikely(res)) {
			SSDFS_ERR("fail to lock block bitmap: err %d\n", res);
			err = res;
		} else {
			ssdfs_block_bmap_clear_dirty_state(peb_blkbmap->src);
			ssdfs_block_bmap_unlock(peb_blkbmap->src);
		}
	}
	up_read(&peb_blkbmap->lock);

	if (unlikely(err))
		return err;

	while (!is_ssdfs_requests_queue_empty(&pebc->update_rq)) {
		res = ssdfs_requests_queue_remove_first(&pebc->update_rq,
							&req);
		if (res == -ENODATA) {
			/* queue is empty */
			break;
		} else if (unlikely(res)) {
			SSDFS_ERR("fail to get update request: err %d\n",
				  res);
			return res;
		}

#ifdef CONFIG_SSDFS_DEBUG
		thread_state->unfinished_reqs++;
#endif /* CONFIG_SSDFS_DEBUG */

		if (is_ssdfs_commit_only_request(req) ||
		    (req->private.class == SSDFS_PEB_UPDATE_REQ &&
		     req->private.cmd == SSDFS_START_MIGRATION_NOW)) {
			/* nothing to write */
			res = 0;
		} else {
			res = -ERANGE;
			SSDFS_WARN("unexpected request for PEB "
				   "without valid blocks: "
				   "seg %llu, peb_index %u, "
				   "class %#x, cmd %#x\n",
				   si->seg_id, pebc->peb_index,
				   req->private.class,
				   req->private.cmd);
		}

		ssdfs_finish_flush_request(pebc, req, wait_queue, res);
	}

	return 0;
}

/*
 * ssdfs_process_need_create_log_state() - create log
 * @pebc: pointer on PEB container
 *
 * This function tries to process the state of log creation.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENOENT     - no necessity to create log.
 * %-EFAULT     - fail to create the log.
 */
static
int ssdfs_process_need_create_log_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si;
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_mapping_table *maptbl;
	struct ssdfs_peb_info *pebi = NULL;
	struct ssdfs_segment_blk_bmap *blk_bmap;
	u64 peb_id = U64_MAX;
	bool is_peb_exhausted = false;
	bool peb_has_dirty_folios = false;
	bool is_blk_bmap_dirty = false;
	bool need_create_log = true;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_NEED_CREATE_LOG);

	SSDFS_DBG("[FLUSH THREAD STATE] NEED CREATE LOG: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;
	fsi = si->fsi;
	maptbl = fsi->maptbl;
	blk_bmap = &si->blk_bmap;

	if (fsi->sb->s_flags & SB_RDONLY) {
		thread_state->state = SSDFS_FLUSH_THREAD_RO_STATE;
		goto finish_method;
	}

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	if (FLUSH_THREAD_SHOULD_STOP(pebc)) {
		if (have_flush_requests(pebc)) {
			SSDFS_WARN("discovered unprocessed requests: "
				   "seg %llu, peb_index %u\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index);
		} else {
			thread_state->state =
			    SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
			goto finish_method;
		}
	}

	if (!has_ssdfs_segment_blk_bmap_initialized(&si->blk_bmap,
						    pebc)) {
		err = ssdfs_segment_blk_bmap_wait_init_end(&si->blk_bmap,
							   pebc);
		if (unlikely(err)) {
			SSDFS_ERR("block bitmap init failed: "
				  "seg %llu, peb_index %u, err %d\n",
				  si->seg_id, pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	err = ssdfs_check_peb_container_init_state(pebc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to check init state: "
			  "seg %llu, peb_index %u, err %d\n",
			  si->seg_id, pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb_index %u, migration_state %#x\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index,
		  atomic_read(&pebc->migration_state));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_peb_current_log_lock(pebi);
	peb_id = pebi->peb_id;
	peb_has_dirty_folios = ssdfs_peb_has_dirty_folios(pebi);
	is_blk_bmap_dirty = is_ssdfs_segment_blk_bmap_dirty(blk_bmap,
							    pebc->peb_index);
	need_create_log = peb_has_dirty_folios ||
				have_flush_requests(pebc) || is_blk_bmap_dirty;
	is_peb_exhausted = is_ssdfs_peb_exhausted(fsi, pebi);
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, ssdfs_peb_has_dirty_folios %#x, "
		  "have_flush_requests %#x, is_blk_bmap_dirty %#x, "
		  "need_create_log %#x, is_peb_exhausted %#x\n",
		  peb_id, peb_has_dirty_folios,
		  have_flush_requests(pebc),
		  is_blk_bmap_dirty, need_create_log,
		  is_peb_exhausted);
#endif /* CONFIG_SSDFS_DEBUG */
	ssdfs_peb_current_log_unlock(pebi);

	if (!need_create_log) {
		err = -ENOENT;
		ssdfs_unlock_current_peb(pebc);
		thread_state->state = SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
		goto finish_method;
	}

	if (has_commit_log_now_requested(pebc) &&
	    is_create_requests_queue_empty(pebc) &&
	    !is_blk_bmap_dirty) {
		/*
		 * If no other commands in the queue
		 * then ignore the log creation now.
		 */
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("Don't create log: "
			  "COMMIT_LOG_NOW command: "
			  "seg %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
		err = 0;
		ssdfs_unlock_current_peb(pebc);
		thread_state->state = SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
		goto finish_method;
	}

	if (has_start_migration_now_requested(pebc) && !is_blk_bmap_dirty) {
		/*
		 * No necessity to create log
		 * for START_MIGRATION_NOW command.
		 */
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("Don't create log: "
			  "START_MIGRATION_NOW command: "
			  "seg %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
		err = 0;
		ssdfs_unlock_current_peb(pebc);
		thread_state->state = SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
		goto finish_method;
	}

	if (is_ssdfs_maptbl_going_to_be_destroyed(maptbl)) {
		SSDFS_ERR("peb_id %llu, ssdfs_peb_has_dirty_folios %#x, "
			  "have_flush_requests %#x, need_create_log %#x, "
			  "is_peb_exhausted %#x\n",
			  peb_id, peb_has_dirty_folios,
			  have_flush_requests(pebc),
			  need_create_log, is_peb_exhausted);
	}

	if (is_peb_exhausted &&
	    can_exhausted_peb_be_released(pebc, peb_has_dirty_folios)) {
		/*
		 * The exhausted PEB has no valid blocks.
		 * Migration is not necessary because nothing
		 * can be moved into a new PEB. Also, there is
		 * nothing to write in the new log. The PEB and
		 * the segment are dirty and they will be cleaned
		 * by GC logic.
		 */
		err = ssdfs_release_exhausted_peb_without_migration(pebc);
		ssdfs_unlock_current_peb(pebc);

		if (unlikely(err)) {
			SSDFS_ERR("fail to release exhausted PEB: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		err = -ENOENT;
		thread_state->state = SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
		goto finish_method;
	}

	if (is_peb_exhausted) {
		ssdfs_unlock_current_peb(pebc);

		if (is_ssdfs_maptbl_under_flush(fsi)) {
			if (pebc->peb_type != SSDFS_MAPTBL_MAPTBL_PEB_TYPE) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("wait mapping table's flushing end\n");
#endif /* CONFIG_SSDFS_DEBUG */

				err = SSDFS_WAIT_COMPLETION(&maptbl->flush_end);
				if (unlikely(err)) {
					SSDFS_ERR("waiting failed: "
						  "err %d\n", err);
					thread_state->state =
						SSDFS_FLUSH_THREAD_ERROR;
					thread_state->err = err;
					goto finish_method;
				}
			} else if (is_ssdfs_maptbl_start_migration(fsi)) {
				/*
				 * Continue to work.
				 * Mapping table logic prepares migration
				 * before starting to flush the dirty
				 * fragments.
				 */
			} else if (have_flush_requests(pebc)) {
				SSDFS_ERR("maptbl is flushing: "
					  "unprocessed requests: "
					  "seg %llu, peb %llu\n",
					  pebc->parent_si->seg_id,
					  peb_id);
				SSDFS_ERR("peb_id %llu, "
					  "ssdfs_peb_has_dirty_folios %#x, "
					  "have_flush_requests %#x, "
					  "need_create_log %#x, "
					  "is_peb_exhausted %#x\n",
					  peb_id, peb_has_dirty_folios,
					  have_flush_requests(pebc),
					  need_create_log, is_peb_exhausted);

#ifdef CONFIG_SSDFS_DEBUG
				ssdfs_peb_check_update_queue(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
				BUG();
			} else {
				SSDFS_ERR("maptbl is flushing\n");
				err = -ENOENT;
				thread_state->state =
				    SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
				goto finish_method;
			}
		}

		if (is_peb_under_migration(pebc)) {
			err = __ssdfs_peb_finish_migration(pebc);
			if (unlikely(err)) {
				SSDFS_ERR("fail to finish migration: "
					  "seg %llu, peb_index %u, "
					  "err %d\n",
					  pebc->parent_si->seg_id,
					  pebc->peb_index, err);
				thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
				thread_state->err = err;
				goto finish_method;
			}
		}

		if (!has_peb_migration_done(pebc)) {
			SSDFS_ERR("migration is not finished: "
				  "seg %llu, peb_index %u, "
				  "err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		pebi = ssdfs_get_current_peb_locked(pebc);
		if (IS_ERR_OR_NULL(pebi)) {
			err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
			SSDFS_ERR("fail to get PEB object: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		ssdfs_peb_current_log_lock(pebi);
		is_peb_exhausted = is_ssdfs_peb_exhausted(fsi, pebi);
		ssdfs_peb_current_log_unlock(pebi);
		ssdfs_unlock_current_peb(pebc);

		if (is_peb_exhausted) {
			err = ssdfs_peb_start_migration(pebc);
			if (unlikely(err)) {
				SSDFS_ERR("fail to start migration: "
					  "seg %llu, peb_index %u, "
					  "err %d\n",
					  pebc->parent_si->seg_id,
					  pebc->peb_index, err);
				thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
				thread_state->err = err;
				goto finish_method;
			}
		}

		pebi = ssdfs_get_current_peb_locked(pebc);
		if (IS_ERR_OR_NULL(pebi)) {
			err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
			SSDFS_ERR("fail to get PEB object: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		if (is_ssdfs_maptbl_going_to_be_destroyed(maptbl)) {
			SSDFS_WARN("seg %llu, peb_index %u, "
				   "req->private.class %#x, "
				   "req->private.cmd %#x\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index,
				   thread_state->req ?
					thread_state->req->private.class : -1,
				   thread_state->req ?
					thread_state->req->private.cmd : -1);
		}

		err = ssdfs_peb_container_change_state(pebc);
		if (unlikely(err)) {
			ssdfs_unlock_current_peb(pebc);
			SSDFS_ERR("fail to change peb state: "
				  "err %d\n", err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("is_peb_under_migration %#x, "
		  "has_peb_migration_done %#x\n",
		  is_peb_under_migration(pebc),
		  has_peb_migration_done(pebc));
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_peb_under_migration(pebc) &&
	    has_peb_migration_done(pebc)) {
		ssdfs_unlock_current_peb(pebc);

		err = __ssdfs_peb_finish_migration(pebc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to finish migration: "
				  "seg %llu, peb_index %u, "
				  "err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		pebi = ssdfs_get_current_peb_locked(pebc);
		if (IS_ERR_OR_NULL(pebi)) {
			err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
			SSDFS_ERR("fail to get PEB object: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	ssdfs_peb_current_log_lock(pebi);
	err = ssdfs_peb_create_log(pebi);
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished: err %d\n", err);
#else
	SSDFS_DBG("finished: err %d\n", err);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (err == -EAGAIN) {
		if (FLUSH_THREAD_SHOULD_STOP(pebc)) {
			err = -EFAULT;
			goto fail_create_log;
		} else {
			/* do nothing */
			err = -ENOENT;
		}
	} else if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("PEB hasn't free space: "
			  "seg %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
		thread_state->state = SSDFS_FLUSH_THREAD_FREE_SPACE_ABSENT;
		thread_state->err = err;
	} else if (unlikely(err)) {
fail_create_log:
		SSDFS_CRIT("fail to create log: "
			   "seg %llu, peb_index %u, err %d\n",
			   pebc->parent_si->seg_id,
			   pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
	} else {
		thread_state->state = SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
	}

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_process_check_stop_state() - check necessity to stop thread
 * @pebc: pointer on PEB container
 *
 * This function tries to check the necessity to stop thread.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 */
static
int ssdfs_process_check_stop_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si;
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_info *pebi = NULL;
	__le64 cur_segs[SSDFS_CUR_SEGS_COUNT];
	size_t size = sizeof(__le64) * SSDFS_CUR_SEGS_COUNT;
	int state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION);

	SSDFS_DBG("[FLUSH THREAD STATE] CHECK NECESSITY TO STOP: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;
	fsi = si->fsi;

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	if (FLUSH_THREAD_SHOULD_STOP(pebc)) {
		if (have_flush_requests(pebc)) {
			state = ssdfs_peb_get_current_log_state(pebc);
			if (state <= SSDFS_LOG_UNKNOWN ||
			    state >= SSDFS_LOG_STATE_MAX) {
				err = -ERANGE;
				SSDFS_WARN("invalid log state: "
					   "state %#x\n",
					   state);
				thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
				thread_state->err = err;
				goto finish_method;
			}

			if (state != SSDFS_LOG_CREATED) {
				err = -EAGAIN;
				thread_state->state =
					SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
				goto finish_method;
			} else
				goto process_flush_requests;
		}

		pebi = ssdfs_get_current_peb_locked(pebc);
		if (IS_ERR_OR_NULL(pebi)) {
			err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
			SSDFS_ERR("fail to get PEB object: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		ssdfs_peb_current_log_lock(pebi);
		if (ssdfs_peb_has_dirty_folios(pebi)) {
			ssdfs_peb_current_log_unlock(pebi);
			err = ssdfs_prepare_current_segment_ids(fsi,
								cur_segs,
								size);
			ssdfs_peb_current_log_lock(pebi);

			if (unlikely(err)) {
				SSDFS_ERR("fail to prepare current seg IDs: "
					  "err %d\n",
					  err);
				goto finish_commit;
			}

			err = ssdfs_peb_commit_log_on_thread_stop(pebi,
								  cur_segs,
								  size);
		}
finish_commit:
		ssdfs_finish_commit_waiting_requests(pebc,
				&si->wait_queue[SSDFS_PEB_FLUSH_THREAD], err);
		ssdfs_peb_current_log_unlock(pebi);
		ssdfs_unlock_current_peb(pebc);

		if (unlikely(err)) {
			SSDFS_CRIT("fail to commit log: "
				   "seg %llu, peb_index %u, err %d\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("finished: err %d\n", err);
#else
		SSDFS_DBG("finished: err %d\n", err);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_MUST_STOP_NOW;
	} else {
process_flush_requests:
		state = ssdfs_peb_get_current_log_state(pebc);
		if (state <= SSDFS_LOG_UNKNOWN ||
		    state >= SSDFS_LOG_STATE_MAX) {
			err = -ERANGE;
			SSDFS_WARN("invalid log state: "
				   "state %#x\n",
				   state);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		if (have_flush_requests(pebc)) {
			err = -EAGAIN;
			if (state != SSDFS_LOG_CREATED) {
				thread_state->state =
					SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
			} else {
				thread_state->state =
					SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
			}
		} else {
			err = 0;
			thread_state->state =
				SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
		}
	}

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_process_get_create_request_state() - get create request
 * @pebc: pointer on PEB container
 *
 * This function tries to get a create request from the queue.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENOENT     - create and update queues are empty.
 */
static
int ssdfs_process_get_create_request_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST);

	SSDFS_DBG("[FLUSH THREAD STATE] GET CREATE REQUEST: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!have_flush_requests(pebc)) {
		err = -ENOENT;
		SSDFS_DBG("empty create queue\n");
		thread_state->state = SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
		goto finish_method;
	}

	if (!is_peb_joined_into_create_requests_queue(pebc) ||
	    is_create_requests_queue_empty(pebc)) {
		thread_state->state = SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
		goto finish_method;
	}

	spin_lock(&pebc->crq_ptr_lock);
	err = ssdfs_requests_queue_remove_first(pebc->create_rq,
						&thread_state->req);
	spin_unlock(&pebc->crq_ptr_lock);

	if (err == -ENODATA) {
		err = 0;
		SSDFS_DBG("empty create queue\n");
		thread_state->err = 0;
		thread_state->state = SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
		goto finish_method;
	} else if (err == -ENOENT) {
		err = 0;
		SSDFS_WARN("request queue contains NULL request\n");
		thread_state->err = 0;
		thread_state->state = SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
		goto finish_method;
	} else if (unlikely(err < 0)) {
		SSDFS_CRIT("fail to get request from create queue: "
			   "err %d\n", err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("req->private.class %#x, req->private.cmd %#x\n",
		  thread_state->req->private.class,
		  thread_state->req->private.cmd);

	if (thread_state->unfinished_reqs > 0 ||
	    thread_state->unfinished_reqs < 0) {
		SSDFS_ERR("invalid state: seg %llu, peb_index %d, "
			  "unfinished_reqs %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  thread_state->unfinished_reqs);
		BUG();
	}

	thread_state->unfinished_reqs++;
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state->state = SSDFS_FLUSH_THREAD_PROCESS_CREATE_REQUEST;

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_process_get_update_request_state() - get update request
 * @pebc: pointer on PEB container
 *
 * This function tries to get an update request from the queue.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENOENT     - create and update queues are empty.
 */
static
int ssdfs_process_get_update_request_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST);

	SSDFS_DBG("[FLUSH THREAD STATE] GET UPDATE REQUEST: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_ssdfs_requests_queue_empty(&pebc->update_rq)) {
		if (thread_state->has_migration_check_requested ||
		    has_commit_waiting_requests(pebc)) {
			/*
			 * The log commit has been postponed for
			 * migration stimulation. All issued migration
			 * requests have been processed. Don't process
			 * any other requests before the commit.
			 */
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
			goto finish_method;
		} else if (have_flush_requests(pebc)) {
			thread_state->state =
				SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
			goto finish_method;
		} else {
			thread_state->state =
				SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
			err = -ENOENT;
			goto finish_method;
		}
	}

	err = ssdfs_requests_queue_remove_first(&pebc->update_rq,
						&thread_state->req);
	if (err == -ENODATA) {
		err = 0;
		SSDFS_DBG("empty update queue\n");
		thread_state->err = 0;
		thread_state->state = SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
		goto finish_method;
	} else if (err == -ENOENT) {
		err = 0;
		SSDFS_WARN("request queue contains NULL request\n");
		thread_state->err = 0;
		thread_state->state = SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
		goto finish_method;
	} else if (unlikely(err < 0)) {
		SSDFS_CRIT("fail to get request from update queue: "
			   "err %d\n", err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("req->private.class %#x, req->private.cmd %#x\n",
		  thread_state->req->private.class,
		  thread_state->req->private.cmd);

	if (thread_state->unfinished_reqs > 0 ||
	    thread_state->unfinished_reqs < 0) {
		SSDFS_ERR("invalid state: seg %llu, peb_index %d, "
			  "unfinished_reqs %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  thread_state->unfinished_reqs);
		BUG();
	}

	thread_state->unfinished_reqs++;
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state->state = SSDFS_FLUSH_THREAD_PROCESS_UPDATE_REQUEST;

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_execute_create_request_state() - process create request
 * @pebc: pointer on PEB container
 *
 * This function tries to process a create request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 */
static
int ssdfs_execute_create_request_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si;
	struct ssdfs_peb_info *pebi = NULL;
	wait_queue_head_t *wait_queue;
	bool is_user_data = false;
	int peb_free_pages;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	wait_queue = &pebc->parent_si->wait_queue[SSDFS_PEB_FLUSH_THREAD];
	si = pebc->parent_si;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_PROCESS_CREATE_REQUEST);

	SSDFS_DBG("[FLUSH THREAD STATE] PROCESS CREATE REQUEST: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);
	SSDFS_DBG("req->private.class %#x, req->private.cmd %#x\n",
		  thread_state->req->private.class,
		  thread_state->req->private.cmd);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	is_user_data = is_ssdfs_peb_containing_user_data(pebc);

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	if (!has_ssdfs_segment_blk_bmap_initialized(&si->blk_bmap,
						    pebc)) {
		err = ssdfs_segment_blk_bmap_wait_init_end(&si->blk_bmap,
							   pebc);
		if (unlikely(err)) {
			SSDFS_ERR("block bitmap init failed: "
				  "seg %llu, peb_index %u, err %d\n",
				  si->seg_id, pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	ssdfs_peb_current_log_lock(pebi);

	err = ssdfs_process_create_request(pebi, thread_state->req);
	if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to process create request: "
				  "seg %llu, peb_index %u\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_finish_flush_request(pebc, thread_state->req,
					   wait_queue, err);
		thread_state->req = NULL;
		thread_state->state = SSDFS_FLUSH_THREAD_FREE_SPACE_ABSENT;
		thread_state->err = err;
		goto finish_create_request_processing;
	} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to process create request : "
				  "seg %llu, peb_index %u\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

		spin_lock(&pebc->crq_ptr_lock);
		thread_state->req->result.number_of_tries++;
		if (thread_state->req->result.number_of_tries >=
						SSDFS_MAX_NUMBER_OF_TRIES) {
			err = -ERANGE;
			SSDFS_ERR("create request has been postponed %d times: "
				  "seg %llu, peb_index %u\n",
				  thread_state->req->result.number_of_tries,
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
		} else {
			ssdfs_requests_queue_add_head(pebc->create_rq,
							thread_state->req);
		}
		spin_unlock(&pebc->crq_ptr_lock);

		if (err == -ERANGE) {
			SSDFS_ERR("fail to process create request: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			ssdfs_finish_flush_request(pebc, thread_state->req,
						   wait_queue, err);
			thread_state->req = NULL;
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
		} else {
			thread_state->req = NULL;
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;

#ifdef CONFIG_SSDFS_DEBUG
			thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */
		}

		goto finish_create_request_processing;
	} else if (err == -EEXIST) {
		/* log is full */
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		goto finish_create_request_processing;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to process create request: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		ssdfs_finish_flush_request(pebc, thread_state->req,
					   wait_queue, err);
		thread_state->req = NULL;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_create_request_processing;
	}

	if (thread_state->req->private.type == SSDFS_REQ_SYNC) {
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		goto finish_create_request_processing;
	}

	/* SSDFS_REQ_ASYNC */
	if (is_full_log_ready(pebi)) {
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		goto finish_create_request_processing;
	} else if (should_partial_log_being_commited(pebi)) {
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		goto finish_create_request_processing;
	} else if (!have_flush_requests(pebc)) {
		if (need_wait_next_create_data_request(pebi)) {
			/*
			 * Prevent put_super() from destroying metadata
			 */
			ssdfs_account_commit_log_request(si);
			ssdfs_finish_flush_request(pebc, thread_state->req,
						   wait_queue, err);
			thread_state->req = NULL;

			err = -EAGAIN;
			thread_state->state =
				SSDFS_FLUSH_THREAD_WAIT_NEXT_CREATE;
			goto finish_create_request_processing;
		} else if (is_user_data) {
			err = -EAGAIN;
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
			goto finish_create_request_processing;
		} else {
			goto get_next_update_request;
		}
	} else {
get_next_update_request:
		peb_free_pages = ssdfs_peb_get_free_pages(pebc);
		if (unlikely(peb_free_pages < 0)) {
			err = peb_free_pages;
			SSDFS_ERR("fail to calculate PEB's free pages: "
				  "seg %llu, peb index %d, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			ssdfs_finish_flush_request(pebc, thread_state->req,
						   wait_queue, err);
			thread_state->req = NULL;
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_create_request_processing;
		}

		if (peb_free_pages == 0) {
			err = -EAGAIN;
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		} else {
			ssdfs_finish_flush_request(pebc, thread_state->req,
						   wait_queue, err);
			thread_state->req = NULL;
			err = -EAGAIN;
			thread_state->state =
				SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
		}
	}

finish_create_request_processing:
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * __ssdfs_restart_create_processing() - restart create processing
 * @pebc: pointer on PEB container
 *
 * This function tries to restart the processing of create requests.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 * %-EBUSY      - check necessity to sleep.
 */
static
int __ssdfs_restart_create_processing(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	struct ssdfs_peb_info *pebi;
	int state;
	bool is_current_seg = false;
	bool has_dirty_pages = false;
	bool need_commit_log = false;
	struct ssdfs_segment_request *req;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("[FLUSH THREAD STATE] RESTART CREATE PROCESSING: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	state = atomic_read(&si->obj_state);
	is_current_seg = (state == SSDFS_CURRENT_SEG_OBJECT);

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	ssdfs_peb_current_log_lock(pebi);
	has_dirty_pages = ssdfs_peb_has_dirty_folios(pebi);
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

	if (!is_regular_fs_operations(pebc->parent_si))
		need_commit_log = true;
	else if (!is_current_seg)
		need_commit_log = true;
	else if (!have_flush_requests(pebc) && has_dirty_pages)
		need_commit_log = true;

	switch(atomic_read(&fsi->global_fs_state)) {
	case SSDFS_REGULAR_FS_OPERATIONS:
		/* do nothing */
		break;

	case SSDFS_METADATA_GOING_FLUSHING:
	case SSDFS_METADATA_UNDER_FLUSH:
	case SSDFS_FS_FROZEN:
	case SSDFS_UNMOUNT_METADATA_GOING_FLUSHING:
	case SSDFS_UNMOUNT_METADATA_UNDER_FLUSH:
	case SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH:
		need_commit_log = true;
		break;

	default:
		SSDFS_WARN("unexpected global FS state %#x\n",
			   atomic_read(&fsi->global_fs_state));
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("is_current_seg %#x, has_dirty_pages %#x, "
		  "need_commit_log %#x, kthread_should_stop %#x\n",
		  is_current_seg, has_dirty_pages,
		  need_commit_log, FLUSH_THREAD_SHOULD_STOP(pebc));
#endif /* CONFIG_SSDFS_DEBUG */

	if (need_commit_log) {
		req = ssdfs_request_alloc();
		if (IS_ERR_OR_NULL(req)) {
			err = (req == NULL ? -ENOMEM : PTR_ERR(req));
			SSDFS_ERR("fail to allocate request: "
				  "err %d\n", err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		ssdfs_request_init(req, si->fsi->pagesize);
		ssdfs_get_request(req);

		err = ssdfs_segment_commit_log_async2(si, SSDFS_REQ_ASYNC,
							pebc->peb_index, req);
		if (unlikely(err)) {
			SSDFS_ERR("commit log request failed: "
				  "err %d\n", err);
			ssdfs_put_request(req);
			ssdfs_request_free(req, si);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("request commit log now\n");
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("get next create request\n");
#endif /* CONFIG_SSDFS_DEBUG */
	}

	thread_state->state = SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;

	if (need_commit_log)
		err = -EAGAIN;
	else if (have_flush_requests(pebc))
		err = -EAGAIN;
	else
		err = -EBUSY;

finish_method:
	/*
	 * Forget accounted in ssdfs_execute_create_request_state()
	 */
	ssdfs_forget_commit_log_request(si->fsi, si->seg_id);

#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_process_wait_next_create_state() - process wait next create request
 * @pebc: pointer on PEB container
 *
 * This function tries to process the state of waiting a next
 * create request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 * %-EBUSY      - check necessity to sleep.
 */
static
int ssdfs_process_wait_next_create_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	u64 reserved_pages = 0;
	bool has_reserved_pages = false;
	int state;
	bool is_current_seg = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_WAIT_NEXT_CREATE);

	SSDFS_DBG("[FLUSH THREAD STATE] WAIT NEXT CREATE REQUEST: "
		  "seg_id %llu, peb_index %u, "
		  "state %#x, reserved_pages %llu\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index,
		  atomic_read(&si->obj_state),
		  fsi->reserved_new_user_data_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_peb_containing_user_data(pebc)) {
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		return err;
	}

	spin_lock(&fsi->volume_state_lock);
	reserved_pages = fsi->reserved_new_user_data_pages;
	has_reserved_pages = reserved_pages > 0;
	spin_unlock(&fsi->volume_state_lock);

	state = atomic_read(&si->obj_state);
	is_current_seg = (state == SSDFS_CURRENT_SEG_OBJECT);

	if (is_current_seg && has_reserved_pages &&
	    !have_flush_requests(pebc) &&
	    is_regular_fs_operations(pebc->parent_si)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("wait next data request: "
			  "seg_id %llu, peb_index %u, "
			  "reserved_pages %llu, is_current_seg %#x\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  reserved_pages, is_current_seg);
#endif /* CONFIG_SSDFS_DEBUG */
		thread_state->state =
			SSDFS_FLUSH_THREAD_RESTART_CREATE_PROCESSING;
		return -EBUSY;
	}

	return __ssdfs_restart_create_processing(pebc);
}

/*
 * ssdfs_restart_create_processing() - restart create processing
 * @pebc: pointer on PEB container
 *
 * This function tries to restart the processing of create requests.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 */
static
int ssdfs_restart_create_processing(struct ssdfs_peb_container *pebc)
{
#ifdef CONFIG_SSDFS_DEBUG
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
#endif /* CONFIG_SSDFS_DEBUG */
	struct ssdfs_thread_state *thread_state = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state !=
			SSDFS_FLUSH_THREAD_RESTART_CREATE_PROCESSING);

	SSDFS_DBG("[FLUSH THREAD STATE] RESTART CREATE PROCESSING: "
		  "seg_id %llu, peb_index %u, "
		  "state %#x, reserved_pages %llu\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index,
		  atomic_read(&si->obj_state),
		  fsi->reserved_new_user_data_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_peb_containing_user_data(pebc)) {
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		return err;
	}

	return __ssdfs_restart_create_processing(pebc);
}

/*
 * ssdfs_execute_update_request_state() - process update request
 * @pebc: pointer on PEB container
 *
 * This function tries to process update request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 * %-EBUSY      - check necessity to sleep.
 */
static
int ssdfs_execute_update_request_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	wait_queue_head_t *wait_queue;
	struct ssdfs_segment_info *si;
	struct ssdfs_peb_info *pebi = NULL;
	bool is_user_data = false;
	bool has_dirty_folios = false;
	int state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	wait_queue = &pebc->parent_si->wait_queue[SSDFS_PEB_FLUSH_THREAD];
	si = pebc->parent_si;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state !=
			SSDFS_FLUSH_THREAD_PROCESS_UPDATE_REQUEST);

	SSDFS_DBG("[FLUSH THREAD STATE] PROCESS UPDATE REQUEST: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);
	SSDFS_DBG("req->private.class %#x, req->private.cmd %#x\n",
		  thread_state->req->private.class,
		  thread_state->req->private.cmd);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	is_user_data = is_ssdfs_peb_containing_user_data(pebc);

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	if (!has_ssdfs_segment_blk_bmap_initialized(&si->blk_bmap,
						    pebc)) {
		err = ssdfs_segment_blk_bmap_wait_init_end(&si->blk_bmap,
							   pebc);
		if (unlikely(err)) {
			SSDFS_ERR("block bitmap init failed: "
				  "seg %llu, peb_index %u, err %d\n",
				  si->seg_id, pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	ssdfs_peb_current_log_lock(pebi);

#ifdef CONFIG_SSDFS_DEBUG
	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_process_update_request(pebi, thread_state->req);
	has_dirty_folios = ssdfs_peb_has_dirty_folios(pebi);

#ifdef CONFIG_SSDFS_DEBUG
	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to process update request : "
			  "seg %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

		thread_state->req->result.number_of_tries++;
		if (thread_state->req->result.number_of_tries >=
						SSDFS_MAX_NUMBER_OF_TRIES) {
			err = -ERANGE;
			SSDFS_ERR("update request has been postponed %d times: "
				  "seg %llu, peb_index %u\n",
				  thread_state->req->result.number_of_tries,
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */

			SSDFS_ERR("fail to process update request: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			ssdfs_finish_flush_request(pebc, thread_state->req,
						   wait_queue, err);
			thread_state->req = NULL;
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
		} else {
			ssdfs_requests_queue_add_head(&pebc->update_rq,
							thread_state->req);
			thread_state->req = NULL;
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;

#ifdef CONFIG_SSDFS_DEBUG
			thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */
		}

		goto finish_update_request_processing;
	} else if (err == -EEXIST) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("log is full: "
			  "seg %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		goto finish_update_request_processing;
	} else if (err == -ENOENT &&
		   thread_state->req->private.cmd == SSDFS_BTREE_NODE_DIFF) {
		err = 0;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to process update request : "
			  "seg %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
		thread_state->req = NULL;
		thread_state->state = SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
		goto finish_update_request_processing;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to process update request: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		ssdfs_finish_flush_request(pebc, thread_state->req,
					   wait_queue, err);
		thread_state->req = NULL;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_update_request_processing;
	}

#ifdef CONFIG_SSDFS_DEBUG
	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (thread_state->req->private.cmd) {
	case SSDFS_SYNC_FS:
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_PROCESS_SYNCFS;
		goto finish_update_request_processing;

	case SSDFS_FSYNC:
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_PROCESS_FSYNC;
		goto finish_update_request_processing;

	case SSDFS_INVALIDATE_EXTENT:
		/* log has to be committed */
		err = -EAGAIN;
		thread_state->has_extent_been_invalidated = true;
		thread_state->state =
			SSDFS_FLUSH_THREAD_PROCESS_EXTENT_INVALIDATE;
		goto finish_update_request_processing;

	case SSDFS_START_MIGRATION_NOW:
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_START_MIGRATION_NOW;
		goto finish_update_request_processing;

	case SSDFS_COMMIT_LOG_NOW:
		if (has_commit_log_now_requested(pebc)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("Ignore current COMMIT_LOG_NOW: "
				  "seg %llu, peb_index %u\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
			ssdfs_finish_flush_request(pebc, thread_state->req,
						   wait_queue, err);
			thread_state->req = NULL;

			state = atomic_read(&pebi->current_log.state);
			if (state == SSDFS_LOG_COMMITTED) {
				thread_state->state =
				  SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
			} else {
				thread_state->state =
				  SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
			}
		} else if (have_flush_requests(pebc)) {
			ssdfs_requests_queue_add_tail(&pebc->update_rq,
							thread_state->req);
			thread_state->req = NULL;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("there are flush requests in queue: "
				  "return COMMIT_LOG_NOW request into queue: "
				  "seg %llu, peb_index %u\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);

			thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */

			/*
			 * The log creation could be skipped because
			 * COMMIT_LOG_NOW was the first request in
			 * the queue. The flush requests have to be
			 * stored into the created log.
			 */
			state = atomic_read(&pebi->current_log.state);
			if (state != SSDFS_LOG_CREATED) {
				thread_state->state =
				  SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
			} else {
				thread_state->state =
				  SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
			}
		} else if (thread_state->has_extent_been_invalidated) {
			if (is_user_data_pages_invalidated(si) &&
			    is_regular_fs_operations(si)) {
				/*
				 * Prevent put_super() from destroying metadata
				 */
				ssdfs_account_commit_log_request(si);
				ssdfs_finish_flush_request(pebc,
							   thread_state->req,
							   wait_queue, err);
				thread_state->req = NULL;

				err = -EAGAIN;
				thread_state->state =
					SSDFS_FLUSH_THREAD_WAIT_NEXT_INVALIDATE;
			} else {
				err = -EAGAIN;
				thread_state->state =
					SSDFS_FLUSH_THREAD_COMMIT_LOG;
			}
		} else if (ssdfs_peb_has_dirty_folios(pebi)) {
			if (is_unmount_in_progress(si->fsi)) {
				err = -EAGAIN;
				thread_state->state =
					SSDFS_FLUSH_THREAD_COMMIT_LOG;
			} else if (need_wait_next_create_data_request(pebi)) {
				/*
				 * Prevent put_super() from destroying metadata
				 */
				ssdfs_account_commit_log_request(si);

				ssdfs_finish_flush_request(pebc,
							   thread_state->req,
							   wait_queue, err);
				thread_state->req = NULL;

				err = -EAGAIN;
				thread_state->state =
					SSDFS_FLUSH_THREAD_WAIT_NEXT_CREATE;
			} else if (need_wait_next_update_request(pebi)) {
				/*
				 * Prevent put_super() from destroying metadata
				 */
				ssdfs_account_commit_log_request(si);

				ssdfs_finish_flush_request(pebc,
							   thread_state->req,
							   wait_queue, err);
				thread_state->req = NULL;

				err = -EAGAIN;
				thread_state->state =
					SSDFS_FLUSH_THREAD_WAIT_NEXT_UPDATE;
			} else {
				err = -EAGAIN;
				thread_state->state =
					SSDFS_FLUSH_THREAD_COMMIT_LOG;
			}
		} else {
			if (is_ssdfs_segment_blk_bmap_dirty(&si->blk_bmap,
							    pebc->peb_index)) {
				err = -EAGAIN;
				thread_state->state =
					SSDFS_FLUSH_THREAD_COMMIT_LOG;
			} else {
				ssdfs_finish_flush_request(pebc,
							   thread_state->req,
							   wait_queue,
							   err);
				thread_state->req = NULL;

				state = atomic_read(&pebi->current_log.state);
				if (state == SSDFS_LOG_COMMITTED) {
					thread_state->state =
					    SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
				} else {
					thread_state->state =
					    SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
				}
			}
		}
		goto finish_update_request_processing;

	default:
		/* do nothing */
		break;
	}

#ifdef CONFIG_SSDFS_DEBUG
	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (thread_state->req->private.type == SSDFS_REQ_SYNC) {
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		goto finish_update_request_processing;
	} else if (thread_state->has_migration_check_requested) {
		/*
		 * Migration stimulation can issue several migration
		 * requests. All of them have to be stored into the log
		 * before the commit. Otherwise, the rest requests
		 * will be stored into the log that nobody commits
		 * (for example, after the last flush of mapping table
		 * during unmount). The log commit has been postponed
		 * for the stimulation only. So, the flush thread must
		 * not process any other requests (and must not wait
		 * new ones) but it has to commit the log right after
		 * the last migration request.
		 */
		ssdfs_finish_flush_request(pebc, thread_state->req,
					   wait_queue, err);
		thread_state->req = NULL;
		err = -EAGAIN;

		if (!has_peb_migration_requests(pebc) ||
		    is_full_log_ready(pebi)) {
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		} else {
			thread_state->state =
				SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
		}
		goto finish_update_request_processing;
	} else if (is_full_log_ready(pebi)) {
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		goto finish_update_request_processing;
	} else if (should_partial_log_being_commited(pebi)) {
		err = -EAGAIN;
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
		goto finish_update_request_processing;
	} else if (!have_flush_requests(pebc)) {
		if (need_wait_next_update_request(pebi)) {
			/*
			 * Prevent put_super() from destroying metadata
			 */
			ssdfs_account_commit_log_request(si);

			ssdfs_finish_flush_request(pebc, thread_state->req,
						   wait_queue, err);
			thread_state->req = NULL;

			err = -EAGAIN;
			thread_state->state =
				SSDFS_FLUSH_THREAD_WAIT_NEXT_UPDATE;
			goto finish_update_request_processing;
		} else if (is_user_data &&
			   ssdfs_peb_has_dirty_folios(pebi)) {
			err = -EAGAIN;
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
			goto finish_update_request_processing;
		} else
			goto get_next_create_request;
	} else {
get_next_create_request:
		ssdfs_finish_flush_request(pebc, thread_state->req,
					   wait_queue, err);
		thread_state->req = NULL;
		thread_state->state = SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
		goto finish_update_request_processing;
	}

finish_update_request_processing:
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

#ifdef CONFIG_SSDFS_DEBUG
	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (thread_state->state == SSDFS_FLUSH_THREAD_NEED_CREATE_LOG) {
		if (has_dirty_folios) {
			/* continue data processing */
			err = -EAGAIN;
		} else {
			err = -EBUSY;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("check necessity to sleep : "
				  "seg %llu, peb_index %u\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * __ssdfs_restart_update_processing() - restart update processing
 * @pebc: pointer on PEB container
 *
 * This function tries to restart processing of update requests.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 * %-EBUSY      - check necessity to sleep.
 */
static
int __ssdfs_restart_update_processing(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	struct ssdfs_peb_info *pebi;
	bool has_dirty_pages = false;
	bool need_commit_log = false;
	struct ssdfs_segment_request *req;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("[FLUSH THREAD STATE] RESTART UPDATE PROCESSING: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	ssdfs_peb_current_log_lock(pebi);
	has_dirty_pages = ssdfs_peb_has_dirty_folios(pebi);
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

	if (!is_regular_fs_operations(pebc->parent_si))
		need_commit_log = true;
	else if (no_more_updated_pages(pebc))
		need_commit_log = true;
	else if (!have_flush_requests(pebc) && has_dirty_pages)
		need_commit_log = true;

	switch(atomic_read(&fsi->global_fs_state)) {
	case SSDFS_REGULAR_FS_OPERATIONS:
		/* do nothing */
		break;

	case SSDFS_METADATA_GOING_FLUSHING:
	case SSDFS_METADATA_UNDER_FLUSH:
	case SSDFS_FS_FROZEN:
	case SSDFS_UNMOUNT_METADATA_GOING_FLUSHING:
	case SSDFS_UNMOUNT_METADATA_UNDER_FLUSH:
	case SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH:
		need_commit_log = true;
		break;

	default:
		SSDFS_WARN("unexpected global FS state %#x\n",
			   atomic_read(&fsi->global_fs_state));
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	if (need_commit_log) {
		req = ssdfs_request_alloc();
		if (IS_ERR_OR_NULL(req)) {
			err = (req == NULL ? -ENOMEM : PTR_ERR(req));
			SSDFS_ERR("fail to allocate request: "
				  "err %d\n", err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		ssdfs_request_init(req, si->fsi->pagesize);
		ssdfs_get_request(req);

		err = ssdfs_segment_commit_log_async2(si, SSDFS_REQ_ASYNC,
							pebc->peb_index, req);
		if (unlikely(err)) {
			SSDFS_ERR("commit log request failed: "
				  "err %d\n", err);
			ssdfs_put_request(req);
			ssdfs_request_free(req, si);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("request commit log now\n");
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("get next create request\n");
#endif /* CONFIG_SSDFS_DEBUG */
	}

	thread_state->state = SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;

	if (need_commit_log)
		err = -EAGAIN;
	else if (have_flush_requests(pebc))
		err = -EAGAIN;
	else
		err = -EBUSY;

finish_method:
	/*
	 * Forget accounted in ssdfs_execute_update_request_state()
	 */
	ssdfs_forget_commit_log_request(si->fsi, si->seg_id);

#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_process_wait_next_update_state() - process wait next update
 * @pebc: pointer on PEB container
 *
 * This function tries to process the state of waiting a next
 * update request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 * %-EBUSY      - check necessity to sleep.
 */
static
int ssdfs_process_wait_next_update_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	u64 updated_pages = 0;
	bool has_updated_pages = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state !=
			SSDFS_FLUSH_THREAD_WAIT_NEXT_UPDATE);

	SSDFS_DBG("[FLUSH THREAD STATE] WAIT NEXT UPDATE REQUEST: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_peb_containing_user_data(pebc)) {
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		return err;
	}

	spin_lock(&fsi->volume_state_lock);
	updated_pages = fsi->updated_user_data_pages;
	has_updated_pages = updated_pages > 0;
	spin_unlock(&fsi->volume_state_lock);

	if (has_updated_pages && !have_flush_requests(pebc) &&
	    is_regular_fs_operations(pebc->parent_si)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("wait next update request: "
			  "seg_id %llu, peb_index %u, updated_pages %llu\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  updated_pages);
#endif /* CONFIG_SSDFS_DEBUG */
		thread_state->state =
			SSDFS_FLUSH_THREAD_RESTART_UPDATE_PROCESSING;
		return -EBUSY;
	}

	return __ssdfs_restart_update_processing(pebc);
}

/*
 * ssdfs_restart_update_processing() - restart update processing
 * @pebc: pointer on PEB container
 *
 * This function tries to restart update requests processing.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 */
static
int ssdfs_restart_update_processing(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state !=
			SSDFS_FLUSH_THREAD_RESTART_UPDATE_PROCESSING);

	SSDFS_DBG("[FLUSH THREAD STATE] RESTART UPDATE PROCESSING: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_peb_containing_user_data(pebc)) {
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		return err;
	}

	return __ssdfs_restart_update_processing(pebc);
}

/*
 * __ssdfs_restart_invalidate_processing() - restart invalidate processing
 * @pebc: pointer on PEB container
 *
 * This function tries to restart invalidate requests processing.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 * %-EBUSY      - check necessity to sleep.
 */
static
int __ssdfs_restart_invalidate_processing(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	struct ssdfs_segment_request *req;
	int state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("[FLUSH THREAD STATE] RESTART INVALIDATE PROCESSING: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	state = atomic_read(&fsi->global_fs_state);
	switch(state) {
	case SSDFS_REGULAR_FS_OPERATIONS:
		if (have_flush_requests(pebc))
			SSDFS_DBG("get next create request\n");
		else
			goto request_commit_log_now;
		break;

	case SSDFS_METADATA_UNDER_FLUSH:
	case SSDFS_METADATA_GOING_FLUSHING:
	case SSDFS_FS_FROZEN:
	case SSDFS_UNMOUNT_METADATA_GOING_FLUSHING:
	case SSDFS_UNMOUNT_METADATA_UNDER_FLUSH:
	case SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH:
request_commit_log_now:
		req = ssdfs_request_alloc();
		if (IS_ERR_OR_NULL(req)) {
			err = (req == NULL ? -ENOMEM : PTR_ERR(req));
			SSDFS_ERR("fail to allocate request: "
				  "err %d\n", err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		ssdfs_request_init(req, fsi->pagesize);
		ssdfs_get_request(req);

		err = ssdfs_segment_commit_log_async2(si, SSDFS_REQ_ASYNC,
							pebc->peb_index, req);
		if (unlikely(err)) {
			SSDFS_ERR("commit log request failed: "
				  "err %d\n", err);
			ssdfs_put_request(req);
			ssdfs_request_free(req, si);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("request commit log now\n");
#endif /* CONFIG_SSDFS_DEBUG */
		break;

	default:
		SSDFS_WARN("unexpected global FS state %#x\n",
			  state);
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	thread_state->state = SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;

	if (have_flush_requests(pebc))
		err = -EAGAIN;
	else
		err = -EBUSY;

finish_method:
	/*
	 * Forget accounted in ssdfs_execute_update_request_state()
	 */
	ssdfs_forget_commit_log_request(si->fsi, si->seg_id);

#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_process_wait_next_invalidate_state() - process wait next invalidate
 * @pebc: pointer on PEB container
 *
 * This function tries to process the state of waiting a next
 * invalidate request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 * %-EBUSY      - check necessity to sleep.
 */
static
int ssdfs_process_wait_next_invalidate_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_fs_info *fsi = si->fsi;
	int state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state !=
			SSDFS_FLUSH_THREAD_WAIT_NEXT_INVALIDATE);

	SSDFS_DBG("[FLUSH THREAD STATE] WAIT NEXT INVALIDATE REQUEST: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_peb_containing_user_data(pebc)) {
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		return err;
	}

	if (!is_user_data_pages_invalidated(si)) {
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		return err;
	}

	state = atomic_read(&fsi->global_fs_state);
	switch(state) {
	case SSDFS_REGULAR_FS_OPERATIONS:
		if (have_flush_requests(pebc)) {
			SSDFS_DBG("get next create request\n");
		} else {
			SSDFS_DBG("wait next invalidate request: "
				  "seg_id %llu, peb_index %u\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
			thread_state->state =
				SSDFS_FLUSH_THREAD_RESTART_INVALIDATE_PROCESSING;
			return -EBUSY;
		}
		break;

	default:
		/* do nothing */
		break;
	}

	return __ssdfs_restart_invalidate_processing(pebc);
}

/*
 * ssdfs_restart_invalidate_processing() - restart invalidate processing
 * @pebc: pointer on PEB container
 *
 * This function tries to restart invalidate requests processing.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - execute/check a next thread's state.
 */
static
int ssdfs_restart_invalidate_processing(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si = pebc->parent_si;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state !=
			SSDFS_FLUSH_THREAD_RESTART_INVALIDATE_PROCESSING);

	SSDFS_DBG("[FLUSH THREAD STATE] RESTART INVALIDATE PROCESSING: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_peb_containing_user_data(pebc)) {
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		return err;
	}

	if (!is_user_data_pages_invalidated(si)) {
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		return err;
	}

	return __ssdfs_restart_invalidate_processing(pebc);
}

/*
 * ssdfs_peb_invalidate_extent() - process extent invalidation
 * @pebc: pointer on PEB container
 *
 * This function tries to process extent invalidation.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - log needs to be commited before invalidation.
 */
static
int ssdfs_peb_invalidate_extent(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_request *req;
	struct ssdfs_segment_info *si;
	struct ssdfs_peb_info *pebi;
	struct ssdfs_blk2off_table *blk2off_tbl;
	struct ssdfs_segment_blk_bmap *seg_blkbmap;
	struct ssdfs_peb_blk_bmap *peb_blkbmap;
	struct ssdfs_phys_offset_descriptor *off_desc = NULL;
	struct ssdfs_offset_position pos = {0};
	struct ssdfs_block_bmap_range range;
	struct ssdfs_blk2off_range extent;
	u32 blk;
	u32 start_blk;
	u32 upper_blk;
	int processed_blks;
	u16 peb_index = U16_MAX;
	u32 peb_page;
	u8 peb_migration_id;
	int id;
	int items_state;
	int bmap_index = SSDFS_PEB_BLK_BMAP_INDEX_MAX;
	int migration_state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc);
	BUG_ON(!is_ssdfs_peb_container_locked(pebc));
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	req = thread_state->req;
	blk2off_tbl = pebc->parent_si->blk2off_table;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, peb_index %u, "
		  "start_blk %u, len %u, processed_blks %d\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index,
		  req->place.start.blk_index,
		  req->place.len,
		  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	processed_blks = req->result.processed_blks;
	start_blk = req->place.start.blk_index + processed_blks;
	upper_blk = req->place.start.blk_index + req->place.len;

	if (start_blk >= upper_blk) {
		SSDFS_ERR("invalid request: "
			  "seg_id %llu, peb_index %u, "
			  "start_blk %u, upper_blk %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  start_blk, upper_blk);
		return -ERANGE;
	}

	extent.start_lblk = start_blk;
	extent.len = req->place.len - processed_blks;

	if (is_ssdfs_blk2off_table_extent_modified(blk2off_tbl,
						   pebc->peb_index,
						   &extent)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("extent is modified: "
			  "seg_id %llu, peb_index %u, "
			  "start_blk %u, len %u, processed_blks %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  req->place.start.blk_index,
			  req->place.len,
			  req->result.processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	for (blk = start_blk; blk < upper_blk; blk++) {
		if (blk >= U16_MAX) {
			err = -ERANGE;
			SSDFS_ERR("invalid logical block number: %u\n",
				  blk);
			goto fail_invalidate_extent;
		}

		off_desc = ssdfs_blk2off_table_convert(blk2off_tbl,
							(u16)blk,
							&peb_index,
							NULL, &pos);
		if (IS_ERR_OR_NULL(off_desc)) {
			err = !off_desc ? -ERANGE : PTR_ERR(off_desc);
			SSDFS_ERR("fail to convert logical block: "
				  "blk %u, err %d\n",
				  blk, err);
			goto fail_invalidate_extent;
		}

		if (peb_index != pebc->peb_index) {
			err = -ERANGE;
			SSDFS_ERR("peb_index1 %u != peb_index2 %u\n",
				  peb_index, pebc->peb_index);
			goto fail_invalidate_extent;
		}

		peb_page = le16_to_cpu(off_desc->page_desc.peb_page);
		peb_migration_id = off_desc->blk_state.peb_migration_id;

		items_state = atomic_read(&pebc->items_state);
		switch (items_state) {
		case SSDFS_PEB1_SRC_CONTAINER:
		case SSDFS_PEB2_SRC_CONTAINER:
			pebi = pebc->src_peb;
			if (!pebi) {
				SSDFS_ERR("PEB pointer is NULL: items_state %#x\n",
					  items_state);
				err = -ERANGE;
				goto fail_invalidate_extent;
			}
			bmap_index = SSDFS_PEB_BLK_BMAP_SOURCE;
			ssdfs_peb_current_log_lock(pebi);
			break;

		case SSDFS_PEB1_DST_CONTAINER:
		case SSDFS_PEB2_DST_CONTAINER:
			pebi = pebc->dst_peb;
			if (!pebi) {
				SSDFS_ERR("PEB pointer is NULL: items_state %#x\n",
					  items_state);
				err = -ERANGE;
				goto fail_invalidate_extent;
			}
			bmap_index = SSDFS_PEB_BLK_BMAP_SOURCE;
			ssdfs_peb_current_log_lock(pebi);
			break;

		case SSDFS_PEB1_SRC_PEB2_DST_CONTAINER:
		case SSDFS_PEB2_SRC_PEB1_DST_CONTAINER:
		case SSDFS_PEB1_SRC_EXT_PTR_DST_CONTAINER:
		case SSDFS_PEB2_SRC_EXT_PTR_DST_CONTAINER:
			pebi = pebc->src_peb;
			if (!pebi) {
				SSDFS_ERR("PEB pointer is NULL: items_state %#x\n",
					  items_state);
				err = -ERANGE;
				goto fail_invalidate_extent;
			}

			bmap_index = SSDFS_PEB_BLK_BMAP_SOURCE;
			ssdfs_peb_current_log_lock(pebi);

			id = ssdfs_get_peb_migration_id_checked(pebi);

			if (peb_migration_id != id) {
				ssdfs_peb_current_log_unlock(pebi);

				pebi = pebc->dst_peb;
				if (!pebi) {
					SSDFS_ERR("PEB pointer is NULL: "
						  "items_state %#x\n",
						  items_state);
					err = -ERANGE;
					goto fail_invalidate_extent;
				}
				bmap_index = SSDFS_PEB_BLK_BMAP_DESTINATION;
				ssdfs_peb_current_log_lock(pebi);
			}
			break;

		default:
			SSDFS_ERR("invalid PEB container's items_state: "
				  "%#x\n",
				  items_state);
			err = -ERANGE;
			goto fail_invalidate_extent;
		};

		id = ssdfs_get_peb_migration_id_checked(pebi);

		if (peb_migration_id != id) {
			SSDFS_ERR("peb_migration_id %u != pebi->peb_migration_id %u\n",
				  peb_migration_id,
				  ssdfs_get_peb_migration_id(pebi));
			err = -ERANGE;
			goto finish_invalidate_block;
		}

		si = pebc->parent_si;
		seg_blkbmap = &si->blk_bmap;

		if (pebc->peb_index >= seg_blkbmap->pebs_count) {
			err = -ERANGE;
			SSDFS_ERR("peb_index %u >= pebs_count %u\n",
				  pebc->peb_index,
				  seg_blkbmap->pebs_count);
			goto finish_invalidate_block;
		}

		peb_blkbmap = &seg_blkbmap->peb[pebc->peb_index];

		range.start = peb_page;
		range.len = 1;

		err = ssdfs_peb_blk_bmap_invalidate(peb_blkbmap,
						    bmap_index,
						    &range);
		if (unlikely(err)) {
			down_write(&blk2off_tbl->translation_lock);
			migration_state =
			    ssdfs_blk2off_table_get_block_migration(blk2off_tbl,
								    (u16)blk,
								    peb_index);
			up_write(&blk2off_tbl->translation_lock);

			SSDFS_ERR("fail to invalidate range: "
				  "peb %llu, migration_state %#x, "
				  "range (start %u, len %u), "
				  "peb_migration_id %u, id %d, "
				  "bmap_index %d, err %d\n",
				  pebi->peb_id, migration_state,
				  range.start, range.len,
				  peb_migration_id, id,
				  bmap_index, err);
			goto finish_invalidate_block;
		}

		err = ssdfs_blk2off_table_free_block(blk2off_tbl,
						     peb_index,
						     pebi->peb_id,
						     (u16)blk);
		if (unlikely(err)) {
			SSDFS_ERR("fail to free logical block: "
				  "blk %u, err %d\n",
				  blk, err);
			goto finish_invalidate_block;
		}

finish_invalidate_block:
		ssdfs_peb_current_log_unlock(pebi);

		if (unlikely(err))
			goto fail_invalidate_extent;
		else {
			req->result.processed_blks++;
			ssdfs_increase_volume_free_pages(si->fsi, 1);
		}
	}

fail_invalidate_extent:
	return err;
}

/*
 * ssdfs_process_extent_invalidate_state() - process extent invalidation
 * @pebc: pointer on PEB container
 *
 * This function tries to process extent invalidation.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_process_extent_invalidate_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	wait_queue_head_t *wait_queue;
	struct ssdfs_segment_info *si;
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_mapping_table *maptbl;
	struct ssdfs_peb_info *pebi = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	wait_queue = &pebc->parent_si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state !=
			SSDFS_FLUSH_THREAD_PROCESS_EXTENT_INVALIDATE);

	SSDFS_DBG("[FLUSH THREAD STATE] PROCESS EXTENT INVALIDATE: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;
	fsi = si->fsi;
	maptbl = fsi->maptbl;

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	ssdfs_peb_container_lock(pebc);
	err = ssdfs_peb_invalidate_extent(pebc);
	ssdfs_peb_container_unlock(pebc);

	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to process invalidate request : "
			  "seg %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

		thread_state->req->result.number_of_tries++;
		if (thread_state->req->result.number_of_tries >=
						SSDFS_MAX_NUMBER_OF_TRIES) {
			err = -ERANGE;
			SSDFS_ERR("invalidate request has been postponed %d times: "
				  "seg %llu, peb_index %u\n",
				  thread_state->req->result.number_of_tries,
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */

			SSDFS_ERR("fail to process invalidate request: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			ssdfs_finish_flush_request(pebc, thread_state->req,
						   wait_queue, err);
			thread_state->req = NULL;
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		} else {
			ssdfs_requests_queue_add_head(&pebc->update_rq,
							thread_state->req);
			thread_state->req = NULL;
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;

#ifdef CONFIG_SSDFS_DEBUG
			thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */
		}

		/*
		 * The current log has no space for the invalidation.
		 * The request has been returned into the head of
		 * the queue. Commit the current log without any
		 * request (COMMIT_LOG state supports it). Don't use
		 * an additional COMMIT_LOG_NOW request: it will be
		 * moved into the tail of the queue because of
		 * the queued invalidation request.
		 */
		goto finish_method;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to invalidate extent: "
			  "seg_id %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	if (is_peb_under_migration(pebc) &&
	    has_peb_migration_done(pebc)) {
		ssdfs_unlock_current_peb(pebc);

		err = __ssdfs_peb_finish_migration(pebc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to finish migration: "
				  "seg %llu, peb_index %u, "
				  "err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		pebi = ssdfs_get_current_peb_locked(pebc);
		if (IS_ERR_OR_NULL(pebi)) {
			err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
			SSDFS_ERR("fail to get PEB object: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		if (is_ssdfs_maptbl_going_to_be_destroyed(maptbl)) {
			SSDFS_WARN("seg %llu, peb_index %u\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index);
		}
	}

	err = ssdfs_peb_container_change_state(pebc);
	if (unlikely(err)) {
		ssdfs_unlock_current_peb(pebc);
		SSDFS_ERR("fail to change peb state: "
			  "err %d\n", err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	ssdfs_peb_current_log_lock(pebi);
	ssdfs_finish_flush_request(pebc, thread_state->req, wait_queue, err);
	thread_state->req = NULL;
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	thread_state->state = SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_process_start_migration_now_state() - try to finish/start migration
 * @pebc: pointer on PEB container
 *
 * This function tries to finish old migration to be ready
 * for a new migration during metadata flushing.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_process_start_migration_now_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	wait_queue_head_t *wait_queue;
	struct ssdfs_segment_info *si;
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_mapping_table *maptbl;
	struct ssdfs_peb_info *pebi = NULL;
	bool is_peb_exhausted = false;
	bool is_peb_ready_to_exhaust = false;
	bool has_partial_empty_log = false;
	bool migration_must_start = false;
	u32 flush_blocks;
	int state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	wait_queue = &pebc->parent_si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state !=
			SSDFS_FLUSH_THREAD_START_MIGRATION_NOW);

	SSDFS_DBG("[FLUSH THREAD STATE] START MIGRATION REQUEST: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;
	fsi = si->fsi;
	maptbl = fsi->maptbl;

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	if (thread_state->req)
		flush_blocks = thread_state->req->private.flush_blocks;
	else
		flush_blocks = 0;

	ssdfs_peb_current_log_lock(pebi);
	is_peb_exhausted = is_ssdfs_peb_exhausted(fsi, pebi);
	is_peb_ready_to_exhaust = is_ssdfs_peb_ready_to_exhaust(fsi, pebi,
								flush_blocks);
	has_partial_empty_log = ssdfs_peb_has_partial_empty_log(fsi, pebi);
	ssdfs_peb_current_log_unlock(pebi);

	migration_must_start = is_peb_exhausted;
	if (!migration_must_start) {
		migration_must_start =
			is_peb_ready_to_exhaust && has_peb_migration_done(pebc);
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, is_peb_exhausted %#x, "
		  "is_peb_ready_to_exhaust %#x, "
		  "has_partial_empty_log %#x, "
		  "migration_must_start %#x\n",
		  pebc->parent_si->seg_id,
		  is_peb_exhausted, is_peb_ready_to_exhaust,
		  has_partial_empty_log, migration_must_start);
#endif /* CONFIG_SSDFS_DEBUG */

	if (migration_must_start) {
		ssdfs_unlock_current_peb(pebc);

		if (is_peb_under_migration(pebc)) {
			/*
			 * START_MIGRATION_NOW is requested during
			 * the flush operation of PEB mapping table,
			 * segment bitmap or any btree. It is the first
			 * step to initiate the migration.
			 * Then, fragments or nodes will be flushed.
			 * And final step is the COMMIT_LOG_NOW
			 * request. So, it doesn't need to request
			 * the COMMIT_LOG_NOW here.
			 */
			err = __ssdfs_peb_finish_migration(pebc);
			if (unlikely(err)) {
				SSDFS_ERR("fail to finish migration: "
					  "seg %llu, peb_index %u, "
					  "err %d\n",
					  pebc->parent_si->seg_id,
					  pebc->peb_index, err);
				thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
				thread_state->err = err;
				goto process_migration_failure;
			}
		}

		if (!has_peb_migration_done(pebc)) {
			err = -ERANGE;
			SSDFS_ERR("migration is not finished: "
				  "seg %llu, peb_index %u, "
				  "err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto process_migration_failure;
		}

		err = ssdfs_peb_start_migration(pebc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to start migration: "
				  "seg %llu, peb_index %u, "
				  "err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto process_migration_failure;
		}

process_migration_failure:
		pebi = ssdfs_get_current_peb_locked(pebc);
		if (err) {
			if (IS_ERR_OR_NULL(pebi)) {
				thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
				thread_state->err = err;
				goto finish_method;
			}

			ssdfs_peb_current_log_lock(pebi);
			ssdfs_finish_flush_request(pebc, thread_state->req,
						   wait_queue, err);
			thread_state->req = NULL;
			ssdfs_peb_current_log_unlock(pebi);
			ssdfs_unlock_current_peb(pebc);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		} else if (IS_ERR_OR_NULL(pebi)) {
			err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
			SSDFS_ERR("fail to get PEB object: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		if (is_ssdfs_maptbl_going_to_be_destroyed(maptbl)) {
			SSDFS_WARN("seg %llu, peb_index %u\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index);
		}

		err = ssdfs_peb_container_change_state(pebc);
		if (unlikely(err)) {
			ssdfs_unlock_current_peb(pebc);
			SSDFS_ERR("fail to change peb state: "
				  "err %d\n", err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	} else if (has_partial_empty_log) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, is_peb_exhausted %#x, "
			  "is_peb_ready_to_exhaust %#x, "
			  "has_partial_empty_log %#x\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  is_peb_exhausted, is_peb_ready_to_exhaust,
			  has_partial_empty_log);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	ssdfs_peb_current_log_lock(pebi);
	ssdfs_finish_flush_request(pebc, thread_state->req, wait_queue, err);
	thread_state->req = NULL;
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

	state = ssdfs_peb_get_current_log_state(pebc);
	if (state <= SSDFS_LOG_UNKNOWN ||
	    state >= SSDFS_LOG_STATE_MAX) {
		err = -ERANGE;
		SSDFS_WARN("invalid log state: "
			   "state %#x\n",
			   state);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (state != SSDFS_LOG_CREATED)
		thread_state->state = SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
	else
		thread_state->state = SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_peb_try_inflate_block_bitmap() - try to inflate the block bitmap
 * @pebi: pointer on PEB object
 *
 * This function tries to inflate the block bitmap.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_peb_try_inflate_block_bitmap(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_container *pebc = pebi->pebc;
	struct ssdfs_segment_blk_bmap *bmap = NULL;
	int peb_free_blocks;
	int peb_used_blocks;
	int pages_per_peb;
	u32 free_blocks;
	u32 min_log_blocks;
	bool is_migrating = false;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !pebi->pebc->parent_si);
	BUG_ON(!pebi->pebc->parent_si->fsi);

	SSDFS_DBG("seg_id %llu, peb_index %u, peb_id %llu\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_index,
		  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebi->pebc->parent_si->fsi;

	switch (atomic_read(&pebc->migration_state)) {
	case SSDFS_PEB_MIGRATION_PREPARATION:
	case SSDFS_PEB_RELATION_PREPARATION:
	case SSDFS_PEB_UNDER_MIGRATION:
		is_migrating = true;
		break;

	default:
		is_migrating = false;
		break;
	}

	min_log_blocks = SSDFS_RESERVED_FREE_PAGE_THRESHOLD_PER_PEB;

	pages_per_peb = ssdfs_peb_get_pages_capacity(pebi->pebc);
	if (unlikely(pages_per_peb < 0)) {
		err = -ERANGE;
		SSDFS_ERR("fail to get PEB's capacity: "
			  "seg %llu, peb %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, err);
		return err;
	} else if (pages_per_peb < min_log_blocks)
		pages_per_peb = fsi->pages_per_peb;

	peb_free_blocks = ssdfs_peb_get_free_pages(pebi->pebc);
	if (unlikely(peb_free_blocks < 0)) {
		err = peb_free_blocks;
		SSDFS_ERR("fail to calculate PEB's free blocks: "
			  "seg %llu, peb %llu, err %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id, err);
		return err;
	}

	ssdfs_peb_current_log_lock(pebi);
	free_blocks = pebi->current_log.free_data_blocks;
	ssdfs_peb_current_log_unlock(pebi);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, peb_id %llu, "
		  "peb_free_blocks %d, is_migrating %#x, "
		  "free_blocks %u, min_log_blocks %u, "
		  "pages_per_peb %d\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->peb_id,
		  peb_free_blocks,
		  is_migrating,
		  free_blocks,
		  min_log_blocks,
		  pages_per_peb);
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_ssdfs_peb_containing_user_data(pebc)) {
		if (free_blocks < min_log_blocks)
			free_blocks = 0;
		else
			free_blocks -= min_log_blocks;
	} else {
		u32 threshold = pages_per_peb - min_log_blocks;

		peb_used_blocks = ssdfs_peb_get_used_data_pages(pebi->pebc);
		if (unlikely(peb_used_blocks < 0)) {
			err = peb_used_blocks;
			SSDFS_ERR("fail to calculate PEB's used blocks: "
				  "seg %llu, peb %llu, err %d\n",
				  pebi->pebc->parent_si->seg_id,
				  pebi->peb_id, err);
			return err;
		}

		if (peb_used_blocks > threshold) {
			SSDFS_ERR("peb_used_blocks %d > threshold %u\n",
				  peb_used_blocks, threshold);
			return -ERANGE;
		}

		if (free_blocks < min_log_blocks)
			free_blocks = 0;
		else if (peb_used_blocks == threshold)
			free_blocks = 0;
		else {
			free_blocks = min_t(u32, free_blocks,
					    threshold - peb_used_blocks);
		}
	}

	if (peb_free_blocks < free_blocks && !is_migrating) {
		bmap = &pebi->pebc->parent_si->blk_bmap;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("COMMIT LOG: inflate: "
			  "seg_id %llu, peb_index %u, "
			  "peb_id %llu, free_blocks %u\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_index,
			  pebi->peb_id,
			  free_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

		if (free_blocks > 0) {
			err = ssdfs_segment_blk_bmap_partial_inflate(bmap,
								pebi->peb_index,
								free_blocks);
			if (unlikely(err)) {
				SSDFS_ERR("fail to inflate block bitmap: "
					  "seg %llu, peb %llu, "
					  "free_blocks %u, err %d\n",
					  pebi->pebc->parent_si->seg_id,
					  pebi->peb_id, free_blocks, err);
				return err;
			}
		}
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("DON'T INFLATE: "
			  "seg_id %llu, peb_id %llu, "
			  "peb_free_blocks %d\n",
			  pebi->pebc->parent_si->seg_id,
			  pebi->peb_id,
			  peb_free_blocks);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	return 0;
}

/*
 * ssdfs_process_commit_log_state() - commit current log
 * @pebc: pointer on PEB container
 *
 * This function tries to commit a current log.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_process_commit_log_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	wait_queue_head_t *wait_queue = NULL;
	struct ssdfs_segment_info *si = NULL;
	struct ssdfs_fs_info *fsi = NULL;
	struct ssdfs_peb_mapping_table *maptbl = NULL;
	struct ssdfs_peb_info *pebi = NULL;
	__le64 cur_segs[SSDFS_CUR_SEGS_COUNT];
	size_t size = sizeof(__le64) * SSDFS_CUR_SEGS_COUNT;
	u64 peb_id;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	wait_queue = &pebc->parent_si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_COMMIT_LOG);

	SSDFS_DBG("[FLUSH THREAD STATE] COMMIT LOG: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;
	fsi = si->fsi;
	maptbl = fsi->maptbl;

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	if (!list_empty(&thread_state->commit_wait_reqs)) {
		/*
		 * Migration has been stimulated already.
		 * Requests in commit waiting list (and the current
		 * request, if any) will be finished after the commit.
		 */
	} else if (thread_state->req != NULL &&
		   (!is_unmount_in_progress(si->fsi) ||
		    pebc->peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("req->private.class %#x, "
			  "req->private.cmd %#x\n",
			  thread_state->req->private.class,
			  thread_state->req->private.cmd);
#endif /* CONFIG_SSDFS_DEBUG */

		switch (thread_state->req->private.class) {
		case SSDFS_PEB_COLLECT_GARBAGE_REQ:
			/* ignore this case */
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("ignore request class %#x\n",
				  thread_state->req->private.class);
#endif /* CONFIG_SSDFS_DEBUG */
			goto make_log_commit;

		case SSDFS_PEB_UPDATE_REQ:
			switch (thread_state->req->private.cmd) {
			case SSDFS_SYNC_FS:
			case SSDFS_FSYNC:
				/*
				 * Mapping table is flushed by
				 * SYNC_FS and unmount. Migration of
				 * mapping table's PEB should be
				 * stimulated in this case.
				 */
				switch (pebc->peb_type) {
				case SSDFS_MAPTBL_MAPTBL_PEB_TYPE:
					/* Try to stimulate the migration */
					break;

				default:
					/* ignore this case */
					goto make_log_commit;
				}
				break;

			default:
				/* Try to stimulate the migration */
				break;
			}
			break;

		default:
			/* Try to stimulate the migration */
			break;
		}

		if (is_peb_under_migration(pebc) &&
		    !thread_state->has_migration_check_requested) {
			SSDFS_DBG("Try to stimulate the migration: "
				  "seg_id %llu, peb_index %u\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
			thread_state->state =
				SSDFS_FLUSH_THREAD_CHECK_MIGRATION_NEED;
			thread_state->has_migration_check_requested = true;
			ssdfs_add_request_to_commit_wait_list(pebc,
							thread_state->req);
			thread_state->req = NULL;
			goto finish_method;
		}
	}

make_log_commit:
	if (thread_state->has_migration_check_requested &&
	    (!has_peb_migration_requests(pebc) ||
	     is_ssdfs_requests_queue_empty(&pebc->update_rq))) {
		/*
		 * All migration requests (issued by migration
		 * stimulation) are in the log. Otherwise, keep
		 * the flag (for example, the log is full) to
		 * guarantee the commit of the next log after
		 * the rest migration requests. The migration
		 * request can be accounted but not added into
		 * the queue yet (GC thread). Don't wait it,
		 * if the queue is empty.
		 */
		thread_state->has_migration_check_requested = false;
	}

	err = ssdfs_prepare_current_segment_ids(fsi, cur_segs, size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to prepare current segments IDs: "
			  "err %d\n",
			  err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	ssdfs_peb_current_log_lock(pebi);
	peb_id = pebi->peb_id;
	err = ssdfs_peb_commit_log(pebi, cur_segs, size);
	if (err) {
		ssdfs_peb_clear_current_log_pages(pebi);
		ssdfs_peb_clear_cache_dirty_pages(pebi);
		ssdfs_requests_queue_remove_all(pebc->parent_si->fsi,
						&pebc->update_rq,
						-EROFS);

		ssdfs_fs_error(fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to commit log: "
				"seg %llu, peb_index %u, err %d\n",
				pebc->parent_si->seg_id,
				pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	if (atomic_read(&pebi->cache.state) == SSDFS_FOLIO_ARRAY_DIRTY) {
		SSDFS_DBG("seg %llu, peb_index %u, "
			  "peb_id %llu, peb_type %#x\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  peb_id,
			  pebc->peb_type);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_peb_current_log_unlock(pebi);

	if (!err) {
		thread_state->has_extent_been_invalidated = false;

		if (is_ssdfs_maptbl_going_to_be_destroyed(maptbl)) {
			SSDFS_WARN("mapping table is near destroy: "
				   "seg %llu, peb_index %u, "
				   "peb_id %llu, peb_type %#x, "
				   "req->private.class %#x, "
				   "req->private.cmd %#x\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index,
				   peb_id,
				   pebc->peb_type,
				   thread_state->req ?
					thread_state->req->private.class : -1,
				   thread_state->req ?
					thread_state->req->private.cmd : -1);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}

		ssdfs_forget_invalidated_user_data_pages(si);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("have_flush_requests(pebc) %#x, "
			  "no_more_updated_pages(pebc) %#x\n",
			  have_flush_requests(pebc),
			  no_more_updated_pages(pebc));
#endif /* CONFIG_SSDFS_DEBUG */

		if (no_more_updated_pages(pebc)) {
			err = ssdfs_peb_try_inflate_block_bitmap(pebi);
			if (unlikely(err)) {
				SSDFS_ERR("fail to inflate block bitmap: "
					  "seg %llu, peb %llu, err %d\n",
					  pebc->parent_si->seg_id,
					  peb_id, err);
			}
		}

		err = ssdfs_peb_container_change_state(pebc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to change peb state: "
				  "err %d\n", err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

	ssdfs_peb_current_log_lock(pebi);
	if (thread_state->req == NULL) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("skip_finish_flush_request: unfinished_reqs %d\n",
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("ssdfs_finish_flush_request: unfinished_reqs %d\n",
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_finish_flush_request(pebc, thread_state->req,
					   wait_queue, err);
		thread_state->req = NULL;
	}

	ssdfs_finish_commit_waiting_requests(pebc, wait_queue, err);
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

#ifdef CONFIG_SSDFS_DEBUG
	ssdfs_peb_check_update_queue(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished: err %d\n", err);
#else
	SSDFS_DBG("finished: err %d\n", err);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (!err) {
		thread_state->state = SSDFS_FLUSH_THREAD_DELEGATE_CREATE_ROLE;
	} else {
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
	}

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_stimulate_migration() - stimulate migration
 * @pebi: pointer on PEB object
 *
 * This function tries to stimulate migration of valid blocks
 * from source PEB in migration chain.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_stimulate_migration(struct ssdfs_peb_info *pebi)
{
	struct ssdfs_peb_container *pebc;
	bool is_empty1, is_empty2;
	u32 free_space1, free_space2;
	u16 free_data_blocks;
	int err1, err2;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi);

	SSDFS_DBG("seg_id %llu, peb_index %u, peb_id %llu\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->pebc->peb_index,
		  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	pebc = pebi->pebc;

	ssdfs_peb_current_log_lock(pebi);
	is_empty1 = is_area_empty(pebi, SSDFS_LOG_JOURNAL_AREA);
	is_empty2 = is_area_empty(pebi, SSDFS_LOG_DIFFS_AREA);
	free_space1 = ssdfs_area_free_space(pebi, SSDFS_LOG_JOURNAL_AREA);
	free_space2 = ssdfs_area_free_space(pebi, SSDFS_LOG_DIFFS_AREA);
	free_data_blocks = pebi->current_log.free_data_blocks;
	ssdfs_peb_current_log_unlock(pebi);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg_id %llu, peb_index %u, peb_id %llu, "
		  "is_empty1 %#x, is_empty2 %#x, "
		  "free_space1 %u, free_space2 %u, "
		  "free_data_blocks %u\n",
		  pebi->pebc->parent_si->seg_id,
		  pebi->pebc->peb_index,
		  pebi->peb_id,
		  is_empty1, is_empty2,
		  free_space1, free_space2,
		  free_data_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	if (free_data_blocks == 0) {
		/*
		 * No free space for shadow migration.
		 */
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("No free space for shadow migration: "
			  "seg_id %llu, peb_index %u, peb_id %llu\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	if (!has_ssdfs_source_peb_valid_blocks(pebc)) {
		/*
		 * No used blocks in the source PEB.
		 */
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("No used blocks in the source PEB: "
			  "seg_id %llu, peb_index %u, peb_id %llu\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	if (is_empty1 && is_empty2) {
		err1 = ssdfs_peb_prepare_range_migration(pebc, 1,
						SSDFS_BLK_PRE_ALLOCATED);
		if (err1 == -ENODATA) {
			SSDFS_DBG("unable to migrate: "
				  "no pre-allocated blocks: "
				  "seg_id %llu, peb_index %u, peb_id %llu\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index,
				  pebi->peb_id);
		} else if (unlikely(err1)) {
			SSDFS_ERR("fail to migrate pre-allocated blocks: "
				  "err %d\n", err1);
			return err1;
		}

		err2 = ssdfs_peb_prepare_range_migration(pebc, 1,
						SSDFS_BLK_VALID);
		if (err2 == -ENODATA) {
			SSDFS_DBG("unable to migrate: "
				  "no valid blocks: "
				  "seg_id %llu, peb_index %u, peb_id %llu\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index,
				  pebi->peb_id);
		} else if (unlikely(err2)) {
			SSDFS_ERR("fail to migrate valid blocks: "
				  "err %d\n", err2);
			return err2;
		}

		if (err1 == -ENODATA && err2 == -ENODATA)
			err = -ENODATA;
	} else if (free_space1 < (PAGE_SIZE / 2) &&
		   free_space2 < (PAGE_SIZE / 2)) {
		/*
		 * No free space for shadow migration.
		 */
		err = -ENODATA;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("No free space for shadow migration: "
			  "seg_id %llu, peb_index %u, peb_id %llu\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index,
			  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
		if (free_space1 >= (PAGE_SIZE / 2)) {
			err1 = ssdfs_peb_prepare_range_migration(pebc, 1,
							SSDFS_BLK_PRE_ALLOCATED);
			if (err1 == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("unable to migrate: "
					  "no pre-allocated blocks: "
					  "seg_id %llu, peb_index %u, "
					  "peb_id %llu\n",
					  pebc->parent_si->seg_id,
					  pebc->peb_index,
					  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			} else if (unlikely(err1)) {
				SSDFS_ERR("fail to migrate pre-allocated blocks: "
					  "err %d\n", err1);
				return err1;
			}
		} else
			err1 = -ENODATA;

		if (free_space2 >= (PAGE_SIZE / 2)) {
			err2 = ssdfs_peb_prepare_range_migration(pebc, 1,
							SSDFS_BLK_VALID);
			if (err2 == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("unable to migrate: "
					  "no valid blocks: "
					  "seg_id %llu, peb_index %u, "
					  "peb_id %llu\n",
					  pebc->parent_si->seg_id,
					  pebc->peb_index,
					  pebi->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			} else if (unlikely(err2)) {
				SSDFS_ERR("fail to migrate valid blocks: "
					  "err %d\n", err2);
				return err2;
			}
		} else
			err2 = -ENODATA;

		if (err1 == -ENODATA && err2 == -ENODATA)
			err = -ENODATA;
	}

	return err;
}

/*
 * ssdfs_maptbl_peb_stimulate_migration() - stimulate migration of maptbl's PEB
 * @pebi: pointer on PEB object (destination PEB of migration)
 *
 * The PEB of mapping table receives only the updates of dirty
 * fragments. The not updated logical blocks of the source PEB stay
 * valid and the migration cannot be finished. As a result, the
 * destination PEB could be exhausted during the flush of mapping
 * table. But the migration can be started or finished only
 * in the start migration phase of mapping table's flush operation.
 * This method checks that physical space of destination PEB is used
 * for 50% at least. If so, then it moves all not updated (valid)
 * logical blocks from the source PEB into the destination one.
 * The source PEB has no valid blocks after it and the migration
 * can be finished by the next flush of mapping table, while
 * the destination PEB still has free space.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - no necessity or no free space to migrate blocks.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_peb_stimulate_migration(struct ssdfs_peb_info *pebi)
{
	static const int blk_types[] = {
		SSDFS_BLK_VALID,
		SSDFS_BLK_PRE_ALLOCATED,
	};
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_container *pebc;
	struct ssdfs_segment_info *si;
	struct ssdfs_peb_blk_bmap *peb_blkbmap;
	u32 blocks_per_peb;
	u16 start_block;
	u16 reserved_blocks;
	u16 min_partial_log_blocks;
	int empty_blocks;
	int available_blocks;
	int src_used, prev_used;
	u32 range_len;
	u32 migrated = 0;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebi || !pebi->pebc || !pebi->pebc->parent_si);
#endif /* CONFIG_SSDFS_DEBUG */

	pebc = pebi->pebc;
	si = pebc->parent_si;
	fsi = si->fsi;

	if (pebc->peb_type != SSDFS_MAPTBL_MAPTBL_PEB_TYPE) {
		SSDFS_ERR("unexpected PEB type %#x\n", pebc->peb_type);
		return -ERANGE;
	}

	if (atomic_read(&pebc->migration_state) != SSDFS_PEB_UNDER_MIGRATION)
		return -ENODATA;

	switch (atomic_read(&pebc->migration_phase)) {
	case SSDFS_DST_PEB_RECEIVES_DATA:
		/* continue logic */
		break;

	default:
		/*
		 * Source PEB is not exhausted yet:
		 * it receives the data still.
		 */
		return -ENODATA;
	}

	if (pebc->peb_index >= si->blk_bmap.pebs_count || !si->blk_bmap.peb) {
		SSDFS_ERR("invalid peb_index %u, pebs_count %u\n",
			  pebc->peb_index, si->blk_bmap.pebs_count);
		return -ERANGE;
	}

	peb_blkbmap = &si->blk_bmap.peb[pebc->peb_index];

	ssdfs_peb_current_log_lock(pebi);
	start_block = pebi->current_log.start_block;
	reserved_blocks = pebi->current_log.reserved_blocks;
	min_partial_log_blocks = ssdfs_peb_estimate_min_partial_log_pages(pebi);
	ssdfs_peb_current_log_unlock(pebi);

	blocks_per_peb = min_t(u32, fsi->leb_pages_capacity,
				    fsi->peb_pages_capacity);
	empty_blocks = (int)blocks_per_peb - start_block;

	if ((u32)empty_blocks * 2 > blocks_per_peb) {
		/*
		 * Less than 50% of destination PEB is used.
		 */
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("destination PEB has enough free space: "
			  "seg %llu, peb_index %u, peb_id %llu, "
			  "start_block %u, blocks_per_peb %u\n",
			  si->seg_id, pebc->peb_index, pebi->peb_id,
			  start_block, blocks_per_peb);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	src_used = ssdfs_src_blk_bmap_get_used_pages(peb_blkbmap);
	if (src_used < 0) {
		SSDFS_ERR("fail to get used blocks of source PEB: "
			  "seg %llu, peb_index %u, err %d\n",
			  si->seg_id, pebc->peb_index, src_used);
		return src_used;
	} else if (src_used == 0) {
		/* migration can be finished already */
		return -ENODATA;
	}

	/*
	 * Reserve the space for metadata of the current log
	 * and for one more partial log of mapping table's flush.
	 */
	reserved_blocks = max_t(u16, reserved_blocks, min_partial_log_blocks);
	available_blocks = empty_blocks - reserved_blocks -
				min_partial_log_blocks;

	if (available_blocks <= 0) {
		SSDFS_DBG("no free space for migration: "
			  "seg %llu, peb_index %u, peb_id %llu, "
			  "empty_blocks %d, reserved_blocks %u, "
			  "min_partial_log_blocks %u, src_used %d\n",
			  si->seg_id, pebc->peb_index, pebi->peb_id,
			  empty_blocks, reserved_blocks,
			  min_partial_log_blocks, src_used);
		return -ENODATA;
	}

	/*
	 * Migrate all valid blocks of source PEB.
	 * Then, the migration can be finished.
	 */
	range_len = min_t(u32, (u32)src_used, (u32)available_blocks);

	if (range_len < (u32)src_used) {
		SSDFS_DBG("unable to migrate all blocks: "
			  "seg %llu, peb_index %u, peb_id %llu, "
			  "src_used %d, available_blocks %d\n",
			  si->seg_id, pebc->peb_index, pebi->peb_id,
			  src_used, available_blocks);
	}

	for (i = 0; i < ARRAY_SIZE(blk_types); i++) {
		while (migrated < range_len && src_used > 0) {
			prev_used = src_used;

			err = ssdfs_peb_prepare_range_migration(pebc,
							range_len - migrated,
							blk_types[i]);
			if (err == -ENODATA) {
				err = 0;
				break;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to migrate blocks: "
					  "seg %llu, peb_index %u, "
					  "blk_type %#x, err %d\n",
					  si->seg_id, pebc->peb_index,
					  blk_types[i], err);
				return err;
			}

			src_used =
			    ssdfs_src_blk_bmap_get_used_pages(peb_blkbmap);
			if (src_used < 0) {
				err = src_used;
				SSDFS_ERR("fail to get used blocks: "
					  "seg %llu, peb_index %u, err %d\n",
					  si->seg_id, pebc->peb_index, err);
				return err;
			}

			if (src_used >= prev_used) {
				/* no progress */
				break;
			}

			migrated += prev_used - src_used;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb_index %u, peb_id %llu, "
		  "start_block %u, blocks_per_peb %u, "
		  "range_len %u, migrated %u, src_used %d\n",
		  si->seg_id, pebc->peb_index, pebi->peb_id,
		  start_block, blocks_per_peb,
		  range_len, migrated, src_used);
#endif /* CONFIG_SSDFS_DEBUG */

	return migrated > 0 ? 0 : -ENODATA;
}

/*
 * ssdfs_process_check_migration_state() - stimulate migration
 * @pebc: pointer on PEB container
 *
 * This function tries to stimulate migration of valid blocks
 * from source PEB in migration chain.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_process_check_migration_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si = NULL;
	struct ssdfs_peb_info *pebi = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;
	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_CHECK_MIGRATION_NEED);

	SSDFS_DBG("[FLUSH THREAD STATE] CHECK MIGRATION NEED REQUEST: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	switch (atomic_read(&si->fsi->global_fs_state)) {
	case SSDFS_FS_FROZEN:
	case SSDFS_UNMOUNT_METADATA_GOING_FLUSHING:
	case SSDFS_UNMOUNT_METADATA_UNDER_FLUSH:
	case SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH:
	case SSDFS_UNMOUNT_COMMIT_SUPERBLOCK:
	case SSDFS_UNMOUNT_DESTROY_METADATA:
		switch (pebc->peb_type) {
		case SSDFS_MAPTBL_MAPTBL_PEB_TYPE:
			/*
			 * Mapping table is flushed during unmount.
			 * Migration of mapping table's PEB should
			 * be stimulated to be finished in time.
			 */
			break;

		default:
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("File system is frozen or unmounting: "
				  "don't stimulate migration: "
				  "seg_id %llu, peb_index %u\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_check_migration_need;
		}
		break;

	default:
		/* continue logic */
		break;
	}

	if (is_peb_under_migration(pebc)) {
		pebi = ssdfs_get_current_peb_locked(pebc);
		if (IS_ERR_OR_NULL(pebi)) {
			err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
			SSDFS_ERR("fail to get PEB object: "
				  "seg %llu, peb_index %u, err %d\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		if (pebc->peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE) {
			err = ssdfs_maptbl_peb_stimulate_migration(pebi);
		} else {
			err = ssdfs_stimulate_migration(pebi);
		}
		ssdfs_peb_container_unlock(pebc);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("finished: err %d\n", err);
#else
		SSDFS_DBG("finished: err %d\n", err);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		if (err == -ENODATA) {
			err = 0;
			goto finish_check_migration_need;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to prepare range migration: "
				  "err %d\n", err);
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
			goto finish_method;
		}

		if (!has_peb_migration_requests(pebc)) {
			/* no migration requests: commit the log */
			thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
			goto finish_method;
		}

		/*
		 * Store only the issued migration requests into
		 * the current log and commit it after the last one.
		 */
		thread_state->state = SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
	} else {
finish_check_migration_need:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("no migration necessary: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
	}

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * is_ssdfs_commit_only_request() - check that request carries no data
 * @req: request
 *
 * COMMIT_LOG_NOW, SYNC_FS, and FSYNC requests simply ask
 * to commit the current log. They carry no data.
 */
static inline
bool is_ssdfs_commit_only_request(struct ssdfs_segment_request *req)
{
	if (req->private.class != SSDFS_PEB_UPDATE_REQ)
		return false;

	switch (req->private.cmd) {
	case SSDFS_COMMIT_LOG_NOW:
	case SSDFS_SYNC_FS:
	case SSDFS_FSYNC:
		return true;

	default:
		/* continue logic */
		break;
	}

	return false;
}

/*
 * __ssdfs_process_syncfs_state() - process SYNC_FS/FSYNC state
 * @pebc: pointer on PEB container
 *
 * This function tries to process SYNC_FS/FSYNC state.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_process_syncfs_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_segment_info *si = NULL;
	struct ssdfs_segment_request *req = NULL;
	struct ssdfs_peb_info *pebi = NULL;
	wait_queue_head_t *wait_queue = NULL;
	bool need_process_requests = false;
	bool has_older_update_request = false;
	bool has_dirty_folios;
	bool is_blk_bmap_dirty;
	int log_state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	si = pebc->parent_si;
	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];
	wait_queue = &si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("[FLUSH THREAD STATE] PROCESS SYNCFS REQUEST: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	if (!thread_state->req) {
		SSDFS_ERR("request is absent\n");
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	if (thread_state->req->private.create_cno >= U64_MAX) {
		SSDFS_ERR("invalid creation_cno\n");
		err = -ERANGE;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	thread_state->syncfs_cno = thread_state->req->private.create_cno;

	if (is_peb_joined_into_create_requests_queue(pebc) &&
	    !is_create_requests_queue_empty(pebc)) {
		spin_lock(&pebc->crq_ptr_lock);
		err = ssdfs_requests_queue_remove_first(pebc->create_rq, &req);
		if (!err && req) {
			if (req->private.create_cno <= thread_state->syncfs_cno)
				need_process_requests = true;
			ssdfs_requests_queue_add_head(pebc->create_rq, req);
		}
		spin_unlock(&pebc->crq_ptr_lock);

		if (unlikely(err)) {
			SSDFS_ERR("fail to get create request: err %d\n", err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}
	}

	if (!is_ssdfs_requests_queue_empty(&pebc->update_rq)) {
		err = ssdfs_requests_queue_remove_first(&pebc->update_rq, &req);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get update request: err %d\n", err);
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto finish_method;
		}

		/*
		 * The commit-only requests (COMMIT_LOG_NOW, SYNC_FS,
		 * FSYNC) carry no data. The commit of the log
		 * for syncfs/fsync request satisfies them too.
		 * Moreover, COMMIT_LOG_NOW request returns itself
		 * into the tail of the queue if any other request
		 * is in the queue. As a result, syncfs/fsync and
		 * COMMIT_LOG_NOW requests could exchange the positions
		 * infinitely: [COMMIT_LOG_NOW, SYNC_FS] ->
		 * [SYNC_FS, COMMIT_LOG_NOW] -> [COMMIT_LOG_NOW, SYNC_FS].
		 * So, the commit-only requests are never waited.
		 */
		if (req->private.create_cno <= thread_state->syncfs_cno &&
		    !is_ssdfs_commit_only_request(req)) {
			need_process_requests = true;
			has_older_update_request = true;
		}

		if (has_older_update_request) {
			ssdfs_requests_queue_add_head(&pebc->update_rq,
						      thread_state->req);
			thread_state->req = NULL;
#ifdef CONFIG_SSDFS_DEBUG
			thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */
		}

		ssdfs_requests_queue_add_head(&pebc->update_rq, req);
	}

	if (need_process_requests) {
		if (thread_state->req) {
			ssdfs_requests_queue_add_head(&pebc->update_rq,
						      thread_state->req);
			thread_state->req = NULL;
#ifdef CONFIG_SSDFS_DEBUG
			thread_state->unfinished_reqs--;
#endif /* CONFIG_SSDFS_DEBUG */
		}

		thread_state->state = SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
		goto finish_method;
	}

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  si->seg_id, pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto finish_method;
	}

	ssdfs_peb_current_log_lock(pebi);

	has_dirty_folios = ssdfs_peb_has_dirty_folios(pebi);
	is_blk_bmap_dirty = is_ssdfs_segment_blk_bmap_dirty(&si->blk_bmap,
							    pebc->peb_index);
	log_state = atomic_read(&pebi->current_log.state);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("seg %llu, peb_index %u, has_dirty_folios %#x, "
		  "is_blk_bmap_dirty %#x, log_state %#x\n",
		  si->seg_id, pebc->peb_index, has_dirty_folios,
		  is_blk_bmap_dirty, log_state);
#endif /* CONFIG_SSDFS_DEBUG */

	if (log_state == SSDFS_LOG_CREATED &&
	    (has_dirty_folios || is_blk_bmap_dirty)) {
		thread_state->state = SSDFS_FLUSH_THREAD_COMMIT_LOG;
	} else {
		/* nothing to commit */
		ssdfs_finish_flush_request(pebc, thread_state->req,
					   wait_queue, 0);
		thread_state->req = NULL;

		if (log_state == SSDFS_LOG_COMMITTED) {
			thread_state->state =
				SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
		} else {
			thread_state->state =
				SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
		}
	}

	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

finish_method:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_process_syncfs_state() - process SYNC_FS state
 * @pebc: pointer on PEB container
 *
 * This function tries to process SYNC_FS state.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static inline
int ssdfs_process_syncfs_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_PROCESS_SYNCFS);
#endif /* CONFIG_SSDFS_DEBUG */

	return __ssdfs_process_syncfs_state(pebc);
}

/*
 * ssdfs_process_fsync_state() - process FSYNC state
 * @pebc: pointer on PEB container
 *
 * This function tries to process FSYNC state.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static inline
int ssdfs_process_fsync_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_PROCESS_FSYNC);
#endif /* CONFIG_SSDFS_DEBUG */

	return __ssdfs_process_syncfs_state(pebc);
}

/*
 * is_another_peb_joined_into_create_queue() - check other PEBs of segment
 * @pebc: pointer on PEB container
 *
 * This function checks that any other PEB of the segment
 * processes the create requests queue.
 */
static inline
bool is_another_peb_joined_into_create_queue(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_segment_info *si = pebc->parent_si;
	struct ssdfs_peb_container *cur_pebc;
	int i;

	for (i = 0; i < si->pebs_count; i++) {
		if (i == pebc->peb_index)
			continue;

		cur_pebc = SEG2PEBC(si, i);
		if (!cur_pebc)
			continue;

		if (is_peb_joined_into_create_requests_queue(cur_pebc))
			return true;
	}

	return false;
}

/*
 * ssdfs_process_delegate_create_role_state() - process delegate create role
 * @pebc: pointer on PEB container
 *
 * This function tries to delegate a create role to the next PEB
 * of segment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_process_delegate_create_role_state(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_thread_state *thread_state = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(thread_state->state != SSDFS_FLUSH_THREAD_DELEGATE_CREATE_ROLE);

	SSDFS_DBG("[FLUSH THREAD STATE] DELEGATE CREATE ROLE: "
		  "seg_id %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);

	REMEMBER_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_peb_joined_into_create_requests_queue(pebc)) {
		if (thread_state->err) {
			err = thread_state->err;
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			goto finish_delegate_create_role_state;
		} else {
			thread_state->state =
				SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
			goto finish_delegate_create_role_state;
		}
	}

	err = ssdfs_peb_find_next_log_creation_thread(pebc);
	if (err == -ENOSPC) {
		err = 0;

		/*
		 * PEB hasn't free space. If another PEB of segment
		 * processes the create requests, then leave the queue.
		 * Otherwise, the current PEB takes the create requests
		 * that it cannot process, and the requests fail.
		 */
		if (is_another_peb_joined_into_create_queue(pebc)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leave create requests queue: "
				  "seg %llu, peb_index %u\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
			ssdfs_peb_forget_create_requests_queue(pebc);
		}

		SSDFS_DBG("unable to delegate log creation role: "
			   "seg %llu, peb_index %u, err %d\n",
			   pebc->parent_si->seg_id,
			   pebc->peb_index, err);
		thread_state->state =
			SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
	} else if (unlikely(err)) {
		SSDFS_WARN("fail to delegate log creation role: "
			   "seg %llu, peb_index %u, err %d\n",
			   pebc->parent_si->seg_id,
			   pebc->peb_index, err);
		thread_state->err = err;
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
	} else {
		thread_state->state =
			SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
	}

finish_delegate_create_role_state:
#ifdef CONFIG_SSDFS_DEBUG
	FORGET_CODE_LINE(pebc);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_register_mapping_table_user() - register mapping table's user
 * @pebc: pointer on PEB container
 * @is_maptbl_user: is this thread a user of mapping table [in|out]
 */
static inline
void ssdfs_register_mapping_table_user(struct ssdfs_peb_container *pebc,
					bool *is_maptbl_user)
{
	struct ssdfs_fs_info *fsi;

	switch (pebc->peb_type) {
	case SSDFS_MAPTBL_MAPTBL_PEB_TYPE:
		/* ignore this type */
		*is_maptbl_user = false;
		return;

	default:
		/* continue logic */
		break;
	}

	fsi = pebc->parent_si->fsi;

	if (*is_maptbl_user) {
		SSDFS_ERR("thread is already mapping table's user\n");
	} else {
		atomic_inc(&fsi->maptbl_users);
		*is_maptbl_user = true;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("maptbl_users %d\n", atomic_read(&fsi->maptbl_users));
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * ssdfs_unregister_mapping_table_user() - unregister mapping table's user
 * @pebc: pointer on PEB container
 * @is_maptbl_user: is this thread a user of mapping table [in|out]
 */
static inline
void ssdfs_unregister_mapping_table_user(struct ssdfs_peb_container *pebc,
					 bool *is_maptbl_user)
{
	struct ssdfs_fs_info *fsi;
	int count;

	switch (pebc->peb_type) {
	case SSDFS_MAPTBL_MAPTBL_PEB_TYPE:
		/* ignore this type */
		return;

	default:
		/* continue logic */
		break;
	}

	fsi = pebc->parent_si->fsi;

	if (!*is_maptbl_user) {
		SSDFS_ERR("thread is NOT mapping table's user\n");
	} else {
		count = atomic_dec_return(&fsi->maptbl_users);
		*is_maptbl_user = false;

		if (count <= 0) {
			wake_up_all(&fsi->maptbl_users_wq);
		}

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(count < 0);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("maptbl_users %d\n", atomic_read(&fsi->maptbl_users));
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * ssdfs_register_segbmap_user() - register segment bitmap's user
 * @pebc: pointer on PEB container
 * @is_segbmap_user: is this thread a user of segment bitmap [in|out]
 */
static inline
void ssdfs_register_segbmap_user(struct ssdfs_peb_container *pebc,
				 bool *is_segbmap_user)
{
	struct ssdfs_fs_info *fsi;

	switch (pebc->peb_type) {
	case SSDFS_MAPTBL_SEGBMAP_PEB_TYPE:
	case SSDFS_MAPTBL_MAPTBL_PEB_TYPE:
		/* ignore this type */
		*is_segbmap_user = false;
		return;

	default:
		/* continue logic */
		break;
	}

	fsi = pebc->parent_si->fsi;

	if (*is_segbmap_user) {
		SSDFS_ERR("thread is already segment bitmap's user\n");
	} else {
		atomic_inc(&fsi->segbmap_users);
		*is_segbmap_user = true;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("segbmap_users %d\n", atomic_read(&fsi->segbmap_users));
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * ssdfs_unregister_segbmap_user() - unregister segment bitmap's user
 * @pebc: pointer on PEB container
 * @is_segbmap_user: is this thread a user of segment bitmap [in|out]
 */
static inline
void ssdfs_unregister_segbmap_user(struct ssdfs_peb_container *pebc,
				   bool *is_segbmap_user)
{
	struct ssdfs_fs_info *fsi;
	int count;

	switch (pebc->peb_type) {
	case SSDFS_MAPTBL_SEGBMAP_PEB_TYPE:
	case SSDFS_MAPTBL_MAPTBL_PEB_TYPE:
		/* ignore this type */
		return;

	default:
		/* continue logic */
		break;
	}

	fsi = pebc->parent_si->fsi;

	if (!*is_segbmap_user) {
		SSDFS_ERR("thread is NOT segment bitmap's user\n");
	} else {
		count = atomic_dec_return(&fsi->segbmap_users);
		*is_segbmap_user = false;

		if (count <= 0) {
			wake_up_all(&fsi->segbmap_users_wq);
		}

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(count < 0);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("segbmap_users %d\n", atomic_read(&fsi->segbmap_users));
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * should_be_thread_metadata_structure_user() - should be thread metadata user
 * @pebc: pointer on PEB container
 * @is_maptbl_user: is this thread a user of mapping table [in|out]
 * @is_segbmap_user: is this thread a user of segment bitmap [in|out]
 */
static inline
int should_be_thread_metadata_structure_user(struct ssdfs_peb_container *pebc,
					     bool *is_maptbl_user,
					     bool *is_segbmap_user)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_info *pebi = NULL;
	bool has_dirty_folios = false;
	bool has_flush_requests = false;
	int state;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si || !pebc->parent_si->fsi);
	BUG_ON(!is_maptbl_user);
	BUG_ON(!is_segbmap_user);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebc->parent_si->fsi;

	if (fsi->sb->s_flags & SB_RDONLY)
		return -EROFS;

	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		return err;
	}

	ssdfs_peb_current_log_lock(pebi);
	has_dirty_folios = ssdfs_peb_has_dirty_folios(pebi);
	has_flush_requests = have_flush_requests(pebc);
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

	state = atomic_read(&fsi->global_fs_state);

	switch (state) {
	case SSDFS_REGULAR_FS_OPERATIONS:
	case SSDFS_METADATA_GOING_FLUSHING:
	case SSDFS_METADATA_UNDER_FLUSH:
	case SSDFS_FS_FROZEN:
	case SSDFS_UNMOUNT_METADATA_GOING_FLUSHING:
		if (has_dirty_folios || has_flush_requests) {
			if (!*is_maptbl_user) {
				ssdfs_register_mapping_table_user(pebc,
								is_maptbl_user);
			}

			if (!*is_segbmap_user) {
				ssdfs_register_segbmap_user(pebc,
							    is_segbmap_user);
			}
		} else {
			if (*is_maptbl_user) {
				ssdfs_unregister_mapping_table_user(pebc,
								is_maptbl_user);
			}

			if (*is_segbmap_user) {
				ssdfs_unregister_segbmap_user(pebc,
							      is_segbmap_user);
			}
		}
		break;

	case SSDFS_UNMOUNT_METADATA_UNDER_FLUSH:
		if (has_flush_requests) {
			if (is_ssdfs_peb_containing_user_data(pebc)) {
				SSDFS_ERR("unexpected global FS state: "
					  "state %#x, has_dirty_folios %#x, "
					  "has_flush_requests %#x, "
					  "maptbl_users %d\n",
					  state, has_dirty_folios,
					  has_flush_requests,
					  atomic_read(&fsi->maptbl_users));
#ifdef CONFIG_SSDFS_DEBUG
				pebi = ssdfs_get_current_peb_locked(pebc);
				ssdfs_peb_current_log_lock(pebi);
				ssdfs_requests_queue_remove_all(fsi,
								&pebc->update_rq,
								-EROFS);
				ssdfs_peb_current_log_unlock(pebi);
				ssdfs_unlock_current_peb(pebc);

				BUG();
#else
				return -EOPNOTSUPP;
#endif /* CONFIG_SSDFS_DEBUG */
			}

			if (!*is_maptbl_user) {
				ssdfs_register_mapping_table_user(pebc,
								is_maptbl_user);
			}

			if (!*is_segbmap_user) {
				ssdfs_register_segbmap_user(pebc,
							    is_segbmap_user);
			}
		} else {
			if (*is_maptbl_user) {
				ssdfs_unregister_mapping_table_user(pebc,
								is_maptbl_user);
			}

			if (*is_segbmap_user) {
				ssdfs_unregister_segbmap_user(pebc,
							      is_segbmap_user);
			}
		}
		break;

	case SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH:
		switch (pebc->peb_type) {
		case SSDFS_MAPTBL_MAPTBL_PEB_TYPE:
			/* continue logic */
			break;

		default:
			if (has_dirty_folios || has_flush_requests) {
				/*
				 * Unexpected state.
				 */
				SSDFS_ERR("unexpected global FS state: "
					  "state %#x, maptbl_users %d\n",
					  state,
					  atomic_read(&fsi->maptbl_users));
#ifdef CONFIG_SSDFS_DEBUG
				BUG();
#else
				return -EOPNOTSUPP;
#endif /* CONFIG_SSDFS_DEBUG */
			}
			break;
		}
		break;

	default:
		if (has_dirty_folios || has_flush_requests) {
			/*
			 * Unexpected state.
			 */
			SSDFS_ERR("unexpected global FS state: "
				  "seg %llu, peb_index %u, "
				  "state %#x, maptbl_users %d, "
				  "has_dirty_folios %#x, "
				  "has_flush_requests %#x\n",
				  pebc->parent_si->seg_id,
				  pebc->peb_index,
				  state,
				  atomic_read(&fsi->maptbl_users),
				  has_dirty_folios,
				  has_flush_requests);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#else
			return -EOPNOTSUPP;
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;
	}

	return 0;
}

/*
 * ssdfs_peb_flush_thread_func() - main fuction of flush thread
 * @pebc: pointer on PEB container
 *
 * This function executes one step of flush thread's logic.
 * The step ends when the thread needs to sleep. The thread
 * is woken up by the segment's flush wait queue, by the wait
 * queue of pending requests or by timeout. The state of
 * the thread is kept in the thread state of PEB container.
 */
void ssdfs_peb_flush_thread_func(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_fs_info *fsi;
	wait_queue_head_t *wait_queue;
	struct ssdfs_peb_thread *thread;
	struct ssdfs_thread_state *thread_state = NULL;
	struct ssdfs_peb_info *pebi = NULL;
	int type = SSDFS_PEB_FLUSH_THREAD;
	bool has_dirty_folios = false;
	bool has_flush_requests = false;
	bool can_continue;
	unsigned long timeout;
#ifdef CONFIG_SSDFS_DEBUG
	u64 reserved_new_user_data_pages;
	u64 updated_user_data_pages;
	u64 flushing_user_data_requests;
#endif /* CONFIG_SSDFS_DEBUG */
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		BUG();
	}

	SSDFS_DBG("flush thread: seg %llu, peb_index %u\n",
		  pebc->parent_si->seg_id, pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebc->parent_si->fsi;

	wait_queue = &pebc->parent_si->wait_queue[SSDFS_PEB_FLUSH_THREAD];
	thread = &pebc->thread[SSDFS_PEB_FLUSH_THREAD];
	thread_state = &pebc->thread_state[SSDFS_PEB_FLUSH_THREAD];

	switch (thread->sleep_state) {
	case SSDFS_PEB_THREAD_INIT:
		thread_state->state = SSDFS_FLUSH_THREAD_NEED_CREATE_LOG;
		thread_state->err = 0;
		thread_state->is_maptbl_user = false;
		thread_state->is_segbmap_user = false;

		ssdfs_register_mapping_table_user(pebc,
						&thread_state->is_maptbl_user);
		ssdfs_register_segbmap_user(pebc,
					&thread_state->is_segbmap_user);

		ssdfs_peb_thread_awake(pebc, type);
		break;

	case SSDFS_PEB_THREAD_RUNNING:
		/* continue logic */
		break;

	default:
		goto try_to_sleep;
	}

repeat:
	switch (atomic_read(&fsi->global_fs_state)) {
	case SSDFS_UNKNOWN_GLOBAL_FS_STATE:
		if (!completion_done(&fsi->mount_end) &&
		    !FLUSH_THREAD_SHOULD_STOP(pebc)) {
			/*
			 * Don't block the worker till the mount end.
			 * The mount operation can take a long time
			 * on a slow storage device and a big volume.
			 * So, the duration of mount operation is not
			 * considered as the mount failure: the thread
			 * keeps checking the end of mount by timeout.
			 */
			ssdfs_peb_thread_prepare_sleep(pebc, type,
						SSDFS_PEB_THREAD_SLEEP_MOUNT,
						NULL);
			goto try_to_sleep;
		}

		/*
		 * The mount logic completes fsi->mount_end in the case
		 * of success and failure. Otherwise, the thread has
		 * to stop. Anyway, there is nothing to wait here.
		 */
		break;

	default:
		/* continue logic */
		break;
	}

	if (thread_state->err && thread_state->err != -EROFS) {
		if (thread_state->is_maptbl_user) {
			ssdfs_unregister_mapping_table_user(pebc,
							    &thread_state->is_maptbl_user);
		}
		if (thread_state->is_segbmap_user) {
			ssdfs_unregister_segbmap_user(pebc,
						      &thread_state->is_segbmap_user);
		}
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
	} else if (thread_state->err == -EROFS) {
		if (thread_state->is_maptbl_user) {
			ssdfs_unregister_mapping_table_user(pebc,
							    &thread_state->is_maptbl_user);
		}
		if (thread_state->is_segbmap_user) {
			ssdfs_unregister_segbmap_user(pebc,
						      &thread_state->is_segbmap_user);
		}
	} else {
		err = should_be_thread_metadata_structure_user(pebc,
							&thread_state->is_maptbl_user,
							&thread_state->is_segbmap_user);
		if (err == -EROFS) {
			thread_state->err = -EROFS;
			thread_state->state =
				SSDFS_FLUSH_THREAD_RO_STATE;
			goto repeat;
		} else if (unlikely(err)) {
			thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
			thread_state->err = err;
			goto repeat;
		}
	}

	switch (thread_state->state) {
	case SSDFS_FLUSH_THREAD_ERROR:
	case SSDFS_FLUSH_THREAD_FREE_SPACE_ABSENT:
	case SSDFS_FLUSH_THREAD_RO_STATE:
	case SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION:
	case SSDFS_FLUSH_THREAD_MUST_STOP_NOW:
		/* continue logic */
		break;

	default:
		if (FLUSH_THREAD_SHOULD_STOP(pebc)) {
			thread_state->state =
				SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION;
		} else if (fsi->sb->s_flags & SB_RDONLY) {
			if (thread_state->is_maptbl_user) {
				ssdfs_unregister_mapping_table_user(pebc,
							    &thread_state->is_maptbl_user);
			}
			if (thread_state->is_segbmap_user) {
				ssdfs_unregister_segbmap_user(pebc,
						      &thread_state->is_segbmap_user);
			}

			thread_state->err = -EROFS;
			thread_state->state =
				SSDFS_FLUSH_THREAD_RO_STATE;
		}
		break;
	}

next_partial_step:
	switch (thread_state->state) {
	case SSDFS_FLUSH_THREAD_ERROR:
		BUG_ON(thread_state->err == 0);
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("[FLUSH THREAD STATE] ERROR\n");
		SSDFS_DBG("thread after-error state: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->err);
#endif /* CONFIG_SSDFS_DEBUG */
		err = ssdfs_process_error_state(pebc, thread_state->err);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err) {
			goto sleep_failed_flush_thread;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_FREE_SPACE_ABSENT:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("[FLUSH THREAD STATE] FREE SPACE ABSENT: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_process_free_space_absent_state(pebc, err);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_RO_STATE:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("[FLUSH THREAD STATE] READ-ONLY STATE: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_process_read_only_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (FLUSH_THREAD_SHOULD_STOP(pebc)) {
			goto next_partial_step;
		} else if (err == -EROFS) {
			goto sleep_flush_thread;
		} else if (err) {
			goto repeat;
		} else {
			ssdfs_register_mapping_table_user(pebc, &thread_state->is_maptbl_user);
			ssdfs_register_segbmap_user(pebc, &thread_state->is_segbmap_user);
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_NEED_CREATE_LOG:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] NEED CREATE LOG: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] NEED CREATE LOG: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_need_create_log_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EFAULT) {
			goto repeat;
		} else if (err == -ENOENT) {
			/* no necessity to create log */
			err = 0;
			goto sleep_flush_thread;
		} else if (err) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_CHECK_STOP_CONDITION:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] CHECK NECESSITY TO STOP: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] CHECK NECESSITY TO STOP: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_check_stop_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (err) {
			goto repeat;
		} else {
			goto sleep_flush_thread;
		}
		break;

	case SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] GET CREATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] GET CREATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_get_create_request_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -ENOENT) {
			err = 0;
			if (!is_ssdfs_requests_queue_empty(&pebc->update_rq)) {
				thread_state->state =
					SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST;
				goto next_partial_step;
			} else if (FLUSH_THREAD_SHOULD_STOP(pebc))
				goto repeat;
			else
				goto sleep_flush_thread;
		} else if (unlikely(err))
			goto repeat;
		else
			goto next_partial_step;
		break;

	case SSDFS_FLUSH_THREAD_GET_UPDATE_REQUEST:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] GET UPDATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] GET UPDATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_get_update_request_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -ENOENT) {
			err = 0;
			if (!is_create_requests_queue_empty(pebc)) {
				thread_state->state =
					SSDFS_FLUSH_THREAD_GET_CREATE_REQUEST;
				goto next_partial_step;
			} else if (FLUSH_THREAD_SHOULD_STOP(pebc))
				goto repeat;
			else
				goto sleep_flush_thread;
		} else if (unlikely(err))
			goto repeat;
		else
			goto next_partial_step;
		break;

	case SSDFS_FLUSH_THREAD_PROCESS_CREATE_REQUEST:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] PROCESS CREATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
		SSDFS_ERR("req->private.class %#x, req->private.cmd %#x\n",
			  thread_state->req->private.class,
			  thread_state->req->private.cmd);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] PROCESS CREATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
		SSDFS_DBG("req->private.class %#x, req->private.cmd %#x\n",
			  thread_state->req->private.class,
			  thread_state->req->private.cmd);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_execute_create_request_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (unlikely(err))
			goto repeat;
		else
			goto next_partial_step;
		break;

	case SSDFS_FLUSH_THREAD_WAIT_NEXT_CREATE:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] WAIT NEXT CREATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] WAIT NEXT CREATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_wait_next_create_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, "
			  "unfinished_reqs %d, err %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs, err);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (err == -EBUSY) {
			err = 0;
			goto sleep_cur_seg_flush_thread;
		} else if (unlikely(err)) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_RESTART_CREATE_PROCESSING:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] RESTART CREATE PROCESSING: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] RESTART CREATE PROCESSING: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_restart_create_processing(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (err == -EBUSY) {
			err = 0;
			goto sleep_cur_seg_flush_thread;
		} else if (unlikely(err)) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_PROCESS_UPDATE_REQUEST:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] PROCESS UPDATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
		SSDFS_ERR("req->private.class %#x, req->private.cmd %#x\n",
			  thread_state->req->private.class,
			  thread_state->req->private.cmd);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] PROCESS UPDATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
		SSDFS_DBG("req->private.class %#x, req->private.cmd %#x\n",
			  thread_state->req->private.class,
			  thread_state->req->private.cmd);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_execute_update_request_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (err == -EBUSY) {
			err = 0;
			goto sleep_waiting_pending_updates;
		} else if (unlikely(err)) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_WAIT_NEXT_UPDATE:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] WAIT NEXT UPDATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] WAIT NEXT UPDATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_wait_next_update_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (err == -EBUSY) {
			err = 0;
			goto sleep_waiting_pending_updates;
		} else if (unlikely(err)) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_RESTART_UPDATE_PROCESSING:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] RESTART UPDATE PROCESSING: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] RESTART UPDATE PROCESSING: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_restart_update_processing(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (err == -EBUSY) {
			err = 0;
			goto sleep_waiting_pending_updates;
		} else if (unlikely(err)) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_WAIT_NEXT_INVALIDATE:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] WAIT NEXT INVALIDATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] WAIT NEXT INVALIDATE REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_wait_next_invalidate_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (err == -EBUSY) {
			err = 0;
			goto sleep_waiting_pending_invalidations;
		} else if (unlikely(err)) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_RESTART_INVALIDATE_PROCESSING:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] RESTART INVALIDATE PROCESSING: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] RESTART INVALIDATE PROCESSING: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_restart_invalidate_processing(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (err == -EBUSY) {
			err = 0;
			goto sleep_waiting_pending_invalidations;
		} else if (unlikely(err)) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_PROCESS_EXTENT_INVALIDATE:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] PROCESS EXTENT INVALIDATE: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] PROCESS EXTENT INVALIDATE: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_extent_invalidate_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err == -EAGAIN) {
			err = 0;
			goto next_partial_step;
		} else if (err) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_START_MIGRATION_NOW:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] START MIGRATION REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] START MIGRATION REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_start_migration_now_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_COMMIT_LOG:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] COMMIT LOG: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] COMMIT LOG: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_commit_log_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_CHECK_MIGRATION_NEED:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] CHECK MIGRATION NEED REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] CHECK MIGRATION NEED REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_check_migration_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_PROCESS_SYNCFS:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] PROCESS SYNCFS REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] PROCESS SYNCFS REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_syncfs_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_PROCESS_FSYNC:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] PROCESS FSYNC REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] PROCESS FSYNC REQUEST: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		err = ssdfs_process_fsync_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err) {
			goto repeat;
		} else {
			goto next_partial_step;
		}
		break;

	case SSDFS_FLUSH_THREAD_DELEGATE_CREATE_ROLE:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("[FLUSH THREAD STATE] DELEGATE CREATE ROLE: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_process_delegate_create_role_state(pebc);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("seg %llu, peb_index %u, unfinished_reqs %d\n",
			  pebc->parent_si->seg_id, pebc->peb_index,
			  thread_state->unfinished_reqs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err)
			goto repeat;
		else
			goto sleep_flush_thread;
		break;

	case SSDFS_FLUSH_THREAD_MUST_STOP_NOW:
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("[FLUSH THREAD STATE] STOP THREAD NOW: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#else
		SSDFS_DBG("[FLUSH THREAD STATE] STOP THREAD NOW: "
			  "seg_id %llu, peb_index %u\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		if (is_ssdfs_segment_blk_bmap_dirty(&pebc->parent_si->blk_bmap,
						    pebc->peb_index) &&
		    !ssdfs_can_discard_dirty_metadata(pebc->parent_si->fsi)) {
			SSDFS_WARN("block bitmap is dirty: "
				   "seg_id %llu, peb_index %u, "
				   "have_flush_requests %#x\n",
				   pebc->parent_si->seg_id,
				   pebc->peb_index,
				   have_flush_requests(pebc));

#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}

		if (FLUSH_THREAD_SHOULD_STOP(pebc)) {
			ssdfs_peb_thread_finish(pebc, type, thread_state->err);
			return;
		} else {
			thread_state->state = SSDFS_FLUSH_THREAD_MUST_STOP_NOW;
			goto sleep_failed_flush_thread;
		}
		break;

	default:
		BUG();
	};

/*
 * Every thread should be added into one wait queue only.
 * Segment object should have several queues:
 * (1) read threads waiting queue;
 * (2) flush threads waiting queue;
 * (3) GC threads waiting queue.
 * The wakeup operation should be the operation under group
 * of threads of the same type. Thread function should check
 * several condition in the case of wakeup.
 */

sleep_flush_thread:
	pebi = ssdfs_get_current_peb_locked(pebc);
	if (IS_ERR_OR_NULL(pebi)) {
		err = pebi == NULL ? -ERANGE : PTR_ERR(pebi);
		SSDFS_ERR("fail to get PEB object: "
			  "seg %llu, peb_index %u, err %d\n",
			  pebc->parent_si->seg_id,
			  pebc->peb_index, err);
		thread_state->state = SSDFS_FLUSH_THREAD_ERROR;
		thread_state->err = err;
		goto repeat;
	}

	ssdfs_peb_current_log_lock(pebi);
	has_dirty_folios = ssdfs_peb_has_dirty_folios(pebi);
	has_flush_requests = have_flush_requests(pebc);
#ifdef CONFIG_SSDFS_DEBUG
	if (is_ssdfs_peb_containing_user_data(pebc)) {
		if (has_dirty_folios) {
			spin_lock(&fsi->volume_state_lock);
			reserved_new_user_data_pages =
				fsi->reserved_new_user_data_pages;
			updated_user_data_pages =
				fsi->updated_user_data_pages;
			flushing_user_data_requests =
				atomic64_read(&fsi->flushing_user_data_requests);
			spin_unlock(&fsi->volume_state_lock);

			SSDFS_DBG("seg %llu, peb %llu, peb_type %#x, "
				  "global_fs_state %#x, "
				  "reserved_new_user_data_pages %llu, "
				  "updated_user_data_pages %llu, "
				  "flushing_user_data_requests %llu\n",
				  pebi->pebc->parent_si->seg_id,
				  pebi->peb_id, pebi->pebc->peb_type,
				  atomic_read(&fsi->global_fs_state),
				  reserved_new_user_data_pages,
				  updated_user_data_pages,
				  flushing_user_data_requests);
		}
	}
#endif /* CONFIG_SSDFS_DEBUG */
	ssdfs_peb_current_log_unlock(pebi);
	ssdfs_unlock_current_peb(pebc);

	if (!has_dirty_folios && !has_flush_requests) {
		if (thread_state->is_maptbl_user) {
			ssdfs_unregister_mapping_table_user(pebc,
							    &thread_state->is_maptbl_user);
		}

		if (thread_state->is_segbmap_user) {
			ssdfs_unregister_segbmap_user(pebc,
						      &thread_state->is_segbmap_user);
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("START SLEEP: seg %llu, peb_index %u\n",
		  pebc->parent_si->seg_id, pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up_all(wait_queue);
	ssdfs_peb_thread_prepare_sleep(pebc, type,
					SSDFS_PEB_THREAD_SLEEPING, NULL);
	goto try_to_sleep;

sleep_cur_seg_flush_thread:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("SLEEP CURRENT SEGMENT: wait next create: "
		  "seg %llu, peb_index %u\n",
		  pebc->parent_si->seg_id, pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up_all(wait_queue);
	ssdfs_peb_thread_prepare_sleep(pebc, type,
					SSDFS_PEB_THREAD_SLEEP_CUR_SEG,
					&fsi->pending_wq);
	goto try_to_sleep;

sleep_waiting_pending_updates:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("SLEEP: wait pending updates: "
		  "seg %llu, peb_index %u\n",
		  pebc->parent_si->seg_id, pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up_all(wait_queue);
	ssdfs_peb_thread_prepare_sleep(pebc, type,
					SSDFS_PEB_THREAD_SLEEP_UPDATES,
					&fsi->pending_wq);
	goto try_to_sleep;

sleep_waiting_pending_invalidations:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("SLEEP: wait pending invalidations: "
		  "seg %llu, peb_index %u\n",
		  pebc->parent_si->seg_id, pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up_all(wait_queue);
	ssdfs_peb_thread_prepare_sleep(pebc, type,
					SSDFS_PEB_THREAD_SLEEP_INVALIDATIONS,
					&fsi->pending_wq);
	goto try_to_sleep;

sleep_failed_flush_thread:
	if (thread_state->is_maptbl_user) {
		ssdfs_unregister_mapping_table_user(pebc,
						&thread_state->is_maptbl_user);
	}
	wake_up_all(wait_queue);

	/*
	 * Failed thread stays here till the stop request.
	 * It only fails the requests that have been added after
	 * the failure.
	 */
	ssdfs_peb_thread_prepare_sleep(pebc, type,
					SSDFS_PEB_THREAD_FAILED, NULL);

/*
 * The thread checks the wake up condition of the sleep state.
 * If the condition is true, then the thread continues the execution.
 * Otherwise, the step of the thread's logic ends here. The thread
 * will be woken up by wait queue or by timeout and the condition
 * will be checked again.
 */
try_to_sleep:
	switch (thread->sleep_state) {
	case SSDFS_PEB_THREAD_SLEEPING:
		can_continue = FLUSH_THREAD_WAKE_CONDITION(pebc);
		timeout = SSDFS_DEFAULT_TIMEOUT;
		break;

	case SSDFS_PEB_THREAD_SLEEP_MOUNT:
		can_continue = completion_done(&fsi->mount_end) ||
				FLUSH_THREAD_SHOULD_STOP(pebc);
		timeout = FLUSH_THREAD_MOUNT_WAIT_TIMEOUT;
		break;

	case SSDFS_PEB_THREAD_SLEEP_CUR_SEG:
		can_continue = FLUSH_THREAD_CUR_SEG_WAKE_CONDITION(pebc);
		timeout = HZ;
		break;

	case SSDFS_PEB_THREAD_SLEEP_UPDATES:
		can_continue = FLUSH_THREAD_UPDATE_WAKE_CONDITION(pebc);
		timeout = HZ;
		break;

	case SSDFS_PEB_THREAD_SLEEP_INVALIDATIONS:
		can_continue = FLUSH_THREAD_INVALIDATE_WAKE_CONDITION(pebc);
		timeout = HZ;
		break;

	case SSDFS_PEB_THREAD_FAILED:
		ssdfs_failed_flush_thread_reject_requests(pebc);
		can_continue = FLUSH_THREAD_SHOULD_STOP(pebc);
		timeout = 0;
		break;

	default:
		SSDFS_WARN("unexpected sleep state %#x: "
			   "seg %llu, peb_index %u\n",
			   thread->sleep_state,
			   pebc->parent_si->seg_id, pebc->peb_index);
		can_continue = true;
		timeout = 0;
		break;
	}

	if (can_continue) {
		ssdfs_peb_thread_awake(pebc, type);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("WAKE UP: seg %llu, peb_index %u\n",
			  pebc->parent_si->seg_id, pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

		goto repeat;
	}

	if (timeout)
		ssdfs_peb_thread_schedule_timeout(pebc, type, timeout);
}
