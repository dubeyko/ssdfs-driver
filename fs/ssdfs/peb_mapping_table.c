/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/peb_mapping_table.c - PEB mapping table implementation.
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

#include <linux/kernel.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/folio_batch.h>
#include <linux/delay.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"
#include "segment_bitmap.h"
#include "folio_array.h"
#include "peb.h"
#include "offset_translation_table.h"
#include "peb_container.h"
#include "segment.h"
#include "btree_search.h"
#include "btree_node.h"
#include "btree.h"
#include "extents_tree.h"
#include "extents_queue.h"
#include "shared_extents_tree.h"
#include "snapshots_tree.h"
#include "peb_mapping_table.h"

#include <trace/events/ssdfs.h>

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_map_tbl_folio_leaks;
atomic64_t ssdfs_map_tbl_memory_leaks;
atomic64_t ssdfs_map_tbl_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_map_tbl_cache_leaks_increment(void *kaddr)
 * void ssdfs_map_tbl_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_map_tbl_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_map_tbl_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_map_tbl_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_map_tbl_kfree(void *kaddr)
 * struct folio *ssdfs_map_tbl_alloc_folio(gfp_t gfp_mask,
 *                                         unsigned int order)
 * struct folio *ssdfs_map_tbl_add_batch_folio(struct folio_batch *batch,
 *                                             unsigned int order)
 * void ssdfs_map_tbl_free_folio(struct folio *folio)
 * void ssdfs_map_tbl_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(map_tbl)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(map_tbl)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_map_tbl_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_map_tbl_folio_leaks, 0);
	atomic64_set(&ssdfs_map_tbl_memory_leaks, 0);
	atomic64_set(&ssdfs_map_tbl_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_map_tbl_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_map_tbl_folio_leaks) != 0) {
		SSDFS_ERR("MAPPING TABLE: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_map_tbl_folio_leaks));
	}

	if (atomic64_read(&ssdfs_map_tbl_memory_leaks) != 0) {
		SSDFS_ERR("MAPPING TABLE: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_map_tbl_memory_leaks));
	}

	if (atomic64_read(&ssdfs_map_tbl_cache_leaks) != 0) {
		SSDFS_ERR("MAPPING TABLE: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_map_tbl_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

/*
 * is_unmount_finishing_flushing() - can mapping table be modified
 * @fsi: shared file system info
 */
static inline
bool is_unmount_finishing_flushing(struct ssdfs_fs_info *fsi)
{
	switch (atomic_read(&fsi->global_fs_state)) {
	case SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH:
	case SSDFS_UNMOUNT_COMMIT_SUPERBLOCK:
	case SSDFS_UNMOUNT_DESTROY_METADATA:
		return true;

	default:
		/* continue logic */
		break;
	}

	return false;
}

/*
 * ssdfs_get_not_guaranted_migration() - calculate NOT guaranted migration
 * @fdesc: fragment descriptor
 */
static inline
u32 ssdfs_get_not_guaranted_migration(struct ssdfs_maptbl_fragment_desc *fdesc)
{
	u32 expected2migrate = 0;
	u32 migration_NOT_guaranted = 0;

	expected2migrate = fdesc->mapped_lebs - fdesc->migrating_lebs;

	if (expected2migrate > fdesc->reserved_pebs)
		migration_NOT_guaranted = expected2migrate - fdesc->reserved_pebs;
	else
		migration_NOT_guaranted = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("lebs_count %u, mapped_lebs %u, "
		  "migrating_lebs %u, reserved_pebs %u, "
		  "pre_erase_pebs %u, expected2migrate %u, "
		  "migration_NOT_guaranted %u\n",
		  fdesc->lebs_count, fdesc->mapped_lebs,
		  fdesc->migrating_lebs, fdesc->reserved_pebs,
		  fdesc->pre_erase_pebs, expected2migrate,
		  migration_NOT_guaranted);
#endif /* CONFIG_SSDFS_DEBUG */

	return migration_NOT_guaranted;
}

/*
 * ssdfs_unused_lebs_in_fragment() - calculate unused LEBs in fragment
 * @fdesc: fragment descriptor
 */
static inline
u32 ssdfs_unused_lebs_in_fragment(struct ssdfs_maptbl_fragment_desc *fdesc)
{
	u32 migration_NOT_guaranted;
	u32 unused_lebs;

	unused_lebs = fdesc->lebs_count;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(unused_lebs < (fdesc->mapped_lebs + fdesc->migrating_lebs));
#endif /* CONFIG_SSDFS_DEBUG */

	unused_lebs -= fdesc->mapped_lebs + fdesc->migrating_lebs;

	if (unused_lebs >= fdesc->reserved_pebs)
		unused_lebs -= fdesc->reserved_pebs;
	else
		unused_lebs = 0;

	migration_NOT_guaranted = ssdfs_get_not_guaranted_migration(fdesc);

	if (unused_lebs >= migration_NOT_guaranted)
		unused_lebs -= migration_NOT_guaranted;
	else
		unused_lebs = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("lebs_count %u, mapped_lebs %u, "
		  "migrating_lebs %u, reserved_pebs %u, "
		  "pre_erase_pebs %u, migration_NOT_guaranted %u, "
		  "unused_lebs %u\n",
		  fdesc->lebs_count, fdesc->mapped_lebs,
		  fdesc->migrating_lebs, fdesc->reserved_pebs,
		  fdesc->pre_erase_pebs, migration_NOT_guaranted,
		  unused_lebs);
#endif /* CONFIG_SSDFS_DEBUG */

	return unused_lebs;
}

static inline
u32 ssdfs_lebs_reservation_threshold(struct ssdfs_maptbl_fragment_desc *fdesc)
{
	u32 migration_NOT_guaranted;
	u32 threshold;

	migration_NOT_guaranted = ssdfs_get_not_guaranted_migration(fdesc);
	threshold = migration_NOT_guaranted / 10;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("lebs_count %u, mapped_lebs %u, "
		  "migrating_lebs %u, reserved_pebs %u, "
		  "pre_erase_pebs %u, migration_NOT_guaranted %u, "
		  "threshold %u\n",
		  fdesc->lebs_count, fdesc->mapped_lebs,
		  fdesc->migrating_lebs, fdesc->reserved_pebs,
		  fdesc->pre_erase_pebs, migration_NOT_guaranted,
		  threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	return threshold;
}

int ssdfs_maptbl_define_fragment_info(struct ssdfs_fs_info *fsi,
				      u64 leb_id,
				      u16 *pebs_per_fragment,
				      u16 *pebs_per_stripe,
				      u16 *stripes_per_fragment)
{
	struct ssdfs_peb_mapping_table *tbl;
	u32 fragments_count;
	u64 lebs_count;
	u16 pebs_per_fragment_default;
	u16 pebs_per_stripe_default;
	u16 stripes_per_fragment_default;
	u64 fragment_index;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !fsi->maptbl);

	SSDFS_DBG("leb_id %llu\n", leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	tbl = fsi->maptbl;

	*pebs_per_fragment = U16_MAX;
	*pebs_per_stripe = U16_MAX;
	*stripes_per_fragment = U16_MAX;

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	down_read(&tbl->tbl_lock);
	fragments_count = tbl->fragments_count;
	lebs_count = tbl->lebs_count;
	pebs_per_fragment_default = tbl->pebs_per_fragment;
	pebs_per_stripe_default = tbl->pebs_per_stripe;
	stripes_per_fragment_default = tbl->stripes_per_fragment;
	up_read(&tbl->tbl_lock);

	if (leb_id >= lebs_count) {
		SSDFS_ERR("invalid request: "
			  "leb_id %llu, lebs_count %llu\n",
			  leb_id, lebs_count);
		return -EINVAL;
	}

	fragment_index = div_u64(leb_id, (u32)pebs_per_fragment_default);

	if ((fragment_index + 1) < fragments_count) {
		*pebs_per_fragment = pebs_per_fragment_default;
		*pebs_per_stripe = pebs_per_stripe_default;
		*stripes_per_fragment = stripes_per_fragment_default;
	} else {
		u64 rest_pebs;

		rest_pebs = (u64)fragment_index * pebs_per_fragment_default;
		rest_pebs = lebs_count - rest_pebs;

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(rest_pebs >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

		*pebs_per_fragment = (u16)rest_pebs;
		*stripes_per_fragment = stripes_per_fragment_default;

		*pebs_per_stripe = *pebs_per_fragment / *stripes_per_fragment;
		if (*pebs_per_fragment % *stripes_per_fragment)
			*pebs_per_stripe += 1;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("leb_id %llu, pebs_per_fragment %u, "
		  "pebs_per_stripe %u, stripes_per_fragment %u\n",
		  leb_id, *pebs_per_fragment,
		  *pebs_per_stripe, *stripes_per_fragment);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_check_maptbl_sb_header() - check mapping table's sb_header
 * @fsi: file system info object
 *
 * This method checks mapping table description in volume header.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO     - maptbl_sb_header is corrupted.
 * %-EROFS   - mapping table has corrupted state.
 */
static
int ssdfs_check_maptbl_sb_header(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_peb_mapping_table *ptr;
	u64 calculated;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !fsi->maptbl);

	SSDFS_DBG("fsi %p, maptbl %p\n", fsi, fsi->maptbl);
#endif /* CONFIG_SSDFS_DEBUG */

	ptr = fsi->maptbl;

	if (atomic_read(&ptr->flags) & ~SSDFS_MAPTBL_FLAGS_MASK) {
		SSDFS_CRIT("maptbl header corrupted: "
			   "unknown flags %#x\n",
			   atomic_read(&ptr->flags));
		return -EIO;
	}

	if (atomic_read(&ptr->flags) & SSDFS_MAPTBL_ERROR) {
		SSDFS_NOTICE("mapping table has corrupted state: "
			     "Please, run fsck utility\n");
		return -EROFS;
	}

	calculated = (u64)ptr->fragments_per_seg * ptr->fragment_bytes;
	if (calculated > fsi->segsize) {
		SSDFS_CRIT("mapping table has corrupted state: "
			   "fragments_per_seg %u, fragment_bytes %u, "
			   "segsize %u\n",
			   ptr->fragments_per_seg,
			   ptr->fragment_bytes,
			   fsi->segsize);
		return -EIO;
	}

	calculated = (u64)ptr->fragments_per_peb * ptr->fragment_bytes;
	if (calculated > fsi->erasesize) {
		SSDFS_CRIT("mapping table has corrupted state: "
			   "fragments_per_peb %u, fragment_bytes %u, "
			   "erasesize %u\n",
			   ptr->fragments_per_peb,
			   ptr->fragment_bytes,
			   fsi->erasesize);
		return -EIO;
	}

	calculated = (u64)ptr->fragments_per_peb * fsi->pebs_per_seg;
	if (calculated != ptr->fragments_per_seg) {
		SSDFS_CRIT("mapping table has corrupted state: "
			   "fragments_per_peb %u, fragments_per_seg %u, "
			   "pebs_per_seg %u\n",
			   ptr->fragments_per_peb,
			   ptr->fragments_per_seg,
			   fsi->pebs_per_seg);
		return -EIO;
	}

	calculated = fsi->nsegs * fsi->pebs_per_seg;
	if (ptr->lebs_count != calculated || ptr->pebs_count != calculated) {
		SSDFS_CRIT("mapping table has corrupted state: "
			   "lebs_count %llu, pebs_count %llu, "
			   "nsegs %llu, pebs_per_seg %u\n",
			   ptr->lebs_count, ptr->pebs_count,
			   fsi->nsegs, fsi->pebs_per_seg);
		return -EIO;
	}

	calculated = (u64)ptr->fragments_count * ptr->lebs_per_fragment;
	if (ptr->lebs_count > calculated ||
	    calculated > (ptr->lebs_count + (2 * ptr->lebs_per_fragment))) {
		SSDFS_CRIT("mapping table has corrupted state: "
			   "lebs_count %llu, pebs_count %llu, nsegs %llu, "
			   "lebs_per_fragment %u, fragments_count %u, "
			   "lebs_per_fragment %u, calculated %llu\n",
			   ptr->lebs_count, ptr->pebs_count,
			   fsi->nsegs,
			   ptr->lebs_per_fragment,
			   ptr->fragments_count,
			   ptr->lebs_per_fragment,
			   calculated);
		return -EIO;
	}

	calculated = (u64)ptr->fragments_count * ptr->pebs_per_fragment;
	if (ptr->pebs_count > calculated ||
	    calculated > (ptr->pebs_count + (2 * ptr->pebs_per_fragment))) {
		SSDFS_CRIT("mapping table has corrupted state: "
			   "pebs_per_fragment %u, fragments_count %u, "
			   "pebs_per_fragment %u\n",
			   ptr->pebs_per_fragment,
			   ptr->fragments_count,
			   ptr->pebs_per_fragment);
		return -EIO;
	}

	calculated = (u64)ptr->pebs_per_stripe * ptr->stripes_per_fragment;
	if (ptr->pebs_per_fragment != calculated) {
		u64 pebs_per_fragment;
		u32 pebs_per_stripe;

		if (ptr->pebs_per_fragment % ptr->stripes_per_fragment) {
			pebs_per_stripe = ptr->pebs_per_fragment /
						ptr->stripes_per_fragment;
			pebs_per_stripe++;

			pebs_per_fragment = pebs_per_stripe *
						ptr->stripes_per_fragment;
		} else
			pebs_per_fragment = calculated;

		if (pebs_per_fragment != calculated) {
			SSDFS_CRIT("mapping table has corrupted state: "
				   "pebs_per_stripe %u, stripes_per_fragment %u, "
				   "pebs_per_fragment %u\n",
				   ptr->pebs_per_stripe,
				   ptr->stripes_per_fragment,
				   ptr->pebs_per_fragment);
			return -EIO;
		}
	}

	return 0;
}

/*
 * ssdfs_maptbl_create_fragment() - initial fragment preparation.
 * @fsi: file system info object
 * @index: fragment index
 */
static
int ssdfs_maptbl_create_fragment(struct ssdfs_fs_info *fsi, u32 index)
{
	struct ssdfs_maptbl_fragment_desc *ptr;
	void *result;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !fsi->maptbl);
	BUG_ON(index >= fsi->maptbl->fragments_count);

	SSDFS_DBG("fsi %p, index %u\n", fsi, index);
#endif /* CONFIG_SSDFS_DEBUG */

	ptr = ssdfs_map_tbl_kzalloc(sizeof(struct ssdfs_maptbl_fragment_desc),
				    GFP_KERNEL);
	if (!ptr) {
		SSDFS_ERR("fail to allocate fragment descriptor: "
			  "index %u\n", index);
		return -ENOMEM;
	}

	init_rwsem(&ptr->lock);
	ptr->fragment_id = index;
	ptr->fragment_folios = fsi->maptbl->fragment_folios;
	ptr->start_leb = U64_MAX;
	ptr->lebs_count = U32_MAX;
	ptr->lebs_per_page = U16_MAX;
	ptr->lebtbl_pages = U16_MAX;
	ptr->pebs_per_page = U16_MAX;
	ptr->stripe_pages = U16_MAX;
	ptr->mapped_lebs = 0;
	ptr->migrating_lebs = 0;
	ptr->reserved_pebs = 0;
	ptr->pre_erase_pebs = 0;
	ptr->recovering_pebs = 0;

	err = ssdfs_create_folio_array(&ptr->array,
					get_order(PAGE_SIZE),
					ptr->fragment_folios);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create folio array: "
			  "capacity %u, err %d\n",
			  ptr->fragment_folios, err);
		ssdfs_map_tbl_kfree(ptr);
		return err;
	}

	init_completion(&ptr->init_end);

	ptr->flush_pair1 = NULL;
	ptr->flush_pair2 = NULL;
	ptr->flush_req_count = 0;

	ptr->flush_seq_size = min_t(u32, ptr->fragment_folios,
				    SSDFS_EXTENT_LEN_MAX);
	ptr->flush_pair1 = ssdfs_map_tbl_kcalloc(ptr->flush_seq_size,
					sizeof(struct ssdfs_maptbl_flush_pair),
					GFP_KERNEL);
	if (!ptr->flush_pair1) {
		ssdfs_destroy_folio_array(&ptr->array);
		ssdfs_map_tbl_kfree(ptr);
		SSDFS_ERR("fail to allocate flush requests array: "
			  "array_size %u\n",
			  ptr->flush_seq_size);
		return -ENODATA;
	}

	ptr->flush_pair2 = ssdfs_map_tbl_kcalloc(ptr->flush_seq_size,
					sizeof(struct ssdfs_maptbl_flush_pair),
					GFP_KERNEL);
	if (!ptr->flush_pair2) {
		ssdfs_destroy_folio_array(&ptr->array);
		ssdfs_map_tbl_kfree(ptr->flush_pair1);
		ptr->flush_pair1 = NULL;
		ssdfs_map_tbl_kfree(ptr);
		SSDFS_ERR("fail to allocate flush requests array: "
			  "array_size %u\n",
			  ptr->flush_seq_size);
		return -ENODATA;
	}

	atomic_set(&ptr->erase_op_state, SSDFS_MAPTBL_NO_ERASE);
	atomic_set(&ptr->expected_erases, 0);
	atomic_set(&ptr->state, SSDFS_MAPTBL_FRAG_CREATED);

	result = xa_store(&fsi->maptbl->desc_array, index, ptr, GFP_KERNEL);
	if (xa_is_err(result)) {
		err = xa_err(result);
		SSDFS_ERR("fail to store fragment descriptor: "
			  "index %u, err %d\n", index, err);
		ssdfs_destroy_folio_array(&ptr->array);
		ssdfs_map_tbl_kfree(ptr->flush_pair1);
		ssdfs_map_tbl_kfree(ptr->flush_pair2);
		ssdfs_map_tbl_kfree(ptr);
		return err;
	}

	return 0;
}

/*
 * CHECK_META_EXTENT_TYPE() - check type of metadata area's extent
 */
static
int CHECK_META_EXTENT_TYPE(struct ssdfs_meta_area_extent *extent)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!extent);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (le16_to_cpu(extent->type)) {
	case SSDFS_EMPTY_EXTENT_TYPE:
		return -ENODATA;

	case SSDFS_SEG_EXTENT_TYPE:
		return 0;
	}

	return -EOPNOTSUPP;
}

/*
 * ssdfs_maptbl_define_segment_counts() - define total maptbl's segments count
 * @tbl: mapping table object
 *
 * This method determines total count of segments that are allocated
 * for mapping table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO     - extents are corrupted.
 */
static
int ssdfs_maptbl_define_segment_counts(struct ssdfs_peb_mapping_table *tbl)
{
	u32 segs_count1 = 0, segs_count2 = 0;
	u32 total_rows;
	u32 i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);

	SSDFS_DBG("tbl %p\n", tbl);
#endif /* CONFIG_SSDFS_DEBUG */

	total_rows = ssdfs_meta_extents_total_rows(&tbl->extents.array,
						   SSDFS_MAPTBL_SEG_COPY_MAX);

	for (i = 0; i < total_rows; i++) {
		struct ssdfs_meta_area_extent extent;
		u32 len1 = 0, len2 = 0;

		err = ssdfs_meta_extents_get(&tbl->extents.array,
					     SSDFS_MAPTBL_SEG_COPY_MAX,
					     SSDFS_MAIN_MAPTBL_SEG,
					     i,
					     &extent);
		if (!err)
			err = CHECK_META_EXTENT_TYPE(&extent);
		if (err == -ENODATA) {
			/* do nothing */
			break;
		} else if (unlikely(err)) {
			SSDFS_WARN("invalid meta area extent: "
				   "index %u, err %d\n",
				   i, err);
			return err;
		}

		len1 = le32_to_cpu(extent.len);

		if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_HAS_COPY) {
			err = ssdfs_meta_extents_get(&tbl->extents.array,
						     SSDFS_MAPTBL_SEG_COPY_MAX,
						     SSDFS_COPY_MAPTBL_SEG,
						     i,
						     &extent);
			if (!err)
				err = CHECK_META_EXTENT_TYPE(&extent);
			if (err == -ENODATA) {
				SSDFS_ERR("empty copy meta area extent: "
					  "index %u\n", i);
				return -EIO;
			} else if (unlikely(err)) {
				SSDFS_WARN("invalid meta area extent: "
					   "index %u, err %d\n",
					   i, err);
				return err;
			}

			len2 = le32_to_cpu(extent.len);

			if (len1 != len2) {
				SSDFS_ERR("different main and copy extents: "
					  "index %u, len1 %u, len2 %u\n",
					  i, len1, len2);
				return -EIO;
			}
		}

		segs_count1 += len1;
		segs_count2 += len2;
	}

	if (segs_count1 == 0) {
		SSDFS_CRIT("empty maptbl extents\n");
		return -EIO;
	} else if (segs_count1 >= U16_MAX) {
		SSDFS_CRIT("invalid segment count %u\n",
			   segs_count1);
		return -EIO;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_HAS_COPY &&
	    segs_count1 != segs_count2) {
		SSDFS_ERR("segs_count1 %u != segs_count2 %u\n",
			  segs_count1, segs_count2);
		return -EIO;
	}

	tbl->segs_count = (u16)segs_count1;
	return 0;
}

/*
 * ssdfs_maptbl_create_segments() - create mapping table's segment objects
 * @fsi: file system info object
 * @array_type: main/backup segments chain
 * @tbl: mapping table object
 *
 * This method tries to create mapping table's segment objects.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - fail to allocate memory.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_create_segments(struct ssdfs_fs_info *fsi,
				 int array_type,
				 struct ssdfs_peb_mapping_table *tbl)
{
	u64 seg;
	int seg_type = SSDFS_MAPTBL_SEG_TYPE;
	int seg_state = SSDFS_SEG_LEAF_NODE_USING;
	u16 log_pages;
	u8 create_threads;
	struct ssdfs_segment_info *si = NULL;
	void *result;
	u32 total_rows;
	u32 i, j;
	u32 created_segs = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !tbl);
	BUG_ON(array_type >= SSDFS_MAPTBL_SEG_COPY_MAX);
	BUG_ON(!rwsem_is_locked(&fsi->volume_sem));

	SSDFS_DBG("fsi %p, array_type %#x, tbl %p, segs_count %u\n",
		  fsi, array_type, tbl, tbl->segs_count);
#endif /* CONFIG_SSDFS_DEBUG */

	log_pages = le16_to_cpu(fsi->vh->maptbl_log_pages);
	create_threads = fsi->create_threads_per_seg;

	total_rows = ssdfs_meta_extents_total_rows(&tbl->extents.array,
						   SSDFS_MAPTBL_SEG_COPY_MAX);

	for (i = 0; i < total_rows; i++) {
		struct ssdfs_meta_area_extent extent;
		u64 start_seg;
		u32 len;

		err = ssdfs_meta_extents_get(&tbl->extents.array,
					     SSDFS_MAPTBL_SEG_COPY_MAX,
					     array_type,
					     i,
					     &extent);
		if (!err)
			err = CHECK_META_EXTENT_TYPE(&extent);
		if (err == -ENODATA) {
			/* do nothing */
			break;
		} else if (unlikely(err)) {
			SSDFS_WARN("invalid meta area extent: "
				   "index %u, err %d\n",
				   i, err);
			return err;
		}

		start_seg = le64_to_cpu(extent.start_id);
		len = le32_to_cpu(extent.len);

		for (j = 0; j < len; j++) {
			if (created_segs >= tbl->segs_count) {
				SSDFS_ERR("created_segs %u >= segs_count %u\n",
					  created_segs, tbl->segs_count);
				return -ERANGE;
			}

			seg = start_seg + j;

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(xa_load(&tbl->segs[array_type],
				       created_segs) != NULL);
#endif /* CONFIG_SSDFS_DEBUG */

			si = ssdfs_segment_allocate_object(seg);
			if (IS_ERR_OR_NULL(si)) {
				err = !si ? -ENOMEM : PTR_ERR(si);
				SSDFS_ERR("fail to allocate segment object: "
					  "seg %llu, err %d\n",
					  seg, err);
				return err;
			}

			err = ssdfs_segment_create_object(fsi, seg, seg_state,
							  seg_type, log_pages,
							  create_threads,
							  si);
			if (err == -EINTR) {
				/*
				 * Ignore this error.
				 */
				ssdfs_segment_free_object(si);
				return err;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to create segment: "
					  "seg %llu, err %d\n",
					  seg, err);
				ssdfs_segment_free_object(si);
				return err;
			}

			result = xa_store(&tbl->segs[array_type],
					  created_segs, si, GFP_KERNEL);
			if (xa_is_err(result)) {
				err = xa_err(result);
				SSDFS_ERR("fail to store segment object: "
					  "seg %llu, err %d\n",
					  seg, err);
				ssdfs_segment_destroy_object(si);
				return err;
			}

			ssdfs_segment_get_object(si);
			created_segs++;
		}
	}

	if (created_segs != tbl->segs_count) {
		SSDFS_ERR("created_segs %u != tbl->segs_count %u\n",
			  created_segs, tbl->segs_count);
		return -ERANGE;
	}

	return 0;
}

/*
 * ssdfs_maptbl_destroy_segments() - destroy mapping table's segment objects
 * @tbl: mapping table object
 */
static
void ssdfs_maptbl_destroy_segments(struct ssdfs_peb_mapping_table *tbl)
{
	struct ssdfs_segment_info *si;
	int i, j;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);

	SSDFS_DBG("maptbl %p\n", tbl);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < tbl->segs_count; i++) {
		for (j = 0; j < SSDFS_MAPTBL_SEG_COPY_MAX; j++) {
			si = xa_load(&tbl->segs[j], i);

			if (!si)
				continue;

			ssdfs_segment_put_object(si);
			err = ssdfs_segment_destroy_object(si);
			if (unlikely(err == -EBUSY))
				BUG();
			else if (unlikely(err)) {
				SSDFS_WARN("issue during segment destroy: "
					   "err %d\n",
					   err);
			}
		}
	}

	for (i = 0; i < SSDFS_MAPTBL_SEG_COPY_MAX; i++)
		xa_destroy(&tbl->segs[i]);
}

/*
 * ssdfs_maptbl_destroy_fragment() - destroy mapping table's fragment
 * @fsi: file system info object
 * @index: fragment index
 */
inline
void ssdfs_maptbl_destroy_fragment(struct ssdfs_fs_info *fsi, u32 index)
{
	struct ssdfs_maptbl_fragment_desc *ptr;
	int state;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !fsi->maptbl);
	BUG_ON(index >= fsi->maptbl->fragments_count);

	SSDFS_DBG("fsi %p, index %u\n", fsi, index);
#endif /* CONFIG_SSDFS_DEBUG */

	ptr = xa_erase(&fsi->maptbl->desc_array, index);
	if (!ptr) {
		SSDFS_DBG("fragment %u is absent\n", index);
		return;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(rwsem_is_locked(&ptr->lock));
#endif /* CONFIG_SSDFS_DEBUG */

	state = atomic_read(&ptr->state);

	if (state == SSDFS_MAPTBL_FRAG_DIRTY &&
	    ssdfs_can_discard_dirty_metadata(fsi)) {
		/* dirty state will be never flushed */
		ssdfs_folio_array_clear_all_dirty_folios(&ptr->array);
	} else if (state == SSDFS_MAPTBL_FRAG_DIRTY)
		SSDFS_WARN("fragment %u is dirty\n", index);
	else if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		SSDFS_DBG("fragment %u init was failed\n", index);
		ssdfs_map_tbl_kfree(ptr);
		return;
	} else if (state >= SSDFS_MAPTBL_FRAG_STATE_MAX)
		BUG();

	if (ptr->flush_pair1) {
		ssdfs_map_tbl_kfree(ptr->flush_pair1);
		ptr->flush_pair1 = NULL;
	}

	if (ptr->flush_pair2) {
		ssdfs_map_tbl_kfree(ptr->flush_pair2);
		ptr->flush_pair2 = NULL;
	}

	ssdfs_destroy_folio_array(&ptr->array);
	complete_all(&ptr->init_end);
	ssdfs_map_tbl_kfree(ptr);
}

/*
 * ssdfs_maptbl_destroy_fragments() - destroy all mapping table's fragments
 * @fsi: file system info object
 *
 * This method destroys every fragment descriptor that has been stored
 * into the @desc_array xarray and destroys the xarray itself.
 */
static
void ssdfs_maptbl_destroy_fragments(struct ssdfs_fs_info *fsi)
{
	u32 i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !fsi->maptbl);

	SSDFS_DBG("fsi %p\n", fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < fsi->maptbl->fragments_count; i++)
		ssdfs_maptbl_destroy_fragment(fsi, i);

	xa_destroy(&fsi->maptbl->desc_array);
}

/*
 * ssdfs_maptbl_segment_init() - initiate mapping table's segment init
 * @tbl: mapping table object
 * @si: segment object
 * @seg_index: index of segment in the sequence
 */
static
int ssdfs_maptbl_segment_init(struct ssdfs_peb_mapping_table *tbl,
			      struct ssdfs_segment_info *si,
			      int seg_index)
{
	u32 page_size;
	u64 logical_offset;
	u64 logical_blk;
	u32 blks_count;
	u32 fragment_bytes = tbl->fragment_bytes;
	u64 bytes_per_peb = (u64)tbl->fragments_per_peb * fragment_bytes;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!si);

	SSDFS_DBG("si %p, seg %llu, seg_index %d\n",
		  si, si->seg_id, seg_index);
#endif /* CONFIG_SSDFS_DEBUG */

	page_size = si->fsi->pagesize;

	for (i = 0; i < si->pebs_count; i++) {
		struct ssdfs_peb_container *pebc = SEG2PEBC(si, i);
		struct ssdfs_segment_request *req;

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!pebc);
#endif /* CONFIG_SSDFS_DEBUG */

		if (!pebc)
			continue;

		if (is_peb_container_empty(pebc)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("PEB container empty: "
				  "seg %llu, peb_index %d\n",
				  si->seg_id, i);
#endif /* CONFIG_SSDFS_DEBUG */
			continue;
		}

		req = ssdfs_request_alloc();
		if (IS_ERR_OR_NULL(req)) {
			err = (req == NULL ? -ENOMEM : PTR_ERR(req));
			req = NULL;
			SSDFS_ERR("fail to allocate segment request: err %d\n",
				  err);
			return err;
		}

		ssdfs_request_init(req, page_size);
		ssdfs_get_request(req);

		/* every PEB keeps fragments_per_peb fragments */
		logical_offset = (u64)si->pebs_count * seg_index;
		logical_offset += i;
		logical_offset *= bytes_per_peb;

		ssdfs_request_prepare_logical_extent(SSDFS_MAPTBL_INO,
						     logical_offset,
						     fragment_bytes,
						     0, 0, req);
		ssdfs_request_define_segment(si->seg_id, req);

		logical_blk = (u64)i * bytes_per_peb;
		logical_blk = div64_u64(logical_blk, page_size);

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(logical_blk >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

		blks_count = (fragment_bytes + page_size - 1) / page_size;

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(blks_count >= U16_MAX);

		SSDFS_DBG("seg %llu, peb_index %d, "
			  "logical_blk %llu, blks_count %u, "
			  "fragment_bytes %u, page_size %u, "
			  "logical_offset %llu\n",
			  si->seg_id, i,
			  logical_blk, blks_count,
			  fragment_bytes, page_size,
			  logical_offset);
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_request_define_volume_extent((u16)logical_blk,
						   (u16) blks_count,
						   req);

		ssdfs_request_prepare_internal_data(SSDFS_PEB_READ_REQ,
						SSDFS_READ_INIT_MAPTBL,
						SSDFS_REQ_ASYNC,
						ssdfs_current_cno(si->fsi->sb),
						req);
		ssdfs_peb_read_request_cno(pebc);
		ssdfs_requests_queue_add_tail(&pebc->read_rq, req);
	}

	wake_up_all(&si->wait_queue[SSDFS_PEB_READ_THREAD]);

	return 0;
}

/*
 * ssdfs_maptbl_init() - initiate mapping table's initialization procedure
 * @tbl: mapping table object
 */
static
int ssdfs_maptbl_init(struct ssdfs_peb_mapping_table *tbl)
{
	struct ssdfs_segment_info *si;
	int i, j;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);

	SSDFS_DBG("maptbl %p\n", tbl);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < tbl->segs_count; i++) {
		for (j = 0; j < SSDFS_MAPTBL_SEG_COPY_MAX; j++) {
			si = xa_load(&tbl->segs[j], i);

			if (!si)
				continue;

			err = ssdfs_maptbl_segment_init(tbl, si, i);
			if (unlikely(err)) {
				SSDFS_ERR("fail to init segment: "
					  "seg %llu, err %d\n",
					  si->seg_id, err);
				return err;
			}
		}
	}

	return 0;
}

/*
 * ssdfs_maptbl_create() - create mapping table object
 * @fsi: file system info object
 */
int ssdfs_maptbl_create(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_peb_mapping_table *ptr;
	size_t maptbl_obj_size = sizeof(struct ssdfs_peb_mapping_table);
	void *kaddr;
	size_t bmap_bytes;
	int array_type;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("fsi %p, segs_count %llu\n", fsi, fsi->nsegs);
#else
	SSDFS_DBG("fsi %p, segs_count %llu\n", fsi, fsi->nsegs);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	kaddr = ssdfs_map_tbl_kzalloc(maptbl_obj_size, GFP_KERNEL);
	if (!kaddr) {
		SSDFS_ERR("fail to allocate mapping table object\n");
		return -ENOMEM;
	}

	fsi->maptbl = ptr = (struct ssdfs_peb_mapping_table *)kaddr;

	ptr->fsi = fsi;

#ifdef CONFIG_SSDFS_DEBUG
	atomic64_set(&ptr->dirty_fragments, 0);
#endif /* CONFIG_SSDFS_DEBUG */

	init_rwsem(&ptr->tbl_lock);
	init_completion(&ptr->flush_end);

	for (i = 0; i < SSDFS_MAPTBL_SEG_COPY_MAX; i++)
		xa_init(&ptr->segs[i]);

	xa_init(&ptr->desc_array);

	atomic_set(&ptr->flags, le16_to_cpu(fsi->vh->maptbl.flags));
	ptr->fragments_count = le32_to_cpu(fsi->vh->maptbl.fragments_count);
	ptr->fragment_bytes = le32_to_cpu(fsi->vh->maptbl.fragment_bytes);
	ptr->fragment_folios =
		(ptr->fragment_bytes + fsi->pagesize - 1) / fsi->pagesize;
	ptr->fragments_per_seg = le16_to_cpu(fsi->vh->maptbl.fragments_per_seg);
	ptr->fragments_per_peb = le16_to_cpu(fsi->vh->maptbl.fragments_per_peb);
	ptr->lebs_count = le64_to_cpu(fsi->vh->maptbl.lebs_count);
	ptr->pebs_count = le64_to_cpu(fsi->vh->maptbl.pebs_count);
	ptr->lebs_per_fragment = le16_to_cpu(fsi->vh->maptbl.lebs_per_fragment);
	ptr->pebs_per_fragment = le16_to_cpu(fsi->vh->maptbl.pebs_per_fragment);
	ptr->pebs_per_stripe = le16_to_cpu(fsi->vh->maptbl.pebs_per_stripe);
	ptr->stripes_per_fragment =
		le16_to_cpu(fsi->vh->maptbl.stripes_per_fragment);

	atomic_set(&ptr->min_pre_erase_pebs,
		   le16_to_cpu(fsi->vh->maptbl.pre_erase_pebs));
	atomic_set(&ptr->total_pre_erase_pebs, 0);
	atomic_set(&ptr->max_erase_ops, ptr->pebs_per_stripe);
	atomic_set(&ptr->erase_waiters, 0);

	init_waitqueue_head(&ptr->erase_ops_end_wq);

	atomic64_set(&ptr->last_peb_recover_cno,
		     le64_to_cpu(fsi->vh->maptbl.last_peb_recover_cno));

	err = ssdfs_create_meta_extents_array(fsi,
					SSDFS_MAPTBL_META_EXTENTS_INDEX,
					&fsi->vh->maptbl.extents[0][0],
					SSDFS_MAPTBL_RESERVED_EXTENTS,
					SSDFS_MAPTBL_SEG_COPY_MAX,
					&ptr->extents.array);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create maptbl's extents array: "
			  "err %d\n", err);
		goto free_maptbl_object;
	}

	mutex_init(&ptr->bmap_lock);
	bmap_bytes = ptr->fragments_count + BITS_PER_LONG - 1;
	bmap_bytes /= BITS_PER_BYTE;
	ptr->dirty_bmap = ssdfs_map_tbl_kzalloc(bmap_bytes, GFP_KERNEL);
	if (!ptr->dirty_bmap) {
		err = -ENOMEM;
		SSDFS_ERR("fail to allocate dirty_bmap\n");
		goto free_overflow_extents;
	}

	init_waitqueue_head(&ptr->wait_queue);

	err = ssdfs_check_maptbl_sb_header(fsi);
	if (unlikely(err)) {
		SSDFS_ERR("mapping table is corrupted: err %d\n", err);
		goto free_dirty_bmap;
	}

	for (i = 0; i < ptr->fragments_count; i++) {
		err = ssdfs_maptbl_create_fragment(fsi, i);
		if (unlikely(err)) {
			SSDFS_ERR("fail to create fragment: "
				  "index %d, err %d\n",
				  i, err);
			goto free_fragment_descriptors;
		}
	}

	err = ssdfs_maptbl_define_segment_counts(ptr);
	if (unlikely(err)) {
		SSDFS_ERR("fail to define segments count: err %d\n", err);
		goto free_fragment_descriptors;
	}

	array_type = SSDFS_MAIN_MAPTBL_SEG;
	err = ssdfs_maptbl_create_segments(fsi, array_type, ptr);
	if (err == -EINTR) {
		/*
		 * Ignore this error.
		 */
		goto destroy_seg_objects;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to create maptbl's segment objects: "
			  "err %d\n", err);
		goto destroy_seg_objects;
	}

	if (atomic_read(&ptr->flags) & SSDFS_MAPTBL_HAS_COPY) {
		array_type = SSDFS_COPY_MAPTBL_SEG;
		err = ssdfs_maptbl_create_segments(fsi, array_type, ptr);
		if (err == -EINTR) {
			/*
			 * Ignore this error.
			 */
			goto destroy_seg_objects;
		} if (unlikely(err)) {
			SSDFS_ERR("fail to create segbmap's segment objects: "
				  "err %d\n", err);
			goto destroy_seg_objects;
		}
	}

	err = ssdfs_maptbl_init(ptr);
	if (unlikely(err)) {
		SSDFS_ERR("fail to init mapping table: err %d\n",
			  err);
		goto destroy_seg_objects;
	}

	atomic_set(&ptr->state, SSDFS_MAPTBL_CREATED);

	err = ssdfs_maptbl_start_thread(ptr);
	if (err == -EINTR) {
		/*
		 * Ignore this error.
		 */
		goto destroy_seg_objects;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to start mapping table's thread: "
			  "err %d\n", err);
		goto destroy_seg_objects;
	}

	err = ssdfs_sysfs_create_maptbl_group(fsi);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create sysfs mapping table group: "
			  "err %d\n", err);
		goto stop_thread;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("DONE: create mapping table\n");
#else
	SSDFS_DBG("DONE: create mapping table\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return 0;

stop_thread:
	ssdfs_maptbl_stop_thread(fsi->maptbl);

destroy_seg_objects:
	ssdfs_maptbl_destroy_segments(ptr);

free_fragment_descriptors:
	ssdfs_maptbl_destroy_fragments(fsi);

free_dirty_bmap:
	ssdfs_map_tbl_kfree(fsi->maptbl->dirty_bmap);
	fsi->maptbl->dirty_bmap = NULL;

free_overflow_extents:
	ssdfs_dynamic_array_destroy(&fsi->maptbl->extents.array);

free_maptbl_object:
	ssdfs_map_tbl_kfree(fsi->maptbl);
	fsi->maptbl = NULL;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(err == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_destroy() - destroy mapping table object
 * @fsi: file system info object
 */
void ssdfs_maptbl_destroy(struct ssdfs_fs_info *fsi)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("maptbl %p\n", fsi->maptbl);
#else
	SSDFS_DBG("maptbl %p\n", fsi->maptbl);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (!fsi->maptbl)
		return;

	ssdfs_sysfs_delete_maptbl_group(fsi);

	ssdfs_maptbl_destroy_segments(fsi->maptbl);
	ssdfs_maptbl_destroy_fragments(fsi);

	ssdfs_dynamic_array_destroy(&fsi->maptbl->extents.array);

	ssdfs_map_tbl_kfree(fsi->maptbl->dirty_bmap);
	fsi->maptbl->dirty_bmap = NULL;
	ssdfs_map_tbl_kfree(fsi->maptbl);
	fsi->maptbl = NULL;

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */
}

/*
 * ssdfs_maptbl_fragment_desc_init() - prepare fragment descriptor
 * @tbl: mapping table object
 * @area: mapping table's area descriptor
 * @fdesc: mapping table's fragment descriptor
 */
static
void ssdfs_maptbl_fragment_desc_init(struct ssdfs_peb_mapping_table *tbl,
				     struct ssdfs_maptbl_area *area,
				     struct ssdfs_maptbl_fragment_desc *fdesc)
{
	u32 aligned_lebs_count;
	u16 lebs_per_page;
	u32 pebs_count;
	u32 aligned_pebs_count, aligned_stripe_pebs;
	u16 pebs_per_page;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !area || !fdesc);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("portion_id %u, tbl %p, "
		  "area %p, fdesc %p\n",
		  area->portion_id, tbl, area, fdesc);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc->start_leb = (u64)area->portion_id * tbl->lebs_per_fragment;
	fdesc->lebs_count = (u32)min_t(u64, (u64)tbl->lebs_per_fragment,
					tbl->lebs_count - fdesc->start_leb);

	lebs_per_page = SSDFS_LEB_DESC_PER_FRAGMENT(PAGE_SIZE);
	aligned_lebs_count = fdesc->lebs_count + lebs_per_page - 1;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON((aligned_lebs_count / lebs_per_page) >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
	fdesc->lebtbl_pages = (u16)(aligned_lebs_count / lebs_per_page);

	fdesc->lebs_per_page = min_t(u32, lebs_per_page, fdesc->lebs_count);

	pebs_count = fdesc->lebs_count;
	pebs_per_page = SSDFS_PEB_DESC_PER_FRAGMENT(PAGE_SIZE);

	aligned_pebs_count = pebs_count +
				(pebs_count % tbl->stripes_per_fragment);
	aligned_stripe_pebs = aligned_pebs_count / tbl->stripes_per_fragment;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(((aligned_stripe_pebs + pebs_per_page - 1) /
		pebs_per_page) >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
	fdesc->stripe_pages = (aligned_stripe_pebs + pebs_per_page - 1) /
				pebs_per_page;

	fdesc->pebs_per_page = min_t(u32, pebs_per_page, aligned_stripe_pebs);
}

/*
 * ssdfs_maptbl_check_lebtbl_folio() - check LEB table's folio
 * @folio: memory folio with LEB table's fragment
 * @portion_id: portion identification number
 * @fragment_id: portion's fragment identification number
 * @fdesc: mapping table's fragment descriptor
 * @folio_index: index of folio inside of LEB table
 * @lebs_per_fragment: pointer on counter of LEBs in fragment [in|out]
 *
 * This method checks LEB table's folio.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EIO        - fragment's LEB table is corrupted.
 */
static
int ssdfs_maptbl_check_lebtbl_folio(struct folio *folio,
				   u16 portion_id, u16 fragment_id,
				   struct ssdfs_maptbl_fragment_desc *fdesc,
				   int folio_index,
				   u16 *lebs_per_fragment)
{
	void *kaddr;
	struct ssdfs_leb_table_fragment_header *hdr;
	u32 bytes_count;
	__le32 csum;
	u64 start_leb;
	u16 lebs_count, mapped_lebs, migrating_lebs;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio || !fdesc || !lebs_per_fragment);
	BUG_ON(*lebs_per_fragment == U16_MAX);

	if (folio_index >= fdesc->lebtbl_pages) {
		SSDFS_ERR("folio_index %d >= fdesc->lebtbl_pages %u\n",
			  folio_index, fdesc->lebtbl_pages);
		return -EINVAL;
	}

	SSDFS_DBG("folio %p, portion_id %u, fragment_id %u, "
		  "fdesc %p, folio_index %d, "
		  "lebs_per_fragment %u\n",
		  folio, portion_id, fragment_id,
		  fdesc, folio_index,
		  *lebs_per_fragment);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_folio_lock(folio);
	kaddr = kmap_local_folio(folio, 0);
	hdr = (struct ssdfs_leb_table_fragment_header *)kaddr;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("PAGE DUMP: folio_index %u\n",
		  folio_index);
	print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
			     kaddr,
			     PAGE_SIZE);
	SSDFS_DBG("\n");
#endif /* CONFIG_SSDFS_DEBUG */

	if (le16_to_cpu(hdr->magic) != SSDFS_LEB_TABLE_MAGIC) {
		err = -EIO;
		SSDFS_ERR("invalid LEB table's magic signature: "
			  "folio_index %d\n",
			  folio_index);
		goto finish_lebtbl_check;
	}

	bytes_count = le32_to_cpu(hdr->bytes_count);
	if (bytes_count > PAGE_SIZE) {
		err = -EIO;
		SSDFS_ERR("invalid bytes_count %u\n",
			  bytes_count);
		goto finish_lebtbl_check;
	}

	csum = hdr->checksum;
	hdr->checksum = 0;
	hdr->checksum = ssdfs_crc32_le(kaddr, bytes_count);
	if (hdr->checksum != csum) {
		err = -EIO;
		SSDFS_ERR("hdr->checksum %u != csum %u\n",
			  le32_to_cpu(hdr->checksum),
			  le32_to_cpu(csum));
		hdr->checksum = csum;
		goto finish_lebtbl_check;
	}

	if (le16_to_cpu(hdr->portion_id) != portion_id ||
	    le16_to_cpu(hdr->fragment_id) != fragment_id) {
		err = -EIO;
		SSDFS_ERR("hdr->portion_id %u != portion_id %u OR "
			  "hdr->fragment_id %u != fragment_id %u\n",
			  le16_to_cpu(hdr->portion_id),
			  portion_id,
			  le16_to_cpu(hdr->fragment_id),
			  fragment_id);
		goto finish_lebtbl_check;
	}

	if (hdr->flags != 0) {
		err = -EIO;
		SSDFS_ERR("unsupported flags %#x\n",
			  le16_to_cpu(hdr->flags));
		goto finish_lebtbl_check;
	}

	start_leb = fdesc->start_leb + ((u64)fdesc->lebs_per_page * folio_index);
	if (start_leb != le64_to_cpu(hdr->start_leb)) {
		err = -EIO;
		SSDFS_ERR("hdr->start_leb %llu != start_leb %llu\n",
			  le64_to_cpu(hdr->start_leb),
			  start_leb);
		goto finish_lebtbl_check;
	}

	lebs_count = le16_to_cpu(hdr->lebs_count);
	mapped_lebs = le16_to_cpu(hdr->mapped_lebs);
	migrating_lebs = le16_to_cpu(hdr->migrating_lebs);

	if (lebs_count > fdesc->lebs_per_page) {
		err = -EIO;
		SSDFS_ERR("lebs_count %u > fdesc->lebs_per_page %u\n",
			  lebs_count, fdesc->lebs_per_page);
		goto finish_lebtbl_check;
	}

	if (lebs_count < (mapped_lebs + migrating_lebs)) {
		err = -EIO;
		SSDFS_ERR("lebs_count %u, mapped_lebs %u, migrating_lebs %u\n",
			  lebs_count, mapped_lebs, migrating_lebs);
		goto finish_lebtbl_check;
	}

	fdesc->mapped_lebs += mapped_lebs;
	fdesc->migrating_lebs += migrating_lebs;

	*lebs_per_fragment += lebs_count;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u\n",
		  fdesc->mapped_lebs, fdesc->migrating_lebs);
#endif /* CONFIG_SSDFS_DEBUG */

finish_lebtbl_check:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);

	return err;
}

/*
 * ssdfs_maptbl_check_pebtbl_folio() - check folio in stripe of PEB table
 * @pebc: pointer on PEB container
 * @folio: memory folio with PEB table's fragment
 * @portion_id: portion identification number
 * @fragment_id: portion's fragment identification number
 * @fdesc: mapping table's fragment descriptor
 * @stripe_id: PEB table's stripe identification number
 * @folio_index: index of folio inside of PEB table's stripe
 * @pebs_per_fragment: pointer on counter of PEBs in fragment [in|out]
 *
 * This method checks PEB table's folio.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EIO        - fragment's PEB table is corrupted.
 */
static
int ssdfs_maptbl_check_pebtbl_folio(struct ssdfs_peb_container *pebc,
				   struct folio *folio,
				   u16 portion_id, u16 fragment_id,
				   struct ssdfs_maptbl_fragment_desc *fdesc,
				   int stripe_id,
				   int folio_index,
				   u16 *pebs_per_fragment)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_mapping_table *tbl;
	void *kaddr;
	struct ssdfs_peb_table_fragment_header *hdr;
	u32 bytes_count;
	__le32 csum;
	u16 pebs_count;
	u16 reserved_pebs;
	u16 used_pebs;
	u16 unused_pebs = 0;
	unsigned long *bmap;
	int pre_erase_pebs, recovering_pebs;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !folio || !fdesc || !pebs_per_fragment);
	BUG_ON(*pebs_per_fragment == U16_MAX);

	if (folio_index >= fdesc->stripe_pages) {
		SSDFS_ERR("folio_index %d >= fdesc->stripe_pages %u\n",
			  folio_index, fdesc->stripe_pages);
		return -EINVAL;
	}

	SSDFS_DBG("seg %llu, peb_index %u\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index);
	SSDFS_DBG("folio %p, portion_id %u, fragment_id %u, "
		  "fdesc %p, stripe_id %d, folio_index %d, "
		  "pebs_per_fragment %u\n",
		  folio, portion_id, fragment_id,
		  fdesc, stripe_id, folio_index,
		  *pebs_per_fragment);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebc->parent_si->fsi;
	tbl = fsi->maptbl;

	ssdfs_folio_lock(folio);
	kaddr = kmap_local_folio(folio, 0);
	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("PAGE DUMP: folio_index %u\n",
		  folio_index);
	print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
			     kaddr,
			     PAGE_SIZE);
	SSDFS_DBG("\n");
#endif /* CONFIG_SSDFS_DEBUG */

	if (le16_to_cpu(hdr->magic) != SSDFS_PEB_TABLE_MAGIC) {
		err = -EIO;
		SSDFS_ERR("invalid PEB table's magic signature: "
			  "stripe_id %d, folio_index %d\n",
			  stripe_id, folio_index);
		goto finish_pebtbl_check;
	}

	bytes_count = le32_to_cpu(hdr->bytes_count);
	if (bytes_count > PAGE_SIZE) {
		err = -EIO;
		SSDFS_ERR("invalid bytes_count %u\n",
			  bytes_count);
		goto finish_pebtbl_check;
	}

	csum = hdr->checksum;
	hdr->checksum = 0;
	hdr->checksum = ssdfs_crc32_le(kaddr, bytes_count);
	if (hdr->checksum != csum) {
		err = -EIO;
		SSDFS_ERR("hdr->checksum %u != csum %u\n",
			  le32_to_cpu(hdr->checksum),
			  le32_to_cpu(csum));
		hdr->checksum = csum;
		goto finish_pebtbl_check;
	}

	if (le16_to_cpu(hdr->portion_id) != portion_id ||
	    le16_to_cpu(hdr->fragment_id) != fragment_id) {
		err = -EIO;
		SSDFS_ERR("hdr->portion_id %u != portion_id %u OR "
			  "hdr->fragment_id %u != fragment_id %u\n",
			  le16_to_cpu(hdr->portion_id),
			  portion_id,
			  le16_to_cpu(hdr->fragment_id),
			  fragment_id);
		goto finish_pebtbl_check;
	}

	if (hdr->flags != 0) {
		err = -EIO;
		SSDFS_ERR("unsupported flags %#x\n",
			  hdr->flags);
		goto finish_pebtbl_check;
	}

	if (le16_to_cpu(hdr->stripe_id) != stripe_id) {
		err = -EIO;
		SSDFS_ERR("hdr->stripe_id %u != stripe_id %d\n",
			  le16_to_cpu(hdr->stripe_id),
			  stripe_id);
		goto finish_pebtbl_check;
	}

	pebs_count = le16_to_cpu(hdr->pebs_count);
	reserved_pebs = le16_to_cpu(hdr->reserved_pebs);
	fdesc->reserved_pebs += reserved_pebs;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("hdr->start_peb %llu, hdr->pebs_count %u\n",
		  le64_to_cpu(hdr->start_peb), pebs_count);
	SSDFS_DBG("hdr->reserved_pebs %u\n", reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	if (pebs_count > fdesc->pebs_per_page) {
		err = -EIO;
		SSDFS_ERR("pebs_count %u > fdesc->pebs_per_page %u\n",
			  pebs_count, fdesc->pebs_per_page);
		goto finish_pebtbl_check;
	}

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
	used_pebs = bitmap_weight(bmap, pebs_count);

	if (used_pebs > pebs_count) {
		err = -EIO;
		SSDFS_ERR("used_pebs %u > pebs_count %u\n",
			  used_pebs, pebs_count);
		goto finish_pebtbl_check;
	}

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_DIRTY_BMAP][0];
	pre_erase_pebs = bitmap_weight(bmap, pebs_count);
	fdesc->pre_erase_pebs += pre_erase_pebs;
	atomic_add(pre_erase_pebs, &tbl->total_pre_erase_pebs);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fragment_id %u, stripe_id %u, pre_erase_pebs %u\n",
		  fragment_id, stripe_id, fdesc->pre_erase_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_RECOVER_BMAP][0];
	recovering_pebs = bitmap_weight(bmap, pebs_count);
	fdesc->recovering_pebs += recovering_pebs;

	*pebs_per_fragment += pebs_count;

	unused_pebs = pebs_count - used_pebs;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebs_count %u, used_pebs %u, "
		  "unused_pebs %u, reserved_pebs %u\n",
		  pebs_count, used_pebs,
		  unused_pebs, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unused_pebs < reserved_pebs) {
		err = -EIO;
		SSDFS_ERR("unused_pebs %u < reserved_pebs %u\n",
			  unused_pebs, reserved_pebs);
		goto finish_pebtbl_check;
	}

	unused_pebs -= reserved_pebs;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebs_count %u, used_pebs %u, "
		  "reserved_pebs %u, unused_pebs %u\n",
		  pebs_count, used_pebs,
		  reserved_pebs, unused_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

finish_pebtbl_check:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);

	return err;
}

/*
 * ssdfs_maptbl_move_fragment_folios() - move fragment's folios
 * @req: segment request
 * @area: fragment's folios
 * @folios_count: folios count in area
 */
void ssdfs_maptbl_move_fragment_folios(struct ssdfs_segment_request *req,
					struct ssdfs_maptbl_area *area,
					u16 folios_count)
{
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *folio;
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req || !area);

	SSDFS_DBG("req %p, area %p\n",
		  req, area);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < folios_count; i++) {
		block = &req->result.content.blocks[i];
		blk_state = &block->new_state;
		folio = blk_state->batch.folios[0];
		area->folios[area->folios_count] = folio;
		area->folios_count++;
		ssdfs_map_tbl_account_folio(folio);
		ssdfs_request_unlock_and_forget_block(i, req);
	}

#ifdef CONFIG_SSDFS_DEBUG
	for (i = 0; i < req->result.content.count; i++) {
		int j;

		block = &req->result.content.blocks[i];
		blk_state = &block->new_state;

		for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
			folio = blk_state->batch.folios[j];

			if (folio) {
				SSDFS_ERR("folio %d is valid\n", i);
				BUG_ON(folio);
			}
		}
	}
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_reinit_request_content(req);
}

/*
 * ssdfs_maptbl_fragment_init() - init mapping table's fragment
 * @pebc: pointer on PEB container
 * @area: mapping table's area descriptor
 *
 * This method tries to initialize mapping table's fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EIO        - fragment is corrupted.
 */
int ssdfs_maptbl_fragment_init(struct ssdfs_peb_container *pebc,
				struct ssdfs_maptbl_area *area)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	u16 lebs_per_fragment = 0, pebs_per_fragment = 0;
	u32 calculated;
	int folio_index;
	int fragment_id;
	int i, j;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si || !pebc->parent_si->fsi);
	BUG_ON(!pebc->parent_si->fsi->maptbl || !area);
	BUG_ON(!rwsem_is_locked(&pebc->parent_si->fsi->maptbl->tbl_lock));
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("seg %llu, peb_index %u, portion_id %u, "
		  "folios_count %zu, folios_capacity %zu\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index, area->portion_id,
		  area->folios_count, area->folios_capacity);
#else
	SSDFS_DBG("seg %llu, peb_index %u, portion_id %u, "
		  "folios_count %zu, folios_capacity %zu\n",
		  pebc->parent_si->seg_id,
		  pebc->peb_index, area->portion_id,
		  area->folios_count, area->folios_capacity);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	fsi = pebc->parent_si->fsi;
	tbl = fsi->maptbl;

	if (area->folios_count > area->folios_capacity) {
		SSDFS_ERR("area->folios_count %zu > area->folios_capacity %zu\n",
			  area->folios_count,
			  area->folios_capacity);
		return -EINVAL;
	}

	if (area->folios_count > tbl->fragment_folios) {
		SSDFS_ERR("area->folios_count %zu > tbl->fragment_folios %u\n",
			  area->folios_count,
			  tbl->fragment_folios);
		return -EINVAL;
	}

	if (area->portion_id >= tbl->fragments_count) {
		SSDFS_ERR("invalid index: "
			  "portion_id %u, fragment_count %u\n",
			  area->portion_id,
			  tbl->fragments_count);
		return -EINVAL;
	}

	fdesc = ssdfs_maptbl_fragment_desc(tbl, area->portion_id);
	if (!fdesc) {
		SSDFS_ERR("fail to get fragment descriptor: "
			  "portion_id %u\n", area->portion_id);
		return -ERANGE;
	}

	state = atomic_read(&fdesc->state);
	if (state != SSDFS_MAPTBL_FRAG_CREATED) {
		SSDFS_ERR("invalid fragment state %#x\n", state);
		return -ERANGE;
	}

	down_write(&fdesc->lock);

	/*
	 * Every fragment of mapping table has to describe
	 * at least one LEB. Otherwise, the fragment's geometry
	 * is calculated incorrectly (LEBs count underflow).
	 */
	if (((u64)area->portion_id * tbl->lebs_per_fragment) >=
							tbl->lebs_count) {
		err = -EIO;
		SSDFS_ERR("fragment describes no LEBs: "
			  "portion_id %u, lebs_per_fragment %u, "
			  "lebs_count %llu\n",
			  area->portion_id, tbl->lebs_per_fragment,
			  tbl->lebs_count);
		goto finish_fragment_init;
	}

	ssdfs_maptbl_fragment_desc_init(tbl, area, fdesc);

	calculated = fdesc->lebtbl_pages;
	calculated += fdesc->stripe_pages * tbl->stripes_per_fragment;
	if (calculated != area->folios_count) {
		err = -EIO;
		SSDFS_ERR("calculated %u != area->folios_count %zu\n",
			  calculated, area->folios_count);
		goto finish_fragment_init;
	}

	folio_index = 0;

	for (i = 0; i < fdesc->lebtbl_pages; i++) {
		struct folio *folio;

		if (folio_index >= area->folios_count) {
			err = -ERANGE;
			SSDFS_ERR("folio_index %d >= folios_count %zu\n",
				  folio_index, area->folios_count);
			goto finish_fragment_init;
		}

		folio = area->folios[folio_index];
		if (!folio) {
			err = -ERANGE;
			SSDFS_ERR("folio %d is absent\n", i);
			goto finish_fragment_init;
		}

		err = ssdfs_maptbl_check_lebtbl_folio(folio,
						      area->portion_id, i,
						      fdesc, i,
						      &lebs_per_fragment);
		if (unlikely(err)) {
			SSDFS_ERR("maptbl's folio %d is corrupted: "
				  "err %d\n",
				  folio_index, err);
			goto finish_fragment_init;
		}

		folio_index++;
	}

	if (fdesc->start_leb < tbl->lebs_count) {
		if (fdesc->lebs_count <
			(fdesc->mapped_lebs + fdesc->migrating_lebs)) {
			err = -EIO;
			SSDFS_ERR("lebs_count %u, mapped_lebs %u, "
				  "migratind_lebs %u\n",
				  fdesc->lebs_count,
				  fdesc->mapped_lebs,
				  fdesc->migrating_lebs);
			goto finish_fragment_init;
		}

		if (fdesc->lebs_count < fdesc->pre_erase_pebs) {
			err = -EIO;
			SSDFS_ERR("lebs_count %u, pre_erase_pebs %u\n",
				  fdesc->lebs_count,
				  fdesc->pre_erase_pebs);
			goto finish_fragment_init;
		}
	}

	for (i = 0, fragment_id = 0; i < tbl->stripes_per_fragment; i++) {
		for (j = 0; j < fdesc->stripe_pages; j++) {
			struct folio *folio;

			if (folio_index >= area->folios_count) {
				err = -ERANGE;
				SSDFS_ERR("folio_index %d >= folios_count %zu\n",
					  folio_index, area->folios_count);
				goto finish_fragment_init;
			}

			folio = area->folios[folio_index];
			if (!folio) {
				err = -ERANGE;
				SSDFS_ERR("folio %d is absent\n", i);
				goto finish_fragment_init;
			}

			err = ssdfs_maptbl_check_pebtbl_folio(pebc, folio,
							      area->portion_id,
							      fragment_id,
							      fdesc, i, j,
							      &pebs_per_fragment);
			if (unlikely(err)) {
				SSDFS_ERR("maptbl's folio %d is corrupted: "
					  "err %d\n",
					  folio_index, err);
				goto finish_fragment_init;
			}

			folio_index++;
			fragment_id++;
		}
	}

	if (fdesc->start_leb < tbl->lebs_count) {
		if (lebs_per_fragment > pebs_per_fragment) {
			err = -EIO;
			SSDFS_ERR("lebs_per_fragment %u > pebs_per_fragment %u\n",
				  lebs_per_fragment, pebs_per_fragment);
			goto finish_fragment_init;
		} else if (lebs_per_fragment < pebs_per_fragment) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("lebs_per_fragment %u < pebs_per_fragment %u\n",
				  lebs_per_fragment, pebs_per_fragment);
#endif /* CONFIG_SSDFS_DEBUG */
		}

		if (lebs_per_fragment > tbl->lebs_per_fragment ||
		    lebs_per_fragment != fdesc->lebs_count) {
			err = -EIO;
			SSDFS_ERR("lebs_per_fragment %u, "
				  "tbl->lebs_per_fragment %u, "
				  "fdesc->lebs_count %u\n",
				  lebs_per_fragment,
				  tbl->lebs_per_fragment,
				  fdesc->lebs_count);
			goto finish_fragment_init;
		}

		if (pebs_per_fragment > tbl->pebs_per_fragment ||
		    fdesc->lebs_count > pebs_per_fragment) {
			err = -EIO;
			SSDFS_ERR("pebs_per_fragment %u, "
				  "tbl->pebs_per_fragment %u, "
				  "fdesc->lebs_count %u\n",
				  pebs_per_fragment,
				  tbl->pebs_per_fragment,
				  fdesc->lebs_count);
			goto finish_fragment_init;
		}
	}

	for (i = 0; i < area->folios_count; i++) {
		struct folio *folio;

		if (i >= area->folios_count) {
			err = -ERANGE;
			SSDFS_ERR("folio_index %d >= folios_count %zu\n",
				  i, area->folios_count);
			goto finish_fragment_init;
		}

		folio = area->folios[i];
		if (!folio) {
			err = -ERANGE;
			SSDFS_ERR("folio %d is absent\n", i);
			goto finish_fragment_init;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio_index %d, folio %p\n",
			  i, folio);
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_folio_lock(folio);
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_add_folio(&fdesc->array,
						  folio, i);
		ssdfs_folio_unlock(folio);

		if (unlikely(err)) {
			SSDFS_ERR("fail to add folio %d: err %d\n",
				  i, err);
			goto finish_fragment_init;
		}

		ssdfs_map_tbl_forget_folio(folio);
		area->folios[i] = NULL;
	}

finish_fragment_init:
	if (err) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment init failed: "
			  "portion_id %u, fdesc->fragment_id %u\n",
			  area->portion_id, fdesc->fragment_id);
#endif /* CONFIG_SSDFS_DEBUG */

		state = atomic_cmpxchg(&fdesc->state,
					SSDFS_MAPTBL_FRAG_CREATED,
					SSDFS_MAPTBL_FRAG_INIT_FAILED);
		if (state != SSDFS_MAPTBL_FRAG_CREATED) {
			/* don't change error code */
			SSDFS_WARN("invalid fragment state %#x\n", state);
		}
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment init finished: "
			  "portion_id %u, fdesc->fragment_id %u\n",
			  area->portion_id, fdesc->fragment_id);
#endif /* CONFIG_SSDFS_DEBUG */

		state = atomic_cmpxchg(&fdesc->state,
					SSDFS_MAPTBL_FRAG_CREATED,
					SSDFS_MAPTBL_FRAG_INITIALIZED);
		if (state != SSDFS_MAPTBL_FRAG_CREATED) {
			err = -ERANGE;
			SSDFS_ERR("invalid fragment state %#x\n", state);
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment: fdesc->fragment_id %u, state %#x\n",
			  fdesc->fragment_id,
			  atomic_read(&fdesc->state));
#endif /* CONFIG_SSDFS_DEBUG */

	}

	up_write(&fdesc->lock);

	complete_all(&fdesc->init_end);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

/*
 * ssdfs_sb_maptbl_header_correct_state() - save maptbl's state in superblock
 * @tbl: mapping table object
 */
static
void ssdfs_sb_maptbl_header_correct_state(struct ssdfs_peb_mapping_table *tbl)
{
	struct ssdfs_maptbl_sb_header *hdr;
	int pre_erase_pebs;
	u32 flags = 0;
	u32 row, chain;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
	BUG_ON(!rwsem_is_locked(&tbl->fsi->volume_sem));

	SSDFS_DBG("maptbl %p\n", tbl);
#endif /* CONFIG_SSDFS_DEBUG */

	hdr = &tbl->fsi->vh->maptbl;

	hdr->fragments_count = cpu_to_le32(tbl->fragments_count);
	hdr->fragment_bytes = cpu_to_le32(tbl->fragment_bytes);
	hdr->last_peb_recover_cno =
		cpu_to_le64(atomic64_read(&tbl->last_peb_recover_cno));
	hdr->lebs_count = cpu_to_le64(tbl->lebs_count);
	hdr->pebs_count = cpu_to_le64(tbl->pebs_count);
	hdr->fragments_per_seg = cpu_to_le16(tbl->fragments_per_seg);
	hdr->fragments_per_peb = cpu_to_le16(tbl->fragments_per_peb);

	flags = atomic_read(&tbl->flags);
	/* exclude run-time flags */
	flags &= ~SSDFS_MAPTBL_UNDER_FLUSH;
	flags &= ~SSDFS_MAPTBL_START_MIGRATION;
	hdr->flags = cpu_to_le16(flags);

	pre_erase_pebs = atomic_read(&tbl->total_pre_erase_pebs);
	if (pre_erase_pebs >= U16_MAX)
		hdr->pre_erase_pebs = cpu_to_le16(U16_MAX);
	else
		hdr->pre_erase_pebs = cpu_to_le16(pre_erase_pebs);

	hdr->lebs_per_fragment = cpu_to_le16(tbl->lebs_per_fragment);
	hdr->pebs_per_fragment = cpu_to_le16(tbl->pebs_per_fragment);
	hdr->pebs_per_stripe = cpu_to_le16(tbl->pebs_per_stripe);
	hdr->stripes_per_fragment = cpu_to_le16(tbl->stripes_per_fragment);

	for (row = 0; row < SSDFS_MAPTBL_RESERVED_EXTENTS; row++) {
		for (chain = 0; chain < SSDFS_MAPTBL_SEG_COPY_MAX; chain++) {
			struct ssdfs_meta_area_extent extent;
			int err;

			err = ssdfs_meta_extents_get(&tbl->extents.array,
						     SSDFS_MAPTBL_SEG_COPY_MAX,
						     chain, row, &extent);
			if (unlikely(err)) {
				SSDFS_WARN("fail to get embedded extent: "
					   "row %u, chain %u, err %d\n",
					   row, chain, err);
				continue;
			}

			hdr->extents[row][chain] = extent;
		}
	}
}

/*
 * ssdfs_maptbl_copy_dirty_folio() - copy dirty folio into request
 * @tbl: mapping table object
 * @batch: folio batch with dirty folios
 * @sfolio_index: index of folio in folio batch
 * @dfolio_index: index of folio in request
 * @req: segment request
 *
 * This method tries to copy dirty folio into request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_copy_dirty_folio(struct ssdfs_peb_mapping_table *tbl,
				  struct folio_batch *batch,
				  int sfolio_index, int dfolio_index,
				  struct ssdfs_segment_request *req)
{
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *sfolio, *dfolio;
	void *kaddr1, *kaddr2;
	struct ssdfs_leb_table_fragment_header *lhdr;
	struct ssdfs_peb_table_fragment_header *phdr;
	__le16 *magic;
	__le32 csum;
	u32 bytes_count;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !batch || !req);
	BUG_ON(sfolio_index >= folio_batch_count(batch));

	SSDFS_DBG("maptbl %p, batch %p, sfolio_index %d, "
		  "dfolio_index %d, req %p\n",
		  tbl, batch, sfolio_index, dfolio_index, req);
#endif /* CONFIG_SSDFS_DEBUG */

	sfolio = batch->folios[sfolio_index];

	ssdfs_folio_lock(sfolio);
	kaddr1 = kmap_local_folio(sfolio, 0);

	magic = (__le16 *)kaddr1;
	if (*magic == cpu_to_le16(SSDFS_LEB_TABLE_MAGIC)) {
		lhdr = (struct ssdfs_leb_table_fragment_header *)kaddr1;
		bytes_count = le32_to_cpu(lhdr->bytes_count);
		csum = lhdr->checksum;
		lhdr->checksum = 0;
		lhdr->checksum = ssdfs_crc32_le(kaddr1, bytes_count);
		if (csum != lhdr->checksum) {
			err = -ERANGE;
			SSDFS_ERR("csum %#x != lhdr->checksum %#x\n",
				  le32_to_cpu(csum),
				  le32_to_cpu(lhdr->checksum));
			lhdr->checksum = csum;
			goto end_copy_dirty_folio;
		}
	} else if (*magic == cpu_to_le16(SSDFS_PEB_TABLE_MAGIC)) {
		phdr = (struct ssdfs_peb_table_fragment_header *)kaddr1;
		bytes_count = le32_to_cpu(phdr->bytes_count);
		csum = phdr->checksum;
		phdr->checksum = 0;
		phdr->checksum = ssdfs_crc32_le(kaddr1, bytes_count);
		if (csum != phdr->checksum) {
			err = -ERANGE;
			SSDFS_ERR("csum %#x != phdr->checksum %#x\n",
				  le32_to_cpu(csum),
				  le32_to_cpu(phdr->checksum));
			phdr->checksum = csum;
			goto end_copy_dirty_folio;
		}
	} else {
		err = -ERANGE;
		SSDFS_ERR("corrupted maptbl's folio: index %lu\n",
			  sfolio->index);
		goto end_copy_dirty_folio;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(dfolio_index >= req->result.content.count);
#endif /* CONFIG_SSDFS_DEBUG */

	block = &req->result.content.blocks[dfolio_index];
	blk_state = &block->new_state;
	dfolio = blk_state->batch.folios[0];

	if (!dfolio) {
		err = -ERANGE;
		SSDFS_ERR("invalid folio: folio_index %u\n",
			  dfolio_index);
		goto end_copy_dirty_folio;
	}

	kaddr2 = kmap_local_folio(dfolio, 0);
	ssdfs_memcpy(kaddr2, 0, PAGE_SIZE,
		     kaddr1, 0, PAGE_SIZE,
		     PAGE_SIZE);
	flush_dcache_folio(dfolio);
	kunmap_local(kaddr2);

	folio_mark_uptodate(dfolio);
	if (!folio_test_dirty(dfolio))
		folio_set_dirty(dfolio);
	ssdfs_folio_start_writeback(tbl->fsi, U64_MAX, 0, dfolio);
	ssdfs_request_writeback_folios_inc(req);

end_copy_dirty_folio:
	flush_dcache_folio(sfolio);
	kunmap_local(kaddr1);
	ssdfs_folio_unlock(sfolio);

	return err;
}

/*
 * ssdfs_maptbl_replicate_dirty_folio() - replicate dirty folio content
 * @req1: source request
 * @folio_index: index of replicated folio in @req1
 * @req2: destination request
 */
static
void ssdfs_maptbl_replicate_dirty_folio(struct ssdfs_peb_mapping_table *tbl,
					struct ssdfs_segment_request *req1,
					int folio_index,
					struct ssdfs_segment_request *req2)
{
	struct ssdfs_request_content_block *sblock, *dblock;
	struct ssdfs_content_block *sblk_state, *dblk_state;
	struct folio *sfolio, *dfolio;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !req1 || !req2);
	BUG_ON(folio_index >= req1->result.content.count);
	BUG_ON(folio_index >= req2->result.content.count);

	SSDFS_DBG("req1 %p, req2 %p, folio_index %d\n",
		  req1, req2, folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

	sblock = &req1->result.content.blocks[folio_index];
	sblk_state = &sblock->new_state;
	sfolio = sblk_state->batch.folios[0];
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sfolio);
#endif /* CONFIG_SSDFS_DEBUG */

	dblock = &req2->result.content.blocks[folio_index];
	dblk_state = &dblock->new_state;
	dfolio = dblk_state->batch.folios[0];
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dfolio);
#endif /* CONFIG_SSDFS_DEBUG */

	__ssdfs_memcpy_folio(dfolio, 0, PAGE_SIZE,
			     sfolio, 0, PAGE_SIZE,
			     PAGE_SIZE);

	folio_mark_uptodate(dfolio);
	if (!folio_test_dirty(dfolio))
		folio_set_dirty(dfolio);
	ssdfs_folio_start_writeback(tbl->fsi, U64_MAX, 0, dfolio);
	ssdfs_request_writeback_folios_inc(req2);
}

/*
 * ssdfs_check_portion_id() - check portion_id in the content
 * @extent: content of extent
 */
static inline
int ssdfs_check_portion_id(struct ssdfs_request_content_extent *extent)
{
	struct ssdfs_leb_table_fragment_header *lhdr;
	struct ssdfs_peb_table_fragment_header *phdr;
	u32 portion_id = U32_MAX;
	void *kaddr;
	__le16 *magic;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!extent);

	SSDFS_DBG("extent %p\n", extent);
#endif /* CONFIG_SSDFS_DEBUG */

	if (extent->count == 0) {
		SSDFS_ERR("empty content\n");
		return -EINVAL;
	}

	for (i = 0; i < extent->count; i++) {
		struct ssdfs_request_content_block *block;
		struct ssdfs_content_block *blk_state;
		struct folio *folio;

		block = &extent->blocks[i];
		blk_state = &block->new_state;
		folio = blk_state->batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		kaddr = kmap_local_folio(folio, 0);
		magic = (__le16 *)kaddr;
		if (le16_to_cpu(*magic) == SSDFS_LEB_TABLE_MAGIC) {
			lhdr = (struct ssdfs_leb_table_fragment_header *)kaddr;
			if (portion_id == U32_MAX)
				portion_id = le16_to_cpu(lhdr->portion_id);
			else if (portion_id != le16_to_cpu(lhdr->portion_id))
				err = -ERANGE;
		} else if (le16_to_cpu(*magic) == SSDFS_PEB_TABLE_MAGIC) {
			phdr = (struct ssdfs_peb_table_fragment_header *)kaddr;
			if (portion_id == U32_MAX)
				portion_id = le16_to_cpu(phdr->portion_id);
			else if (portion_id != le16_to_cpu(phdr->portion_id))
				err = -ERANGE;
		} else {
			err = -ERANGE;
			SSDFS_ERR("corrupted maptbl's folio: index %d\n",
				  i);
		}
		kunmap_local(kaddr);

		if (unlikely(err))
			return err;
	}

	return 0;
}

/*
 * ssdfs_maptbl_define_volume_extent() - define volume extent for request
 * @tbl: mapping table object
 * @req: segment request
 * @fragment: pointer on raw fragment
 * @area_start: index of memory folio inside of fragment
 * @folios_count: number of memory folios in the area
 * @seg_index: index of segment in maptbl's array [out]
 */
static
int ssdfs_maptbl_define_volume_extent(struct ssdfs_peb_mapping_table *tbl,
					struct ssdfs_segment_request *req,
					void *fragment,
					pgoff_t area_start,
					u32 folios_count,
					u16 *seg_index)
{
	struct ssdfs_leb_table_fragment_header *lhdr;
	struct ssdfs_peb_table_fragment_header *phdr;
	u32 portion_id = U32_MAX;
	__le16 *magic;
	u64 fragment_offset;
	u16 item_index;
	u32 pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !req || !fragment || !seg_index);

	SSDFS_DBG("maptbl %p, req %p, fragment %p, "
		  "area_start %lu, folios_count %u, "
		  "seg_index %p\n",
		  tbl, req, fragment, area_start,
		  folios_count, seg_index);
#endif /* CONFIG_SSDFS_DEBUG */

	pagesize = tbl->fsi->pagesize;

	magic = (__le16 *)fragment;
	if (le16_to_cpu(*magic) == SSDFS_LEB_TABLE_MAGIC) {
		lhdr = (struct ssdfs_leb_table_fragment_header *)fragment;
		portion_id = le16_to_cpu(lhdr->portion_id);
	} else if (le16_to_cpu(*magic) == SSDFS_PEB_TABLE_MAGIC) {
		phdr = (struct ssdfs_peb_table_fragment_header *)fragment;
		portion_id = le16_to_cpu(phdr->portion_id);
	} else {
		SSDFS_ERR("corrupted maptbl's folio\n");
		return -ERANGE;
	}

	if (portion_id >= tbl->fragments_count) {
		SSDFS_ERR("portion_id %u >= tbl->fragments_count %u\n",
			  portion_id, tbl->fragments_count);
		return -ERANGE;
	}

	*seg_index = portion_id / tbl->fragments_per_seg;

	fragment_offset = portion_id % tbl->fragments_per_seg;
	fragment_offset *= tbl->fragment_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fragment_bytes %u, fragment_offset %llu\n",
		  tbl->fragment_bytes,
		  fragment_offset);

	BUG_ON(div_u64(fragment_offset, pagesize) >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	item_index = (u16)div_u64(fragment_offset, pagesize);
	item_index += area_start;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("item_index %u, folios_count %u\n",
		  item_index, folios_count);
#endif /* CONFIG_SSDFS_DEBUG */

	req->place.start.blk_index = item_index;
	req->place.len = folios_count;

	return 0;
}

/*
 * ssdfs_maptbl_set_fragment_checksum() - calculate checksum of dirty fragment
 * @batch: batch with dirty folios
 *
 * This method tries to calculate checksum of dirty fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_fragment_checksum(struct folio_batch *batch)
{
	struct ssdfs_leb_table_fragment_header *lhdr;
	struct ssdfs_peb_table_fragment_header *phdr;
	struct folio *folio;
	void *kaddr;
	__le16 *magic;
	u32 bytes_count;
	unsigned count;
	unsigned i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!batch);
#endif /* CONFIG_SSDFS_DEBUG */

	count = folio_batch_count(batch);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("batch %p, folios_count %u\n",
		  batch, count);
#endif /* CONFIG_SSDFS_DEBUG */

	if (count == 0) {
		SSDFS_WARN("empty batch\n");
		return -ERANGE;
	}

	for (i = 0; i < count; i++) {
		folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		kaddr = kmap_local_folio(folio, 0);
		magic = (__le16 *)kaddr;
		if (le16_to_cpu(*magic) == SSDFS_LEB_TABLE_MAGIC) {
			lhdr = (struct ssdfs_leb_table_fragment_header *)kaddr;
			bytes_count = le32_to_cpu(lhdr->bytes_count);
			lhdr->checksum = 0;
			lhdr->checksum = ssdfs_crc32_le(kaddr, bytes_count);
		} else if (le16_to_cpu(*magic) == SSDFS_PEB_TABLE_MAGIC) {
			phdr = (struct ssdfs_peb_table_fragment_header *)kaddr;
			bytes_count = le32_to_cpu(phdr->bytes_count);
			phdr->checksum = 0;
			phdr->checksum = ssdfs_crc32_le(kaddr, bytes_count);
		} else {
			err = -ERANGE;
			SSDFS_ERR("corrupted maptbl's page: index %d\n",
				  i);
		}
		flush_dcache_folio(folio);
		kunmap_local(kaddr);

		if (unlikely(err))
			return err;
	}

	return 0;
}

/*
 * ssdfs_reserve_flush_reqs_array() - reserve flush requests for the whole pass
 * @fdesc: pointer on fragment descriptor
 * @needed: maximal number of requests that the pass can issue
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - requests are in flight.
 * %-ENOMEM     - fail to allocate memory.
 */
static
int ssdfs_reserve_flush_reqs_array(struct ssdfs_maptbl_fragment_desc *fdesc,
				   u32 needed)
{
	size_t pair_size = sizeof(struct ssdfs_maptbl_flush_pair);
	struct ssdfs_maptbl_flush_pair *pair1, *pair2;
	unsigned int nofs_flags;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);
	BUG_ON(!rwsem_is_locked(&fdesc->lock));
#endif /* CONFIG_SSDFS_DEBUG */

	if (fdesc->flush_req_count != 0) {
		SSDFS_ERR("requests are in flight: flush_req_count %u\n",
			  fdesc->flush_req_count);
		return -ERANGE;
	}

	if (needed <= fdesc->flush_seq_size)
		return 0;

	nofs_flags = memalloc_nofs_save();
	pair1 = krealloc(fdesc->flush_pair1, needed * pair_size,
			 GFP_KERNEL | __GFP_ZERO);
	memalloc_nofs_restore(nofs_flags);

	if (!pair1) {
		SSDFS_ERR("fail to reallocate buffer: needed %u\n", needed);
		return -ENOMEM;
	}

	/* the old array has been freed by krealloc() */
	fdesc->flush_pair1 = pair1;

	nofs_flags = memalloc_nofs_save();
	pair2 = krealloc(fdesc->flush_pair2, needed * pair_size,
			 GFP_KERNEL | __GFP_ZERO);
	memalloc_nofs_restore(nofs_flags);

	if (!pair2) {
		/* flush_seq_size is still valid for both arrays */
		SSDFS_ERR("fail to reallocate buffer: needed %u\n", needed);
		return -ENOMEM;
	}

	fdesc->flush_pair2 = pair2;
	fdesc->flush_seq_size = needed;

	return 0;
}

/*
 * ssdfs_check_flush_reqs_array() - check the capacity of reqs array
 * @fdesc: pointer on fragment descriptor
 *
 * This method checks that the flush requests array has
 * the space for one more request. The array is never reallocated
 * here because the issued requests of the pass are in flight.
 * The capacity has to be reserved by ssdfs_reserve_flush_reqs_array()
 * at the beginning of the pass.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - the array is full.
 */
static inline
int ssdfs_check_flush_reqs_array(struct ssdfs_maptbl_fragment_desc *fdesc)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);
	BUG_ON(!rwsem_is_locked(&fdesc->lock));
#endif /* CONFIG_SSDFS_DEBUG */

	if (fdesc->flush_req_count >= fdesc->flush_seq_size) {
		SSDFS_ERR("flush requests array is full: "
			  "flush_req_count %u, flush_seq_size %u\n",
			  fdesc->flush_req_count, fdesc->flush_seq_size);
		return -ERANGE;
	}

	return 0;
}

/*
 * ssdfs_maptbl_update_fragment() - update dirty fragment
 * @tbl: mapping table object
 * @fragment_index: index of fragment in the array
 *
 * This method tries to update dirty fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENOMEM     - fail to allocate memory.
 */
static
int ssdfs_maptbl_update_fragment(struct ssdfs_peb_mapping_table *tbl,
				 u32 fragment_index)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_maptbl_flush_pair *pair1 = NULL, *pair2 = NULL;
	struct ssdfs_segment_info *si;
	struct folio_batch batch;
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *folio;
	void *kaddr;
	int state;
	bool has_backup;
	pgoff_t folio_index, end, range_len;
	pgoff_t area_start;
	unsigned area_size;
	u64 ino = SSDFS_MAPTBL_INO;
	u64 offset;
	u32 size;
	u16 seg_index;
	int i, j;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
	BUG_ON(fragment_index >= tbl->fragments_count);

	SSDFS_DBG("maptbl %p, fragment_index %u\n",
		  tbl, fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc = ssdfs_maptbl_fragment_desc(tbl, fragment_index);
	if (!fdesc) {
		SSDFS_ERR("fail to get fragment descriptor: "
			  "fragment_index %u\n", fragment_index);
		return -ERANGE;
	}

	has_backup = atomic_read(&tbl->flags) & SSDFS_MAPTBL_HAS_COPY;

	state = atomic_read(&fdesc->state);
	if (state != SSDFS_MAPTBL_FRAG_DIRTY) {
		SSDFS_ERR("fragment %u hasn't dirty state: state %#x\n",
			  fragment_index, state);
		return -ERANGE;
	}

	folio_index = 0;
	range_len = min_t(pgoff_t,
			  (pgoff_t)SSDFS_EXTENT_LEN_MAX,
			  (pgoff_t)(tbl->fragment_folios - folio_index));
	end = folio_index + range_len - 1;

	down_write(&fdesc->lock);

	fdesc->flush_req_count = 0;

	/* the error path releases the batch's folios */
	folio_batch_init(&batch);

	/* every request contains one dirty folio, at least */
	err = ssdfs_reserve_flush_reqs_array(fdesc, tbl->fragment_folios);
	if (unlikely(err)) {
		SSDFS_ERR("fail to reserve the reqs array: "
			  "fragment_index %u, err %d\n",
			  fragment_index, err);
		goto finish_fragment_update;
	}

retrive_dirty_folios:
	folio_batch_init(&batch);

	err = ssdfs_folio_array_lookup_range(&fdesc->array,
					     &folio_index, end,
					     SSDFS_DIRTY_FOLIO_TAG,
					     tbl->fragment_folios,
					     &batch);
	if (err == -ENOENT) {
		/*
		 * The folio array is clean: there is nothing
		 * (or nothing more) to write.
		 */
		err = 0;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio array is clean: "
			  "fragment_index %u, start %lu, end %lu, "
			  "flush_req_count %u\n",
			  fragment_index, folio_index, end,
			  fdesc->flush_req_count);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_fragment_update;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find dirty folios: "
			  "fragment_index %u, start %lu, "
			  "end %lu, err %d\n",
			  fragment_index, folio_index, end, err);
		goto finish_fragment_update;
	}

	if (folio_batch_count(&batch) == 0) {
		folio_index += range_len;

		if (folio_index >= tbl->fragment_folios)
			goto finish_fragment_update;

		range_len = min_t(pgoff_t,
			  (pgoff_t)SSDFS_EXTENT_LEN_MAX,
			  (pgoff_t)(tbl->fragment_folios - folio_index));
		end = folio_index + range_len - 1;
		goto retrive_dirty_folios;
	}

	err = ssdfs_folio_array_clear_dirty_range(&fdesc->array,
						  folio_index, end);
	if (unlikely(err)) {
		SSDFS_ERR("fail to clear dirty range: "
			  "start %lu, end %lu, err %d\n",
			  folio_index, end, err);
		goto finish_fragment_update;
	}

	err = ssdfs_maptbl_set_fragment_checksum(&batch);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set fragment checksum: "
			  "fragment_index %u, err %d\n",
			  fragment_index, err);
		goto finish_fragment_update;
	}

	i = 0;

define_update_area:
	area_start = batch.folios[i]->index;
	area_size = 0;
	for (; i < folio_batch_count(&batch); i++) {
		if ((area_start + area_size) != batch.folios[i]->index)
			break;
		else
			area_size++;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fragment_index %u, area_start %lu, area_size %u\n",
		  fragment_index, area_start, area_size);

	BUG_ON(area_size == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_check_flush_reqs_array(fdesc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get flush request: err %d\n", err);
		goto finish_fragment_update;
	}

	pair1 = &fdesc->flush_pair1[fdesc->flush_req_count];
	pair2 = &fdesc->flush_pair2[fdesc->flush_req_count];
	fdesc->flush_req_count++;

	ssdfs_request_init(&pair1->req, tbl->fsi->pagesize);
	ssdfs_get_request(&pair1->req);
	if (has_backup) {
		ssdfs_request_init(&pair2->req, tbl->fsi->pagesize);
		ssdfs_get_request(&pair2->req);
	}

	for (j = 0; j < area_size; j++) {
		err = ssdfs_request_add_allocated_folio_locked(j, &pair1->req);
		if (!err && has_backup) {
			err = ssdfs_request_add_allocated_folio_locked(j,
								&pair2->req);
		}

		if (unlikely(err)) {
			SSDFS_ERR("fail allocate memory folio: err %d\n", err);
			goto fail_issue_fragment_updates;
		}

		err = ssdfs_maptbl_copy_dirty_folio(tbl, &batch,
						    (i - area_size) + j,
						    j, &pair1->req);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy dirty folio: "
				  "sfolio_index %d, dfolio_index %d, err %d\n",
				  (i - area_size) + j, j, err);
			goto fail_issue_fragment_updates;
		}

		if (has_backup) {
			ssdfs_maptbl_replicate_dirty_folio(tbl, &pair1->req,
							   j, &pair2->req);
		}
	}

	offset = area_start * tbl->fsi->pagesize;
	offset += fragment_index * tbl->fragment_bytes;
	size = area_size * tbl->fsi->pagesize;

	ssdfs_request_prepare_logical_extent(ino, offset, size,
					     0, 0, &pair1->req);
	if (has_backup) {
		ssdfs_request_prepare_logical_extent(ino, offset, size,
						     0, 0, &pair2->req);
	}

	err = ssdfs_check_portion_id(&pair1->req.result.content);
	if (unlikely(err)) {
		SSDFS_ERR("corrupted maptbl's folio was found: "
			  "err %d\n", err);
		goto fail_issue_fragment_updates;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(pair1->req.result.content.count == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	block = &pair1->req.result.content.blocks[0];
	blk_state = &block->new_state;
	folio = blk_state->batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	kaddr = kmap_local_folio(folio, 0);
	err = ssdfs_maptbl_define_volume_extent(tbl, &pair1->req, kaddr,
						area_start, area_size,
						&seg_index);
	kunmap_local(kaddr);

	if (unlikely(err)) {
		SSDFS_ERR("fail to define volume extent: "
			  "err %d\n",
			  err);
		goto fail_issue_fragment_updates;
	}

	if (has_backup) {
		ssdfs_memcpy(&pair2->req.place,
			     0, sizeof(struct ssdfs_volume_extent),
			     &pair1->req.place,
			     0, sizeof(struct ssdfs_volume_extent),
			     sizeof(struct ssdfs_volume_extent));
	}

	si = ssdfs_maptbl_segment(tbl, SSDFS_MAIN_MAPTBL_SEG, seg_index);
	if (!si) {
		err = -ERANGE;
		SSDFS_ERR("fail to get segment object: "
			  "seg_index %u\n", seg_index);
		goto fail_issue_fragment_updates;
	}
	pair1->si = si;

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			goto fail_issue_fragment_updates;
		}
	}

	err = ssdfs_segment_update_extent_async(si,
						SSDFS_REQ_ASYNC_NO_FREE,
						&pair1->req);
	if (!err && has_backup) {
		si = ssdfs_maptbl_segment(tbl, SSDFS_COPY_MAPTBL_SEG,
					  seg_index);
		if (!si) {
			err = -ERANGE;
			SSDFS_ERR("copy of maptbl doesn't exist\n");
			goto fail_issue_fragment_updates;
		}

		pair2->si = si;

		if (!is_ssdfs_segment_ready_for_requests(si)) {
			err = ssdfs_wait_segment_init_end(si);
			if (unlikely(err)) {
				SSDFS_ERR("segment initialization failed: "
					  "seg %llu, err %d\n",
					  si->seg_id, err);
				goto fail_issue_fragment_updates;
			}
		}

		err = ssdfs_segment_update_extent_async(si,
						SSDFS_REQ_ASYNC_NO_FREE,
						&pair2->req);
	}

	if (unlikely(err)) {
		SSDFS_ERR("fail to update extent: "
			  "seg_index %u, err %d\n",
			  seg_index, err);

fail_issue_fragment_updates:
		ssdfs_request_unlock_and_remove_folios(&pair1->req);
		ssdfs_put_request(&pair1->req);
		if (has_backup) {
			ssdfs_request_unlock_and_remove_folios(&pair2->req);
			ssdfs_put_request(&pair2->req);
		}
		goto finish_fragment_update;
	}

	if (i < folio_batch_count(&batch))
		goto define_update_area;

	for (j = 0; j < folio_batch_count(&batch); j++) {
		ssdfs_folio_put(batch.folios[j]);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  batch.folios[j],
			  folio_ref_count(batch.folios[j]));
#endif /* CONFIG_SSDFS_DEBUG */
	}

	folio_index += range_len;

	if (folio_index < tbl->fragment_folios) {
		range_len = min_t(pgoff_t,
			  (pgoff_t)SSDFS_EXTENT_LEN_MAX,
			  (pgoff_t)(tbl->fragment_folios - folio_index));
		end = folio_index + range_len - 1;

		folio_batch_reinit(&batch);
		goto retrive_dirty_folios;
	}

finish_fragment_update:
	if (!err) {
		int new_state = SSDFS_MAPTBL_FRAG_TOWRITE;

		/*
		 * No flush request has been issued: the fragment
		 * has nothing to write. The TOWRITE state means
		 * that flush requests have been issued and need
		 * to be waited and committed. Make the fragment
		 * clean instead.
		 */
		if (fdesc->flush_req_count == 0)
			new_state = SSDFS_MAPTBL_FRAG_INITIALIZED;

		state = atomic_cmpxchg(&fdesc->state,
					SSDFS_MAPTBL_FRAG_DIRTY,
					new_state);
		if (state != SSDFS_MAPTBL_FRAG_DIRTY) {
			err = -ERANGE;
			SSDFS_ERR("invalid fragment state %#x\n", state);
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			atomic64_dec(&tbl->dirty_fragments);
			SSDFS_DBG("fragment %u is under flush: dirty_fragments %lld\n",
				  fragment_index,
				  atomic64_read(&tbl->dirty_fragments));
#endif /* CONFIG_SSDFS_DEBUG */
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment_index %u, state %#x\n",
			  fragment_index,
			  atomic_read(&fdesc->state));
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
		for (j = 0; j < folio_batch_count(&batch); j++) {
			ssdfs_folio_put(batch.folios[j]);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  batch.folios[j],
				  folio_ref_count(batch.folios[j]));
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

	up_write(&fdesc->lock);

	folio_batch_reinit(&batch);

	return err;
}

/*
 * ssdfs_maptbl_issue_fragments_update() - issue update of fragments
 * @tbl: mapping table object
 * @start_fragment: index of start fragment in the dirty bmap
 * @dirty_bmap: bmap of dirty fragments
 *
 * This method tries to find the dirty fragments in @dirty_bmap.
 * It updates the state of every found dirty fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA     - @dirty_bmap doesn't contain the dirty fragments.
 */
static
int ssdfs_maptbl_issue_fragments_update(struct ssdfs_peb_mapping_table *tbl,
					u32 start_fragment,
					unsigned long dirty_bmap)
{
	bool is_bit_found;
	int i = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, start_fragment %u, dirty_bmap %#lx\n",
		  tbl, start_fragment, dirty_bmap);
#endif /* CONFIG_SSDFS_DEBUG */

	if (dirty_bmap == 0) {
		SSDFS_DBG("bmap doesn't contain dirty bits\n");
		return -ENODATA;
	}

	for (i = 0; i < BITS_PER_LONG; i++) {
		is_bit_found = test_bit(i, &dirty_bmap);

		if (!is_bit_found)
			continue;

		err = ssdfs_maptbl_update_fragment(tbl, start_fragment + i);
		if (unlikely(err)) {
			SSDFS_ERR("fail to update fragment: "
				  "fragment_index %u, err %d\n",
				  start_fragment + i, err);
			return err;
		}
	}

	return 0;
}

/*
 * ssdfs_maptbl_flush_dirty_fragments() - find and flush dirty fragments
 * @tbl: mapping table object
 *
 * This method tries to find and to flush all dirty fragments.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_flush_dirty_fragments(struct ssdfs_peb_mapping_table *tbl)
{
	unsigned long *bmap;
	int size;
	unsigned long *found;
	u32 start_fragment;
#ifdef CONFIG_SSDFS_DEBUG
	size_t bytes_count;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p\n", tbl);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_debug_maptbl_object(tbl);

	mutex_lock(&tbl->bmap_lock);

	bmap = tbl->dirty_bmap;

#ifdef CONFIG_SSDFS_DEBUG
	bytes_count = tbl->fragments_count + BITS_PER_LONG - 1;
	bytes_count /= BITS_PER_BYTE;
	print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
				tbl->dirty_bmap, bytes_count);
#endif /* CONFIG_SSDFS_DEBUG */

	size = tbl->fragments_count;
	err = ssdfs_find_first_dirty_fragment(bmap, size, &found);
	if (err == -ENODATA) {
		SSDFS_DBG("maptbl hasn't dirty fragments\n");
		goto finish_flush_dirty_fragments;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find dirty fragments: "
			  "err %d\n",
			  err);
		goto finish_flush_dirty_fragments;
	} else if (!found) {
		err = -ERANGE;
		SSDFS_ERR("invalid bitmap pointer\n");
		goto finish_flush_dirty_fragments;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("bmap %p, found %p\n", bmap, found);

	BUG_ON(((found - bmap) * BITS_PER_LONG) >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	start_fragment = (u32)((found - bmap) * BITS_PER_LONG);

	err = ssdfs_maptbl_issue_fragments_update(tbl, start_fragment,
						  *found);
	if (unlikely(err)) {
		SSDFS_ERR("fail to issue fragments update: "
			  "start_fragment %u, found %#lx, err %d\n",
			  start_fragment, *found, err);
		goto finish_flush_dirty_fragments;
	}

	err = ssdfs_clear_dirty_state(found);
	if (unlikely(err)) {
		SSDFS_ERR("fail to clear dirty state: "
			  "err %d\n",
			  err);
		goto finish_flush_dirty_fragments;
	}

	if ((start_fragment + BITS_PER_LONG) >= tbl->fragments_count)
		goto finish_flush_dirty_fragments;

	size = tbl->fragments_count - (start_fragment + BITS_PER_LONG);
	while (size > 0) {
		err = ssdfs_find_first_dirty_fragment(++found, size, &found);
		if (err == -ENODATA) {
			err = 0;
			goto finish_flush_dirty_fragments;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find dirty fragments: "
				  "err %d\n",
				  err);
			goto finish_flush_dirty_fragments;
		} else if (!found) {
			err = -ERANGE;
			SSDFS_ERR("invalid bitmap pointer\n");
			goto finish_flush_dirty_fragments;
		}

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(((found - bmap) * BITS_PER_LONG) >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

		start_fragment = (u32)((found - bmap) * BITS_PER_LONG);

		err = ssdfs_maptbl_issue_fragments_update(tbl, start_fragment,
							  *found);
		if (unlikely(err)) {
			SSDFS_ERR("fail to issue fragments update: "
				  "start_fragment %u, found %#lx, err %d\n",
				  start_fragment, *found, err);
			goto finish_flush_dirty_fragments;
		}

		err = ssdfs_clear_dirty_state(found);
		if (unlikely(err)) {
			SSDFS_ERR("fail to clear dirty state: "
				  "err %d\n",
				  err);
			goto finish_flush_dirty_fragments;
		}

		size = tbl->fragments_count - (start_fragment + BITS_PER_LONG);
	}

finish_flush_dirty_fragments:
	mutex_unlock(&tbl->bmap_lock);
	return err;
}

/*
 * ssdfs_maptbl_check_request() - check request
 * @fdesc: pointer on fragment descriptor
 * @pair: segment and request objects pair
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
int ssdfs_maptbl_check_request(struct ssdfs_maptbl_fragment_desc *fdesc,
				struct ssdfs_maptbl_flush_pair *pair)
{
	wait_queue_head_t *wq = NULL;
	int number_of_tries = 0;
	int res;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc || !pair);
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("fdesc %p, req %p\n", fdesc, &pair->req);
#endif /* CONFIG_SSDFS_DEBUG */

check_req_state:
	switch (atomic_read(&pair->req.result.state)) {
	case SSDFS_REQ_CREATED:
	case SSDFS_REQ_STARTED:
		wq = &pair->req.private.wait_queue;

		up_write(&fdesc->lock);
		res = wait_event_killable_timeout(*wq,
					has_request_been_executed(&pair->req),
					SSDFS_DEFAULT_TIMEOUT);
		down_write(&fdesc->lock);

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

			if (number_of_tries < SSDFS_MAX_NUMBER_OF_TRIES) {
				number_of_tries++;
				goto check_req_state;
			}

			/* timeout is elapsed */
			err = -ERANGE;
			ptr = &pair->req.private;

			SSDFS_ERR("seg %llu, ino %llu, "
				  "logical_offset %llu, "
				  "cmd %#x, type %#x, "
				  "result.state %#x, "
				  "refs_count %#x\n",
				pair->si->seg_id,
				pair->req.extent.ino,
				pair->req.extent.logical_offset,
				pair->req.private.cmd,
				pair->req.private.type,
				atomic_read(&pair->req.result.state),
				atomic_read(&ptr->refs_count));
			WARN_ON(1);
		}
		break;

	case SSDFS_REQ_FINISHED:
		wq = &pair->si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

		if (request_not_referenced(&pair->req))
			goto finish_check;

		up_write(&fdesc->lock);
		res = wait_event_killable_timeout(*wq,
					    request_not_referenced(&pair->req),
					    SSDFS_DEFAULT_TIMEOUT);
		down_write(&fdesc->lock);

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
			ptr = &pair->req.private;

			SSDFS_ERR("seg %llu, ino %llu, "
				  "logical_offset %llu, "
				  "cmd %#x, type %#x, "
				  "result.state %#x, "
				  "refs_count %#x\n",
				pair->si->seg_id,
				pair->req.extent.ino,
				pair->req.extent.logical_offset,
				pair->req.private.cmd,
				pair->req.private.type,
				atomic_read(&pair->req.result.state),
				atomic_read(&ptr->refs_count));
			WARN_ON(1);
		}
		break;

	case SSDFS_REQ_FAILED:
		err = pair->req.result.err;

		if (!err) {
			SSDFS_ERR("error code is absent: "
				  "req %p, err %d\n",
				  &pair->req, err);
			err = -ERANGE;
		}

		SSDFS_ERR("flush request is failed: "
			  "err %d\n", err);
		goto finish_check;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid result's state %#x\n",
			  atomic_read(&pair->req.result.state));
		goto finish_check;
	}

finish_check:
	return err;
}

/*
 * ssdfs_maptbl_wait_flush_end() - wait flush ending
 * @tbl: mapping table object
 *
 * This method is waiting the end of flush operation.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_wait_flush_end(struct ssdfs_peb_mapping_table *tbl)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_maptbl_flush_pair *pair1 = NULL, *pair2 = NULL;
	bool has_backup;
	u32 fragments_count;
	u32 i, j;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, fragments_count %u\n",
		  tbl, tbl->fragments_count);
#endif /* CONFIG_SSDFS_DEBUG */

	fragments_count = tbl->fragments_count;
	has_backup = atomic_read(&tbl->flags) & SSDFS_MAPTBL_HAS_COPY;

	for (i = 0; i < fragments_count; i++) {
		fdesc = ssdfs_maptbl_fragment_desc(tbl, i);
		if (!fdesc) {
			SSDFS_ERR("fail to get fragment descriptor: "
				  "index %u\n", i);
			return -ERANGE;
		}

		down_write(&fdesc->lock);

		switch (atomic_read(&fdesc->state)) {
		case SSDFS_MAPTBL_FRAG_DIRTY:
			err = -ERANGE;
			SSDFS_ERR("found unprocessed dirty fragment: "
				  "index %d\n", i);
			goto finish_fragment_processing;

		case SSDFS_MAPTBL_FRAG_TOWRITE:
			for (j = 0; j < fdesc->flush_req_count; j++) {
				pair1 = &fdesc->flush_pair1[j];
				pair2 = &fdesc->flush_pair2[j];

				err = ssdfs_maptbl_check_request(fdesc, pair1);
				if (unlikely(err)) {
					SSDFS_ERR("flush request failed: "
						  "err %d\n", err);
					goto finish_fragment_processing;
				}

				if (!has_backup)
					continue;

				err = ssdfs_maptbl_check_request(fdesc, pair2);
				if (unlikely(err)) {
					SSDFS_ERR("flush request failed: "
						  "err %d\n", err);
					goto finish_fragment_processing;
				}
			}
			break;

		default:
			/* do nothing */
			break;
		}

finish_fragment_processing:
		up_write(&fdesc->lock);

		if (unlikely(err))
			return err;
	}

	return 0;
}

/*
 * __ssdfs_maptbl_commit_logs() - issue commit log requests
 * @tbl: mapping table object
 * @fdesc: pointer on fragment descriptor
 * @fragment_index: index of fragment in the array
 *
 * This method tries to issue the commit log requests.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_maptbl_commit_logs(struct ssdfs_peb_mapping_table *tbl,
				struct ssdfs_maptbl_fragment_desc *fdesc,
				u32 fragment_index)
{
	struct ssdfs_maptbl_flush_pair *pair1 = NULL, *pair2 = NULL;
	struct ssdfs_segment_info *si;
	struct folio *folio;
	void *kaddr;
	u64 ino = SSDFS_MAPTBL_INO;
	int state;
	bool has_backup;
	pgoff_t area_start;
	pgoff_t area_size, processed_folios;
	u64 offset;
	u16 seg_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("maptbl %p, fragment_index %u\n",
		  tbl, fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */

	has_backup = atomic_read(&tbl->flags) & SSDFS_MAPTBL_HAS_COPY;

	state = atomic_read(&fdesc->state);
	if (state != SSDFS_MAPTBL_FRAG_TOWRITE) {
		SSDFS_ERR("fragment isn't under flush: state %#x\n",
			  state);
		return -ERANGE;
	}

	area_start = 0;
	area_size = min_t(pgoff_t,
			  (pgoff_t)SSDFS_EXTENT_LEN_MAX,
			  (pgoff_t)tbl->fragment_folios);
	processed_folios = 0;

	fdesc->flush_req_count = 0;

	/* one request per SSDFS_EXTENT_LEN_MAX folios */
	err = ssdfs_reserve_flush_reqs_array(fdesc,
				DIV_ROUND_UP(tbl->fragment_folios,
					     SSDFS_EXTENT_LEN_MAX));
	if (unlikely(err)) {
		SSDFS_ERR("fail to reserve the reqs array: err %d\n", err);
		return err;
	}

	do {
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(area_size == 0);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_check_flush_reqs_array(fdesc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get flush request: err %d\n", err);
			/* previous requests have been issued already */
			pair1 = pair2 = NULL;
			goto finish_issue_commit_request;
		}

		pair1 = &fdesc->flush_pair1[fdesc->flush_req_count];
		pair2 = &fdesc->flush_pair2[fdesc->flush_req_count];
		fdesc->flush_req_count++;

		ssdfs_request_init(&pair1->req, tbl->fsi->pagesize);
		ssdfs_get_request(&pair1->req);
		if (has_backup) {
			ssdfs_request_init(&pair2->req, tbl->fsi->pagesize);
			ssdfs_get_request(&pair2->req);
		}

		offset = area_start * tbl->fsi->pagesize;
		offset += fragment_index * tbl->fragment_bytes;

		ssdfs_request_prepare_logical_extent(ino, offset,
						     0, 0, 0, &pair1->req);
		if (has_backup) {
			ssdfs_request_prepare_logical_extent(ino,
							     offset,
							     0, 0, 0,
							     &pair2->req);
		}

		folio = ssdfs_folio_array_get_folio_locked(&fdesc->array,
							   area_start);
		if (IS_ERR_OR_NULL(folio)) {
			err = folio == NULL ? -ERANGE : PTR_ERR(folio);
			SSDFS_ERR("fail to get folio: "
				  "index %lu, err %d\n",
				  area_start, err);
			goto finish_issue_commit_request;
		}

		kaddr = kmap_local_folio(folio, 0);
		err = ssdfs_maptbl_define_volume_extent(tbl, &pair1->req, kaddr,
							area_start, area_size,
							&seg_index);
		kunmap_local(kaddr);

		ssdfs_folio_unlock(folio);
		ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

		if (unlikely(err)) {
			SSDFS_ERR("fail to define volume extent: "
				  "err %d\n",
				  err);
			goto finish_issue_commit_request;
		}

		if (has_backup) {
			ssdfs_memcpy(&pair2->req.place,
				     0, sizeof(struct ssdfs_volume_extent),
				     &pair1->req.place,
				     0, sizeof(struct ssdfs_volume_extent),
				     sizeof(struct ssdfs_volume_extent));
		}

		si = ssdfs_maptbl_segment(tbl, SSDFS_MAIN_MAPTBL_SEG, seg_index);
		if (!si) {
			err = -ERANGE;
			SSDFS_ERR("fail to get segment object: "
				  "seg_index %u\n", seg_index);
			goto finish_issue_commit_request;
		}
		pair1->si = si;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("commit logs: seg %llu\n", si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */

		if (!is_ssdfs_segment_ready_for_requests(si)) {
			err = ssdfs_wait_segment_init_end(si);
			if (unlikely(err)) {
				SSDFS_ERR("segment initialization failed: "
					  "seg %llu, err %d\n",
					  si->seg_id, err);
				goto finish_issue_commit_request;
			}
		}

		err = ssdfs_segment_commit_log_async(si,
						SSDFS_REQ_ASYNC_NO_FREE,
						&pair1->req);

		if (!err && has_backup) {
			si = ssdfs_maptbl_segment(tbl, SSDFS_COPY_MAPTBL_SEG,
						  seg_index);
			if (!si) {
				err = -ERANGE;
				SSDFS_ERR("copy of maptbl doesn't exist\n");
				goto finish_issue_commit_request;
			}

			pair2->si = si;

			if (!is_ssdfs_segment_ready_for_requests(si)) {
				err = ssdfs_wait_segment_init_end(si);
				if (unlikely(err)) {
					SSDFS_ERR("segment initialization failed: "
						  "seg %llu, err %d\n",
						  si->seg_id, err);
					goto finish_issue_commit_request;
				}
			}

			err = ssdfs_segment_commit_log_async(si,
						SSDFS_REQ_ASYNC_NO_FREE,
						&pair2->req);
		}

		if (unlikely(err)) {
			SSDFS_ERR("fail to update extent: "
				  "seg_index %u, err %d\n",
				  seg_index, err);
			goto finish_issue_commit_request;
		}

		area_start += area_size;
		processed_folios += area_size;
		area_size = min_t(pgoff_t,
				  (pgoff_t)SSDFS_EXTENT_LEN_MAX,
				  (pgoff_t)(tbl->fragment_folios -
					    processed_folios));
	} while (processed_folios < tbl->fragment_folios);

finish_issue_commit_request:
	if (err && pair1) {
		ssdfs_put_request(&pair1->req);
		if (has_backup && pair2)
			ssdfs_put_request(&pair2->req);
	}

	return err;
}

/*
 * ssdfs_maptbl_commit_logs() - issue commit log requests
 * @tbl: mapping table object
 *
 * This method tries to issue the commit log requests.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_commit_logs(struct ssdfs_peb_mapping_table *tbl)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	u32 fragments_count;
	bool has_backup;
	u32 i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, fragments_count %u\n",
		  tbl, tbl->fragments_count);
#endif /* CONFIG_SSDFS_DEBUG */

	fragments_count = tbl->fragments_count;
	has_backup = atomic_read(&tbl->flags) & SSDFS_MAPTBL_HAS_COPY;

	for (i = 0; i < fragments_count; i++) {
		fdesc = ssdfs_maptbl_fragment_desc(tbl, i);
		if (!fdesc) {
			SSDFS_ERR("fail to get fragment descriptor: "
				  "index %u\n", i);
			return -ERANGE;
		}

		down_write(&fdesc->lock);

		switch (atomic_read(&fdesc->state)) {
		case SSDFS_MAPTBL_FRAG_DIRTY:
			err = -ERANGE;
			SSDFS_ERR("found unprocessed dirty fragment: "
				  "index %d\n", i);
			goto finish_fragment_processing;

		case SSDFS_MAPTBL_FRAG_TOWRITE:
			err = __ssdfs_maptbl_commit_logs(tbl, fdesc, i);
			if (unlikely(err)) {
				SSDFS_ERR("fail to commit logs: "
					  "fragment_index %u, err %d\n",
					  i, err);
				goto finish_fragment_processing;
			}
			break;

		default:
			/* do nothing */
			break;
		}

finish_fragment_processing:
		up_write(&fdesc->lock);

		if (unlikely(err))
			return err;
	}

	return 0;
}

/*
 * ssdfs_maptbl_wait_commit_logs_end() - wait commit logs ending
 * @tbl: mapping table object
 *
 * This method is waiting the end of commit logs operation.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_wait_commit_logs_end(struct ssdfs_peb_mapping_table *tbl)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_maptbl_flush_pair *pair1 = NULL, *pair2 = NULL;
	bool has_backup;
	u32 fragments_count;
	int state;
	u32 i, j;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, fragments_count %u\n",
		  tbl, tbl->fragments_count);
#endif /* CONFIG_SSDFS_DEBUG */

	fragments_count = tbl->fragments_count;
	has_backup = atomic_read(&tbl->flags) & SSDFS_MAPTBL_HAS_COPY;

	for (i = 0; i < fragments_count; i++) {
		fdesc = ssdfs_maptbl_fragment_desc(tbl, i);
		if (!fdesc) {
			SSDFS_ERR("fail to get fragment descriptor: "
				  "index %u\n", i);
			return -ERANGE;
		}

		down_write(&fdesc->lock);

		switch (atomic_read(&fdesc->state)) {
		case SSDFS_MAPTBL_FRAG_DIRTY:
			err = -ERANGE;
			SSDFS_ERR("found unprocessed dirty fragment: "
				  "index %d\n", i);
			goto finish_fragment_processing;

		case SSDFS_MAPTBL_FRAG_TOWRITE:
			for (j = 0; j < fdesc->flush_req_count; j++) {
				pair1 = &fdesc->flush_pair1[j];
				pair2 = &fdesc->flush_pair2[j];

				err = ssdfs_maptbl_check_request(fdesc, pair1);
				if (unlikely(err)) {
					SSDFS_ERR("flush request failed: "
						  "err %d\n", err);
					goto finish_fragment_processing;
				}

				if (!has_backup)
					continue;

				err = ssdfs_maptbl_check_request(fdesc, pair2);
				if (unlikely(err)) {
					SSDFS_ERR("flush request failed: "
						  "err %d\n", err);
					goto finish_fragment_processing;
				}
			}

			state = atomic_cmpxchg(&fdesc->state,
						SSDFS_MAPTBL_FRAG_TOWRITE,
						SSDFS_MAPTBL_FRAG_INITIALIZED);
			if (state != SSDFS_MAPTBL_FRAG_TOWRITE) {
				err = -ERANGE;
				SSDFS_ERR("invalid fragment state %#x\n",
					  state);
				goto finish_fragment_processing;;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment_index %u, state %#x\n",
				  i,
				  atomic_read(&fdesc->state));
#endif /* CONFIG_SSDFS_DEBUG */
			break;

		default:
			/* do nothing */
			break;
		}

finish_fragment_processing:
		up_write(&fdesc->lock);

		if (unlikely(err))
			return err;
	}

	return 0;
}

/*
 * ssdfs_maptbl_fragment_folios() - number of memory folios in fragment
 * @tbl: mapping table object
 * @fdesc: fragment descriptor (can be NULL)
 *
 * The flush operation writes the dirty folios of fragment's
 * folio array (in the range of tbl->fragment_folios). Every folio
 * of the array is set dirty if fragment is dirty. So, the count of
 * folios in the array is the size of fragment's flush. If fragment
 * is not initialized yet, then the size is calculated by means of
 * fragment's geometry.
 */
static inline
u32 ssdfs_maptbl_fragment_folios(struct ssdfs_peb_mapping_table *tbl,
				 struct ssdfs_maptbl_fragment_desc *fdesc)
{
	unsigned long folios;

	if (!fdesc)
		return tbl->fragment_folios;

	folios = READ_ONCE(fdesc->array.folios_count);
	if (folios == 0) {
		folios = fdesc->lebtbl_pages;
		folios += (u32)fdesc->stripe_pages * tbl->stripes_per_fragment;
	}

	return (u32)min_t(unsigned long, folios, tbl->fragment_folios);
}

/*
 * ssdfs_maptbl_estimate_flush_blocks() - estimate flush size of maptbl's PEB
 * @tbl: mapping table object
 * @fragment_index: index of fragment
 *
 * This method estimates how many logical blocks the next flush
 * operation of mapping table will write into the PEB that keeps
 * the fragment. Every PEB of mapping table's segment keeps
 * @fragments_per_peb sequential fragments. A dirty fragment is
 * always flushed completely (all its folios are dirty).
 * The estimation is the size of all dirty fragments of the PEB
 * plus the margin of one fragment. The margin covers a clean
 * fragment that can be dirtied during the flush operation
 * (for example, by start of migration of mapping table's PEB).
 * The upper bound of any flush is the size of all fragments
 * of the PEB.
 *
 * RETURN: estimated count of logical blocks (0 if unknown).
 */
static
u32 ssdfs_maptbl_estimate_flush_blocks(struct ssdfs_peb_mapping_table *tbl,
					u32 fragment_index)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	u32 start_fragment, end_fragment;
	u32 fragment_blocks;
	u32 full_blocks = 0;
	u32 flush_blocks = 0;
	u32 i;

	if (!tbl || tbl->fragments_per_peb == 0 ||
	    fragment_index >= tbl->fragments_count)
		return 0;

	start_fragment = fragment_index;
	start_fragment -= fragment_index % tbl->fragments_per_peb;
	end_fragment = min_t(u32, start_fragment + tbl->fragments_per_peb,
			     tbl->fragments_count);

	for (i = start_fragment; i < end_fragment; i++) {
		fdesc = ssdfs_maptbl_fragment_desc(tbl, i);
		fragment_blocks = ssdfs_maptbl_fragment_folios(tbl, fdesc);

		full_blocks += fragment_blocks;

		if (fdesc &&
		    atomic_read(&fdesc->state) == SSDFS_MAPTBL_FRAG_DIRTY)
			flush_blocks += fragment_blocks;
	}

	/* margin: fragment can be dirtied during the flush */
	flush_blocks += tbl->fragment_folios;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fragment_index %u, full_blocks %u, flush_blocks %u\n",
		  fragment_index, full_blocks, flush_blocks);
#endif /* CONFIG_SSDFS_DEBUG */

	return min_t(u32, flush_blocks, full_blocks);
}

/*
 * __ssdfs_maptbl_prepare_migration() - issue prepare migration requests
 * @tbl: mapping table object
 * @fdesc: pointer on fragment descriptor
 * @fragment_index: index of fragment in the array
 *
 * This method tries to issue prepare migration requests.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_maptbl_prepare_migration(struct ssdfs_peb_mapping_table *tbl,
				     struct ssdfs_maptbl_fragment_desc *fdesc,
				     u32 fragment_index)
{
	struct ssdfs_maptbl_flush_pair *pair1 = NULL, *pair2 = NULL;
	struct ssdfs_segment_info *si;
	struct folio *folio;
	void *kaddr;
	u64 ino = SSDFS_MAPTBL_INO;
	bool has_backup;
	pgoff_t area_start;
	pgoff_t area_size, processed_folios;
	u64 offset;
	u16 seg_index;
	u32 flush_blocks;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("maptbl %p, fragment_index %u\n",
		  tbl, fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */

	has_backup = atomic_read(&tbl->flags) & SSDFS_MAPTBL_HAS_COPY;

	area_start = 0;
	area_size = min_t(pgoff_t,
			  (pgoff_t)SSDFS_EXTENT_LEN_MAX,
			  (pgoff_t)tbl->fragment_folios);
	processed_folios = 0;

	fdesc->flush_req_count = 0;

	/* one request per SSDFS_EXTENT_LEN_MAX folios */
	err = ssdfs_reserve_flush_reqs_array(fdesc,
				DIV_ROUND_UP(tbl->fragment_folios,
					     SSDFS_EXTENT_LEN_MAX));
	if (unlikely(err)) {
		SSDFS_ERR("fail to reserve the reqs array: err %d\n", err);
		return err;
	}

	do {
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(area_size == 0);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_check_flush_reqs_array(fdesc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get flush request: err %d\n", err);
			/* previous requests have been issued already */
			pair1 = pair2 = NULL;
			goto finish_issue_prepare_migration_request;
		}

		pair1 = &fdesc->flush_pair1[fdesc->flush_req_count];
		pair2 = &fdesc->flush_pair2[fdesc->flush_req_count];
		fdesc->flush_req_count++;

		ssdfs_request_init(&pair1->req, tbl->fsi->pagesize);
		ssdfs_get_request(&pair1->req);
		if (has_backup) {
			ssdfs_request_init(&pair2->req, tbl->fsi->pagesize);
			ssdfs_get_request(&pair2->req);
		}

		offset = area_start * tbl->fsi->pagesize;
		offset += fragment_index * tbl->fragment_bytes;

		ssdfs_request_prepare_logical_extent(ino, offset,
						     0, 0, 0, &pair1->req);
		if (has_backup) {
			ssdfs_request_prepare_logical_extent(ino,
							     offset,
							     0, 0, 0,
							     &pair2->req);
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("area_start %lu, area_size %lu, "
			  "processed_folios %lu, tbl->fragment_folios %u\n",
			  area_start, area_size, processed_folios,
			  tbl->fragment_folios);
#endif /* CONFIG_SSDFS_DEBUG */

		folio = ssdfs_folio_array_get_folio_locked(&fdesc->array,
							   area_start);
		if (IS_ERR_OR_NULL(folio)) {
			err = folio == NULL ? -ERANGE : PTR_ERR(folio);
			SSDFS_ERR("fail to get folio: "
				  "index %lu, err %d\n",
				  area_start, err);
			goto finish_issue_prepare_migration_request;
		}

		kaddr = kmap_local_folio(folio, 0);
		err = ssdfs_maptbl_define_volume_extent(tbl, &pair1->req, kaddr,
							area_start, area_size,
							&seg_index);
		kunmap_local(kaddr);

		ssdfs_folio_unlock(folio);
		ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

		if (unlikely(err)) {
			SSDFS_ERR("fail to define volume extent: "
				  "err %d\n",
				  err);
			goto finish_issue_prepare_migration_request;
		}

		if (has_backup) {
			ssdfs_memcpy(&pair2->req.place,
				     0, sizeof(struct ssdfs_volume_extent),
				     &pair1->req.place,
				     0, sizeof(struct ssdfs_volume_extent),
				     sizeof(struct ssdfs_volume_extent));
		}

		si = ssdfs_maptbl_segment(tbl, SSDFS_MAIN_MAPTBL_SEG, seg_index);
		if (!si) {
			err = -ERANGE;
			SSDFS_ERR("fail to get segment object: "
				  "seg_index %u\n", seg_index);
			goto finish_issue_prepare_migration_request;
		}
		pair1->si = si;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start migration now: seg %llu\n", si->seg_id);
#endif /* CONFIG_SSDFS_DEBUG */

		if (!is_ssdfs_segment_ready_for_requests(si)) {
			err = ssdfs_wait_segment_init_end(si);
			if (unlikely(err)) {
				SSDFS_ERR("segment initialization failed: "
					  "seg %llu, err %d\n",
					  si->seg_id, err);
				goto finish_issue_prepare_migration_request;
			}
		}

		flush_blocks = ssdfs_maptbl_estimate_flush_blocks(tbl,
								  fragment_index);
		pair1->req.private.flush_blocks = flush_blocks;

		err = ssdfs_segment_prepare_migration_async(si,
						SSDFS_REQ_ASYNC_NO_FREE,
						&pair1->req);
		if (!err && has_backup) {
			si = ssdfs_maptbl_segment(tbl, SSDFS_COPY_MAPTBL_SEG,
						  seg_index);
			if (!si) {
				err = -ERANGE;
				SSDFS_ERR("copy of maptbl doesn't exist\n");
				goto finish_issue_prepare_migration_request;
			}

			pair2->si = si;

			if (!is_ssdfs_segment_ready_for_requests(si)) {
				err = ssdfs_wait_segment_init_end(si);
				if (unlikely(err)) {
					SSDFS_ERR("segment initialization failed: "
						  "seg %llu, err %d\n",
						  si->seg_id, err);
					goto finish_issue_prepare_migration_request;
				}
			}

			pair2->req.private.flush_blocks = flush_blocks;

			err = ssdfs_segment_prepare_migration_async(si,
						SSDFS_REQ_ASYNC_NO_FREE,
						&pair2->req);
		}

		if (unlikely(err)) {
			SSDFS_ERR("fail to update extent: "
				  "seg_index %u, err %d\n",
				  seg_index, err);
			goto finish_issue_prepare_migration_request;
		}

		area_start += area_size;
		processed_folios += area_size;
		area_size = min_t(pgoff_t,
				  (pgoff_t)SSDFS_EXTENT_LEN_MAX,
				  (pgoff_t)(tbl->fragment_folios -
					    processed_folios));
	} while (processed_folios < tbl->fragment_folios);

finish_issue_prepare_migration_request:
	if (err && pair1) {
		ssdfs_put_request(&pair1->req);
		if (has_backup && pair2)
			ssdfs_put_request(&pair2->req);
	}

	return err;
}

/*
 * ssdfs_maptbl_prepare_migration() - issue prepare migration requests
 * @tbl: mapping table object
 *
 * This method tries to issue prepare migration requests.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_prepare_migration(struct ssdfs_peb_mapping_table *tbl)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	u32 fragments_count;
	int state;
	u32 i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, fragments_count %u\n",
		  tbl, tbl->fragments_count);
#endif /* CONFIG_SSDFS_DEBUG */

	fragments_count = tbl->fragments_count;

	for (i = 0; i < fragments_count; i++) {
		fdesc = ssdfs_maptbl_fragment_desc(tbl, i);
		if (!fdesc) {
			SSDFS_ERR("fail to get fragment descriptor: "
				  "index %u\n", i);
			return -ERANGE;
		}

		state = atomic_read(&fdesc->state);
		if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
			SSDFS_ERR("fragment is corrupted: index %u\n",
				  i);
			return -EFAULT;
		} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
			struct completion *end = &fdesc->init_end;

			up_read(&tbl->tbl_lock);

			err = SSDFS_WAIT_COMPLETION(end);
			if (unlikely(err)) {
				SSDFS_ERR("maptbl's fragment init failed: "
					  "index %u\n", i);
				return -ERANGE;
			}

			down_read(&tbl->tbl_lock);
		}

		state = atomic_read(&fdesc->state);
		switch (state) {
		case SSDFS_MAPTBL_FRAG_INITIALIZED:
		case SSDFS_MAPTBL_FRAG_DIRTY:
			/* expected state */
			break;

		case SSDFS_MAPTBL_FRAG_CREATED:
		case SSDFS_MAPTBL_FRAG_INIT_FAILED:
			SSDFS_WARN("fragment is not initialized: "
				   "index %u, state %#x\n",
				   i, state);
			return -EFAULT;

		default:
			SSDFS_WARN("unexpected fragment state: "
				   "index %u, state %#x\n",
				   i, atomic_read(&fdesc->state));
			return -ERANGE;
		}

		down_write(&fdesc->lock);
		err = __ssdfs_maptbl_prepare_migration(tbl, fdesc, i);
		up_write(&fdesc->lock);

		if (unlikely(err)) {
			SSDFS_ERR("fail to prepare migration: "
				  "fragment_index %u, err %d\n",
				  i, err);
			return err;
		}
	}

	return 0;
}

/*
 * ssdfs_maptbl_wait_prepare_migration_end() - wait migration preparation ending
 * @tbl: mapping table object
 *
 * This method is waiting the end of migration preparation operation.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_wait_prepare_migration_end(struct ssdfs_peb_mapping_table *tbl)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_maptbl_flush_pair *pair1 = NULL, *pair2 = NULL;
	bool has_backup;
	u32 fragments_count;
	u32 i, j;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, fragments_count %u\n",
		  tbl, tbl->fragments_count);
#endif /* CONFIG_SSDFS_DEBUG */

	fragments_count = tbl->fragments_count;
	has_backup = atomic_read(&tbl->flags) & SSDFS_MAPTBL_HAS_COPY;

	for (i = 0; i < fragments_count; i++) {
		fdesc = ssdfs_maptbl_fragment_desc(tbl, i);
		if (!fdesc) {
			SSDFS_ERR("fail to get fragment descriptor: "
				  "index %u\n", i);
			return -ERANGE;
		}

		down_write(&fdesc->lock);

		for (j = 0; j < fdesc->flush_req_count; j++) {
			pair1 = &fdesc->flush_pair1[j];
			pair2 = &fdesc->flush_pair2[j];

			err = ssdfs_maptbl_check_request(fdesc, pair1);
			if (unlikely(err)) {
				SSDFS_ERR("flush request failed: "
					  "err %d\n", err);
				goto finish_fragment_processing;
			}

			if (!has_backup)
				continue;

			err = ssdfs_maptbl_check_request(fdesc, pair2);
			if (unlikely(err)) {
				SSDFS_ERR("flush request failed: "
					  "err %d\n", err);
				goto finish_fragment_processing;
			}
		}

finish_fragment_processing:
		up_write(&fdesc->lock);

		if (unlikely(err))
			return err;
	}

	return 0;
}

static
int ssdfs_maptbl_create_checkpoint(struct ssdfs_peb_mapping_table *tbl)
{
#ifdef CONFIG_SSDFS_DEBUG
	/* TODO: implement */
	SSDFS_DBG("TODO: implement %s\n", __func__);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_maptbl_flush() - flush dirty mapping table object
 * @tbl: mapping table object
 *
 * This method tries to flush dirty mapping table object.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - mapping table is corrupted.
 */
int ssdfs_maptbl_flush(struct ssdfs_peb_mapping_table *tbl)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("maptbl %p\n", tbl);
#else
	SSDFS_DBG("maptbl %p\n", tbl);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	reinit_completion(&tbl->flush_end);

	/*
	 * This flag should be not included into the header.
	 * The flag is used only during flush operation.
	 * The inclusion of the flag in the on-disk layout's
	 * state means the volume corruption.
	 */
	atomic_or(SSDFS_MAPTBL_UNDER_FLUSH, &tbl->flags);
	atomic_or(SSDFS_MAPTBL_START_MIGRATION, &tbl->flags);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("prepare migration\n");
#endif /* CONFIG_SSDFS_DEBUG */

	down_read(&tbl->tbl_lock);

	err = ssdfs_maptbl_prepare_migration(tbl);
	if (unlikely(err)) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to prepare migration: err %d\n",
				err);
		goto finish_prepare_migration;
	}

	err = ssdfs_maptbl_wait_prepare_migration_end(tbl);
	if (unlikely(err)) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to prepare migration: err %d\n",
				err);
		goto finish_prepare_migration;
	}

finish_prepare_migration:
	up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finish prepare migration\n");
#endif /* CONFIG_SSDFS_DEBUG */

	atomic_and(~SSDFS_MAPTBL_START_MIGRATION, &tbl->flags);

	if (unlikely(err))
		goto finish_maptbl_flush;

	down_write(&tbl->tbl_lock);

	ssdfs_sb_maptbl_header_correct_state(tbl);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("flush dirty fragments\n");
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_maptbl_flush_dirty_fragments(tbl);
	if (err == -ENODATA) {
		err = 0;
		up_write(&tbl->tbl_lock);
		SSDFS_DBG("maptbl hasn't dirty fragments\n");
		goto finish_maptbl_flush;
	} else if (unlikely(err)) {
		up_write(&tbl->tbl_lock);
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to flush maptbl: err %d\n",
				err);
		goto finish_maptbl_flush;
	}

	err = ssdfs_maptbl_wait_flush_end(tbl);
	if (unlikely(err)) {
		up_write(&tbl->tbl_lock);
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to flush maptbl: err %d\n",
				err);
		goto finish_maptbl_flush;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finish flush dirty fragments\n");

	SSDFS_DBG("commit logs\n");
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_maptbl_commit_logs(tbl);
	if (unlikely(err)) {
		up_write(&tbl->tbl_lock);
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to flush maptbl: err %d\n",
				err);
		goto finish_maptbl_flush;
	}

	err = ssdfs_maptbl_wait_commit_logs_end(tbl);
	if (unlikely(err)) {
		up_write(&tbl->tbl_lock);
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to flush maptbl: err %d\n",
				err);
		goto finish_maptbl_flush;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finish commit logs\n");

	if (atomic64_read(&tbl->dirty_fragments) != 0) {
		SSDFS_ERR("invalid state: dirty_fragments %lld\n",
			  atomic64_read(&tbl->dirty_fragments));
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	downgrade_write(&tbl->tbl_lock);

	err = ssdfs_maptbl_create_checkpoint(tbl);
	if (unlikely(err)) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to create maptbl's checkpoint: "
				"err %d\n",
				err);
	}

	up_read(&tbl->tbl_lock);

finish_maptbl_flush:
	atomic_and(~SSDFS_MAPTBL_UNDER_FLUSH, &tbl->flags);
	complete_all(&tbl->flush_end);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

int ssdfs_maptbl_resize(struct ssdfs_peb_mapping_table *tbl,
			u64 new_pebs_count)
{
	/* TODO: implement */
	SSDFS_WARN("TODO: implement %s\n", __func__);
	return -ENOSYS;
}

/*
 * ssdfs_maptbl_get_peb_descriptor() - retrieve PEB descriptor
 * @fdesc: fragment descriptor
 * @index: index of PEB descriptor in the PEB table
 * @peb_id: pointer on PEB ID value [out]
 * @peb_desc: pointer on PEB descriptor value [out]
 *
 * This method tries to extract PEB ID and PEB descriptor
 * for the index of PEB descriptor in the PEB table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_get_peb_descriptor(struct ssdfs_maptbl_fragment_desc *fdesc,
				    u16 index, u64 *peb_id,
				    struct ssdfs_peb_descriptor *peb_desc)
{
	struct ssdfs_peb_descriptor *ptr;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc || !peb_id || !peb_desc);
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("fdesc %p, index %u, peb_id %p, peb_desc %p\n",
		  fdesc, index, peb_id, peb_desc);
#endif /* CONFIG_SSDFS_DEBUG */

	*peb_id = U64_MAX;
	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	*peb_id = GET_PEB_ID(kaddr, item_index);
	if (*peb_id == U64_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to define peb_id: "
			  "folio_index %lu, item_index %u\n",
			  folio_index, item_index);
		goto finish_folio_processing;
	}

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	ssdfs_memcpy(peb_desc,
		     0, sizeof(struct ssdfs_peb_descriptor),
		     ptr,
		     0, sizeof(struct ssdfs_peb_descriptor),
		     sizeof(struct ssdfs_peb_descriptor));

finish_folio_processing:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * GET_LEB_DESCRIPTOR() - retrieve LEB descriptor
 * @kaddr: pointer on memory page's content
 * @leb_id: LEB ID number
 *
 * This method tries to return the pointer on
 * LEB descriptor for @leb_id.
 *
 * RETURN:
 * [success] - pointer on LEB descriptor
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static inline
struct ssdfs_leb_descriptor *GET_LEB_DESCRIPTOR(void *kaddr, u64 leb_id)
{
	struct ssdfs_leb_table_fragment_header *hdr;
	u64 start_leb;
	u16 lebs_count;
	u64 leb_id_diff;
	u32 leb_desc_off;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!kaddr);

	SSDFS_DBG("kaddr %p, leb_id %llu\n",
		  kaddr, leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	hdr = (struct ssdfs_leb_table_fragment_header *)kaddr;

	if (le16_to_cpu(hdr->magic) != SSDFS_LEB_TABLE_MAGIC) {
		SSDFS_ERR("corrupted page\n");
		return ERR_PTR(-ERANGE);
	}

	start_leb = le64_to_cpu(hdr->start_leb);
	lebs_count = le16_to_cpu(hdr->lebs_count);

	if (leb_id < start_leb ||
	    leb_id >= (start_leb + lebs_count)) {
		SSDFS_ERR("corrupted page: "
			  "leb_id %llu, start_leb %llu, lebs_count %u\n",
			  leb_id, start_leb, lebs_count);
		return ERR_PTR(-ERANGE);
	}

	leb_id_diff = leb_id - start_leb;
	leb_desc_off = SSDFS_LEBTBL_FRAGMENT_HDR_SIZE;
	leb_desc_off += leb_id_diff * sizeof(struct ssdfs_leb_descriptor);

	if (leb_desc_off >= PAGE_SIZE) {
		SSDFS_ERR("invalid offset %u\n", leb_desc_off);
		return ERR_PTR(-ERANGE);
	}

	return (struct ssdfs_leb_descriptor *)((u8 *)kaddr + leb_desc_off);
}

/*
 * LEBTBL_FOLIO_INDEX() - define LEB table's folio index
 * @fdesc: fragment descriptor
 * @leb_id: LEB identification number
 *
 * RETURN:
 * [success] - folio index.
 * [failure] - ULONG_MAX.
 */
static inline
pgoff_t LEBTBL_FOLIO_INDEX(struct ssdfs_maptbl_fragment_desc *fdesc,
			   u64 leb_id)
{
	u64 leb_id_diff;
	pgoff_t folio_index;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, leb_id %llu\n",
		  fdesc, leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	if (leb_id < fdesc->start_leb ||
	    leb_id >= (fdesc->start_leb + fdesc->lebs_count)) {
		SSDFS_ERR("invalid leb_id: leb_id %llu, "
			  "start_leb %llu, lebs_count %u\n",
			  leb_id, fdesc->start_leb, fdesc->lebs_count);
		return ULONG_MAX;
	}

	leb_id_diff = leb_id - fdesc->start_leb;
	folio_index = (pgoff_t)(leb_id_diff / fdesc->lebs_per_page);

	if (folio_index >= fdesc->lebtbl_pages) {
		SSDFS_ERR("folio_index %lu >= fdesc->lebtbl_pages %u\n",
			  folio_index, fdesc->lebtbl_pages);
		return ULONG_MAX;
	}

	return folio_index;
}

/*
 * ssdfs_maptbl_get_leb_descriptor() - retrieve LEB descriptor
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 * @leb_desc: pointer on LEB descriptor value [out]
 *
 * This method tries to extract LEB descriptor
 * for the LEB ID number.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_get_leb_descriptor(struct ssdfs_maptbl_fragment_desc *fdesc,
				    u64 leb_id,
				    struct ssdfs_leb_descriptor *leb_desc)
{
	struct ssdfs_leb_descriptor *ptr;
	pgoff_t folio_index;
	struct folio *folio;
	void *kaddr;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc || !leb_desc);
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("fdesc %p, leb_id %llu, leb_desc %p\n",
		  fdesc, leb_id, leb_desc);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = LEBTBL_FOLIO_INDEX(fdesc, leb_id);
	if (folio_index == ULONG_MAX) {
		SSDFS_ERR("fail to define folio_index: "
			  "leb_id %llu\n",
			  leb_id);
		return -ERANGE;
	}

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_LEB_DESCRIPTOR(kaddr, leb_id);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get leb_descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_folio_processing;
	}

	ssdfs_memcpy(leb_desc,
		     0, sizeof(struct ssdfs_leb_descriptor),
		     ptr,
		     0, sizeof(struct ssdfs_leb_descriptor),
		     sizeof(struct ssdfs_leb_descriptor));

finish_folio_processing:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * FRAGMENT_INDEX() - define fragment index
 * @tbl: pointer on mapping table object
 * @leb_id: LEB ID number
 *
 * RETURN:
 * [success] - fragment index.
 * [failure] - U32_MAX.
 */
static inline
u32 FRAGMENT_INDEX(struct ssdfs_peb_mapping_table *tbl, u64 leb_id)
{
	u32 fragment_index;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, leb_id %llu\n",
		  tbl, leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	if (leb_id >= tbl->lebs_count) {
		SSDFS_ERR("leb_id %llu >= tbl->lebs_count %llu\n",
			  leb_id, tbl->lebs_count);
		return U32_MAX;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(div_u64(leb_id, tbl->lebs_per_fragment) >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	fragment_index = (u32)div_u64(leb_id, tbl->lebs_per_fragment);
	if (fragment_index >= tbl->fragments_count) {
		SSDFS_ERR("fragment_index %u >= tbl->fragments_count %u\n",
			  fragment_index, tbl->fragments_count);
		return U32_MAX;
	}

	return fragment_index;
}

/*
 * ssdfs_maptbl_get_fragment_descriptor() - get fragment descriptor
 * @tbl: pointer on mapping table object
 * @leb_id: LEB ID number
 *
 * RETURN:
 * [success] - pointer on fragment descriptor.
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
struct ssdfs_maptbl_fragment_desc *
ssdfs_maptbl_get_fragment_descriptor(struct ssdfs_peb_mapping_table *tbl,
				     u64 leb_id)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	u32 fragment_index = FRAGMENT_INDEX(tbl, leb_id);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("leb_id %llu, fragment index %u\n",
		  leb_id, fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (fragment_index == U32_MAX) {
		SSDFS_ERR("invalid fragment_index: leb_id %llu\n",
			  leb_id);
		return ERR_PTR(-ERANGE);
	}

	fdesc = ssdfs_maptbl_fragment_desc(tbl, fragment_index);
	if (!fdesc) {
		SSDFS_ERR("fail to get fragment descriptor: "
			  "fragment_index %u\n", fragment_index);
		return ERR_PTR(-ERANGE);
	}

	return fdesc;
}

/*
 * ssdfs_maptbl_get_peb_relation() - retrieve PEB relation
 * @fdesc: fragment descriptor
 * @leb_desc: LEB descriptor
 * @pebr: PEB relation [out]
 *
 * This method tries to retrieve PEB relation for @leb_desc.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - unitialized LEB descriptor.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_get_peb_relation(struct ssdfs_maptbl_fragment_desc *fdesc,
				  struct ssdfs_leb_descriptor *leb_desc,
				  struct ssdfs_maptbl_peb_relation *pebr)
{
	u16 physical_index, relation_index;
	u64 peb_id;
	struct ssdfs_peb_descriptor peb_desc;
	struct ssdfs_maptbl_peb_descriptor *ptr;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc || !leb_desc || !pebr);
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("fdesc %p, leb_desc %p, pebr %p\n",
		  fdesc, leb_desc, pebr);
#endif /* CONFIG_SSDFS_DEBUG */

	physical_index = le16_to_cpu(leb_desc->physical_index);
	relation_index = le16_to_cpu(leb_desc->relation_index);

	if (physical_index == U16_MAX) {
		SSDFS_DBG("unitialized leb descriptor\n");
		return -ENODATA;
	}

	err = ssdfs_maptbl_get_peb_descriptor(fdesc, physical_index,
					      &peb_id, &peb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get peb descriptor: "
			  "physical_index %u, err %d\n",
			  physical_index, err);
		return err;
	}

	ptr = &pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX];

	if (peb_id == U64_MAX) {
		SSDFS_ERR("invalid peb_id\n");
		return -ERANGE;
	}

	ptr->peb_id = peb_id;
	ptr->shared_peb_index = peb_desc.shared_peb_index;
	ptr->erase_cycles = le32_to_cpu(peb_desc.erase_cycles);
	ptr->type = peb_desc.type;
	ptr->state = peb_desc.state;
	ptr->flags = peb_desc.flags;

	if (relation_index == U16_MAX) {
		SSDFS_DBG("relation peb_id is absent\n");
		return 0;
	}

	err = ssdfs_maptbl_get_peb_descriptor(fdesc, relation_index,
					      &peb_id, &peb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get peb descriptor: "
			  "relation_index %u, err %d\n",
			  relation_index, err);
		return err;
	}

	ptr = &pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX];

	if (peb_id == U64_MAX) {
		SSDFS_ERR("invalid peb_id\n");
		return -ERANGE;
	}

	ptr->peb_id = peb_id;
	ptr->erase_cycles = le32_to_cpu(peb_desc.erase_cycles);
	ptr->type = peb_desc.type;
	ptr->state = peb_desc.state;
	ptr->flags = peb_desc.flags;

	return 0;
}

/*
 * should_cache_peb_info() - check that PEB info is cached
 * @peb_type: PEB type
 */
static inline
bool should_cache_peb_info(u8 peb_type)
{
	return peb_type == SSDFS_MAPTBL_SBSEG_PEB_TYPE ||
		peb_type == SSDFS_MAPTBL_SEGBMAP_PEB_TYPE ||
		peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE;
}

/*
 * MAPTBL_PEBS_PER_STRIPE() - calculate PEBs per stripe
 * @tbl: pointer on mapping table object
 * @desc: fragment descriptor
 */
static inline
u64 MAPTBL_PEBS_PER_STRIPE(struct ssdfs_peb_mapping_table *tbl,
			   struct ssdfs_maptbl_fragment_desc *desc)
{
	u64 pebs_per_fragment;
	u64 pebs_per_stripe;

	pebs_per_fragment = min_t(u64, (u64)tbl->pebs_per_fragment,
					tbl->pebs_count - desc->start_leb);
	pebs_per_stripe = min_t(u64, (u64)tbl->pebs_per_stripe,
					div_u64(pebs_per_fragment,
						tbl->stripes_per_fragment));

	return pebs_per_stripe;
}

/*
 * ssdfs_maptbl_calculate_stripe_index() - calculate stripe index
 * @tbl: pointer on mapping table object
 * @desc: fragment descriptor
 * @leb_id: LEB ID number
 */
static inline
u64 ssdfs_maptbl_calculate_stripe_index(struct ssdfs_peb_mapping_table *tbl,
					struct ssdfs_maptbl_fragment_desc *desc,
					u64 leb_id)
{
	u64 leb_id_diff;
	u64 pebs_per_stripe;
	u64 stripe_index;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !desc);
	BUG_ON(desc->start_leb >= tbl->pebs_count);

	SSDFS_DBG("leb_id %llu\n", leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	leb_id_diff = leb_id - desc->start_leb;
	pebs_per_stripe = MAPTBL_PEBS_PER_STRIPE(tbl, desc);
	stripe_index = div_u64(leb_id_diff, pebs_per_stripe);

	return stripe_index;
}

/*
 * ssdfs_maptbl_define_pebtbl_folio() - define PEB table's folio index
 * @tbl: pointer on mapping table object
 * @desc: fragment descriptor
 * @leb_id: LEB ID number
 * @peb_desc_index: PEB descriptor index
 *
 * RETURN:
 * [success] - folio index.
 * [failure] - ULONG_MAX.
 */
static
pgoff_t ssdfs_maptbl_define_pebtbl_folio(struct ssdfs_peb_mapping_table *tbl,
					 struct ssdfs_maptbl_fragment_desc *desc,
					 u64 leb_id,
					 u16 peb_desc_index)
{
	u64 leb_id_diff;
	u64 stripe_index;
	u64 folio_index;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !desc);

	if (leb_id < desc->start_leb ||
	    leb_id >= (desc->start_leb + desc->lebs_count)) {
		SSDFS_ERR("invalid leb_id: leb_id %llu, "
			  "start_leb %llu, lebs_count %u\n",
			  leb_id, desc->start_leb, desc->lebs_count);
		return ULONG_MAX;
	}

	if (peb_desc_index != U16_MAX) {
		if (peb_desc_index >= tbl->pebs_per_fragment) {
			SSDFS_ERR("peb_desc_index %u >= pebs_per_fragment %u\n",
				  peb_desc_index, tbl->pebs_per_fragment);
			return ULONG_MAX;
		}
	}

	SSDFS_DBG("tbl %p, desc %p, leb_id %llu\n", tbl, desc, leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	if (peb_desc_index >= U16_MAX) {
		leb_id_diff = leb_id - desc->start_leb;
		stripe_index = ssdfs_maptbl_calculate_stripe_index(tbl,
								   desc,
								   leb_id);
		folio_index = leb_id_diff -
			(stripe_index * MAPTBL_PEBS_PER_STRIPE(tbl, desc));
		folio_index = div_u64(folio_index,
					MAPTBL_PEBS_PER_STRIPE(tbl, desc));
		folio_index += stripe_index * desc->stripe_pages;
		folio_index += desc->lebtbl_pages;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("leb_id %llu, desc->start_leb %llu, "
			  "leb_id_diff %llu, tbl->pebs_per_stripe %u, "
			  "stripe_index %llu, desc->pebs_per_page %u, "
			  "desc->stripe_pages %u, desc->lebtbl_pages %u, "
			  "folio_index %llu\n",
			  leb_id, desc->start_leb,
			  leb_id_diff, tbl->pebs_per_stripe,
			  stripe_index, desc->pebs_per_page,
			  desc->stripe_pages, desc->lebtbl_pages,
			  folio_index);
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
		folio_index = PEBTBL_FOLIO_INDEX(desc, peb_desc_index);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("leb_id %llu, peb_desc_index %u, "
			  "folio_index %llu\n",
			  leb_id, peb_desc_index,
			  folio_index);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(folio_index > ULONG_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	return (pgoff_t)folio_index;
}

/*
 * is_pebtbl_stripe_recovering() - check that PEB is under recovering
 * @hdr: PEB table fragment's header
 */
static inline
bool is_pebtbl_stripe_recovering(struct ssdfs_peb_table_fragment_header *hdr)
{
	u16 flags;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr);

	SSDFS_DBG("pebtbl_hdr %p\n", hdr);
#endif /* CONFIG_SSDFS_DEBUG */

	flags = hdr->flags;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(flags & ~SSDFS_PEBTBL_FLAGS_MASK);
#endif /* CONFIG_SSDFS_DEBUG */

	return flags & SSDFS_PEBTBL_UNDER_RECOVERING;
}

/*
 * ssdfs_maptbl_solve_inconsistency() - resolve PEB state inconsistency
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 * @pebr: cached PEB relation
 *
 * This method tries to change the PEB state in the mapping table
 * for the case if cached PEB state is inconsistent.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENODATA    - unitialized leb descriptor.
 */
int ssdfs_maptbl_solve_inconsistency(struct ssdfs_peb_mapping_table *tbl,
				     struct ssdfs_maptbl_fragment_desc *fdesc,
				     u64 leb_id,
				     struct ssdfs_maptbl_peb_relation *pebr)
{
	struct ssdfs_leb_descriptor leb_desc;
	struct ssdfs_peb_table_fragment_header *hdr;
	struct ssdfs_peb_descriptor *peb_desc;
	struct ssdfs_maptbl_peb_descriptor *cached;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 physical_index, relation_index;
	u16 item_index;
	u64 peb_id;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc || !pebr);
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("fdesc %p, leb_id %llu\n",
		  fdesc, leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return err;
	}

	physical_index = le16_to_cpu(leb_desc.physical_index);

	if (physical_index == U16_MAX) {
		SSDFS_ERR("unitialized leb descriptor: "
			  "leb_id %llu\n", leb_id);
		return -ENODATA;
	}

	folio_index = ssdfs_maptbl_define_pebtbl_folio(tbl, fdesc,
							leb_id, physical_index);
	if (folio_index == ULONG_MAX) {
		SSDFS_ERR("fail to define PEB table's folio_index: "
			  "leb_id %llu, physical_index %u\n",
			  leb_id, physical_index);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("leb_id %llu, physical_index %u, folio_index %lu\n",
		  leb_id, physical_index, folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;

	if (is_pebtbl_stripe_recovering(hdr)) {
		err = -EACCES;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to change the PEB state: "
			  "leb_id %llu: "
			  "stripe %u is under recovering\n",
			  leb_id,
			  le16_to_cpu(hdr->stripe_id));
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_physical_index_processing;
	}

	item_index = physical_index % fdesc->pebs_per_page;

	peb_id = GET_PEB_ID(kaddr, item_index);
	if (peb_id == U64_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to define peb_id: "
			  "folio_index %lu, item_index %u\n",
			  folio_index, item_index);
		goto finish_physical_index_processing;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("physical_index %u, item_index %u, "
		  "pebs_per_page %u, peb_id %llu\n",
		  physical_index, item_index,
		  fdesc->pebs_per_page, peb_id);

	SSDFS_DBG("PAGE DUMP: folio_index %lu\n",
		  folio_index);
	print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
			     kaddr,
			     PAGE_SIZE);
	SSDFS_DBG("\n");
#endif /* CONFIG_SSDFS_DEBUG */

	peb_desc = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(peb_desc)) {
		err = IS_ERR(peb_desc) ? PTR_ERR(peb_desc) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_physical_index_processing;
	}

	cached = &pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX];

	if (cached->peb_id != peb_id) {
		err = -ERANGE;
		SSDFS_ERR("invalid main index: "
			  "cached->peb_id %llu, peb_id %llu\n",
			  cached->peb_id, peb_id);
		goto finish_physical_index_processing;
	}

	peb_desc->state = cached->state;
	peb_desc->flags = cached->flags;
	peb_desc->shared_peb_index = cached->shared_peb_index;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, state %#x\n",
		  peb_id, peb_desc->state);
#endif /* CONFIG_SSDFS_DEBUG */

finish_physical_index_processing:
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	if (err)
		return err;

	cached = &pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX];
	relation_index = le16_to_cpu(leb_desc.relation_index);

	if (cached->peb_id >= U64_MAX && relation_index == U16_MAX) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("LEB %llu hasn't relation\n", leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;
	} else if (relation_index == U16_MAX) {
		SSDFS_ERR("unitialized leb descriptor: "
			  "leb_id %llu\n", leb_id);
		return -ENODATA;
	}

	folio_index = ssdfs_maptbl_define_pebtbl_folio(tbl, fdesc,
							leb_id, relation_index);
	if (folio_index == ULONG_MAX) {
		SSDFS_ERR("fail to define PEB table's folio_index: "
			  "leb_id %llu, relation_index %u\n",
			  leb_id, relation_index);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("leb_id %llu, relation_index %u, folio_index %lu\n",
		  leb_id, relation_index, folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;

	if (is_pebtbl_stripe_recovering(hdr)) {
		err = -EACCES;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to change the PEB state: "
			  "leb_id %llu: "
			  "stripe %u is under recovering\n",
			  leb_id,
			  le16_to_cpu(hdr->stripe_id));
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_relation_index_processing;
	}

	item_index = relation_index % fdesc->pebs_per_page;

	peb_id = GET_PEB_ID(kaddr, item_index);
	if (peb_id == U64_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to define peb_id: "
			  "folio_index %lu, item_index %u\n",
			  folio_index, item_index);
		goto finish_relation_index_processing;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("relation_index %u, item_index %u, "
		  "pebs_per_page %u, peb_id %llu\n",
		  relation_index, item_index,
		  fdesc->pebs_per_page, peb_id);

	SSDFS_DBG("PAGE DUMP: folio_index %lu\n",
		  folio_index);
	print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
			     kaddr,
			     PAGE_SIZE);
	SSDFS_DBG("\n");
#endif /* CONFIG_SSDFS_DEBUG */

	peb_desc = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(peb_desc)) {
		err = IS_ERR(peb_desc) ? PTR_ERR(peb_desc) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_relation_index_processing;
	}

	if (cached->peb_id != peb_id) {
		err = -ERANGE;
		SSDFS_ERR("invalid main index: "
			  "cached->peb_id %llu, peb_id %llu\n",
			  cached->peb_id, peb_id);
		goto finish_relation_index_processing;
	}

	peb_desc->state = cached->state;
	peb_desc->flags = cached->flags;
	peb_desc->shared_peb_index = cached->shared_peb_index;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, state %#x\n",
		  peb_id, peb_desc->state);
#endif /* CONFIG_SSDFS_DEBUG */

finish_relation_index_processing:
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * __is_mapped_leb2peb() - check that LEB is mapped
 * @leb_desc: LEB descriptor
 */
static inline
bool __is_mapped_leb2peb(struct ssdfs_leb_descriptor *leb_desc)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!leb_desc);

	SSDFS_DBG("physical_index %u, relation_index %u\n",
		  le16_to_cpu(leb_desc->physical_index),
		  le16_to_cpu(leb_desc->relation_index));
#endif /* CONFIG_SSDFS_DEBUG */

	return le16_to_cpu(leb_desc->physical_index) != U16_MAX;
}

/*
 * is_leb_migrating() - check that LEB is migrating
 * @leb_desc: LEB descriptor
 */
static inline
bool is_leb_migrating(struct ssdfs_leb_descriptor *leb_desc)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!leb_desc);

	SSDFS_DBG("physical_index %u, relation_index %u\n",
		  le16_to_cpu(leb_desc->physical_index),
		  le16_to_cpu(leb_desc->relation_index));
#endif /* CONFIG_SSDFS_DEBUG */

	return le16_to_cpu(leb_desc->relation_index) != U16_MAX;
}

/*
 * ssdfs_maptbl_set_under_erase_state() - set source PEB as under erase
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_under_erase_state(struct ssdfs_maptbl_fragment_desc *fdesc,
					u16 index)
{
	struct ssdfs_peb_descriptor *ptr;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	ptr->state = SSDFS_MAPTBL_UNDER_ERASE_STATE;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, state %#x\n",
		  GET_PEB_ID(kaddr, item_index), ptr->state);
#endif /* CONFIG_SSDFS_DEBUG */

finish_folio_processing:
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_set_pre_erase_state() - set source PEB as pre-erased
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_pre_erase_state(struct ssdfs_maptbl_fragment_desc *fdesc,
				     u16 index)
{
	struct ssdfs_peb_table_fragment_header *hdr;
	struct ssdfs_peb_descriptor *ptr;
	unsigned long *bmap;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	ptr->state = SSDFS_MAPTBL_PRE_ERASE_STATE;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, state %#x\n",
		  GET_PEB_ID(kaddr, item_index), ptr->state);
#endif /* CONFIG_SSDFS_DEBUG */

	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;
	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_DIRTY_BMAP][0];
	bitmap_set(bmap, item_index, 1);

finish_folio_processing:
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_set_snapshot_state() - set PEB in snapshot state
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_snapshot_state(struct ssdfs_maptbl_fragment_desc *fdesc,
				    u16 index)
{
	struct ssdfs_peb_table_fragment_header *hdr;
	struct ssdfs_peb_descriptor *ptr;
	unsigned long *bmap;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	ptr->state = SSDFS_MAPTBL_SNAPSHOT_STATE;

	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;
	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_DIRTY_BMAP][0];
	bitmap_set(bmap, item_index, 1);

finish_folio_processing:
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_set_source_state() - set destination PEB as source
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 * @peb_state: PEB's state
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_source_state(struct ssdfs_maptbl_fragment_desc *fdesc,
				  u16 index, u8 peb_state)
{
	struct ssdfs_peb_descriptor *ptr;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	if (peb_state == SSDFS_MAPTBL_UNKNOWN_PEB_STATE) {
		switch (ptr->state) {
		case SSDFS_MAPTBL_MIGRATION_DST_CLEAN_STATE:
			ptr->state = SSDFS_MAPTBL_CLEAN_PEB_STATE;
			break;

		case SSDFS_MAPTBL_MIGRATION_DST_USING_STATE:
			ptr->state = SSDFS_MAPTBL_USING_PEB_STATE;
			break;

		case SSDFS_MAPTBL_MIGRATION_DST_USING_INVALIDATED_STATE:
			ptr->state = SSDFS_MAPTBL_USING_INVALIDATED_PEB_STATE;
			break;

		case SSDFS_MAPTBL_MIGRATION_DST_USED_STATE:
			ptr->state = SSDFS_MAPTBL_USED_PEB_STATE;
			break;

		case SSDFS_MAPTBL_MIGRATION_DST_PRE_DIRTY_STATE:
			ptr->state = SSDFS_MAPTBL_PRE_DIRTY_PEB_STATE;
			break;

		case SSDFS_MAPTBL_MIGRATION_DST_DIRTY_STATE:
			ptr->state = SSDFS_MAPTBL_DIRTY_PEB_STATE;
			break;

		default:
			err = -ERANGE;
			SSDFS_ERR("invalid PEB state: "
				  "state %#x\n",
				  ptr->state);
			goto finish_folio_processing;
		}
	} else {
		switch (ptr->state) {
		case SSDFS_MAPTBL_MIGRATION_DST_CLEAN_STATE:
		case SSDFS_MAPTBL_MIGRATION_DST_USING_STATE:
		case SSDFS_MAPTBL_MIGRATION_DST_USING_INVALIDATED_STATE:
		case SSDFS_MAPTBL_MIGRATION_DST_USED_STATE:
		case SSDFS_MAPTBL_MIGRATION_DST_PRE_DIRTY_STATE:
		case SSDFS_MAPTBL_MIGRATION_DST_DIRTY_STATE:
			ptr->state = peb_state;
			break;

		default:
			err = -ERANGE;
			SSDFS_ERR("invalid PEB state: "
				  "state %#x\n",
				  ptr->state);
			goto finish_folio_processing;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, state %#x\n",
		  GET_PEB_ID(kaddr, item_index), ptr->state);
#endif /* CONFIG_SSDFS_DEBUG */

finish_folio_processing:
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * __ssdfs_maptbl_exclude_migration_peb() - correct LEB table state
 * @ptr: fragment descriptor
 * @leb_id: LEB ID number
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_maptbl_exclude_migration_peb(struct ssdfs_maptbl_fragment_desc *ptr,
					 u64 leb_id)
{
	struct ssdfs_leb_table_fragment_header *hdr;
	struct ssdfs_leb_descriptor *leb_desc;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr);

	SSDFS_DBG("fdesc %p, leb_id %llu\n",
		  ptr, leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = LEBTBL_FOLIO_INDEX(ptr, leb_id);
	if (folio_index == ULONG_MAX) {
		SSDFS_ERR("fail to define folio_index: "
			  "leb_id %llu\n",
			  leb_id);
		return -ERANGE;
	}

	folio = ssdfs_folio_array_get_folio_locked(&ptr->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	leb_desc = GET_LEB_DESCRIPTOR(kaddr, leb_id);
	if (IS_ERR_OR_NULL(leb_desc)) {
		err = IS_ERR(leb_desc) ? PTR_ERR(leb_desc) : -ERANGE;
		SSDFS_ERR("fail to get leb_descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_folio_processing;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("INITIAL: folio_index %lu, "
		  "physical_index %u, relation_index %u\n",
		  folio_index,
		  le16_to_cpu(leb_desc->physical_index),
		  le16_to_cpu(leb_desc->relation_index));
#endif /* CONFIG_SSDFS_DEBUG */

	leb_desc->physical_index = leb_desc->relation_index;
	leb_desc->relation_index = cpu_to_le16(U16_MAX);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("MODIFIED: folio_index %lu, "
		  "physical_index %u, relation_index %u\n",
		  folio_index,
		  le16_to_cpu(leb_desc->physical_index),
		  le16_to_cpu(leb_desc->relation_index));
#endif /* CONFIG_SSDFS_DEBUG */

	hdr = (struct ssdfs_leb_table_fragment_header *)kaddr;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(le16_to_cpu(hdr->migrating_lebs) == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	le16_add_cpu(&hdr->migrating_lebs, -1);

finish_folio_processing:
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&ptr->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_solve_pre_deleted_state() - exclude pre-deleted migration PEB
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 * @pebr: cached PEB relation
 *
 * This method tries to exclude the pre-deleted migration PEB
 * from the relation by means of mapping table modification if
 * the migration PEB is marked as pre-deleted in the mapping
 * table cache.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
int
ssdfs_maptbl_solve_pre_deleted_state(struct ssdfs_peb_mapping_table *tbl,
				     struct ssdfs_maptbl_fragment_desc *fdesc,
				     u64 leb_id,
				     struct ssdfs_maptbl_peb_relation *pebr)
{
	struct ssdfs_leb_descriptor leb_desc;
	u16 physical_index, relation_index;
	int peb_state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc);
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("fdesc %p, leb_id %llu\n",
		  fdesc, leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return err;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		SSDFS_ERR("leb %llu doesn't be mapped yet\n",
			  leb_id);
		return -ERANGE;
	}

	if (!is_leb_migrating(&leb_desc)) {
		SSDFS_ERR("leb %llu isn't under migration\n",
			  leb_id);
		return -ERANGE;
	}

	physical_index = le16_to_cpu(leb_desc.physical_index);
	relation_index = le16_to_cpu(leb_desc.relation_index);

	err = ssdfs_maptbl_set_pre_erase_state(fdesc, physical_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to move PEB into pre-erase state: "
			  "index %u, err %d\n",
			  physical_index, err);
		return err;
	}

	peb_state = pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].state;

	err = ssdfs_maptbl_set_source_state(fdesc, relation_index,
					    (u8)peb_state);
	if (unlikely(err)) {
		SSDFS_ERR("fail to move PEB into source state: "
			  "index %u, peb_state %#x, err %d\n",
			  relation_index, peb_state, err);
		return err;
	}

	err = __ssdfs_maptbl_exclude_migration_peb(fdesc, leb_id);
	if (unlikely(err)) {
		SSDFS_ERR("fail to change leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(fdesc->migrating_lebs == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc->migrating_lebs--;
	fdesc->pre_erase_pebs++;
	atomic_inc(&tbl->min_pre_erase_pebs);
	atomic_inc(&tbl->total_pre_erase_pebs);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u\n",
		  fdesc->mapped_lebs, fdesc->migrating_lebs);
	SSDFS_DBG("fdesc->pre_erase_pebs %u, "
		  "tbl->min_pre_erase_pebs %d, "
		  "tbl->total_pre_erase_pebs %d\n",
		  fdesc->pre_erase_pebs,
		  atomic_read(&tbl->min_pre_erase_pebs),
		  atomic_read(&tbl->total_pre_erase_pebs));
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up(&tbl->wait_queue);

	return 0;
}

/*
 * ssdfs_maptbl_set_fragment_folios_dirty() - set all folios of fragment dirty
 * @tbl: mapping table object
 * @fdesc: fragment descriptor
 *
 * Flush operation writes only dirty folios of the fragment.
 * As a result, the clean folios of the fragment keep valid
 * blocks in the source PEB of migrating mapping table's PEB
 * and the migration cannot be finished. Also, the size of
 * flush operation depends on what folios have been changed.
 * This method sets dirty all folios of the fragment. Then,
 * the flush operation always writes the whole fragment:
 * (1) the size of flush is predictable (fragment's folios count),
 * (2) the dirty fragment is moved completely into destination PEB
 *     during migration.
 *
 * The caller has to hold tbl->tbl_lock. The dirty folios can be
 * cleaned only by flush operation that holds tbl->tbl_lock
 * exclusively. So, if fragment is dirty already, then all
 * its folios have been set dirty already.
 */
void ssdfs_maptbl_set_fragment_folios_dirty(struct ssdfs_peb_mapping_table *tbl,
					    struct ssdfs_maptbl_fragment_desc *fdesc)
{
	int res;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
#endif /* CONFIG_SSDFS_DEBUG */

	if (atomic_read(&fdesc->state) == SSDFS_MAPTBL_FRAG_DIRTY)
		return;

	res = ssdfs_folio_array_set_all_folios_dirty(&fdesc->array);
	if (unlikely(res < 0)) {
		SSDFS_WARN("fail to set folios dirty: "
			   "fragment_id %u, err %d\n",
			   fdesc->fragment_id, res);
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fragment_id %u, dirty folios %d\n",
		  fdesc->fragment_id, res);
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * ssdfs_maptbl_set_fragment_dirty() - set fragment as dirty
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 */
void ssdfs_maptbl_set_fragment_dirty(struct ssdfs_peb_mapping_table *tbl,
				     struct ssdfs_maptbl_fragment_desc *fdesc,
				     u64 leb_id, u8 peb_type)
{
	u32 fragment_index;
#ifdef CONFIG_SSDFS_DEBUG
	size_t bytes_count;
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc);
#endif /* CONFIG_SSDFS_DEBUG */

	fragment_index = FRAGMENT_INDEX(tbl, leb_id);

	if (is_ssdfs_maptbl_going_to_be_destroyed(tbl)) {
		SSDFS_WARN("maptbl %p, leb_id %llu, "
			  "fdesc %p, fragment_index %u, "
			  "start_leb %llu, lebs_count %u\n",
			  tbl, leb_id,
			  fdesc, fragment_index,
			  fdesc->start_leb, fdesc->lebs_count);
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("maptbl %p, leb_id %llu, "
			  "fdesc %p, fragment_index %u, "
			  "start_leb %llu, lebs_count %u\n",
			  tbl, leb_id,
			  fdesc, fragment_index,
			  fdesc->start_leb, fdesc->lebs_count);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(fragment_index == U32_MAX);
	BUG_ON(fragment_index >= tbl->fragments_count);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (atomic_read(&tbl->fsi->global_fs_state)) {
	case SSDFS_UNKNOWN_GLOBAL_FS_STATE:
	case SSDFS_REGULAR_FS_OPERATIONS:
	case SSDFS_METADATA_GOING_FLUSHING:
	case SSDFS_METADATA_UNDER_FLUSH:
	case SSDFS_FS_FROZEN:
	case SSDFS_UNMOUNT_METADATA_GOING_FLUSHING:
	case SSDFS_UNMOUNT_METADATA_UNDER_FLUSH:
		/* continue logic */
		break;

	case SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH:
		if (peb_type != SSDFS_MAPTBL_MAPTBL_PEB_TYPE) {
			/*
			 * Unexpected state.
			 */
			SSDFS_WARN("unexpected global FS state: "
				   "state %#x\n",
				   atomic_read(&tbl->fsi->global_fs_state));
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	default:
		/*
		 * Unexpected state.
		 */
		SSDFS_WARN("unexpected global FS state: "
			   "state %#x\n",
			   atomic_read(&tbl->fsi->global_fs_state));
#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		break;
	}

	ssdfs_maptbl_set_fragment_folios_dirty(tbl, fdesc);

	mutex_lock(&tbl->bmap_lock);
#ifdef CONFIG_SSDFS_DEBUG
	bytes_count = tbl->fragments_count + BITS_PER_LONG - 1;
	bytes_count /= BITS_PER_BYTE;
	print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
			     tbl->dirty_bmap, bytes_count);
#endif /* CONFIG_SSDFS_DEBUG */
	atomic_set(&fdesc->state, SSDFS_MAPTBL_FRAG_DIRTY);
#ifdef CONFIG_SSDFS_DEBUG
	if (bitmap_read(tbl->dirty_bmap, fragment_index, 1) == 0) {
		atomic64_inc(&tbl->dirty_fragments);
		SSDFS_DBG("fragment %u is dirty: dirty_fragments %lld\n",
			  fragment_index,
			  atomic64_read(&tbl->dirty_fragments));
	}
#endif /* CONFIG_SSDFS_DEBUG */
	bitmap_set(tbl->dirty_bmap, fragment_index, 1);
	mutex_unlock(&tbl->bmap_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fragment_index %u, state %#x\n",
		  fragment_index,
		  atomic_read(&fdesc->state));
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * ssdfs_maptbl_convert_leb2peb() - get description of PEBs
 * @fsi: file system info object
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 * @pebr: description of PEBs relation [out]
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to get description of PEBs for the
 * LEB ID number.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EFAULT     - maptbl has inconsistent state.
 * %-ENODATA    - LEB doesn't mapped to PEB yet.
 * %-ERANGE     - internal error.
 */
int ssdfs_maptbl_convert_leb2peb(struct ssdfs_fs_info *fsi,
				 u64 leb_id,
				 u8 peb_type,
				 struct ssdfs_maptbl_peb_relation *pebr,
				 struct completion **end)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_cache *cache;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_leb_descriptor leb_desc;
	struct ssdfs_maptbl_peb_relation cached_pebr;
	size_t peb_relation_size = sizeof(struct ssdfs_maptbl_peb_relation);
	u8 consistency = SSDFS_PEB_STATE_CONSISTENT;
	int state;
	u64 peb_id;
	u8 peb_state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !pebr || !end);

	SSDFS_DBG("fsi %p, leb_id %llu, peb_type %#x, "
		  "pebr %p, init_end %p\n",
		  fsi, leb_id, peb_type, pebr, end);
#endif /* CONFIG_SSDFS_DEBUG */

	*end = NULL;
	memset(pebr, 0xFF, peb_relation_size);

	tbl = fsi->maptbl;
	cache = &tbl->fsi->maptbl_cache;

	if (!tbl) {
		err = 0;

		if (should_cache_peb_info(peb_type)) {
			err = ssdfs_maptbl_cache_convert_leb2peb(cache, leb_id,
								 pebr);
			if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("LEB is not mapped: leb_id %llu\n",
					  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to convert LEB to PEB: "
					  "leb_id %llu, err %d\n",
					  leb_id, err);
			}
		} else {
			err = -ERANGE;
			SSDFS_CRIT("mapping table is absent\n");
		}

		return err;
	}

	switch (atomic_read(&fsi->global_fs_state)) {
	case SSDFS_UNKNOWN_GLOBAL_FS_STATE:
		if (should_cache_peb_info(peb_type)) {
			err = ssdfs_maptbl_cache_convert_leb2peb(cache, leb_id,
								 pebr);
			if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("LEB is not mapped: leb_id %llu\n",
					  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to convert LEB to PEB: "
					  "leb_id %llu, err %d\n",
					  leb_id, err);
			}

			return err;
		}
		break;

	default:
		/* continue logic */
		break;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE &&
	    atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
		/*
		 * Continue logic
		 */
	} else if (rwsem_is_locked(&tbl->tbl_lock) &&
		   atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		if (should_cache_peb_info(peb_type)) {
			err = ssdfs_maptbl_cache_convert_leb2peb(cache, leb_id,
								 pebr);
			if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("LEB is not mapped: leb_id %llu\n",
					  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to convert LEB to PEB: "
					  "leb_id %llu, err %d\n",
					  leb_id, err);
			}

			return err;
		}
	} else if (is_unmount_finishing_flushing(tbl->fsi)) {
		if (should_cache_peb_info(peb_type)) {
			err = ssdfs_maptbl_cache_convert_leb2peb(cache, leb_id,
								 pebr);
			if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("LEB is not mapped: leb_id %llu\n",
					  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to convert LEB to PEB: "
					  "leb_id %llu, err %d\n",
					  leb_id, err);
			}

			return err;
		}
	}

	down_read(&tbl->tbl_lock);

	if (peb_type == SSDFS_MAPTBL_UNKNOWN_PEB_TYPE) {
		/*
		 * GC thread requested the conversion
		 * without the knowledge of PEB's type.
		 */
		goto start_convert_leb2peb;
	}

	if (should_cache_peb_info(peb_type)) {
		struct ssdfs_maptbl_peb_descriptor *peb_desc;

		err = __ssdfs_maptbl_cache_convert_leb2peb(cache, leb_id,
							   &cached_pebr);
		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to convert LEB to PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_conversion;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to convert LEB to PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_conversion;
		}

		peb_desc = &cached_pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX];
		consistency = peb_desc->consistency;

		switch (consistency) {
		case SSDFS_PEB_STATE_CONSISTENT:
			peb_desc =
				&cached_pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX];
			switch (peb_desc->consistency) {
			case SSDFS_PEB_STATE_INCONSISTENT:
				consistency = peb_desc->consistency;
				break;

			default:
				/* do nothing */
				break;
			}
			break;

		default:
			/* do nothing */
			break;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("MAIN_INDEX: peb_id %llu, type %#x, "
			  "state %#x, consistency %#x; "
			  "RELATION_INDEX: peb_id %llu, type %#x, "
			  "state %#x, consistency %#x\n",
		    cached_pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id,
		    cached_pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].type,
		    cached_pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].state,
		    cached_pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].consistency,
		    cached_pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].peb_id,
		    cached_pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].type,
		    cached_pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].state,
		    cached_pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].consistency);
#endif /* CONFIG_SSDFS_DEBUG */
	}

start_convert_leb2peb:
	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_conversion;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n",
			  leb_id);
		goto finish_conversion;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: "
			  "leb_id %llu, fragment_id %u, state %#x\n",
			  leb_id, fdesc->fragment_id,
			  atomic_read(&fdesc->state));
#endif /* CONFIG_SSDFS_DEBUG */
		err = -EAGAIN;
		goto finish_conversion;
	}

	switch (consistency) {
	case SSDFS_PEB_STATE_CONSISTENT:
		down_read(&fdesc->lock);

		err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get leb descriptor: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_consistent_case;
		}

		err = ssdfs_maptbl_get_peb_relation(fdesc, &leb_desc, pebr);
		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_consistent_case;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_consistent_case;
		}

finish_consistent_case:
		up_read(&fdesc->lock);
		break;

	case SSDFS_PEB_STATE_INCONSISTENT:
		down_write(&cache->lock);
		down_write(&fdesc->lock);

		err = ssdfs_maptbl_cache_convert_leb2peb_nolock(cache,
								leb_id,
								&cached_pebr);
		if (unlikely(err)) {
			SSDFS_ERR("fail to convert LEB to PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_inconsistent_case;
		}

		err = ssdfs_maptbl_solve_inconsistency(tbl, fdesc, leb_id,
							&cached_pebr);
		if (unlikely(err)) {
			SSDFS_ERR("fail to resolve inconsistency: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_inconsistent_case;
		}

		peb_id = cached_pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id;
		peb_state = cached_pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].state;
		if (peb_id != U64_MAX) {
			consistency = SSDFS_PEB_STATE_CONSISTENT;
			err = ssdfs_maptbl_cache_change_peb_state_nolock(cache,
								  leb_id,
								  peb_state,
								  consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to change PEB state: "
					  "leb_id %llu, peb_state %#x, "
					  "err %d\n",
					  leb_id, peb_state, err);
				goto finish_inconsistent_case;
			}
		}

		peb_id = cached_pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].peb_id;
		peb_state = cached_pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX].state;
		if (peb_id != U64_MAX) {
			consistency = SSDFS_PEB_STATE_CONSISTENT;
			err = ssdfs_maptbl_cache_change_peb_state_nolock(cache,
								  leb_id,
								  peb_state,
								  consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to change PEB state: "
					  "leb_id %llu, peb_state %#x, "
					  "err %d\n",
					  leb_id, peb_state, err);
				goto finish_inconsistent_case;
			}
		}

		err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get leb descriptor: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_inconsistent_case;
		}

		err = ssdfs_maptbl_get_peb_relation(fdesc, &leb_desc, pebr);
		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_inconsistent_case;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_inconsistent_case;
		}

finish_inconsistent_case:
		up_write(&fdesc->lock);
		up_write(&cache->lock);

		if (!err) {
			ssdfs_maptbl_set_fragment_dirty(tbl, fdesc,
							leb_id, peb_type);
		}
		break;

	case SSDFS_PEB_STATE_PRE_DELETED:
		down_write(&cache->lock);
		down_write(&fdesc->lock);

		err = ssdfs_maptbl_cache_convert_leb2peb_nolock(cache,
								leb_id,
								&cached_pebr);
		if (unlikely(err)) {
			SSDFS_ERR("fail to convert LEB to PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_pre_deleted_case;
		}

		err = ssdfs_maptbl_solve_pre_deleted_state(tbl, fdesc, leb_id,
							   &cached_pebr);
		if (unlikely(err)) {
			SSDFS_ERR("fail to resolve pre-deleted state: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_pre_deleted_case;
		}

		err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get leb descriptor: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_pre_deleted_case;
		}

		err = ssdfs_maptbl_get_peb_relation(fdesc, &leb_desc, pebr);
		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_pre_deleted_case;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_pre_deleted_case;
		}

		consistency = SSDFS_PEB_STATE_CONSISTENT;
		err = ssdfs_maptbl_cache_forget_leb2peb_nolock(cache,
								leb_id,
								consistency);
		if (unlikely(err)) {
			SSDFS_ERR("fail to exclude migration PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_pre_deleted_case;
		}

finish_pre_deleted_case:
		up_write(&fdesc->lock);
		up_write(&cache->lock);

		if (!err) {
			ssdfs_maptbl_set_fragment_dirty(tbl, fdesc,
							leb_id, peb_type);
		}
		break;

	default:
		err = -EFAULT;
		SSDFS_ERR("invalid consistency %#x\n",
			  consistency);
		goto finish_conversion;
	}

finish_conversion:
	up_read(&tbl->tbl_lock);

	if (!err && peb_type == SSDFS_MAPTBL_UNKNOWN_PEB_TYPE) {
		peb_type = pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].type;

		if (should_cache_peb_info(peb_type)) {
			err = ssdfs_maptbl_cache_convert_leb2peb(cache, leb_id,
								 &cached_pebr);
			if (err == -ENODATA) {
				err = 0;
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("cache has nothing for leb_id %llu\n",
					  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to convert LEB to PEB: "
					  "leb_id %llu, err %d\n",
					  leb_id, err);
				return err;
			} else {
				/* use the cached value */
				ssdfs_memcpy(pebr, 0, peb_relation_size,
					     &cached_pebr, 0, peb_relation_size,
					     peb_relation_size);
			}
		}
	} else if (err == -EAGAIN && should_cache_peb_info(peb_type)) {
		err = ssdfs_maptbl_cache_convert_leb2peb(cache, leb_id,
							 pebr);
		if (unlikely(err)) {
			SSDFS_ERR("fail to convert LEB to PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			return err;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("MAIN_INDEX: peb_id %llu, type %#x, "
		  "state %#x, consistency %#x; "
		  "RELATION_INDEX: peb_id %llu, type %#x, "
		  "state %#x, consistency %#x\n",
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].type,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].state,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].consistency,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].peb_id,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].type,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].state,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].consistency);

	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * is_mapped_leb2peb() - check that LEB is mapped
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 */
static inline
bool is_mapped_leb2peb(struct ssdfs_maptbl_fragment_desc *fdesc,
			u64 leb_id)
{
	struct ssdfs_leb_descriptor leb_desc;
	bool is_mapped;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("leb_id %llu, fdesc %p\n",
		  leb_id, fdesc);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return false;
	}

	is_mapped = __is_mapped_leb2peb(&leb_desc);

	if (!is_mapped) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unitialized leb descriptor: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	return is_mapped;
}

static inline
bool need_try2reserve_peb(struct ssdfs_fs_info *fsi)
{
#define SSDFS_PEB_RESERVATION_THRESHOLD		1
	return fsi->pebs_per_seg == SSDFS_PEB_RESERVATION_THRESHOLD;
}

/*
 * can_be_mapped_leb2peb() - check that LEB can be mapped
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 */
static inline
bool can_be_mapped_leb2peb(struct ssdfs_peb_mapping_table *tbl,
			   struct ssdfs_maptbl_fragment_desc *fdesc,
			   u64 leb_id)
{
	u32 unused_lebs;
	u32 migration_NOT_guaranted;
	u32 threshold;
	bool is_mapping_possible = false;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc);
	BUG_ON(!tbl->fsi);

	SSDFS_DBG("maptbl %p, leb_id %llu, fdesc %p\n",
		  tbl, leb_id, fdesc);
#endif /* CONFIG_SSDFS_DEBUG */

	migration_NOT_guaranted = ssdfs_get_not_guaranted_migration(fdesc);
	unused_lebs = ssdfs_unused_lebs_in_fragment(fdesc);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("lebs_count %u, mapped_lebs %u, "
		  "migrating_lebs %u, reserved_pebs %u, "
		  "pre_erase_pebs %u, migration_NOT_guaranted %u, "
		  "unused_lebs %u\n",
		  fdesc->lebs_count, fdesc->mapped_lebs,
		  fdesc->migrating_lebs, fdesc->reserved_pebs,
		  fdesc->pre_erase_pebs, migration_NOT_guaranted,
		  unused_lebs);
#endif /* CONFIG_SSDFS_DEBUG */

	threshold = ssdfs_lebs_reservation_threshold(fdesc);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("unused_lebs %u, migration_NOT_guaranted %u, "
		  "threshold %u, stripe_pages %u\n",
		  unused_lebs,
		  migration_NOT_guaranted,
		  threshold,
		  fdesc->stripe_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	if (need_try2reserve_peb(tbl->fsi)) {
		threshold = max_t(u32, threshold,
				  (u32)tbl->stripes_per_fragment);

		if (unused_lebs > threshold) {
			is_mapping_possible = true;
			goto finish_check;
		}

		if (migration_NOT_guaranted == 0 &&
		    unused_lebs > tbl->stripes_per_fragment) {
			is_mapping_possible = true;
			goto finish_check;
		}
	} else {
		if (unused_lebs > threshold) {
			is_mapping_possible = true;
			goto finish_check;
		}

		if (migration_NOT_guaranted == 0 && unused_lebs > 0) {
			is_mapping_possible = true;
			goto finish_check;
		}
	}

finish_check:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("is_mapping_possible %#x\n",
		  is_mapping_possible);

	if (!is_mapping_possible) {
		SSDFS_DBG("lebs_count %u, mapped_lebs %u, "
			  "migrating_lebs %u, reserved_pebs %u, "
			  "pre_erase_pebs %u, migration_NOT_guaranted %u, "
			  "unused_lebs %u\n",
			  fdesc->lebs_count, fdesc->mapped_lebs,
			  fdesc->migrating_lebs, fdesc->reserved_pebs,
			  fdesc->pre_erase_pebs, migration_NOT_guaranted,
			  unused_lebs);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	return is_mapping_possible;
}

/*
 * has_fragment_unused_pebs() - check that fragment has unused PEBs
 * @hdr: PEB table fragment's header
 */
static inline
bool has_fragment_unused_pebs(struct ssdfs_peb_table_fragment_header *hdr)
{
	unsigned long *bmap;
	u16 pebs_count;
	int used_pebs, unused_pebs;
	u16 reserved_pebs;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr);
#endif /* CONFIG_SSDFS_DEBUG */

	pebs_count = le16_to_cpu(hdr->pebs_count);

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
	used_pebs = bitmap_weight(bmap, pebs_count);
	unused_pebs = pebs_count - used_pebs;

	WARN_ON(unused_pebs < 0);

	reserved_pebs = le16_to_cpu(hdr->reserved_pebs);

	if (reserved_pebs > unused_pebs) {
		SSDFS_ERR("reserved_pebs %u > unused_pebs %u\n",
			  reserved_pebs, unused_pebs);
		return false;
	}

	unused_pebs -= reserved_pebs;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("hdr %p, unused_pebs %d, reserved_pebs %u, "
		  "pebs_count %u, used_pebs %u\n",
		  hdr, unused_pebs, reserved_pebs,
		  pebs_count, used_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	return unused_pebs > 0;
}

/*
 * ssdfs_maptbl_decrease_reserved_pebs() - decrease amount of reserved PEBs
 * @fsi: file system info object
 * @tbl: pointer on mapping table object
 * @desc: fragment descriptor
 * @hdr: PEB table fragment's header
 *
 * This method tries to move some amount of reserved PEBs into
 * unused state.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOSPC     - unable to decrease amount of reserved PEBs.
 */
static
int ssdfs_maptbl_decrease_reserved_pebs(struct ssdfs_fs_info *fsi,
				    struct ssdfs_peb_mapping_table *tbl,
				    struct ssdfs_maptbl_fragment_desc *desc,
				    struct ssdfs_peb_table_fragment_header *hdr)
{
	unsigned long *bmap;
	u32 expected2migrate;
	u16 pebs_count;
	u16 reserved_pebs;
	u16 used_pebs;
	u16 unused_pebs;
	u16 new_reservation;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !tbl || !desc || !hdr);
#endif /* CONFIG_SSDFS_DEBUG */

	pebs_count = le16_to_cpu(hdr->pebs_count);
	reserved_pebs = le16_to_cpu(hdr->reserved_pebs);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("desc %p, hdr %p\n", desc, hdr);
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u, "
		  "pebs_count %u, reserved_pebs %u\n",
		  desc->mapped_lebs, desc->migrating_lebs,
		  pebs_count, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	expected2migrate = (desc->mapped_lebs - desc->migrating_lebs);
	expected2migrate /= tbl->stripes_per_fragment;

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
	used_pebs = bitmap_weight(bmap, pebs_count);
	expected2migrate = max_t(u32, expected2migrate, used_pebs);
	unused_pebs = pebs_count - used_pebs;

	if (reserved_pebs > unused_pebs) {
		SSDFS_ERR("reserved_pebs %u > unused_pebs %u\n",
			  reserved_pebs, unused_pebs);
		return -ERANGE;
	}

	unused_pebs -= reserved_pebs;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebs_count %u, used_pebs %u, unused_pebs %u, "
		  "expected2migrate %u\n",
		  pebs_count, used_pebs,
		  unused_pebs, expected2migrate);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unused_pebs > reserved_pebs) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("no necessity to decrease: "
			  "unused_pebs %u, reserved_pebs %u\n",
			  unused_pebs, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;
	}

	new_reservation = max_t(u16, expected2migrate,
				(unused_pebs * 20) / 100);

	if (reserved_pebs > new_reservation) {
		u64 new_free_pages;
		u16 new_unused_pebs = reserved_pebs - new_reservation;

		hdr->reserved_pebs = cpu_to_le16(new_reservation);
		desc->reserved_pebs -= new_unused_pebs;

		new_free_pages = (u64)new_unused_pebs * fsi->pages_per_peb;
		ssdfs_increase_volume_free_pages(fsi, new_free_pages);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("reserved_pebs %u, new_reservation %u, "
			  "new_unused_pebs %u, desc->reserved_pebs %u, "
			  "new_free_pages %llu\n",
			  reserved_pebs, new_reservation, new_unused_pebs,
			  desc->reserved_pebs, new_free_pages);
#endif /* CONFIG_SSDFS_DEBUG */

		return 0;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("unable to decrease reserved PEBs\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return -ENOSPC;
}

static inline
u32 ssdfs_mandatory_reserved_pebs_pct(struct ssdfs_fs_info *fsi)
{
	u32 percentage = 50;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);

	SSDFS_DBG("fsi %p\n", fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	percentage /= fsi->pebs_per_seg;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebs_per_seg %u, percentage %u\n",
		  fsi->pebs_per_seg, percentage);
#endif /* CONFIG_SSDFS_DEBUG */

	return percentage;
}

/*
 * ssdfs_maptbl_increase_reserved_pebs() - increase amount of reserved PEBs
 * @fsi: file system info object
 * @desc: fragment descriptor
 * @hdr: PEB table fragment's header
 *
 * This method tries to move some amount of unused PEBs into
 * reserved state.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOSPC     - unable to increase amount of reserved PEBs.
 */
static
int ssdfs_maptbl_increase_reserved_pebs(struct ssdfs_fs_info *fsi,
				    struct ssdfs_maptbl_fragment_desc *desc,
				    struct ssdfs_peb_table_fragment_header *hdr)
{
	unsigned long *bmap;
	u32 expected2migrate;
	u16 pebs_count;
	u16 reserved_pebs;
	u16 new_reserved_pebs;
	u16 reserved_pebs_diff;
	u16 used_pebs;
	u16 unused_pebs;
	u64 free_pages = 0;
	u64 free_pebs = 0;
	u64 reserved_pages = 0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!desc || !hdr);

	if (desc->migrating_lebs > desc->mapped_lebs) {
		SSDFS_ERR("fragment is corrupted: "
			  "migrating_lebs %u, mapped_lebs %u\n",
			  desc->migrating_lebs,
			  desc->mapped_lebs);
		return -ERANGE;
	}

	SSDFS_DBG("desc %p, hdr %p\n", desc, hdr);
#endif /* CONFIG_SSDFS_DEBUG */

	pebs_count = le16_to_cpu(hdr->pebs_count);
	reserved_pebs = le16_to_cpu(hdr->reserved_pebs);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u, "
		  "pebs_count %u, reserved_pebs %u\n",
		  desc->mapped_lebs, desc->migrating_lebs,
		  pebs_count, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	expected2migrate = desc->mapped_lebs - desc->migrating_lebs;

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
	used_pebs = bitmap_weight(bmap, pebs_count);
	unused_pebs = pebs_count - used_pebs;

	if (reserved_pebs > unused_pebs) {
		SSDFS_ERR("reserved_pebs %u > unused_pebs %u\n",
			  reserved_pebs, unused_pebs);
		return -ERANGE;
	}

	unused_pebs -= reserved_pebs;

	if (need_try2reserve_peb(fsi)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("used_pebs %u, unused_pebs %u, "
			  "reserved_pebs %u\n",
			  used_pebs, unused_pebs, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

		if (reserved_pebs < used_pebs && unused_pebs >= used_pebs) {
			new_reserved_pebs = used_pebs;
			reserved_pebs_diff = new_reserved_pebs - reserved_pebs;

			spin_lock(&fsi->volume_state_lock);
			free_pages = fsi->free_pages;
			free_pebs = div64_u64(free_pages, fsi->pages_per_peb);
			if (reserved_pebs_diff <= free_pebs) {
				reserved_pages = (u64)reserved_pebs_diff *
							fsi->pages_per_peb;
				fsi->free_pages -= reserved_pages;
				free_pages = fsi->free_pages;
				hdr->reserved_pebs =
						cpu_to_le16(new_reserved_pebs);
				desc->reserved_pebs += reserved_pebs_diff;
			} else
				err = -ENOSPC;
			spin_unlock(&fsi->volume_state_lock);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("free_pages %llu, reserved_pages %llu, "
				  "new_reserved_pebs %u, reserved_pebs_diff %u, "
				  "err %d\n",
				  free_pages, reserved_pages,
				  new_reserved_pebs, reserved_pebs_diff,
				  err);
			SSDFS_DBG("hdr->reserved_pebs %u\n",
				  le16_to_cpu(hdr->reserved_pebs));
#endif /* CONFIG_SSDFS_DEBUG */

			return err;
		}
	}

	if (reserved_pebs > 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("no need to increase reserved pebs: "
			  "reserved_pebs %u\n",
			  reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;
	}

	reserved_pebs = min_t(u16, unused_pebs / 2, expected2migrate);

	if (reserved_pebs == 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("reserved_pebs %u, unused_pebs %u, "
			  "expected2migrate %u\n",
			  reserved_pebs, unused_pebs,
			  expected2migrate);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENOSPC;
	}

	spin_lock(&fsi->volume_state_lock);
	free_pages = fsi->free_pages;
	free_pebs = div64_u64(free_pages, fsi->pages_per_peb);
	if (reserved_pebs <= free_pebs) {
		reserved_pages = (u64)reserved_pebs * fsi->pages_per_peb;
		fsi->free_pages -= reserved_pages;
		free_pages = fsi->free_pages;
		hdr->reserved_pebs = cpu_to_le16(reserved_pebs);
		desc->reserved_pebs += reserved_pebs;
	} else
		err = -ENOSPC;
	spin_unlock(&fsi->volume_state_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("free_pages %llu, reserved_pages %llu, "
		  "reserved_pebs %u, err %d\n",
		  free_pages, reserved_pages,
		  reserved_pebs, err);
	SSDFS_DBG("hdr->reserved_pebs %u\n",
		  le16_to_cpu(hdr->reserved_pebs));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_get_erase_threshold() - detect erase threshold for fragment
 * @hdr: PEB table fragment's header
 * @start: start item for search
 * @max: upper bound for the search
 * @used_pebs: number of used PEBs
 * @found: found item index [out]
 * @erase_cycles: erase cycles for found item [out]
 *
 * This method tries to detect the erase threshold of
 * PEB table's fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ENODATA    - unable to detect the erase threshold.
 */
static int
ssdfs_maptbl_get_erase_threshold(struct ssdfs_peb_table_fragment_header *hdr,
				 unsigned long start, unsigned long max,
				 unsigned long used_pebs,
				 unsigned long *found, u32 *threshold)
{
	struct ssdfs_peb_descriptor *desc;
	unsigned long *bmap;
	unsigned long index, index1;
	u32 found_cycles;
	int step = 1;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr || !found || !threshold);

	SSDFS_DBG("hdr %p, start_peb %llu, pebs_count %u, "
		  "start %lu, max %lu, used_pebs %lu\n",
		  hdr,
		  le64_to_cpu(hdr->start_peb),
		  le16_to_cpu(hdr->pebs_count),
		  start, max, used_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];

	*found = ULONG_MAX;
	*threshold = U32_MAX;

	index = max - 1;
	while (index > 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("index %lu, used_pebs %lu\n",
			  index, used_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

		index1 = bitmap_find_next_zero_area(bmap,
						    max, index,
						    1, 0);
		if (index1 >= max) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("try next: index1 %lu >= max %lu\n",
				  index1, max);
#endif /* CONFIG_SSDFS_DEBUG */

			desc = GET_PEB_DESCRIPTOR(hdr, (u16)index);
			if (IS_ERR_OR_NULL(desc)) {
				err = IS_ERR(desc) ? PTR_ERR(desc) : -ERANGE;
				SSDFS_ERR("fail to get peb_descriptor: "
					  "index %lu, err %d\n",
					  index, err);
				return err;
			}

			if (desc->state != SSDFS_MAPTBL_BAD_PEB_STATE) {
				found_cycles = le32_to_cpu(desc->erase_cycles);

#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("index %lu, found_cycles %u, "
					  "threshold %u\n",
					  index, found_cycles, *threshold);
#endif /* CONFIG_SSDFS_DEBUG */

				if (*threshold > found_cycles)
					*threshold = found_cycles;
			}

			goto try_next_index;
		} else
			index = index1;

		if (index == *found)
			goto finish_search;

		desc = GET_PEB_DESCRIPTOR(hdr, (u16)index);
		if (IS_ERR_OR_NULL(desc)) {
			err = IS_ERR(desc) ? PTR_ERR(desc) : -ERANGE;
			SSDFS_ERR("fail to get peb_descriptor: "
				  "index %lu, err %d\n",
				  index, err);
			return err;
		}

		if (desc->state != SSDFS_MAPTBL_BAD_PEB_STATE) {
			found_cycles = le32_to_cpu(desc->erase_cycles);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("index %lu, found_cycles %u, threshold %u\n",
				  index, found_cycles, *threshold);
#endif /* CONFIG_SSDFS_DEBUG */

			if (*found >= ULONG_MAX) {
				*threshold = found_cycles;
				*found = index;
			} else if (*threshold > found_cycles) {
				*threshold = found_cycles;
				*found = index;
			} else if (*threshold == found_cycles) {
				/* continue search */
				*found = index;
			} else if ((*threshold + 1) <= found_cycles) {
				*found = index;
				goto finish_search;
			}
		}

try_next_index:
		if (index <= step)
			break;

		index -= step;
		step *= 2;

		while ((index - start) < step && step >= 2)
			step /= 2;
	}

	if (*found >= ULONG_MAX) {
		index = bitmap_find_next_zero_area(bmap,
						   max, 0,
						   1, 0);
		if (index < max) {
			desc = GET_PEB_DESCRIPTOR(hdr, (u16)index);
			if (IS_ERR_OR_NULL(desc)) {
				err = IS_ERR(desc) ? PTR_ERR(desc) : -ERANGE;
				SSDFS_ERR("fail to get peb_descriptor: "
					  "index %lu, err %d\n",
					  index, err);
				return err;
			}

			if (desc->state != SSDFS_MAPTBL_BAD_PEB_STATE) {
				found_cycles = le32_to_cpu(desc->erase_cycles);
				*threshold = found_cycles;
				*found = index;
			}
		}
	}

finish_search:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("found %lu, threshold %u\n",
		  *found, *threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_maptbl_find_clean_unused_peb() - find clean unused PEB
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @hdr: PEB table fragment's header
 * @folio_index: folio index in the fragment
 * @start: start item for search
 * @max: upper bound for the search
 * @threshold: erase threshold for fragment
 * @found: found item index [out]
 *
 * This method tries to find unused PEB in the bitmap of
 * PEB table's fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ENODATA    - unable to find unused PEB.
 */
static
int ssdfs_maptbl_find_clean_unused_peb(struct ssdfs_peb_mapping_table *tbl,
				   struct ssdfs_maptbl_fragment_desc *fdesc,
				   struct ssdfs_peb_table_fragment_header *hdr,
				   pgoff_t folio_index,
				   unsigned long start, unsigned long max,
				   u32 threshold, unsigned long *found)
{
	struct ssdfs_peb_descriptor *desc;
	unsigned long *bmap, *dirty_bmap;
	unsigned long index;
	u32 found_cycles;
	int err = -ENODATA;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr || !found);

	SSDFS_DBG("hdr %p, start %lu, max %lu, threshold %u\n",
		  hdr, start, max, threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
	dirty_bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_DIRTY_BMAP][0];

	*found = ULONG_MAX;

	if (start >= max) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start %lu >= max %lu\n",
			  start, max);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	do {
		index = bitmap_find_next_zero_area(bmap, max, start, 1, 0);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start %lu, max %lu, index %lu\n",
			  start, max, index);
#endif /* CONFIG_SSDFS_DEBUG */

		if (index >= max) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to find the clean unused peb: "
				  "folio_index %lu, index %lu, "
				  "start %lu, max %lu, threshold %u\n",
				  folio_index, index,
				  start, max, threshold);
#endif /* CONFIG_SSDFS_DEBUG */
			return -ENODATA;
		}

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(index >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

		desc = GET_PEB_DESCRIPTOR(hdr, (u16)index);
		if (IS_ERR_OR_NULL(desc)) {
			err = IS_ERR(desc) ? PTR_ERR(desc) : -ERANGE;
			SSDFS_ERR("fail to get peb_descriptor: "
				  "index %lu, err %d\n",
				  index, err);
			return err;
		}

		switch (desc->state) {
		case SSDFS_MAPTBL_BAD_PEB_STATE:
		case SSDFS_MAPTBL_RECOVERING_STATE:
		case SSDFS_MAPTBL_UNDER_ERASE_STATE:
		case SSDFS_MAPTBL_PRE_ERASE_STATE:
			/* continue search */
			break;

		case SSDFS_MAPTBL_UNKNOWN_PEB_STATE:
		case SSDFS_MAPTBL_CLEAN_PEB_STATE:
			found_cycles = le32_to_cpu(desc->erase_cycles);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("index %lu, found_cycles %u, threshold %u\n",
				  index, found_cycles, threshold);
#endif /* CONFIG_SSDFS_DEBUG */

			if (found_cycles <= threshold) {
				*found = index;
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("found: index %lu, "
					  "found_cycles %u, threshold %u\n",
					  *found, found_cycles, threshold);
#endif /* CONFIG_SSDFS_DEBUG */
				return 0;
			} else {
				/* continue to search */
				*found = ULONG_MAX;
			}
			break;

		default:
			SSDFS_WARN("unexpected state %#x\n",
				   desc->state);
			break;
		}

		start = index + 1;
	} while (start < max);

	return err;
}

/*
 * ssdfs_maptbl_find_pre_erased_unused_peb() - find pre-erased unused PEB
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @hdr: PEB table fragment's header
 * @folio_index: folio index in the fragment
 * @start: start item for search
 * @max: upper bound for the search
 * @threshold: erase threshold for fragment
 * @found: found item index [out]
 *
 * This method tries to find unused PEB in the bitmap of
 * PEB table's fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ENODATA    - unable to find unused PEB.
 */
static
int ssdfs_maptbl_find_pre_erased_unused_peb(struct ssdfs_peb_mapping_table *tbl,
				   struct ssdfs_maptbl_fragment_desc *fdesc,
				   struct ssdfs_peb_table_fragment_header *hdr,
				   pgoff_t folio_index,
				   unsigned long start, unsigned long max,
				   u32 threshold, unsigned long *found)
{
	struct ssdfs_peb_descriptor *desc;
	unsigned long *bmap, *dirty_bmap;
	unsigned long index;
	u32 found_cycles;
	int err = -ENODATA;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr || !found);

	SSDFS_DBG("hdr %p, start %lu, max %lu, threshold %u\n",
		  hdr, start, max, threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
	dirty_bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_DIRTY_BMAP][0];

	*found = ULONG_MAX;

	if (start >= max) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start %lu >= max %lu\n",
			  start, max);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	do {
		index = bitmap_find_next_zero_area(bmap, max, start, 1, 0);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start %lu, max %lu, index %lu\n",
			  start, max, index);
#endif /* CONFIG_SSDFS_DEBUG */

		if (index >= max) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to find the unused peb: "
				  "folio_index %lu, index %lu, "
				  "start %lu, max %lu, threshold %u\n",
				  folio_index, index,
				  start, max, threshold);
#endif /* CONFIG_SSDFS_DEBUG */
			return -ENODATA;
		}

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(index >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

		desc = GET_PEB_DESCRIPTOR(hdr, (u16)index);
		if (IS_ERR_OR_NULL(desc)) {
			err = IS_ERR(desc) ? PTR_ERR(desc) : -ERANGE;
			SSDFS_ERR("fail to get peb_descriptor: "
				  "index %lu, err %d\n",
				  index, err);
			return err;
		}

		switch (desc->state) {
		case SSDFS_MAPTBL_BAD_PEB_STATE:
		case SSDFS_MAPTBL_RECOVERING_STATE:
		case SSDFS_MAPTBL_UNDER_ERASE_STATE:
			/* continue search */
			break;

		case SSDFS_MAPTBL_UNKNOWN_PEB_STATE:
		case SSDFS_MAPTBL_CLEAN_PEB_STATE:
			found_cycles = le32_to_cpu(desc->erase_cycles);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("index %lu, found_cycles %u, threshold %u\n",
				  index, found_cycles, threshold);
#endif /* CONFIG_SSDFS_DEBUG */

			if (found_cycles <= threshold) {
				*found = index;
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("found: index %lu, "
					  "found_cycles %u, threshold %u\n",
					  *found, found_cycles, threshold);
#endif /* CONFIG_SSDFS_DEBUG */
				return 0;
			} else {
				/* continue to search */
				*found = ULONG_MAX;
			}
			break;

		case SSDFS_MAPTBL_PRE_ERASE_STATE:
			found_cycles = le32_to_cpu(desc->erase_cycles);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("index %lu, found_cycles %u, threshold %u\n",
				  index, found_cycles, threshold);
#endif /* CONFIG_SSDFS_DEBUG */

			if (is_peb_protected(index) &&
			    found_cycles >= threshold) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("IGNORE PROTECTED PEB: "
					  "index %lu, found_cycles %u, "
					  "threshold %u\n",
					  index, found_cycles, threshold);
#endif /* CONFIG_SSDFS_DEBUG */
				/* continue to search */
				*found = ULONG_MAX;
			} else {
				struct ssdfs_erase_result res;
				u16 peb_index;

				desc->state = SSDFS_MAPTBL_UNDER_ERASE_STATE;

				peb_index = DEFINE_PEB_INDEX_IN_FRAGMENT(fdesc,
								 folio_index,
								 index);
				SSDFS_ERASE_RESULT_INIT(fdesc->fragment_id,
						peb_index,
						GET_PEB_ID(hdr, index),
						SSDFS_ERASE_RESULT_UNKNOWN,
						&res);

				err = ssdfs_maptbl_erase_peb(tbl->fsi, &res);
				if (unlikely(err)) {
					SSDFS_ERR("fail to erase: "
						  "peb_id %llu, err %d\n",
						  GET_PEB_ID(hdr, index),
						  err);
					desc->state = SSDFS_MAPTBL_PRE_ERASE_STATE;
					return err;
				}

				switch (res.state) {
				case SSDFS_ERASE_DONE:
					res.state = SSDFS_ERASE_SB_PEB_DONE;
					break;

				default:
#ifdef CONFIG_SSDFS_DEBUG
					SSDFS_DBG("unable to erase: peb_id %llu\n",
						  GET_PEB_ID(hdr, index));
#endif /* CONFIG_SSDFS_DEBUG */
					return -EFAULT;
				}

				err = __ssdfs_maptbl_correct_peb_state(tbl,
									fdesc,
									hdr,
									&res);
				if (unlikely(err)) {
					SSDFS_ERR("fail to correct dirty PEB's state: "
						  "err %d\n", err);
					return err;
				}

				*found = index;
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("found: index %lu, "
					  "found_cycles %u, threshold %u\n",
					  *found, found_cycles, threshold);
#endif /* CONFIG_SSDFS_DEBUG */
				return 0;
			}
			break;

		default:
			SSDFS_WARN("unexpected state %#x\n",
				   desc->state);
			break;
		}

		start = index + 1;
	} while (start < max);

	return err;
}

/*
 * __ssdfs_maptbl_find_unused_peb() - find unused PEB
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @hdr: PEB table fragment's header
 * @folio_index: folio index in the fragment
 * @start: start item for search
 * @max: upper bound for the search
 * @threshold: erase threshold for fragment
 * @found: found item index [out]
 *
 * This method tries to find unused PEB in the bitmap of
 * PEB table's fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ENODATA    - unable to find unused PEB.
 */
static
int __ssdfs_maptbl_find_unused_peb(struct ssdfs_peb_mapping_table *tbl,
				   struct ssdfs_maptbl_fragment_desc *fdesc,
				   struct ssdfs_peb_table_fragment_header *hdr,
				   pgoff_t folio_index,
				   unsigned long start, unsigned long max,
				   u32 threshold, unsigned long *found)
{
	int number_of_tries = 0;
	int err = -ENODATA;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc || !hdr || !found);

	SSDFS_DBG("hdr %p, start %lu, max %lu, threshold %u\n",
		  hdr, start, max, threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	while (number_of_tries < SSDFS_MAX_NUMBER_OF_TRIES) {
		err = ssdfs_maptbl_find_clean_unused_peb(tbl,
							 fdesc,
							 hdr,
							 folio_index,
							 start, max,
							 threshold,
							 found);
		if (err == -ENODATA) {
			err = ssdfs_maptbl_find_pre_erased_unused_peb(tbl,
								fdesc,
								hdr,
								folio_index,
								start, max,
								threshold,
								found);
		}

		if (err == -ENODATA)
			threshold++;
		else
			break;

		number_of_tries++;
	}

	if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to find the unused peb: "
			  "folio_index %lu, start %lu, max %lu, "
			  "threshold %u, found %lu, err %d\n",
			  folio_index, start, max,
			  threshold, *found, err);
#endif /* CONFIG_SSDFS_DEBUG */
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find the unused peb: err %d\n",
			  err);
	}

	return err;
}

/*
 * ssdfs_maptbl_find_unused_peb() - find unused PEB
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @hdr: PEB table fragment's header
 * @folio_index: folio index in the fragment
 * @start: start item for search
 * @max: upper bound for the search
 * @used_pebs: number of used PEBs
 * @found: found item index [out]
 * @erase_cycles: erase cycles for found item [out]
 *
 * This method tries to find unused PEB in the bitmap of
 * PEB table's fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ENODATA    - unable to find unused PEB.
 */
static
int ssdfs_maptbl_find_unused_peb(struct ssdfs_peb_mapping_table *tbl,
				 struct ssdfs_maptbl_fragment_desc *fdesc,
				 struct ssdfs_peb_table_fragment_header *hdr,
				 pgoff_t folio_index,
				 unsigned long start, unsigned long max,
				 unsigned long used_pebs,
				 unsigned long *found, u32 *erase_cycles)
{
	u32 threshold = U32_MAX;
	unsigned long found_for_threshold;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr || !found || !erase_cycles);

	SSDFS_DBG("hdr %p, start %lu, max %lu\n",
		  hdr, start, max);
#endif /* CONFIG_SSDFS_DEBUG */

	if (start >= max) {
		SSDFS_ERR("start %lu >= max %lu\n",
			  start, max);
		return -EINVAL;
	}

	err = ssdfs_maptbl_get_erase_threshold(hdr, 0, max, used_pebs,
						found, &threshold);
	if (unlikely(err)) {
		SSDFS_ERR("fail to detect erase threshold: err %d\n", err);
		return err;
	} else if (threshold >= U32_MAX) {
		SSDFS_ERR("invalid erase threshold %u\n", threshold);
		return -ERANGE;
	}

	*erase_cycles = threshold;
	found_for_threshold = *found;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio_index %lu, start %lu, max %lu, "
		  "threshold %u, found_for_threshold %lu\n",
		  folio_index, start, max,
		  threshold, found_for_threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_maptbl_find_unused_peb(tbl, fdesc,
					     hdr, folio_index,
					     start, max,
					     threshold, found);
	if (err == -ENODATA) {
		err = __ssdfs_maptbl_find_unused_peb(tbl, fdesc,
						     hdr, folio_index,
						     0, start,
						     threshold, found);
	}

	if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		struct ssdfs_peb_descriptor *desc;
		unsigned long *bmap;
		u64 start_peb;
		u16 pebs_count;
		u16 reserved_pebs;
		u16 last_selected_peb;
		unsigned long used_pebs;
		u32 found_cycles;
		u8 peb_type;
		u8 peb_state;
		int i;

		SSDFS_DBG("unable to find unused PEB: "
			  "found_for_threshold %lu, threshold %u, "
			  "found %lu, err %d\n",
			  found_for_threshold, threshold,
			  *found, err);

		bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
		start_peb = le64_to_cpu(hdr->start_peb);
		pebs_count = le16_to_cpu(hdr->pebs_count);
		reserved_pebs = le16_to_cpu(hdr->reserved_pebs);
		last_selected_peb = le16_to_cpu(hdr->last_selected_peb);
		used_pebs = bitmap_weight(bmap, pebs_count);

		SSDFS_DBG("hdr %p, start_peb %llu, pebs_count %u, "
			  "last_selected_peb %u, "
			  "reserved_pebs %u, used_pebs %lu\n",
			  hdr, start_peb, pebs_count, last_selected_peb,
			  reserved_pebs, used_pebs);
		SSDFS_DBG("lebs_count %u, mapped_lebs %u, migrating_lebs %u, "
			  "reserved_pebs %u, pre_erase_pebs %u, "
			  "recovering_pebs %u\n",
			  fdesc->lebs_count,
			  fdesc->mapped_lebs,
			  fdesc->migrating_lebs,
			  fdesc->reserved_pebs,
			  fdesc->pre_erase_pebs,
			  fdesc->recovering_pebs);

		for (i = 0; i < max; i++) {
			desc = GET_PEB_DESCRIPTOR(hdr, (u16)i);
			if (IS_ERR_OR_NULL(desc))
				continue;

			found_cycles = le32_to_cpu(desc->erase_cycles);
			peb_type = desc->type;
			peb_state = desc->state;

			SSDFS_DBG("index %d, found_cycles %u, "
				  "peb_type %#x, peb_state %#x\n",
				  i, found_cycles,
				  peb_type, peb_state);
		}
#endif /* CONFIG_SSDFS_DEBUG */

		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find unused PEB: err %d\n", err);
		return err;
	}

	return 0;
}

enum {
	SSDFS_MAPTBL_MAPPING_PEB,
	SSDFS_MAPTBL_MIGRATING_PEB,
	SSDFS_MAPTBL_PEB_PURPOSE_MAX
};

/*
 * ssdfs_maptbl_select_unused_peb() - select unused PEB
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @hdr: PEB table fragment's header
 * @folio_index: folio index in the fragment
 * @pebs_per_volume: number of PEBs per whole volume
 * @peb_goal: PEB purpose
 * @item_index: pointer on found item index [out]
 *
 * This method tries to find unused PEB and to set this
 * PEB as used.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENODATA    - unable to find unused PEB.
 */
static
int ssdfs_maptbl_select_unused_peb(struct ssdfs_peb_mapping_table *tbl,
				   struct ssdfs_maptbl_fragment_desc *fdesc,
				   struct ssdfs_peb_table_fragment_header *hdr,
				   pgoff_t folio_index,
				   u64 pebs_per_volume,
				   int peb_goal,
				   u16 *item_index)
{
	unsigned long *bmap;
	u64 start_peb;
	u16 pebs_count;
	u16 unused_pebs;
	u16 reserved_pebs;
	u16 last_selected_peb;
	unsigned long used_pebs;
	unsigned long start = 0;
	unsigned long found = ULONG_MAX;
	u32 erase_cycles = U32_MAX;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr || !fdesc || !item_index);
	BUG_ON(peb_goal >= SSDFS_MAPTBL_PEB_PURPOSE_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	*item_index = U16_MAX;

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
	start_peb = le64_to_cpu(hdr->start_peb);
	pebs_count = le16_to_cpu(hdr->pebs_count);
	reserved_pebs = le16_to_cpu(hdr->reserved_pebs);
	last_selected_peb = le16_to_cpu(hdr->last_selected_peb);
	used_pebs = bitmap_weight(bmap, pebs_count);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("hdr %p, start_peb %llu, pebs_count %u, "
		  "last_selected_peb %u, "
		  "reserved_pebs %u, used_pebs %lu\n",
		  hdr, start_peb, pebs_count, last_selected_peb,
		  reserved_pebs, used_pebs);
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u, "
		  "pre_erase_pebs %u, recovering_pebs %u\n",
		  fdesc->mapped_lebs, fdesc->migrating_lebs,
		  fdesc->pre_erase_pebs, fdesc->recovering_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	if ((start_peb + pebs_count) > pebs_per_volume) {
		/* correct value */
		pebs_count = (u16)(pebs_per_volume - start_peb);
	}

	if (used_pebs > pebs_count) {
		SSDFS_ERR("used_pebs %lu > pebs_count %u\n",
			  used_pebs, pebs_count);
		return -ERANGE;
	}

	unused_pebs = pebs_count - used_pebs;

	switch (peb_goal) {
	case SSDFS_MAPTBL_MAPPING_PEB:
		if (unused_pebs <= reserved_pebs) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unused_pebs %u, reserved_pebs %u\n",
				  unused_pebs, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */
			return -ENODATA;
		}
		break;

	case SSDFS_MAPTBL_MIGRATING_PEB:
		if (reserved_pebs == 0 && unused_pebs == 0) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("hdr %p, start_peb %llu, pebs_count %u, "
				  "last_selected_peb %u, unused_pebs %u, "
				  "reserved_pebs %u, used_pebs %lu\n",
				  hdr, start_peb, pebs_count,
				  last_selected_peb, unused_pebs,
				  reserved_pebs, used_pebs);
			SSDFS_DBG("mapped_lebs %u, migrating_lebs %u, "
				  "pre_erase_pebs %u, recovering_pebs %u\n",
				  fdesc->mapped_lebs,
				  fdesc->migrating_lebs,
				  fdesc->pre_erase_pebs,
				  fdesc->recovering_pebs);
#endif /* CONFIG_SSDFS_DEBUG */
			return -ENODATA;
		}
		break;

	default:
		BUG();
	};

	if ((last_selected_peb + 1) >= pebs_count)
		last_selected_peb = 0;

	err = ssdfs_maptbl_find_unused_peb(tbl, fdesc,
					   hdr, folio_index,
					   last_selected_peb,
					   pebs_count, used_pebs,
					   &found, &erase_cycles);
	if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to find the unused peb: "
			  "peb_goal %#x, err %d\n",
			  peb_goal, err);
#endif /* CONFIG_SSDFS_DEBUG */

		switch (peb_goal) {
		case SSDFS_MAPTBL_MIGRATING_PEB:
			if (reserved_pebs > 0 || unused_pebs > 0) {
				err = -EBUSY;
			}
			break;

		default:
			/* do nothing */
			break;
		}

		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find unused peb: "
			  "start %lu, pebs_count %u, err %d\n",
			  start, pebs_count, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(found >= U16_MAX);
	BUG_ON(erase_cycles >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	bitmap_set(bmap, found, 1);
	hdr->last_selected_peb = cpu_to_le16((u16)found);

	switch (peb_goal) {
	case SSDFS_MAPTBL_MAPPING_PEB:
		/* do nothing */
		break;

	case SSDFS_MAPTBL_MIGRATING_PEB:
		if (reserved_pebs > 0) {
			le16_add_cpu(&hdr->reserved_pebs, -1);
			fdesc->reserved_pebs--;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("hdr->reserved_pebs %u\n",
				  le16_to_cpu(hdr->reserved_pebs));
#endif /* CONFIG_SSDFS_DEBUG */
		}
		break;

	default:
		BUG();
	};

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("found %lu, erase_cycles %u\n",
		  found, erase_cycles);
#endif /* CONFIG_SSDFS_DEBUG */

	*item_index = (u16)found;

	return 0;
}

/*
 * __ssdfs_maptbl_map_leb2peb() - map LEB into PEB
 * @fdesc: fragment descriptor
 * @hdr: PEB table fragment's header
 * @leb_id: LEB ID number
 * @folio_index: folio index in the fragment
 * @peb_type: type of the PEB
 * @pebr: description of PEBs relation [out]
 *
 * This method sets mapping association between LEB and PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENOENT     - unable to select unused PEB.
 */
static
int __ssdfs_maptbl_map_leb2peb(struct ssdfs_peb_mapping_table *tbl,
				struct ssdfs_maptbl_fragment_desc *fdesc,
				struct ssdfs_peb_table_fragment_header *hdr,
				u64 leb_id, pgoff_t folio_index, u8 peb_type,
				struct ssdfs_maptbl_peb_relation *pebr)
{
	struct ssdfs_peb_descriptor *peb_desc;
	struct ssdfs_leb_table_fragment_header *lebtbl_hdr;
	struct ssdfs_leb_descriptor *leb_desc;
	struct ssdfs_maptbl_peb_descriptor *ptr = NULL;
	struct folio *folio;
	void *kaddr;
	u16 item_index;
	u16 peb_index = 0;
	pgoff_t lebtbl_folio;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc || !hdr || !pebr);

	if (peb_type >= SSDFS_MAPTBL_PEB_TYPE_MAX) {
		SSDFS_ERR("invalid peb_type %#x\n",
			  peb_type);
		return -EINVAL;
	}

	SSDFS_DBG("fdesc %p, hdr %p, leb_id %llu, peb_type %#x, pebr %p\n",
		  fdesc, hdr, leb_id, peb_type, pebr);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_maptbl_select_unused_peb(tbl, fdesc, hdr,
					     folio_index,
					     tbl->pebs_count,
					     SSDFS_MAPTBL_MAPPING_PEB,
					     &item_index);
	if (err == -ENODATA) {
		SSDFS_DBG("unable to select unused peb\n");
		return -ENOENT;
	} else if (unlikely(err)) {
		SSDFS_DBG("fail to select unused peb: "
			  "err %d\n", err);
		return err;
	}

	memset(pebr, 0xFF, sizeof(struct ssdfs_maptbl_peb_relation));

	peb_desc = GET_PEB_DESCRIPTOR(hdr, item_index);
	if (IS_ERR_OR_NULL(peb_desc)) {
		err = IS_ERR(peb_desc) ? PTR_ERR(peb_desc) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "index %u, err %d\n",
			  item_index, err);
		return err;
	}

	peb_desc->type = peb_type;
	peb_desc->state = SSDFS_MAPTBL_CLEAN_PEB_STATE;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, state %#x\n",
		  GET_PEB_ID(hdr, item_index), peb_desc->state);
#endif /* CONFIG_SSDFS_DEBUG */

	lebtbl_folio = LEBTBL_FOLIO_INDEX(fdesc, leb_id);
	if (lebtbl_folio == ULONG_MAX) {
		SSDFS_ERR("fail to define folio_index: "
			  "leb_id %llu\n",
			  leb_id);
		return -ERANGE;
	}

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, lebtbl_folio);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  lebtbl_folio);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	leb_desc = GET_LEB_DESCRIPTOR(kaddr, leb_id);
	if (IS_ERR_OR_NULL(leb_desc)) {
		err = IS_ERR(leb_desc) ? PTR_ERR(leb_desc) : -ERANGE;
		SSDFS_ERR("fail to get leb_descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_folio_processing;
	}

	peb_index = DEFINE_PEB_INDEX_IN_FRAGMENT(fdesc, folio_index, item_index);
	if (peb_index == U16_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to define peb index\n");
		goto finish_folio_processing;
	}

	leb_desc->physical_index = cpu_to_le16(peb_index);
	leb_desc->relation_index = cpu_to_le16(U16_MAX);

	lebtbl_hdr = (struct ssdfs_leb_table_fragment_header *)kaddr;
	le16_add_cpu(&lebtbl_hdr->mapped_lebs, 1);

	ptr = &pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX];
	ptr->peb_id = le64_to_cpu(hdr->start_peb) + item_index;
	ptr->shared_peb_index = peb_desc->shared_peb_index;
	ptr->erase_cycles = le32_to_cpu(peb_desc->erase_cycles);
	ptr->type = peb_desc->type;
	ptr->state = peb_desc->state;
	ptr->flags = peb_desc->flags;

finish_folio_processing:
	kunmap_local(kaddr);

	if (!err) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("leb_id %llu, item_index %u, peb_index %u, "
			  "start_peb %llu, peb_id %llu\n",
			  leb_id, item_index, peb_index,
			  le64_to_cpu(hdr->start_peb),
			  ptr->peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
							lebtbl_folio);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  lebtbl_folio, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

static
int ssdfs_maptbl_reserve_free_pages(struct ssdfs_fs_info *fsi)
{
	u64 free_pebs = 0;
	u64 free_pages = 0;
	u64 reserved_pages = 0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&fsi->volume_state_lock);
	free_pages = fsi->free_pages;
	free_pebs = div64_u64(free_pages, fsi->pages_per_peb);
	if (free_pebs >= 1) {
		reserved_pages = fsi->pages_per_peb;
		if (fsi->free_pages >= reserved_pages) {
			fsi->free_pages -= reserved_pages;
			free_pages = fsi->free_pages;
		} else
			err = -ERANGE;
	} else
		err = -ENOSPC;
	spin_unlock(&fsi->volume_state_lock);

	if (unlikely(err)) {
		SSDFS_WARN("fail to reserve PEB: "
			  "free_pages %llu, err %d\n",
			  free_pages, err);
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("free_pages %llu, reserved_pages %llu\n",
			  free_pages, reserved_pages);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	return err;
}

static inline
void ssdfs_maptbl_free_reserved_pages(struct ssdfs_fs_info *fsi)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_increase_volume_free_pages(fsi, fsi->pages_per_peb);
}

static inline
bool can_peb_be_reserved(struct ssdfs_fs_info *fsi,
			 struct ssdfs_peb_table_fragment_header *hdr)
{
	unsigned long *bmap;
	u16 pebs_count;
	u16 used_pebs;
	u16 unused_pebs;
	u16 reserved_pebs;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !hdr);
#endif /* CONFIG_SSDFS_DEBUG */

	pebs_count = le16_to_cpu(hdr->pebs_count);
	reserved_pebs = le16_to_cpu(hdr->reserved_pebs);

	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
	used_pebs = bitmap_weight(bmap, pebs_count);
	unused_pebs = pebs_count - used_pebs;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebs_count %u, used_pebs %u, "
		  "unused_pebs %u, reserved_pebs %u\n",
		  pebs_count, used_pebs,
		  unused_pebs, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unused_pebs == 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to reserve PEB: "
			  "pebs_count %u, used_pebs %u, "
			  "unused_pebs %u, reserved_pebs %u\n",
			  pebs_count, used_pebs,
			  unused_pebs, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */
		return false;
	} else if ((reserved_pebs + 1) >= unused_pebs) {
		/*
		 * Mapping operation takes one PEB +
		 * reservation needs another one.
		 */
		if (reserved_pebs > unused_pebs) {
			SSDFS_WARN("fail to reserve PEB: "
				  "pebs_count %u, used_pebs %u, "
				  "unused_pebs %u, reserved_pebs %u\n",
				  pebs_count, used_pebs,
				  unused_pebs, reserved_pebs);
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to reserve PEB: "
				  "pebs_count %u, used_pebs %u, "
				  "unused_pebs %u, reserved_pebs %u\n",
				  pebs_count, used_pebs,
				  unused_pebs, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */
		}

		return false;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("PEB can be reserved\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return true;
}

/*
 * __ssdfs_maptbl_try_map_leb2peb() - try to map LEB into PEB
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 * @start_peb_id: fragment's starting PEB ID number
 * @peb_type: type of the PEB
 * @pebr: description of PEBs relation [out]
 *
 * This method tries to set association between LEB identification
 * number and PEB identification number.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EACCES     - PEB stripe is under recovering.
 * %-ENOENT     - provided @leb_id cannot be mapped.
 */
static
int __ssdfs_maptbl_try_map_leb2peb(struct ssdfs_peb_mapping_table *tbl,
				   struct ssdfs_maptbl_fragment_desc *fdesc,
				   u64 leb_id, u64 start_peb_id, u8 peb_type,
				   struct ssdfs_maptbl_peb_relation *pebr)
{
	struct ssdfs_fs_info *fsi;
	struct folio *folio;
	void *kaddr;
	struct ssdfs_peb_table_fragment_header *hdr;
	pgoff_t folio_index;
	u32 stripe_id;
	u16 pebs_count;
	u32 stripe_pebs_count;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc || !pebr);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	if (peb_type >= SSDFS_MAPTBL_PEB_TYPE_MAX) {
		SSDFS_ERR("invalid peb_type %#x\n",
			  peb_type);
		return -EINVAL;
	}

	SSDFS_DBG("tbl %p, fdesc %p, leb_id %llu, "
		  "start_peb_id %llu, peb_type %#x\n",
		  tbl, fdesc, leb_id, start_peb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = tbl->fsi;
	stripe_pebs_count = (u32)fdesc->pebs_per_page * fdesc->stripe_pages;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(fdesc->start_leb > start_peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	stripe_id = ssdfs_maptbl_calculate_stripe_index(tbl, fdesc,
							start_peb_id);
	folio_index = ssdfs_maptbl_define_pebtbl_folio(tbl, fdesc,
							start_peb_id,
							U16_MAX);
	if (folio_index == ULONG_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to define PEB table's folio_index: "
			  "start_peb_id %llu\n", start_peb_id);
		goto finish_fragment_change;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_peb_id %llu, fdesc->start_leb %llu, "
		  "tbl->pebs_per_stripe %u, stripe_id %u, "
		  "folio_index %lu\n",
		  start_peb_id, fdesc->start_leb,
		  tbl->pebs_per_stripe, stripe_id,
		  folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		goto finish_fragment_change;
	}

	kaddr = kmap_local_folio(folio, 0);

	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;

	if (stripe_id != le16_to_cpu(hdr->stripe_id)) {
		err = -EIO;
		SSDFS_ERR("corrupted fragment: "
			  "stripe_id %u != hdr->stripe_id %u\n",
			  stripe_id,
			  le16_to_cpu(hdr->stripe_id));
		SSDFS_ERR("start_peb_id %llu, fdesc->start_leb %llu, "
			  "tbl->pebs_per_stripe %u, stripe_id %u, "
			  "folio_index %lu\n",
			  start_peb_id, fdesc->start_leb,
			  tbl->pebs_per_stripe, stripe_id,
			  folio_index);
		goto finish_folio_processing;
	}

	if (start_peb_id != le64_to_cpu(hdr->start_peb)) {
		err = -EIO;
		SSDFS_ERR("corrupted fragment: "
			  "start_peb %llu != hdr->start_peb %llu\n",
			  start_peb_id,
			  le64_to_cpu(hdr->start_peb));
		goto finish_folio_processing;
	}

	pebs_count = le16_to_cpu(hdr->pebs_count);

	if (pebs_count == 0 || pebs_count > stripe_pebs_count) {
		err = -EIO;
		SSDFS_ERR("corrupted fragment: "
			  "pebs_count %u, stripe_pebs_count %u\n",
			  pebs_count,
			  stripe_pebs_count);
		goto finish_folio_processing;
	}

	if (is_pebtbl_stripe_recovering(hdr)) {
		err = -EACCES;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to map leb_id %llu: "
			  "stripe %u is under recovering\n",
			  leb_id,
			  le16_to_cpu(hdr->stripe_id));
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_folio_processing;
	}

	if (!can_be_mapped_leb2peb(tbl, fdesc, leb_id)) {
		err = ssdfs_maptbl_decrease_reserved_pebs(fsi, tbl, fdesc, hdr);
		if (err == -ENOSPC) {
			err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to decrease reserved_pebs %u\n",
				  le16_to_cpu(hdr->reserved_pebs));
			SSDFS_DBG("unable to map leb_id %llu: "
				  "value is out of threshold\n",
				  leb_id);
			SSDFS_DBG("fragment_id %u, start_leb %llu, lebs_count %u, "
				  "mapped_lebs %u, migrating_lebs %u, "
				  "reserved_pebs %u, pre_erase_pebs %u\n",
				  fdesc->fragment_id,
				  fdesc->start_leb,
				  fdesc->lebs_count,
				  fdesc->mapped_lebs,
				  fdesc->migrating_lebs,
				  fdesc->reserved_pebs,
				  fdesc->pre_erase_pebs);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_folio_processing;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to decrease reserved_pebs: err %d\n",
				  err);
			goto finish_folio_processing;
		}
	}

	if (!has_fragment_unused_pebs(hdr)) {
		err = ssdfs_maptbl_decrease_reserved_pebs(fsi, tbl, fdesc, hdr);
		if (err == -ENOSPC) {
			err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to decrease reserved_pebs %u\n",
				  le16_to_cpu(hdr->reserved_pebs));
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_folio_processing;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to decrease reserved_pebs: err %d\n",
				  err);
			goto finish_folio_processing;
		}
	}

	if (!has_fragment_unused_pebs(hdr)) {
		err = -ERANGE;
		SSDFS_ERR("fail to map leb_id %llu\n", leb_id);
		goto finish_folio_processing;
	}

	if (need_try2reserve_peb(fsi)) {
		/*
		 * Reservation could be not aligned with
		 * already mapped PEBs. Simply, try to align
		 * the number of reserved PEBs.
		 */
		err = ssdfs_maptbl_increase_reserved_pebs(fsi, fdesc, hdr);
		if (err == -ENOSPC) {
			err = 0;
			SSDFS_DBG("no space to reserve PEBs\n");
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to increase reserved PEBs: "
				  "err %d\n", err);
			goto finish_folio_processing;
		}

		if (has_fragment_unused_pebs(hdr) &&
		    !can_peb_be_reserved(fsi, hdr)) {
			err = ssdfs_maptbl_decrease_reserved_pebs(fsi, tbl,
								  fdesc, hdr);
			if (err == -ENOSPC) {
				err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("unable to decrease reserved_pebs %u\n",
					  le16_to_cpu(hdr->reserved_pebs));
#endif /* CONFIG_SSDFS_DEBUG */
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to decrease reserved_pebs: "
					  "err %d\n", err);
				goto finish_folio_processing;
			}
		}

		if (can_peb_be_reserved(fsi, hdr)) {
			err = ssdfs_maptbl_reserve_free_pages(fsi);
			if (err == -ENOSPC) {
				err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("unable to reserve PEB: "
					  "err %d\n", err);
#endif /* CONFIG_SSDFS_DEBUG */
				goto finish_folio_processing;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to reserve PEB: "
					  "err %d\n", err);
				goto finish_folio_processing;
			}
		} else {
			err = -ENOENT;
			SSDFS_DBG("unable to reserve PEB\n");
			goto finish_folio_processing;
		}
	}

	err = __ssdfs_maptbl_map_leb2peb(tbl, fdesc, hdr, leb_id,
					 folio_index, peb_type, pebr);
	if (err == -ENOENT) {
		if (need_try2reserve_peb(fsi)) {
			ssdfs_maptbl_free_reserved_pages(fsi);
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to map: leb_id %llu, folio_index %lu\n",
			  leb_id, folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

		goto finish_folio_processing;
	} else if (unlikely(err)) {
		if (need_try2reserve_peb(fsi)) {
			ssdfs_maptbl_free_reserved_pages(fsi);
		}

		SSDFS_ERR("fail to map leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_folio_processing;
	}

	fdesc->mapped_lebs++;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u\n",
		  fdesc->mapped_lebs, fdesc->migrating_lebs);
#endif /* CONFIG_SSDFS_DEBUG */

	if (need_try2reserve_peb(fsi)) {
		unsigned long *used_bmap;
		u16 pebs_count = le16_to_cpu(hdr->pebs_count);
		u16 reserved_pebs = le16_to_cpu(hdr->reserved_pebs);
		int used_pebs, unused_pebs;

		used_bmap =
		    (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
		used_pebs = bitmap_weight(used_bmap, pebs_count);
		unused_pebs = pebs_count - used_pebs;

		WARN_ON(unused_pebs < 0);

		if (reserved_pebs < unused_pebs) {
			le16_add_cpu(&hdr->reserved_pebs, 1);
			fdesc->reserved_pebs++;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_pebs %u\n",
		  le16_to_cpu(hdr->reserved_pebs));
	if (fdesc->reserved_pebs > fdesc->lebs_count) {
		SSDFS_ERR("reserved_pebs %u > lebs_count %u\n",
			  fdesc->reserved_pebs,
			  fdesc->lebs_count);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

finish_folio_processing:
	flush_dcache_folio(folio);
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	if (err == -EACCES || err == -ENOENT) {
		err = -ENOENT;

		if ((stripe_id + 1) < tbl->stripes_per_fragment) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to map: "
				  "try next stripe: stripe_id %u, "
				  "start_peb_id %llu, "
				  "stripes_per_fragment %u\n",
				  stripe_id, start_peb_id,
				  tbl->stripes_per_fragment);
#endif /* CONFIG_SSDFS_DEBUG */
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to map: "
				  "no more stripes: stripe_id %u, "
				  "start_peb_id %llu, "
				  "stripes_per_fragment %u\n",
				  stripe_id, start_peb_id,
				  tbl->stripes_per_fragment);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

finish_fragment_change:
	return err;
}

/*
 * ssdfs_maptbl_try_map_leb2peb() - try to map LEB into PEB
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 * @peb_type: type of the PEB
 * @pebr: description of PEBs relation [out]
 *
 * This method tries to set association between LEB identification
 * number and PEB identification number.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EACCES     - PEB stripe is under recovering.
 * %-ENOENT     - provided @leb_id cannot be mapped.
 */
static
int ssdfs_maptbl_try_map_leb2peb(struct ssdfs_peb_mapping_table *tbl,
				 struct ssdfs_maptbl_fragment_desc *fdesc,
				 u64 leb_id, u8 peb_type,
				 struct ssdfs_maptbl_peb_relation *pebr)
{
	u64 start_peb;
	u64 end_peb;
	int err = -ENOENT;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc || !pebr);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	if (peb_type >= SSDFS_MAPTBL_PEB_TYPE_MAX) {
		SSDFS_ERR("invalid peb_type %#x\n",
			  peb_type);
		return -EINVAL;
	}

	SSDFS_DBG("tbl %p, fdesc %p, leb_id %llu, peb_type %#x\n",
		  tbl, fdesc, leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	start_peb = fdesc->start_leb;
	end_peb = fdesc->start_leb + fdesc->lebs_count;

	while (start_peb < end_peb) {
		err = __ssdfs_maptbl_try_map_leb2peb(tbl, fdesc,
						     leb_id, start_peb,
						     peb_type, pebr);
		if (err == -ENOENT) {
			err = 0;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to map: "
				  "leb_id %llu, start_peb %llu\n",
				  leb_id, start_peb);
#endif /* CONFIG_SSDFS_DEBUG */
			start_peb += fdesc->pebs_per_page;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to map: leb_id %llu, err %d\n",
				  leb_id, err);
			return err;
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu has been mapped\n", leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return 0;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("unable to map: leb_id %llu\n", leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	return -ENOENT;
}

/*
 * need_erase_pebs_now() - does it need to erase dirty PEBs now?
 * @fdesc: fragment descriptor
 */
static inline
bool need_erase_pebs_now(struct ssdfs_maptbl_fragment_desc *fdesc)
{
	u32 percentage;
	u32 unused_lebs;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);
	BUG_ON(!rwsem_is_locked(&fdesc->lock));
#endif /* CONFIG_SSDFS_DEBUG */

	unused_lebs = fdesc->lebs_count;
	unused_lebs -= fdesc->mapped_lebs;
	unused_lebs -= fdesc->migrating_lebs;
	unused_lebs -= fdesc->pre_erase_pebs;
	unused_lebs -= fdesc->recovering_pebs;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("lebs_count %u, mapped_lebs %u, "
		  "migrating_lebs %u, pre_erase_pebs %u, "
		  "recovering_pebs %u, reserved_pebs %u, "
		  "unused_lebs %u\n",
		  fdesc->lebs_count, fdesc->mapped_lebs,
		  fdesc->migrating_lebs, fdesc->pre_erase_pebs,
		  fdesc->recovering_pebs, fdesc->reserved_pebs,
		  unused_lebs);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unused_lebs > 0)
		return false;

	percentage = (fdesc->pre_erase_pebs * 100) / fdesc->lebs_count;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("lebs_count %u, pre_erase_pebs %u, "
		  "percentage %u\n",
		  fdesc->lebs_count,
		  fdesc->pre_erase_pebs,
		  percentage);
#endif /* CONFIG_SSDFS_DEBUG */

	if (percentage > SSDFS_PRE_ERASE_PEB_THRESHOLD_PCT)
		return true;

	return false;
}

/*
 * ssdfs_maptbl_map_leb2peb() - map LEB into PEB
 * @fsi: file system info object
 * @leb_id: LEB ID number
 * @peb_type: type of the PEB
 * @pebr: description of PEBs relation [out]
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to set association between LEB identification
 * number and PEB identification number.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EACCES     - PEB stripe is under recovering.
 * %-ENOENT     - provided @leb_id cannot be mapped.
 * %-EEXIST     - LEB is mapped yet.
 */
int ssdfs_maptbl_map_leb2peb(struct ssdfs_fs_info *fsi,
			     u64 leb_id, u8 peb_type,
			     struct ssdfs_maptbl_peb_relation *pebr,
			     struct completion **end)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_cache *cache;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	struct ssdfs_leb_descriptor leb_desc;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !pebr || !end);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("fsi %p, leb_id %llu, pebr %p, init_end %p\n",
		  fsi, leb_id, pebr, end);
#else
	SSDFS_DBG("fsi %p, leb_id %llu, pebr %p, init_end %p\n",
		  fsi, leb_id, pebr, end);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	*end = NULL;
	memset(pebr, 0xFF, sizeof(struct ssdfs_maptbl_peb_relation));

	tbl = fsi->maptbl;
	cache = &tbl->fsi->maptbl_cache;

	if (!tbl) {
		SSDFS_CRIT("mapping table is absent\n");
		return -ERANGE;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE &&
	    atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
		/*
		 * Continue logic
		 */
	} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		*end = &tbl->flush_end;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("need wait flush ending: "
			  "leb_id %llu, peb_type %#x\n",
			  leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	if (is_unmount_finishing_flushing(tbl->fsi)) {
		SSDFS_WARN("fail to map LEB to PEB: "
			   "leb_id %llu\n", leb_id);
		return -EFAULT;
	}

	down_read(&tbl->tbl_lock);

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_mapping;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		goto finish_mapping;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_mapping;
	}

	down_write(&fdesc->lock);

	if (need_erase_pebs_now(fdesc)) {
		up_write(&fdesc->lock);
		up_read(&tbl->tbl_lock);

		err = ssdfs_maptbl_erase_dirty_pebs_now(tbl);
		if (unlikely(err)) {
			SSDFS_ERR("fail to erase dirty PEBs: err %d\n", err);
			err = 0;
			/* continue logic */
		}

		down_read(&tbl->tbl_lock);
		down_write(&fdesc->lock);
	} else if (fdesc->pre_erase_pebs > 0)
		wake_up_all(&fsi->maptbl->wait_queue);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_get_peb_relation(fdesc, &leb_desc, pebr);
	if (err != -ENODATA) {
		if (unlikely(err)) {
			SSDFS_ERR("fail to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_fragment_change;
		} else {
			err = -EEXIST;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu is mapped yet\n", leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_fragment_change;
		}
	} else
		err = 0;

	err = ssdfs_maptbl_try_map_leb2peb(tbl, fdesc, leb_id, peb_type, pebr);
	if (err == -ENOENT) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to map: leb_id %llu, peb_type %#x\n",
			  leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_fragment_change;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to map: leb_id %llu, peb_type %#x, err %d\n",
			  leb_id, peb_type, err);
		goto finish_fragment_change;
	}

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

finish_mapping:
	up_read(&tbl->tbl_lock);

	if (err == -EAGAIN && should_cache_peb_info(peb_type)) {
		err = ssdfs_maptbl_cache_convert_leb2peb(cache, leb_id,
							 pebr);
		if (err == -ENODATA) {
			err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to convert LEB to PEB: "
				  "leb_id %llu\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to convert LEB to PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
		} else {
			err = -EEXIST;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu is mapped yet\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	} else if (!err && should_cache_peb_info(peb_type)) {
		err = ssdfs_maptbl_cache_map_leb2peb(cache, leb_id, pebr,
						SSDFS_PEB_STATE_CONSISTENT);
		if (unlikely(err)) {
			SSDFS_ERR("fail to cache LEB/PEB mapping: "
				  "leb_id %llu, peb_id %llu, err %d\n",
				  leb_id,
				  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id,
				  err);
			err = -EFAULT;
		}
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("leb_id %llu, pebs_count %llu\n",
		  leb_id, tbl->pebs_count);
	SSDFS_ERR("MAIN_INDEX: peb_id %llu, type %#x, "
		  "state %#x, consistency %#x; "
		  "RELATION_INDEX: peb_id %llu, type %#x, "
		  "state %#x, consistency %#x\n",
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].type,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].state,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].consistency,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].peb_id,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].type,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].state,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].consistency);
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("leb_id %llu, pebs_count %llu\n",
		  leb_id, tbl->pebs_count);
	SSDFS_DBG("MAIN_INDEX: peb_id %llu, type %#x, "
		  "state %#x, consistency %#x; "
		  "RELATION_INDEX: peb_id %llu, type %#x, "
		  "state %#x, consistency %#x\n",
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].type,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].state,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].consistency,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].peb_id,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].type,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].state,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].consistency);
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (!err) {
		u64 peb_id = pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id;
		loff_t offset = peb_id * fsi->erasesize;

		err = fsi->devops->open_zone(fsi->sb, offset);
		if (err == -EOPNOTSUPP && fsi->device.type != SSDFS_ZNS_DEVICE) {
			/* ignore error */
			err = 0;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to open zone: "
				  "offset %llu, err %d\n",
				  offset, err);
			return err;
		}
	}

	return err;
}

/*
 * ssdfs_maptbl_find_pebtbl_folio() - find next folio of PEB table
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @cur_index: current folio index
 * @start_index: folio index in the start of searching
 *
 * This method tries to find a next folio of PEB table.
 */
static
pgoff_t ssdfs_maptbl_find_pebtbl_folio(struct ssdfs_peb_mapping_table *tbl,
					struct ssdfs_maptbl_fragment_desc *fdesc,
					pgoff_t cur_index,
					pgoff_t start_index)
{
	pgoff_t index;
	u32 pebtbl_folios, fragment_folios;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("maptbl %p, fdesc %p, cur_index %lu, start_index %lu\n",
		  tbl, fdesc, cur_index, start_index);

	BUG_ON(!tbl || !fdesc);
	BUG_ON((tbl->stripes_per_fragment * fdesc->stripe_pages) < cur_index);
	BUG_ON((tbl->stripes_per_fragment * fdesc->stripe_pages) < start_index);
	BUG_ON(cur_index < fdesc->lebtbl_pages);
	BUG_ON(start_index < fdesc->lebtbl_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	pebtbl_folios = tbl->stripes_per_fragment * fdesc->stripe_pages;
	fragment_folios = (u32)fdesc->lebtbl_pages + pebtbl_folios;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(cur_index >= fragment_folios);
	BUG_ON(start_index >= fragment_folios);
#endif /* CONFIG_SSDFS_DEBUG */

	index = cur_index + fdesc->stripe_pages;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pebtbl_folios %u, fragment_folios %u, "
		  "fdesc->stripe_pages %u, cur_index %lu, "
		  "index %lu\n",
		  pebtbl_folios, fragment_folios,
		  fdesc->stripe_pages, cur_index,
		  index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (index >= fragment_folios)
		index = ULONG_MAX;

	return index;
}

/*
 * ssdfs_maptbl_try_decrease_reserved_pebs() - try decrease reserved PEBs
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 *
 * This method tries to decrease number of reserved PEBs.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EACCES     - fragment is recovering.
 * %-ENOENT     - unable to decrease the number of reserved PEBs.
 * %-ERANGE     - internal error.
 */
static int
ssdfs_maptbl_try_decrease_reserved_pebs(struct ssdfs_peb_mapping_table *tbl,
				    struct ssdfs_maptbl_fragment_desc *fdesc)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_table_fragment_header *hdr;
	struct folio *folio;
	void *kaddr;
	pgoff_t start_folio;
	pgoff_t folio_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !fdesc);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	SSDFS_DBG("start_leb %llu, end_leb %llu\n",
		  fdesc->start_leb,
		  fdesc->start_leb + fdesc->lebs_count);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = tbl->fsi;

	start_folio = ssdfs_maptbl_define_pebtbl_folio(tbl, fdesc,
							fdesc->start_leb,
							U16_MAX);
	if (start_folio == ULONG_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to define PEB table's folio_index: "
			  "start_peb_id %llu\n", fdesc->start_leb);
		goto finish_fragment_change;
	}

	folio_index = start_folio;

try_next_folio:
	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		goto finish_fragment_change;
	}

	kaddr = kmap_local_folio(folio, 0);

	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;

	if (is_pebtbl_stripe_recovering(hdr)) {
		err = -EACCES;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to decrease reserved_pebs: "
			  "stripe %u is under recovering\n",
			  le16_to_cpu(hdr->stripe_id));
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_folio_processing;
	}

	err = ssdfs_maptbl_decrease_reserved_pebs(fsi, tbl, fdesc, hdr);
	if (err == -ENOSPC) {
		err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to decrease reserved_pebs %u\n",
			  le16_to_cpu(hdr->reserved_pebs));
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_folio_processing;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to decrease reserved_pebs: err %d\n",
			  err);
		goto finish_folio_processing;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u, "
		  "reserved_pebs %u, pre_erase_pebs %u, "
		  "recovering_pebs %u\n",
		  fdesc->mapped_lebs, fdesc->migrating_lebs,
		  fdesc->reserved_pebs, fdesc->pre_erase_pebs,
		  fdesc->recovering_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

finish_folio_processing:
	flush_dcache_folio(folio);
	kunmap_local(kaddr);

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

	if (err == -EACCES || err == -ENOENT) {
		folio_index = ssdfs_maptbl_find_pebtbl_folio(tbl, fdesc,
							     folio_index,
							     start_folio);
		if (folio_index == ULONG_MAX)
			goto finish_fragment_change;
		else
			goto try_next_folio;
	}

finish_fragment_change:
	return err;
}

/*
 * ssdfs_maptbl_recommend_search_range() - recommend search range
 * @fsi: file system info object
 * @start_leb: recommended start LEB ID [in|out]
 * @end_leb: recommended end LEB ID [out]
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to find not exhausted fragment and
 * to share the starting/ending LEB ID of this fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENOENT     - all fragments have been exhausted.
 */
int ssdfs_maptbl_recommend_search_range(struct ssdfs_fs_info *fsi,
					u64 *start_leb,
					u64 *end_leb,
					struct completion **end)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	u64 start_search_leb;
	u64 found_start_leb = 0;
	u64 found_end_leb = 0;
	int start_index;
	bool is_found = false;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !start_leb || !end_leb || !end);

	SSDFS_DBG("fsi %p, start_leb %llu, end_leb %p, init_end %p\n",
		  fsi, *start_leb, end_leb, end);
#endif /* CONFIG_SSDFS_DEBUG */

	if (*start_leb >= fsi->nsegs) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start_leb %llu >= nsegs %llu",
			  *start_leb, fsi->nsegs);
#endif /* CONFIG_SSDFS_DEBUG */
		*start_leb = U64_MAX;
		*end_leb = U64_MAX;
		return -ENOENT;
	}

	start_search_leb = *start_leb;

	*start_leb = U64_MAX;
	*end_leb = U64_MAX;
	*end = NULL;

	tbl = fsi->maptbl;
	if (!tbl) {
		SSDFS_CRIT("mapping table is absent\n");
		return -ERANGE;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	err = -ENOENT;

	down_read(&tbl->tbl_lock);

	start_index = FRAGMENT_INDEX(tbl, start_search_leb);

	for (i = start_index; i < tbl->fragments_count; i++) {
		fdesc = ssdfs_maptbl_fragment_desc(tbl, i);
		if (!fdesc) {
			err = -ERANGE;
			SSDFS_ERR("fail to get fragment descriptor: "
				  "index %d\n", i);
			goto finish_check;
		}

		*end = &fdesc->init_end;

		state = atomic_read(&fdesc->state);
		if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
			err = -EFAULT;
			SSDFS_ERR("fragment is corrupted: index %d\n", i);
			goto finish_check;
		} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
			err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment is under initialization: "
				  "index %d\n", i);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_check;
		}

		down_read(&fdesc->lock);

		found_start_leb = fdesc->start_leb;
		found_end_leb = fdesc->start_leb + fdesc->lebs_count;
		is_found = can_be_mapped_leb2peb(tbl, fdesc, found_start_leb);

		if (!is_found) {
			err = ssdfs_maptbl_try_decrease_reserved_pebs(tbl,
								      fdesc);
			if (err == -ENOENT) {
				err = 0;
				SSDFS_DBG("unable to decrease reserved pebs: "
					  "found_start_leb %llu, found_end_leb %llu\n",
					  found_start_leb, found_end_leb);
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to decrease reserved pebs: "
					  "err %d\n", err);
				goto finish_fragment_processing;
			}

			is_found = can_be_mapped_leb2peb(tbl, fdesc,
							 found_start_leb);
		}

finish_fragment_processing:
		up_read(&fdesc->lock);

		*start_leb = max_t(u64, start_search_leb, found_start_leb);
		*end_leb = found_end_leb;

		if (is_found) {
			err = 0;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("recommend: start_leb %llu, end_leb %llu\n",
				  *start_leb, *end_leb);
#endif /* CONFIG_SSDFS_DEBUG */
			break;
		} else {
			err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment %d (leb_id %llu) is exhausted\n",
				  i, found_start_leb);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

finish_check:
	up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished: start_leb %llu, end_leb %llu, err %d\n",
		  *start_leb, *end_leb, err);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * __ssdfs_maptbl_change_peb_state() - change PEB state
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 * @selected_index: index of item in the whole fragment
 * @new_peb_state: new state of the PEB
 * @old_peb_state: old state of the PEB [out]
 *
 * This method tries to change the state of the PEB
 * in the mapping table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EACCES     - PEB stripe is under recovering.
 * %-EEXIST     - PEB has this state already.
 */
static
int __ssdfs_maptbl_change_peb_state(struct ssdfs_peb_mapping_table *tbl,
				    struct ssdfs_maptbl_fragment_desc *fdesc,
				    u64 leb_id,
				    u16 selected_index,
				    int new_peb_state,
				    int *old_peb_state)
{
	struct ssdfs_peb_table_fragment_header *hdr;
	struct ssdfs_peb_descriptor *peb_desc;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("tbl %p, fdesc %p, leb_id %llu, "
		  "selected_index %u, new_peb_state %#x\n",
		  tbl, fdesc, leb_id,
		  selected_index, new_peb_state);

	BUG_ON(!tbl || !fdesc || !old_peb_state);
	BUG_ON(selected_index >= U16_MAX);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));
	BUG_ON(!rwsem_is_locked(&fdesc->lock));

	if (new_peb_state <= SSDFS_MAPTBL_UNKNOWN_PEB_STATE ||
	    new_peb_state >= SSDFS_MAPTBL_PEB_STATE_MAX) {
		SSDFS_ERR("invalid PEB state %#x\n",
			  new_peb_state);
		return -EINVAL;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	*old_peb_state = SSDFS_MAPTBL_PEB_STATE_MAX;

	folio_index = ssdfs_maptbl_define_pebtbl_folio(tbl, fdesc,
							leb_id,
							selected_index);
	if (folio_index == ULONG_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to define PEB table's folio_index: "
			  "leb_id %llu\n", leb_id);
		goto finish_fragment_change;
	}

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		goto finish_fragment_change;
	}

	kaddr = kmap_local_folio(folio, 0);

	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;

	if (is_pebtbl_stripe_recovering(hdr)) {
		err = -EACCES;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to change the PEB state: "
			  "leb_id %llu: "
			  "stripe %u is under recovering\n",
			  leb_id,
			  le16_to_cpu(hdr->stripe_id));
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_folio_processing;
	}

	item_index = selected_index % fdesc->pebs_per_page;

	peb_desc = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(peb_desc)) {
		err = IS_ERR(peb_desc) ? PTR_ERR(peb_desc) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("leb_id %llu, peb_id %llu, item_index %u, "
		  "old_peb_state %#x, new_peb_state %#x\n",
		  leb_id, GET_PEB_ID(kaddr, item_index),
		  item_index, peb_desc->state, new_peb_state);
#endif /* CONFIG_SSDFS_DEBUG */

	*old_peb_state = peb_desc->state;

	if (peb_desc->state == (u8)new_peb_state) {
		err = -EEXIST;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("peb_state1 %#x == peb_state2 %#x\n",
			  peb_desc->state,
			  (u8)new_peb_state);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_folio_processing;
	} else
		peb_desc->state = (u8)new_peb_state;

finish_folio_processing:
	flush_dcache_folio(folio);
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

finish_fragment_change:
	return err;
}

/*
 * ssdfs_maptbl_change_peb_state() - change PEB state
 * @fsi: file system info object
 * @leb_id: LEB ID number
 * @peb_type: type of the PEB
 * @peb_state: new state of the PEB
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to change the state of the PEB
 * in the mapping table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EACCES     - PEB stripe is under recovering.
 * %-ENODATA    - uninitialized LEB descriptor.
 */
int ssdfs_maptbl_change_peb_state(struct ssdfs_fs_info *fsi,
				  u64 leb_id, u8 peb_type, int peb_state,
				  struct completion **end)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_cache *cache;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_leb_descriptor leb_desc;
	struct ssdfs_maptbl_peb_relation pebr;
	int state;
	u16 selected_index;
	int consistency;
	int old_peb_state = SSDFS_MAPTBL_PEB_STATE_MAX;
	int err = 0;

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("fsi %p, leb_id %llu, peb_type %#x, "
		  "peb_state %#x, init_end %p\n",
		  fsi, leb_id, peb_type, peb_state, end);
#else
	SSDFS_DBG("fsi %p, leb_id %llu, peb_type %#x, "
		  "peb_state %#x, init_end %p\n",
		  fsi, leb_id, peb_type, peb_state, end);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !end);
#endif /* CONFIG_SSDFS_DEBUG */

	tbl = fsi->maptbl;
	cache = &tbl->fsi->maptbl_cache;
	*end = NULL;

	if (peb_state <= SSDFS_MAPTBL_UNKNOWN_PEB_STATE ||
	    peb_state >= SSDFS_MAPTBL_PEB_STATE_MAX) {
		SSDFS_ERR("invalid PEB state %#x\n",
			  peb_state);
		return -EINVAL;
	}

	if (!tbl) {
		err = 0;

		if (should_cache_peb_info(peb_type)) {
			consistency = SSDFS_PEB_STATE_INCONSISTENT;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu, consistency %#x\n",
				  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_maptbl_cache_change_peb_state(cache,
								  leb_id,
								  peb_state,
								  consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to change PEB state: "
					  "leb_id %llu, peb_state %#x, "
					  "err %d\n",
					  leb_id, peb_state, err);
			}
		} else {
			err = -ERANGE;
			SSDFS_CRIT("mapping table is absent\n");
		}

		return err;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (is_unmount_finishing_flushing(tbl->fsi)) {
		if (should_cache_peb_info(peb_type)) {
			consistency = SSDFS_PEB_STATE_INCONSISTENT;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu, consistency %#x\n",
				  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_maptbl_cache_change_peb_state(cache,
								  leb_id,
								  peb_state,
								  consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to change PEB state: "
					  "leb_id %llu, peb_state %#x, "
					  "err %d\n",
					  leb_id, peb_state, err);
			}

			return err;
		} else {
			SSDFS_WARN("fail to change PEB state: "
				   "leb_id %llu, peb_state %#x\n",
				   leb_id, peb_state);
			return -EFAULT;
		}
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		if (should_cache_peb_info(peb_type)) {
			consistency = SSDFS_PEB_STATE_INCONSISTENT;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu, consistency %#x\n",
				  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_maptbl_cache_change_peb_state(cache,
								  leb_id,
								  peb_state,
								  consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to change PEB state: "
					  "leb_id %llu, peb_state %#x, "
					  "err %d\n",
					  leb_id, peb_state, err);
			}

			return err;
		} else {
			*end = &tbl->flush_end;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("need wait flush ending: "
				  "leb_id %llu, peb_type %#x\n",
				  leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
			return -EAGAIN;
		}
	}

	if (should_cache_peb_info(peb_type)) {
		/* resolve potential inconsistency */
		err = ssdfs_maptbl_convert_leb2peb(fsi, leb_id, peb_type,
						   &pebr, end);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment is under initialization: "
				  "leb_id %llu\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to resolve inconsistency: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			return err;
		}
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		if (should_cache_peb_info(peb_type)) {
			consistency = SSDFS_PEB_STATE_INCONSISTENT;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu, consistency %#x\n",
				  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_maptbl_cache_change_peb_state(cache,
								  leb_id,
								  peb_state,
								  consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to change PEB state: "
					  "leb_id %llu, peb_state %#x, "
					  "err %d\n",
					  leb_id, peb_state, err);
			}

			return err;
		}
	}

	down_read(&tbl->tbl_lock);

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_change_state;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n",
			  leb_id);
		goto finish_change_state;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_change_state;
	}

#ifdef CONFIG_SSDFS_DEBUG
	if (rwsem_is_locked(&fdesc->lock)) {
		SSDFS_DBG("fragment is locked -> lock fragment: "
			  "leb_id %llu\n", leb_id);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_get_peb_relation(fdesc, &leb_desc, &pebr);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get peb relation: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	switch (peb_state) {
	case SSDFS_MAPTBL_BAD_PEB_STATE:
	case SSDFS_MAPTBL_CLEAN_PEB_STATE:
	case SSDFS_MAPTBL_USING_PEB_STATE:
	case SSDFS_MAPTBL_USING_INVALIDATED_PEB_STATE:
	case SSDFS_MAPTBL_USED_PEB_STATE:
	case SSDFS_MAPTBL_PRE_DIRTY_PEB_STATE:
	case SSDFS_MAPTBL_DIRTY_PEB_STATE:
	case SSDFS_MAPTBL_PRE_ERASE_STATE:
	case SSDFS_MAPTBL_RECOVERING_STATE:
	case SSDFS_MAPTBL_MIGRATION_SRC_USING_STATE:
	case SSDFS_MAPTBL_MIGRATION_SRC_USING_INVALIDATED_STATE:
	case SSDFS_MAPTBL_MIGRATION_SRC_USED_STATE:
	case SSDFS_MAPTBL_MIGRATION_SRC_PRE_DIRTY_STATE:
	case SSDFS_MAPTBL_MIGRATION_SRC_DIRTY_STATE:
		selected_index = le16_to_cpu(leb_desc.physical_index);
		break;

	case SSDFS_MAPTBL_MIGRATION_DST_CLEAN_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_USING_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_USING_INVALIDATED_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_USED_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_PRE_DIRTY_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_DIRTY_STATE:
		selected_index = le16_to_cpu(leb_desc.relation_index);
		break;

	default:
		BUG();
	}

	if (selected_index == U16_MAX) {
		err = -ENODATA;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unitialized leb descriptor: "
			  "leb_id %llu\n", leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_fragment_change;
	}

	err = __ssdfs_maptbl_change_peb_state(tbl, fdesc, leb_id,
					      selected_index,
					      peb_state,
					      &old_peb_state);
	if (err == -EEXIST) {
		/*
		 * PEB has this state already.
		 * Don't set fragment dirty!!!
		 */
		goto finish_fragment_change;
	} else if (err == -EACCES) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to change the PEB state: "
			  "leb_id %llu: "
			  "stripe is under recovering\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_fragment_change;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to change the PEB state: "
			  "leb_id %llu, peb_state %#x, err %d\n",
			  leb_id, peb_state, err);
		goto finish_fragment_change;
	}

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

finish_change_state:
	up_read(&tbl->tbl_lock);

	if (err == -EAGAIN && should_cache_peb_info(peb_type)) {
		consistency = SSDFS_PEB_STATE_INCONSISTENT;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("leb_id %llu, consistency %#x\n",
			  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_maptbl_cache_change_peb_state(cache,
							  leb_id,
							  peb_state,
							  consistency);
		if (unlikely(err)) {
			SSDFS_ERR("fail to change PEB state: "
				  "leb_id %llu, peb_state %#x, "
				  "err %d\n",
				  leb_id, peb_state, err);
		}
	} else if (!err && should_cache_peb_info(peb_type)) {
		consistency = SSDFS_PEB_STATE_CONSISTENT;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("leb_id %llu, consistency %#x\n",
			  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_maptbl_cache_change_peb_state(cache,
							  leb_id,
							  peb_state,
							  consistency);
		if (unlikely(err)) {
			SSDFS_ERR("fail to change PEB state: "
				  "leb_id %llu, peb_state %#x, "
				  "err %d\n",
				  leb_id, peb_state, err);
		}
	} else if (err == -EEXIST) {
		/* PEB has this state already */
		err = 0;

		if (should_cache_peb_info(peb_type)) {
			consistency = SSDFS_PEB_STATE_CONSISTENT;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu, consistency %#x\n",
				  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_maptbl_cache_change_peb_state(cache,
								  leb_id,
								  peb_state,
								  consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to change PEB state: "
					  "leb_id %llu, peb_state %#x, "
					  "err %d\n",
					  leb_id, peb_state, err);
			}
		}
	}

	if (!err && fsi->device.type == SSDFS_ZNS_DEVICE) {
		u64 peb_id = U64_MAX;

		err = -ENODATA;

		switch (old_peb_state) {
		case SSDFS_MAPTBL_CLEAN_PEB_STATE:
		case SSDFS_MAPTBL_USING_PEB_STATE:
		case SSDFS_MAPTBL_USING_INVALIDATED_PEB_STATE:
			switch (peb_state) {
			case SSDFS_MAPTBL_USED_PEB_STATE:
			case SSDFS_MAPTBL_PRE_DIRTY_PEB_STATE:
			case SSDFS_MAPTBL_DIRTY_PEB_STATE:
			case SSDFS_MAPTBL_PRE_ERASE_STATE:
			case SSDFS_MAPTBL_RECOVERING_STATE:
			case SSDFS_MAPTBL_MIGRATION_SRC_USING_STATE:
			case SSDFS_MAPTBL_MIGRATION_SRC_USING_INVALIDATED_STATE:
			case SSDFS_MAPTBL_MIGRATION_SRC_USED_STATE:
			case SSDFS_MAPTBL_MIGRATION_SRC_PRE_DIRTY_STATE:
			case SSDFS_MAPTBL_MIGRATION_SRC_DIRTY_STATE:
				err = 0;
				selected_index = SSDFS_MAPTBL_MAIN_INDEX;
				peb_id = pebr.pebs[selected_index].peb_id;
				break;

			default:
				/* do nothing */
				break;
			}
			break;

		case SSDFS_MAPTBL_MIGRATION_DST_CLEAN_STATE:
		case SSDFS_MAPTBL_MIGRATION_DST_USING_STATE:
		case SSDFS_MAPTBL_MIGRATION_DST_USING_INVALIDATED_STATE:
			switch (peb_state) {
			case SSDFS_MAPTBL_MIGRATION_DST_USED_STATE:
			case SSDFS_MAPTBL_MIGRATION_DST_PRE_DIRTY_STATE:
			case SSDFS_MAPTBL_MIGRATION_DST_DIRTY_STATE:
				err = 0;
				selected_index = SSDFS_MAPTBL_RELATION_INDEX;
				peb_id = pebr.pebs[selected_index].peb_id;
				break;

			default:
				/* do nothing */
				break;
			}

		default:
			/* do nothing */
			break;
		};

		if (!err) {
			loff_t offset = peb_id * fsi->erasesize;

			err = fsi->devops->close_zone(fsi->sb, offset);
			if (unlikely(err)) {
				SSDFS_ERR("fail to close zone: "
					  "offset %llu, err %d\n",
					  offset, err);
				return err;
			}
		} else
			err = 0;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

/*
 * __ssdfs_maptbl_unmap_dirty_peb() - unmap dirty PEB
 * @ptr: fragment descriptor
 * @leb_id: LEB ID number
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_maptbl_unmap_dirty_peb(struct ssdfs_maptbl_fragment_desc *ptr,
				   u64 leb_id)
{
	struct ssdfs_leb_table_fragment_header *hdr;
	struct ssdfs_leb_descriptor *leb_desc;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr);

	SSDFS_DBG("fdesc %p, leb_id %llu\n",
		  ptr, leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = LEBTBL_FOLIO_INDEX(ptr, leb_id);
	if (folio_index == ULONG_MAX) {
		SSDFS_ERR("fail to define folio_index: "
			  "leb_id %llu\n",
			  leb_id);
		return -ERANGE;
	}

	folio = ssdfs_folio_array_get_folio_locked(&ptr->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	leb_desc = GET_LEB_DESCRIPTOR(kaddr, leb_id);
	if (IS_ERR_OR_NULL(leb_desc)) {
		err = IS_ERR(leb_desc) ? PTR_ERR(leb_desc) : -ERANGE;
		SSDFS_ERR("fail to get leb_descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_folio_processing;
	}

	leb_desc->physical_index = cpu_to_le16(U16_MAX);
	leb_desc->relation_index = cpu_to_le16(U16_MAX);

	hdr = (struct ssdfs_leb_table_fragment_header *)kaddr;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(le16_to_cpu(hdr->mapped_lebs) == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	le16_add_cpu(&hdr->mapped_lebs, -1);

finish_folio_processing:
	kunmap_local(kaddr);

	if (!err) {
		folio_mark_uptodate(folio);
		err = ssdfs_folio_array_set_folio_dirty(&ptr->array,
							folio_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
				  folio_index, err);
		}
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_prepare_pre_erase_state() - convert dirty PEB into pre-erased
 * @fsi: file system info object
 * @leb_id: LEB ID number
 * @peb_type: type of the PEB
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to convert dirty PEB into pre-erase state
 * in the mapping table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EACCES     - PEB stripe is under recovering.
 * %-ENODATA    - uninitialized LEB descriptor.
 * %-EBUSY      - maptbl is under flush operation.
 */
int ssdfs_maptbl_prepare_pre_erase_state(struct ssdfs_fs_info *fsi,
					 u64 leb_id, u8 peb_type,
					 struct completion **end)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_cache *cache;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_leb_descriptor leb_desc;
	int state;
	u16 physical_index, relation_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !end);

	SSDFS_DBG("fsi %p, leb_id %llu, peb_type %#x, "
		  "init_end %p\n",
		  fsi, leb_id, peb_type, end);
#endif /* CONFIG_SSDFS_DEBUG */

	tbl = fsi->maptbl;
	cache = &tbl->fsi->maptbl_cache;
	*end = NULL;

	if (!tbl) {
		SSDFS_WARN("operation is not supported\n");
		return -EOPNOTSUPP;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (is_unmount_finishing_flushing(fsi)) {
		SSDFS_WARN("unmount is in progress\n");
		return -EFAULT;
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE &&
	    atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
		/*
		 * Continue logic
		 */
	} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		SSDFS_DBG("maptbl is under flush\n");
		return -EBUSY;
	}

	down_read(&tbl->tbl_lock);

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_change_state;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n",
			  leb_id);
		goto finish_change_state;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_change_state;
	}

#ifdef CONFIG_SSDFS_DEBUG
	if (rwsem_is_locked(&fdesc->lock)) {
		SSDFS_DBG("fragment is locked -> lock fragment: "
			  "leb_id %llu\n", leb_id);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu doesn't be mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	if (is_leb_migrating(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu is under migration\n",
			  leb_id);
		goto finish_fragment_change;
	}

	physical_index = le16_to_cpu(leb_desc.physical_index);
	relation_index = le16_to_cpu(leb_desc.relation_index);

	if (relation_index != U16_MAX) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n",
			  leb_id);
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_set_pre_erase_state(fdesc, physical_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to move PEB into pre-erase state: "
			  "index %u, err %d\n",
			  physical_index, err);
		goto finish_fragment_change;
	}

	err = __ssdfs_maptbl_unmap_dirty_peb(fdesc, leb_id);
	if (unlikely(err)) {
		SSDFS_ERR("fail to change leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(fdesc->mapped_lebs == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc->mapped_lebs--;
	fdesc->pre_erase_pebs++;
	atomic_inc(&tbl->min_pre_erase_pebs);
	atomic_inc(&tbl->total_pre_erase_pebs);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u\n",
		  fdesc->mapped_lebs, fdesc->migrating_lebs);
	SSDFS_DBG("fdesc->pre_erase_pebs %u, "
		  "tbl->min_pre_erase_pebs %d, "
		  "tbl->total_pre_erase_pebs %d\n",
		  fdesc->pre_erase_pebs,
		  atomic_read(&tbl->min_pre_erase_pebs),
		  atomic_read(&tbl->total_pre_erase_pebs));
#endif /* CONFIG_SSDFS_DEBUG */

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

	if (should_cache_peb_info(peb_type)) {
		err = ssdfs_maptbl_cache_forget_leb2peb(cache, leb_id,
						SSDFS_PEB_STATE_CONSISTENT);
		if (err == -ENODATA || err == -EFAULT) {
			err = 0;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu is not in cache already\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to forget leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_change_state;
		}
	}

finish_change_state:
	wake_up(&tbl->wait_queue);
	up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_set_pre_erased_snapshot_peb() - set snapshot PEB as pre-erased
 * @fsi: file system info object
 * @peb_id: PEB ID number
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to convert snapshot PEB into pre-erase state
 * in the mapping table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EACCES     - PEB stripe is under recovering.
 * %-ENODATA    - uninitialized LEB descriptor.
 * %-EBUSY      - maptbl is under flush operation.
 */
int ssdfs_maptbl_set_pre_erased_snapshot_peb(struct ssdfs_fs_info *fsi,
					     u64 peb_id,
					     struct completion **end)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_peb_descriptor peb_desc;
	int state;
	u16 physical_index;
	u64 found_peb_id;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !end);

	SSDFS_DBG("fsi %p, peb_id %llu, init_end %p\n",
		  fsi, peb_id, end);
#endif /* CONFIG_SSDFS_DEBUG */

	tbl = fsi->maptbl;
	*end = NULL;

	if (!tbl) {
		SSDFS_WARN("operation is not supported\n");
		return -EOPNOTSUPP;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (is_unmount_finishing_flushing(fsi)) {
		SSDFS_WARN("unmount is in progress\n");
		return -EFAULT;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		SSDFS_DBG("maptbl is under flush\n");
		return -EBUSY;
	}

	down_read(&tbl->tbl_lock);

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, peb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "peb_id %llu, err %d\n",
			  peb_id, err);
		goto finish_change_state;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: peb_id %llu\n",
			  peb_id);
		goto finish_change_state;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: peb_id %llu\n",
			  peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_change_state;
	}

#ifdef CONFIG_SSDFS_DEBUG
	if (rwsem_is_locked(&fdesc->lock)) {
		SSDFS_DBG("fragment is locked -> lock fragment: "
			  "peb_id %llu\n", peb_id);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	down_write(&fdesc->lock);

	if (peb_id < fdesc->start_leb ||
	    peb_id > (fdesc->start_leb + fdesc->lebs_count)) {
		err = -ERANGE;
		SSDFS_ERR("peb_id %llu is out of range: "
			  "start_leb %llu, lebs_count %u\n",
			  peb_id, fdesc->start_leb, fdesc->lebs_count);
		goto finish_fragment_change;
	}

	physical_index = peb_id - fdesc->start_leb;

	err = ssdfs_maptbl_get_peb_descriptor(fdesc, physical_index,
					      &found_peb_id, &peb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get peb descriptor: "
			  "peb_id %llu, err %d\n",
			  peb_id, err);
		goto finish_fragment_change;
	}

	if (found_peb_id != peb_id) {
		err = -ERANGE;
		SSDFS_ERR("corrupted mapping table: "
			  "found_peb_id %llu != peb_id %llu\n",
			  found_peb_id, peb_id);
		goto finish_fragment_change;
	}

	if (peb_desc.state != SSDFS_MAPTBL_SNAPSHOT_STATE) {
		err = -ERANGE;
		SSDFS_ERR("unexpected PEB state: "
			  "peb_id %llu, state %#x\n",
			  peb_id, peb_desc.state);
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_set_pre_erase_state(fdesc, physical_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to move PEB into pre-erase state: "
			  "index %u, err %d\n",
			  physical_index, err);
		goto finish_fragment_change;
	}

	fdesc->pre_erase_pebs++;
	atomic_inc(&tbl->min_pre_erase_pebs);
	atomic_inc(&tbl->total_pre_erase_pebs);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fdesc->pre_erase_pebs %u, "
		  "tbl->min_pre_erase_pebs %d, "
		  "tbl->total_pre_erase_pebs %d\n",
		  fdesc->pre_erase_pebs,
		  atomic_read(&tbl->min_pre_erase_pebs),
		  atomic_read(&tbl->total_pre_erase_pebs));
#endif /* CONFIG_SSDFS_DEBUG */

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err) {
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, peb_id,
					SSDFS_MAPTBL_UNKNOWN_PEB_TYPE);
	}

finish_change_state:
	wake_up(&tbl->wait_queue);
	up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * has_fragment_reserved_pebs() - check that fragment has reserved PEBs
 * @hdr: PEB table fragment's header
 */
static inline
bool has_fragment_reserved_pebs(struct ssdfs_peb_table_fragment_header *hdr)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr);

	SSDFS_DBG("hdr %p, reserved_pebs %u\n",
		  hdr, le16_to_cpu(hdr->reserved_pebs));
#endif /* CONFIG_SSDFS_DEBUG */

	return le16_to_cpu(hdr->reserved_pebs) != 0;
}

/*
 * ssdfs_maptbl_select_pebtbl_folio() - select folio of PEB table
 * @tbl: pointer on mapping table object
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 * @folio_index: pointer on folio index [out]
 *
 * This method tries to select a folio of PEB table.
 */
static
int ssdfs_maptbl_select_pebtbl_folio(struct ssdfs_peb_mapping_table *tbl,
				     struct ssdfs_maptbl_fragment_desc *fdesc,
				     u64 leb_id, pgoff_t *folio_index)
{
	struct ssdfs_peb_table_fragment_header *hdr;
	unsigned long *bmap;
	struct folio *folio;
	void *kaddr;
	pgoff_t start_folio;
	pgoff_t first_valid_folio = ULONG_MAX;
	u16 pebs_count, used_pebs;
	u16 unused_pebs, reserved_pebs;
	bool is_recovering = false;
	bool has_reserved_pebs = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("maptbl %p, fdesc %p, leb_id %llu\n",
		  tbl, fdesc, leb_id);

	BUG_ON(!tbl || !fdesc || !folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

	*folio_index = ssdfs_maptbl_define_pebtbl_folio(tbl, fdesc,
							leb_id, U16_MAX);
	if (*folio_index == ULONG_MAX) {
		SSDFS_ERR("fail to define PEB table's folio_index: "
			  "leb_id %llu\n", leb_id);
		return -ERANGE;
	}

	start_folio = *folio_index;

try_next_folio:
	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, *folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: "
			  "folio_index %lu, err %d\n",
			  *folio_index, err);
		return -ERANGE;
	}

	kaddr = kmap_local_folio(folio, 0);

	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;
	bmap = (unsigned long *)&hdr->bmaps[SSDFS_PEBTBL_USED_BMAP][0];
	pebs_count = le16_to_cpu(hdr->pebs_count);
	used_pebs = bitmap_weight(bmap, pebs_count);
	unused_pebs = pebs_count - used_pebs;
	reserved_pebs = le16_to_cpu(hdr->reserved_pebs);
	is_recovering = is_pebtbl_stripe_recovering(hdr);

	has_reserved_pebs = has_fragment_reserved_pebs(hdr);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d, folio_index %lu\n",
		  folio, folio_ref_count(folio), *folio_index);
	SSDFS_DBG("pebs_count %u, used_pebs %u, unused_pebs %u, "
		  "reserved_pebs %u, is_recovering %#x, "
		  "has_reserved_pebs %#x\n",
		  pebs_count, used_pebs, unused_pebs,
		  reserved_pebs, is_recovering,
		  has_reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!has_reserved_pebs) {
		err = ssdfs_maptbl_increase_reserved_pebs(tbl->fsi, fdesc, hdr);
		if (!err) {
			reserved_pebs = le16_to_cpu(hdr->reserved_pebs);
			has_reserved_pebs = has_fragment_reserved_pebs(hdr);
		} else if (err == -ENOSPC && unused_pebs > 0) {
			/* we can take from the unused pool, anyway */
			err = 0;
		}
	}

	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

	if (err == -ENOSPC) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to find PEB table folio: "
			  "leb_id %llu, folio_index %lu\n",
			  leb_id, *folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

		*folio_index = ssdfs_maptbl_find_pebtbl_folio(tbl, fdesc,
							      *folio_index,
							      start_folio);
		if (*folio_index == ULONG_MAX)
			goto use_first_valid_folio;
		else {
			err = 0;
			goto try_next_folio;
		}
	} else if (unlikely(err)) {
		*folio_index = ULONG_MAX;
		SSDFS_ERR("fail to increase reserved pebs: "
			  "err %d\n", err);
		goto finish_select_pebtbl_folio;
	}

	if (is_recovering) {
		*folio_index = ssdfs_maptbl_find_pebtbl_folio(tbl, fdesc,
							      *folio_index,
							      start_folio);
		if (*folio_index == ULONG_MAX)
			goto use_first_valid_folio;
		else
			goto try_next_folio;
	} else if (!has_reserved_pebs) {
		if (unused_pebs > 0) {
			first_valid_folio = *folio_index;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("take from unused pool: "
				  "leb_id %llu, unused_pebs %u, "
				  "reserved_pebs %u\n",
				  leb_id, unused_pebs, reserved_pebs);
#endif /* CONFIG_SSDFS_DEBUG */
		} else {
			*folio_index = ULONG_MAX;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to find PEB table folio: "
				  "leb_id %llu\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		}

		goto finish_select_pebtbl_folio;
	} else if (unused_pebs > 0) {
		first_valid_folio = *folio_index;

		if (unused_pebs < reserved_pebs) {
			*folio_index = ssdfs_maptbl_find_pebtbl_folio(tbl,
								fdesc,
								*folio_index,
								start_folio);
			if (*folio_index == ULONG_MAX)
				goto use_first_valid_folio;
			else
				goto try_next_folio;
		} else
			goto finish_select_pebtbl_folio;
	} else
		goto finish_select_pebtbl_folio;

use_first_valid_folio:
	if (first_valid_folio >= ULONG_MAX) {
		if (fdesc->pre_erase_pebs > 0) {
			err = -EBUSY;
			wake_up_all(&tbl->wait_queue);
		} else
			err = -ENODATA;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to find PEB table folio: "
			  "leb_id %llu, fdesc->pre_erase_pebs %u, "
			  "total_pre_erase_pebs %d, err %d\n",
			  leb_id, fdesc->pre_erase_pebs,
			  atomic_read(&tbl->total_pre_erase_pebs),
			  err);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	*folio_index = first_valid_folio;

finish_select_pebtbl_folio:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio_index %lu\n", *folio_index);
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * ssdfs_maptbl_set_peb_descriptor() - change PEB descriptor
 * @fdesc: fragment descriptor
 * @pebtbl_folio: folio index of PEB table
 * @peb_goal: PEB purpose
 * @peb_type: type of the PEB
 * @item_index: item index in the memory folio [out]
 *
 * This method tries to change PEB descriptor in the PEB table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_peb_descriptor(struct ssdfs_peb_mapping_table *tbl,
				    struct ssdfs_maptbl_fragment_desc *fdesc,
				    pgoff_t pebtbl_folio,
				    int peb_goal,
				    u8 peb_type,
				    u16 *item_index)
{
	struct ssdfs_peb_table_fragment_header *hdr;
	struct ssdfs_peb_descriptor *peb_desc;
	struct folio *folio;
	void *kaddr;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc || !item_index);

	SSDFS_DBG("fdesc %p, pebtbl_folio %lu, "
		  "peb_goal %#x, peb_type %#x\n",
		  fdesc, pebtbl_folio, peb_goal, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	*item_index = U16_MAX;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, pebtbl_folio);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: "
			  "folio_index %lu, err %d\n",
			  pebtbl_folio, err);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	hdr = (struct ssdfs_peb_table_fragment_header *)kaddr;

	err = ssdfs_maptbl_select_unused_peb(tbl, fdesc, hdr,
					     pebtbl_folio,
					     tbl->pebs_count,
					     peb_goal,
					     item_index);
	if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to select unused peb\n");
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_set_peb_descriptor;
	} else if (err == -EBUSY) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to select unused peb\n");
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_set_peb_descriptor;
	} else if (unlikely(err)) {
		SSDFS_DBG("fail to select unused peb: "
			  "err %d\n", err);
		goto finish_set_peb_descriptor;
	}

	peb_desc = GET_PEB_DESCRIPTOR(hdr, *item_index);
	if (IS_ERR_OR_NULL(peb_desc)) {
		err = IS_ERR(peb_desc) ? PTR_ERR(peb_desc) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "index %u, err %d\n",
			  *item_index, err);
		goto finish_set_peb_descriptor;
	}

	peb_desc->type = peb_type;
	peb_desc->state = SSDFS_MAPTBL_MIGRATION_DST_CLEAN_STATE;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_id %llu, state %#x\n",
		  GET_PEB_ID(kaddr, *item_index),
		  peb_desc->state);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_mark_uptodate(folio);
	err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
						pebtbl_folio);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
			  pebtbl_folio, err);
	}

finish_set_peb_descriptor:
	flush_dcache_folio(folio);
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_set_leb_descriptor() - change LEB descriptor
 * @fdesc: fragment descriptor
 * @leb_id: LEB ID number
 * @pebtbl_folio: folio index of PEB table
 * @item_index: item index in the memory folio
 *
 * This method tries to change LEB descriptor in the LEB table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_leb_descriptor(struct ssdfs_maptbl_fragment_desc *fdesc,
				    u64 leb_id, pgoff_t pebtbl_folio,
				    u16 item_index)
{
	struct ssdfs_leb_descriptor *leb_desc;
	struct ssdfs_leb_table_fragment_header *lebtbl_hdr;
	struct folio *folio;
	void *kaddr;
	pgoff_t lebtbl_folio;
	u16 peb_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, leb_id %llu, pebtbl_folio %lu, "
		  "item_index %u\n",
		  fdesc, leb_id, pebtbl_folio, item_index);
#endif /* CONFIG_SSDFS_DEBUG */

	lebtbl_folio = LEBTBL_FOLIO_INDEX(fdesc, leb_id);
	if (lebtbl_folio == ULONG_MAX) {
		SSDFS_ERR("fail to define folio_index: "
			  "leb_id %llu\n",
			  leb_id);
		return -ERANGE;
	}

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, lebtbl_folio);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  lebtbl_folio);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	leb_desc = GET_LEB_DESCRIPTOR(kaddr, leb_id);
	if (IS_ERR_OR_NULL(leb_desc)) {
		err = IS_ERR(leb_desc) ? PTR_ERR(leb_desc) : -ERANGE;
		SSDFS_ERR("fail to get leb_descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_folio_processing;
	}

	peb_index = DEFINE_PEB_INDEX_IN_FRAGMENT(fdesc,
						 pebtbl_folio,
						 item_index);
	if (peb_index == U16_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to define peb index\n");
		goto finish_folio_processing;
	}

	leb_desc->relation_index = cpu_to_le16(peb_index);

	lebtbl_hdr = (struct ssdfs_leb_table_fragment_header *)kaddr;
	le16_add_cpu(&lebtbl_hdr->migrating_lebs, 1);

	folio_mark_uptodate(folio);
	err = ssdfs_folio_array_set_folio_dirty(&fdesc->array,
						lebtbl_folio);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set folio %lu dirty: err %d\n",
			  lebtbl_folio, err);
	}

finish_folio_processing:
	flush_dcache_folio(folio);
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_add_migration_peb() - associate PEB for migration
 * @fsi: file system info object
 * @leb_id: LEB ID number
 * @peb_type: type of the PEB
 * @pebr: description of PEBs relation [out]
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to add in the pair destination PEB for
 * data migration.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENODATA    - unable to find PEB for migration.
 * %-EEXIST     - LEB is under migration.
 */
int ssdfs_maptbl_add_migration_peb(struct ssdfs_fs_info *fsi,
				   u64 leb_id, u8 peb_type,
				   struct ssdfs_maptbl_peb_relation *pebr,
				   struct completion **end)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_cache *cache;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	struct ssdfs_leb_descriptor leb_desc;
	pgoff_t pebtbl_folio = ULONG_MAX;
	u16 item_index;
	int consistency;
	u64 start_peb;
	u64 end_peb;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !pebr || !end);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("fsi %p, leb_id %llu, pebr %p, init_end %p\n",
		  fsi, leb_id, pebr, end);
#else
	SSDFS_DBG("fsi %p, leb_id %llu, pebr %p, init_end %p\n",
		  fsi, leb_id, pebr, end);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	tbl = fsi->maptbl;
	cache = &tbl->fsi->maptbl_cache;
	*end = NULL;

	memset(pebr, 0xFF, sizeof(struct ssdfs_maptbl_peb_relation));

	if (!tbl) {
		SSDFS_CRIT("mapping table is absent\n");
		return -ERANGE;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE) {
		if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
			/*
			 * Continue logic
			 */
		} else if (is_unmount_finishing_flushing(tbl->fsi)) {
			SSDFS_WARN("unmount is in progress\n");
			return -EFAULT;
		} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
			SSDFS_WARN("mapping table is under flush\n");
			return -EFAULT;
		}
	} else if (is_unmount_finishing_flushing(tbl->fsi)) {
		SSDFS_WARN("unmount is in progress\n");
		return -EFAULT;
	} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		*end = &tbl->flush_end;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("need wait flush ending: "
			  "leb_id %llu, peb_type %#x\n",
			  leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	if (should_cache_peb_info(peb_type)) {
		struct ssdfs_maptbl_peb_relation prev_pebr;

		/* resolve potential inconsistency */
		err = ssdfs_maptbl_convert_leb2peb(fsi, leb_id, peb_type,
						   &prev_pebr, end);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment is under initialization: "
				  "leb_id %llu\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to resolve inconsistency: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			return err;
		}
	}

	down_read(&tbl->tbl_lock);

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_add_migrating_peb;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		goto finish_add_migrating_peb;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_add_migrating_peb;
	}

#ifdef CONFIG_SSDFS_DEBUG
	if (rwsem_is_locked(&fdesc->lock)) {
		SSDFS_DBG("fragment is locked -> lock fragment: "
			  "leb_id %llu\n", leb_id);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	down_write(&fdesc->lock);

	if (need_erase_pebs_now(fdesc)) {
		up_write(&fdesc->lock);
		up_read(&tbl->tbl_lock);

		err = ssdfs_maptbl_erase_dirty_pebs_now(tbl);
		if (unlikely(err)) {
			SSDFS_ERR("fail to erase dirty PEBs: err %d\n", err);
			err = 0;
			/* continue logic */
		}

		down_read(&tbl->tbl_lock);
		down_write(&fdesc->lock);
	} else if (fdesc->pre_erase_pebs > 0)
		wake_up_all(&fsi->maptbl->wait_queue);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu doesn't be mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	if (is_leb_migrating(&leb_desc)) {
		err = ssdfs_maptbl_get_peb_relation(fdesc, &leb_desc, pebr);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
		} else {
			err = -EEXIST;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb %llu is under migration yet\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		}
		goto finish_fragment_change;
	}

	start_peb = fdesc->start_leb;
	end_peb = fdesc->start_leb + fdesc->lebs_count;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("leb_id %llu, start_peb %llu, "
		  "start_peb %llu, end_peb %llu\n",
		  leb_id, start_peb,
		  start_peb, end_peb);
#endif /* CONFIG_SSDFS_DEBUG */

	err = -ENODATA;
	while (err == -ENODATA || err == -ENOENT) {
		err = ssdfs_maptbl_select_pebtbl_folio(tbl,
							fdesc,
							start_peb,
							&pebtbl_folio);
		if (err == -ENOENT || err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to add migration PEB: "
				  "leb_id %llu, start_peb %llu, "
				  "end_peb %llu\n",
				  leb_id, start_peb, end_peb);
#endif /* CONFIG_SSDFS_DEBUG */
			start_peb += fdesc->pebs_per_page;
		} else if (err == -EBUSY) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to add migration PEB: "
				  "leb_id %llu, start_peb %llu, "
				  "end_peb %llu\n",
				  leb_id, start_peb, end_peb);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_fragment_change;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to add migration PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_fragment_change;
		}

		if (start_peb >= end_peb) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to add migration PEB: "
				  "leb_id %llu, start_peb %llu, "
				  "end_peb %llu\n",
				  leb_id, start_peb, end_peb);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_fragment_change;
		}
	}

	err = ssdfs_maptbl_set_peb_descriptor(tbl, fdesc, pebtbl_folio,
						SSDFS_MAPTBL_MIGRATING_PEB,
						peb_type, &item_index);
	if (err == -EBUSY) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to add migration PEB: "
			  "leb_id %llu, start_peb %llu, "
			  "end_peb %llu\n",
			  leb_id, start_peb, end_peb);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_fragment_change;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to set PEB descriptor: "
			  "pebtbl_folio %lu, "
			  "peb_type %#x, err %d\n",
			  pebtbl_folio,
			  peb_type, err);
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_set_leb_descriptor(fdesc, leb_id,
					      pebtbl_folio,
					      item_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set LEB descriptor: "
			  "leb_id %llu, pebtbl_folio %lu, "
			  "item_index %u, err %d\n",
			  leb_id, pebtbl_folio,
			  item_index, err);
		goto finish_fragment_change;
	}

	fdesc->migrating_lebs++;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u\n",
		  fdesc->mapped_lebs, fdesc->migrating_lebs);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_get_peb_relation(fdesc, &leb_desc, pebr);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get peb relation: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("MAIN_INDEX: peb_id %llu, type %#x, "
		  "state %#x, consistency %#x; "
		  "RELATION_INDEX: peb_id %llu, type %#x, "
		  "state %#x, consistency %#x\n",
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].type,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].state,
		  pebr->pebs[SSDFS_MAPTBL_MAIN_INDEX].consistency,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].peb_id,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].type,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].state,
		  pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].consistency);
#endif /* CONFIG_SSDFS_DEBUG */

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

finish_add_migrating_peb:
	up_read(&tbl->tbl_lock);

	if (!err && should_cache_peb_info(peb_type)) {
		consistency = SSDFS_PEB_STATE_CONSISTENT;
		err = ssdfs_maptbl_cache_add_migration_peb(cache, leb_id,
							   pebr,
							   consistency);
		if (unlikely(err)) {
			SSDFS_ERR("fail to add migration PEB: "
				  "leb_id %llu, peb_id %llu, err %d\n",
				leb_id,
				pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].peb_id,
				err);
			err = -EFAULT;
		}
	}

	if (!err) {
		u64 peb_id = pebr->pebs[SSDFS_MAPTBL_RELATION_INDEX].peb_id;
		loff_t offset = peb_id * fsi->erasesize;

		err = fsi->devops->open_zone(fsi->sb, offset);
		if (err == -EOPNOTSUPP && fsi->device.type != SSDFS_ZNS_DEVICE) {
			/* ignore error */
			err = 0;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to open zone: "
				  "offset %llu, err %d\n",
				  offset, err);
			return err;
		}
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

/*
 * ssdfs_maptbl_erase_reserved_peb_now() - erase reserved dirty PEB
 * @fsi: file system info object
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to erase a reserved dirty PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
int ssdfs_maptbl_erase_reserved_peb_now(struct ssdfs_fs_info *fsi,
					u64 leb_id, u8 peb_type,
					struct completion **end)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_maptbl_peb_relation pebr;
	struct ssdfs_maptbl_peb_descriptor *ptr;
	struct ssdfs_leb_descriptor leb_desc;
	struct ssdfs_erase_result res;
	int state;
	u16 physical_index;
	u64 peb_id;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !end);

	SSDFS_DBG("fsi %p, leb_id %llu, init_end %p\n",
		  fsi, leb_id, end);
#endif /* CONFIG_SSDFS_DEBUG */

	tbl = fsi->maptbl;
	*end = NULL;

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH)
		BUG();

	down_read(&tbl->tbl_lock);

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_erase_reserved_peb;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		goto finish_erase_reserved_peb;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_erase_reserved_peb;
	}

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu has not been mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	physical_index = le16_to_cpu(leb_desc.physical_index);

	err = ssdfs_maptbl_get_peb_relation(fdesc, &leb_desc, &pebr);
	if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to get peb relation: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_fragment_change;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to get peb relation: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_set_under_erase_state(fdesc, physical_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set PEB as under erase state: "
			  "index %u, err %d\n",
			  physical_index, err);
		goto finish_fragment_change;
	}

	ptr = &pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX];
	peb_id = ptr->peb_id;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("erase peb_id %llu now\n",
		  peb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	SSDFS_ERASE_RESULT_INIT(fdesc->fragment_id, physical_index,
				peb_id, SSDFS_ERASE_RESULT_UNKNOWN,
				&res);

	up_write(&fdesc->lock);
	err = ssdfs_maptbl_erase_peb(fsi, &res);
	down_write(&fdesc->lock);

	if (unlikely(err)) {
		SSDFS_ERR("fail to erase: "
			  "peb_id %llu, err %d\n",
			  peb_id, err);
		ssdfs_maptbl_set_pre_erase_state(fdesc, physical_index);
		goto finish_fragment_change;
	}

	switch (res.state) {
	case SSDFS_ERASE_DONE:
		res.state = SSDFS_ERASE_SB_PEB_DONE;
		break;

	default:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to erase: peb_id %llu\n",
			  peb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		break;
	}

	fdesc->pre_erase_pebs++;
	atomic_inc(&tbl->min_pre_erase_pebs);
	atomic_inc(&tbl->total_pre_erase_pebs);

	err = ssdfs_maptbl_correct_dirty_peb(tbl, fdesc, &res);
	if (unlikely(err)) {
		SSDFS_ERR("fail to correct dirty PEB's state: "
			  "err %d\n", err);
		goto finish_fragment_change;
	}

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

finish_erase_reserved_peb:
	up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * is_ssdfs_peb_contains_snapshot() - check that PEB contains snapshot
 * @fsi: file system info object
 * @peb_type: PEB type
 * @peb_create_time: PEB creation time
 * @last_log_time: last log creation time
 *
 * This method tries to check that PEB contains a snapshot.
 *
 * The method is called by PEB flush thread. The snapshots btree's
 * flush holds the tree's lock while it waits for the PEB flush
 * threads to write the tree's nodes. So, the method cannot search
 * in the snapshots tree. If the tree has no items, then PEB cannot
 * contain any snapshot. Otherwise, PEB is considered as containing
 * a snapshot and the snapshots btree thread checks the PEB2time
 * pair later (after adding it): the PEB will be released if
 * there is no snapshot in the range [@peb_create_time, @last_log_time].
 */
static
bool is_ssdfs_peb_contains_snapshot(struct ssdfs_fs_info *fsi,
				    u8 peb_type,
				    u64 peb_create_time,
				    u64 last_log_time)
{
	struct ssdfs_snapshots_btree_info *tree;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);

	SSDFS_DBG("peb_type %#x, peb_create_time %llu, "
		  "last_log_time %llu\n",
		  peb_type, peb_create_time,
		  last_log_time);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (peb_type) {
	case SSDFS_MAPTBL_DATA_PEB_TYPE:
	case SSDFS_MAPTBL_LNODE_PEB_TYPE:
	case SSDFS_MAPTBL_HNODE_PEB_TYPE:
	case SSDFS_MAPTBL_IDXNODE_PEB_TYPE:
		/* continue logic */
		break;

	default:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("PEB hasn't snapshot: "
			  "peb_type %#x\n",
			  peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
		return false;
	}

	tree = fsi->snapshots.tree;
	if (!tree)
		return false;

	if (atomic64_read(&tree->snapshots_count) == 0) {
		/* snapshots tree is empty */
		return false;
	}

	return true;
}

/*
 * ssdfs_maptbl_exclude_migration_peb() - exclude PEB from migration
 * @fsi: file system info object
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 * @peb_create_time: PEB creation time
 * @last_log_time: last log creation time
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to exclude PEB from migration association.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
int ssdfs_maptbl_exclude_migration_peb(struct ssdfs_fs_info *fsi,
					u64 leb_id, u8 peb_type,
					u64 peb_create_time,
					u64 last_log_time,
					struct completion **end)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_cache *cache;
	struct ssdfs_snapshots_btree_info *snap_tree;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	struct ssdfs_maptbl_peb_relation pebr;
	int state;
	struct ssdfs_leb_descriptor leb_desc;
	u16 physical_index, relation_index;
	int consistency;
	bool peb_contains_snapshot = false;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !end);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("fsi %p, leb_id %llu, init_end %p\n",
		  fsi, leb_id, end);
#else
	SSDFS_DBG("fsi %p, leb_id %llu, init_end %p\n",
		  fsi, leb_id, end);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	tbl = fsi->maptbl;
	cache = &tbl->fsi->maptbl_cache;
	snap_tree = fsi->snapshots.tree;
	*end = NULL;

	if (!tbl) {
		err = 0;

		if (should_cache_peb_info(peb_type)) {
			consistency = SSDFS_PEB_STATE_PRE_DELETED;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu, consistency %#x\n",
				  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_maptbl_cache_exclude_migration_peb(cache,
								leb_id,
								consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to exclude migration PEB: "
					  "leb_id %llu, err %d\n",
					  leb_id, err);
			}
		} else {
			err = -ERANGE;
			SSDFS_CRIT("mapping table is absent\n");
		}

		return err;
	}

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE &&
	    atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
		/*
		 * Continue logic
		 */
	} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		if (should_cache_peb_info(peb_type)) {
			consistency = SSDFS_PEB_STATE_PRE_DELETED;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu, consistency %#x\n",
				  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_maptbl_cache_exclude_migration_peb(cache,
								leb_id,
								consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to exclude migration PEB: "
					  "leb_id %llu, err %d\n",
					  leb_id, err);
			}

			return err;
		} else {
			*end = &tbl->flush_end;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("need wait flush ending: "
				  "leb_id %llu, peb_type %#x\n",
				  leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
			return -EAGAIN;
		}
	}

	if (is_unmount_finishing_flushing(tbl->fsi)) {
		if (should_cache_peb_info(peb_type)) {
			consistency = SSDFS_PEB_STATE_PRE_DELETED;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu, consistency %#x\n",
				  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_maptbl_cache_exclude_migration_peb(cache,
								leb_id,
								consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to exclude migration PEB: "
					  "leb_id %llu, err %d\n",
					  leb_id, err);
			}

			return err;
		} else {
			SSDFS_WARN("fail to exclude migration PEB: "
				   "leb_id %llu\n", leb_id);
			return -EFAULT;
		}
	}

	if (should_cache_peb_info(peb_type)) {
		struct ssdfs_maptbl_peb_relation prev_pebr;

		/* resolve potential inconsistency */
		err = ssdfs_maptbl_convert_leb2peb(fsi, leb_id, peb_type,
						   &prev_pebr, end);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment is under initialization: "
				  "leb_id %llu\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to resolve inconsistency: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			return err;
		}
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE &&
	    atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
		/*
		 * Continue logic
		 */
	} else if (rwsem_is_locked(&tbl->tbl_lock) &&
		   atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		if (should_cache_peb_info(peb_type)) {
			consistency = SSDFS_PEB_STATE_PRE_DELETED;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("leb_id %llu, consistency %#x\n",
				  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_maptbl_cache_exclude_migration_peb(cache,
								leb_id,
								consistency);
			if (unlikely(err)) {
				SSDFS_ERR("fail to exclude migration PEB: "
					  "leb_id %llu, err %d\n",
					  leb_id, err);
			}

			return err;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("peb_create_time %llx, last_log_time %llx\n",
		  peb_create_time, last_log_time);
#endif /* CONFIG_SSDFS_DEBUG */

	if (should_cache_peb_info(peb_type)) {
		/*
		 * These PEB types cannot be snapshotted.
		 */
		peb_contains_snapshot = false;
	} else {
		peb_contains_snapshot = is_ssdfs_peb_contains_snapshot(fsi,
								peb_type,
								peb_create_time,
								last_log_time);
	}

	down_read(&tbl->tbl_lock);

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_exclude_migrating_peb;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		goto finish_exclude_migrating_peb;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_exclude_migrating_peb;
	}

#ifdef CONFIG_SSDFS_DEBUG
	if (rwsem_is_locked(&fdesc->lock)) {
		SSDFS_DBG("fragment is locked -> lock fragment: "
			  "leb_id %llu\n", leb_id);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu has not been mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	if (!is_leb_migrating(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu isn't under migration\n",
			  leb_id);
		goto finish_fragment_change;
	}

	physical_index = le16_to_cpu(leb_desc.physical_index);
	relation_index = le16_to_cpu(leb_desc.relation_index);

	if (peb_contains_snapshot) {
		struct ssdfs_peb_timestamps peb2time;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("set snapshot state: "
			  "leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_maptbl_get_peb_relation(fdesc, &leb_desc, &pebr);
		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_fragment_change;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to get peb relation: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_fragment_change;
		}

		err = ssdfs_maptbl_set_snapshot_state(fdesc, physical_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to move PEB into snapshot state: "
				  "index %u, err %d\n",
				  physical_index, err);
			goto finish_fragment_change;
		}

		peb2time.peb_id = pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id;
		peb2time.create_time = peb_create_time;
		peb2time.last_log_time = last_log_time;

		/*
		 * PEB flush thread cannot wait for the snapshots
		 * btree's lock (the btree's flush could wait for
		 * this thread). The snapshots btree thread adds
		 * the PEB2time pair.
		 */
		err = ssdfs_snapshots_btree_queue_add_peb2time(snap_tree,
							       &peb2time);
		if (unlikely(err)) {
			SSDFS_ERR("fail to add peb2time: "
				  "peb_id %llu, peb_create_time %llu, "
				  "last_log_time %llu, err %d\n",
				  peb2time.peb_id, peb2time.create_time,
				  peb2time.last_log_time, err);
			goto finish_fragment_change;
		}

		err = ssdfs_maptbl_set_source_state(fdesc, relation_index,
					    SSDFS_MAPTBL_UNKNOWN_PEB_STATE);
		if (unlikely(err)) {
			SSDFS_ERR("fail to move PEB into source state: "
				  "index %u, err %d\n",
				  relation_index, err);
			goto finish_fragment_change;
		}

		err = __ssdfs_maptbl_exclude_migration_peb(fdesc, leb_id);
		if (unlikely(err)) {
			SSDFS_ERR("fail to change leb descriptor: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_fragment_change;
		}
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("set pre_erase state: "
			  "leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_maptbl_set_pre_erase_state(fdesc, physical_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to move PEB into pre-erase state: "
				  "index %u, err %d\n",
				  physical_index, err);
			goto finish_fragment_change;
		}

		err = ssdfs_maptbl_set_source_state(fdesc, relation_index,
					    SSDFS_MAPTBL_UNKNOWN_PEB_STATE);
		if (unlikely(err)) {
			SSDFS_ERR("fail to move PEB into source state: "
				  "index %u, err %d\n",
				  relation_index, err);
			goto finish_fragment_change;
		}

		err = __ssdfs_maptbl_exclude_migration_peb(fdesc, leb_id);
		if (unlikely(err)) {
			SSDFS_ERR("fail to change leb descriptor: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			goto finish_fragment_change;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(fdesc->migrating_lebs == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc->migrating_lebs--;
	fdesc->pre_erase_pebs++;
	atomic_inc(&tbl->min_pre_erase_pebs);
	atomic_inc(&tbl->total_pre_erase_pebs);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mapped_lebs %u, migrating_lebs %u\n",
		  fdesc->mapped_lebs, fdesc->migrating_lebs);
	SSDFS_DBG("fdesc->pre_erase_pebs %u, "
		  "tbl->min_pre_erase_pebs %d, "
		  "tbl->total_pre_erase_pebs %d\n",
		  fdesc->pre_erase_pebs,
		  atomic_read(&tbl->min_pre_erase_pebs),
		  atomic_read(&tbl->total_pre_erase_pebs));
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up(&tbl->wait_queue);

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

finish_exclude_migrating_peb:
	up_read(&tbl->tbl_lock);

	if (err == -EAGAIN && should_cache_peb_info(peb_type)) {
		consistency = SSDFS_PEB_STATE_PRE_DELETED;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("leb_id %llu, consistency %#x\n",
			  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_maptbl_cache_exclude_migration_peb(cache,
								leb_id,
								consistency);
		if (unlikely(err)) {
			SSDFS_ERR("fail to exclude migration PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
		}
	} else if (!err && should_cache_peb_info(peb_type)) {
		consistency = SSDFS_PEB_STATE_CONSISTENT;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("leb_id %llu, consistency %#x\n",
			  leb_id, consistency);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_maptbl_cache_exclude_migration_peb(cache,
								leb_id,
								consistency);
		if (unlikely(err)) {
			SSDFS_ERR("fail to exclude migration PEB: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
		}
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

/*
 * ssdfs_maptbl_set_peb_as_shared() - set destination PEB as shared
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 * @peb_type: PEB type
 *
 * This method tries to set SSDFS_MAPTBL_SHARED_DESTINATION_PEB flag
 * in destination PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_peb_as_shared(struct ssdfs_maptbl_fragment_desc *fdesc,
				   u16 index, u8 peb_type)
{
	struct ssdfs_peb_descriptor *ptr;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	if (peb_type != ptr->type) {
		err = -ERANGE;
		SSDFS_ERR("peb_type %#x != ptr->type %#x\n",
			  peb_type, ptr->type);
		goto finish_folio_processing;
	}

	switch (ptr->state) {
	case SSDFS_MAPTBL_MIGRATION_DST_CLEAN_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_USING_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_USING_INVALIDATED_STATE:
		/* valid state */
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid PEB state %#x\n",
			  ptr->state);
		goto finish_folio_processing;
	}

	if (ptr->flags & SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR ||
	    ptr->shared_peb_index != U16_MAX) {
		err = -ERANGE;
		SSDFS_ERR("corrupted PEB desriptor\n");
		goto finish_folio_processing;
	}

	ptr->flags |= SSDFS_MAPTBL_SHARED_DESTINATION_PEB;

finish_folio_processing:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_set_shared_destination_peb() - set destination PEB as shared
 * @tbl: pointer on mapping table object
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to set SSDFS_MAPTBL_SHARED_DESTINATION_PEB flag
 * in destination PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_shared_destination_peb(struct ssdfs_peb_mapping_table *tbl,
					    u64 leb_id, u8 peb_type,
					    struct completion **end)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	struct ssdfs_leb_descriptor leb_desc;
	u16 relation_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, leb_id %llu, peb_type %#x\n",
		  tbl, leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return err;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		return err;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	}

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu doesn't be mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	if (!is_leb_migrating(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu isn't under migration\n",
			  leb_id);
		goto finish_fragment_change;
	}

	relation_index = le16_to_cpu(leb_desc.relation_index);

	if (relation_index == U16_MAX) {
		err = -ENODATA;
		SSDFS_DBG("unitialized leb descriptor\n");
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_set_peb_as_shared(fdesc, relation_index,
					     peb_type);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set shared destination PEB: "
			  "relation_index %u, err %d\n",
			  relation_index, err);
		goto finish_fragment_change;
	}

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

	return err;
}

/*
 * ssdfs_maptbl_set_external_peb_ptr() - define PEB as external pointer
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 * @peb_type: PEB type
 * @dst_peb_index: destination PEB index
 *
 * This method tries to define index of destination PEB and to set
 * SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_set_external_peb_ptr(struct ssdfs_maptbl_fragment_desc *fdesc,
				      u16 index, u8 peb_type,
				      u16 dst_peb_index)
{
	struct ssdfs_peb_descriptor *ptr;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	if (peb_type != ptr->type) {
		err = -ERANGE;
		SSDFS_ERR("peb_type %#x != ptr->type %#x\n",
			  peb_type, ptr->type);
		goto finish_folio_processing;
	}

	if (ptr->flags & SSDFS_MAPTBL_SHARED_DESTINATION_PEB) {
		err = -ERANGE;
		SSDFS_ERR("corrupted PEB desriptor\n");
		goto finish_folio_processing;
	}

	switch (ptr->state) {
	case SSDFS_MAPTBL_USING_PEB_STATE:
		ptr->state = SSDFS_MAPTBL_MIGRATION_SRC_USING_STATE;
		break;

	case SSDFS_MAPTBL_USING_INVALIDATED_PEB_STATE:
		ptr->state = SSDFS_MAPTBL_MIGRATION_SRC_USING_INVALIDATED_STATE;
		break;

	case SSDFS_MAPTBL_USED_PEB_STATE:
		ptr->state = SSDFS_MAPTBL_MIGRATION_SRC_USED_STATE;
		break;

	case SSDFS_MAPTBL_PRE_DIRTY_PEB_STATE:
		ptr->state = SSDFS_MAPTBL_MIGRATION_SRC_PRE_DIRTY_STATE;
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid PEB state %#x\n",
			  ptr->state);
		goto finish_folio_processing;
	}

	if (dst_peb_index >= U8_MAX) {
		err = -ERANGE;
		SSDFS_ERR("invalid dst_peb_index %u\n",
			  dst_peb_index);
		goto finish_folio_processing;
	}

	ptr->shared_peb_index = (u8)dst_peb_index;
	ptr->flags |= SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR;

finish_folio_processing:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * __ssdfs_maptbl_set_indirect_relation() - set destination PEB as shared
 * @tbl: pointer on mapping table object
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 * @dst_peb_index: destination PEB index
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to define index of destination PEB and to set
 * SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_maptbl_set_indirect_relation(struct ssdfs_peb_mapping_table *tbl,
					 u64 leb_id, u8 peb_type,
					 u16 dst_peb_index,
					 struct completion **end)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	struct ssdfs_leb_descriptor leb_desc;
	u16 physical_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, leb_id %llu, peb_type %#x, "
		  "dst_peb_index %u\n",
		  tbl, leb_id, peb_type, dst_peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return err;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		return err;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	}

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu doesn't be mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	if (is_leb_migrating(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu has direct relation\n",
			  leb_id);
		goto finish_fragment_change;
	}

	physical_index = le16_to_cpu(leb_desc.physical_index);

	if (physical_index == U16_MAX) {
		err = -ENODATA;
		SSDFS_DBG("unitialized leb descriptor\n");
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_set_external_peb_ptr(fdesc, physical_index,
						peb_type, dst_peb_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set external PEB pointer: "
			  "physical_index %u, err %d\n",
			  physical_index, err);
		goto finish_fragment_change;
	}

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

	return err;
}

/*
 * ssdfs_maptbl_set_indirect_relation() - set PEBs indirect relation
 * @tbl: pointer on mapping table object
 * @leb_id: source LEB ID number
 * @peb_type: PEB type
 * @dst_leb_id: destination LEB ID number
 * @dst_peb_index: destination PEB index
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to set SSDFS_MAPTBL_SHARED_DESTINATION_PEB flag
 * in destination PEB. Then it tries to define index of destination PEB
 * and to set SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
int ssdfs_maptbl_set_indirect_relation(struct ssdfs_peb_mapping_table *tbl,
					u64 leb_id, u8 peb_type,
					u64 dst_leb_id, u16 dst_peb_index,
					struct completion **end)
{
	struct ssdfs_fs_info *fsi;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);

	SSDFS_DBG("maptbl %p, leb_id %llu, "
		  "peb_type %#x, dst_peb_index %u\n",
		  tbl, leb_id, peb_type, dst_peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	*end = NULL;
	fsi = tbl->fsi;

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE) {
		if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
			/*
			 * Continue logic
			 */
		} else if (is_unmount_finishing_flushing(tbl->fsi)) {
			SSDFS_WARN("unmount is in progress\n");
			return -EFAULT;
		} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
			SSDFS_WARN("mapping table is under flush\n");
			return -EFAULT;
		}
	} else if (is_unmount_finishing_flushing(tbl->fsi)) {
		SSDFS_WARN("unmount is in progress\n");
		return -EFAULT;
	} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		*end = &tbl->flush_end;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("need wait flush ending: "
			  "leb_id %llu, peb_type %#x\n",
			  leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	if (should_cache_peb_info(peb_type)) {
		struct ssdfs_maptbl_peb_relation prev_pebr;

		/* resolve potential inconsistency */
		err = ssdfs_maptbl_convert_leb2peb(fsi, leb_id, peb_type,
						   &prev_pebr, end);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment is under initialization: "
				  "leb_id %llu\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to resolve inconsistency: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			return err;
		}
	}

	down_read(&tbl->tbl_lock);

	err = ssdfs_maptbl_set_shared_destination_peb(tbl, dst_leb_id,
						      peb_type, end);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  dst_leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_set_indirect_relation;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to set shared destination PEB: "
			  "dst_leb_id %llu, err %u\n",
			  dst_leb_id, err);
		goto finish_set_indirect_relation;
	}

	err = __ssdfs_maptbl_set_indirect_relation(tbl, leb_id, peb_type,
						   dst_peb_index, end);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_set_indirect_relation;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to set indirect relation: "
			  "leb_id %llu, err %u\n",
			  leb_id, err);
		goto finish_set_indirect_relation;
	}

finish_set_indirect_relation:
	up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_set_zns_external_peb_ptr() - define zone as external pointer
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 * @peb_type: PEB type
 *
 * This method tries to set SSDFS_MAPTBL_SOURCE_PEB_HAS_ZONE_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static int
ssdfs_maptbl_set_zns_external_peb_ptr(struct ssdfs_maptbl_fragment_desc *fdesc,
				      u16 index, u8 peb_type)
{
	struct ssdfs_peb_descriptor *ptr;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	if (peb_type != ptr->type) {
		err = -ERANGE;
		SSDFS_ERR("peb_type %#x != ptr->type %#x\n",
			  peb_type, ptr->type);
		goto finish_folio_processing;
	}

	if (ptr->flags & SSDFS_MAPTBL_SHARED_DESTINATION_PEB) {
		err = -ERANGE;
		SSDFS_ERR("corrupted PEB desriptor\n");
		goto finish_folio_processing;
	}

	switch (ptr->state) {
	case SSDFS_MAPTBL_USING_PEB_STATE:
		ptr->state = SSDFS_MAPTBL_MIGRATION_SRC_USING_STATE;
		break;

	case SSDFS_MAPTBL_USING_INVALIDATED_PEB_STATE:
		ptr->state = SSDFS_MAPTBL_MIGRATION_SRC_USING_INVALIDATED_STATE;
		break;

	case SSDFS_MAPTBL_USED_PEB_STATE:
		ptr->state = SSDFS_MAPTBL_MIGRATION_SRC_USED_STATE;
		break;

	case SSDFS_MAPTBL_PRE_DIRTY_PEB_STATE:
		ptr->state = SSDFS_MAPTBL_MIGRATION_SRC_PRE_DIRTY_STATE;
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid PEB state %#x\n",
			  ptr->state);
		goto finish_folio_processing;
	}

	ptr->shared_peb_index = U8_MAX;
	ptr->flags |= SSDFS_MAPTBL_SOURCE_PEB_HAS_ZONE_PTR;

finish_folio_processing:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * __ssdfs_maptbl_set_zns_indirect_relation() - set PEBs indirect relation
 * @tbl: pointer on mapping table object
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to set SSDFS_MAPTBL_SOURCE_PEB_HAS_ZONE_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
static int
__ssdfs_maptbl_set_zns_indirect_relation(struct ssdfs_peb_mapping_table *tbl,
					 u64 leb_id, u8 peb_type,
					 struct completion **end)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	struct ssdfs_leb_descriptor leb_desc;
	u16 physical_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, leb_id %llu, peb_type %#x\n",
		  tbl, leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return err;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		return err;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	}

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu doesn't be mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	if (is_leb_migrating(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu has direct relation\n",
			  leb_id);
		goto finish_fragment_change;
	}

	physical_index = le16_to_cpu(leb_desc.physical_index);

	if (physical_index == U16_MAX) {
		err = -ENODATA;
		SSDFS_DBG("unitialized leb descriptor\n");
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_set_zns_external_peb_ptr(fdesc, physical_index,
						    peb_type);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set external PEB pointer: "
			  "physical_index %u, err %d\n",
			  physical_index, err);
		goto finish_fragment_change;
	}

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

	return err;
}

/*
 * ssdfs_maptbl_set_zns_indirect_relation() - set PEBs indirect relation
 * @tbl: pointer on mapping table object
 * @leb_id: source LEB ID number
 * @peb_type: PEB type
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to set SSDFS_MAPTBL_SOURCE_PEB_HAS_ZONE_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
int ssdfs_maptbl_set_zns_indirect_relation(struct ssdfs_peb_mapping_table *tbl,
					   u64 leb_id, u8 peb_type,
					   struct completion **end)
{
	struct ssdfs_fs_info *fsi;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);

	SSDFS_DBG("maptbl %p, leb_id %llu, peb_type %#x\n",
		  tbl, leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	*end = NULL;
	fsi = tbl->fsi;

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE) {
		if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
			/*
			 * Continue logic
			 */
		} else if (is_unmount_finishing_flushing(tbl->fsi)) {
			SSDFS_WARN("unmount is in progress\n");
			return -EFAULT;
		} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
			SSDFS_WARN("mapping table is under flush\n");
			return -EFAULT;
		}
	} else if (is_unmount_finishing_flushing(tbl->fsi)) {
		SSDFS_WARN("unmount is in progress\n");
		return -EFAULT;
	} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		*end = &tbl->flush_end;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("need wait flush ending: "
			  "leb_id %llu, peb_type %#x\n",
			  leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	if (should_cache_peb_info(peb_type)) {
		struct ssdfs_maptbl_peb_relation prev_pebr;

		/* resolve potential inconsistency */
		err = ssdfs_maptbl_convert_leb2peb(fsi, leb_id, peb_type,
						   &prev_pebr, end);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment is under initialization: "
				  "leb_id %llu\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to resolve inconsistency: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			return err;
		}
	}

	down_read(&tbl->tbl_lock);

	err = __ssdfs_maptbl_set_zns_indirect_relation(tbl, leb_id,
							peb_type, end);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_set_indirect_relation;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to set indirect relation: "
			  "leb_id %llu, err %u\n",
			  leb_id, err);
		goto finish_set_indirect_relation;
	}

finish_set_indirect_relation:
	up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_clear_peb_as_shared() - clear destination PEB as shared
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 * @peb_type: PEB type
 *
 * This method tries to clear SSDFS_MAPTBL_SHARED_DESTINATION_PEB flag
 * in destination PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_maptbl_clear_peb_as_shared(struct ssdfs_maptbl_fragment_desc *fdesc,
				     u16 index, u8 peb_type)
{
	struct ssdfs_peb_descriptor *ptr;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	if (peb_type != ptr->type) {
		err = -ERANGE;
		SSDFS_ERR("peb_type %#x != ptr->type %#x\n",
			  peb_type, ptr->type);
		goto finish_folio_processing;
	}

	switch (ptr->state) {
	case SSDFS_MAPTBL_MIGRATION_DST_USING_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_USING_INVALIDATED_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_USED_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_PRE_DIRTY_STATE:
	case SSDFS_MAPTBL_MIGRATION_DST_DIRTY_STATE:
		/* valid state */
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid PEB state %#x\n",
			  ptr->state);
		goto finish_folio_processing;
	}

	if (ptr->flags & SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR ||
	    ptr->shared_peb_index != U16_MAX) {
		err = -ERANGE;
		SSDFS_ERR("corrupted PEB desriptor\n");
		goto finish_folio_processing;
	}

	if (!(ptr->flags & SSDFS_MAPTBL_SHARED_DESTINATION_PEB))
		SSDFS_WARN("it is not shared destination PEB\n");

	ptr->flags &= ~SSDFS_MAPTBL_SHARED_DESTINATION_PEB;

finish_folio_processing:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_clear_shared_destination_peb() - clear destination PEB as shared
 * @tbl: pointer on mapping table object
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to clear SSDFS_MAPTBL_SHARED_DESTINATION_PEB flag
 * in destination PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
static int
ssdfs_maptbl_clear_shared_destination_peb(struct ssdfs_peb_mapping_table *tbl,
					  u64 leb_id, u8 peb_type,
					  struct completion **end)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	struct ssdfs_leb_descriptor leb_desc;
	u16 relation_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, leb_id %llu, peb_type %#x\n",
		  tbl, leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return err;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		return err;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	}

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu doesn't be mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	if (!is_leb_migrating(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu isn't under migration\n",
			  leb_id);
		goto finish_fragment_change;
	}

	relation_index = le16_to_cpu(leb_desc.relation_index);

	if (relation_index == U16_MAX) {
		err = -ENODATA;
		SSDFS_DBG("unitialized leb descriptor\n");
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_clear_peb_as_shared(fdesc, relation_index,
						peb_type);
	if (unlikely(err)) {
		SSDFS_ERR("fail to clear PEB as shared: "
			  "relation_index %u, err %d\n",
			  relation_index, err);
		goto finish_fragment_change;
	}

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

	return err;
}

/*
 * ssdfs_maptbl_break_external_peb_ptr() - forget PEB as external pointer
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 * @peb_type: PEB type
 * @peb_state: pointer on PEB state value [out]
 *
 * This method tries to forget index of destination PEB and to clear
 * SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static int
ssdfs_maptbl_break_external_peb_ptr(struct ssdfs_maptbl_fragment_desc *fdesc,
				    u16 index, u8 peb_type,
				    u8 *peb_state)
{
	struct ssdfs_peb_descriptor *ptr;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc || !peb_state);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	*peb_state = SSDFS_MAPTBL_UNKNOWN_PEB_STATE;

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	if (peb_type != ptr->type) {
		err = -ERANGE;
		SSDFS_ERR("peb_type %#x != ptr->type %#x\n",
			  peb_type, ptr->type);
		goto finish_folio_processing;
	}

	if (ptr->flags & SSDFS_MAPTBL_SHARED_DESTINATION_PEB) {
		err = -ERANGE;
		SSDFS_ERR("corrupted PEB desriptor\n");
		goto finish_folio_processing;
	}

	if (!(ptr->flags & SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR))
		SSDFS_WARN("PEB hasn't indirect relation\n");

	switch (ptr->state) {
	case SSDFS_MAPTBL_MIGRATION_SRC_USED_STATE:
		ptr->state = SSDFS_MAPTBL_USED_PEB_STATE;
		*peb_state = SSDFS_MAPTBL_USED_PEB_STATE;
		break;

	case SSDFS_MAPTBL_MIGRATION_SRC_PRE_DIRTY_STATE:
		ptr->state = SSDFS_MAPTBL_PRE_DIRTY_PEB_STATE;
		*peb_state = SSDFS_MAPTBL_PRE_DIRTY_PEB_STATE;
		break;

	case SSDFS_MAPTBL_MIGRATION_SRC_DIRTY_STATE:
		ptr->state = SSDFS_MAPTBL_DIRTY_PEB_STATE;
		*peb_state = SSDFS_MAPTBL_DIRTY_PEB_STATE;
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid PEB state %#x\n",
			  ptr->state);
		goto finish_folio_processing;
	}

	ptr->shared_peb_index = U8_MAX;
	ptr->flags &= ~SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR;

finish_folio_processing:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * __ssdfs_maptbl_break_indirect_relation() - forget destination PEB as shared
 * @tbl: pointer on mapping table object
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to forget index of destination PEB and to clear
 * SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_maptbl_break_indirect_relation(struct ssdfs_peb_mapping_table *tbl,
					   u64 leb_id, u8 peb_type,
					   struct completion **end)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	struct ssdfs_leb_descriptor leb_desc;
	u16 physical_index;
	u8 peb_state = SSDFS_MAPTBL_UNKNOWN_PEB_STATE;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, leb_id %llu, peb_type %#x\n",
		  tbl, leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return err;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		return err;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	}

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu doesn't be mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	if (is_leb_migrating(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu has direct relation\n",
			  leb_id);
		goto finish_fragment_change;
	}

	physical_index = le16_to_cpu(leb_desc.physical_index);

	if (physical_index == U16_MAX) {
		err = -ENODATA;
		SSDFS_DBG("unitialized leb descriptor\n");
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_break_external_peb_ptr(fdesc, physical_index,
						  peb_type, &peb_state);
	if (unlikely(err)) {
		SSDFS_ERR("fail to break external PEB pointer: "
			  "physical_index %u, err %d\n",
			  physical_index, err);
		goto finish_fragment_change;
	}

	if (peb_state == SSDFS_MAPTBL_DIRTY_PEB_STATE) {
		err = ssdfs_maptbl_set_pre_erase_state(fdesc, physical_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to move PEB into pre-erase state: "
				  "index %u, err %d\n",
				  physical_index, err);
			goto finish_fragment_change;
		}

		fdesc->pre_erase_pebs++;
		atomic_inc(&tbl->min_pre_erase_pebs);
		atomic_inc(&tbl->total_pre_erase_pebs);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fdesc->pre_erase_pebs %u, "
			  "tbl->min_pre_erase_pebs %d, "
			  "tbl->total_pre_erase_pebs %d\n",
			  fdesc->pre_erase_pebs,
			  atomic_read(&tbl->min_pre_erase_pebs),
			  atomic_read(&tbl->total_pre_erase_pebs));
#endif /* CONFIG_SSDFS_DEBUG */

		wake_up(&tbl->wait_queue);
	}

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

	return err;
}

/*
 * ssdfs_maptbl_break_indirect_relation() - break PEBs indirect relation
 * @tbl: pointer on mapping table object
 * @leb_id: source LEB ID number
 * @peb_type: PEB type
 * @dst_leb_id: destination LEB ID number
 * @dst_peb_refs: destination PEB reference counter
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to clear SSDFS_MAPTBL_SHARED_DESTINATION_PEB flag
 * in destination PEB. Then it tries to forget index of destination PEB
 * and to clear SSDFS_MAPTBL_SOURCE_PEB_HAS_EXT_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
int ssdfs_maptbl_break_indirect_relation(struct ssdfs_peb_mapping_table *tbl,
					  u64 leb_id, u8 peb_type,
					  u64 dst_leb_id, int dst_peb_refs,
					  struct completion **end)
{
	struct ssdfs_fs_info *fsi;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);

	SSDFS_DBG("maptbl %p, leb_id %llu, "
		  "peb_type %#x, dst_leb_id %llu, "
		  "dst_peb_refs %d\n",
		  tbl, leb_id, peb_type,
		  dst_leb_id, dst_peb_refs);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = tbl->fsi;
	*end = NULL;

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (dst_peb_refs <= 0) {
		SSDFS_ERR("invalid dst_peb_refs\n");
		return -ERANGE;
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE) {
		if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
			/*
			 * Continue logic
			 */
		} else if (is_unmount_finishing_flushing(tbl->fsi)) {
			SSDFS_WARN("unmount is in progress\n");
			return -EFAULT;
		} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
			SSDFS_WARN("mapping table is under flush\n");
			return -EFAULT;
		}
	} else if (is_unmount_finishing_flushing(tbl->fsi)) {
		SSDFS_WARN("unmount is in progress\n");
		return -EFAULT;
	} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		*end = &tbl->flush_end;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("need wait flush ending: "
			  "leb_id %llu, peb_type %#x\n",
			  leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	if (should_cache_peb_info(peb_type)) {
		struct ssdfs_maptbl_peb_relation prev_pebr;

		/* resolve potential inconsistency */
		err = ssdfs_maptbl_convert_leb2peb(fsi, leb_id, peb_type,
						   &prev_pebr, end);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment is under initialization: "
				  "leb_id %llu\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to resolve inconsistency: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			return err;
		}
	}

	down_read(&tbl->tbl_lock);

	if (dst_peb_refs > 1)
		goto break_indirect_relation;

	err = ssdfs_maptbl_clear_shared_destination_peb(tbl, dst_leb_id,
							peb_type, end);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  dst_leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_break_indirect_relation;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to clear shared destination PEB: "
			  "dst_leb_id %llu, err %u\n",
			  dst_leb_id, err);
		goto finish_break_indirect_relation;
	}

break_indirect_relation:
	err = __ssdfs_maptbl_break_indirect_relation(tbl, leb_id,
						     peb_type, end);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_break_indirect_relation;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to break indirect relation: "
			  "leb_id %llu, err %u\n",
			  leb_id, err);
		goto finish_break_indirect_relation;
	}

finish_break_indirect_relation:
	up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_maptbl_break_zns_external_peb_ptr() - forget shared zone
 * @fdesc: fragment descriptor
 * @index: PEB index in the fragment
 * @peb_type: PEB type
 * @peb_state: pointer on PEB state value [out]
 *
 * This method tries to clear SSDFS_MAPTBL_SOURCE_PEB_HAS_ZONE_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static int
ssdfs_maptbl_break_zns_external_peb_ptr(struct ssdfs_maptbl_fragment_desc *fdesc,
					u16 index, u8 peb_type,
					u8 *peb_state)
{
	struct ssdfs_peb_descriptor *ptr;
	struct folio *folio;
	void *kaddr;
	pgoff_t folio_index;
	u16 item_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fdesc || !peb_state);

	SSDFS_DBG("fdesc %p, index %u\n",
		  fdesc, index);
#endif /* CONFIG_SSDFS_DEBUG */

	*peb_state = SSDFS_MAPTBL_UNKNOWN_PEB_STATE;

	folio_index = PEBTBL_FOLIO_INDEX(fdesc, index);
	item_index = index % fdesc->pebs_per_page;

	folio = ssdfs_folio_array_get_folio_locked(&fdesc->array, folio_index);
	if (IS_ERR_OR_NULL(folio)) {
		err = folio == NULL ? -ERANGE : PTR_ERR(folio);
		SSDFS_ERR("fail to find folio: folio_index %lu\n",
			  folio_index);
		return err;
	}

	kaddr = kmap_local_folio(folio, 0);

	ptr = GET_PEB_DESCRIPTOR(kaddr, item_index);
	if (IS_ERR_OR_NULL(ptr)) {
		err = IS_ERR(ptr) ? PTR_ERR(ptr) : -ERANGE;
		SSDFS_ERR("fail to get peb_descriptor: "
			  "folio_index %lu, item_index %u, err %d\n",
			  folio_index, item_index, err);
		goto finish_folio_processing;
	}

	if (peb_type != ptr->type) {
		err = -ERANGE;
		SSDFS_ERR("peb_type %#x != ptr->type %#x\n",
			  peb_type, ptr->type);
		goto finish_folio_processing;
	}

	if (ptr->flags & SSDFS_MAPTBL_SHARED_DESTINATION_PEB) {
		err = -ERANGE;
		SSDFS_ERR("corrupted PEB desriptor\n");
		goto finish_folio_processing;
	}

	if (!(ptr->flags & SSDFS_MAPTBL_SOURCE_PEB_HAS_ZONE_PTR))
		SSDFS_WARN("PEB hasn't indirect relation\n");

	switch (ptr->state) {
	case SSDFS_MAPTBL_MIGRATION_SRC_USED_STATE:
		ptr->state = SSDFS_MAPTBL_USED_PEB_STATE;
		*peb_state = SSDFS_MAPTBL_USED_PEB_STATE;
		break;

	case SSDFS_MAPTBL_MIGRATION_SRC_PRE_DIRTY_STATE:
		ptr->state = SSDFS_MAPTBL_PRE_DIRTY_PEB_STATE;
		*peb_state = SSDFS_MAPTBL_PRE_DIRTY_PEB_STATE;
		break;

	case SSDFS_MAPTBL_MIGRATION_SRC_DIRTY_STATE:
		ptr->state = SSDFS_MAPTBL_DIRTY_PEB_STATE;
		*peb_state = SSDFS_MAPTBL_DIRTY_PEB_STATE;
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid PEB state %#x\n",
			  ptr->state);
		goto finish_folio_processing;
	}

	ptr->shared_peb_index = U8_MAX;
	ptr->flags &= ~SSDFS_MAPTBL_SOURCE_PEB_HAS_ZONE_PTR;

finish_folio_processing:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * __ssdfs_maptbl_break_zns_indirect_relation() - forget shared zone
 * @tbl: pointer on mapping table object
 * @leb_id: LEB ID number
 * @peb_type: PEB type
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to clear SSDFS_MAPTBL_SOURCE_PEB_HAS_ZONE_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
static int
__ssdfs_maptbl_break_zns_indirect_relation(struct ssdfs_peb_mapping_table *tbl,
					   u64 leb_id, u8 peb_type,
					   struct completion **end)
{
	struct ssdfs_maptbl_fragment_desc *fdesc;
	int state;
	struct ssdfs_leb_descriptor leb_desc;
	u16 physical_index;
	u8 peb_state = SSDFS_MAPTBL_UNKNOWN_PEB_STATE;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);
	BUG_ON(!rwsem_is_locked(&tbl->tbl_lock));

	SSDFS_DBG("maptbl %p, leb_id %llu, peb_type %#x\n",
		  tbl, leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fdesc = ssdfs_maptbl_get_fragment_descriptor(tbl, leb_id);
	if (IS_ERR_OR_NULL(fdesc)) {
		err = IS_ERR(fdesc) ? PTR_ERR(fdesc) : -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		return err;
	}

	*end = &fdesc->init_end;

	state = atomic_read(&fdesc->state);
	if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
		err = -EFAULT;
		SSDFS_ERR("fragment is corrupted: leb_id %llu\n", leb_id);
		return err;
	} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
		err = -EAGAIN;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	}

	down_write(&fdesc->lock);

	err = ssdfs_maptbl_get_leb_descriptor(fdesc, leb_id, &leb_desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get leb descriptor: "
			  "leb_id %llu, err %d\n",
			  leb_id, err);
		goto finish_fragment_change;
	}

	if (!__is_mapped_leb2peb(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu doesn't be mapped yet\n",
			  leb_id);
		goto finish_fragment_change;
	}

	if (is_leb_migrating(&leb_desc)) {
		err = -ERANGE;
		SSDFS_ERR("leb %llu has direct relation\n",
			  leb_id);
		goto finish_fragment_change;
	}

	physical_index = le16_to_cpu(leb_desc.physical_index);

	if (physical_index == U16_MAX) {
		err = -ENODATA;
		SSDFS_DBG("unitialized leb descriptor\n");
		goto finish_fragment_change;
	}

	err = ssdfs_maptbl_break_zns_external_peb_ptr(fdesc, physical_index,
							peb_type, &peb_state);
	if (unlikely(err)) {
		SSDFS_ERR("fail to break external PEB pointer: "
			  "physical_index %u, err %d\n",
			  physical_index, err);
		goto finish_fragment_change;
	}

	if (peb_state == SSDFS_MAPTBL_DIRTY_PEB_STATE) {
		err = ssdfs_maptbl_set_pre_erase_state(fdesc, physical_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to move PEB into pre-erase state: "
				  "index %u, err %d\n",
				  physical_index, err);
			goto finish_fragment_change;
		}

		fdesc->pre_erase_pebs++;
		atomic_inc(&tbl->min_pre_erase_pebs);
		atomic_inc(&tbl->total_pre_erase_pebs);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fdesc->pre_erase_pebs %u, "
			  "tbl->min_pre_erase_pebs %d, "
			  "tbl->total_pre_erase_pebs %d\n",
			  fdesc->pre_erase_pebs,
			  atomic_read(&tbl->min_pre_erase_pebs),
			  atomic_read(&tbl->total_pre_erase_pebs));
#endif /* CONFIG_SSDFS_DEBUG */

		wake_up(&tbl->wait_queue);
	}

finish_fragment_change:
	up_write(&fdesc->lock);

	if (!err)
		ssdfs_maptbl_set_fragment_dirty(tbl, fdesc, leb_id, peb_type);

	return err;
}

/*
 * ssdfs_maptbl_break_zns_indirect_relation() - break PEBs indirect relation
 * @tbl: pointer on mapping table object
 * @leb_id: source LEB ID number
 * @peb_type: PEB type
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to clear SSDFS_MAPTBL_SOURCE_PEB_HAS_ZONE_PTR flag.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - maptbl has inconsistent state.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-ERANGE     - internal error.
 */
int ssdfs_maptbl_break_zns_indirect_relation(struct ssdfs_peb_mapping_table *tbl,
					     u64 leb_id, u8 peb_type,
					     struct completion **end)
{
	struct ssdfs_fs_info *fsi;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tbl || !end);

	SSDFS_DBG("maptbl %p, leb_id %llu, "
		  "peb_type %#x\n",
		  tbl, leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = tbl->fsi;
	*end = NULL;

	if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_ERROR) {
		ssdfs_fs_error(tbl->fsi->sb,
				__FILE__, __func__, __LINE__,
				"maptbl has corrupted state\n");
		return -EFAULT;
	}

	if (peb_type == SSDFS_MAPTBL_MAPTBL_PEB_TYPE) {
		if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_START_MIGRATION) {
			/*
			 * Continue logic
			 */
		} else if (is_unmount_finishing_flushing(tbl->fsi)) {
			SSDFS_WARN("unmount is in progress\n");
			return -EFAULT;
		} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
			SSDFS_WARN("mapping table is under flush\n");
			return -EFAULT;
		}
	} else if (is_unmount_finishing_flushing(tbl->fsi)) {
		SSDFS_WARN("unmount is in progress\n");
		return -EFAULT;
	} else if (atomic_read(&tbl->flags) & SSDFS_MAPTBL_UNDER_FLUSH) {
		*end = &tbl->flush_end;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("need wait flush ending: "
			  "leb_id %llu, peb_type %#x\n",
			  leb_id, peb_type);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	if (should_cache_peb_info(peb_type)) {
		struct ssdfs_maptbl_peb_relation prev_pebr;

		/* resolve potential inconsistency */
		err = ssdfs_maptbl_convert_leb2peb(fsi, leb_id, peb_type,
						   &prev_pebr, end);
		if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment is under initialization: "
				  "leb_id %llu\n",
				  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to resolve inconsistency: "
				  "leb_id %llu, err %d\n",
				  leb_id, err);
			return err;
		}
	}

	down_read(&tbl->tbl_lock);

	err = __ssdfs_maptbl_break_zns_indirect_relation(tbl, leb_id,
							 peb_type, end);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is under initialization: leb_id %llu\n",
			  leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_break_indirect_relation;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to break indirect relation: "
			  "leb_id %llu, err %u\n",
			  leb_id, err);
		goto finish_break_indirect_relation;
	}

finish_break_indirect_relation:
	up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

static inline
int __ssdfs_reserve_free_pages(struct ssdfs_fs_info *fsi, u32 count,
				int type, u64 *free_pages)
{
	u32 mem_pages;
#ifdef CONFIG_SSDFS_DEBUG
	u64 reserved = 0;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
	BUG_ON(type <= SSDFS_UNKNOWN_PAGE_TYPE || type >= SSDFS_PAGES_TYPE_MAX);

	SSDFS_DBG("fsi %p, count %u, type %#x\n",
		  fsi, count, type);
#endif /* CONFIG_SSDFS_DEBUG */

	*free_pages = 0;

	spin_lock(&fsi->volume_state_lock);
	*free_pages = fsi->free_pages;
	if (fsi->free_pages >= count) {
		err = -EEXIST;
		fsi->free_pages -= count;
		switch (type) {
		case SSDFS_USER_DATA_PAGES:
			mem_pages = SSDFS_MEM_PAGES_PER_LOGICAL_BLOCK(fsi);
			mem_pages *= count;
			fsi->reserved_new_user_data_pages += mem_pages;
			break;

		default:
			/* do nothing */
			break;
		};
#ifdef CONFIG_SSDFS_DEBUG
		reserved = fsi->reserved_new_user_data_pages;
#endif /* CONFIG_SSDFS_DEBUG */
	} else
		err = -ENOSPC;
	spin_unlock(&fsi->volume_state_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved %llu\n", reserved);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

static
int ssdfs_try2increase_free_pages(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	u32 fragments_count;
	int state;
	u32 i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);

	SSDFS_DBG("fsi %p\n", fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	tbl = fsi->maptbl;

	fragments_count = tbl->fragments_count;

	down_read(&tbl->tbl_lock);

	for (i = 0; i < fragments_count; i++) {
		fdesc = ssdfs_maptbl_fragment_desc(tbl, i);
		if (!fdesc) {
			err = -ERANGE;
			SSDFS_ERR("fail to get fragment descriptor: "
				  "index %u\n", i);
			goto finish_fragment_check;
		}

		state = atomic_read(&fdesc->state);
		if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
			err = -EFAULT;
			SSDFS_ERR("fragment is corrupted: index %u\n",
				  i);
			goto finish_fragment_check;
		} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
			struct completion *end = &fdesc->init_end;

			up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("wait fragment initialization end: "
				  "index %u, state %#x\n",
				  i, state);
#endif /* CONFIG_SSDFS_DEBUG */

			err = SSDFS_WAIT_COMPLETION(end);
			if (unlikely(err)) {
				SSDFS_ERR("fragment init failed: "
					  "index %u\n", i);
				err = -EFAULT;
				goto finish_try2increase_free_pages;
			}

			down_read(&tbl->tbl_lock);
		}

		down_read(&fdesc->lock);
		err = ssdfs_maptbl_try_decrease_reserved_pebs(tbl, fdesc);
		up_read(&fdesc->lock);

		if (err == -ENOENT) {
			err = -ENOSPC;
			SSDFS_DBG("unable to decrease reserved pebs\n");
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to decrease reserved pebs: "
				  "err %d\n", err);
			goto finish_fragment_check;
		}
	}

finish_fragment_check:
	up_read(&tbl->tbl_lock);

finish_try2increase_free_pages:
	return err;
}

static
int ssdfs_wait_maptbl_init_ending(struct ssdfs_fs_info *fsi, u32 count)
{
	struct ssdfs_peb_mapping_table *tbl;
	struct ssdfs_maptbl_fragment_desc *fdesc;
	u32 fragments_count;
	int state;
	u64 free_pages;
	u32 i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);

	SSDFS_DBG("fsi %p, fragments_count %u\n",
		  fsi, tbl->fragments_count);
#endif /* CONFIG_SSDFS_DEBUG */

	tbl = fsi->maptbl;

	fragments_count = tbl->fragments_count;

	down_read(&tbl->tbl_lock);

	for (i = 0; i < fragments_count; i++) {
		fdesc = ssdfs_maptbl_fragment_desc(tbl, i);
		if (!fdesc) {
			err = -ERANGE;
			SSDFS_ERR("fail to get fragment descriptor: "
				  "index %u\n", i);
			goto finish_fragment_check;
		}

		state = atomic_read(&fdesc->state);
		if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
			err = -EFAULT;
			SSDFS_ERR("fragment is corrupted: index %u\n",
				  i);
			goto finish_fragment_check;
		} else if (state == SSDFS_MAPTBL_FRAG_CREATED) {
			struct completion *end = &fdesc->init_end;

			up_read(&tbl->tbl_lock);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("wait fragment initialization end: "
				  "index %u, state %#x\n",
				  i, state);
#endif /* CONFIG_SSDFS_DEBUG */

			err = SSDFS_WAIT_COMPLETION(end);
			if (unlikely(err)) {
				SSDFS_ERR("fragment init failed: "
					  "index %u\n", i);
				err = -EFAULT;
				goto finish_wait_init;
			}

			spin_lock(&fsi->volume_state_lock);
			free_pages = fsi->free_pages;
			spin_unlock(&fsi->volume_state_lock);

			if (free_pages >= count)
				goto finish_wait_init;

			down_read(&tbl->tbl_lock);
		}
	}

finish_fragment_check:
	up_read(&tbl->tbl_lock);

finish_wait_init:
	return err;
}

/*
 * ssdfs_try_reserve_free_pages() - try to reserve free pages without waiting
 * @fsi: pointer on shared file system object
 * @count: number of logical blocks
 * @type: type of pages
 *
 * This function tries to reserve free pages without waiting for
 * free space (no GC, no waiting of mapping table initialization).
 * It can be used in the context (for example, writeback) that
 * cannot wait.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOSPC     - volume hasn't free pages.
 */
int ssdfs_try_reserve_free_pages(struct ssdfs_fs_info *fsi,
				 u32 count, int type)
{
	u64 free_pages = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
	BUG_ON(type <= SSDFS_UNKNOWN_PAGE_TYPE || type >= SSDFS_PAGES_TYPE_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_reserve_free_pages(fsi, count, type, &free_pages);
	if (err == -EEXIST)
		return 0;

	return err;
}

int ssdfs_reserve_free_pages(struct ssdfs_fs_info *fsi, u32 count, int type)
{
	u64 free_pages = 0;
	int state;
	u32 i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
	BUG_ON(type <= SSDFS_UNKNOWN_PAGE_TYPE || type >= SSDFS_PAGES_TYPE_MAX);

	SSDFS_DBG("fsi %p, count %u, type %#x\n",
		  fsi, count, type);
#endif /* CONFIG_SSDFS_DEBUG */

	state = atomic_read(&fsi->global_fs_state);

	err = __ssdfs_reserve_free_pages(fsi, count, type, &free_pages);
	if (err == -EEXIST) {
		err = 0;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("free pages %u have been reserved, free_pages %llu\n",
			  count, free_pages);
#endif /* CONFIG_SSDFS_DEBUG */
	} else if (err == -ENOSPC && state == SSDFS_UNKNOWN_GLOBAL_FS_STATE) {
		err = ssdfs_wait_maptbl_init_ending(fsi, count);
		if (unlikely(err)) {
			SSDFS_ERR("initialization has failed: "
				  "err %d\n", err);
			goto finish_reserve_free_pages;
		}

		err = __ssdfs_reserve_free_pages(fsi, count,
						 type, &free_pages);
		if (err == -EEXIST) {
			/* succesful reservation */
			err = 0;
			goto finish_reserve_free_pages;
		} else {
			/*
			 * finish logic
			 */
			goto finish_reserve_free_pages;
		}
	} else if (err == -ENOSPC) {
		err = 0;

		wake_up_all(&fsi->shextree->wait_queue);
		wake_up_all(&fsi->maptbl->wait_queue);

		for (i = 0; i < SSDFS_GC_THREAD_TYPE_MAX; i++) {
			wake_up_all(&fsi->gc_wait_queue[i]);
		}

		if (atomic_read(&fsi->maptbl->total_pre_erase_pebs) > 0) {
			wait_queue_head_t *erase_ops_end_wq =
					&fsi->maptbl->erase_ops_end_wq;
			atomic_t *pre_erase_pebs =
					&fsi->maptbl->total_pre_erase_pebs;
			int old_pre_erase_pebs = atomic_read(pre_erase_pebs);

			while (old_pre_erase_pebs >=
						atomic_read(pre_erase_pebs)) {
				wait_event_killable_timeout(*erase_ops_end_wq,
					old_pre_erase_pebs >=
						atomic_read(pre_erase_pebs),
					HZ);
			}
		}

		err = ssdfs_try2increase_free_pages(fsi);
		if (err == -ENOSPC) {
			/*
			 * try to collect the dirty segments
			 */
			err = 0;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to increase the free pages: "
				  "err %d\n", err);
			goto finish_reserve_free_pages;
		} else {
			err = __ssdfs_reserve_free_pages(fsi, count,
							 type, &free_pages);
			if (err == -EEXIST) {
				/* succesful reservation */
				err = 0;
				goto finish_reserve_free_pages;
			} else {
				/*
				 * try to collect the dirty segments
				 */
				err = 0;
			}
		}

		err = ssdfs_collect_dirty_segments_now(fsi);
		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to collect the dirty segments: "
				  "err %d\n", err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_reserve_free_pages;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to collect the dirty segments: "
				  "err %d\n", err);
			goto finish_reserve_free_pages;
		}

		err = ssdfs_try2increase_free_pages(fsi);
		if (err == -ENOSPC) {
			/*
			 * finish logic
			 */
			goto finish_reserve_free_pages;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to increase the free pages: "
				  "err %d\n", err);
			goto finish_reserve_free_pages;
		} else {
			err = __ssdfs_reserve_free_pages(fsi, count,
							 type, &free_pages);
			if (err == -EEXIST) {
				/* succesful reservation */
				err = 0;
				goto finish_reserve_free_pages;
			} else {
				/*
				 * finish logic
				 */
				goto finish_reserve_free_pages;
			}
		}
	} else
		BUG();

finish_reserve_free_pages:
	if (err) {
		err = -ENOSPC;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to reserve, free_pages %llu\n",
			  free_pages);
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("free pages %u have been reserved, free_pages %llu\n",
			  count, free_pages);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	return err;
}

void ssdfs_debug_maptbl_object(struct ssdfs_peb_mapping_table *tbl)
{
#ifdef CONFIG_SSDFS_DEBUG
	int i, j;
	u32 total_rows;
	size_t bytes_count;

	BUG_ON(!tbl);

	SSDFS_DBG("fragments_count %u, fragments_per_seg %u, "
		  "fragments_per_peb %u, fragment_bytes %u, "
		  "flags %#x, lebs_count %llu, pebs_count %llu, "
		  "lebs_per_fragment %u, pebs_per_fragment %u, "
		  "pebs_per_stripe %u, stripes_per_fragment %u\n",
		  tbl->fragments_count, tbl->fragments_per_seg,
		  tbl->fragments_per_peb, tbl->fragment_bytes,
		  atomic_read(&tbl->flags), tbl->lebs_count,
		  tbl->pebs_count, tbl->lebs_per_fragment,
		  tbl->pebs_per_fragment, tbl->pebs_per_stripe,
		  tbl->stripes_per_fragment);

	total_rows = ssdfs_meta_extents_total_rows(&tbl->extents.array,
						   SSDFS_MAPTBL_SEG_COPY_MAX);

	SSDFS_DBG("total_rows %u\n", total_rows);

	for (i = 0; i < total_rows; i++) {
		for (j = 0; j < MAPTBL_LIMIT2; j++) {
			struct ssdfs_meta_area_extent extent;
			int err;

			err = ssdfs_meta_extents_get(&tbl->extents.array,
						     SSDFS_MAPTBL_SEG_COPY_MAX,
						     j, i, &extent);
			if (unlikely(err))
				continue;

			SSDFS_DBG("extent[%d][%d]: "
				  "start_id %llu, len %u, "
				  "type %#x, flags %#x\n",
				  i, j,
				  le64_to_cpu(extent.start_id),
				  le32_to_cpu(extent.len),
				  le16_to_cpu(extent.type),
				  le16_to_cpu(extent.flags));
		}
	}

	SSDFS_DBG("segs_count %u\n", tbl->segs_count);

	for (i = 0; i < SSDFS_MAPTBL_SEG_COPY_MAX; i++) {
		for (j = 0; j < tbl->segs_count; j++) {
			SSDFS_DBG("seg[%d][%d] %p\n", i, j,
				  xa_load(&tbl->segs[i], j));
		}
	}

	SSDFS_DBG("min_pre_erase_pebs %u, total_pre_erase_pebs %u, "
		  "max_erase_ops %u, last_peb_recover_cno %llu\n",
		  atomic_read(&tbl->min_pre_erase_pebs),
		  atomic_read(&tbl->total_pre_erase_pebs),
		  atomic_read(&tbl->max_erase_ops),
		  (u64)atomic64_read(&tbl->last_peb_recover_cno));

	bytes_count = tbl->fragments_count + BITS_PER_LONG - 1;
	bytes_count /= BITS_PER_BYTE;
	print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
				tbl->dirty_bmap, bytes_count);

	for (i = 0; i < tbl->fragments_count; i++) {
		struct ssdfs_maptbl_fragment_desc *desc;
		struct folio *folio;
		u32 folios_count;
		int state;

		desc = ssdfs_maptbl_fragment_desc(tbl, i);
		if (!desc) {
			SSDFS_DBG("fragment #%d descriptor is absent\n", i);
			continue;
		}

		state = atomic_read(&desc->state);
		SSDFS_DBG("fragment #%d: "
			  "state %#x, start_leb %llu, lebs_count %u, "
			  "lebs_per_page %u, lebtbl_pages %u, "
			  "pebs_per_page %u, stripe_pages %u, "
			  "mapped_lebs %u, migrating_lebs %u, "
			  "pre_erase_pebs %u, recovering_pebs %u\n",
			  i, state,
			  desc->start_leb, desc->lebs_count,
			  desc->lebs_per_page, desc->lebtbl_pages,
			  desc->pebs_per_page, desc->stripe_pages,
			  desc->mapped_lebs, desc->migrating_lebs,
			  desc->pre_erase_pebs, desc->recovering_pebs);

		if (state == SSDFS_MAPTBL_FRAG_CREATED) {
			SSDFS_DBG("fragment #%d isn't initialized\n", i);
			continue;
		} else if (state == SSDFS_MAPTBL_FRAG_INIT_FAILED) {
			SSDFS_DBG("fragment #%d init was failed\n", i);
			continue;
		}

		folios_count = desc->lebtbl_pages +
			(desc->stripe_pages * tbl->stripes_per_fragment);

		for (j = 0; j < folios_count; j++) {
			void *kaddr;

			folio = ssdfs_folio_array_get_folio_locked(&desc->array,
								   j);

			SSDFS_DBG("folio[%d] %p\n", j, folio);
			if (IS_ERR_OR_NULL(folio))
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
	}
#endif /* CONFIG_SSDFS_DEBUG */
}
