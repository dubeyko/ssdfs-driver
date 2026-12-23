/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/segment_bitmap.c - segment bitmap implementation.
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
 *                  Zvonimir Bandic
 */

#include <linux/slab.h>
#include <linux/folio_batch.h>
#include <linux/wait.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"
#include "folio_array.h"
#include "peb.h"
#include "offset_translation_table.h"
#include "peb_container.h"
#include "segment_bitmap.h"
#include "segment.h"
#include "btree_search.h"
#include "btree_node.h"
#include "btree.h"
#include "extents_tree.h"

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_seg_bmap_folio_leaks;
atomic64_t ssdfs_seg_bmap_memory_leaks;
atomic64_t ssdfs_seg_bmap_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_seg_bmap_cache_leaks_increment(void *kaddr)
 * void ssdfs_seg_bmap_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_seg_bmap_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_seg_bmap_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_seg_bmap_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_seg_bmap_kfree(void *kaddr)
 * struct folio *ssdfs_seg_bmap_alloc_folio(gfp_t gfp_mask,
 *                                          unsigned int order)
 * struct folio *ssdfs_seg_bmap_add_batch_folio(struct folio_batch *batch,
 *                                              unsigned int order)
 * void ssdfs_seg_bmap_free_folio(struct folio *folio)
 * void ssdfs_seg_bmap_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(seg_bmap)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(seg_bmap)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_seg_bmap_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_seg_bmap_folio_leaks, 0);
	atomic64_set(&ssdfs_seg_bmap_memory_leaks, 0);
	atomic64_set(&ssdfs_seg_bmap_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_seg_bmap_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_seg_bmap_folio_leaks) != 0) {
		SSDFS_ERR("SEGMENT BITMAP: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_seg_bmap_folio_leaks));
	}

	if (atomic64_read(&ssdfs_seg_bmap_memory_leaks) != 0) {
		SSDFS_ERR("SEGMENT BITMAP: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_seg_bmap_memory_leaks));
	}

	if (atomic64_read(&ssdfs_seg_bmap_cache_leaks) != 0) {
		SSDFS_ERR("SEGMENT BITMAP: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_seg_bmap_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

/*
 * ssdfs_segbmap_get_fragment_desc() - get fragment descriptor by index
 * @segbmap: pointer on segment bitmap object
 * @fragment_index: index of fragment descriptor
 */
struct ssdfs_segbmap_fragment_desc *
ssdfs_segbmap_get_fragment_desc(struct ssdfs_segment_bmap *segbmap,
				pgoff_t fragment_index)
{
	struct ssdfs_segbmap_fragment_desc *desc;
	void *result;
	size_t frag_desc_size = sizeof(struct ssdfs_segbmap_fragment_desc);
	int err;

	desc = __ssdfs_segbmap_get_fragment_desc(segbmap, fragment_index);

	if (!desc) {
		desc = ssdfs_seg_bmap_kzalloc(frag_desc_size, GFP_KERNEL);
		if (!desc) {
			SSDFS_ERR("fail to allocate fragment descriptor: "
				  "fragment_index %lu\n",
				  fragment_index);
			return ERR_PTR(-ENOMEM);
		}

		desc->fragment_id = fragment_index;
		init_completion(&desc->init_end);
		desc->segbmap = segbmap;

		/*
		 * The search_lock can be held for read only. So, several
		 * threads can try to allocate the same descriptor.
		 * The xa_store() replaces the descriptor that could be
		 * already in use by another thread. Store the descriptor
		 * only if the slot is empty and use the stored one otherwise.
		 */
		result = xa_cmpxchg(&segbmap->desc_array,
				    fragment_index, NULL, desc,
				    GFP_NOFS);
		if (xa_is_err(result)) {
			err = xa_err(result);
			SSDFS_ERR("fail to store fragment descriptor: "
				  "index %lu, err %d\n",
				  fragment_index, err);
			ssdfs_seg_bmap_kfree(desc);
			return ERR_PTR(err);
		} else if (result != NULL) {
			/* another thread has stored the descriptor */
			ssdfs_seg_bmap_kfree(desc);
			return result;
		}

		__ssdfs_sysfs_create_segbmap_frag_group(desc);
	}

	return desc;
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
 * ssdfs_segbmap_define_segment_counts() - determine segment bitmap segment numbers
 * @segbmap: pointer on segment bitmap object [out]
 *
 * This method determines total count of segments that are allocated
 * for segment bitmap on the basis of metadata extents.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO     - volume header is corrupted.
 */
static
int ssdfs_segbmap_define_segment_counts(struct ssdfs_segment_bmap *segbmap)
{
	u32 segs_count1 = 0, segs_count2 = 0;
	u32 total_rows;
	u32 i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);

	SSDFS_DBG("segbmap %p\n", segbmap);
#endif /* CONFIG_SSDFS_DEBUG */

	total_rows = ssdfs_meta_extents_total_rows(&segbmap->extents.array,
						   SSDFS_SEGBMAP_SEG_COPY_MAX);

	for (i = 0; i < total_rows; i++) {
		struct ssdfs_meta_area_extent extent;
		u32 len1 = 0, len2 = 0;

		err = ssdfs_meta_extents_get(&segbmap->extents.array,
					     SSDFS_SEGBMAP_SEG_COPY_MAX,
					     SSDFS_MAIN_SEGBMAP_SEG,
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

		if (segbmap->flags & SSDFS_SEGBMAP_HAS_COPY) {
			err = ssdfs_meta_extents_get(&segbmap->extents.array,
						     SSDFS_SEGBMAP_SEG_COPY_MAX,
						     SSDFS_COPY_SEGBMAP_SEG,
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
		SSDFS_CRIT("empty segbmap extents\n");
		return -EIO;
	} else if (segs_count1 >= U16_MAX) {
		SSDFS_CRIT("invalid segment count %u\n",
			   segs_count1);
		return -EIO;
	}

	if (segbmap->flags & SSDFS_SEGBMAP_HAS_COPY &&
	    segs_count1 != segs_count2) {
		SSDFS_ERR("segs_count1 %u != segs_count2 %u\n",
			  segs_count1, segs_count2);
		return -EIO;
	}

	segbmap->segs_count = (u16)segs_count1;
	return 0;
}

/*
 * ssdfs_segbmap_define_seg_id() - resolve segbmap segment ID by sequence index
 * @segbmap: pointer on segment bitmap object
 * @array_type: array type (main or copy)
 * @seg_index: index of segment in the reserved-extents sequence
 * @seg_id: resolved segment ID [out]
 *
 * Walks the reserved segbmap extents and translates the linear
 * @seg_index into a segment ID.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - @seg_index is out of the reserved-extents range.
 */
static
int ssdfs_segbmap_define_seg_id(struct ssdfs_segment_bmap *segbmap,
				int array_type, u16 seg_index,
				u64 *seg_id)
{
	u32 cur_index = 0;
	u32 total_rows;
	u32 i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !seg_id);
	BUG_ON(array_type >= SSDFS_SEGBMAP_SEG_COPY_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	*seg_id = U64_MAX;

	total_rows = ssdfs_meta_extents_total_rows(&segbmap->extents.array,
						   SSDFS_SEGBMAP_SEG_COPY_MAX);

	for (i = 0; i < total_rows; i++) {
		struct ssdfs_meta_area_extent extent;
		u64 start_seg;
		u32 len;

		err = ssdfs_meta_extents_get(&segbmap->extents.array,
					     SSDFS_SEGBMAP_SEG_COPY_MAX,
					     array_type, i, &extent);
		if (!err)
			err = CHECK_META_EXTENT_TYPE(&extent);
		if (err == -ENODATA) {
			/* no more extents */
			break;
		} else if (unlikely(err)) {
			SSDFS_WARN("invalid meta area extent: "
				   "index %u, err %d\n",
				   i, err);
			return err;
		}

		start_seg = le64_to_cpu(extent.start_id);
		len = le32_to_cpu(extent.len);

		if (seg_index < cur_index + len) {
			*seg_id = start_seg + (seg_index - cur_index);
			return 0;
		}

		cur_index += len;
	}

	SSDFS_ERR("unable to resolve seg id: "
		  "array_type %#x, seg_index %u\n",
		  array_type, seg_index);
	return -ERANGE;
}

/*
 * ssdfs_segbmap_wait_segment_creation() - wait the end of segment creation
 * @si: segbmap's segment object
 *
 * The segbmap's segment object is stored into the array before
 * its construction. This method waits the end of the construction
 * that has been started by another thread.
 *
 * RETURN:
 * [success] - segment object has been created.
 * [failure] - error code:
 *
 * %-ERANGE     - segment object creation has failed or timed out.
 */
static
int ssdfs_segbmap_wait_segment_creation(struct ssdfs_segment_info *si)
{
	wait_queue_head_t *wq = &si->object_queue;
	int res;

	res = wait_event_killable_timeout(*wq,
					  is_ssdfs_segment_created(si),
					  SSDFS_DEFAULT_TIMEOUT);
	if (res < 0) {
		WARN_ON(1);
		return res;
	} else if (res == 0) {
		SSDFS_ERR("timeout on waiting segbmap segment "
			  "creation: seg %llu\n",
			  si->seg_id);
		WARN_ON(1);
		return -ERANGE;
	}

	switch (atomic_read(&si->obj_state)) {
	case SSDFS_SEG_OBJECT_CREATED:
		return 0;

	default:
		SSDFS_ERR("fail to create segbmap segment: "
			  "seg %llu\n",
			  si->seg_id);
		return -ERANGE;
	}
}

/*
 * ssdfs_segbmap_create_segment() - create one segbmap segment object on demand
 * @fsi: file system info object
 * @segbmap: pointer on segment bitmap object
 * @array_type: array type (main or copy)
 * @seg_index: index of segment in the reserved-extents sequence
 *
 * Creates the segbmap's segment object for @seg_index and publishes it
 * into segbmap->segs[@array_type] if it hasn't been created yet.
 *
 * The caller must NOT hold segbmap->search_lock: segment creation is a
 * heavyweight, sleeping operation.
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_segbmap_create_segment(struct ssdfs_fs_info *fsi,
				 struct ssdfs_segment_bmap *segbmap,
				 int array_type, u16 seg_index)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_segment_info *object;
	void *result;
	u64 seg_id;
	u16 log_pages;
	u16 create_threads;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !segbmap);
	BUG_ON(array_type >= SSDFS_SEGBMAP_SEG_COPY_MAX);

	SSDFS_DBG("fsi %p, array_type %#x, seg_index %u\n",
		  fsi, array_type, seg_index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (seg_index >= segbmap->segs_count) {
		SSDFS_ERR("seg_index %u >= segs_count %u\n",
			  seg_index, segbmap->segs_count);
		return -ERANGE;
	}

	/*
	 * Fast path: the segment object already exists. But it can be
	 * under construction by another thread yet. The object is stored
	 * into the array before the construction starts (see below).
	 * So, wait the end of the construction. Otherwise, the caller can
	 * see the PEB containers that are not created yet.
	 */
	object = xa_load(&segbmap->segs[array_type], seg_index);
	if (object)
		return ssdfs_segbmap_wait_segment_creation(object);

	err = ssdfs_segbmap_define_seg_id(segbmap, array_type,
					  seg_index, &seg_id);
	if (unlikely(err)) {
		SSDFS_ERR("fail to resolve seg id: "
			  "array_type %#x, seg_index %u, err %d\n",
			  array_type, seg_index, err);
		return err;
	}

	log_pages = le16_to_cpu(fsi->vh->segbmap_log_pages);
	create_threads = fsi->create_threads_per_seg;

	si = ssdfs_segment_allocate_object(seg_id);
	if (IS_ERR_OR_NULL(si)) {
		err = !si ? -ENOMEM : PTR_ERR(si);
		SSDFS_ERR("fail to allocate segment object: "
			  "seg %llu, err %d\n",
			  seg_id, err);
		return err;
	}

	/*
	 * Claim the slot before construction starts so that a
	 * concurrent racer can detect the in-flight creation
	 * instead of allocating and constructing a second object
	 * for the same seg_id.
	 */
	result = xa_cmpxchg(&segbmap->segs[array_type], seg_index,
			    NULL, si, GFP_KERNEL);
	if (xa_is_err(result)) {
		err = xa_err(result);
		SSDFS_ERR("fail to store segment object: "
			  "seg %llu, err %d\n",
			  seg_id, err);
		ssdfs_segment_free_object(si);
		return err;
	} else if (result != NULL) {
		/*
		 * Another thread is creating (or has already created)
		 * this segment object: drop our copy and wait for the
		 * winner to finish.
		 */
		ssdfs_segment_free_object(si);

		return ssdfs_segbmap_wait_segment_creation(result);
	}

	err = ssdfs_segment_create_object(fsi, seg_id,
					  SSDFS_SEG_LEAF_NODE_USING,
					  SSDFS_SEGBMAP_SEG_TYPE,
					  log_pages,
					  create_threads,
					  si);
	if (unlikely(err)) {
		object = xa_cmpxchg(&segbmap->segs[array_type], seg_index,
				    si, NULL, GFP_KERNEL);
		WARN_ON(object != si);

		ssdfs_segment_free_object(si);

		if (err == -EINTR) {
			/*
			 * Ignore this error.
			 */
			return err;
		}

		SSDFS_ERR("fail to create segment: "
			  "seg %llu, err %d\n",
			  seg_id, err);
		return err;
	}

	ssdfs_segment_get_object(si);
	return 0;
}

/*
 * ssdfs_segbmap_create_segments() - create all segbmap's segment objects
 * @fsi: file system info object
 * @array_type: array type (main or copy)
 * @segbmap: pointer on segment bitmap object [out]
 *
 * Eager path: pre-creates every segbmap segment object. Used only when
 * the segbmap is pre-fetched at mount time (see SSDFS_MOUNT_SEGBMAP_PREFETCH).
 * Without the prefetch option the segment objects are created lazily by
 * ssdfs_segbmap_prepare_fragment_segments() on the first on-demand
 * fragment pre-fetch.
 */
static
int ssdfs_segbmap_create_segments(struct ssdfs_fs_info *fsi,
				  int array_type,
				  struct ssdfs_segment_bmap *segbmap)
{
	u16 i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !segbmap);
	BUG_ON(array_type >= SSDFS_SEGBMAP_SEG_COPY_MAX);
	BUG_ON(!rwsem_is_locked(&fsi->volume_sem));

	SSDFS_DBG("fsi %p, array_type %#x, segbmap %p, segs_count %u\n",
		  fsi, array_type, segbmap, segbmap->segs_count);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < segbmap->segs_count; i++) {
		err = ssdfs_segbmap_create_segment(fsi, segbmap,
						   array_type, i);
		if (err == -EINTR) {
			/*
			 * Ignore this error.
			 */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to create segbmap segment: "
				  "array_type %#x, seg_index %u, err %d\n",
				  array_type, i, err);
			return err;
		}
	}

	return 0;
}

/*
 * ssdfs_segbmap_prepare_fragment_segments() - create on-demand segbmap segments
 * @segbmap: pointer on segment bitmap object
 * @fragment_index: index of the fragment to be pre-fetched
 *
 * Lazy path: makes sure the segbmap segment object(s) that store the
 * requested fragment exist before the fragment's on-demand read request
 * is queued. Creates the main segment object and, if the volume keeps a
 * backup copy, the copy segment object too.
 *
 * The caller must hold segbmap->resize_lock (so that the geometry and
 * the reserved extents stay stable) and must NOT hold
 * segbmap->search_lock (segment creation can sleep).
 *
 * RETURN:
 * [success]
 * [failure] - error code.
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_segbmap_prepare_fragment_segments(struct ssdfs_segment_bmap *segbmap,
					    pgoff_t fragment_index)
{
	u16 seg_index;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !segbmap->fsi);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));

	SSDFS_DBG("segbmap %p, fragment_index %lu\n",
		  segbmap, (unsigned long)fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (segbmap->fragments_per_seg == 0) {
		SSDFS_ERR("invalid fragments_per_seg %u\n",
			  segbmap->fragments_per_seg);
		return -ERANGE;
	}

	seg_index = (u16)(fragment_index / segbmap->fragments_per_seg);

	err = ssdfs_segbmap_create_segment(segbmap->fsi, segbmap,
					   SSDFS_MAIN_SEGBMAP_SEG, seg_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create main segbmap segment: "
			  "seg_index %u, err %d\n",
			  seg_index, err);
		return err;
	}

	if (segbmap->flags & SSDFS_SEGBMAP_HAS_COPY) {
		err = ssdfs_segbmap_create_segment(segbmap->fsi, segbmap,
						   SSDFS_COPY_SEGBMAP_SEG,
						   seg_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to create copy segbmap segment: "
				  "seg_index %u, err %d\n",
				  seg_index, err);
			return err;
		}
	}

	return 0;
}

/*
 * ssdfs_segbmap_destroy_segments() - destroy segbmap's segment objects
 * @segbmap: pointer on segment bitmap object
 */
static
void ssdfs_segbmap_destroy_segments(struct ssdfs_segment_bmap *segbmap)
{
	struct ssdfs_segment_info *si;
	int i, j;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);

	SSDFS_DBG("segbmap %p\n", segbmap);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < segbmap->segs_count; i++) {
		for (j = 0; j < SSDFS_SEGBMAP_SEG_COPY_MAX; j++) {
			si = xa_load(&segbmap->segs[j], i);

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

	for (i = 0; i < SSDFS_SEGBMAP_SEG_COPY_MAX; i++)
		xa_destroy(&segbmap->segs[i]);
}

/*
 * ssdfs_segbmap_define_peb_fragments() - define fragments range of PEB
 * @segbmap: pointer on segment bitmap object
 * @seg_index: index of segment in the sequence
 * @peb_index: index of PEB inside the segment
 * @start: first fragment ID of PEB [out]
 * @count: number of fragments in PEB [out]
 *
 * One SSDFS_READ_INIT_SEGBMAP request reads and initializes
 * the whole run of fragments that lives in a PEB. This method
 * defines this run.
 */
static inline
void ssdfs_segbmap_define_peb_fragments(struct ssdfs_segment_bmap *segbmap,
					u16 seg_index, u16 peb_index,
					u32 *start, u32 *count)
{
	u32 first;

	first = (u32)seg_index * segbmap->fragments_per_seg;
	first += (u32)peb_index * segbmap->fragments_per_peb;

	*start = first;
	*count = 0;

	if (first < segbmap->fragments_count) {
		*count = min_t(u32, segbmap->fragments_per_peb,
				segbmap->fragments_count - first);
	}
}

/*
 * ssdfs_segbmap_mark_peb_fragments_under_init() - mark PEB's fragments
 * @segbmap: pointer on segment bitmap object
 * @seg_index: index of segment in the sequence
 * @peb_index: index of PEB inside the segment
 *
 * This method moves every fragment of the PEB from the
 * SSDFS_SEGBMAP_FRAG_CREATED state into SSDFS_SEGBMAP_FRAG_UNDER_INIT
 * one. The init request of the PEB initializes all these fragments.
 * As a result, a lookup of any other fragment of the same PEB
 * waits the end of initialization instead of issuing
 * the second init request for the same PEB.
 *
 * The caller must hold segbmap->search_lock for write.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - fail to allocate memory.
 */
static
int ssdfs_segbmap_mark_peb_fragments_under_init(struct ssdfs_segment_bmap *segbmap,
						u16 seg_index, u16 peb_index)
{
	struct ssdfs_segbmap_fragment_desc *desc;
	u32 start, count;
	u32 i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("seg_index %u, peb_index %u\n",
		  seg_index, peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_segbmap_define_peb_fragments(segbmap, seg_index, peb_index,
					   &start, &count);

	for (i = start; i < (start + count); i++) {
		desc = ssdfs_segbmap_get_fragment_desc(segbmap, i);
		if (unlikely(IS_ERR_OR_NULL(desc))) {
			err = !desc ? -ENOMEM : PTR_ERR(desc);
			SSDFS_ERR("fail to get fragment descriptor: "
				  "fragment_index %u, err %d\n",
				  i, err);
			return err;
		}

		if (desc->state == SSDFS_SEGBMAP_FRAG_CREATED)
			desc->state = SSDFS_SEGBMAP_FRAG_UNDER_INIT;
	}

	return 0;
}

/*
 * __ssdfs_segbmap_fail_peb_fragments_init() - fail PEB's fragments init
 * @segbmap: pointer on segment bitmap object
 * @seg_index: index of segment in the sequence
 * @peb_index: index of PEB inside the segment
 *
 * This method moves every fragment of the PEB that is still
 * in the SSDFS_SEGBMAP_FRAG_UNDER_INIT state into
 * SSDFS_SEGBMAP_FRAG_INIT_FAILED one and wakes up the waiters.
 *
 * The caller must hold segbmap->search_lock for write.
 */
static
void __ssdfs_segbmap_fail_peb_fragments_init(struct ssdfs_segment_bmap *segbmap,
					     u16 seg_index, u16 peb_index)
{
	struct ssdfs_segbmap_fragment_desc *desc;
	u32 start, count;
	u32 i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("seg_index %u, peb_index %u\n",
		  seg_index, peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_segbmap_define_peb_fragments(segbmap, seg_index, peb_index,
					   &start, &count);

	for (i = start; i < (start + count); i++) {
		desc = __ssdfs_segbmap_get_fragment_desc(segbmap, i);
		if (!desc)
			continue;

		if (desc->state == SSDFS_SEGBMAP_FRAG_UNDER_INIT) {
			desc->state = SSDFS_SEGBMAP_FRAG_INIT_FAILED;
			complete_all(&desc->init_end);
		}
	}
}

/*
 * ssdfs_segbmap_issue_peb_init_request() - issue segbmap init command for a PEB
 * @segbmap: pointer on segment bitmap object
 * @si: segment object
 * @seg_index: index of segment in the sequence
 * @peb_index: index of PEB inside the segment
 *
 * This method queues a single SSDFS_READ_INIT_SEGBMAP request for the
 * requested PEB. The PEB read thread reads and initializes the whole run
 * of segbmap fragments that lives in that PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - fail to allocate memory.
 * %-ENODATA    - PEB has no content to read.
 */
static
int ssdfs_segbmap_issue_peb_init_request(struct ssdfs_segment_bmap *segbmap,
					 struct ssdfs_segment_info *si,
					 int seg_index,
					 int peb_index)
{
	struct ssdfs_peb_container *pebc;
	struct ssdfs_segment_request *req;
	u32 fragment_bytes = segbmap->fragment_size;
	u64 logical_offset;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!si);

	SSDFS_DBG("si %p, seg %llu, seg_index %d, peb_index %d\n",
		  si, si->seg_id, seg_index, peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (peb_index >= si->pebs_count) {
		SSDFS_ERR("peb_index %d >= pebs_count %u\n",
			  peb_index, si->pebs_count);
		return -ERANGE;
	}

	pebc = SEG2PEBC(si, peb_index);
	if (!pebc)
		return -ENODATA;

	if (is_peb_container_empty(pebc)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("PEB container empty: seg %llu, peb_index %d\n",
			  si->seg_id, peb_index);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	req = ssdfs_request_alloc();
	if (IS_ERR_OR_NULL(req)) {
		err = (req == NULL ? -ENOMEM : PTR_ERR(req));
		SSDFS_ERR("fail to allocate segment request: err %d\n", err);
		return err;
	}

	ssdfs_request_init(req, si->fsi->pagesize);
	ssdfs_get_request(req);

	logical_offset = (u64)segbmap->fragments_per_peb * fragment_bytes;
	logical_offset *= si->pebs_count;
	logical_offset *= seg_index;
	ssdfs_request_prepare_logical_extent(SSDFS_SEG_BMAP_INO,
					     logical_offset,
					     fragment_bytes,
					     0, 0, req);
	ssdfs_request_define_segment(si->seg_id, req);

	ssdfs_request_prepare_internal_data(SSDFS_PEB_READ_REQ,
					    SSDFS_READ_INIT_SEGBMAP,
					    SSDFS_REQ_ASYNC,
					    ssdfs_current_cno(si->fsi->sb),
					    req);
	ssdfs_peb_read_request_cno(pebc);
	ssdfs_requests_queue_add_tail(&pebc->read_rq, req);

	wake_up_all(&si->wait_queue[SSDFS_PEB_READ_THREAD]);

	return 0;
}

/*
 * ssdfs_segbmap_issue_peb_fragments_init() - issue init of PEB's fragments
 * @segbmap: pointer on segment bitmap object
 * @seg_index: index of segment in the sequence
 * @peb_index: index of PEB inside the segment
 *
 * This method queues the init request for the PEB of main segbmap's
 * segment and marks the PEB's fragments as being under init.
 * The backup copy exists for the reliability reason only. So, the PEB
 * of the copy is read only if the PEB of main segment has nothing
 * to read (or if main PEB is corrupted, see
 * ssdfs_segbmap_finish_peb_fragments_init()).
 *
 * The caller must hold segbmap->resize_lock for read and
 * segbmap->search_lock for write. As a result, the PEB's read thread
 * cannot process the request before the fragments are marked.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - neither main nor copy PEB has content to read.
 * %-ENOMEM     - fail to allocate memory.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_segbmap_issue_peb_fragments_init(struct ssdfs_segment_bmap *segbmap,
					   u16 seg_index, u16 peb_index)
{
	struct ssdfs_segment_info *si;
	int err = -ENODATA;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("seg_index %u, peb_index %u\n",
		  seg_index, peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	si = ssdfs_segbmap_segment(segbmap, SSDFS_MAIN_SEGBMAP_SEG, seg_index);
	if (si) {
		err = ssdfs_segbmap_issue_peb_init_request(segbmap, si,
							   seg_index,
							   peb_index);
	}

	if (err == -ENODATA && segbmap->flags & SSDFS_SEGBMAP_HAS_COPY) {
		si = ssdfs_segbmap_segment(segbmap, SSDFS_COPY_SEGBMAP_SEG,
					   seg_index);
		if (si) {
			err = ssdfs_segbmap_issue_peb_init_request(segbmap, si,
								   seg_index,
								   peb_index);
		}
	}

	if (err)
		return err;

	err = ssdfs_segbmap_mark_peb_fragments_under_init(segbmap,
							  seg_index,
							  peb_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to mark PEB's fragments: "
			  "seg_index %u, peb_index %u, err %d\n",
			  seg_index, peb_index, err);
		__ssdfs_segbmap_fail_peb_fragments_init(segbmap,
							seg_index,
							peb_index);
	}

	return err;
}

/*
 * ssdfs_segbmap_has_peb_fragments_under_init() - check PEB's fragments
 * @segbmap: pointer on segment bitmap object
 * @seg_index: index of segment in the sequence
 * @peb_index: index of PEB inside the segment
 *
 * This method checks that some fragments of the PEB are still
 * in the SSDFS_SEGBMAP_FRAG_UNDER_INIT state.
 *
 * The caller must hold segbmap->search_lock.
 */
static
bool ssdfs_segbmap_has_peb_fragments_under_init(struct ssdfs_segment_bmap *segbmap,
						u16 seg_index, u16 peb_index)
{
	struct ssdfs_segbmap_fragment_desc *desc;
	u32 start, count;
	u32 i;

	ssdfs_segbmap_define_peb_fragments(segbmap, seg_index, peb_index,
					   &start, &count);

	for (i = start; i < (start + count); i++) {
		desc = __ssdfs_segbmap_get_fragment_desc(segbmap, i);
		if (!desc)
			continue;

		if (desc->state == SSDFS_SEGBMAP_FRAG_UNDER_INIT)
			return true;
	}

	return false;
}

/*
 * ssdfs_segbmap_finish_peb_fragments_init() - finish PEB's fragments init
 * @segbmap: pointer on segment bitmap object
 * @si: segment object of the PEB that has processed the init request
 * @seg_index: index of segment in the sequence
 * @peb_index: index of PEB inside the segment
 *
 * The PEB's read thread calls this method at the end of every init
 * request (successful or not). The fragments that are still in the
 * SSDFS_SEGBMAP_FRAG_UNDER_INIT state haven't been initialized by
 * the request (the PEB is corrupted or it has no content). If the
 * request has been processed by the PEB of main segment and segbmap
 * has the backup copy, then the init request is issued for the PEB
 * of the copy. Otherwise, the fragments are moved into the
 * SSDFS_SEGBMAP_FRAG_INIT_FAILED state and the waiters are woken up
 * (without this method, the waiters of these fragments never wake up).
 *
 * RETURN:
 * [success] - all fragments of the PEB have been initialized.
 * [failure] - error code:
 *
 * %-EAGAIN     - the init request has been issued for the copy's PEB.
 * %-EIO        - the fragments cannot be initialized.
 */
int ssdfs_segbmap_finish_peb_fragments_init(struct ssdfs_segment_bmap *segbmap,
					    struct ssdfs_segment_info *si,
					    u16 seg_index, u16 peb_index)
{
	struct ssdfs_segment_info *copy_si;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !si);

	SSDFS_DBG("seg %llu, seg_index %u, peb_index %u\n",
		  si->seg_id, seg_index, peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	down_read(&segbmap->resize_lock);
	down_write(&segbmap->search_lock);

	if (!ssdfs_segbmap_has_peb_fragments_under_init(segbmap,
							seg_index,
							peb_index))
		goto finish_peb_fragments_init;

	copy_si = NULL;
	if (segbmap->flags & SSDFS_SEGBMAP_HAS_COPY) {
		copy_si = ssdfs_segbmap_segment(segbmap,
						SSDFS_COPY_SEGBMAP_SEG,
						seg_index);
	}

	if (copy_si && copy_si != si) {
		err = ssdfs_segbmap_issue_peb_init_request(segbmap, copy_si,
							   seg_index,
							   peb_index);
		if (!err) {
			err = -EAGAIN;
			goto finish_peb_fragments_init;
		}

		SSDFS_ERR("fail to issue init request for copy: "
			  "seg %llu, peb_index %u, err %d\n",
			  copy_si->seg_id, peb_index, err);
	}

	__ssdfs_segbmap_fail_peb_fragments_init(segbmap, seg_index, peb_index);
	err = -EIO;

finish_peb_fragments_init:
	up_write(&segbmap->search_lock);
	up_read(&segbmap->resize_lock);

	return err;
}

/*
 * ssdfs_segbmap_segment_init() - issue segbmap init command for PEBs
 * @segbmap: pointer on segment bitmap object
 * @si: segment object
 * @seg_index: index of segment in the sequence
 */
static
int ssdfs_segbmap_segment_init(struct ssdfs_segment_bmap *segbmap,
				struct ssdfs_segment_info *si,
				int seg_index)
{
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!si);

	SSDFS_DBG("si %p, seg %llu, seg_index %d\n",
		  si, si->seg_id, seg_index);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < si->pebs_count; i++) {
		/*
		 * The request initializes all fragments of the PEB.
		 * Any lookup of these fragments has to wait the end of
		 * initialization instead of issuing the second
		 * init request for the same PEB. The search_lock is
		 * held while the request is queued and the fragments
		 * are marked, so the PEB's read thread cannot process
		 * the request before the fragments are marked.
		 * The PEB of main segment is read only. The copy's PEB
		 * is read if the main PEB is corrupted or empty.
		 */
		down_read(&segbmap->resize_lock);
		down_write(&segbmap->search_lock);

		err = ssdfs_segbmap_issue_peb_fragments_init(segbmap,
							     seg_index, i);

		up_write(&segbmap->search_lock);
		up_read(&segbmap->resize_lock);

		if (err == -ENODATA) {
			/* nothing to read from this PEB */
			continue;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to issue segbmap init request: "
				  "seg %llu, peb_index %d, err %d\n",
				  si->seg_id, i, err);
			return err;
		}
	}

	return 0;
}

/*
 * ssdfs_segbmap_init() - issue segbmap init command for all segments
 * @segbmap: pointer on segment bitmap object
 */
static
int ssdfs_segbmap_init(struct ssdfs_segment_bmap *segbmap)
{
	struct ssdfs_segment_info *si;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);

	SSDFS_DBG("segbmap %p, segbmap->segs_count %u\n",
		  segbmap, segbmap->segs_count);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < segbmap->segs_count; i++) {
		/*
		 * The backup copy is read only if the main segment
		 * is corrupted (or absent).
		 */
		si = ssdfs_segbmap_segment(segbmap, SSDFS_MAIN_SEGBMAP_SEG, i);
		if (!si) {
			si = ssdfs_segbmap_segment(segbmap,
						   SSDFS_COPY_SEGBMAP_SEG, i);
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("i %d, si %p\n", i, si);
#endif /* CONFIG_SSDFS_DEBUG */

		if (!si)
			continue;

		err = ssdfs_segbmap_segment_init(segbmap, si, i);
		if (unlikely(err)) {
			SSDFS_ERR("fail to init segment: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			return err;
		}
	}

	return 0;
}

/*
 * ssdfs_segbmap_create_fragment_bitmaps() - create fragment bitmaps
 * @segbmap: pointer on segment bitmap object
 */
static
int ssdfs_segbmap_create_fragment_bitmaps(struct ssdfs_segment_bmap *segbmap)
{
	size_t bmap_bytes;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(segbmap->fragments_count == 0);

	SSDFS_DBG("segbmap %p\n", segbmap);
#endif /* CONFIG_SSDFS_DEBUG */

	bmap_bytes = segbmap->fragments_count + BITS_PER_LONG - 1;
	bmap_bytes /= BITS_PER_BYTE;

	for (i = 0; i < SSDFS_SEGBMAP_FBMAP_TYPE_MAX; i++) {
		unsigned long **ptr = &segbmap->fbmap[i];

		BUG_ON(*ptr);

		*ptr = ssdfs_seg_bmap_kzalloc(bmap_bytes, GFP_KERNEL);
		if (!*ptr) {
			err = -ENOMEM;
			SSDFS_ERR("fail to allocate fbmap: "
				  "index %d\n", i);
			goto free_fbmaps;
		}
	}

	return 0;

free_fbmaps:
	for (; i >= 0; i--)
		ssdfs_seg_bmap_kfree(segbmap->fbmap[i]);

	return err;
}

/*
 * ssdfs_segbmap_destroy_fragment_bitmaps() - destroy fragment bitmaps
 * @segbmap: pointer on segment bitmap object
 */
static inline
void ssdfs_segbmap_destroy_fragment_bitmaps(struct ssdfs_segment_bmap *segbmap)
{
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);

	SSDFS_DBG("segbmap %p\n", segbmap);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < SSDFS_SEGBMAP_FBMAP_TYPE_MAX; i++)
		ssdfs_seg_bmap_kfree(segbmap->fbmap[i]);
}

/*
 * ssdfs_segbmap_destroy_fragment_descriptors() - destroy fragment descriptors
 * @segbmap: pointer on segment bitmap object
 *
 * This method releases all fragment descriptors that have been stored into
 * the @desc_array xarray and destroys the xarray itself.
 */
static
void ssdfs_segbmap_destroy_fragment_descriptors(struct ssdfs_segment_bmap *segbmap)
{
	struct ssdfs_segbmap_fragment_desc *desc;
	unsigned long index;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);

	SSDFS_DBG("segbmap %p\n", segbmap);
#endif /* CONFIG_SSDFS_DEBUG */

	xa_for_each(&segbmap->desc_array, index, desc) {
		xa_erase(&segbmap->desc_array, index);
		ssdfs_seg_bmap_kfree(desc);
	}

	xa_destroy(&segbmap->desc_array);
}

/*
 * ssdfs_segbmap_create() - create segment bitmap object
 * @fsi: file system info object
 *
 * This method tries to create segment bitmap object.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO        - volume header is corrupted.
 * %-EROFS      - segbmap's flags contain error field.
 * %-EOPNOTSUPP - fragment size isn't supported.
 * %-ENOMEM     - fail to allocate memory.
 * %-ERANGE     - internal error.
 */
int ssdfs_segbmap_create(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_segment_bmap *ptr;
	size_t segbmap_obj_size = sizeof(struct ssdfs_segment_bmap);
	int count;
	u32 calculated;
	void *kaddr;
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

	kaddr = ssdfs_seg_bmap_kzalloc(segbmap_obj_size, GFP_KERNEL);
	if (!kaddr) {
		SSDFS_ERR("fail to allocate segment bitmap object\n");
		return -ENOMEM;
	}

	fsi->segbmap = ptr = (struct ssdfs_segment_bmap *)kaddr;

	ptr->fsi = fsi;

	init_rwsem(&fsi->segbmap->resize_lock);

	for (i = 0; i < SSDFS_SEGBMAP_SEG_COPY_MAX; i++)
		xa_init(&ptr->segs[i]);

	xa_init(&ptr->desc_array);

	ptr->flags = le16_to_cpu(fsi->vh->segbmap.flags);
	if (ptr->flags & ~SSDFS_SEGBMAP_FLAGS_MASK) {
		err = -EIO;
		SSDFS_CRIT("segbmap header corrupted: "
			   "unknown flags %#x\n",
			   ptr->flags);
		goto free_segbmap_object;
	}

	if (ptr->flags & SSDFS_SEGBMAP_ERROR) {
		err = -EROFS;
		SSDFS_NOTICE("segment bitmap has corrupted state: "
			     "Please, run fsck utility\n");
		goto free_segbmap_object;
	}

	ptr->items_count = fsi->nsegs;

	ptr->bytes_count = le32_to_cpu(fsi->vh->segbmap.bytes_count);
	if (ptr->bytes_count != SEG_BMAP_BYTES(ptr->items_count)) {
		err = -EIO;
		SSDFS_CRIT("segbmap header corrupted: "
			   "bytes_count %u != calculated %u\n",
			   ptr->bytes_count,
			   SEG_BMAP_BYTES(ptr->items_count));
		goto free_segbmap_object;
	}

	ptr->fragment_size = le16_to_cpu(fsi->vh->segbmap.fragment_size);
	if (ptr->fragment_size != PAGE_SIZE) {
		err = -EOPNOTSUPP;
		SSDFS_ERR("fragment size %u isn't supported\n",
			  ptr->fragment_size);
		goto free_segbmap_object;
	}

	ptr->fragments_count = le16_to_cpu(fsi->vh->segbmap.fragments_count);
	if (ptr->fragments_count != SEG_BMAP_FRAGMENTS(ptr->items_count)) {
		err = -EIO;
		SSDFS_CRIT("segbmap header corrupted: "
			   "fragments_count %u != calculated %u\n",
			   ptr->fragments_count,
			   SEG_BMAP_FRAGMENTS(ptr->items_count));
		goto free_segbmap_object;
	}

	ptr->fragments_per_seg =
		le16_to_cpu(fsi->vh->segbmap.fragments_per_seg);
	calculated = (u32)ptr->fragments_per_seg * ptr->fragment_size;
	if (fsi->segsize < calculated) {
		err = -EIO;
		SSDFS_CRIT("segbmap header corrupted: "
			   "fragments_per_seg %u is invalid\n",
			   ptr->fragments_per_seg);
		goto free_segbmap_object;
	}

	ptr->fragments_per_peb =
		le16_to_cpu(fsi->vh->segbmap.fragments_per_peb);
	calculated = (u32)ptr->fragments_per_peb * ptr->fragment_size;
	if (fsi->erasesize < calculated) {
		err = -EIO;
		SSDFS_CRIT("segbmap header corrupted: "
			   "fragments_per_peb %u is invalid\n",
			   ptr->fragments_per_peb);
		goto free_segbmap_object;
	}

	err = ssdfs_create_meta_extents_array(fsi,
					SSDFS_SEGBMAP_META_EXTENTS_INDEX,
					&fsi->vh->segbmap.extents[0][0],
					SSDFS_SEGBMAP_RESERVED_EXTENTS,
					SSDFS_SEGBMAP_SEG_COPY_MAX,
					&ptr->extents.array);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create segbmap's extents array: "
			  "err %d\n", err);
		goto free_segbmap_object;
	}

	init_rwsem(&ptr->search_lock);

	err = ssdfs_segbmap_create_fragment_bitmaps(ptr);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create fragment bitmaps\n");
		goto free_overflow_extents;
	}

	err = ssdfs_create_folio_array(&ptr->folios,
					get_order(PAGE_SIZE),
					(u32)ptr->fragments_count);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create folio array: "
			  "capacity %u, err %d\n",
			  ptr->fragments_count, err);
		goto free_fragment_bmaps;
	}

	err = ssdfs_segbmap_define_segment_counts(ptr);
	if (unlikely(err)) {
		SSDFS_ERR("fail to define segments count: err %d\n", err);
		goto destroy_folios;
	}

	count = le16_to_cpu(fsi->vh->segbmap.segs_count);
	if (ptr->segs_count != count) {
		err = -EIO;
		SSDFS_CRIT("segbmap header corrupted: "
			   "segs_count %u != calculated %u\n",
			   count, ptr->segs_count);
		goto destroy_folios;
	}

	if (ssdfs_test_opt(fsi->mount_opts, SEGBMAP_PREFETCH)) {
		err = ssdfs_segbmap_create_segments(fsi,
						    SSDFS_MAIN_SEGBMAP_SEG, ptr);
		if (err == -EINTR) {
			/*
			 * Ignore this error.
			 */
			goto destroy_seg_objects;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to create segbmap's segment objects: "
				  "err %d\n",
				  err);
			goto destroy_seg_objects;
		}

		if (ptr->flags & SSDFS_SEGBMAP_HAS_COPY) {
			err = ssdfs_segbmap_create_segments(fsi,
							SSDFS_COPY_SEGBMAP_SEG,
							ptr);
			if (unlikely(err)) {
				SSDFS_ERR("fail to create segbmap's segment "
					  "objects: err %d\n",
					  err);
				goto destroy_seg_objects;
			}
		}

		err = ssdfs_segbmap_init(ptr);
		if (unlikely(err)) {
			SSDFS_ERR("fail to init segment bitmap: err %d\n",
				  err);
			goto destroy_seg_objects;
		}
	}

	err = ssdfs_sysfs_create_segbmap_group(fsi);
	if (err) {
		SSDFS_ERR("fail to create segbmap sysfs group: err %d\n",
			  err);
		goto destroy_seg_objects;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("DONE: create segment bitmap\n");
#else
	SSDFS_DBG("DONE: create segment bitmap\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return 0;

destroy_seg_objects:
	ssdfs_segbmap_destroy_segments(fsi->segbmap);

destroy_folios:
	ssdfs_destroy_folio_array(&fsi->segbmap->folios);

free_fragment_bmaps:
	ssdfs_segbmap_destroy_fragment_bitmaps(fsi->segbmap);

free_overflow_extents:
	ssdfs_dynamic_array_destroy(&fsi->segbmap->extents.array);

free_segbmap_object:
	ssdfs_seg_bmap_kfree(fsi->segbmap);

	fsi->segbmap = NULL;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(err == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_segbmap_check_fragment_validity() - check fragment validity
 * @segbmap: pointer on segment bitmap object
 * @fragment_index: fragment index
 *
 * This method checks that fragment is ready for operations.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EFAULT     - fragment initialization has failed.
 */
static
int ssdfs_segbmap_check_fragment_validity(struct ssdfs_segment_bmap *segbmap,
					  pgoff_t fragment_index)
{
	struct ssdfs_segbmap_fragment_desc *fragment;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, fragment_index %lu\n",
		  segbmap, fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */

	fragment = ssdfs_segbmap_get_fragment_desc(segbmap, fragment_index);
	if (unlikely(IS_ERR_OR_NULL(fragment))) {
		err = !fragment ? -ENOMEM : PTR_ERR(fragment);
		SSDFS_ERR("fail to get fragment descriptor: "
			  "fragment_index %lu\n", fragment_index);
		return err;
	}

	switch (fragment->state) {
	case SSDFS_SEGBMAP_FRAG_CREATED:
	case SSDFS_SEGBMAP_FRAG_UNDER_INIT:
		return -EAGAIN;

	case SSDFS_SEGBMAP_FRAG_INIT_FAILED:
		return -EFAULT;

	case SSDFS_SEGBMAP_FRAG_INITIALIZED:
	case SSDFS_SEGBMAP_FRAG_DIRTY:
	case SSDFS_SEGBMAP_FRAG_TOWRITE:
		/* do nothing */
		break;

	default:
		BUG();
	}

	return 0;
}

/*
 * ssdfs_segbmap_issue_fragment_init() - trigger on-demand fragment init
 * @segbmap: pointer on segment bitmap object
 * @desc: fragment descriptor
 *
 * This method is called when a segbmap lookup has found the requested
 * fragment in the SSDFS_SEGBMAP_FRAG_CREATED state (i.e. it hasn't been
 * read from the volume yet). It transitions the fragment descriptor into
 * the SSDFS_SEGBMAP_FRAG_UNDER_INIT state and queues a per-PEB read
 * request for the PEB that stores the fragment (the backup copy's PEB
 * is read only if the PEB of main segment is corrupted or empty).
 * The caller is expected to wait on the fragment's init_end completion
 * and to retry the lookup afterwards.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EAGAIN     - need to wait the initilization end.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_segbmap_issue_fragment_init(struct ssdfs_segment_bmap *segbmap,
				      struct ssdfs_segbmap_fragment_desc *desc)
{
	u16 fragments_per_seg;
	u16 fragments_per_peb;
	int seg_index;
	int peb_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !desc);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, desc %p\n",
		  segbmap, desc);
#endif /* CONFIG_SSDFS_DEBUG */

	if (desc->fragment_id >= segbmap->fragments_count) {
		SSDFS_ERR("fragment_index %u >= fragments_count %u\n",
			  desc->fragment_id, segbmap->fragments_count);
		return -ERANGE;
	}

	fragments_per_seg = segbmap->fragments_per_seg;
	fragments_per_peb = segbmap->fragments_per_peb;

	if (fragments_per_seg == 0 || fragments_per_peb == 0) {
		SSDFS_ERR("invalid geometry: fragments_per_seg %u, "
			  "fragments_per_peb %u\n",
			  fragments_per_seg, fragments_per_peb);
		return -ERANGE;
	}

	seg_index = desc->fragment_id / fragments_per_seg;
	peb_index = (desc->fragment_id % fragments_per_seg) / fragments_per_peb;

	if (desc->state != SSDFS_SEGBMAP_FRAG_CREATED)
		return -EAGAIN;

	/*
	 * The init request reads and initializes all fragments
	 * of the PEB. All of them are marked as being under init.
	 * Otherwise, a lookup of other fragment of the same PEB
	 * issues the second init request for the same PEB.
	 * The PEB of main segment is read only. The copy's PEB
	 * is read if the main PEB is corrupted or empty.
	 */
	err = ssdfs_segbmap_issue_peb_fragments_init(segbmap,
						     seg_index, peb_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to issue segbmap fragment init: "
			  "fragment_index %u, seg_index %d, "
			  "peb_index %d, err %d\n",
			  desc->fragment_id, seg_index, peb_index, err);
		goto finish_issue_fragment_init;
	}

finish_issue_fragment_init:
	if (unlikely(err)) {
		SSDFS_ERR("unable to issue init for fragment %u: "
			  "seg_index %d, peb_index %d\n",
			  desc->fragment_id, seg_index, peb_index);

		__ssdfs_segbmap_fail_peb_fragments_init(segbmap,
							seg_index,
							peb_index);

		if (desc->state == SSDFS_SEGBMAP_FRAG_CREATED ||
		    desc->state == SSDFS_SEGBMAP_FRAG_UNDER_INIT)
			desc->state = SSDFS_SEGBMAP_FRAG_INIT_FAILED;
		complete_all(&desc->init_end);
		return err;
	}

	return -EAGAIN;
}

/*
 * ssdfs_segbmap_start_fragment_init() - prepare segments and issue fragment init
 * @segbmap: pointer on segment bitmap object
 * @fragment_index: index of the fragment that needs to be pre-fetched
 * @end: pointer on completion for waiting init ending [out]
 *
 * This helper is the common tail of every on-demand fragment lookup that
 * discovers a not-yet-initialized fragment. It first makes sure the
 * segbmap segment object(s) that store the fragment have been created
 * (they are created lazily, on the first pre-fetch), and then queues the
 * fragment's read request.
 *
 * Segment creation is done here WITHOUT segbmap->search_lock held (only
 * resize_lock is expected to be held by the caller), because it is a
 * heavyweight operation. The search_lock is taken internally only around
 * the lightweight descriptor lookup and request queueing.
 *
 * RETURN:
 * %-EAGAIN     - init request has been issued, wait for @end completion.
 * [failure]    - error code.
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_segbmap_start_fragment_init(struct ssdfs_segment_bmap *segbmap,
				      pgoff_t fragment_index,
				      struct completion **end)
{
	struct ssdfs_segbmap_fragment_desc *fragment_desc;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !end);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));

	SSDFS_DBG("segbmap %p, fragment_index %lu\n",
		  segbmap, (unsigned long)fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_segbmap_prepare_fragment_segments(segbmap, fragment_index);
	if (unlikely(err)) {
		SSDFS_ERR("fail to prepare segbmap segments: "
			  "fragment_index %lu, err %d\n",
			  (unsigned long)fragment_index, err);
		return err;
	}

	down_write(&segbmap->search_lock);
	fragment_desc = __ssdfs_segbmap_get_fragment_desc(segbmap,
							 fragment_index);
	if (!fragment_desc) {
		err = -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "fragment_index %lu\n", (unsigned long)fragment_index);
	} else {
		*end = &fragment_desc->init_end;
		err = ssdfs_segbmap_issue_fragment_init(segbmap, fragment_desc);
	}
	up_write(&segbmap->search_lock);

	return err;
}

/*
 * ssdfs_segbmap_destroy() - destroy segment bitmap object
 * @fsi: file system info object
 *
 * This method destroys segment bitmap object.
 */
void ssdfs_segbmap_destroy(struct ssdfs_fs_info *fsi)
{
	struct completion *end;
	u16 fragments_count;
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("segbmap %p\n", fsi->segbmap);
#else
	SSDFS_DBG("segbmap %p\n", fsi->segbmap);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (!fsi->segbmap)
		return;

	/*
	 * Check that all fragments have been initialized
	 */
	down_read(&fsi->segbmap->resize_lock);
	down_read(&fsi->segbmap->search_lock);

	fragments_count = fsi->segbmap->fragments_count;
	for (i = 0; i < fragments_count; i++) {
		struct ssdfs_segbmap_fragment_desc *desc;

		desc = __ssdfs_segbmap_get_fragment_desc(fsi->segbmap, i);
		if (!desc)
			continue;

		end = &desc->init_end;

		if (desc->state == SSDFS_SEGBMAP_FRAG_UNDER_INIT) {
			up_read(&fsi->segbmap->search_lock);
			up_read(&fsi->segbmap->resize_lock);
			SSDFS_WAIT_COMPLETION(end);
			down_read(&fsi->segbmap->resize_lock);
			down_read(&fsi->segbmap->search_lock);
		}
	}

	up_read(&fsi->segbmap->search_lock);
	up_read(&fsi->segbmap->resize_lock);

	/*
	 * Start destruction
	 */
	ssdfs_sysfs_delete_segbmap_group(fsi);

	down_write(&fsi->segbmap->resize_lock);
	down_write(&fsi->segbmap->search_lock);

	if (fsi->sb->s_flags & SB_RDONLY)
		ssdfs_folio_array_clear_all_dirty_folios(&fsi->segbmap->folios);

	ssdfs_segbmap_destroy_segments(fsi->segbmap);
	ssdfs_destroy_folio_array(&fsi->segbmap->folios);
	ssdfs_segbmap_destroy_fragment_bitmaps(fsi->segbmap);
	ssdfs_segbmap_destroy_fragment_descriptors(fsi->segbmap);

	ssdfs_dynamic_array_destroy(&fsi->segbmap->extents.array);

	up_write(&fsi->segbmap->search_lock);
	up_write(&fsi->segbmap->resize_lock);

	ssdfs_seg_bmap_kfree(fsi->segbmap);
	fsi->segbmap = NULL;

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */
}

/*
 * ssdfs_segbmap_get_state_from_byte() - retrieve state of item from byte
 * @byte_ptr: pointer on byte
 * @byte_item: index of item in byte
 */
static inline
int ssdfs_segbmap_get_state_from_byte(u8 *byte_ptr, u32 byte_item)
{
	u32 shift;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("byte_ptr %p, byte_item %u\n",
		  byte_ptr, byte_item);

	BUG_ON(!byte_ptr);
	BUG_ON(byte_item >= SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS));
#endif /* CONFIG_SSDFS_DEBUG */

	shift = byte_item * SSDFS_SEG_STATE_BITS;
	return (int)((*byte_ptr >> shift) & SSDFS_SEG_STATE_MASK);
}

/*
 * ssdfs_segbmap_check_fragment_header() - check fragment's header
 * @pebc: pointer on PEB container
 * @seg_index: index of segment in segbmap's segments sequence
 * @sequence_id: sequence ID of fragment
 * @folio: folio contains fragment
 *
 * This method tries to check fragment's header.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO     - fragment is corrupted.
 */
int ssdfs_segbmap_check_fragment_header(struct ssdfs_peb_container *pebc,
					u16 seg_index,
					u16 sequence_id,
					struct folio *folio)
{
	struct ssdfs_segment_bmap *segbmap;
	struct ssdfs_segbmap_fragment_header *hdr;
	size_t hdr_size = sizeof(struct ssdfs_segbmap_fragment_header);
	void *kaddr;
	u16 fragment_bytes;
	__le32 old_csum, csum;
	u16 total_segs, calculated_segs;
	u16 clean_or_using_segs, used_or_dirty_segs, bad_segs;
#ifdef CONFIG_SSDFS_DEBUG
	u32 items_per_byte = SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS);
	u32 byte_offset;
	u8 *byte_ptr;
	u32 byte_item;
	int state = SSDFS_SEG_STATE_MAX;
	u16 clean_or_using_segs_calculated;
	u16 used_or_dirty_segs_calculated;
	u16 bad_segs_calculated;
	int i;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si || !pebc->parent_si->fsi);
	BUG_ON(!folio);

	SSDFS_DBG("seg %llu, peb_index %u, folio %p\n",
		  pebc->parent_si->seg_id, pebc->peb_index,
		  folio);
#endif /* CONFIG_SSDFS_DEBUG */

	segbmap = pebc->parent_si->fsi->segbmap;

	kaddr = kmap_local_folio(folio, 0);

	hdr = SSDFS_SBMP_FRAG_HDR(kaddr);

	if (le16_to_cpu(hdr->magic) != SSDFS_SEGBMAP_HDR_MAGIC) {
		err = -EIO;
		SSDFS_ERR("segbmap header is corrupted: "
			  "invalid magic\n");
		goto fragment_hdr_corrupted;
	}

	fragment_bytes = le16_to_cpu(hdr->fragment_bytes);
	if (fragment_bytes > segbmap->fragment_size) {
		err = -EIO;
		SSDFS_ERR("segbmap header is corrupted: "
			  "invalid fragment size %u\n",
			  fragment_bytes);
		goto fragment_hdr_corrupted;
	}

	old_csum = hdr->checksum;
	hdr->checksum = 0;
	csum = ssdfs_crc32_le(kaddr, fragment_bytes);
	hdr->checksum = old_csum;

	if (old_csum != csum) {
		err = -EIO;
		SSDFS_ERR("segbmap header is corrupted: "
			  "old_csum %u != csum %u\n",
			  le32_to_cpu(old_csum),
			  le32_to_cpu(csum));
		goto fragment_hdr_corrupted;
	}

	if (seg_index != le16_to_cpu(hdr->seg_index)) {
		err = -EIO;
		SSDFS_ERR("segbmap header is corrupted: "
			  "seg_index %u != hdr->seg_index %u\n",
			  seg_index, le16_to_cpu(hdr->seg_index));
		goto fragment_hdr_corrupted;
	}

	if (pebc->peb_index != le16_to_cpu(hdr->peb_index)) {
		err = -EIO;
		SSDFS_ERR("segbmap header is corrupted: "
			  "peb_index %u != hdr->peb_index %u\n",
			  pebc->peb_index,
			  le16_to_cpu(hdr->peb_index));
		goto fragment_hdr_corrupted;
	}

	if (hdr->seg_type >= SSDFS_SEGBMAP_SEG_COPY_MAX) {
		err = -EIO;
		SSDFS_ERR("segbmap header is corrupted: "
			  "invalid seg_type %u\n",
			  hdr->seg_type);
		goto fragment_hdr_corrupted;
	}

	if (sequence_id != le16_to_cpu(hdr->sequence_id)) {
		err = -EIO;
		SSDFS_ERR("segbmap header is corrupted: "
			  "sequence_id %u != hdr->sequence_id %u\n",
			  sequence_id,
			  le16_to_cpu(hdr->sequence_id));
		goto fragment_hdr_corrupted;
	}

	total_segs = le16_to_cpu(hdr->total_segs);
	if (fragment_bytes != (SEG_BMAP_BYTES(total_segs) + hdr_size)) {
		err = -EIO;
		SSDFS_ERR("segbmap header is corrupted: "
			  "invalid fragment's items count %u, "
			  "fragment_bytes %u, bmap_bytes %u, "
			  "hdr_size %zu\n",
			  total_segs, fragment_bytes,
			  SEG_BMAP_BYTES(total_segs),
			  hdr_size);
		goto fragment_hdr_corrupted;
	}

	clean_or_using_segs = le16_to_cpu(hdr->clean_or_using_segs);
	used_or_dirty_segs = le16_to_cpu(hdr->used_or_dirty_segs);
	bad_segs = le16_to_cpu(hdr->bad_segs);
	calculated_segs = clean_or_using_segs + used_or_dirty_segs + bad_segs;

	if (total_segs != calculated_segs) {
		err = -EIO;
		SSDFS_ERR("segbmap header is corrupted: "
			  "clean_or_using_segs %u, "
			  "used_or_dirty_segs %u, "
			  "bad_segs %u, total_segs %u\n",
			  clean_or_using_segs, used_or_dirty_segs,
			  bad_segs, total_segs);
		goto fragment_hdr_corrupted;
	}

#ifdef CONFIG_SSDFS_DEBUG
	clean_or_using_segs_calculated = 0;
	used_or_dirty_segs_calculated = 0;
	bad_segs_calculated = 0;

	for (i = 0; i < total_segs; i++) {
		byte_offset = ssdfs_segbmap_get_item_byte_offset(i);

		if (byte_offset >= PAGE_SIZE) {
			err = -ERANGE;
			SSDFS_ERR("invalid byte_offset %u\n",
				  byte_offset);
			goto fragment_hdr_corrupted;
		}

		byte_item = i - ((byte_offset - hdr_size) * items_per_byte);

		byte_ptr = (u8 *)kaddr + byte_offset;
		state = ssdfs_segbmap_get_state_from_byte(byte_ptr, byte_item);

		switch (state) {
		case SSDFS_SEG_CLEAN:
		case SSDFS_SEG_DATA_USING:
		case SSDFS_SEG_DATA_USING_INVALIDATED:
		case SSDFS_SEG_LEAF_NODE_USING:
		case SSDFS_SEG_HYBRID_NODE_USING:
		case SSDFS_SEG_INDEX_NODE_USING:
		case SSDFS_SEG_RESERVED:
			clean_or_using_segs_calculated++;
			break;

		case SSDFS_SEG_USED:
		case SSDFS_SEG_PRE_DIRTY:
		case SSDFS_SEG_DIRTY:
			used_or_dirty_segs_calculated++;
			break;

		case SSDFS_SEG_BAD:
			bad_segs_calculated++;
			break;

		default:
			err = -EIO;
			SSDFS_ERR("unexpected state %#x\n",
				  state);
			goto fragment_hdr_corrupted;
		}
	}

	if (clean_or_using_segs_calculated != clean_or_using_segs) {
		err = -EIO;
		SSDFS_ERR("calculated %u != clean_or_using_segs %u\n",
			  clean_or_using_segs_calculated,
			  clean_or_using_segs);
	}

	if (used_or_dirty_segs_calculated != used_or_dirty_segs) {
		err = -EIO;
		SSDFS_ERR("calculated %u != used_or_dirty_segs %u\n",
			  used_or_dirty_segs_calculated,
			  used_or_dirty_segs);
	}

	if (bad_segs_calculated != bad_segs) {
		err = -EIO;
		SSDFS_ERR("calculated %u != bad_segs %u\n",
			  bad_segs_calculated,
			  bad_segs);
	}

	if (err)
		goto fragment_hdr_corrupted;
#endif /* CONFIG_SSDFS_DEBUG */

fragment_hdr_corrupted:
	kunmap_local(kaddr);

	return err;
}

/*
 * ssdfs_segbmap_fragment_init() - init segbmap's fragment
 * @pebc: pointer on PEB container
 * @sequence_id: sequence ID of fragment
 * @folio: folio contains fragment
 * @state: state of fragment
 */
int ssdfs_segbmap_fragment_init(struct ssdfs_peb_container *pebc,
				u16 sequence_id,
				struct folio *folio,
				int state)
{
	struct ssdfs_segment_bmap *segbmap;
	struct ssdfs_segbmap_fragment_header *hdr;
	struct ssdfs_segbmap_fragment_desc *desc;
	unsigned long *fbmap;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!pebc || !pebc->parent_si || !pebc->parent_si->fsi);
	BUG_ON(!pebc->parent_si->fsi->segbmap || !folio);
	BUG_ON(state <= SSDFS_SEGBMAP_FRAG_CREATED ||
		state >= SSDFS_SEGBMAP_FRAG_DIRTY);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("seg %llu, peb_index %u, "
		  "sequence_id %u, folio %p, "
		  "state %#x\n",
		  pebc->parent_si->seg_id, pebc->peb_index,
		  sequence_id, folio, state);
#else
	SSDFS_DBG("seg %llu, peb_index %u, "
		  "sequence_id %u, folio %p, "
		  "state %#x\n",
		  pebc->parent_si->seg_id, pebc->peb_index,
		  sequence_id, folio, state);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	segbmap = pebc->parent_si->fsi->segbmap;

	folio->index = sequence_id;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	down_read(&segbmap->resize_lock);
	down_write(&segbmap->search_lock);

	desc = ssdfs_segbmap_get_fragment_desc(segbmap, sequence_id);
	if (unlikely(IS_ERR_OR_NULL(desc))) {
		err = !desc ? -ENOMEM : PTR_ERR(desc);
		SSDFS_ERR("fail to get fragment descriptor: "
			  "sequence_id %u\n", sequence_id);
		up_write(&segbmap->search_lock);
		up_read(&segbmap->resize_lock);
		return err;
	}

	switch (desc->state) {
	case SSDFS_SEGBMAP_FRAG_CREATED:
	case SSDFS_SEGBMAP_FRAG_UNDER_INIT:
		/* continue logic */
		break;

	case SSDFS_SEGBMAP_FRAG_INITIALIZED:
	case SSDFS_SEGBMAP_FRAG_DIRTY:
	case SSDFS_SEGBMAP_FRAG_TOWRITE:
		/*
		 * The fragment has been initialized already
		 * (for example, by the init request of the backup
		 * copy). The in-memory state is actual and it
		 * must not be overwritten by the volume's state.
		 * The caller keeps the ownership of the folio.
		 */
		err = -EALREADY;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment is initialized already: "
			  "sequence_id %u, state %#x\n",
			  sequence_id, desc->state);
#endif /* CONFIG_SSDFS_DEBUG */
		goto unlock_search_lock;

	default:
		err = -ERANGE;
		SSDFS_ERR("fail to initialize segbmap fragment: "
			  "sequence_id %u, state %#x\n",
			  sequence_id, desc->state);
		goto unlock_search_lock;
	}

	/*
	 * The caller keeps the ownership of the folio in the case of
	 * failure. It releases the folio with the request.
	 */
	err = ssdfs_folio_array_add_folio(&segbmap->folios, folio,
					  sequence_id);
	if (unlikely(err)) {
		SSDFS_ERR("unable to add folio %u into address space: "
			  "err %d\n",
			  sequence_id, err);
		desc->state = SSDFS_SEGBMAP_FRAG_INIT_FAILED;
		goto unlock_search_lock;
	}

	hdr = SSDFS_SBMP_FRAG_HDR(kmap_local_folio(folio, 0));
	desc->total_segs = le16_to_cpu(hdr->total_segs);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("total_segs %u, clean_or_using_segs %u, "
		  "used_or_dirty_segs %u, bad_segs %u\n",
		  le16_to_cpu(hdr->total_segs),
		  le16_to_cpu(hdr->clean_or_using_segs),
		  le16_to_cpu(hdr->used_or_dirty_segs),
		  le16_to_cpu(hdr->bad_segs));
#endif /* CONFIG_SSDFS_DEBUG */

	fbmap = segbmap->fbmap[SSDFS_SEGBMAP_CLEAN_USING_FBMAP];
	desc->clean_or_using_segs =
		le16_to_cpu(hdr->clean_or_using_segs);
	if (desc->clean_or_using_segs == 0)
		bitmap_clear(fbmap, sequence_id, 1);
	else
		bitmap_set(fbmap, sequence_id, 1);

	fbmap = segbmap->fbmap[SSDFS_SEGBMAP_USED_DIRTY_FBMAP];
	desc->used_or_dirty_segs =
		le16_to_cpu(hdr->used_or_dirty_segs);
	if (desc->used_or_dirty_segs == 0)
		bitmap_clear(fbmap, sequence_id, 1);
	else
		bitmap_set(fbmap, sequence_id, 1);

	fbmap = segbmap->fbmap[SSDFS_SEGBMAP_BAD_FBMAP];
	desc->bad_segs = le16_to_cpu(hdr->bad_segs);
	if (desc->bad_segs == 0)
		bitmap_clear(fbmap, sequence_id, 1);
	else
		bitmap_set(fbmap, sequence_id, 1);

	desc->state = state;
	kunmap_local(hdr);

unlock_search_lock:
	complete_all(&desc->init_end);
	up_write(&segbmap->search_lock);
	up_read(&segbmap->resize_lock);

	if (!err)
		__ssdfs_sysfs_refresh_segbmap_frag_group(desc);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

/*
 * ssdfs_sb_segbmap_header_correct_state() - save segbmap's state in superblock
 * @segbmap: pointer on segment bitmap object
 */
static
void ssdfs_sb_segbmap_header_correct_state(struct ssdfs_segment_bmap *segbmap)
{
	struct ssdfs_segbmap_sb_header *hdr;
	u32 row, chain;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->fsi->volume_sem));

	SSDFS_DBG("segbmap %p\n",
		  segbmap);
#endif /* CONFIG_SSDFS_DEBUG */

	hdr = &segbmap->fsi->vh->segbmap;

	hdr->fragments_count = cpu_to_le16(segbmap->fragments_count);
	hdr->fragments_per_seg = cpu_to_le16(segbmap->fragments_per_seg);
	hdr->fragments_per_peb = cpu_to_le16(segbmap->fragments_per_peb);
	hdr->fragment_size = cpu_to_le16(segbmap->fragment_size);

	hdr->bytes_count = cpu_to_le32(segbmap->bytes_count);
	hdr->flags = cpu_to_le16(segbmap->flags);
	hdr->segs_count = cpu_to_le16(segbmap->segs_count);

	for (row = 0; row < SSDFS_SEGBMAP_RESERVED_EXTENTS; row++) {
		for (chain = 0; chain < SSDFS_SEGBMAP_SEG_COPY_MAX; chain++) {
			struct ssdfs_meta_area_extent extent;
			int err;

			err = ssdfs_meta_extents_get(&segbmap->extents.array,
						     SSDFS_SEGBMAP_SEG_COPY_MAX,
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
 * ssdfs_segbmap_copy_dirty_fragment() - copy dirty fragment into request
 * @segbmap: pointer on segment bitmap object
 * @fragment_index: index of fragment
 * @folio_index: index of folio in request
 * @req: segment request
 *
 * This method tries to copy dirty fragment into request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_segbmap_copy_dirty_fragment(struct ssdfs_segment_bmap *segbmap,
				      u16 fragment_index,
				      u16 folio_index,
				      struct ssdfs_segment_request *req)
{
	struct ssdfs_segbmap_fragment_desc *desc;
	struct ssdfs_segbmap_fragment_header *hdr;
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *dfolio, *sfolio;
	void *kaddr;
	u16 fragment_bytes;
	__le32 old_csum, csum;
	u16 total_segs;
	u16 clean_or_using_segs;
	u16 used_or_dirty_segs;
	u16 bad_segs;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !req);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));
	BUG_ON(folio_index >= SSDFS_EXTENT_LEN_MAX);

	SSDFS_DBG("segbmap %p, fragment_index %u, "
		  "folio_index %u, req %p\n",
		  segbmap, fragment_index, folio_index, req);
#endif /* CONFIG_SSDFS_DEBUG */

	desc = __ssdfs_segbmap_get_fragment_desc(segbmap, fragment_index);
	if (!desc) {
		SSDFS_ERR("fail to get fragment descriptor: "
			  "fragment_index %u\n", fragment_index);
		return -ERANGE;
	}

	if (desc->state != SSDFS_SEGBMAP_FRAG_DIRTY) {
		SSDFS_ERR("fragment %u isn't dirty\n",
			  fragment_index);
		return -ERANGE;
	}

	sfolio = ssdfs_folio_array_get_folio_locked(&segbmap->folios,
						    fragment_index);
	if (IS_ERR(sfolio)) {
		SSDFS_ERR("fail to find folio: "
			  "fragment_index %u, err %ld\n",
			  fragment_index, PTR_ERR(sfolio));
		return PTR_ERR(sfolio);
	} else if (!sfolio) {
		SSDFS_ERR("fail to find folio: fragment_index %u\n",
			  fragment_index);
		return -ERANGE;
	}

	kaddr = kmap_local_folio(sfolio, 0);
	hdr = SSDFS_SBMP_FRAG_HDR(kaddr);

	if (le16_to_cpu(hdr->magic) != SSDFS_SEGBMAP_HDR_MAGIC) {
		err = -ERANGE;
		SSDFS_ERR("segbmap header is corrupted: "
			  "invalid magic\n");
		goto fail_copy_fragment;
	}

	fragment_bytes = le16_to_cpu(hdr->fragment_bytes);

	old_csum = hdr->checksum;
	hdr->checksum = 0;
	csum = ssdfs_crc32_le(kaddr, fragment_bytes);
	hdr->checksum = old_csum;

	if (old_csum != csum) {
		err = -ERANGE;
		SSDFS_ERR("segbmap header is corrupted: "
			  "old_csum %u != csum %u\n",
			  le32_to_cpu(old_csum),
			  le32_to_cpu(csum));
		goto fail_copy_fragment;
	}

	total_segs = desc->total_segs;
	if (total_segs != le16_to_cpu(hdr->total_segs)) {
		err = -ERANGE;
		SSDFS_ERR("segbmap header is corrupted: "
			  "desc->total_segs %u != hdr->total_segs %u\n",
			  desc->total_segs,
			  le16_to_cpu(hdr->total_segs));
		goto fail_copy_fragment;
	}

	clean_or_using_segs = desc->clean_or_using_segs;
	if (clean_or_using_segs != le16_to_cpu(hdr->clean_or_using_segs)) {
		err = -ERANGE;
		SSDFS_ERR("segbmap header is corrupted: "
			  "desc->clean_or_using_segs %u != "
			  "hdr->clean_or_using_segs %u\n",
			  desc->clean_or_using_segs,
			  le16_to_cpu(hdr->clean_or_using_segs));
		goto fail_copy_fragment;
	}

	used_or_dirty_segs = desc->used_or_dirty_segs;
	if (used_or_dirty_segs != le16_to_cpu(hdr->used_or_dirty_segs)) {
		err = -ERANGE;
		SSDFS_ERR("segbmap header is corrupted: "
			  "desc->used_or_dirty_segs %u != "
			  "hdr->used_or_dirty_segs %u\n",
			  desc->used_or_dirty_segs,
			  le16_to_cpu(hdr->used_or_dirty_segs));
		goto fail_copy_fragment;
	}

	bad_segs = desc->bad_segs;
	if (bad_segs != le16_to_cpu(hdr->bad_segs)) {
		err = -ERANGE;
		SSDFS_ERR("segbmap header is corrupted: "
			  "desc->bad_segs %u != "
			  "hdr->bad_segs %u\n",
			  desc->bad_segs,
			  le16_to_cpu(hdr->bad_segs));
		goto fail_copy_fragment;
	}

	block = &req->result.content.blocks[folio_index];
	blk_state = &block->new_state;
	dfolio = blk_state->batch.folios[0];

	if (!dfolio) {
		err = -ERANGE;
		SSDFS_ERR("invalid folio: folio_index %u\n",
			  folio_index);
		goto fail_copy_fragment;
	}

	__ssdfs_memcpy_to_folio(dfolio, 0, PAGE_SIZE,
			        kaddr, 0, PAGE_SIZE,
			        PAGE_SIZE);

	folio_mark_uptodate(dfolio);
	if (!folio_test_dirty(dfolio))
		ssdfs_set_folio_dirty(dfolio);
	ssdfs_folio_start_writeback(segbmap->fsi, U64_MAX, 0, dfolio);
	ssdfs_request_writeback_folios_inc(req);

	ssdfs_folio_array_clear_dirty_folio(&segbmap->folios,
					    fragment_index);

	desc->state = SSDFS_SEGBMAP_FRAG_TOWRITE;

fail_copy_fragment:
	kunmap_local(kaddr);
	ssdfs_folio_unlock(sfolio);
	ssdfs_folio_put(sfolio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  sfolio, folio_ref_count(sfolio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_segbmap_replicate_fragment() - replicate fragment between requests
 * @req1: source request
 * @folio_index: index of replicated folio in @req1
 * @req2: destination request
 */
static
void ssdfs_segbmap_replicate_fragment(struct ssdfs_segment_bmap *segbmap,
				     struct ssdfs_segment_request *req1,
				     u16 folio_index,
				     struct ssdfs_segment_request *req2)
{
	struct ssdfs_segbmap_fragment_header *hdr;
	struct ssdfs_request_content_block *sblock, *dblock;
	struct ssdfs_content_block *sblk_state, *dblk_state;
	struct folio *sfolio, *dfolio;
	void *kaddr;
	u16 fragment_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !req1 || !req2);
	BUG_ON(folio_index >= req1->result.content.count);
	BUG_ON(folio_index >= req2->result.content.count);

	SSDFS_DBG("req1 %p, req2 %p, folio_index %u\n",
		  req1, req2, folio_index);
#endif /* CONFIG_SSDFS_DEBUG */

	sblock = &req1->result.content.blocks[folio_index];
	sblk_state = &sblock->new_state;
	sfolio = sblk_state->batch.folios[0];

	dblock = &req2->result.content.blocks[folio_index];
	dblk_state = &dblock->new_state;
	dfolio = dblk_state->batch.folios[0];

	__ssdfs_memcpy_folio(dfolio, 0, PAGE_SIZE,
			     sfolio, 0, PAGE_SIZE,
			     PAGE_SIZE);

	kaddr = kmap_local_folio(dfolio, 0);
	hdr = SSDFS_SBMP_FRAG_HDR(kaddr);
	hdr->seg_type = SSDFS_COPY_SEGBMAP_SEG;
	fragment_bytes = le16_to_cpu(hdr->fragment_bytes);
	hdr->checksum = 0;
	hdr->checksum = ssdfs_crc32_le(kaddr, fragment_bytes);
	flush_dcache_folio(dfolio);
	kunmap_local(kaddr);

	folio_mark_uptodate(dfolio);
	if (!folio_test_dirty(dfolio))
		ssdfs_set_folio_dirty(dfolio);
	ssdfs_folio_start_writeback(segbmap->fsi, U64_MAX, 0, dfolio);
	ssdfs_request_writeback_folios_inc(req2);
}

/*
 * ssdfs_segbmap_define_volume_extent() - define volume extent for request
 * @segbmap: pointer on segment bitmap object
 * @req: segment request
 * @hdr: fragment's header
 * @fragments_count: count of fragments in the chunk
 * @seg_index: index of segment in segbmap's array [out]
 */
static
int ssdfs_segbmap_define_volume_extent(struct ssdfs_segment_bmap *segbmap,
				    struct ssdfs_segment_request *req,
				    struct ssdfs_segbmap_fragment_header *hdr,
				    u16 fragments_count,
				    u16 *seg_index)
{
	u16 sequence_id;
	u16 fragment_index;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !req || !hdr || !seg_index);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, req %p\n",
		  segbmap, req);
#endif /* CONFIG_SSDFS_DEBUG */

	*seg_index = le16_to_cpu(hdr->seg_index);
	sequence_id = le16_to_cpu(hdr->sequence_id);

	if (*seg_index != (sequence_id / segbmap->fragments_per_seg)) {
		SSDFS_ERR("invalid seg_index %u or sequence_id %u\n",
			  *seg_index, sequence_id);
		return -ERANGE;
	}

	fragment_index = sequence_id % segbmap->fragments_per_seg;
	req->place.start.blk_index = fragment_index;
	req->place.len = fragments_count;

	return 0;
}

/*
 * ssdfs_segbmap_issue_fragments_update() - issue fragment updates
 * @segbmap: pointer on segment bitmap object
 * @start_fragment: start fragment number for dirty bitmap
 * @fragment_size: size of fragment in bytes
 * @dirty_bmap: bitmap for dirty states searching
 *
 * This method tries to issue updates for all dirty fragments
 * in @dirty_bmap.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - @dirty_bmap hasn't dirty fragments.
 * %-ENOMEM     - fail to allocate memory.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_segbmap_issue_fragments_update(struct ssdfs_segment_bmap *segbmap,
					 u16 start_fragment,
					 u16 fragment_size,
					 unsigned long dirty_bmap)
{
	struct ssdfs_segment_request *req1 = NULL, *req2 = NULL;
	struct ssdfs_segbmap_fragment_desc *fragment;
	struct ssdfs_segbmap_fragment_header *hdr;
	struct ssdfs_segment_info *si;
	struct ssdfs_request_content_block *block;
	struct ssdfs_content_block *blk_state;
	struct folio *folio;
	void *kaddr;
	bool is_bit_found;
	bool has_backup;
	u64 ino = SSDFS_SEG_BMAP_INO;
	u64 offset;
	u32 size;
	u16 blks_count;
	u16 seg_index;
	int i = 0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, start_fragment %u, dirty_bmap %#lx\n",
		  segbmap, start_fragment, dirty_bmap);
#endif /* CONFIG_SSDFS_DEBUG */

	if (dirty_bmap == 0) {
		SSDFS_DBG("bmap doesn't contain dirty bits\n");
		return -ENODATA;
	}

	has_backup = segbmap->flags & SSDFS_SEGBMAP_HAS_COPY;

	do {
		u32 blk_index = start_fragment + i;

		is_bit_found = test_bit(i, &dirty_bmap);

		if (!is_bit_found) {
			i++;
			continue;
		}

		fragment = __ssdfs_segbmap_get_fragment_desc(segbmap,
							     blk_index);
		if (!fragment) {
			SSDFS_ERR("fail to get fragment descriptor: "
				  "blk_index %u\n", blk_index);
			return -ERANGE;
		}

		if (fragment->state != SSDFS_SEGBMAP_FRAG_DIRTY) {
			SSDFS_ERR("invalid fragment's state %#x\n",
				  fragment->state);
			return -ERANGE;
		}

		req1 = &fragment->flush_pairs[0].req;
		req2 = &fragment->flush_pairs[1].req;

		ssdfs_request_init(req1, segbmap->fsi->pagesize);
		ssdfs_get_request(req1);

		if (has_backup) {
			ssdfs_request_init(req2, segbmap->fsi->pagesize);
			ssdfs_get_request(req2);
		}

		err = ssdfs_request_add_allocated_folio_locked(0, req1);
		if (!err && has_backup)
			err = ssdfs_request_add_allocated_folio_locked(0, req2);

		if (unlikely(err)) {
			SSDFS_ERR("fail allocate memory folio: err %d\n", err);
			goto fail_issue_fragment_updates;
		}

		err = ssdfs_segbmap_copy_dirty_fragment(segbmap,
							blk_index,
							0, req1);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy dirty fragment: "
				  "fragment %u, err %d\n",
				  blk_index, err);
			goto fail_issue_fragment_updates;
		}

		if (has_backup) {
			ssdfs_segbmap_replicate_fragment(segbmap, req1,
							 blk_index, req2);
		}

		offset = (u64)blk_index;
		offset *= fragment_size;
		size = fragment_size;

		ssdfs_request_prepare_logical_extent(ino, offset, size,
						     0, 0, req1);

		if (has_backup) {
			ssdfs_request_prepare_logical_extent(ino,
							     offset,
							     size,
							     0, 0,
							     req2);
		}

		blks_count = (u16)req1->result.content.count;

		block = &req1->result.content.blocks[0];
		blk_state = &block->new_state;
		folio = blk_state->batch.folios[0];

		kaddr = kmap_local_folio(folio, 0);
		hdr = SSDFS_SBMP_FRAG_HDR(kaddr);
		err = ssdfs_segbmap_define_volume_extent(segbmap, req1,
							 hdr,
							 blks_count,
							 &seg_index);
		kunmap_local(kaddr);

		if (unlikely(err)) {
			SSDFS_ERR("fail to define volume extent: "
				  "err %d\n",
				  err);
			goto fail_issue_fragment_updates;
		}

		if (has_backup) {
			ssdfs_memcpy(&req2->place,
				     0, sizeof(struct ssdfs_volume_extent),
				     &req1->place,
				     0, sizeof(struct ssdfs_volume_extent),
				     sizeof(struct ssdfs_volume_extent));
		}

		si = ssdfs_segbmap_segment(segbmap, SSDFS_MAIN_SEGBMAP_SEG,
					   seg_index);
		if (!si) {
			err = -ERANGE;
			SSDFS_ERR("fail to get segment object: "
				  "seg_index %u\n", seg_index);
			goto fail_issue_fragment_updates;
		}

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
							req1);
		fragment->flush_pairs[0].si = si;

		if (!err && has_backup) {
			si = ssdfs_segbmap_segment(segbmap,
						   SSDFS_COPY_SEGBMAP_SEG,
						   seg_index);
			if (!si) {
				err = -ERANGE;
				SSDFS_ERR("fail to get segment object: "
					  "seg_index %u\n", seg_index);
				goto fail_issue_fragment_updates;
			}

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
							req2);
			fragment->flush_pairs[1].si = si;
		}

		if (unlikely(err)) {
			SSDFS_ERR("fail to update extent: "
				  "seg_index %u, err %d\n",
				  seg_index, err);
			goto fail_issue_fragment_updates;
		}

		i++;
	} while (i < BITS_PER_LONG);

	return 0;

fail_issue_fragment_updates:
	ssdfs_request_unlock_and_remove_folios(req1);
	ssdfs_put_request(req1);

	if (has_backup) {
		ssdfs_request_unlock_and_remove_folios(req2);
		ssdfs_put_request(req2);
	}

	return err;
}

/*
 * ssdfs_segbmap_flush_dirty_fragments() - flush dirty fragments
 * @segbmap: pointer on segment bitmap object
 * @fragments_count: count of fragments in segbmap
 * @fragment_size: size of fragment in bytes
 *
 * This method tries to flush all dirty fragments.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - segbmap hasn't dirty fragments.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_segbmap_flush_dirty_fragments(struct ssdfs_segment_bmap *segbmap,
					u16 fragments_count,
					u16 fragment_size)
{
	unsigned long *fbmap;
	int size;
	unsigned long *found;
	u16 start_fragment;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, fragments_count %u, fragment_size %u\n",
		  segbmap, fragments_count, fragment_size);
#endif /* CONFIG_SSDFS_DEBUG */

	fbmap = segbmap->fbmap[SSDFS_SEGBMAP_MODIFICATION_FBMAP];

	size = fragments_count;
	err = ssdfs_find_first_dirty_fragment(fbmap, size, &found);
	if (err == -ENODATA) {
		SSDFS_DBG("segbmap hasn't dirty fragments\n");
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find dirty fragments: "
			  "err %d\n",
			  err);
		return err;
	} else if (!found) {
		SSDFS_ERR("invalid bitmap pointer\n");
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(((found - fbmap) * BITS_PER_LONG) >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	start_fragment = (u16)((found - fbmap) * BITS_PER_LONG);

	err = ssdfs_segbmap_issue_fragments_update(segbmap, start_fragment,
						   fragment_size, *found);
	if (unlikely(err)) {
		SSDFS_ERR("fail to issue fragments update: "
			  "start_fragment %u, found %#lx, err %d\n",
			  start_fragment, *found, err);
		return err;
	}

	err = ssdfs_clear_dirty_state(found);
	if (unlikely(err)) {
		SSDFS_ERR("fail to clear dirty state: "
			  "err %d\n",
			  err);
		return err;
	}

	size = fragments_count - (start_fragment + BITS_PER_LONG);
	while (size > 0) {
		err = ssdfs_find_first_dirty_fragment(++found, size,
						      &found);
		if (err == -ENODATA)
			return 0;
		else if (unlikely(err)) {
			SSDFS_ERR("fail to find dirty fragments: "
				  "err %d\n",
				  err);
			return err;
		} else if (!found) {
			SSDFS_ERR("invalid bitmap pointer\n");
			return -ERANGE;
		}

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(((found - fbmap) * BITS_PER_LONG) >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

		start_fragment = (u16)((found - fbmap) * BITS_PER_LONG);

		err = ssdfs_segbmap_issue_fragments_update(segbmap,
							   start_fragment,
							   fragment_size,
							   *found);
		if (unlikely(err)) {
			SSDFS_ERR("fail to issue fragments update: "
				  "start_fragment %u, found %#lx, err %d\n",
				  start_fragment, *found, err);
			return err;
		}

		err = ssdfs_clear_dirty_state(found);
		if (unlikely(err)) {
			SSDFS_ERR("fail to clear dirty state: "
				  "err %d\n",
				  err);
			return err;
		}

		size = fragments_count - (start_fragment + BITS_PER_LONG);
	}

	return 0;
}

/*
 * ssdfs_segbmap_wait_flush_end() - wait flush ending
 * @segbmap: pointer on segment bitmap object
 * @fragments_count: count of fragments in segbmap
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
int ssdfs_segbmap_wait_flush_end(struct ssdfs_segment_bmap *segbmap,
				 u16 fragments_count)
{
	struct ssdfs_segbmap_fragment_desc *fragment;
	struct ssdfs_segment_info *si;
	struct ssdfs_segment_request *req1 = NULL, *req2 = NULL;
	bool has_backup;
	wait_queue_head_t *wq = NULL;
	int i;
	int res;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, fragments_count %u\n",
		  segbmap, fragments_count);
#endif /* CONFIG_SSDFS_DEBUG */

	has_backup = segbmap->flags & SSDFS_SEGBMAP_HAS_COPY;

	for (i = 0; i < fragments_count; i++) {
		fragment = __ssdfs_segbmap_get_fragment_desc(segbmap, i);
		if (!fragment)
			continue;

		switch (fragment->state) {
		case SSDFS_SEGBMAP_FRAG_DIRTY:
			SSDFS_ERR("found unprocessed dirty fragment: "
				  "index %d\n", i);
			return -ERANGE;

		case SSDFS_SEGBMAP_FRAG_TOWRITE:
			req1 = &fragment->flush_pairs[0].req;
			req2 = &fragment->flush_pairs[1].req;

check_req1_state:
			switch (atomic_read(&req1->result.state)) {
			case SSDFS_REQ_CREATED:
			case SSDFS_REQ_STARTED:
				wq = &req1->private.wait_queue;

				res = wait_event_killable_timeout(*wq,
					    has_request_been_executed(req1),
					    SSDFS_DEFAULT_TIMEOUT);
				if (res < 0) {
					err = res;
					WARN_ON(1);
				} else if (res > 1) {
					/*
					 * Condition changed before timeout
					 */
					goto check_req1_state;
				} else {
					struct ssdfs_request_internal_data *ptr;

					/* timeout is elapsed */
					err = -ERANGE;
					ptr = &req1->private;

					SSDFS_ERR("seg %llu, ino %llu, "
						  "logical_offset %llu, "
						  "cmd %#x, type %#x, "
						  "result.state %#x, "
						  "refs_count %#x\n",
						fragment->flush_pairs[0].si->seg_id,
						req1->extent.ino,
						req1->extent.logical_offset,
						req1->private.cmd,
						req1->private.type,
						atomic_read(&req1->result.state),
						atomic_read(&ptr->refs_count));
					WARN_ON(1);
				}
				break;

			case SSDFS_REQ_FINISHED:
				si = fragment->flush_pairs[0].si;
				wq = &si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

				if (request_not_referenced(req1))
					goto finish_check_req1;

				res = wait_event_killable_timeout(*wq,
					    request_not_referenced(req1),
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
					ptr = &req1->private;

					SSDFS_ERR("seg %llu, ino %llu, "
						  "logical_offset %llu, "
						  "cmd %#x, type %#x, "
						  "result.state %#x, "
						  "refs_count %#x\n",
						si->seg_id,
						req1->extent.ino,
						req1->extent.logical_offset,
						req1->private.cmd,
						req1->private.type,
						atomic_read(&req1->result.state),
						atomic_read(&ptr->refs_count));
					WARN_ON(1);
				}
				break;

			case SSDFS_REQ_FAILED:
				err = req1->result.err;

				if (!err) {
					err = -ERANGE;
					SSDFS_ERR("error code is absent\n");
				}

				SSDFS_ERR("flush request is failed: "
					  "err %d\n", err);
				return err;

			default:
				SSDFS_ERR("invalid result's state %#x\n",
				    atomic_read(&req1->result.state));
				return -ERANGE;
			}

finish_check_req1:
			if (!has_backup)
				goto finish_fragment_check;

check_req2_state:
			switch (atomic_read(&req2->result.state)) {
			case SSDFS_REQ_CREATED:
			case SSDFS_REQ_STARTED:
				wq = &req2->private.wait_queue;

				res = wait_event_killable_timeout(*wq,
					    has_request_been_executed(req2),
					    SSDFS_DEFAULT_TIMEOUT);
				if (res < 0) {
					err = res;
					WARN_ON(1);
				} else if (res > 1) {
					/*
					 * Condition changed before timeout
					 */
					goto check_req2_state;
				} else {
					struct ssdfs_request_internal_data *ptr;

					/* timeout is elapsed */
					err = -ERANGE;
					ptr = &req2->private;

					SSDFS_ERR("seg %llu, ino %llu, "
						  "logical_offset %llu, "
						  "cmd %#x, type %#x, "
						  "result.state %#x, "
						  "refs_count %#x\n",
						fragment->flush_pairs[1].si->seg_id,
						req2->extent.ino,
						req2->extent.logical_offset,
						req2->private.cmd,
						req2->private.type,
						atomic_read(&req2->result.state),
						atomic_read(&ptr->refs_count));
					WARN_ON(1);
				}
				break;

			case SSDFS_REQ_FINISHED:
				si = fragment->flush_pairs[1].si;
				wq = &si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

				if (request_not_referenced(req2))
					goto finish_fragment_check;

				res = wait_event_killable_timeout(*wq,
					    request_not_referenced(req2),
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
					ptr = &req2->private;

					SSDFS_ERR("seg %llu, ino %llu, "
						  "logical_offset %llu, "
						  "cmd %#x, type %#x, "
						  "result.state %#x, "
						  "refs_count %#x\n",
						si->seg_id,
						req2->extent.ino,
						req2->extent.logical_offset,
						req2->private.cmd,
						req2->private.type,
						atomic_read(&req2->result.state),
						atomic_read(&ptr->refs_count));
					WARN_ON(1);
				}
				break;

			case SSDFS_REQ_FAILED:
				err = req2->result.err;

				if (!err) {
					err = -ERANGE;
					SSDFS_ERR("error code is absent\n");
				}

				SSDFS_ERR("flush request failed: "
					  "err %d\n", err);
				return err;

			default:
				SSDFS_ERR("invalid result's state %#x\n",
				    atomic_read(&req2->result.state));
				return -ERANGE;
			}

finish_fragment_check:
			break;

		default:
			/* do nothing */
			break;
		}
	}

	return 0;
}

/*
 * ssdfs_segbmap_issue_commit_logs() - request logs commit
 * @segbmap: pointer on segment bitmap object
 * @fragments_count: count of fragments in segbmap
 * @fragment_size: size of fragment in bytes
 *
 * This method tries to issue the commit logs operation.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_segbmap_issue_commit_logs(struct ssdfs_segment_bmap *segbmap,
				    u16 fragments_count,
				    u16 fragment_size)
{
	struct ssdfs_segbmap_fragment_desc *fragment;
	struct ssdfs_segbmap_fragment_header *hdr;
	struct ssdfs_segment_request *req1 = NULL, *req2 = NULL;
	struct ssdfs_segment_info *si;
	struct folio *folio;
	void *kaddr;
	size_t extent_size = sizeof(struct ssdfs_volume_extent);
	u64 ino = SSDFS_SEG_BMAP_INO;
	bool has_backup;
	u64 offset;
	u16 seg_index;
	int copy_id;
	u16 i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, fragments_count %u, fragment_size %u\n",
		  segbmap, fragments_count, fragment_size);
#endif /* CONFIG_SSDFS_DEBUG */

	has_backup = segbmap->flags & SSDFS_SEGBMAP_HAS_COPY;

	for (i = 0; i < fragments_count; i++) {
		fragment = __ssdfs_segbmap_get_fragment_desc(segbmap, i);
		if (!fragment)
			continue;

		switch (fragment->state) {
		case SSDFS_SEGBMAP_FRAG_DIRTY:
			SSDFS_ERR("found unprocessed dirty fragment: "
				  "index %d\n", i);
			return -ERANGE;

		case SSDFS_SEGBMAP_FRAG_TOWRITE:
			req1 = &fragment->flush_pairs[0].req;
			req2 = &fragment->flush_pairs[1].req;

			ssdfs_request_init(req1, segbmap->fsi->pagesize);
			ssdfs_get_request(req1);

			offset = (u64)i;
			offset *= fragment_size;

			ssdfs_request_prepare_logical_extent(ino, offset,
							     0, 0, 0, req1);

			folio =
			    ssdfs_folio_array_get_folio_locked(&segbmap->folios,
								i);
			if (IS_ERR(folio)) {
				err = PTR_ERR(folio);
				SSDFS_ERR("fail to find folio: "
					  "fragment_index %u, err %ld\n",
					  i, PTR_ERR(folio));
				goto fail_issue_commit_logs;
			} else if (!folio) {
				err = -ERANGE;
				SSDFS_ERR("fail to find folio: "
					  "fragment_index %u\n",
					  i);
				goto fail_issue_commit_logs;
			}

			kaddr = kmap_local_folio(folio, 0);

			hdr = SSDFS_SBMP_FRAG_HDR(kaddr);

			err = ssdfs_segbmap_define_volume_extent(segbmap, req1,
								 hdr, 1,
								 &seg_index);
			if (unlikely(err)) {
				SSDFS_ERR("fail to define volume extent: "
					  "err %d\n",
					  err);
			}

			kunmap_local(kaddr);
			ssdfs_folio_unlock(folio);
			ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

			if (unlikely(err))
				goto fail_issue_commit_logs;

			copy_id = SSDFS_MAIN_SEGBMAP_SEG;
			si = ssdfs_segbmap_segment(segbmap, copy_id, seg_index);
			if (!si) {
				err = -ERANGE;
				SSDFS_ERR("fail to get segment object: "
					  "seg_index %u\n", seg_index);
				goto fail_issue_commit_logs;
			}
			fragment->flush_pairs[0].si = si;

			if (!is_ssdfs_segment_ready_for_requests(si)) {
				err = ssdfs_wait_segment_init_end(si);
				if (unlikely(err)) {
					SSDFS_ERR("segment initialization failed: "
						  "seg %llu, err %d\n",
						  si->seg_id, err);
					goto fail_issue_commit_logs;
				}
			}

			err = ssdfs_segment_commit_log_async(si,
							SSDFS_REQ_ASYNC_NO_FREE,
							req1);
			if (unlikely(err)) {
				SSDFS_ERR("fail to issue the commit log: "
					  "seg_index %u, err %d\n",
					  seg_index, err);
				goto fail_issue_commit_logs;
			}

			if (has_backup) {
				ssdfs_request_init(req2, segbmap->fsi->pagesize);
				ssdfs_get_request(req2);

				ssdfs_request_prepare_logical_extent(ino,
								     offset,
								     0, 0, 0,
								     req2);

				ssdfs_memcpy(&req2->place, 0, extent_size,
					     &req1->place, 0, extent_size,
					     extent_size);

				copy_id = SSDFS_COPY_SEGBMAP_SEG;
				si = ssdfs_segbmap_segment(segbmap, copy_id,
							   seg_index);
				if (!si) {
					err = -ERANGE;
					SSDFS_ERR("fail to get segment object: "
						  "seg_index %u\n", seg_index);
					goto fail_issue_commit_logs;
				}
				fragment->flush_pairs[1].si = si;

				if (!is_ssdfs_segment_ready_for_requests(si)) {
					err = ssdfs_wait_segment_init_end(si);
					if (unlikely(err)) {
						SSDFS_ERR("segment initialization failed: "
							  "seg %llu, err %d\n",
							  si->seg_id, err);
						goto fail_issue_commit_logs;
					}
				}

				err = ssdfs_segment_commit_log_async(si,
							SSDFS_REQ_ASYNC_NO_FREE,
							req2);
				if (unlikely(err)) {
					SSDFS_ERR("fail to issue log commit: "
						  "seg_index %u, err %d\n",
						  seg_index, err);
					goto fail_issue_commit_logs;
				}
			}
			break;

		default:
			/* do nothing */
			break;
		}
	}

	return 0;

fail_issue_commit_logs:
	ssdfs_put_request(req1);

	if (has_backup)
		ssdfs_put_request(req2);

	return err;
}

/*
 * ssdfs_segbmap_wait_finish_commit_logs() - wait commit logs ending
 * @segbmap: pointer on segment bitmap object
 * @fragments_count: count of fragments in segbmap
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
int ssdfs_segbmap_wait_finish_commit_logs(struct ssdfs_segment_bmap *segbmap,
					  u16 fragments_count)
{
	struct ssdfs_segbmap_fragment_desc *fragment;
	struct ssdfs_segment_info *si;
	struct ssdfs_segment_request *req1 = NULL, *req2 = NULL;
	bool has_backup;
	wait_queue_head_t *wq = NULL;
	int i;
	int res;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, fragments_count %u\n",
		  segbmap, fragments_count);
#endif /* CONFIG_SSDFS_DEBUG */

	has_backup = segbmap->flags & SSDFS_SEGBMAP_HAS_COPY;

	for (i = 0; i < fragments_count; i++) {
		fragment = __ssdfs_segbmap_get_fragment_desc(segbmap, i);
		if (!fragment)
			continue;

		switch (fragment->state) {
		case SSDFS_SEGBMAP_FRAG_DIRTY:
			SSDFS_ERR("found unprocessed dirty fragment: "
				  "index %d\n", i);
			return -ERANGE;

		case SSDFS_SEGBMAP_FRAG_TOWRITE:
			req1 = &fragment->flush_pairs[0].req;
			req2 = &fragment->flush_pairs[1].req;

check_req1_state:
			switch (atomic_read(&req1->result.state)) {
			case SSDFS_REQ_CREATED:
			case SSDFS_REQ_STARTED:
				wq = &req1->private.wait_queue;

				res = wait_event_killable_timeout(*wq,
					    has_request_been_executed(req1),
					    SSDFS_DEFAULT_TIMEOUT);
				if (res < 0) {
					err = res;
					WARN_ON(1);
				} else if (res > 1) {
					/*
					 * Condition changed before timeout
					 */
					goto check_req1_state;
				} else {
					struct ssdfs_request_internal_data *ptr;

					/* timeout is elapsed */
					err = -ERANGE;
					ptr = &req1->private;

					SSDFS_ERR("seg %llu, ino %llu, "
						  "logical_offset %llu, "
						  "cmd %#x, type %#x, "
						  "result.state %#x, "
						  "refs_count %#x\n",
						fragment->flush_pairs[0].si->seg_id,
						req1->extent.ino,
						req1->extent.logical_offset,
						req1->private.cmd,
						req1->private.type,
						atomic_read(&req1->result.state),
						atomic_read(&ptr->refs_count));
					WARN_ON(1);
				}
				break;

			case SSDFS_REQ_FINISHED:
				si = fragment->flush_pairs[0].si;
				wq = &si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

				if (request_not_referenced(req1))
					goto finish_check_req1;

				res = wait_event_killable_timeout(*wq,
					    request_not_referenced(req1),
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
					ptr = &req1->private;

					SSDFS_ERR("seg %llu, ino %llu, "
						  "logical_offset %llu, "
						  "cmd %#x, type %#x, "
						  "result.state %#x, "
						  "refs_count %#x\n",
						si->seg_id,
						req1->extent.ino,
						req1->extent.logical_offset,
						req1->private.cmd,
						req1->private.type,
						atomic_read(&req1->result.state),
						atomic_read(&ptr->refs_count));
					WARN_ON(1);
				}
				break;

			case SSDFS_REQ_FAILED:
				err = req1->result.err;

				if (!err) {
					err = -ERANGE;
					SSDFS_ERR("error code is absent\n");
				}

				SSDFS_ERR("flush request is failed: "
					  "err %d\n", err);
				return err;

			default:
				SSDFS_ERR("invalid result's state %#x\n",
				    atomic_read(&req1->result.state));
				return -ERANGE;
			}

finish_check_req1:
			if (!has_backup)
				goto finish_fragment_check;

check_req2_state:
			switch (atomic_read(&req2->result.state)) {
			case SSDFS_REQ_CREATED:
			case SSDFS_REQ_STARTED:
				wq = &req2->private.wait_queue;

				res = wait_event_killable_timeout(*wq,
					    has_request_been_executed(req2),
					    SSDFS_DEFAULT_TIMEOUT);
				if (res < 0) {
					err = res;
					WARN_ON(1);
				} else if (res > 1) {
					/*
					 * Condition changed before timeout
					 */
					goto check_req2_state;
				} else {
					struct ssdfs_request_internal_data *ptr;

					/* timeout is elapsed */
					err = -ERANGE;
					ptr = &req2->private;

					SSDFS_ERR("seg %llu, ino %llu, "
						  "logical_offset %llu, "
						  "cmd %#x, type %#x, "
						  "result.state %#x, "
						  "refs_count %#x\n",
						fragment->flush_pairs[1].si->seg_id,
						req2->extent.ino,
						req2->extent.logical_offset,
						req2->private.cmd,
						req2->private.type,
						atomic_read(&req2->result.state),
						atomic_read(&ptr->refs_count));
					WARN_ON(1);
				}
				break;

			case SSDFS_REQ_FINISHED:
				si = fragment->flush_pairs[1].si;
				wq = &si->wait_queue[SSDFS_PEB_FLUSH_THREAD];

				if (request_not_referenced(req2))
					goto finish_fragment_check;

				res = wait_event_killable_timeout(*wq,
					    request_not_referenced(req2),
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
					ptr = &req2->private;

					SSDFS_ERR("seg %llu, ino %llu, "
						  "logical_offset %llu, "
						  "cmd %#x, type %#x, "
						  "result.state %#x, "
						  "refs_count %#x\n",
						si->seg_id,
						req2->extent.ino,
						req2->extent.logical_offset,
						req2->private.cmd,
						req2->private.type,
						atomic_read(&req2->result.state),
						atomic_read(&ptr->refs_count));
					WARN_ON(1);
				}
				break;

			case SSDFS_REQ_FAILED:
				err = req2->result.err;

				if (!err) {
					err = -ERANGE;
					SSDFS_ERR("error code is absent\n");
				}

				SSDFS_ERR("flush request is failed: "
					  "err %d\n", err);
				return err;

			default:
				SSDFS_ERR("invalid result's state %#x\n",
				    atomic_read(&req2->result.state));
				return -ERANGE;
			}

finish_fragment_check:
			fragment->state = SSDFS_SEGBMAP_FRAG_INITIALIZED;
			break;

		default:
			/* do nothing */
			break;
		}
	}

	return 0;
}

/* TODO: copy all fragments' headers into checkpoint */
/* TODO: mark superblock as dirty */
/* TODO: new checkpoint should be stored into superblock segment */
static
int ssdfs_segbmap_create_checkpoint(struct ssdfs_segment_bmap *segbmap)
{
#ifdef CONFIG_SSDFS_DEBUG
	/* TODO: implement */
	SSDFS_DBG("TODO: implement %s\n", __func__);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_segbmap_flush() - flush segbmap current state
 * @segbmap: pointer on segment bitmap object
 *
 * This method tries to flush current state of segbmap.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EFAULT     - segbmap has corrupted state.
 * %-ERANGE     - internal error.
 */
int ssdfs_segbmap_flush(struct ssdfs_segment_bmap *segbmap)
{
	u16 fragments_count;
	u16 fragment_size;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("segbmap %p\n",
		  segbmap);
#else
	SSDFS_DBG("segbmap %p\n",
		  segbmap);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	down_write(&segbmap->resize_lock);

	if (segbmap->flags & SSDFS_SEGBMAP_ERROR) {
		err = -EFAULT;
		up_write(&segbmap->resize_lock);
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"segbmap has corrupted state\n");
		return err;
	}

	fragments_count = segbmap->fragments_count;
	fragment_size = segbmap->fsi->pagesize;

	ssdfs_sb_segbmap_header_correct_state(segbmap);

	down_write(&segbmap->search_lock);

	err = ssdfs_segbmap_flush_dirty_fragments(segbmap,
						  fragments_count,
						  fragment_size);
	if (err == -ENODATA) {
		err = 0;
		up_write(&segbmap->search_lock);
		up_write(&segbmap->resize_lock);
		SSDFS_DBG("segbmap hasn't dirty fragments\n");
		return err;
	} else if (unlikely(err)) {
		up_write(&segbmap->search_lock);
		up_write(&segbmap->resize_lock);
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to flush segbmap: err %d\n",
				err);
		return err;
	}

	downgrade_write(&segbmap->search_lock);
	downgrade_write(&segbmap->resize_lock);

	err = ssdfs_segbmap_wait_flush_end(segbmap, fragments_count);
	if (unlikely(err)) {
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to flush segbmap: err %d\n",
				err);
		goto finish_segbmap_flush;
	}

	err = ssdfs_segbmap_issue_commit_logs(segbmap,
					      fragments_count,
					      fragment_size);
	if (unlikely(err)) {
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to flush segbmap: err %d\n",
				err);
		goto finish_segbmap_flush;
	}

	err = ssdfs_segbmap_wait_finish_commit_logs(segbmap,
						    fragments_count);
	if (unlikely(err)) {
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to flush segbmap: err %d\n",
				err);
		goto finish_segbmap_flush;
	}

#ifdef CONFIG_SSDFS_DEBUG
	{
		struct folio_batch fbatch;
		pgoff_t index = 0;
		pgoff_t end = segbmap->fragments_count;
		int i;

		folio_batch_init(&fbatch);

		err = ssdfs_folio_array_lookup_range(&segbmap->folios,
						     &index, end,
						     SSDFS_DIRTY_FOLIO_TAG,
						     segbmap->fragments_count,
						     &fbatch);
		if (err == -ENOENT) {
			/*
			 * Expected state.
			 * We should not have dirty fragments.
			 */
			err = 0;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find dirty folios: "
				  "start %lu, end %lu, err %d\n",
				  index, end, err);
			goto finish_segbmap_flush;
		}

		for (i = 0; i < folio_batch_count(&fbatch); i++) {
			struct folio *folio = fbatch.folios[i];

			if (!folio)
				continue;

			SSDFS_ERR("fragment %lu is dirty\n",
				  folio->index);

			ssdfs_folio_put(folio);
		}

		if (folio_batch_count(&fbatch) > 0) {
			err = -ERANGE;
			SSDFS_WARN("segment bitmap is dirty after flush\n");
			folio_batch_reinit(&fbatch);
			BUG();
		}
	}
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_segbmap_create_checkpoint(segbmap);
	if (unlikely(err)) {
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fail to create segbmap's checkpoint: "
				"err %d\n",
				err);
	}

finish_segbmap_flush:
	up_read(&segbmap->search_lock);
	up_read(&segbmap->resize_lock);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

int ssdfs_segbmap_resize(struct ssdfs_segment_bmap *segbmap,
			 u64 new_items_count)
{
#ifdef CONFIG_SSDFS_DEBUG
	/* TODO: implement */
	SSDFS_DBG("TODO: implement %s\n", __func__);
#endif /* CONFIG_SSDFS_DEBUG */

	return -ENOSYS;
}

/*
 * ssdfs_segbmap_get_state() - get segment state
 * @segbmap: pointer on segment bitmap object
 * @seg: segment number
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to get state of @seg.
 *
 * RETURN:
 * [success] - segment state
 * [failure] - error code:
 *
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EFAULT     - segbmap has inconsistent state.
 * %-ERANGE     - internal error.
 */
int ssdfs_segbmap_get_state(struct ssdfs_segment_bmap *segbmap,
			    u64 seg, struct completion **end)
{
	u32 items_per_byte = SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS);
	u32 hdr_size = sizeof(struct ssdfs_segbmap_fragment_header);
	u64 items_count;
	u16 fragments_count;
	u16 fragment_size;
	pgoff_t fragment_index;
	struct ssdfs_segbmap_fragment_desc *fragment_desc;
	struct folio *folio;
	u64 folio_item;
	u32 byte_offset;
	void *kaddr;
	u8 *byte_ptr;
	u32 byte_item;
	int state = SSDFS_SEG_STATE_MAX;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);

	SSDFS_DBG("segbmap %p, seg %llu\n",
		  segbmap, seg);
#endif /* CONFIG_SSDFS_DEBUG */

	*end = NULL;

	down_read(&segbmap->resize_lock);

	items_count = segbmap->items_count;
	fragments_count = segbmap->fragments_count;
	fragment_size = segbmap->fragment_size;

	if (segbmap->flags & SSDFS_SEGBMAP_ERROR) {
		err = -EFAULT;
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"segbmap has corrupted state\n");
		goto finish_segment_check;
	}

	if (seg >= items_count) {
		err = -ERANGE;
		SSDFS_ERR("seg %llu >= items_count %llu\n",
			  seg, items_count);
		goto finish_segment_check;
	}

	fragment_index = ssdfs_segbmap_seg_2_fragment_index(seg);
	if (fragment_index >= fragments_count) {
		err = -EFAULT;
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fragment_index %lu >= fragments_count %u\n",
				fragment_index, fragments_count);
		goto finish_segment_check;
	}

	down_read(&segbmap->search_lock);

	err = ssdfs_segbmap_check_fragment_validity(segbmap, fragment_index);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment %lu is not initialized yet\n",
			  fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_get_state;
	} else if (unlikely(err)) {
		SSDFS_ERR("fragment %lu init has failed\n",
			  fragment_index);
		goto finish_get_state;
	}

	fragment_desc = __ssdfs_segbmap_get_fragment_desc(segbmap,
							fragment_index);
	if (!fragment_desc) {
		SSDFS_ERR("fail to get fragment descriptor: "
			  "fragment_index %lu\n", fragment_index);
		goto finish_get_state;
	}

	*end = &fragment_desc->init_end;

	folio = ssdfs_folio_array_get_folio_locked(&segbmap->folios,
						   fragment_index);
	if (IS_ERR(folio)) {
		err = PTR_ERR(folio);
		SSDFS_ERR("fail to get fragment %lu folio: err %ld\n",
			  fragment_index, PTR_ERR(folio));
		goto finish_get_state;
	} else if (!folio) {
		err = -ERANGE;
		SSDFS_ERR("fail to get fragment %lu folio\n",
			  fragment_index);
		goto finish_get_state;
	}

	folio_item = ssdfs_segbmap_define_first_fragment_item(fragment_index,
							      fragment_size);
	if (seg < folio_item) {
		err = -ERANGE;
		SSDFS_ERR("seg %llu < folio_item %llu\n",
			  seg, folio_item);
		goto free_folio;
	}

	folio_item = seg - folio_item;

	if (folio_item >= ssdfs_segbmap_items_per_fragment(fragment_size)) {
		err = -ERANGE;
		SSDFS_ERR("invalid folio_item %llu\n",
			  folio_item);
		goto free_folio;
	}

	byte_offset = ssdfs_segbmap_get_item_byte_offset(folio_item);

	if (byte_offset >= PAGE_SIZE) {
		err = -ERANGE;
		SSDFS_ERR("invalid byte_offset %u\n",
			  byte_offset);
		goto free_folio;
	}

	byte_item = folio_item - ((byte_offset - hdr_size) * items_per_byte);

	kaddr = kmap_local_folio(folio, 0);
	byte_ptr = (u8 *)kaddr + byte_offset;
	state = ssdfs_segbmap_get_state_from_byte(byte_ptr, byte_item);
	kunmap_local(kaddr);

free_folio:
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

finish_get_state:
	up_read(&segbmap->search_lock);

	if (err == -EAGAIN) {
		err = ssdfs_segbmap_start_fragment_init(segbmap, fragment_index,
							end);
	}

finish_segment_check:
	up_read(&segbmap->resize_lock);

	if (unlikely(err))
		return err;

	return state;
}

/*
 * ssdfs_segbmap_check_state() - check segment state
 * @segbmap: pointer on segment bitmap object
 * @seg: segment number
 * @state: checking state
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method checks that @seg has @state.
 *
 * RETURN:
 * [success] - segment has (1) or hasn't (0) requested @state
 * [failure] - error code:
 *
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EFAULT     - segbmap has inconsistent state.
 * %-ERANGE     - internal error.
 */
int ssdfs_segbmap_check_state(struct ssdfs_segment_bmap *segbmap,
				u64 seg, int state,
				struct completion **end)
{
	int res;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(state < SSDFS_SEG_CLEAN ||
		state >= SSDFS_SEG_STATE_MAX);

	SSDFS_DBG("segbmap %p, seg %llu, state %#x\n",
		  segbmap, seg, state);
#endif /* CONFIG_SSDFS_DEBUG */

	res = ssdfs_segbmap_get_state(segbmap, seg, end);
	if (res == -EAGAIN) {
		SSDFS_DBG("fragment is not initialized yet\n");
		return res;
	} else if (unlikely(res < 0)) {
		SSDFS_WARN("fail to get segment %llu state: err %d\n",
			   seg, res);
		return res;
	} else if (res != state) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("res %#x != state %#x\n",
			  res, state);
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;
	}

	return 1;
}

/*
 * ssdfs_segbmap_set_state_in_byte() - set state of item in byte
 * @byte_ptr: pointer on byte
 * @byte_item: index of item in byte
 * @old_state: pointer on old state value [in|out]
 * @new_state: new state value
 */
static inline
int ssdfs_segbmap_set_state_in_byte(u8 *byte_ptr, u32 byte_item,
				    int *old_state, int new_state)
{
	u8 value;
	int shift = byte_item * SSDFS_SEG_STATE_BITS;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("byte_ptr %p, byte_item %u, "
		  "old_state %p, new_state %#x\n",
		  byte_ptr, byte_item,
		  old_state, new_state);

	BUG_ON(!byte_ptr || !old_state);
	BUG_ON(byte_item >= SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS));
#endif /* CONFIG_SSDFS_DEBUG */

	*old_state = (int)((*byte_ptr >> shift) & SSDFS_SEG_STATE_MASK);

	if (*old_state < SSDFS_SEG_CLEAN ||
	    *old_state >= SSDFS_SEG_STATE_MAX) {
		SSDFS_ERR("invalid old_state %#x\n",
			  *old_state);
		return -ERANGE;
	}

	if (*old_state == new_state) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("old_state %#x == new_state %#x\n",
			  *old_state, new_state);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EEXIST;
	}

	value = new_state & SSDFS_SEG_STATE_MASK;
	value <<= shift;

	*byte_ptr &= ~(SSDFS_SEG_STATE_MASK << shift);
	*byte_ptr |= value;

	return 0;
}

/*
 * ssdfs_segbmap_correct_fragment_header() - correct fragment's header
 * @segbmap: pointer on segment bitmap object
 * @fragment_index: fragment index
 * @old_state: old state value
 * @new_state: new state value
 * @kaddr: pointer on fragment's buffer
 */
static
void ssdfs_segbmap_correct_fragment_header(struct ssdfs_segment_bmap *segbmap,
					   pgoff_t fragment_index,
					   int old_state, int new_state,
					   void *kaddr)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segbmap_fragment_desc *fragment;
	struct ssdfs_segbmap_fragment_header *hdr;
	unsigned long *fbmap;
	u16 fragment_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !kaddr);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, fragment_index %lu, "
		  "old_state %#x, new_state %#x, kaddr %p\n",
		  segbmap, fragment_index,
		  old_state, new_state, kaddr);
#endif /* CONFIG_SSDFS_DEBUG */

	if (old_state == new_state) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("old_state %#x == new_state %#x\n",
			  old_state, new_state);
#endif /* CONFIG_SSDFS_DEBUG */
		return;
	}

	fsi = segbmap->fsi;
	switch (atomic_read(&fsi->global_fs_state)) {
	case SSDFS_UNKNOWN_GLOBAL_FS_STATE:
	case SSDFS_REGULAR_FS_OPERATIONS:
	case SSDFS_METADATA_GOING_FLUSHING:
	case SSDFS_METADATA_UNDER_FLUSH:
	case SSDFS_FS_FROZEN:
	case SSDFS_UNMOUNT_METADATA_GOING_FLUSHING:
	case SSDFS_UNMOUNT_METADATA_UNDER_FLUSH:
		/* continue logic */
		break;

	default:
		/*
		 * Unexpected state.
		 */
		SSDFS_WARN("unexpected global FS state: "
			   "state %#x\n",
			   atomic_read(&fsi->global_fs_state));
#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		break;
	}

	fragment = __ssdfs_segbmap_get_fragment_desc(segbmap, fragment_index);
	if (!fragment) {
		SSDFS_WARN("fail to get fragment descriptor: "
			   "fragment_index %lu\n", fragment_index);
#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		return;
	}

	hdr = SSDFS_SBMP_FRAG_HDR(kaddr);
	fragment_bytes = le16_to_cpu(hdr->fragment_bytes);

	fragment->state = SSDFS_SEGBMAP_FRAG_DIRTY;

	switch (old_state) {
	case SSDFS_SEG_CLEAN:
		switch (new_state) {
		case SSDFS_SEG_DATA_USING:
		case SSDFS_SEG_DATA_USING_INVALIDATED:
		case SSDFS_SEG_LEAF_NODE_USING:
		case SSDFS_SEG_HYBRID_NODE_USING:
		case SSDFS_SEG_INDEX_NODE_USING:
		case SSDFS_SEG_USED:
		case SSDFS_SEG_PRE_DIRTY:
		case SSDFS_SEG_DIRTY:
		case SSDFS_SEG_RESERVED:
		case SSDFS_SEG_BAD:
			/* expected state */
			break;

		default:
			SSDFS_WARN("unexpected change: "
				   "old_state %#x, new_state %#x\n",
				   old_state, new_state);
			break;
		}
		break;

	case SSDFS_SEG_DATA_USING:
	case SSDFS_SEG_LEAF_NODE_USING:
	case SSDFS_SEG_HYBRID_NODE_USING:
	case SSDFS_SEG_INDEX_NODE_USING:
		switch (new_state) {
		case SSDFS_SEG_CLEAN:
		case SSDFS_SEG_DATA_USING_INVALIDATED:
		case SSDFS_SEG_USED:
		case SSDFS_SEG_PRE_DIRTY:
		case SSDFS_SEG_DIRTY:
			/* expected state */
			break;

		default:
			SSDFS_WARN("unexpected change: "
				   "old_state %#x, new_state %#x\n",
				   old_state, new_state);
			break;
		}
		break;

	case SSDFS_SEG_DATA_USING_INVALIDATED:
		switch (new_state) {
		case SSDFS_SEG_CLEAN:
		case SSDFS_SEG_DATA_USING:
		case SSDFS_SEG_USED:
		case SSDFS_SEG_PRE_DIRTY:
		case SSDFS_SEG_DIRTY:
		case SSDFS_SEG_RESERVED:
			/* expected state */
			break;

		default:
			SSDFS_WARN("unexpected change: "
				   "old_state %#x, new_state %#x\n",
				   old_state, new_state);
			break;
		}
		break;

	case SSDFS_SEG_USED:
		switch (new_state) {
		case SSDFS_SEG_CLEAN:
		case SSDFS_SEG_DATA_USING:
		case SSDFS_SEG_DATA_USING_INVALIDATED:
		case SSDFS_SEG_LEAF_NODE_USING:
		case SSDFS_SEG_HYBRID_NODE_USING:
		case SSDFS_SEG_INDEX_NODE_USING:
		case SSDFS_SEG_PRE_DIRTY:
		case SSDFS_SEG_DIRTY:
			/* expected state */
			break;

		default:
			SSDFS_WARN("unexpected change: "
				   "old_state %#x, new_state %#x\n",
				   old_state, new_state);
			break;
		}
		break;

	case SSDFS_SEG_PRE_DIRTY:
		switch (new_state) {
		case SSDFS_SEG_CLEAN:
		case SSDFS_SEG_DATA_USING:
		case SSDFS_SEG_DATA_USING_INVALIDATED:
		case SSDFS_SEG_LEAF_NODE_USING:
		case SSDFS_SEG_HYBRID_NODE_USING:
		case SSDFS_SEG_INDEX_NODE_USING:
		case SSDFS_SEG_USED:
		case SSDFS_SEG_DIRTY:
			/* expected state */
			break;

		default:
			SSDFS_WARN("unexpected change: "
				   "old_state %#x, new_state %#x\n",
				   old_state, new_state);
			break;
		}
		break;

	case SSDFS_SEG_RESERVED:
		switch (new_state) {
		case SSDFS_SEG_DATA_USING:
		case SSDFS_SEG_LEAF_NODE_USING:
		case SSDFS_SEG_HYBRID_NODE_USING:
		case SSDFS_SEG_INDEX_NODE_USING:
		case SSDFS_SEG_DIRTY:
			/* expected state */
			break;

		default:
			SSDFS_WARN("unexpected change: "
				   "old_state %#x, new_state %#x\n",
				   old_state, new_state);
			break;
		}
		break;

	case SSDFS_SEG_DIRTY:
		switch (new_state) {
		case SSDFS_SEG_CLEAN:
		case SSDFS_SEG_DATA_USING:
		case SSDFS_SEG_DATA_USING_INVALIDATED:
		case SSDFS_SEG_LEAF_NODE_USING:
		case SSDFS_SEG_HYBRID_NODE_USING:
		case SSDFS_SEG_INDEX_NODE_USING:
		case SSDFS_SEG_USED:
		case SSDFS_SEG_PRE_DIRTY:
		case SSDFS_SEG_RESERVED:
			/* expected state */
			break;

		default:
			SSDFS_WARN("unexpected change: "
				   "old_state %#x, new_state %#x\n",
				   old_state, new_state);
			break;
		}
		break;

	case SSDFS_SEG_BAD:
		switch (new_state) {
		case SSDFS_SEG_CLEAN:
		case SSDFS_SEG_BAD:
			/* expected state */
			break;

		default:
			SSDFS_WARN("unexpected change: "
				   "old_state %#x, new_state %#x\n",
				   old_state, new_state);
			break;
		}
		break;


	default:
		SSDFS_WARN("unexpected state: "
			   "old_state %#x\n",
			   old_state);
		break;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("BEFORE: total_segs %u, "
		  "clean_or_using_segs %u, "
		  "used_or_dirty_segs %u, "
		  "bad_segs %u\n",
		  fragment->total_segs,
		  fragment->clean_or_using_segs,
		  fragment->used_or_dirty_segs,
		  fragment->bad_segs);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (old_state) {
	case SSDFS_SEG_CLEAN:
	case SSDFS_SEG_DATA_USING:
	case SSDFS_SEG_DATA_USING_INVALIDATED:
	case SSDFS_SEG_LEAF_NODE_USING:
	case SSDFS_SEG_HYBRID_NODE_USING:
	case SSDFS_SEG_INDEX_NODE_USING:
	case SSDFS_SEG_RESERVED:
		fbmap = segbmap->fbmap[SSDFS_SEGBMAP_CLEAN_USING_FBMAP];
		BUG_ON(fragment->clean_or_using_segs == 0);
		fragment->clean_or_using_segs--;
		if (fragment->clean_or_using_segs == 0)
			bitmap_clear(fbmap, fragment_index, 1);
		break;

	case SSDFS_SEG_USED:
	case SSDFS_SEG_PRE_DIRTY:
	case SSDFS_SEG_DIRTY:
		fbmap = segbmap->fbmap[SSDFS_SEGBMAP_USED_DIRTY_FBMAP];
		BUG_ON(fragment->used_or_dirty_segs == 0);
		fragment->used_or_dirty_segs--;
		if (fragment->used_or_dirty_segs == 0)
			bitmap_clear(fbmap, fragment_index, 1);
		break;

	case SSDFS_SEG_BAD:
		fbmap = segbmap->fbmap[SSDFS_SEGBMAP_BAD_FBMAP];
		BUG_ON(fragment->bad_segs == 0);
		fragment->bad_segs--;
		if (fragment->bad_segs == 0)
			bitmap_clear(fbmap, fragment_index, 1);
		break;

	default:
		BUG();
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("OLD_STATE: total_segs %u, "
		  "clean_or_using_segs %u, "
		  "used_or_dirty_segs %u, "
		  "bad_segs %u\n",
		  fragment->total_segs,
		  fragment->clean_or_using_segs,
		  fragment->used_or_dirty_segs,
		  fragment->bad_segs);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (new_state) {
	case SSDFS_SEG_CLEAN:
	case SSDFS_SEG_DATA_USING:
	case SSDFS_SEG_DATA_USING_INVALIDATED:
	case SSDFS_SEG_LEAF_NODE_USING:
	case SSDFS_SEG_HYBRID_NODE_USING:
	case SSDFS_SEG_INDEX_NODE_USING:
	case SSDFS_SEG_RESERVED:
		fbmap = segbmap->fbmap[SSDFS_SEGBMAP_CLEAN_USING_FBMAP];
		if (fragment->clean_or_using_segs == 0)
			bitmap_set(fbmap, fragment_index, 1);
		BUG_ON((fragment->clean_or_using_segs + 1) == U16_MAX);
		fragment->clean_or_using_segs++;
		break;

	case SSDFS_SEG_USED:
	case SSDFS_SEG_PRE_DIRTY:
	case SSDFS_SEG_DIRTY:
		fbmap = segbmap->fbmap[SSDFS_SEGBMAP_USED_DIRTY_FBMAP];
		if (fragment->used_or_dirty_segs == 0)
			bitmap_set(fbmap, fragment_index, 1);
		BUG_ON((fragment->used_or_dirty_segs + 1) == U16_MAX);
		fragment->used_or_dirty_segs++;
		break;

	case SSDFS_SEG_BAD:
		fbmap = segbmap->fbmap[SSDFS_SEGBMAP_BAD_FBMAP];
		if (fragment->bad_segs == 0)
			bitmap_set(fbmap, fragment_index, 1);
		BUG_ON((fragment->bad_segs + 1) == U16_MAX);
		fragment->bad_segs++;
		break;

	default:
		BUG();
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("NEW_STATE: total_segs %u, "
		  "clean_or_using_segs %u, "
		  "used_or_dirty_segs %u, "
		  "bad_segs %u\n",
		  fragment->total_segs,
		  fragment->clean_or_using_segs,
		  fragment->used_or_dirty_segs,
		  fragment->bad_segs);
#endif /* CONFIG_SSDFS_DEBUG */

	hdr->clean_or_using_segs = cpu_to_le16(fragment->clean_or_using_segs);
	hdr->used_or_dirty_segs = cpu_to_le16(fragment->used_or_dirty_segs);
	hdr->bad_segs = cpu_to_le16(fragment->bad_segs);

	hdr->checksum = 0;
	hdr->checksum = ssdfs_crc32_le(kaddr, fragment_bytes);

	fbmap = segbmap->fbmap[SSDFS_SEGBMAP_MODIFICATION_FBMAP];
	bitmap_set(fbmap, fragment_index, 1);
}

/*
 * __ssdfs_segbmap_change_state() - change segment state
 * @segbmap: pointer on segment bitmap object
 * @seg: segment number
 * @new_state: new state
 * @fragment_index: index of fragment
 * @fragment_size: size of fragment in bytes
 *
 * This method tries to change state of @seg.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EFAULT     - segbmap has inconsistent state.
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_segbmap_change_state(struct ssdfs_segment_bmap *segbmap,
				 u64 seg, int new_state,
				 pgoff_t fragment_index,
				 u16 fragment_size)
{
	struct ssdfs_segbmap_fragment_desc *fragment;
	u32 items_per_byte = SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS);
	struct folio *folio;
	u64 folio_item;
	u32 byte_offset;
	u32 byte_item;
	void *kaddr;
	u8 *byte_ptr;
	int old_state;
	int fs_state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, seg %llu, new_state %#x, "
		  "fragment_index %lu, fragment_size %u\n",
		  segbmap, seg, new_state,
		  fragment_index, fragment_size);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_segbmap_check_fragment_validity(segbmap, fragment_index);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment %lu is not initialized yet\n",
			  fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_set_state;
	} else if (unlikely(err)) {
		SSDFS_ERR("fragment %lu init has failed\n",
			  fragment_index);
		goto finish_set_state;
	}

	folio = ssdfs_folio_array_get_folio_locked(&segbmap->folios,
						   fragment_index);
	if (IS_ERR(folio)) {
		err = PTR_ERR(folio);
		SSDFS_ERR("fail to get fragment %lu folio: err %ld\n",
			  fragment_index, PTR_ERR(folio));
		goto finish_set_state;
	} else if (!folio) {
		err = -ERANGE;
		SSDFS_ERR("fail to get fragment %lu folio\n",
			  fragment_index);
		goto finish_set_state;
	}

	folio_item = ssdfs_segbmap_define_first_fragment_item(fragment_index,
							      fragment_size);
	if (seg < folio_item) {
		err = -ERANGE;
		SSDFS_ERR("seg %llu < folio_item %llu\n",
			  seg, folio_item);
		goto free_folio;
	}

	folio_item = seg - folio_item;

	if (folio_item >= ssdfs_segbmap_items_per_fragment(fragment_size)) {
		err = -ERANGE;
		SSDFS_ERR("invalid folio_item %llu\n",
			  folio_item);
		goto free_folio;
	}

	byte_offset = ssdfs_segbmap_get_item_byte_offset(folio_item);

	if (byte_offset >= PAGE_SIZE) {
		err = -ERANGE;
		SSDFS_ERR("invalid byte_offset %u\n",
			  byte_offset);
		goto free_folio;
	}

	div_u64_rem(folio_item, items_per_byte, &byte_item);

	kaddr = kmap_local_folio(folio, 0);
	byte_ptr = (u8 *)kaddr + byte_offset;
	err = ssdfs_segbmap_set_state_in_byte(byte_ptr, byte_item,
					      &old_state, new_state);
	if (!err) {
		ssdfs_segbmap_correct_fragment_header(segbmap, fragment_index,
							old_state, new_state,
							kaddr);
	}
	kunmap_local(kaddr);

	if (err == -EEXIST) {
		err = 0;
		folio_mark_uptodate(folio);
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("old_state %#x == new_state %#x\n",
			  old_state, new_state);
#endif /* CONFIG_SSDFS_DEBUG */
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to set state: "
			  "seg %llu, new_state %#x, err %d\n",
			  seg, new_state, err);
		goto free_folio;
	} else {
		folio_mark_uptodate(folio);
		if (!folio_test_dirty(folio)) {
			ssdfs_folio_array_set_folio_dirty(&segbmap->folios,
							  fragment_index);

			fragment = __ssdfs_segbmap_get_fragment_desc(segbmap,
							       fragment_index);
			if (!fragment) {
				SSDFS_ERR("fail to get fragment descriptor: "
					  "fragment_index %lu\n", fragment_index);
				err = -ERANGE;
				goto free_folio;
			}

			if (fragment->state != SSDFS_SEGBMAP_FRAG_DIRTY) {
				SSDFS_WARN("fragment %lu is not dirty!!!\n",
					   fragment_index);
#ifdef CONFIG_SSDFS_DEBUG
				BUG();
#else
				err = -ERANGE;
				goto free_folio;
#endif /* CONFIG_SSDFS_DEBUG */
			}

			fs_state = atomic_read(&segbmap->fsi->global_fs_state);
			switch (fs_state) {
			case SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH:
			case SSDFS_UNMOUNT_COMMIT_SUPERBLOCK:
			case SSDFS_UNMOUNT_DESTROY_METADATA:
				SSDFS_WARN("unexpected global FS state %#x\n",
					   fs_state);
#ifdef CONFIG_SSDFS_DEBUG
				BUG();
#else
				err = -ERANGE;
				goto free_folio;
#endif /* CONFIG_SSDFS_DEBUG */
				break;

			default:
				/* continue logic */
				break;
			}
		}
	}

free_folio:
	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

finish_set_state:
	return err;
}

/*
 * ssdfs_segbmap_change_state() - change segment state
 * @segbmap: pointer on segment bitmap object
 * @seg: segment number
 * @new_state: new state
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to change state of @seg.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EFAULT     - segbmap has inconsistent state.
 * %-ERANGE     - internal error.
 */
int ssdfs_segbmap_change_state(struct ssdfs_segment_bmap *segbmap,
				u64 seg, int new_state,
				struct completion **end)
{
	struct ssdfs_segbmap_fragment_desc *fragment;
	u64 items_count;
	u16 fragments_count;
	u16 fragment_size;
	pgoff_t fragment_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("segbmap %p, seg %llu, new_state %#x\n",
		  segbmap, seg, new_state);
#else
	SSDFS_DBG("segbmap %p, seg %llu, new_state %#x\n",
		  segbmap, seg, new_state);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	*end = NULL;

	down_read(&segbmap->resize_lock);

	items_count = segbmap->items_count;
	fragments_count = segbmap->fragments_count;
	fragment_size = segbmap->fragment_size;

	if (segbmap->flags & SSDFS_SEGBMAP_ERROR) {
		err = -EFAULT;
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"segbmap has corrupted state\n");
		goto finish_segment_check;
	}

	if (seg >= items_count) {
		err = -ERANGE;
		SSDFS_ERR("seg %llu >= items_count %llu\n",
			  seg, items_count);
		goto finish_segment_check;
	}

	fragment_index = ssdfs_segbmap_seg_2_fragment_index(seg);
	if (fragment_index >= fragments_count) {
		err = -EFAULT;
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fragment_index %lu >= fragments_count %u\n",
				fragment_index, fragments_count);
		goto finish_segment_check;
	}

	down_write(&segbmap->search_lock);
	fragment = __ssdfs_segbmap_get_fragment_desc(segbmap, fragment_index);
	if (!fragment) {
		err = -ERANGE;
		SSDFS_ERR("fail to get fragment descriptor: "
			  "fragment_index %lu\n", fragment_index);
	} else {
		*end = &fragment->init_end;
		err = __ssdfs_segbmap_change_state(segbmap, seg, new_state,
						   fragment_index, fragment_size);
	}
	up_write(&segbmap->search_lock);

finish_segment_check:
	up_read(&segbmap->resize_lock);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

/*
 * ssdfs_segbmap_choose_fbmap() - choose fragment bitmap
 * @segbmap: pointer on segment bitmap object
 * @state: requested state
 * @mask: requested mask
 *
 * RETURN:
 * [success] - pointer on fragment bitmap
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EOPNOTSUPP - operation is not supported.
 */
static
unsigned long *ssdfs_segbmap_choose_fbmap(struct ssdfs_segment_bmap *segbmap,
					  int state, int mask)
{
	unsigned long *fbmap;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	if (state < SSDFS_SEG_CLEAN || state >= SSDFS_SEG_STATE_MAX) {
		SSDFS_ERR("unknown segment state %#x\n", state);
		return ERR_PTR(-EINVAL);
	}

	if ((mask & SSDFS_SEG_CLEAN_USING_MASK) != mask &&
	    (mask & SSDFS_SEG_USED_DIRTY_MASK) != mask &&
	    (mask & SSDFS_SEG_BAD_STATE_MASK) != mask) {
		SSDFS_ERR("unsupported set of flags %#x\n",
			  mask);
		return ERR_PTR(-EOPNOTSUPP);
	}

	SSDFS_DBG("segbmap %p, state %#x, mask %#x\n",
		  segbmap, state, mask);
#endif /* CONFIG_SSDFS_DEBUG */

	if (mask & SSDFS_SEG_CLEAN_USING_MASK) {
		fbmap = segbmap->fbmap[SSDFS_SEGBMAP_CLEAN_USING_FBMAP];

		switch (state) {
		case SSDFS_SEG_CLEAN:
		case SSDFS_SEG_DATA_USING:
		case SSDFS_SEG_DATA_USING_INVALIDATED:
		case SSDFS_SEG_LEAF_NODE_USING:
		case SSDFS_SEG_HYBRID_NODE_USING:
		case SSDFS_SEG_INDEX_NODE_USING:
			return fbmap;

		default:
			return ERR_PTR(-EOPNOTSUPP);
		}
	} else if (mask & SSDFS_SEG_USED_DIRTY_MASK) {
		fbmap = segbmap->fbmap[SSDFS_SEGBMAP_USED_DIRTY_FBMAP];

		switch (state) {
		case SSDFS_SEG_USED:
		case SSDFS_SEG_PRE_DIRTY:
		case SSDFS_SEG_DIRTY:
			return fbmap;

		default:
			return ERR_PTR(-EOPNOTSUPP);
		}
	} else if (mask & SSDFS_SEG_BAD_STATE_MASK) {
		fbmap = segbmap->fbmap[SSDFS_SEGBMAP_BAD_FBMAP];

		switch (state) {
		case SSDFS_SEG_BAD:
			return fbmap;

		default:
			return ERR_PTR(-EOPNOTSUPP);
		}
	}

	return ERR_PTR(-EOPNOTSUPP);
}

/*
 * ssdfs_segbmap_find_fragment() - find fragment
 * @segbmap: pointer on segment bitmap object
 * @fbmap: bitmap of fragments
 * @start_fragment: start fragment for search
 * @max_fragment: upper bound for fragment search
 * @found_fragment: found fragment index [out]
 *
 * This method tries to find fragment in bitmap of
 * fragments.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EFAULT     - segbmap has inconsistent state.
 * %-ENODATA    - bitmap hasn't any valid fragment.
 */
static
int ssdfs_segbmap_find_fragment(struct ssdfs_segment_bmap *segbmap,
				unsigned long *fbmap,
				u16 start_fragment, u16 max_fragment,
				int *found_fragment)
{
	unsigned long *addr;
	u16 long_offset;
	u16 first_fragment;
	u16 checking_fragment;
	u16 size, requested_size, checked_size;
	unsigned long found;
	u16 i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !fbmap || !found_fragment);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("fbmap %p, start_fragment %u, max_fragment %u\n",
		  fbmap, start_fragment, max_fragment);
#endif /* CONFIG_SSDFS_DEBUG */

	*found_fragment = U16_MAX;

	if (start_fragment >= max_fragment) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start_fragment %u >= max_fragment %u\n",
			  start_fragment, max_fragment);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	long_offset = (start_fragment + BITS_PER_LONG - 1) / BITS_PER_LONG;
	first_fragment = long_offset * BITS_PER_LONG;

	checking_fragment = min_t(u16, start_fragment, first_fragment);
	checked_size = max_fragment - checking_fragment;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_fragment %u, max_fragment %u, "
		  "long_offset %u, first_fragment %u, "
		  "checking_fragment %u, checked_size %u\n",
		  start_fragment, max_fragment,
		  long_offset, first_fragment,
		  checking_fragment, checked_size);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < checked_size; i++) {
		struct ssdfs_segbmap_fragment_desc *desc;
		u16 index = checking_fragment + i;

		desc = ssdfs_segbmap_get_fragment_desc(segbmap, index);
		if (unlikely(IS_ERR_OR_NULL(desc))) {
			err = -ERANGE;
			SSDFS_ERR("fail to get fragment descriptor: "
				  "fragment_index %u\n", index);
			goto check_presence_valid_fragments;
		}

		switch (desc->state) {
		case SSDFS_SEGBMAP_FRAG_INITIALIZED:
		case SSDFS_SEGBMAP_FRAG_DIRTY:
			/*
			 * We can use this fragment.
			 * Simply go ahead.
			 */
			break;

		case SSDFS_SEGBMAP_FRAG_CREATED:
		case SSDFS_SEGBMAP_FRAG_UNDER_INIT:
		case SSDFS_SEGBMAP_FRAG_TOWRITE:
			err = -EAGAIN;
			checked_size = index - checking_fragment;
			goto check_presence_valid_fragments;

		case SSDFS_SEGBMAP_FRAG_INIT_FAILED:
			err = -EFAULT;
			*found_fragment = index;
			SSDFS_ERR("fragment %u is corrupted\n",
				  index);
			checked_size = 0;
			goto check_presence_valid_fragments;

		default:
			err = -ERANGE;
			SSDFS_ERR("invalid fragment's state %#x\n",
				  desc->state);
			goto check_presence_valid_fragments;
		}
	}

check_presence_valid_fragments:
	if (err == -ERANGE || err == -EFAULT) {
		/* Simply return the error */
		return err;
	} else if (err == -EAGAIN) {
		if (checked_size == 0) {
			/*
			 * The caller needs to know the fragment
			 * under initialization. Otherwise, it waits
			 * the end of initialization of another fragment
			 * and the init of this one is never requested.
			 */
			*found_fragment = checking_fragment;
			SSDFS_DBG("no valid fragments yet: "
				  "fragment %u is under initialization\n",
				  checking_fragment);
			return err;
		} else
			err = 0;
	}

	if (start_fragment < first_fragment) {
		unsigned long value = *(fbmap + (long_offset - 1));

		size = start_fragment - ((long_offset - 1) * BITS_PER_LONG);
		size = min_t(u16, size, checked_size);
		bitmap_clear(&value, 0, size);

		if (value != 0) {
			found = __ffs(value);
			*found_fragment = start_fragment + (u16)(found - size);
			return 0;
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to find fragment: "
				  "value %#lx\n",
				  value);
#endif /* CONFIG_SSDFS_DEBUG */
			return -ENODATA;
		}
	} else {
		/* first_fragment <= start_fragment */
		addr = fbmap + long_offset;
		requested_size = max_fragment - first_fragment;
		size = min_t(u16, requested_size, checked_size);

		if (size == 0) {
			*found_fragment = first_fragment;
			SSDFS_DBG("no valid fragments yet: "
				  "fragment %u is under initialization\n",
				  first_fragment);
			return -EAGAIN;
		}

		found = find_first_bit(addr, size);

		/*
		 * If the bit is not found, then found == size.
		 * And found + first_fragment is the index of the first
		 * fragment under initialization (if size < requested_size).
		 */
		*found_fragment = first_fragment + found;
		BUG_ON(*found_fragment >= U16_MAX);

		if (found >= size) {
			if (size < requested_size) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("Wait init of fragment %d\n",
					  *found_fragment);
#endif /* CONFIG_SSDFS_DEBUG */
				return -EAGAIN;
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("unable to find fragment: "
					  "found %lu, size %u\n",
					  found, size);
#endif /* CONFIG_SSDFS_DEBUG */
				return -ENODATA;
			}
		}

		return 0;
	}

	return -ERANGE;
}

/*
 * ssdfs_segbmap_correct_search_start() - correct start item for search
 * @fragment_index: index of fragment
 * @old_start: old start value
 * @max: upper bound for search
 * @fragment_size: size of fragment in bytes
 */
static
u64 ssdfs_segbmap_correct_search_start(u16 fragment_index,
					u64 old_start, u64 max,
					u16 fragment_size)
{
	u64 first_item, corrected_value;

#ifdef CONFIG_SSDFS_DEBUG
	if (old_start >= max) {
		SSDFS_ERR("old_start %llu >= max %llu\n",
			  old_start, max);
		return U64_MAX;
	}

	SSDFS_DBG("fragment_index %u, old_start %llu, max %llu\n",
		  fragment_index, old_start, max);
#endif /* CONFIG_SSDFS_DEBUG */

	first_item = ssdfs_segbmap_define_first_fragment_item(fragment_index,
							      fragment_size);

	if (first_item >= max) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("first_item %llu >= max %llu\n",
			  first_item, max);
#endif /* CONFIG_SSDFS_DEBUG */
		return U64_MAX;
	}

	corrected_value = first_item > old_start ? first_item : old_start;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("corrected_value %llu\n", corrected_value);
#endif /* CONFIG_SSDFS_DEBUG */

	return corrected_value;
}

/*
 * ssdfs_segbmap_define_items_count() - define items count for state/mask
 * @desc: fragment descriptor
 * @state: requested state
 * @mask: requested mask
 */
static inline
u16 ssdfs_segbmap_define_items_count(struct ssdfs_segbmap_fragment_desc *desc,
				     int state, int mask)
{
	int complex_mask;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!desc);
	BUG_ON(!mask);

	SSDFS_DBG("desc %p, state %#x, mask %#x\n",
		  desc, state, mask);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (state) {
	case SSDFS_SEG_CLEAN:
		complex_mask = SSDFS_SEG_CLEAN_STATE_FLAG | mask;
		break;

	case SSDFS_SEG_DATA_USING:
		complex_mask = SSDFS_SEG_DATA_USING_STATE_FLAG | mask;
		break;

	case SSDFS_SEG_DATA_USING_INVALIDATED:
		complex_mask =
			SSDFS_SEG_DATA_USING_INVALIDATED_STATE_FLAG | mask;
		break;

	case SSDFS_SEG_LEAF_NODE_USING:
		complex_mask = SSDFS_SEG_LEAF_NODE_USING_STATE_FLAG | mask;
		break;

	case SSDFS_SEG_HYBRID_NODE_USING:
		complex_mask = SSDFS_SEG_HYBRID_NODE_USING_STATE_FLAG | mask;
		break;

	case SSDFS_SEG_INDEX_NODE_USING:
		complex_mask = SSDFS_SEG_INDEX_NODE_USING_STATE_FLAG | mask;
		break;

	case SSDFS_SEG_USED:
		complex_mask = SSDFS_SEG_USED_STATE_FLAG | mask;
		break;

	case SSDFS_SEG_PRE_DIRTY:
		complex_mask = SSDFS_SEG_PRE_DIRTY_STATE_FLAG | mask;
		break;

	case SSDFS_SEG_DIRTY:
		complex_mask = SSDFS_SEG_DIRTY_STATE_FLAG | mask;
		break;

	case SSDFS_SEG_BAD:
		complex_mask = SSDFS_SEG_BAD_STATE_FLAG | mask;
		break;

	default:
		BUG();
	}

	if ((complex_mask & SSDFS_SEG_CLEAN_USING_MASK) != complex_mask &&
	    (complex_mask & SSDFS_SEG_USED_DIRTY_MASK) != complex_mask &&
	    (complex_mask & SSDFS_SEG_BAD_STATE_MASK) != complex_mask) {
		SSDFS_ERR("unsupported set of flags %#x\n",
			  complex_mask);
		return U16_MAX;
	}

	if (complex_mask & SSDFS_SEG_CLEAN_USING_MASK)
		return desc->clean_or_using_segs;
	else if (complex_mask & SSDFS_SEG_USED_DIRTY_MASK)
		return desc->used_or_dirty_segs;
	else if (complex_mask & SSDFS_SEG_BAD_STATE_MASK)
		return desc->bad_segs;

	return U16_MAX;
}

/*
 * BYTE_CONTAINS_STATE() - check that byte contains requested state
 * @value: pointer on byte
 * @state: requested state
 */
static inline
bool BYTE_CONTAINS_STATE(u8 *value, int state)
{
	switch (state) {
	case SSDFS_SEG_CLEAN:
		return detect_clean_seg[*value];

	case SSDFS_SEG_DATA_USING:
		return detect_data_using_seg[*value];

	case SSDFS_SEG_DATA_USING_INVALIDATED:
		return detect_data_using_invalidated_seg[*value];

	case SSDFS_SEG_LEAF_NODE_USING:
		return detect_lnode_using_seg[*value];

	case SSDFS_SEG_HYBRID_NODE_USING:
		return detect_hnode_using_seg[*value];

	case SSDFS_SEG_INDEX_NODE_USING:
		return detect_idxnode_using_seg[*value];

	case SSDFS_SEG_USED:
		return detect_used_seg[*value];

	case SSDFS_SEG_PRE_DIRTY:
		return detect_pre_dirty_seg[*value];

	case SSDFS_SEG_DIRTY:
		return detect_dirty_seg[*value];

	case SSDFS_SEG_BAD:
		return detect_bad_seg[*value];
	};

	return false;
}

/*
 * BYTE_CONTAINS_MASK() - check that byte contains any state under mask
 * @value: pointer on byte
 * @mask: requested mask
 */
static inline
bool BYTE_CONTAINS_MASK(u8 *value, int mask)
{
	if (mask & SSDFS_SEG_CLEAN_USING_MASK)
		return detect_clean_using_mask[*value];
	else if (mask & SSDFS_SEG_USED_DIRTY_MASK)
		return detect_used_dirty_mask[*value];
	else if (mask & SSDFS_SEG_BAD_STATE_MASK)
		return detect_bad_seg[*value];

	return false;
}

/*
 * FIRST_MASK_IN_BYTE() - determine first item's offset for requested mask
 * @value: pointer on analysed byte
 * @mask: requested mask
 * @start_offset: starting item's offset for analysis beginning
 * @state_bits: bits per state
 * @state_mask: mask of a bitmap's state
 *
 * This function tries to determine an item for @mask in
 * @value starting from @start_off.
 *
 * RETURN:
 * [success] - found item's offset.
 * [failure] - BITS_PER_BYTE.
 */
static inline
u8 FIRST_MASK_IN_BYTE(u8 *value, int mask,
		      u8 start_offset, u8 state_bits,
		      int state_mask)
{
	u8 i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!value);
	BUG_ON(state_bits > BITS_PER_BYTE);
	BUG_ON((state_bits % 2) != 0);
	BUG_ON(start_offset > SSDFS_ITEMS_PER_BYTE(state_bits));

	SSDFS_DBG("value %#x, mask %#x, "
		  "start_offset %u, state_bits %u\n",
		  *value, mask, start_offset, state_bits);
#endif /* CONFIG_SSDFS_DEBUG */

	i = start_offset * state_bits;
	for (; i < BITS_PER_BYTE; i += state_bits) {
		if (IS_STATE_GOOD_FOR_MASK(mask, (*value >> i) & state_mask)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("found bit %u, found item %u\n",
				  i, i / state_bits);
#endif /* CONFIG_SSDFS_DEBUG */
			return i / state_bits;
		}
	}

	return SSDFS_ITEMS_PER_BYTE(state_bits);
}

/*
 * FIND_FIRST_ITEM_IN_FRAGMENT() - find first item in fragment
 * @hdr: pointer on segbmap fragment's header
 * @fragment: pointer on bitmap in fragment
 * @start_item: start segment number for search
 * @max_item: upper bound of segment number for search
 * @state: primary state for search
 * @mask: mask of additonal states that can be retrieved too
 * @found_seg: found segment number [out]
 * @found_for_mask: found segment number for mask [out]
 * @found_state_for_mask: found state for mask [out]
 *
 * This method tries to find first item with requested
 * state in fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENOENT     - found segment number for the mask.
 * %-ENODATA    - fragment doesn't include segment with requested state/mask.
 */
static
int FIND_FIRST_ITEM_IN_FRAGMENT(struct ssdfs_segbmap_fragment_header *hdr,
				u8 *fragment, u64 start_item, u64 max_item,
				int state, int mask,
				u64 *found_seg, u64 *found_for_mask,
				int *found_state_for_mask)
{
	u32 items_per_byte = SSDFS_ITEMS_PER_BYTE(SSDFS_SEG_STATE_BITS);
	u64 fragment_start_item;
	u64 aligned_start, aligned_end;
	u32 byte_index, search_bytes;
	u64 byte_range;
	u8 start_offset;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr || !fragment || !found_seg || !found_for_mask);

	if (start_item >= max_item) {
		SSDFS_ERR("start_item %llu >= max_item %llu\n",
			  start_item, max_item);
		return -EINVAL;
	}

	SSDFS_DBG("hdr %p, fragment %p, "
		  "start_item %llu, max_item %llu, "
		  "state %#x, mask %#x, "
		  "found_seg %p, found_for_mask %p\n",
		  hdr, fragment, start_item, max_item,
		  state, mask, found_seg, found_for_mask);
#endif /* CONFIG_SSDFS_DEBUG */

	*found_seg = U64_MAX;
	*found_for_mask = U64_MAX;
	*found_state_for_mask = SSDFS_SEG_STATE_MAX;

	fragment_start_item = le64_to_cpu(hdr->start_item);

	if (fragment_start_item == U64_MAX) {
		SSDFS_ERR("invalid fragment start item\n");
		return -ERANGE;
	}

	search_bytes = le16_to_cpu(hdr->fragment_bytes) -
			sizeof(struct ssdfs_segbmap_fragment_header);

	if (search_bytes == 0 || search_bytes > PAGE_SIZE) {
		SSDFS_ERR("invalid fragment_bytes %u\n",
			  search_bytes);
		return -ERANGE;
	}

	aligned_start = ALIGNED_START_ITEM(start_item, SSDFS_SEG_STATE_BITS);
	aligned_end = ALIGNED_END_ITEM(max_item, SSDFS_SEG_STATE_BITS);

	byte_range = (aligned_end - fragment_start_item) / items_per_byte;
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(byte_range >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	search_bytes = min_t(u32, search_bytes, (u32)byte_range);

	if (fragment_start_item <= aligned_start) {
		u32 items_range = aligned_start - fragment_start_item;
		byte_index = items_range / items_per_byte;
		start_offset = (u8)(start_item - aligned_start);
	} else {
		byte_index = 0;
		start_offset = 0;
	}

	for (; byte_index < search_bytes; byte_index++) {
		u8 *value = fragment + byte_index;
		u8 found_offset;

		err = FIND_FIRST_ITEM_IN_BYTE(value, state,
					      SSDFS_SEG_STATE_BITS,
					      SSDFS_SEG_STATE_MASK,
					      start_offset,
					      BYTE_CONTAINS_STATE,
					      FIRST_STATE_IN_BYTE,
					      &found_offset);

		if (err != -ENODATA || *found_for_mask != U64_MAX)
			goto ignore_search_for_mask;

		err = FIND_FIRST_ITEM_IN_BYTE(value, mask,
					      SSDFS_SEG_STATE_BITS,
					      SSDFS_SEG_STATE_MASK,
					      start_offset,
					      BYTE_CONTAINS_MASK,
					      FIRST_MASK_IN_BYTE,
					      &found_offset);

		if (!err && found_offset != U64_MAX) {
			err = -ENOENT;

			*found_for_mask = fragment_start_item;
			*found_for_mask += byte_index * items_per_byte;
			*found_for_mask += found_offset;

			if (*found_for_mask >= max_item) {
				*found_for_mask = U64_MAX;
				goto ignore_search_for_mask;
			}

			*found_state_for_mask =
				ssdfs_segbmap_get_state_from_byte(value,
								  found_offset);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("found_for_mask %llu, "
				  "found_state_for_mask %#x\n",
				  *found_for_mask,
				  *found_state_for_mask);
#endif /* CONFIG_SSDFS_DEBUG */

			if (IS_STATE_GOOD_FOR_MASK(mask, *found_state_for_mask))
				break;
			else {
				err = -ENODATA;
				*found_for_mask = U64_MAX;
				*found_state_for_mask = SSDFS_SEG_STATE_MAX;
			}
		}

ignore_search_for_mask:
		if (err == -ENODATA) {
			start_offset = 0;
			continue;
		} else if (err == -ENOENT) {
			/*
			 * Value for mask has been found.
			 * Simply end the search.
			 */
			break;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find items in byte: "
				  "byte_index %u, state %#x, "
				  "err %d\n",
				  byte_index, state, err);
			goto end_search;
		}

		*found_seg = fragment_start_item;
		*found_seg += byte_index * items_per_byte;
		*found_seg += found_offset;

		if (*found_seg >= max_item)
			*found_seg = U64_MAX;

		break;
	}

	if (*found_seg == U64_MAX && *found_for_mask == U64_MAX)
		err = -ENODATA;
	else if (*found_seg == U64_MAX && *found_for_mask != U64_MAX)
		err = -ENOENT;

#ifdef CONFIG_SSDFS_DEBUG
	if (!err || err == -ENOENT) {
		SSDFS_DBG("found_seg %llu, found_for_mask %llu\n",
			  *found_seg, *found_for_mask);
	} else
		SSDFS_DBG("nothing was found: err %d\n", err);
#endif /* CONFIG_SSDFS_DEBUG */

end_search:
	return err;
}

/*
 * ssdfs_segbmap_find_in_fragment() - find segment with state in fragment
 * @segbmap: pointer on segment bitmap object
 * @fragment_index: index of fragment
 * @fragment_size: size of fragment in bytes
 * @start: start segment number for search
 * @max: upper bound of segment number for search
 * @state: primary state for search
 * @mask: mask of additonal states that can be retrieved too
 * @found_seg: found segment number [out]
 * @found_for_mask: found segment number for mask [out]
 * @found_state_for_mask: found state for mask [out]
 *
 * This method tries to find segment number for requested state
 * in fragment.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EFAULT     - fragment has inconsistent state.
 */
static
int ssdfs_segbmap_find_in_fragment(struct ssdfs_segment_bmap *segbmap,
				   u16 fragment_index,
				   u16 fragment_size,
				   u64 start, u64 max,
				   int state, int mask,
				   u64 *found_seg, u64 *found_for_mask,
				   int *found_state_for_mask)
{
	struct ssdfs_segbmap_fragment_desc *fragment;
	size_t hdr_size = sizeof(struct ssdfs_segbmap_fragment_header);
	struct folio *folio;
	u64 first_item;
	u32 items_per_fragment;
	u16 items_count;
	void *kaddr;
	unsigned long *bmap;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !found_seg || !found_for_mask);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	if (start >= max) {
		SSDFS_ERR("start %llu >= max %llu\n",
			  start, max);
		return -EINVAL;
	}

	SSDFS_DBG("segbmap %p, fragment_index %u, "
		  "fragment_size %u, start %llu, max %llu, "
		  "found_seg %p, found_for_mask %p\n",
		  segbmap, fragment_index, fragment_size,
		  start, max,
		  found_seg, found_for_mask);
#endif /* CONFIG_SSDFS_DEBUG */

	*found_seg = U64_MAX;
	*found_for_mask = U64_MAX;

	first_item = ssdfs_segbmap_define_first_fragment_item(fragment_index,
							      fragment_size);
	items_per_fragment = ssdfs_segbmap_items_per_fragment(fragment_size);

	if (first_item >= max) {
		SSDFS_ERR("first_item %llu >= max %llu\n",
			  first_item, max);
		return -ERANGE;
	} else if ((first_item + items_per_fragment) <= start) {
		SSDFS_ERR("first_item %llu, items_per_fragment %u, "
			  "start %llu\n",
			  first_item, items_per_fragment, start);
		return -ERANGE;
	}

	err = ssdfs_segbmap_check_fragment_validity(segbmap, fragment_index);
	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment %u is not initilaized yet\n",
			  fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (err == -EFAULT) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment %u initialization was failed\n",
			  fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fragment %u is corrupted: err %d\n",
			  fragment_index, err);
		return err;
	}

	fragment = __ssdfs_segbmap_get_fragment_desc(segbmap, fragment_index);
	if (!fragment) {
		SSDFS_ERR("fail to get fragment descriptor: "
			  "fragment_index %u\n", fragment_index);
		return -ERANGE;
	}

	items_count = ssdfs_segbmap_define_items_count(fragment, state, mask);
	if (items_count == U16_MAX) {
		SSDFS_ERR("segbmap has inconsistent state\n");
		return -ERANGE;
	} else if (items_count == 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fragment %u hasn't items for search\n",
			  fragment_index);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	items_count = fragment->total_segs;

	if (items_count == 0 || items_count > items_per_fragment) {
		SSDFS_ERR("invalid total_segs %u\n", items_count);
		return -ERANGE;
	}

	folio = ssdfs_folio_array_get_folio_locked(&segbmap->folios,
						   fragment_index);
	if (IS_ERR(folio)) {
		SSDFS_ERR("fragment %u hasn't memory page: err %ld\n",
			  fragment_index, PTR_ERR(folio));
		return PTR_ERR(folio);
	} else if (!folio) {
		SSDFS_ERR("fragment %u hasn't memory page\n",
			  fragment_index);
		return -ERANGE;
	}

	kaddr = kmap_local_folio(folio, 0);
	bmap = (unsigned long *)((u8 *)kaddr + hdr_size);

	err = FIND_FIRST_ITEM_IN_FRAGMENT(SSDFS_SBMP_FRAG_HDR(kaddr),
					  (u8 *)bmap, start, max, state, mask,
					  found_seg, found_for_mask,
					  found_state_for_mask);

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
 * __ssdfs_segbmap_find() - find segment with state
 * @segbmap: pointer on segment bitmap object
 * @start: start segment number for search
 * @max: upper bound of segment number for search
 * @state: primary state for search
 * @mask: mask of additonal states that can be retrieved too
 * @fragment_size: fragment size in bytes
 * @found_fragment: found fragment index [out]
 * @seg: found segment number [out]
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to find segment number for requested state.
 *
 * RETURN:
 * [success] - found segment state
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EOPNOTSUPP - operation is not supported.
 * %-ENOMEM     - fail to allocate memory.
 * %-EFAULT     - segbmap has inconsistent state.
 * %-ERANGE     - internal error.
 * %-ENODATA    - unable to find segment as for state as for mask.
 */
static
int __ssdfs_segbmap_find(struct ssdfs_segment_bmap *segbmap,
			 u64 start, u64 max,
			 int state, int mask,
			 u16 fragment_size,
			 int *found_fragment,
			 u64 *seg,
			 struct completion **end)
{
	struct ssdfs_segbmap_fragment_desc *found_desc;
	unsigned long *fbmap;
	int start_fragment, max_fragment;
	u64 found = U64_MAX, found_for_mask = U64_MAX;
	int found_state_for_mask = SSDFS_SEG_STATE_MAX;
	int err = -ENODATA;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !found_fragment || !seg);
	BUG_ON(!rwsem_is_locked(&segbmap->resize_lock));
	BUG_ON(!rwsem_is_locked(&segbmap->search_lock));

	SSDFS_DBG("segbmap %p, start %llu, max %llu, "
		  "state %#x, mask %#x, fragment_size %u, seg %p\n",
		  segbmap, start, max, state, mask,
		  fragment_size, seg);
#endif /* CONFIG_SSDFS_DEBUG */

	*end = NULL;
	*found_fragment = -1;

	if (start >= max) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start %llu >= max %llu\n",
			  start, max);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	fbmap = ssdfs_segbmap_choose_fbmap(segbmap, state, mask);
	if (IS_ERR_OR_NULL(fbmap)) {
		err = (fbmap == NULL ? -ENOMEM : PTR_ERR(fbmap));
		SSDFS_ERR("unable to choose fragment bitmap: err %d\n",
			  err);
		return err;
	}

	start_fragment = SEG_BMAP_FRAGMENTS(start + 1);
	if (start_fragment > 0)
		start_fragment -= 1;

	max_fragment = SEG_BMAP_FRAGMENTS(max);
	if (start_fragment >= max_fragment)
		max_fragment = start_fragment + 1;

	do {
		u64 found_for_iter = U64_MAX;
		int found_state_for_iter = -1;

		err = ssdfs_segbmap_find_fragment(segbmap,
						  fbmap,
						  start_fragment,
						  max_fragment,
						  found_fragment);
		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to find fragment: "
				  "state %#x, mask %#x, "
				  "start_fragment %d, max_fragment %d\n",
				  state, mask,
				  start_fragment, max_fragment);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_seg_search;
		} else if (err == -EFAULT) {
			ssdfs_fs_error(segbmap->fsi->sb,
					__FILE__, __func__, __LINE__,
					"segbmap inconsistent state: "
					"found_fragment %d\n",
					*found_fragment);
			goto finish_seg_search;
		} else if (err == -EAGAIN) {
			if (*found_fragment >= U16_MAX) {
				/* select the first fragment by default */
				*found_fragment = 0;
			}

			found_desc = __ssdfs_segbmap_get_fragment_desc(segbmap,
								*found_fragment);
			if (!found_desc) {
				err = -ERANGE;
				SSDFS_ERR("fail to get fragment descriptor: "
					  "found_fragment %d\n", *found_fragment);
				goto finish_seg_search;
			}

			*end = &found_desc->init_end;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment %u is not initialized yet\n",
				  *found_fragment);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_seg_search;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find fragment: "
				  "start_fragment %d, max_fragment %d, "
				  "err %d\n",
				  start_fragment, max_fragment, err);
			goto finish_seg_search;
		} else if (*found_fragment >= U16_MAX) {
			err = -ERANGE;
			SSDFS_ERR("fail to find fragment: "
				  "start_fragment %d, max_fragment %d, "
				  "err %d\n",
				  start_fragment, max_fragment, err);
			goto finish_seg_search;
		}

		start = ssdfs_segbmap_correct_search_start(*found_fragment,
							   start, max,
							   fragment_size);
		if (start == U64_MAX || start >= max) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("break search: start %llu, max %llu\n",
				  start, max);
#endif /* CONFIG_SSDFS_DEBUG */
			break;
		}

		found_desc = ssdfs_segbmap_get_fragment_desc(segbmap,
							     *found_fragment);
		if (unlikely(IS_ERR_OR_NULL(found_desc))) {
			err = !found_desc ? -ENOMEM : PTR_ERR(found_desc);
			SSDFS_ERR("fail to get fragment descriptor: "
				  "found_fragment %d\n", *found_fragment);
			goto finish_seg_search;
		}

		*end = &found_desc->init_end;

		err = ssdfs_segbmap_find_in_fragment(segbmap, *found_fragment,
						     fragment_size,
						     start, max,
						     state, mask,
						     &found, &found_for_iter,
						     &found_state_for_iter);
		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to find segment: "
				  "fragment %d, "
				  "state %#x, mask %#x, "
				  "start %llu, max %llu\n",
				  *found_fragment,
				  state, mask,
				  start, max);
#endif /* CONFIG_SSDFS_DEBUG */
			/* try next fragment */
		} else if (err == -ENOENT) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("mask %#x, found_for_mask %llu, "
				  "found_for_iter %llu, "
				  "found_state %#x\n",
				  mask, found_for_mask, found_for_iter,
				  found_state_for_iter);
#endif /* CONFIG_SSDFS_DEBUG */
			err = 0;
			found_for_mask = found_for_iter;
			found_state_for_mask = found_state_for_iter;
			goto check_search_result;
		} else if (err == -EFAULT) {
			/* Just try another iteration */
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment %d is inconsistent\n",
				  *found_fragment);
#endif /* CONFIG_SSDFS_DEBUG */
		} else if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fragment %u is not initilaized yet\n",
				  *found_fragment);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_seg_search;
		} else if (unlikely(err < 0)) {
			SSDFS_ERR("fail to find segment: "
				  "found_fragment %d, start %llu, "
				  "max %llu, err %d\n",
				  *found_fragment, start, max, err);
			goto finish_seg_search;
		} else if (found == U64_MAX) {
			err = -ERANGE;
			SSDFS_ERR("invalid segment number: "
				  "found_fragment %d, start %llu, "
				  "max %llu\n",
				  *found_fragment, start, max);
			goto finish_seg_search;
		} else
			break;

		start_fragment = *found_fragment + 1;
	} while (start_fragment <= max_fragment);

check_search_result:
	if (unlikely(err < 0)) {
		/* we have some error */
		goto finish_seg_search;
	} else if (found == U64_MAX) {
		if (found_for_mask == U64_MAX) {
			err = -ENODATA;
			SSDFS_DBG("unable to find segment\n");
		} else {
			*seg = found_for_mask;
			err = found_state_for_mask;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("found for mask %llu, state %#x\n",
				  *seg, err);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	} else {
		*seg = found;
		err = state;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("found segment %llu\n", *seg);
#endif /* CONFIG_SSDFS_DEBUG */
	}

finish_seg_search:
	return err;
}

/*
 * ssdfs_segbmap_find() - find segment with state
 * @segbmap: pointer on segment bitmap object
 * @start: start segment number for search
 * @max: upper bound of segment number for search
 * @state: primary state for search
 * @mask: mask of additonal states that can be retrieved too
 * @seg: found segment number [out]
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to find segment number for requested state.
 *
 * RETURN:
 * [success] - found segment state
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EOPNOTSUPP - operation is not supported.
 * %-ENOMEM     - fail to allocate memory.
 * %-EFAULT     - segbmap has inconsistent state.
 * %-ERANGE     - internal error.
 * %-ENODATA    - unable to find segment as for state as for mask.
 */
int ssdfs_segbmap_find(struct ssdfs_segment_bmap *segbmap,
			u64 start, u64 max,
			int state, int mask,
			u64 *seg, struct completion **end)
{
	u64 items_count;
	u16 fragment_size;
	int fragment_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !seg);

	if (start >= segbmap->items_count) {
		SSDFS_ERR("start %llu >= items_count %llu\n",
			  start, segbmap->items_count);
		return -EINVAL;
	}

	if (start >= max) {
		SSDFS_ERR("start %llu >= max %llu\n",
			  start, max);
		return -EINVAL;
	}

	if (state < SSDFS_SEG_CLEAN || state >= SSDFS_SEG_STATE_MAX) {
		SSDFS_ERR("unknown segment state %#x\n", state);
		return -EINVAL;
	}

	if ((mask & SSDFS_SEG_CLEAN_USING_MASK) != mask &&
	    (mask & SSDFS_SEG_USED_DIRTY_MASK) != mask &&
	    (mask & SSDFS_SEG_BAD_STATE_MASK) != mask) {
		SSDFS_ERR("unsupported set of flags %#x\n",
			  mask);
		return -EOPNOTSUPP;
	}

	SSDFS_DBG("segbmap %p, start %llu, max %llu, "
		  "state %#x, mask %#x, seg %p\n",
		  segbmap, start, max, state, mask, seg);
#endif /* CONFIG_SSDFS_DEBUG */

	*end = NULL;

	down_read(&segbmap->resize_lock);

	items_count = segbmap->items_count;
	fragment_size = segbmap->fragment_size;

	if (segbmap->flags & SSDFS_SEGBMAP_ERROR) {
		err = -EFAULT;
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"segbmap has corrupted state\n");
		goto finish_search_preparation;
	}

	max = min_t(u64, max, items_count);

	down_read(&segbmap->search_lock);
	err = __ssdfs_segbmap_find(segbmap, start, max, state, mask,
				   fragment_size, &fragment_index,
				   seg, end);
	up_read(&segbmap->search_lock);

	if (err == -EAGAIN) {
		err = ssdfs_segbmap_start_fragment_init(segbmap,
						       fragment_index, end);
	}

finish_search_preparation:
	up_read(&segbmap->resize_lock);

	return err;
}

/*
 * ssdfs_segbmap_find_and_set() - find segment and change state
 * @segbmap: pointer on segment bitmap object
 * @start: start segment number for search
 * @max: upper bound of segment number for search
 * @state: primary state for search
 * @mask: mask of additonal states that can be retrieved too
 * @new_state: new state of segment
 * @seg: found segment number [out]
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to find segment number for requested state
 * and to set segment state as @new_state.
 *
 * RETURN:
 * [success] - found segment state before changing
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EOPNOTSUPP - operation is not supported.
 * %-ENOMEM     - fail to allocate memory.
 * %-EFAULT     - segbmap has inconsistent state.
 * %-ERANGE     - internal error.
 * %-ENODATA    - unable to find segment as for state as for mask.
 */
int ssdfs_segbmap_find_and_set(struct ssdfs_segment_bmap *segbmap,
				u64 start, u64 max,
				int state, int mask,
				int new_state,
				u64 *seg, struct completion **end)
{
	u64 items_count;
	u16 fragments_count;
	u16 fragment_size;
	int fragment_index;
	int err = 0, res = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !seg);

	if (start >= segbmap->items_count) {
		SSDFS_ERR("start %llu >= items_count %llu\n",
			  start, segbmap->items_count);
		return -EINVAL;
	}

	if (start >= max) {
		SSDFS_ERR("start %llu >= max %llu\n",
			  start, max);
		return -EINVAL;
	}

	if (state < SSDFS_SEG_CLEAN || state >= SSDFS_SEG_STATE_MAX) {
		SSDFS_ERR("unknown segment state %#x\n", state);
		return -EINVAL;
	}

	if ((mask & SSDFS_SEG_CLEAN_USING_MASK) != mask &&
	    (mask & SSDFS_SEG_USED_DIRTY_MASK) != mask &&
	    (mask & SSDFS_SEG_BAD_STATE_MASK) != mask) {
		SSDFS_ERR("unsupported set of flags %#x\n",
			  mask);
		return -EOPNOTSUPP;
	}

	if (new_state < SSDFS_SEG_CLEAN || new_state >= SSDFS_SEG_STATE_MAX) {
		SSDFS_ERR("unknown new segment state %#x\n", new_state);
		return -EINVAL;
	}
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("segbmap %p, start %llu, max %llu, "
		  "state %#x, mask %#x, new_state %#x, seg %p\n",
		  segbmap, start, max, state, mask, new_state, seg);
#else
	SSDFS_DBG("segbmap %p, start %llu, max %llu, "
		  "state %#x, mask %#x, new_state %#x, seg %p\n",
		  segbmap, start, max, state, mask, new_state, seg);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	*end = NULL;

	down_read(&segbmap->resize_lock);

	items_count = segbmap->items_count;
	fragments_count = segbmap->fragments_count;
	fragment_size = segbmap->fragment_size;

	if (segbmap->flags & SSDFS_SEGBMAP_ERROR) {
		err = -EFAULT;
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"segbmap has corrupted state\n");
		goto finish_search_preparation;
	}

	max = min_t(u64, max, items_count);

	down_write(&segbmap->search_lock);

try_to_find_seg_id:
	res = __ssdfs_segbmap_find(segbmap, start, max,
				   state, mask,
				   fragment_size,
				   &fragment_index,
				   seg, end);
	if (res == -ENODATA) {
		err = res;
		SSDFS_DBG("unable to find any segment\n");
		goto finish_find_set;
	} else if (res == -EAGAIN) {
		err = res;
		SSDFS_DBG("fragment is not initilaized yet\n");
		goto finish_find_set;
	} else if (unlikely(res < 0)) {
		err = res;
		SSDFS_ERR("fail to find clean segment: err %d\n",
			  err);
		goto finish_find_set;
	}

	if (res == new_state) {
		/* everything is done */
		goto finish_find_set;
	} else if (res == SSDFS_SEG_CLEAN || res == SSDFS_SEG_DIRTY) {
		/*
		 * We can change clean/dirty state on any other
		 */
	} else if (IS_STATE_GOOD_FOR_MASK(mask, res)) {
		/*
		 * We have found state for mask
		 */
		goto finish_find_set;
	} else {
		start = *seg + 1;
		*seg = U64_MAX;
		goto try_to_find_seg_id;
	}

	if (*seg >= items_count) {
		err = -ERANGE;
		SSDFS_ERR("seg %llu >= items_count %llu\n",
			  *seg, items_count);
		goto finish_find_set;
	}

	fragment_index = ssdfs_segbmap_seg_2_fragment_index(*seg);
	if (fragment_index >= fragments_count) {
		err = -EFAULT;
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fragment_index %d >= fragments_count %u\n",
				fragment_index, fragments_count);
		goto finish_find_set;
	}

	err = __ssdfs_segbmap_change_state(segbmap, *seg,
					   new_state,
					   fragment_index,
					   fragment_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to reserve segment: err %d\n",
			  err);
		goto finish_find_set;
	}

finish_find_set:
	up_write(&segbmap->search_lock);

	if (err == -EAGAIN || res == -EAGAIN) {
		err = ssdfs_segbmap_start_fragment_init(segbmap,
						       fragment_index, end);
	}

finish_search_preparation:
	up_read(&segbmap->resize_lock);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (unlikely(err))
		return err;

	return res;
}

/*
 * ssdfs_segbmap_reserve_clean_segment() - reserve clean segment
 * @segbmap: pointer on segment bitmap object
 * @start: start segment number for search
 * @max: upper bound of segment number for search
 * @seg: found segment number [out]
 * @end: pointer on completion for waiting init ending [out]
 *
 * This method tries to find clean segment and to reserve it.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-EAGAIN     - fragment is under initialization yet.
 * %-EOPNOTSUPP - operation is not supported.
 * %-ENOMEM     - fail to allocate memory.
 * %-EFAULT     - segbmap has inconsistent state.
 * %-ERANGE     - internal error.
 * %-ENODATA    - unable to find segment.
 */
int ssdfs_segbmap_reserve_clean_segment(struct ssdfs_segment_bmap *segbmap,
					u64 start, u64 max,
					u64 *seg, struct completion **end)
{
	u64 items_count;
	u16 fragments_count;
	u16 fragment_size;
	int fragment_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap || !seg);

	if (start >= segbmap->items_count) {
		SSDFS_ERR("start %llu >= items_count %llu\n",
			  start, segbmap->items_count);
		return -EINVAL;
	}

	if (start >= max) {
		SSDFS_ERR("start %llu >= max %llu\n",
			  start, max);
		return -EINVAL;
	}
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("segbmap %p, start %llu, max %llu, "
		  "seg %p\n",
		  segbmap, start, max, seg);
#else
	SSDFS_DBG("segbmap %p, start %llu, max %llu, "
		  "seg %p\n",
		  segbmap, start, max, seg);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	*end = NULL;

	down_read(&segbmap->resize_lock);

	items_count = segbmap->items_count;
	fragments_count = segbmap->fragments_count;
	fragment_size = segbmap->fragment_size;

	if (segbmap->flags & SSDFS_SEGBMAP_ERROR) {
		err = -EFAULT;
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"segbmap has corrupted state\n");
		goto finish_segment_check;
	}

	down_write(&segbmap->search_lock);

	err = __ssdfs_segbmap_find(segbmap, start, max,
				   SSDFS_SEG_CLEAN,
				   SSDFS_SEG_CLEAN_STATE_FLAG,
				   fragment_size,
				   &fragment_index,
				   seg, end);
	if (err == -ENODATA) {
		SSDFS_DBG("unable to find clean segment\n");
		goto finish_reserve_segment;
	} else if (err == -EAGAIN) {
		SSDFS_DBG("fragment is not initilaized yet\n");
		goto finish_reserve_segment;
	} else if (unlikely(err < 0)) {
		SSDFS_ERR("fail to find clean segment: err %d\n",
			  err);
		goto finish_reserve_segment;
	}

	if (*seg >= items_count) {
		err = -ERANGE;
		SSDFS_ERR("seg %llu >= items_count %llu\n",
			  *seg, items_count);
		goto finish_reserve_segment;
	}

	fragment_index = ssdfs_segbmap_seg_2_fragment_index(*seg);
	if (fragment_index >= fragments_count) {
		err = -EFAULT;
		ssdfs_fs_error(segbmap->fsi->sb,
				__FILE__, __func__, __LINE__,
				"fragment_index %d >= fragments_count %u\n",
				fragment_index, fragments_count);
		goto finish_reserve_segment;
	}

	err = __ssdfs_segbmap_change_state(segbmap, *seg,
					   SSDFS_SEG_RESERVED,
					   fragment_index,
					   fragment_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to reserve segment: err %d\n",
			  err);
		goto finish_reserve_segment;
	}

finish_reserve_segment:
	up_write(&segbmap->search_lock);

	if (err == -EAGAIN) {
		err = ssdfs_segbmap_start_fragment_init(segbmap,
						       fragment_index, end);
	}

finish_segment_check:
	up_read(&segbmap->resize_lock);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished: seg %llu, err %d\n", *seg, err);
#else
	SSDFS_DBG("finished: seg %llu, err %d\n", *seg, err);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

/*
 * ssdfs_segbmap_seg_id_2_seg_index() - convert segment ID into index
 * @segbmap: pointer on segment bitmap object
 * @seg_id: segment number
 *
 * RETURN:
 * [success] - index of segment in segbmap's segments sequence.
 * [failure] - error code:
 *
 * %-ENODATA    - unable to find the segment.
 */
int ssdfs_segbmap_seg_id_2_seg_index(struct ssdfs_segment_bmap *segbmap,
				     u64 seg_id)
{
	struct ssdfs_segment_info *si;
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!segbmap);

	SSDFS_DBG("segbmap %p, seg_id %llu\n", segbmap, seg_id);
#endif /* CONFIG_SSDFS_DEBUG */

	if (seg_id == U64_MAX)
		return -ENODATA;

	for (i = 0; i < segbmap->segs_count; i++) {
		si = ssdfs_segbmap_segment(segbmap, SSDFS_MAIN_SEGBMAP_SEG, i);
		if (si && seg_id == si->seg_id)
			return i;

		si = ssdfs_segbmap_segment(segbmap, SSDFS_COPY_SEGBMAP_SEG, i);
		if (si && seg_id == si->seg_id)
			return i;
	}

	return -ENODATA;
}
