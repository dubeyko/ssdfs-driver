/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/file.c - file operations.
 *
 * Copyright (c) 2019-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/writeback.h>
#include <linux/folio_batch.h>
#include <linux/blkdev.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"
#include "request_queue.h"
#include "folio_array.h"
#include "peb.h"
#include "offset_translation_table.h"
#include "peb_container.h"
#include "segment_bitmap.h"
#include "segment.h"
#include "btree_search.h"
#include "btree_node.h"
#include "btree.h"
#include "inodes_tree.h"
#include "extents_tree.h"
#include "xattr.h"
#include "acl.h"
#include "peb_mapping_table.h"
#include "fscrypt.h"

#include <trace/events/ssdfs.h>

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_file_folio_leaks;
atomic64_t ssdfs_file_memory_leaks;
atomic64_t ssdfs_file_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_file_cache_leaks_increment(void *kaddr)
 * void ssdfs_file_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_file_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_file_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_file_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_file_kfree(void *kaddr)
 * struct folio *ssdfs_file_alloc_folio(gfp_t gfp_mask,
 *                                      unsigned int order)
 * struct folio *ssdfs_file_add_batch_folio(struct folio_batch *batch,
 *                                          unsigned int order)
 * void ssdfs_file_free_folio(struct folio *folio)
 * void ssdfs_file_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(file)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(file)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_file_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_file_folio_leaks, 0);
	atomic64_set(&ssdfs_file_memory_leaks, 0);
	atomic64_set(&ssdfs_file_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_file_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_file_folio_leaks) != 0) {
		SSDFS_ERR("FILE: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_file_folio_leaks));
	}

	if (atomic64_read(&ssdfs_file_memory_leaks) != 0) {
		SSDFS_ERR("FILE: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_file_memory_leaks));
	}

	if (atomic64_read(&ssdfs_file_cache_leaks) != 0) {
		SSDFS_ERR("FILE: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_file_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

enum {
	SSDFS_BLOCK_BASED_REQUEST,
	SSDFS_EXTENT_BASED_REQUEST,
};

enum {
	SSDFS_CURRENT_THREAD_READ,
	SSDFS_DELEGATE_TO_READ_THREAD,
};

static inline
bool can_file_be_inline(struct inode *inode, loff_t new_size)
{
	size_t capacity = ssdfs_inode_inline_file_capacity(inode);

	if (capacity == 0)
		return false;

	if (capacity < new_size)
		return false;

	return true;
}

static inline
size_t ssdfs_inode_size_threshold(void)
{
	return sizeof(struct ssdfs_inode) -
			offsetof(struct ssdfs_inode, internal);
}

int ssdfs_allocate_inline_file_buffer(struct inode *inode)
{
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	size_t threshold = ssdfs_inode_size_threshold();
	size_t inline_capacity;

	if (ii->inline_file)
		return 0;

	inline_capacity = ssdfs_inode_inline_file_capacity(inode);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("inline_capacity %zu, threshold %zu\n",
		  inline_capacity, threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	if (inline_capacity < threshold) {
		SSDFS_ERR("inline_capacity %zu < threshold %zu\n",
			  inline_capacity, threshold);
		return -ERANGE;
	} else if (inline_capacity == threshold) {
		ii->inline_file = ii->raw_inode.internal;
	} else {
		ii->inline_file =
			ssdfs_file_kzalloc(inline_capacity, GFP_KERNEL);
		if (!ii->inline_file) {
			SSDFS_ERR("fail to allocate inline buffer: "
				  "ino %llu, inline_capacity %zu\n",
				  inode->i_ino, inline_capacity);
			return -ENOMEM;
		}
	}

	return 0;
}

void ssdfs_destroy_inline_file_buffer(struct inode *inode)
{
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	size_t threshold = ssdfs_inode_size_threshold();
	size_t inline_capacity;

	if (!ii->inline_file)
		return;

	inline_capacity = ssdfs_inode_inline_file_capacity(inode);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("inline_capacity %zu, threshold %zu\n",
		  inline_capacity, threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	if (inline_capacity <= threshold) {
		ii->inline_file = NULL;
	} else {
		ssdfs_file_kfree(ii->inline_file);
		ii->inline_file = NULL;
	}
}

/*
 * ssdfs_read_block_async() - read block async
 * @fsi: pointer on shared file system object
 * @inode: pointer on VFS inode
 * @req: request object
 */
static
int ssdfs_read_block_async(struct ssdfs_fs_info *fsi,
			   struct inode *inode,
			   struct ssdfs_segment_request *req)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_segment_search_state seg_search;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !inode || !req);
	BUG_ON((req->extent.logical_offset >> fsi->log_pagesize) >= U32_MAX);

	SSDFS_DBG("fsi %p, req %p\n", fsi, req);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_prepare_volume_extent(fsi, inode, req);
	if (err == -EAGAIN) {
		err = 0;
		SSDFS_DBG("logical extent processed partially\n");
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to prepare volume extent: "
			  "ino %llu, logical_offset %llu, "
			  "data_bytes %u, cno %llu, "
			  "parent_snapshot %llu, err %d\n",
			  req->extent.ino,
			  req->extent.logical_offset,
			  req->extent.data_bytes,
			  req->extent.cno,
			  req->extent.parent_snapshot,
			  err);
		return err;
	}

	req->place.len = 1;

	ssdfs_segment_search_state_init(&seg_search,
					SSDFS_USER_DATA_SEG_TYPE,
					req->place.start.seg_id, U64_MAX);

	si = ssdfs_grab_segment(fsi, &seg_search);
	if (unlikely(IS_ERR_OR_NULL(si))) {
		SSDFS_ERR("fail to grab segment object: "
			  "seg %llu, err %ld\n",
			  req->place.start.seg_id,
			  PTR_ERR(si));
		return PTR_ERR(si);
	}

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, ino %llu, err %d\n",
				  si->seg_id, req->extent.ino, err);
			return err;
		}
	}

	err = ssdfs_segment_read_block_async(si, SSDFS_REQ_ASYNC, req);
	if (unlikely(err)) {
		SSDFS_ERR("read request failed: "
			  "ino %llu, logical_offset %llu, size %u, err %d\n",
			  req->extent.ino, req->extent.logical_offset,
			  req->extent.data_bytes, err);
		return err;
	}

	ssdfs_segment_put_object(si);

	return 0;
}

/*
 * ssdfs_read_block_by_current_thread() - read block by current thread
 * @fsi: pointer on shared file system object
 * @inode: pointer on VFS inode
 * @req: request object
 */
static
int ssdfs_read_block_by_current_thread(struct ssdfs_fs_info *fsi,
					struct inode *inode,
					struct ssdfs_segment_request *req)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_peb_container *pebc;
	struct ssdfs_blk2off_table *table;
	struct ssdfs_offset_position pos;
	struct ssdfs_segment_search_state seg_search;
	u16 logical_blk;
	struct completion *end;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !inode || !req);
	BUG_ON((req->extent.logical_offset >> fsi->log_pagesize) >= U32_MAX);

	SSDFS_DBG("fsi %p, req %p\n", fsi, req);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_prepare_volume_extent(fsi, inode, req);
	if (err == -EAGAIN) {
		err = 0;
		SSDFS_DBG("logical extent processed partially\n");
	} else if (err == -ENODATA) {
		SSDFS_DBG("fork is absent: "
			  "ino %llu, logical_offset %llu, "
			  "data_bytes %u, cno %llu, "
			  "parent_snapshot %llu, err %d\n",
			  req->extent.ino,
			  req->extent.logical_offset,
			  req->extent.data_bytes,
			  req->extent.cno,
			  req->extent.parent_snapshot,
			  err);
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to prepare volume extent: "
			  "ino %llu, logical_offset %llu, "
			  "data_bytes %u, cno %llu, "
			  "parent_snapshot %llu, err %d\n",
			  req->extent.ino,
			  req->extent.logical_offset,
			  req->extent.data_bytes,
			  req->extent.cno,
			  req->extent.parent_snapshot,
			  err);
		return err;
	}

	req->place.len = 1;

	ssdfs_segment_search_state_init(&seg_search,
					SSDFS_USER_DATA_SEG_TYPE,
					req->place.start.seg_id, U64_MAX);

	si = ssdfs_grab_segment(fsi, &seg_search);
	if (unlikely(IS_ERR_OR_NULL(si))) {
		SSDFS_ERR("fail to grab segment object: "
			  "seg %llu, err %d\n",
			  req->place.start.seg_id, err);
		return PTR_ERR(si);
	}

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			goto finish_read_block;
		}
	}

	ssdfs_request_prepare_internal_data(SSDFS_PEB_READ_REQ,
					    SSDFS_READ_PAGE,
					    SSDFS_REQ_SYNC,
					    ssdfs_current_cno(fsi->sb),
					    req);
	ssdfs_request_define_segment(si->seg_id, req);

	table = si->blk2off_table;
	logical_blk = req->place.start.blk_index;

	err = ssdfs_blk2off_table_get_offset_position(table, logical_blk, &pos);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert: "
			  "logical_blk %u, err %d\n",
			  logical_blk, err);
		goto finish_read_block;
	}

	pebc = SEG2PEBC(si, pos.peb_index);

	if (!pebc) {
		err = -ENOENT;
		SSDFS_ERR("PEB container has not been allocated: "
			  "seg %llu, peb_index %u\n",
			  si->seg_id, pos.peb_index);
		goto finish_read_block;
	}

	ssdfs_peb_read_request_cno(pebc);

	err = ssdfs_peb_read_page(pebc, req, &end);
	if (err == -EAGAIN) {
		err = SSDFS_WAIT_COMPLETION(end);
		if (unlikely(err)) {
			SSDFS_ERR("PEB init failed: "
				  "err %d\n", err);
			goto forget_request_cno;
		}

		err = ssdfs_peb_read_page(pebc, req, &end);
	}

	if (unlikely(err)) {
		SSDFS_ERR("fail to read block: err %d\n",
			  err);
		goto forget_request_cno;
	}

	for (i = 0; i < req->result.processed_blks; i++)
		ssdfs_peb_mark_request_block_uptodate(pebc, req, i);

forget_request_cno:
	ssdfs_peb_finish_read_request_cno(pebc);

finish_read_block:
	req->result.err = err;
	complete(&req->result.wait);
	ssdfs_segment_put_object(si);

	return 0;
}

static
int ssdfs_read_block_nolock(struct file *file, struct folio_batch *batch,
			    int read_mode)
{
	struct inode *inode;
	struct ssdfs_fs_info *fsi;
	struct ssdfs_inode_info *ii;
	struct folio *folio;
	struct ssdfs_segment_request *req = NULL;
	u64 ino;
	loff_t logical_offset;
	loff_t data_bytes = 0;
	loff_t file_size;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, read_mode %#x\n",
		  ino, read_mode);

	BUG_ON(folio_batch_count(batch) == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	folio = batch->folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	inode = file ? file_inode(file) : folio->mapping->host;
	ii = SSDFS_I(inode);
	fsi = SSDFS_FS_I(inode->i_sb);
	ino = inode->i_ino;

	logical_offset = (loff_t)folio->index << PAGE_SHIFT;

	for (i = 0; i < folio_batch_count(batch); i++) {
		folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		__ssdfs_memzero_folio(folio, 0, folio_size(folio),
				      folio_size(folio));

		data_bytes += folio_size(folio);
	}

	file_size = i_size_read(inode);
	data_bytes = min_t(loff_t, file_size - logical_offset, data_bytes);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(data_bytes > U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	if (logical_offset >= file_size) {
		/* Reading beyond inode */
		for (i = 0; i < folio_batch_count(batch); i++) {
			folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			folio_mark_uptodate(folio);
			flush_dcache_folio(folio);
		}

		goto finish_read_block;
	} else if (is_ssdfs_file_inline(ii)) {
		loff_t byte_offset = 0;
		loff_t iter_bytes;
		size_t inline_capacity =
				ssdfs_inode_inline_file_capacity(inode);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("inline_capacity %zu, file_size %llu\n",
			  inline_capacity, file_size);
#endif /* CONFIG_SSDFS_DEBUG */

		if (file_size > inline_capacity) {
			err = -E2BIG;
			SSDFS_ERR("file_size %llu is greater than capacity %zu\n",
				  file_size, inline_capacity);
			goto fail_read_block;
		} else if (data_bytes > inline_capacity) {
			err = -ERANGE;
			SSDFS_ERR("data_bytes %llu is greater than capacity %zu\n",
				  data_bytes, inline_capacity);
			goto fail_read_block;
		}

		for (i = 0; i < folio_batch_count(batch); i++) {
			folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			if (byte_offset < inline_capacity) {
#ifdef CONFIG_SSDFS_DEBUG
				BUG_ON(data_bytes <= byte_offset);
#endif /* CONFIG_SSDFS_DEBUG */

				iter_bytes = min_t(loff_t, folio_size(folio),
						   data_bytes - byte_offset);

				err = __ssdfs_memcpy_to_folio(folio,
							      0,
							      folio_size(folio),
							      ii->inline_file,
							      byte_offset,
							      inline_capacity,
							      iter_bytes);
				if (unlikely(err)) {
					SSDFS_ERR("fail to copy file's content: "
						  "err %d\n", err);
					goto fail_read_block;
				}
			}

			folio_mark_uptodate(folio);
			flush_dcache_folio(folio);

			byte_offset += folio_size(folio);
		}

		goto finish_read_block;
	}

	req = ssdfs_request_alloc();
	if (IS_ERR_OR_NULL(req)) {
		err = (req == NULL ? -ENOMEM : PTR_ERR(req));
		SSDFS_ERR("fail to allocate segment request: err %d\n",
			  err);
		return err;
	}

	ssdfs_request_init(req, fsi->pagesize);
	ssdfs_get_request(req);

	ssdfs_request_prepare_logical_extent(ino,
					     (u64)logical_offset,
					     (u32)data_bytes,
					     0, 0, req);

	for (i = 0; i < folio_batch_count(batch); i++) {
		folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_request_add_folio(folio, 0, req);
		if (err) {
			SSDFS_ERR("fail to add folio into request: "
				  "ino %llu, folio_index %lu, err %d\n",
				  ino, folio->index, err);
			goto fail_read_block;
		}
	}

	switch (read_mode) {
	case SSDFS_CURRENT_THREAD_READ:
		err = ssdfs_read_block_by_current_thread(fsi, inode, req);
		if (err == -ENODATA) {
			SSDFS_DBG("empty block has been prepared\n");

			for (i = 0; i < folio_batch_count(batch); i++) {
				folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
				BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

				folio_mark_uptodate(folio);
				flush_dcache_folio(folio);
			}

			ssdfs_put_request(req);
			ssdfs_request_free(req, NULL);
			goto finish_read_block;
		} else if (err) {
			SSDFS_ERR("fail to read block: err %d\n", err);
			goto fail_read_block;
		}

		err = SSDFS_WAIT_COMPLETION(&req->result.wait);
		if (unlikely(err)) {
			SSDFS_ERR("read request failed: "
				  "ino %llu, logical_offset %llu, "
				  "size %u, err %d\n",
				  ino, (u64)logical_offset,
				  (u32)data_bytes, err);
			goto fail_read_block;
		}

		if (req->result.err) {
			SSDFS_ERR("read request failed: "
				  "ino %llu, logical_offset %llu, "
				  "size %u, err %d\n",
				  ino, (u64)logical_offset,
				  (u32)data_bytes,
				  req->result.err);
			goto fail_read_block;
		}

		ssdfs_put_request(req);
		ssdfs_request_free(req, NULL);
		break;

	case SSDFS_DELEGATE_TO_READ_THREAD:
		err = ssdfs_read_block_async(fsi, inode, req);
		if (err) {
			SSDFS_ERR("fail to read block: err %d\n", err);
			goto fail_read_block;
		}
		break;

	default:
		BUG();
	}

finish_read_block:
	return 0;

fail_read_block:
	for (i = 0; i < folio_batch_count(batch); i++) {
		folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		folio_clear_uptodate(folio);
	}

	if (req) {
		ssdfs_put_request(req);
		ssdfs_request_free(req, NULL);
	}

	return err;
}

static
int ssdfs_read_block(struct file *file, struct folio *folio)
{
	struct address_space *mapping = folio->mapping;
	struct inode *inode = mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct folio_batch fbatch;
	struct folio *cur_folio;
	loff_t logical_offset;
	pgoff_t index;
	fgf_t fgp_flags = FGP_CREAT | FGP_LOCK;
	u32 processed_bytes = 0;
	bool need_read_block = false;
	bool is_requested_folio_added = false;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, folio_index %lu, "
		  "folio_size %zu\n",
		  inode->i_ino, folio->index,
		  folio_size(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	folio_batch_init(&fbatch);

	logical_offset = (loff_t)folio->index << PAGE_SHIFT;
	logical_offset >>= fsi->log_pagesize;
	logical_offset <<= fsi->log_pagesize;

	index = logical_offset >> PAGE_SHIFT;

	while (processed_bytes < fsi->pagesize) {
		if (index == folio->index) {
			cur_folio = folio;
			ssdfs_account_locked_folio(folio);
			is_requested_folio_added = true;
		} else {
			cur_folio = filemap_lock_folio(mapping, index);
			ssdfs_pagecache_account_folio(fsi, cur_folio);
			if (!cur_folio || IS_ERR(cur_folio)) {
				unsigned int nofs_flags;

				fgp_flags |= fgf_set_order(fsi->pagesize -
							   processed_bytes);

				nofs_flags = memalloc_nofs_save();
				cur_folio = __filemap_get_folio(mapping,
						    index,
						    fgp_flags,
						    mapping_gfp_mask(mapping));
				ssdfs_pagecache_account_folio(fsi, cur_folio);
				memalloc_nofs_restore(nofs_flags);
			}

			if (!cur_folio) {
				err = -ENOMEM;
				SSDFS_ERR("fail to grab folio: page_index %lu\n",
					  index);
				goto release_folios;
			} else if (IS_ERR(cur_folio)) {
				err = PTR_ERR(cur_folio);
				SSDFS_ERR("fail to grab folio: "
					  "page_index %lu, err %d\n",
					  index, err);
				goto release_folios;
			}

			ssdfs_account_locked_folio(cur_folio);
		}

		folio_batch_add(&fbatch, cur_folio);

		if (!folio_test_uptodate(cur_folio))
			need_read_block = true;

		index += folio_size(cur_folio) >> PAGE_SHIFT;
		processed_bytes += folio_size(cur_folio);
	}

#ifdef CONFIG_SSDFS_DEBUG
	processed_bytes = 0;

	for (i = 0; i < folio_batch_count(&fbatch); i++) {
		cur_folio = fbatch.folios[i];

		if (!cur_folio)
			continue;

		processed_bytes += folio_size(cur_folio);
	}

	if (processed_bytes != fsi->pagesize) {
		SSDFS_ERR("invalid block batch: "
			  "ino %llu, folio_index %lu, "
			  "folio_size %zu, processed_bytes %u, "
			  "pagesize %u\n",
			  inode->i_ino, folio->index,
			  folio_size(folio), processed_bytes,
			  fsi->pagesize);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	if (need_read_block) {
		err = ssdfs_read_block_nolock(file, &fbatch,
						SSDFS_CURRENT_THREAD_READ);
		if (unlikely(err)) {
			SSDFS_ERR("fail to read folio: "
				  "index %lu, err %d\n",
				  folio->index, err);
		}
	}

release_folios:
	for (i = 0; i < folio_batch_count(&fbatch); i++) {
		cur_folio = fbatch.folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!cur_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_folio_unlock(cur_folio);

		/*
		 * The requested folio belongs to the caller.
		 * The rest of block's folios have been received
		 * by lookup with the elevated reference count.
		 */
		if (cur_folio != folio)
			ssdfs_pagecache_folio_put(fsi, cur_folio);
	}

	if (!is_requested_folio_added) {
		/* ->read_folio() has to unlock the folio in any case */
		folio_unlock(folio);
	}

	return err;
}

static
int ssdfs_check_read_request(struct ssdfs_segment_request *req)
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
			/* timeout is elapsed */
			err = -ERANGE;
			WARN_ON(1);
		}
		break;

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

		SSDFS_ERR("read request is failed: "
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

static
int ssdfs_wait_read_request_end(struct ssdfs_fs_info *fsi,
				struct ssdfs_segment_request *req)
{
	struct ssdfs_segment_info *si = NULL;
	struct ssdfs_segment_search_state seg_search;
	wait_queue_head_t *wait;
	int res;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("req %p\n", req);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!req)
		return 0;

	err = ssdfs_check_read_request(req);
	if (unlikely(err)) {
		SSDFS_ERR("read request failed: "
			  "err %d\n", err);
	}

	ssdfs_segment_search_state_init(&seg_search,
					SSDFS_USER_DATA_SEG_TYPE,
					req->place.start.seg_id, U64_MAX);

	si = ssdfs_grab_segment(fsi, &seg_search);
	if (unlikely(IS_ERR_OR_NULL(si))) {
		int err2 = (si == NULL ? -ENOMEM : PTR_ERR(si));

		SSDFS_ERR("fail to grab segment object: "
			  "seg %llu, err %d\n",
			  req->place.start.seg_id,
			  err2);
		si = NULL;

		if (!err)
			err = err2;

		goto free_request;
	}

	wait = &si->wait_queue[SSDFS_PEB_READ_THREAD];

	if (atomic_read(&req->private.refs_count) != 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start waiting: refs_count %d\n",
			   atomic_read(&req->private.refs_count));
#endif /* CONFIG_SSDFS_DEBUG */

		res = wait_event_killable_timeout(*wait,
			    atomic_read(&req->private.refs_count) == 0,
			    SSDFS_DEFAULT_TIMEOUT);
		if (res < 0) {
			if (!err)
				err = res;
			WARN_ON(1);
		} else if (res > 1) {
			/*
			 * Condition changed before timeout
			 */
		} else {
			/* timeout is elapsed */
			if (!err)
				err = -ERANGE;
			WARN_ON(1);
		}
	}

	ssdfs_segment_put_object(si);

free_request:
	ssdfs_request_free(req, si);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

struct ssdfs_readahead_env {
	struct file *file;
	struct ssdfs_segment_request **reqs;
	unsigned count;
	unsigned capacity;

	struct folio_batch batch;
	struct ssdfs_logical_extent requested;
	struct ssdfs_volume_extent place;
	struct ssdfs_volume_extent cur_extent;
};

static
struct ssdfs_segment_request *
ssdfs_issue_read_request(struct ssdfs_readahead_env *env)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_segment_request *req = NULL;
	struct ssdfs_segment_info *si = NULL;
	struct ssdfs_segment_search_state seg_search;
	loff_t data_bytes = 0;
	int i, j;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!env);

	SSDFS_DBG("requested (ino %llu, logical_offset %llu, "
		  "cno %llu, parent_snapshot %llu), "
		  "current extent (seg_id %llu, logical_blk %u, len %u)\n",
		  env->requested.ino,
		  env->requested.logical_offset,
		  env->requested.cno,
		  env->requested.parent_snapshot,
		  env->cur_extent.start.seg_id,
		  env->cur_extent.start.blk_index,
		  env->cur_extent.len);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = SSDFS_FS_I(file_inode(env->file)->i_sb);

	req = ssdfs_request_alloc();
	if (IS_ERR_OR_NULL(req)) {
		err = (req == NULL ? -ENOMEM : PTR_ERR(req));
		SSDFS_ERR("fail to allocate segment request: err %d\n",
			  err);
		return req;
	}

	ssdfs_request_init(req, fsi->pagesize);
	ssdfs_get_request(req);

	/*
	 * Request's folios are page cache folios with accounted
	 * references (ssdfs_pagecache_folio_ref_inc()). These
	 * references are released by ssdfs_unlock_request_folios().
	 */
	req->private.flags |= SSDFS_REQ_PAGECACHE_FOLIOS;

	for (i = 0; i < folio_batch_count(&env->batch); i++) {
		struct folio *folio;

		folio = env->batch.folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		data_bytes += folio_size(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio_index %d, folio_size %zu, "
			  "data_bytes %llu\n",
			  i, folio_size(folio),
			  (u64)data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(data_bytes == 0);
	BUG_ON(data_bytes > fsi->pagesize);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_request_prepare_logical_extent(env->requested.ino,
					     env->requested.logical_offset,
					     (u32)data_bytes,
					     env->requested.cno,
					     env->requested.parent_snapshot,
					     req);

	ssdfs_request_define_segment(env->cur_extent.start.seg_id, req);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(env->cur_extent.start.blk_index >= U16_MAX);
	BUG_ON(env->cur_extent.len >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */
	ssdfs_request_define_volume_extent(env->cur_extent.start.blk_index,
					   env->cur_extent.len,
					   req);

	for (i = 0; i < folio_batch_count(&env->batch); i++) {
		err = ssdfs_request_add_folio(env->batch.folios[i], 0, req);
		if (err) {
			SSDFS_ERR("fail to add folio into request: "
				  "ino %llu, err %d\n",
				  env->requested.ino, err);
			goto fail_issue_read_request;
		}

		env->batch.folios[i] = NULL;
	}

	ssdfs_segment_search_state_init(&seg_search,
					SSDFS_USER_DATA_SEG_TYPE,
					req->place.start.seg_id, U64_MAX);

	si = ssdfs_grab_segment(fsi, &seg_search);
	if (unlikely(IS_ERR_OR_NULL(si))) {
		err = (si == NULL ? -ENOMEM : PTR_ERR(si));
		SSDFS_ERR("fail to grab segment object: "
			  "seg %llu, err %d\n",
			  req->place.start.seg_id,
			  err);
		goto fail_issue_read_request;
	}

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			ssdfs_segment_put_object(si);
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, ino %llu, err %d\n",
				  si->seg_id, req->extent.ino, err);
			goto fail_issue_read_request;
		}
	}

	err = ssdfs_segment_read_block_async(si, SSDFS_REQ_ASYNC_NO_FREE, req);
	if (err == -ENODATA) {
		ssdfs_segment_put_object(si);
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to issue read request: "
			  "ino %llu, logical_offset %llu, size %u, err %d\n",
			  req->extent.ino, req->extent.logical_offset,
			  req->extent.data_bytes, err);
#endif /* CONFIG_SSDFS_DEBUG */
		goto fail_issue_read_request;
	} else if (unlikely(err)) {
		ssdfs_segment_put_object(si);
		SSDFS_ERR("read request failed: "
			  "ino %llu, logical_offset %llu, size %u, err %d\n",
			  req->extent.ino, req->extent.logical_offset,
			  req->extent.data_bytes, err);
		goto fail_issue_read_request;
	}

	ssdfs_segment_put_object(si);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return req;

fail_issue_read_request:
	for (i = 0; i < req->result.content.count; i++) {
		struct ssdfs_content_block *block =
					&req->result.content.blocks[i].new_state;

		for (j = 0; j < folio_batch_count(&block->batch); j++) {
			struct folio *folio = block->batch.folios[j];

			if (!folio)
				continue;

			ssdfs_folio_unlock(folio);
			ssdfs_pagecache_folio_put(fsi, folio);
		}

		folio_batch_reinit(&block->batch);
	}

	req->result.content.count = 0;

	ssdfs_put_request(req);
	ssdfs_request_free(req, NULL);

	return ERR_PTR(err);
}

static
int ssdfs_readahead_block(struct ssdfs_readahead_env *env)
{
	struct ssdfs_fs_info *fsi;
	struct inode *inode;
	struct folio *folio;
	u64 ino;
	pgoff_t index;
	loff_t logical_offset;
	loff_t data_bytes;
	loff_t file_size;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!env);

	SSDFS_DBG("folios_count %u\n",
		  folio_batch_count(&env->batch));
#endif /* CONFIG_SSDFS_DEBUG */

	inode = file_inode(env->file);
	fsi = SSDFS_FS_I(inode->i_sb);
	ino = inode->i_ino;

	if (folio_batch_count(&env->batch) == 0) {
		SSDFS_ERR("empty batch\n");
		return -ERANGE;
	}

	folio = env->batch.folios[0];

	index = folio->index;
	logical_offset = (loff_t)index << PAGE_SHIFT;

	file_size = i_size_read(inode);
	data_bytes = file_size - logical_offset;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(data_bytes > U32_MAX);

	SSDFS_DBG("folio_index %llu, logical_offset %llu, "
		  "file_size %llu, data_bytes %llu\n",
		  (u64)index, (u64)logical_offset,
		  (u64)file_size, (u64)data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	env->requested.ino = ino;
	env->requested.logical_offset = logical_offset;
	env->requested.data_bytes = data_bytes;
	env->requested.cno = 0;
	env->requested.parent_snapshot = 0;

	if (env->place.len == 0) {
		err = __ssdfs_prepare_volume_extent(fsi, inode,
						    &env->requested,
						    &env->place);
		if (err == -EAGAIN) {
			err = 0;
			SSDFS_DBG("logical extent processed partially\n");
		} else if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("fork is absent: "
				  "ino %llu, logical_offset %llu, "
				  "data_bytes %u, cno %llu, "
				  "parent_snapshot %llu, err %d\n",
				  env->requested.ino,
				  env->requested.logical_offset,
				  env->requested.data_bytes,
				  env->requested.cno,
				  env->requested.parent_snapshot,
				  err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto fail_readahead_block;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to prepare volume extent: "
				  "ino %llu, logical_offset %llu, "
				  "data_bytes %u, cno %llu, "
				  "parent_snapshot %llu, err %d\n",
				  env->requested.ino,
				  env->requested.logical_offset,
				  env->requested.data_bytes,
				  env->requested.cno,
				  env->requested.parent_snapshot,
				  err);
			goto fail_readahead_block;
		}
	}

	if (env->place.len == 0) {
		err = -ERANGE;
		SSDFS_ERR("found empty extent\n");
		goto fail_readahead_block;
	}

	env->cur_extent.start.seg_id = env->place.start.seg_id;
	env->cur_extent.start.blk_index = env->place.start.blk_index;
	env->cur_extent.len = 1;

	env->place.start.blk_index++;
	env->place.len--;

	env->reqs[env->count] = ssdfs_issue_read_request(env);
	if (IS_ERR_OR_NULL(env->reqs[env->count])) {
		err = (env->reqs[env->count] == NULL ? -ENOMEM :
					PTR_ERR(env->reqs[env->count]));
		env->reqs[env->count] = NULL;

		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("no data for the block: "
				  "index %d\n", env->count);
#endif /* CONFIG_SSDFS_DEBUG */
			goto fail_readahead_block;
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to issue request: "
				  "index %d, err %d\n",
				  env->count, err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto fail_readahead_block;
		}
	} else
		env->count++;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;

fail_readahead_block:
	for (i = 0; i < folio_batch_count(&env->batch); i++) {
		folio = env->batch.folios[i];

		/*
		 * ssdfs_issue_read_request() moves the folios it manages
		 * to consume into the segment request and clears the slot
		 * here. Such folios are released by the request's own
		 * failure/completion path, so skip the emptied slots.
		 */
		if (!folio)
			continue;

		__ssdfs_memzero_folio(folio, 0, folio_size(folio),
					folio_size(folio));

		folio_clear_uptodate(folio);
		ssdfs_folio_unlock(folio);
		ssdfs_pagecache_folio_put(fsi, folio);

		env->batch.folios[i] = NULL;
	}

	return err;
}

/*
 * The ssdfs_readahead() is called by the VM to read pages
 * associated with the address_space object. The pages are
 * consecutive in the page cache and are locked.
 * The implementation should decrement the page refcount
 * after starting I/O on each page. Usually the page will be
 * unlocked by the I/O completion handler. The ssdfs_readahead()
 * is only used for read-ahead, so read errors are ignored.
 */
static
void ssdfs_readahead(struct readahead_control *rac)
{
	struct inode *inode = file_inode(rac->file);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct ssdfs_readahead_env env;
	struct folio *folio;
	pgoff_t index = ULONG_MAX;
	loff_t logical_offset;
	loff_t file_size;
	fgf_t fgp_flags = FGP_CREAT | FGP_LOCK;
	unsigned i;
	int res;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, nr_pages %u\n",
		  file_inode(rac->file)->i_ino,
		  readahead_count(rac));
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_ssdfs_file_inline(ii)) {
		/* do nothing */
		return;
	}

	env.file = rac->file;
	env.count = 0;
	env.capacity = readahead_count(rac);

	env.reqs = ssdfs_file_kcalloc(env.capacity,
				  sizeof(struct ssdfs_segment_request *),
				  GFP_KERNEL);
	if (!env.reqs) {
		SSDFS_ERR("fail to allocate requests array\n");
		return;
	}

	folio_batch_init(&env.batch);
	memset(&env.requested, 0, sizeof(struct ssdfs_logical_extent));
	memset(&env.place, 0, sizeof(struct ssdfs_volume_extent));
	memset(&env.cur_extent, 0, sizeof(struct ssdfs_volume_extent));

	for (i = 0; i < env.capacity; i++) {
		u32 processed_bytes = 0;

		folio_batch_reinit(&env.batch);

		while (processed_bytes < fsi->pagesize) {
			folio = readahead_folio(rac);
			if (!folio) {
				struct address_space *mapping = rac->mapping;

				SSDFS_DBG("no more folios\n");

				if (processed_bytes == 0)
					goto finish_requests_processing;

				if (index >= ULONG_MAX) {
					err = -ERANGE;
					SSDFS_ERR("unexpected index value\n");
					goto finish_requests_processing;
				}

				fgp_flags |= fgf_set_order(fsi->pagesize -
							   processed_bytes);

				folio = filemap_lock_folio(mapping, index);
				ssdfs_pagecache_account_folio(fsi, folio);
				if (!folio || IS_ERR(folio)) {
					unsigned int nofs_flags;

					nofs_flags = memalloc_nofs_save();
					folio = __filemap_get_folio(mapping,
						    index,
						    fgp_flags,
						    mapping_gfp_mask(mapping));
					ssdfs_pagecache_account_folio(fsi, folio);
					memalloc_nofs_restore(nofs_flags);
				}

				if (!folio) {
					err = -ENOMEM;
					SSDFS_ERR("fail to grab folio: index %lu\n",
						  index);
					goto finish_requests_processing;
				} else if (IS_ERR(folio)) {
					err = PTR_ERR(folio);
					SSDFS_ERR("fail to grab folio: "
						  "index %lu, err %d\n",
						  index, err);
					goto finish_requests_processing;
				}

				/*
				 * The folio has been received by lookup with
				 * the elevated reference count. This reference
				 * is dropped by request's completion logic
				 * (ssdfs_unlock_request_folios()). So, don't
				 * take another reference here, unlike the case
				 * of readahead_folio() that returns the folio
				 * without the reference.
				 */
				ssdfs_account_locked_folio(folio);

				__ssdfs_memzero_folio(folio,
						      0, folio_size(folio),
						      folio_size(folio));

				folio_batch_add(&env.batch, folio);

				index += folio_size(folio) >> PAGE_SHIFT;
				processed_bytes += folio_size(folio);
				continue;
			}

			prefetchw(&folio->flags);

			index = folio->index;
			logical_offset = (loff_t)index << PAGE_SHIFT;
			file_size = i_size_read(file_inode(env.file));

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("index %lu, folio_size %zu, "
				  "logical_offset %llu, file_size %llu\n",
				  index, folio_size(folio),
				  logical_offset, file_size);
#endif /* CONFIG_SSDFS_DEBUG */

			if (logical_offset >= file_size) {
				/* Reading beyond inode */
				err = -ENODATA;
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("Reading beyond inode: "
					  "index %lu, folio_size %zu, "
					  "logical_offset %llu, file_size %llu\n",
					  index, folio_size(folio),
					  logical_offset, file_size);
#endif /* CONFIG_SSDFS_DEBUG */
				folio_mark_uptodate(folio);
				flush_dcache_folio(folio);

				folio_unlock(folio);
				folio_end_dropbehind(folio);

				if (processed_bytes > 0)
					goto try_readahead_block;
				else
					goto finish_requests_processing;
			}

			ssdfs_pagecache_folio_get(fsi, folio);
			ssdfs_account_locked_folio(folio);

			__ssdfs_memzero_folio(folio, 0, folio_size(folio),
					      folio_size(folio));

			folio_batch_add(&env.batch, folio);

			index += folio_size(folio) >> PAGE_SHIFT;
			processed_bytes += folio_size(folio);
		}

try_readahead_block:
		err = ssdfs_readahead_block(&env);
		if (err == -ENODATA) {
			SSDFS_DBG("hole has been found: "
				  "index %u, err %d\n",
				  env.count, err);
			err = 0;
			continue;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to process block: "
				  "index %u, err %d\n",
				  env.count, err);
			break;
		}
	}

finish_requests_processing:
	/*
	 * The errors of folios collection leave the folios of
	 * the current logical block in the batch. These folios are
	 * locked and with the elevated reference count, but they
	 * haven't been moved into any request. The issued folios
	 * are removed from the batch by ssdfs_issue_read_request()
	 * and the failed ones by ssdfs_readahead_block().
	 */
	for (i = 0; i < folio_batch_count(&env.batch); i++) {
		folio = env.batch.folios[i];

		if (!folio)
			continue;

		folio_clear_uptodate(folio);
		ssdfs_folio_unlock(folio);
		ssdfs_pagecache_folio_put(fsi, folio);
		env.batch.folios[i] = NULL;
	}
	folio_batch_reinit(&env.batch);

	for (i = 0; i < env.count; i++) {
		res = ssdfs_wait_read_request_end(fsi, env.reqs[i]);
		if (res) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("waiting has finished with issue: "
				  "index %u, err %d\n",
				  i, res);
#endif /* CONFIG_SSDFS_DEBUG */
		}

		if (err == 0)
			err = res;

		env.reqs[i] = NULL;
	}

	if (env.reqs)
		ssdfs_file_kfree(env.reqs);

#ifdef CONFIG_SSDFS_DEBUG
	if (err) {
		SSDFS_DBG("readahead fails: "
			  "ino %llu, nr_pages %u, err %d\n",
			  file_inode(rac->file)->i_ino,
			  readahead_count(rac), err);
	} else {
		SSDFS_DBG("readahead finished: "
			  "ino %llu, nr_pages %u, err %d\n",
			  file_inode(rac->file)->i_ino,
			  readahead_count(rac), err);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	return;
}

static ssize_t ssdfs_file_read_iter(struct kiocb *iocb, struct iov_iter *iter)
{
	struct folio *folio;
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct address_space *mapping = file->f_mapping;
	pgoff_t start_index = iocb->ki_pos >> PAGE_SHIFT;
	size_t iter_bytes = iov_iter_count(iter);
	u32 processed_bytes;
	size_t folios_count;
	int pages_per_folio = fsi->pagesize >> PAGE_SHIFT;
	fgf_t dontcache_flags = (iocb->ki_flags & IOCB_DONTCACHE) ? FGP_DONTCACHE : 0;
	fgf_t fgp_flags = FGP_CREAT | FGP_LOCK | dontcache_flags;
	int i;
	ssize_t res = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, pos %llu, iter_bytes %zu\n",
		  inode->i_ino, iocb->ki_pos, iter_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!iter_bytes)
		return 0;

	if (iocb->ki_pos >= i_size_read(inode))
		return 0;

	iter_bytes = min_t(size_t,
			   iter_bytes, i_size_read(inode) - iocb->ki_pos);
	folios_count = (iter_bytes + fsi->pagesize - 1) >> fsi->log_pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("iter_bytes %zu, folios_count %zu\n",
		  iter_bytes, folios_count);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!mapping_large_folio_support(mapping))
		goto read_file_content_now;

	if (iter_bytes == 0) {
		SSDFS_DBG("nothing to read: iter_bytes %zu\n",
			  iter_bytes);
		return 0;
	}

	for (i = 0; i < folios_count; i++) {
		pgoff_t cur_index = start_index + (i * pages_per_folio);
		processed_bytes = 0;

		while (processed_bytes < fsi->pagesize) {
			pgoff_t page_index = cur_index +
						(processed_bytes >> PAGE_SHIFT);
			fgp_flags |= fgf_set_order(fsi->pagesize -
						   processed_bytes);

			folio = filemap_lock_folio(mapping, page_index);
			ssdfs_pagecache_account_folio(fsi, folio);
			if (!folio || IS_ERR(folio)) {
				unsigned int nofs_flags;

				nofs_flags = memalloc_nofs_save();
				folio = __filemap_get_folio(mapping,
						    page_index,
						    fgp_flags,
						    mapping_gfp_mask(mapping));
				ssdfs_pagecache_account_folio(fsi, folio);
				memalloc_nofs_restore(nofs_flags);
			}

			if (!folio) {
				SSDFS_ERR("fail to grab folio: page_index %lu\n",
					  page_index);
				return -ENOMEM;
			} else if (IS_ERR(folio)) {
				SSDFS_ERR("fail to grab folio: "
					  "page_index %lu, err %ld\n",
					  page_index, PTR_ERR(folio));
				return PTR_ERR(folio);
			}

			if (iocb->ki_flags & IOCB_DONTCACHE)
				__folio_set_dropbehind(folio);

			ssdfs_account_locked_folio(folio);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, page_index %lu, count %d, "
				  "folio_size %zu, page_size %u, "
				  "fgp_flags %#x, order %u\n",
				  folio, page_index,
				  folio_ref_count(folio),
				  folio_size(folio),
				  fsi->pagesize,
				  fgp_flags,
				  FGF_GET_ORDER(fgp_flags));
#endif /* CONFIG_SSDFS_DEBUG */

			processed_bytes += folio_size(folio);

			ssdfs_folio_unlock(folio);
			ssdfs_pagecache_folio_put(fsi, folio);
		}
	}

read_file_content_now:
	res = generic_file_read_iter(iocb, iter);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished: res %zd\n", res);
#endif /* CONFIG_SSDFS_DEBUG */

	return res;
}

/*
 * ssdfs_check_async_write_request() - check user data write request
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
int ssdfs_check_async_write_request(struct ssdfs_segment_request *req)
{
	wait_queue_head_t *wq = NULL;
	int number_of_tries = 0;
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
			/* timeout is elapsed */
			if (number_of_tries < SSDFS_MAX_NUMBER_OF_TRIES) {
				err = 0;
				number_of_tries++;
				goto check_req_state;
			} else {
				err = -ERANGE;
				WARN_ON(1);
			}
		}
		break;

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
 * ssdfs_fail_sync_write_request_folios() - release folios of failed request
 * @fsi: pointer on shared file system object
 * @req: failed segment request
 * @err: error code
 *
 * The flush thread doesn't touch the folios of a synchronous request:
 * the writer unlocks them and ends the writeback. If the request has
 * failed, the writer still has to do it. Otherwise, the folios stay
 * locked and under writeback forever and any waiter of the writeback
 * (fsync, sync_fs, umount) hangs. The error is recorded in the mapping
 * to be reported by fsync.
 *
 * The request MUST be finished by the flush thread (state FINISHED or
 * FAILED) before calling this function.
 */
static
void ssdfs_fail_sync_write_request_folios(struct ssdfs_fs_info *fsi,
					  struct ssdfs_segment_request *req,
					  int err)
{
	int i, j;

	for (i = 0; i < req->result.content.count; i++) {
		struct ssdfs_content_block *blk_state;

		blk_state = &req->result.content.blocks[i].new_state;

		for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
			struct folio *folio = blk_state->batch.folios[j];

			if (!folio)
				continue;

			if (folio->mapping)
				mapping_set_error(folio->mapping, err);

			ssdfs_folio_unlock(folio);
			ssdfs_folio_end_writeback(fsi, U64_MAX, 0, folio);
			ssdfs_request_writeback_folios_dec(req);
		}
	}
}

/*
 * ssdfs_check_sync_write_request() - check user data write request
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
int ssdfs_check_sync_write_request(struct ssdfs_fs_info *fsi,
				   struct ssdfs_segment_request *req)
{
	int number_of_tries = 0;
	int i, j;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!req);

	SSDFS_DBG("req %p\n", req);
#endif /* CONFIG_SSDFS_DEBUG */

try_to_wait:
	err = SSDFS_WAIT_COMPLETION(&req->result.wait);
	if (err == -ETIMEDOUT) {
		switch (atomic_read(&req->result.state)) {
		case SSDFS_REQ_CREATED:
		case SSDFS_REQ_STARTED:
			if (number_of_tries < SSDFS_MAX_NUMBER_OF_TRIES) {
				err = 0;
				number_of_tries++;
				goto try_to_wait;
			} else
				goto request_failed;
			break;

		default:
			break;
		}
	} else if (unlikely(err)) {
request_failed:
		SSDFS_ERR("write request failed: err %d\n",
			  err);
		return err;
	}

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
		ssdfs_fail_sync_write_request_folios(fsi, req, err);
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
		ssdfs_fail_sync_write_request_folios(fsi, req, err);
		return err;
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

static
int ssdfs_wait_write_pool_requests_end(struct ssdfs_fs_info *fsi,
					struct ssdfs_segment_request_pool *pool)
{
	struct ssdfs_segment_request *req;
	struct ssdfs_segment_info *si;
	struct ssdfs_segment_search_state seg_search;
	wait_queue_head_t *wait;
	bool has_request_failed = false;
	int i;
	int res;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pool %p\n", pool);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!pool)
		return 0;

	if (pool->count == 0) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("request pool is empty\n");
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;
	}

	switch (pool->req_class) {
	case SSDFS_PEB_CREATE_DATA_REQ:
	case SSDFS_PEB_UPDATE_REQ:
		/* expected class */
		break;

	default:
		SSDFS_ERR("unexpected class of request %#x\n",
			  pool->req_class);
		return -ERANGE;
	}

	switch (pool->req_command) {
	case SSDFS_CREATE_BLOCK:
	case SSDFS_CREATE_EXTENT:
	case SSDFS_UPDATE_BLOCK:
	case SSDFS_UPDATE_EXTENT:
		/* expected class */
		break;

	default:
		SSDFS_ERR("unexpected command of request %#x\n",
			  pool->req_command);
		return -ERANGE;
	}

	switch (pool->req_type) {
	case SSDFS_REQ_SYNC:
		for (i = 0; i < pool->count; i++) {
			req = pool->pointers[i];

			if (!req) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("request %d is empty\n", i);
#endif /* CONFIG_SSDFS_DEBUG */
				continue;
			}

			err = ssdfs_check_sync_write_request(fsi, req);
			if (unlikely(err)) {
				SSDFS_ERR("request %d is failed: err %d\n",
					  i, err);
				has_request_failed = true;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("seg_id %llu, i %d, pool->count %u, "
				  "request's reference count %d\n",
				  req->place.start.seg_id, i, pool->count,
				  atomic_read(&req->private.refs_count));
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_put_request(req);
			ssdfs_request_free(req, NULL);
			pool->pointers[i] = NULL;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("request %d is freed\n", i);
#endif /* CONFIG_SSDFS_DEBUG */
		}

		ssdfs_segment_request_pool_init(pool);
		break;

	case SSDFS_REQ_ASYNC_NO_FREE:
		for (i = 0; i < pool->count; i++) {
			req = pool->pointers[i];

			if (!req) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("request %d is empty\n", i);
#endif /* CONFIG_SSDFS_DEBUG */
				continue;
			}

			err = ssdfs_check_async_write_request(req);
			if (unlikely(err)) {
				SSDFS_ERR("request %d is failed: err %d\n",
					  i, err);
				has_request_failed = true;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("seg_id %llu, i %d, pool->count %u, "
				  "request's reference count %d\n",
				  req->place.start.seg_id, i, pool->count,
				  atomic_read(&req->private.refs_count));
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_put_request(req);

			ssdfs_segment_search_state_init(&seg_search,
						SSDFS_USER_DATA_SEG_TYPE,
						req->place.start.seg_id,
						U64_MAX);

			si = ssdfs_grab_segment(fsi, &seg_search);
			if (unlikely(IS_ERR_OR_NULL(si))) {
				err = (si == NULL ? -ENOMEM : PTR_ERR(si));
				SSDFS_ERR("fail to grab segment object: "
					  "seg %llu, err %d\n",
					  req->place.start.seg_id,
					  err);
				continue;
			}

			wait = &si->wait_queue[SSDFS_PEB_READ_THREAD];

			if (atomic_read(&req->private.refs_count) != 0) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("start waiting: refs_count %d\n",
					   atomic_read(&req->private.refs_count));
#endif /* CONFIG_SSDFS_DEBUG */

				res = wait_event_killable_timeout(*wait,
				    atomic_read(&req->private.refs_count) == 0,
				    SSDFS_DEFAULT_TIMEOUT);
				if (res < 0) {
					err = res;
					WARN_ON(1);
				} else if (res > 1) {
					/*
					 * Condition changed before timeout
					 */
				} else {
					/* timeout is elapsed */
					err = -ERANGE;
					WARN_ON(1);
				}
			}

			ssdfs_segment_put_object(si);

			ssdfs_request_free(req, si);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("request %d is freed\n", i);
#endif /* CONFIG_SSDFS_DEBUG */
		}

		ssdfs_segment_request_pool_init(pool);
		break;

	case SSDFS_REQ_ASYNC:
		ssdfs_segment_request_pool_init(pool);
		break;

	default:
		SSDFS_ERR("unknown request type %#x\n",
			  pool->req_type);
		return -ERANGE;
	}

	if (has_request_failed)
		return -ERANGE;

	return 0;
}

/*
 * ssdfs_update_block() - update block.
 * @fsi: pointer on shared file system object
 * @pool: segment request pool
 * @batch: dirty memory folios batch
 */
static
int ssdfs_update_block(struct ssdfs_fs_info *fsi,
		       struct ssdfs_segment_request_pool *pool,
		       struct ssdfs_dirty_folios_batch *batch,
		       struct writeback_control *wbc)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_segment_search_state seg_search;
	struct folio *folio;
	struct inode *inode;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !pool || !batch);

	if (batch->content.count == 0) {
		SSDFS_ERR("batch is empty\n");
		return -ERANGE;
	}

	SSDFS_DBG("fsi %p, pool %p, batch %p\n",
		  fsi, pool, batch);
#endif /* CONFIG_SSDFS_DEBUG */

	if (batch->processed_blks >= batch->content.count) {
		SSDFS_ERR("processed_blks %u >= batch_size %u\n",
			  batch->processed_blks,
			  batch->content.count);
		return -ERANGE;
	}

	folio = batch->content.blocks[batch->processed_blks].batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	inode = folio->mapping->host;

	err = __ssdfs_prepare_volume_extent(fsi, inode,
					    &batch->requested_extent,
					    &batch->place);
	if (err == -EAGAIN) {
		err = 0;
		SSDFS_DBG("logical extent processed partially\n");
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to prepare volume extent: "
			  "ino %llu, logical_offset %llu, "
			  "data_bytes %u, cno %llu, "
			  "parent_snapshot %llu, err %d\n",
			  batch->requested_extent.ino,
			  batch->requested_extent.logical_offset,
			  batch->requested_extent.data_bytes,
			  batch->requested_extent.cno,
			  batch->requested_extent.parent_snapshot,
			  err);
		return err;
	}

	ssdfs_segment_search_state_init(&seg_search,
					SSDFS_USER_DATA_SEG_TYPE,
					batch->place.start.seg_id,
					U64_MAX);

	si = ssdfs_grab_segment(fsi, &seg_search);
	if (unlikely(IS_ERR_OR_NULL(si))) {
		SSDFS_ERR("fail to grab segment object: "
			  "seg %llu, err %d\n",
			  batch->place.start.seg_id, err);
		return PTR_ERR(si);
	}

	if (!is_ssdfs_segment_ready_for_requests(si)) {
		err = ssdfs_wait_segment_init_end(si);
		if (unlikely(err)) {
			SSDFS_ERR("segment initialization failed: "
				  "seg %llu, err %d\n",
				  si->seg_id, err);
			return err;
		}
	}

	if (wbc->sync_mode == WB_SYNC_NONE) {
		err = ssdfs_segment_update_data_block_async(si,
						       SSDFS_REQ_ASYNC,
						       pool, batch);
	} else if (wbc->sync_mode == WB_SYNC_ALL)
		err = ssdfs_segment_update_data_block_sync(si, pool, batch);
	else
		BUG();

	if (err == -EAGAIN) {
		SSDFS_DBG("wait finishing requests in pool\n");
	} else if (unlikely(err)) {
		SSDFS_ERR("update request failed: "
			  "ino %llu, logical_offset %llu, size %u, err %d\n",
			  batch->requested_extent.ino,
			  batch->requested_extent.logical_offset,
			  batch->requested_extent.data_bytes,
			  err);
	}

	ssdfs_segment_put_object(si);

	return err;
}

/*
 * ssdfs_update_extent() - update extent.
 * @fsi: pointer on shared file system object
 * @pool: segment request pool
 * @batch: dirty memory folios batch
 */
static
int ssdfs_update_extent(struct ssdfs_fs_info *fsi,
			struct ssdfs_segment_request_pool *pool,
			struct ssdfs_dirty_folios_batch *batch,
			struct writeback_control *wbc)
{
	struct ssdfs_segment_info *si;
	struct ssdfs_segment_search_state seg_search;
	struct folio *folio;
	struct inode *inode;
	u32 batch_size;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !pool || !batch);

	if (batch->content.count == 0) {
		SSDFS_ERR("batch is empty\n");
		return -ERANGE;
	}

	SSDFS_DBG("fsi %p, pool %p, batch %p\n",
		  fsi, pool, batch);
#endif /* CONFIG_SSDFS_DEBUG */

	batch_size = batch->content.count;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("batch_size %u, batch->processed_blks %u\n",
		  batch_size,
		  batch->processed_blks);
#endif /* CONFIG_SSDFS_DEBUG */

	if (batch->processed_blks >= batch_size) {
		SSDFS_ERR("processed_blks %u >= batch_size %u\n",
			  batch->processed_blks, batch_size);
		return -ERANGE;
	}

	folio = batch->content.blocks[batch->processed_blks].batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	inode = folio->mapping->host;

	while (batch->processed_blks < batch_size) {
		err = __ssdfs_prepare_volume_extent(fsi, inode,
						    &batch->requested_extent,
						    &batch->place);
		if (err == -EAGAIN) {
			err = 0;
			SSDFS_DBG("logical extent processed partially\n");
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to prepare volume extent: "
				  "ino %llu, logical_offset %llu, "
				  "data_bytes %u, cno %llu, "
				  "parent_snapshot %llu, err %d\n",
				  batch->requested_extent.ino,
				  batch->requested_extent.logical_offset,
				  batch->requested_extent.data_bytes,
				  batch->requested_extent.cno,
				  batch->requested_extent.parent_snapshot,
				  err);
			return err;
		}

		ssdfs_segment_search_state_init(&seg_search,
						SSDFS_USER_DATA_SEG_TYPE,
						batch->place.start.seg_id,
						U64_MAX);

		si = ssdfs_grab_segment(fsi, &seg_search);
		if (unlikely(IS_ERR_OR_NULL(si))) {
			SSDFS_ERR("fail to grab segment object: "
				  "seg %llu, err %d\n",
				  batch->place.start.seg_id, err);
			return PTR_ERR(si);
		}

		if (!is_ssdfs_segment_ready_for_requests(si)) {
			err = ssdfs_wait_segment_init_end(si);
			if (unlikely(err)) {
				SSDFS_ERR("segment initialization failed: "
					  "seg %llu, err %d\n",
					  si->seg_id, err);
				return err;
			}
		}

		if (wbc->sync_mode == WB_SYNC_NONE) {
			err = ssdfs_segment_update_data_extent_async(si,
							    SSDFS_REQ_ASYNC,
							    pool, batch);
		} else if (wbc->sync_mode == WB_SYNC_ALL)
			err = ssdfs_segment_update_data_extent_sync(si,
							    pool, batch);
		else
			BUG();

		ssdfs_segment_put_object(si);

		if (err == -EAGAIN) {
			if (batch->processed_blks >= batch_size) {
				err = -ERANGE;
				SSDFS_ERR("processed_blks %u >= batch_size %u\n",
					  batch->processed_blks, batch_size);
				goto finish_update_extent;
			} else {
				err = 0;
				/* process the rest of memory pages */
				continue;
			}
		} else if (err == -ENOSPC) {
			err = -EAGAIN;
			SSDFS_DBG("wait finishing requests in pool\n");
			goto finish_update_extent;
		} else if (unlikely(err)) {
			SSDFS_ERR("update request failed: "
				  "ino %llu, logical_offset %llu, "
				  "size %u, err %d\n",
				  batch->requested_extent.ino,
				  batch->requested_extent.logical_offset,
				  batch->requested_extent.data_bytes,
				  err);
			goto finish_update_extent;
		}
	}

finish_update_extent:
	return err;
}

static
int ssdfs_issue_async_block_write_request(struct writeback_control *wbc,
					  struct ssdfs_segment_request_pool *pool,
					  struct ssdfs_dirty_folios_batch *batch)
{
	struct folio *folio;
	struct inode *inode;
	struct ssdfs_inode_info *ii;
	struct ssdfs_fs_info *fsi;
	u64 ino;
	u64 logical_offset;
	u32 data_bytes;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!wbc || !pool || !batch);

	if (batch->content.count == 0) {
		SSDFS_ERR("batch is empty\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	if (batch->processed_blks >= batch->content.count) {
		SSDFS_ERR("processed_blks %u >= batch_size %u\n",
			  batch->processed_blks,
			  batch->content.count);
		return -ERANGE;
	}

	folio = batch->content.blocks[batch->processed_blks].batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	inode = folio->mapping->host;
	ii = SSDFS_I(inode);
	fsi = SSDFS_FS_I(inode->i_sb);
	ino = inode->i_ino;
	logical_offset = batch->requested_extent.logical_offset;
	data_bytes = batch->requested_extent.data_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, logical_offset %llu, "
		  "data_bytes %u, sync_mode %#x\n",
		  ino, logical_offset, data_bytes, wbc->sync_mode);
#endif /* CONFIG_SSDFS_DEBUG */

	if (need_add_block(folio)) {
		/* ii->lock -> current data segment's lock */
		down_write(&ii->lock);
		err = ssdfs_segment_add_data_block_async(fsi, pool, batch);
		up_write(&ii->lock);
		if (err == -EAGAIN) {
			SSDFS_DBG("wait finishing requests in pool\n");
			return err;
		}
	} else {
		err = ssdfs_update_block(fsi, pool, batch, wbc);
		if (err == -EAGAIN) {
			SSDFS_DBG("wait finishing requests in pool\n");
			return err;
		}
	}

	if (err) {
		SSDFS_ERR("fail to write folio async: "
			  "ino %llu, folio_index %llu, err %d\n",
			  ino, (u64)folio->index, err);
		return err;
	}

	return 0;
}

static
int ssdfs_issue_sync_block_write_request(struct writeback_control *wbc,
					 struct ssdfs_segment_request_pool *pool,
					 struct ssdfs_dirty_folios_batch *batch)
{
	struct folio *folio;
	struct inode *inode;
	struct ssdfs_inode_info *ii;
	struct ssdfs_fs_info *fsi;
	u64 ino;
	u64 logical_offset;
	u32 data_bytes;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!wbc || !pool || !batch);

	if (batch->content.count == 0) {
		SSDFS_ERR("batch is empty\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	if (batch->processed_blks >= batch->content.count) {
		SSDFS_ERR("processed_blks %u >= batch_size %u\n",
			  batch->processed_blks,
			  batch->content.count);
		return -ERANGE;
	}

	folio = batch->content.blocks[batch->processed_blks].batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	inode = folio->mapping->host;
	ii = SSDFS_I(inode);
	fsi = SSDFS_FS_I(inode->i_sb);
	ino = inode->i_ino;
	logical_offset = batch->requested_extent.logical_offset;
	data_bytes = batch->requested_extent.data_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, logical_offset %llu, "
		  "data_bytes %u, sync_mode %#x\n",
		  ino, logical_offset, data_bytes, wbc->sync_mode);
#endif /* CONFIG_SSDFS_DEBUG */

	if (need_add_block(folio)) {
		/* ii->lock -> current data segment's lock */
		down_write(&ii->lock);
		err = ssdfs_segment_add_data_block_sync(fsi, pool, batch);
		up_write(&ii->lock);
		if (err == -EAGAIN) {
			SSDFS_DBG("wait finishing requests in pool\n");
			return err;
		}
	} else {
		err = ssdfs_update_block(fsi, pool, batch, wbc);
		if (err == -EAGAIN) {
			SSDFS_DBG("wait finishing requests in pool\n");
			return err;
		}
	}

	if (err) {
		SSDFS_ERR("fail to write folio sync: "
			  "ino %llu, folio_index %llu, err %d\n",
			  ino, (u64)folio->index, err);
		return err;
	}

	return 0;
}

static
int ssdfs_issue_async_extent_write_request(struct writeback_control *wbc,
					   struct ssdfs_segment_request_pool *pool,
					   struct ssdfs_dirty_folios_batch *batch)
{
	struct folio *folio;
	struct inode *inode;
	struct ssdfs_inode_info *ii;
	struct ssdfs_fs_info *fsi;
	u64 ino;
	u64 logical_offset;
	u32 data_bytes;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!wbc || !pool || !batch);

	if (batch->content.count == 0) {
		SSDFS_ERR("batch is empty\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	if (batch->processed_blks >= batch->content.count) {
		SSDFS_ERR("processed_blks %u >= batch_size %u\n",
			  batch->processed_blks,
			  batch->content.count);
		return -ERANGE;
	}

	folio = batch->content.blocks[batch->processed_blks].batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	inode = folio->mapping->host;
	ii = SSDFS_I(inode);
	fsi = SSDFS_FS_I(inode->i_sb);
	ino = inode->i_ino;
	logical_offset = batch->requested_extent.logical_offset;
	data_bytes = batch->requested_extent.data_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, logical_offset %llu, "
		  "data_bytes %u, sync_mode %#x\n",
		  ino, logical_offset, data_bytes, wbc->sync_mode);
#endif /* CONFIG_SSDFS_DEBUG */

	pool->fdp_write_stream = ii->fdp_write_stream;

	if (need_add_block(folio)) {
		/* ii->lock -> current data segment's lock */
		down_write(&ii->lock);
		err = ssdfs_segment_add_data_extent_async(fsi, pool, batch);
		up_write(&ii->lock);
		if (err == -EAGAIN) {
			SSDFS_DBG("wait finishing requests in pool\n");
			return err;
		}
	} else {
		err = ssdfs_update_extent(fsi, pool, batch, wbc);
		if (err == -EAGAIN) {
			SSDFS_DBG("wait finishing requests in pool\n");
			return err;
		}
	}

	if (err) {
		SSDFS_ERR("fail to write extent async: "
			  "ino %llu, folio_index %llu, err %d\n",
			  ino, (u64)folio->index, err);
		return err;
	}

	return 0;
}

static
int ssdfs_issue_sync_extent_write_request(struct writeback_control *wbc,
					struct ssdfs_segment_request_pool *pool,
					struct ssdfs_dirty_folios_batch *batch)
{
	struct folio *folio;
	struct inode *inode;
	struct ssdfs_inode_info *ii;
	struct ssdfs_fs_info *fsi;
	u64 ino;
	u64 logical_offset;
	u32 data_bytes;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!wbc || !pool || !batch);

	if (batch->content.count == 0) {
		SSDFS_ERR("batch is empty\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	if (batch->processed_blks >= batch->content.count) {
		SSDFS_ERR("processed_blks %u >= batch_size %u\n",
			  batch->processed_blks,
			  batch->content.count);
		return -ERANGE;
	}

	folio = batch->content.blocks[batch->processed_blks].batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	inode = folio->mapping->host;
	ii = SSDFS_I(inode);
	fsi = SSDFS_FS_I(inode->i_sb);
	ino = inode->i_ino;
	logical_offset = batch->requested_extent.logical_offset;
	data_bytes = batch->requested_extent.data_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, logical_offset %llu, "
		  "data_bytes %u, sync_mode %#x\n",
		  ino, logical_offset, data_bytes, wbc->sync_mode);
#endif /* CONFIG_SSDFS_DEBUG */

	pool->fdp_write_stream = ii->fdp_write_stream;

	if (need_add_block(folio)) {
		/* ii->lock -> current data segment's lock */
		down_write(&ii->lock);
		err = ssdfs_segment_add_data_extent_sync(fsi, pool, batch);
		up_write(&ii->lock);
		if (err == -EAGAIN) {
			SSDFS_DBG("wait finishing requests in pool\n");
			return err;
		}
	} else {
		err = ssdfs_update_extent(fsi, pool, batch, wbc);
		if (err == -EAGAIN) {
			SSDFS_DBG("wait finishing requests in pool\n");
			return err;
		}
	}

	if (err) {
		SSDFS_ERR("fail to write folio sync: "
			  "ino %llu, folio_index %llu, err %d\n",
			  ino, (u64)folio->index, err);
		return err;
	}

	return 0;
}

static
int ssdfs_issue_async_write_request(struct ssdfs_fs_info *fsi,
			      struct writeback_control *wbc,
			      struct ssdfs_segment_request_pool *pool,
			      struct ssdfs_dirty_folios_batch *batch,
			      int req_type)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!wbc || !pool || !batch);
#endif /* CONFIG_SSDFS_DEBUG */

	if (req_type == SSDFS_BLOCK_BASED_REQUEST) {
		err = ssdfs_issue_async_block_write_request(wbc, pool, batch);
		if (err == -EAGAIN) {
			wake_up_all(&fsi->pending_wq);

			err = ssdfs_wait_write_pool_requests_end(fsi, pool);
			if (unlikely(err)) {
				SSDFS_ERR("write request failed: err %d\n",
					  err);
				return err;
			}

			err = ssdfs_issue_async_block_write_request(wbc,
								pool, batch);
		}
	} else if (req_type == SSDFS_EXTENT_BASED_REQUEST) {
		err = ssdfs_issue_async_extent_write_request(wbc, pool, batch);
		if (err == -EAGAIN) {
			wake_up_all(&fsi->pending_wq);

			err = ssdfs_wait_write_pool_requests_end(fsi, pool);
			if (unlikely(err)) {
				SSDFS_ERR("write request failed: err %d\n",
					  err);
				return err;
			}

			err = ssdfs_issue_async_extent_write_request(wbc,
								pool, batch);
		}
	} else
		BUG();

	if (err) {
		SSDFS_ERR("fail to write async: err %d\n",
			  err);
	}

	wake_up_all(&fsi->pending_wq);

	return err;
}

static
int ssdfs_issue_sync_write_request(struct ssdfs_fs_info *fsi,
				   struct writeback_control *wbc,
				   struct ssdfs_segment_request_pool *pool,
				   struct ssdfs_dirty_folios_batch *batch,
				   int req_type)
{
	int i, j;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!wbc || !pool || !batch);
#endif /* CONFIG_SSDFS_DEBUG */

	if (req_type == SSDFS_BLOCK_BASED_REQUEST) {
		err = ssdfs_issue_sync_block_write_request(wbc, pool, batch);
		if (err == -EAGAIN) {
			wake_up_all(&fsi->pending_wq);

			/*
			 * Don't return here: the batch's folios
			 * are locked and under writeback. They have
			 * to be released below.
			 */
			err = ssdfs_wait_write_pool_requests_end(fsi, pool);
			if (unlikely(err)) {
				SSDFS_ERR("write request failed: err %d\n",
					  err);
			} else {
				err = ssdfs_issue_sync_block_write_request(wbc,
								pool, batch);
			}
		}
	} else if (req_type == SSDFS_EXTENT_BASED_REQUEST) {
		err = ssdfs_issue_sync_extent_write_request(wbc, pool, batch);
		if (err == -EAGAIN) {
			wake_up_all(&fsi->pending_wq);

			/*
			 * Don't return here: the batch's folios
			 * are locked and under writeback. They have
			 * to be released below.
			 */
			err = ssdfs_wait_write_pool_requests_end(fsi, pool);
			if (unlikely(err)) {
				SSDFS_ERR("write request failed: err %d\n",
					  err);
			} else {
				err = ssdfs_issue_sync_extent_write_request(wbc,
								pool, batch);
			}
		}
	} else
		BUG();

	if (err) {
		SSDFS_ERR("fail to write sync: err %d\n",
			  err);

		for (i = batch->processed_blks; i < batch->content.count; i++) {
			struct ssdfs_content_block *blk_state;
			u32 batch_size;

			blk_state = &batch->content.blocks[i];
			batch_size = folio_batch_count(&blk_state->batch);

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(batch_size == 0);
#endif /* CONFIG_SSDFS_DEBUG */

			for (j = 0; j < batch_size; j++) {
				struct folio *folio;

				folio = blk_state->batch.folios[j];

#ifdef CONFIG_SSDFS_DEBUG
				BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

				if (!folio_test_locked(folio)) {
					SSDFS_WARN("folio %p, folio_test_locked %#x\n",
						   folio, folio_test_locked(folio));
					ssdfs_folio_lock(folio);
				}

				/*
				 * The folio's data is dropped here, so the
				 * error has to be recorded in the mapping.
				 * Otherwise, fsync() will not report it.
				 */
				if (folio->mapping)
					mapping_set_error(folio->mapping, err);

				clear_folio_new(folio);
				folio_mark_uptodate(folio);
				folio_clear_dirty(folio);

				ssdfs_folio_unlock(folio);
				ssdfs_folio_end_writeback(fsi, U64_MAX, 0, folio);
			}
		}
	}

	wake_up_all(&fsi->pending_wq);

	return err;
}

/*
 * ssdfs_discard_dirty_folios_batch() - unlock and discard batch's folios
 * @fsi: pointer on shared file system object
 * @batch: dirty folios batch
 * @err: error of the failed write request
 *
 * This method is used to recover from a failure to submit
 * a write request for the @batch (e.g. async request
 * submission failed after every folio in the batch has
 * already been put under writeback and had its dirty bit
 * cleared by ssdfs_issue_write_request()). The blocks before
 * @batch->processed_blks belong to the submitted requests
 * already, and the requests release their folios. A folio
 * is not under writeback if the request preparation failed
 * before it was processed. Without this
 * cleanup the folios would stay locked and marked under
 * writeback forever because nothing else is going to unlock
 * them or call folio_end_writeback() on their behalf, and
 * any later attempt to write back or sync the same folios
 * would hang forever waiting on the folio lock/writeback bit.
 */
static
void ssdfs_discard_dirty_folios_batch(struct ssdfs_fs_info *fsi,
				      struct ssdfs_dirty_folios_batch *batch,
				      int err)
{
	int i, j;

	for (i = batch->processed_blks; i < batch->content.count; i++) {
		struct ssdfs_content_block *blk_state =
						&batch->content.blocks[i];
		u32 batch_size = folio_batch_count(&blk_state->batch);

		for (j = 0; j < batch_size; j++) {
			struct folio *folio = blk_state->batch.folios[j];

			if (!folio)
				continue;

			if (!folio_test_locked(folio)) {
				SSDFS_WARN("folio %p, folio_test_locked %#x\n",
					   folio, folio_test_locked(folio));
				ssdfs_folio_lock(folio);
			}

			/*
			 * The folio's data is dropped here, so the
			 * error has to be recorded in the mapping.
			 * Otherwise, fsync() will not report it.
			 */
			if (folio->mapping)
				mapping_set_error(folio->mapping, err);

			clear_folio_new(folio);
			folio_mark_uptodate(folio);
			folio_clear_dirty(folio);

			ssdfs_folio_unlock(folio);

			if (folio_test_writeback(folio))
				ssdfs_folio_end_writeback(fsi, U64_MAX,
							  0, folio);
		}
	}
}

/*
 * ssdfs_discard_writeback_folio() - unlock and discard a folio
 * @fsi: pointer on shared file system object
 * @folio: locked folio that is not added into any batch or request
 * @err: error of the failed write
 *
 * ssdfs_writepages() locks the folio and clears its dirty flag
 * before calling ->writepage(). If the folio cannot be written
 * and nobody else owns it, it has to be unlocked here.
 * Otherwise, the folio stays locked forever and the next
 * writeback or truncate of the file hangs on the folio lock.
 */
static
void ssdfs_discard_writeback_folio(struct ssdfs_fs_info *fsi,
				   struct folio *folio, int err)
{
	if (folio->mapping && err != -EROFS)
		mapping_set_error(folio->mapping, err);

	clear_folio_new(folio);
	folio_clear_dirty(folio);

	ssdfs_folio_unlock(folio);

	if (folio_test_writeback(folio))
		ssdfs_folio_end_writeback(fsi, U64_MAX, 0, folio);
}

static
int ssdfs_issue_write_request(struct writeback_control *wbc,
			      struct ssdfs_segment_request_pool *pool,
			      struct ssdfs_dirty_folios_batch *batch,
			      int req_type)
{
	struct ssdfs_fs_info *fsi;
	struct inode *inode;
	struct address_space *mapping;
	struct folio *folio;
	struct ssdfs_content_block *blk_state;
	u64 ino;
	u64 logical_offset;
	u32 data_bytes;
	u64 start_index;
	int i, j;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!wbc || !pool || !batch);

	if (batch->content.count == 0) {
		SSDFS_WARN("batch is empty\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	folio = batch->content.blocks[0].batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	inode = folio->mapping->host;
	mapping = folio->mapping;
	fsi = SSDFS_FS_I(inode->i_sb);
	ino = inode->i_ino;
	logical_offset = batch->requested_extent.logical_offset;
	data_bytes = batch->requested_extent.data_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, logical_offset %llu, "
		  "data_bytes %u, sync_mode %#x\n",
		  ino, logical_offset, data_bytes, wbc->sync_mode);

	if (logical_offset % fsi->pagesize) {
		SSDFS_ERR("logical_offset %llu, pagesize %u\n",
			  logical_offset, fsi->pagesize);
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < batch->content.count; i++) {
		size_t block_bytes = 0;
		pgoff_t index;
		pgoff_t last_folio_index;

		blk_state = &batch->content.blocks[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(folio_batch_count(&blk_state->batch) == 0);
#endif /* CONFIG_SSDFS_DEBUG */

		for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
			folio = blk_state->batch.folios[j];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);

			SSDFS_DBG("folio_index %llu\n",
				  (u64)folio->index);
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_folio_start_writeback(fsi, U64_MAX,
						    logical_offset, folio);
			ssdfs_clear_dirty_folio(folio);

			block_bytes += folio_size(folio);
		}

		if (block_bytes != fsi->pagesize) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("ino %llu, logical_offset %llu, "
				  "data_bytes %u, blk_index %d, "
				  "block_bytes %zu, pagesize %u\n",
				  ino, logical_offset, data_bytes, i,
				  block_bytes, fsi->pagesize);
#endif /* CONFIG_SSDFS_DEBUG */

			last_folio_index = folio_batch_count(&blk_state->batch);

			if (last_folio_index == 0) {
				err = -ERANGE;
				SSDFS_ERR("empty block: blk_index %d\n", i);
				goto discard_batch;
			}

			folio = blk_state->batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			start_index = logical_offset + (i * fsi->pagesize);
			start_index >>= PAGE_SHIFT;
			index = folio->index;

			if (start_index != index) {
				err = -ERANGE;
				SSDFS_WARN("block batch hasn't first folio: "
					   "ino %llu, logical_offset %llu, "
					   "data_bytes %u, blk_index %d, "
					   "block_bytes %zu, pagesize %u, "
					   "start_index %llu, index %lu\n",
					   ino, logical_offset, data_bytes, i,
					   block_bytes, fsi->pagesize,
					   start_index, index);
				goto discard_batch;
			}

			last_folio_index--;

			folio = blk_state->batch.folios[last_folio_index];

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

			while (block_bytes < fsi->pagesize) {
				pgoff_t mem_pages_per_folio =
						folio_size(folio) / PAGE_SIZE;

				last_folio_index = folio->index;
				last_folio_index += mem_pages_per_folio;

				folio = filemap_get_folio(mapping,
							   last_folio_index);
				ssdfs_pagecache_account_folio(fsi, folio);
				if (IS_ERR(folio) && PTR_ERR(folio) == -ENOENT) {
					unsigned int nofs_flags;

					/*
					 * Writeback context: the page cache
					 * allocation must not recurse into
					 * the file system.
					 */
					nofs_flags = memalloc_nofs_save();
					folio = filemap_grab_folio(mapping,
							    last_folio_index);
					memalloc_nofs_restore(nofs_flags);
					ssdfs_pagecache_account_folio(fsi, folio);
					if (!folio) {
						err = -ERANGE;
						SSDFS_ERR("empty folio: "
							  "folio_index %lu\n",
							  last_folio_index);
						goto discard_batch;
					} else if (IS_ERR(folio)) {
						err = PTR_ERR(folio);
						SSDFS_ERR("fail to grab folio: "
							  "folio_index %lu, err %d\n",
							  last_folio_index,
							  err);
						goto discard_batch;
					}

					__ssdfs_memzero_folio(folio, 0,
							      folio_size(folio),
							      folio_size(folio));

					ssdfs_account_locked_folio(folio);
					folio_mark_uptodate(folio);
					folio_mark_dirty(folio);
					ssdfs_folio_start_writeback(fsi, U64_MAX,
								    logical_offset, folio);
					ssdfs_clear_dirty_folio(folio);
					folio_batch_add(&blk_state->batch,
							folio);
					/*
					 * The folio is locked and under writeback
					 * till the request's end. The page cache
					 * keeps the folio. Drop the reference
					 * of lookup because nobody releases it.
					 */
					ssdfs_pagecache_folio_put(fsi, folio);
				} else if (IS_ERR(folio)) {
					err = PTR_ERR(folio);
					SSDFS_ERR("fail to get folio: "
						  "folio_index %lu, err %d\n",
						  last_folio_index, err);
					goto discard_batch;
				} else {
					if (!folio_test_locked(folio))
						ssdfs_folio_lock(folio);
					else
						ssdfs_account_locked_folio(folio);

					folio_mark_uptodate(folio);
					folio_mark_dirty(folio);
					ssdfs_folio_start_writeback(fsi, U64_MAX,
								    logical_offset, folio);
					ssdfs_clear_dirty_folio(folio);
					folio_batch_add(&blk_state->batch,
							folio);
					/* drop the reference of lookup */
					ssdfs_pagecache_folio_put(fsi, folio);
				}

				block_bytes += folio_size(folio);
			}
		}
	}

	/*
	 * The tail folios of partially dirty logical blocks have been
	 * added into the batch. But the requested extent finishes at the
	 * end of the last dirty folio. As a result, the flush logic stores
	 * only the requested bytes of logical block and the rest of
	 * the block (tail folios) is lost (zeroed on the volume).
	 * The requested extent has to cover all logical blocks of the batch
	 * (but not beyond the file's size).
	 */
	{
		u64 requested_end = logical_offset + data_bytes;
		u64 extent_end = logical_offset +
				 ((u64)batch->content.count * fsi->pagesize);
		u64 file_size = i_size_read(inode);

		if (extent_end > file_size)
			extent_end = max_t(u64, file_size, requested_end);

		if (extent_end > requested_end) {
			BUG_ON((extent_end - logical_offset) >= U32_MAX);
			data_bytes = (u32)(extent_end - logical_offset);
			batch->requested_extent.data_bytes = data_bytes;
		}
	}

	if (wbc->sync_mode == WB_SYNC_NONE) {
		err = ssdfs_issue_async_write_request(fsi, wbc, pool,
							batch, req_type);
		if (err) {
			SSDFS_ERR("fail to write async: "
				  "ino %llu, err %d\n",
				  ino, err);
			ssdfs_discard_dirty_folios_batch(fsi, batch, err);
			goto finish_issue_write_request;
		}
	} else if (wbc->sync_mode == WB_SYNC_ALL) {
		err = ssdfs_issue_sync_write_request(fsi, wbc, pool,
						     batch, req_type);
		if (err) {
			SSDFS_ERR("fail to write sync: "
				  "ino %llu, err %d\n",
				  ino, err);
			goto finish_issue_write_request;
		}
	} else
		BUG();

	goto finish_issue_write_request;

discard_batch:
	/*
	 * The request has not been submitted. The batch's folios
	 * are locked, and some of them are under writeback already.
	 */
	ssdfs_discard_dirty_folios_batch(fsi, batch, err);

finish_issue_write_request:
	if (unlikely(err)) {
		for (i = 0; i < batch->content.count; i++) {
			blk_state = &batch->content.blocks[i];

			for (j = 0; j < folio_batch_count(&blk_state->batch); j++) {
				folio = blk_state->batch.folios[j];

				if (!folio)
					continue;

				SSDFS_ERR("BLK[%d][%d] folio_index %llu, folio_size %zu\n",
					  i, j,
					  (u64)folio->index,
					  folio_size(folio));
			}

		}
	}

	ssdfs_dirty_folios_batch_init(batch);

	return err;
}

static
int __ssdfs_writepages(struct folio *folio, u32 len,
			struct writeback_control *wbc,
			struct ssdfs_segment_request_pool *pool,
			struct ssdfs_dirty_folios_batch *batch)
{
	struct inode *inode = folio->mapping->host;
	struct address_space *mapping = folio->mapping;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	u64 ino = inode->i_ino;
	pgoff_t start_index;
	pgoff_t index = folio->index;
	loff_t logical_offset;
	bool folio_in_batch = false;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, folio_index %llu, len %u, sync_mode %#x\n",
		  ino, (u64)index, len, wbc->sync_mode);
#endif /* CONFIG_SSDFS_DEBUG */

	logical_offset = (loff_t)index << PAGE_SHIFT;

try_add_folio_into_request:
	if (is_ssdfs_logical_extent_invalid(&batch->requested_extent)) {
		if (logical_offset % fsi->pagesize) {
			struct folio *cur_folio;
			pgoff_t cur_blk;
			pgoff_t cur_index;
			pgoff_t mem_pages_per_folio;
			u32 processed_bytes = 0;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("logical_offset %llu, pagesize %u\n",
				  logical_offset, fsi->pagesize);
#endif /* CONFIG_SSDFS_DEBUG */

			cur_blk = batch->content.count;

			start_index = logical_offset >> fsi->log_pagesize;
			start_index <<= fsi->log_pagesize;
			start_index >>= PAGE_SHIFT;

			cur_index = start_index;
			while (cur_index < index) {
				cur_folio = filemap_get_folio(mapping,
							      cur_index);
				ssdfs_pagecache_account_folio(fsi, cur_folio);
				if (IS_ERR_OR_NULL(cur_folio)) {
					err = IS_ERR(cur_folio) ?
						PTR_ERR(cur_folio) : -ERANGE;
					SSDFS_ERR("fail to get folio: "
						  "folio_index %lu, err %d\n",
						  cur_index, err);
					goto discard_batch;
				}

				if (!folio_test_locked(cur_folio))
					ssdfs_folio_lock(cur_folio);
				else
					ssdfs_account_locked_folio(cur_folio);

#ifdef CONFIG_SSDFS_DEBUG
				BUG_ON(!folio_test_uptodate(cur_folio));
#endif /* CONFIG_SSDFS_DEBUG */

				folio_mark_dirty(cur_folio);

				err =
				    ssdfs_dirty_folios_batch_add_folio(cur_folio,
									cur_blk,
									batch);
				if (err) {
					SSDFS_ERR("fail to add folio into batch: "
						  "ino %llu, folio_index %lu, err %d\n",
						  ino, index, err);
					ssdfs_folio_unlock(cur_folio);
					ssdfs_pagecache_folio_put(fsi, cur_folio);
					goto discard_batch;
				}

				/*
				 * The folio is kept locked by the batch till
				 * the write request's end. The page cache keeps
				 * the folio. Drop the reference of lookup
				 * because the request doesn't release it.
				 */
				ssdfs_pagecache_folio_put(fsi, cur_folio);

				mem_pages_per_folio =
					folio_size(cur_folio) >> PAGE_SHIFT;
				cur_index = cur_folio->index;
				cur_index += mem_pages_per_folio;

				processed_bytes += folio_size(cur_folio);

#ifdef CONFIG_SSDFS_DEBUG
				BUG_ON(cur_index > index);
#endif /* CONFIG_SSDFS_DEBUG */
			}

			logical_offset = (loff_t)start_index << PAGE_SHIFT;
			len += processed_bytes;

			err = ssdfs_dirty_folios_batch_add_folio(folio,
								 cur_blk,
								 batch);
			if (err) {
				SSDFS_ERR("fail to add folio into batch: "
					  "ino %llu, folio_index %lu, err %d\n",
					  ino, index, err);
				goto discard_batch;
			}

			folio_in_batch = true;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("logical_offset %llu, len %u\n",
				  (u64)logical_offset, len);
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_dirty_folios_batch_prepare_logical_extent(ino,
							(u64)logical_offset,
							len, 0, 0,
							batch);

			err = ssdfs_issue_write_request(wbc, pool, batch,
						    SSDFS_EXTENT_BASED_REQUEST);
			if (err)
				goto fail_write_folios;
		} else {
			err = ssdfs_dirty_folios_batch_add_folio(folio,
							 batch->content.count,
							 batch);
			if (err) {
				SSDFS_ERR("fail to add folio into batch: "
					  "ino %llu, folio_index %lu, err %d\n",
					  ino, index, err);
				goto fail_write_folios;
			}

			folio_in_batch = true;

			ssdfs_dirty_folios_batch_prepare_logical_extent(ino,
							(u64)logical_offset,
							len, 0, 0,
							batch);
		}
	} else {
		struct ssdfs_content_block *blk_state;
		struct folio *last_folio;
		u64 upper_bound = batch->requested_extent.logical_offset +
					batch->requested_extent.data_bytes;
		u32 last_blk;
		u32 last_index;

		if (batch->content.count == 0) {
			err = -ERANGE;
			SSDFS_WARN("batch is empty\n");
			goto fail_write_folios;
		}

		last_blk = batch->content.count - 1;
		blk_state = &batch->content.blocks[last_blk];

		last_index = folio_batch_count(&blk_state->batch);
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(last_index == 0);
#endif /* CONFIG_SSDFS_DEBUG */
		last_index -= 1;

		last_folio = blk_state->batch.folios[last_index];

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("logical_offset %llu, upper_bound %llu, "
			  "last_blk %u, content.count %u, "
			  "last_index %u, folio_batch_count %u\n",
			  (u64)logical_offset, upper_bound,
			  last_blk, batch->content.count,
			  last_index,
			  folio_batch_count(&blk_state->batch));

		BUG_ON(!last_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		last_index = last_folio->index;

		if (last_index == index) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("last_index %u == index %lu\n",
				  last_index, index);
#endif /* CONFIG_SSDFS_DEBUG */
			return 0;
		}

		if (logical_offset == upper_bound &&
		    can_be_merged_into_extent(last_folio, folio)) {
			pgoff_t logical_blk1, logical_blk2;
			pgoff_t cur_blk;

			logical_blk1 = last_folio->index;
			logical_blk1 <<= PAGE_SHIFT;
			logical_blk1 >>= fsi->log_pagesize;

			logical_blk2 = folio->index;
			logical_blk2 <<= PAGE_SHIFT;
			logical_blk2 >>= fsi->log_pagesize;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio can be merged into extent: "
				  "LAST FOLIO: (folio_index %lu, "
				  "logical_blk %lu), "
				  "CURRENT FOLIO: (folio_index %lu, "
				  "logical_blk %lu)\n",
				  last_folio->index,
				  logical_blk1,
				  folio->index,
				  logical_blk2);
#endif /* CONFIG_SSDFS_DEBUG */

			if (logical_blk1 == logical_blk2)
				cur_blk = last_blk;
			else
				cur_blk = batch->content.count;

			err = ssdfs_dirty_folios_batch_add_folio(folio,
								 cur_blk,
								 batch);
			if (err) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("unable to add folio: "
					  "cur_blk %lu, folio_index %lu, "
					  "err %d\n",
					  cur_blk,
					  folio->index,
					  err);
#endif /* CONFIG_SSDFS_DEBUG */

				err = ssdfs_issue_write_request(wbc,
						    pool, batch,
						    SSDFS_EXTENT_BASED_REQUEST);
				if (err)
					goto fail_write_folios;
				else
					goto try_add_folio_into_request;
			}

			folio_in_batch = true;
			batch->requested_extent.data_bytes += len;
		} else {
			err = ssdfs_issue_write_request(wbc, pool, batch,
						    SSDFS_EXTENT_BASED_REQUEST);
			if (err)
				goto fail_write_folios;
			else
				goto try_add_folio_into_request;
		}
	}

	return 0;

discard_batch:
	/*
	 * The previous folios of the logical block are in the batch
	 * already, but the requested extent hasn't been prepared.
	 * The incomplete block cannot be written. Release the folios.
	 */
	ssdfs_discard_dirty_folios_batch(fsi, batch, err);
	ssdfs_dirty_folios_batch_init(batch);

fail_write_folios:
	/*
	 * If the folio has been added into the batch, then the batch
	 * owns the folio: a failed request releases it. Otherwise,
	 * nobody else is going to unlock the folio.
	 */
	if (!folio_in_batch)
		ssdfs_discard_writeback_folio(fsi, folio, err);

	return err;
}

/* writepage function prototype */
typedef int (*ssdfs_writepagefn)(struct folio *folio, u32 len,
				 struct writeback_control *wbc,
				 struct ssdfs_segment_request_pool *pool,
				 struct ssdfs_dirty_folios_batch *batch);

/*
 * ssdfs_block_has_new_folio() - check that block's space is reserved already
 * @inode: pointer on inode object
 * @folio: folio of the logical block
 *
 * A logical block can be bigger than a folio. Space is reserved once
 * per logical block and every folio of the block is marked as new.
 * This function checks that some other folio of the same logical
 * block has been marked as new already.
 */
static
bool ssdfs_block_has_new_folio(struct inode *inode, struct folio *folio)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct folio *cur_folio;
	pgoff_t index, end_index;
	u64 blk;
	bool found = false;

	if (need_add_block(folio))
		return true;

	if (folio_size(folio) >= fsi->pagesize)
		return false;

	blk = folio_pos(folio) >> fsi->log_pagesize;
	index = (pgoff_t)((blk << fsi->log_pagesize) >> PAGE_SHIFT);
	end_index = index + (fsi->pagesize >> PAGE_SHIFT);

	while (index < end_index && !found) {
		if (index == folio->index) {
			index += folio_nr_pages(folio);
			continue;
		}

		cur_folio = filemap_get_folio(inode->i_mapping, index);
		if (IS_ERR_OR_NULL(cur_folio)) {
			index++;
			continue;
		}

		found = need_add_block(cur_folio);
		index = cur_folio->index + folio_nr_pages(cur_folio);
		folio_put(cur_folio);
	}

	return found;
}

/*
 * ssdfs_mark_block_folios_new() - mark all block's folios as new
 * @inode: pointer on inode object
 * @folio: folio of the logical block
 */
static
void ssdfs_mark_block_folios_new(struct inode *inode, struct folio *folio)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct folio *cur_folio;
	pgoff_t index, end_index;
	u64 blk;

	set_folio_new(folio);

	if (folio_size(folio) >= fsi->pagesize)
		return;

	blk = folio_pos(folio) >> fsi->log_pagesize;
	index = (pgoff_t)((blk << fsi->log_pagesize) >> PAGE_SHIFT);
	end_index = index + (fsi->pagesize >> PAGE_SHIFT);

	while (index < end_index) {
		if (index == folio->index) {
			index += folio_nr_pages(folio);
			continue;
		}

		cur_folio = filemap_get_folio(inode->i_mapping, index);
		if (IS_ERR_OR_NULL(cur_folio)) {
			index++;
			continue;
		}

		set_folio_new(cur_folio);
		index = cur_folio->index + folio_nr_pages(cur_folio);
		folio_put(cur_folio);
	}
}

/*
 * ssdfs_reserve_folio_new_blocks() - reserve space for folio's new blocks
 * @inode: pointer on inode object
 * @folio: locked folio
 * @can_wait: is it possible to wait for free space?
 *
 * Every logical block that has no allocated space yet needs
 * the space reservation (reserved_new_user_data_pages) before
 * the flush logic allocates the block. The reservation has to be
 * done when the folio becomes dirty. Otherwise, the flush logic
 * allocates the blocks that nobody has reserved, and the pool of
 * reserved pages runs out for the legitimate reservations.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOSPC     - volume hasn't free space.
 */
static
int ssdfs_reserve_folio_new_blocks(struct inode *inode,
				   struct folio *folio,
				   bool can_wait)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	loff_t i_size = i_size_read(inode);
	loff_t start = folio_pos(folio);
	loff_t end = start + folio_size(folio);
	u64 start_blk, end_blk, blk;
	u32 count = 0;
	int err;

	if (ssdfs_block_has_new_folio(inode, folio)) {
		/* space has been reserved already */
		set_folio_new(folio);
		return 0;
	}

	if (start < i_size && end > i_size)
		end = i_size;

	start_blk = start >> fsi->log_pagesize;
	end_blk = (end - 1) >> fsi->log_pagesize;

	for (blk = start_blk; blk <= end_blk; blk++) {
		if (!ssdfs_extents_tree_has_logical_block(blk, inode))
			count++;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, folio_index %lu, start_blk %llu, "
		  "end_blk %llu, new blocks %u, can_wait %#x\n",
		  inode->i_ino, folio->index, start_blk,
		  end_blk, count, can_wait);
#endif /* CONFIG_SSDFS_DEBUG */

	if (count == 0)
		return 0;

	if (can_wait) {
		err = ssdfs_reserve_free_pages(fsi, count,
						SSDFS_USER_DATA_PAGES);
	} else {
		err = ssdfs_try_reserve_free_pages(fsi, count,
						   SSDFS_USER_DATA_PAGES);
	}

	if (err)
		return err;

	ssdfs_mark_block_folios_new(inode, folio);
	return 0;
}

static
int ssdfs_writepage_wrapper(struct folio *folio,
			    struct writeback_control *wbc,
			    struct ssdfs_segment_request_pool *pool,
			    struct ssdfs_dirty_folios_batch *batch,
			    ssdfs_writepagefn writepage)
{
	struct inode *inode = folio->mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	u64 ino = inode->i_ino;
	pgoff_t index = folio->index;
	loff_t i_size = i_size_read(inode);
	pgoff_t end_index = i_size >> PAGE_SHIFT;
	int len = i_size & (folio_size(folio) - 1);
	loff_t cur_blk;
	u32 offset_inside_block;
	bool is_new_blk = false;
#ifdef CONFIG_SSDFS_DEBUG
	u32 folio_processed_bytes = 0;
	void *kaddr;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, page_index %llu, "
		  "i_size %llu, len %d\n",
		  ino, (u64)index,
		  (u64)i_size, len);
#endif /* CONFIG_SSDFS_DEBUG */

	if (inode->i_sb->s_flags & SB_RDONLY) {
		/*
		 * It means that filesystem was remounted in read-only
		 * mode because of error or metadata corruption. But we
		 * have dirty pages that try to be flushed in background.
		 * So, here we simply discard this dirty page.
		 */
		err = -EROFS;
		goto release_folio;
	}

	/* Is the page fully outside @i_size? (truncate in progress) */
	if (index > end_index) {
		err = 0;
		goto finish_write_folio;
	}

	if (is_ssdfs_file_inline(ii)) {
		size_t inline_capacity =
				ssdfs_inode_inline_file_capacity(inode);

		if (len > inline_capacity) {
			err = -ENOSPC;
			SSDFS_ERR("len %d is greater capacity %zu\n",
				  len, inline_capacity);
			goto release_folio;
		}

		ssdfs_folio_start_writeback(fsi, U64_MAX, 0, folio);

		err = __ssdfs_memcpy_from_folio(ii->inline_file,
						0, inline_capacity,
						folio,
						0, folio_size(folio),
						len);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy file's content: "
				  "err %d\n", err);
			goto release_folio;
		}

		inode_add_bytes(inode, len);

		clear_folio_new(folio);
		folio_mark_uptodate(folio);
		folio_clear_dirty(folio);

		ssdfs_folio_unlock(folio);
		ssdfs_folio_end_writeback(fsi, U64_MAX, 0, folio);

		return 0;
	}

	cur_blk = ((u64)index << PAGE_SHIFT) >> fsi->log_pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("cur_blk %llu\n", (u64)cur_blk);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!need_add_block(folio)) {
		/*
		 * The space of new block has to be reserved when the folio
		 * is dirtied (write_begin, page_mkwrite). If some path
		 * dirtied the folio without the reservation, then try
		 * to reserve the space now without waiting. The flush
		 * logic will consume the reservation for the new block.
		 */
		err = ssdfs_reserve_folio_new_blocks(inode, folio, false);
		if (unlikely(err)) {
			SSDFS_ERR("fail to reserve space for new block: "
				  "ino %llu, cur_blk %llu, err %d\n",
				  ino, (u64)cur_blk, err);
			goto release_folio;
		}

		is_new_blk = need_add_block(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("cur_blk %llu, is_new_blk %#x\n",
			  (u64)cur_blk, is_new_blk);
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	do {
		kaddr = kmap_local_folio(folio, folio_processed_bytes);
		SSDFS_DBG("PAGE DUMP: "
			  "folio_processed_bytes %u\n",
			  folio_processed_bytes);
		print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
				     kaddr,
				     PAGE_SIZE);
		SSDFS_DBG("\n");
		kunmap_local(kaddr);

		folio_processed_bytes += PAGE_SIZE;
	} while (folio_processed_bytes < folio_size(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	/* Is the page fully inside @i_size? */
	if (index < end_index) {
		err = (*writepage)(folio, folio_size(folio), wbc, pool, batch);
		if (unlikely(err)) {
			ssdfs_fs_error(inode->i_sb, __FILE__,
					__func__, __LINE__,
					"fail to write block: "
					"ino %llu, page_index %llu, err %d\n",
					ino, (u64)index, err);
			goto discard_folio;
		}
	} else if (len > 0) {
		/*
		 * The page straddles @i_size. It must be zeroed out on each and every
		 * writepage invocation because it may be mmapped. "A file is mapped
		 * in multiples of the page size. For a file that is not a multiple of
		 * the page size, the remaining memory is zeroed when mapped, and
		 * writes to that region are not written out to the file."
		 */
		folio_zero_segment(folio, len, folio_size(folio));

		err = (*writepage)(folio, len, wbc, pool, batch);
		if (unlikely(err)) {
			ssdfs_fs_error(inode->i_sb, __FILE__,
					__func__, __LINE__,
					"fail to write block: "
					"ino %llu, page_index %llu, err %d\n",
					ino, (u64)index, err);
			goto discard_folio;
		}
	} else {
		/* Write out the whole last folio (len == 0) */
		err = (*writepage)(folio, folio_size(folio), wbc, pool, batch);
		if (unlikely(err)) {
			ssdfs_fs_error(inode->i_sb, __FILE__,
					__func__, __LINE__,
					"fail to write block: "
					"ino %llu, page_index %llu, err %d\n",
					ino, (u64)index, err);
			goto discard_folio;
		}
	}

	offset_inside_block = index << PAGE_SHIFT;
	offset_inside_block %= fsi->pagesize;

	if ((offset_inside_block + folio_size(folio)) < fsi->pagesize) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("NOT WHOLE BLOCK IS PROCESSED: "
			  "ino %llu, cur_blk %llu, "
			  "page_index %llu, "
			  "offset_inside_block %u, "
			  "folio_size %zu, block_size %u\n",
			  ino, (u64)cur_blk, (u64)index,
			  offset_inside_block,
			  folio_size(folio),
			  fsi->pagesize);
#endif /* CONFIG_SSDFS_DEBUG */
		return -EAGAIN;
	}

	return 0;

finish_write_folio:
	ssdfs_folio_unlock(folio);
	return err;

release_folio:
	/*
	 * The folio hasn't been passed to ->writepage(),
	 * so nobody else is going to unlock it.
	 */
	ssdfs_discard_writeback_folio(fsi, folio, err);

discard_folio:
	/*
	 * ->writepage() has released the folio or passed it
	 * into the batch already.
	 */
	return err;
}

/*
 * The ssdfs_writepages() is called by the VM to write out pages associated
 * with the address_space object. If wbc->sync_mode is WBC_SYNC_ALL, then
 * the writeback_control will specify a range of pages that must be
 * written out.  If it is WBC_SYNC_NONE, then a nr_to_write is given
 * and that many pages should be written if possible.
 * If no ->writepages is given, then mpage_writepages is used
 * instead.  This will choose pages from the address space that are
 * tagged as DIRTY and will pass them to ->writepage.
 */
static
int ssdfs_writepages(struct address_space *mapping,
		     struct writeback_control *wbc)
{
	struct inode *inode = mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	u64 ino = inode->i_ino;
	struct ssdfs_segment_request_pool pool;
	struct ssdfs_dirty_folios_batch *batch;
	struct folio_batch fvec;
	int folios_count;
	pgoff_t index = 0;
	pgoff_t end;		/* Inclusive */
	pgoff_t done_index = 0;
	int range_whole = 0;
	xa_mark_t tag;
	int i;
	int done = 0;
	int res;
	int ret = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, nr_to_write %lu, "
		  "range_start %llu, range_end %llu, "
		  "writeback_index %llu, "
		  "wbc->range_cyclic %#x\n",
		  ino, wbc->nr_to_write,
		  (u64)wbc->range_start,
		  (u64)wbc->range_end,
		  (u64)mapping->writeback_index,
		  wbc->range_cyclic);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(inode->i_sb)))
		return -EIO;

	batch = ssdfs_dirty_folios_batch_alloc();
	if (IS_ERR_OR_NULL(batch)) {
		ret = (batch == NULL ? -ENOMEM : PTR_ERR(batch));
		SSDFS_ERR("unable to allocate dirty folios batch\n");
		return ret;
	}

	ssdfs_segment_request_pool_init(&pool);
	ssdfs_dirty_folios_batch_init(batch);

	folio_batch_init(&fvec);

	/*
	 * No folios to write?
	 */
	if (!mapping->nrpages || !mapping_tagged(mapping, PAGECACHE_TAG_DIRTY))
		goto out_writepages;

	if (wbc->range_cyclic) {
		index = mapping->writeback_index; /* prev offset */
		end = -1;
	} else {
		index = wbc->range_start >> PAGE_SHIFT;
		end = wbc->range_end >> PAGE_SHIFT;

		if (wbc->range_start == 0 && wbc->range_end == LLONG_MAX)
			range_whole = 1;
	}

	if (wbc->sync_mode == WB_SYNC_ALL || wbc->tagged_writepages) {
		tag = PAGECACHE_TAG_TOWRITE;
		tag_pages_for_writeback(mapping, index, end);
	} else
		tag = PAGECACHE_TAG_DIRTY;

	done_index = index;

	while (!done && (index <= end)) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("index %llu, end %llu, done_index %llu, "
			  "done %#x, tag %#x\n",
			  (u64)index, (u64)end, (u64)done_index, done, tag);
#endif /* CONFIG_SSDFS_DEBUG */

		folios_count = filemap_get_folios_tag(mapping, &index, end,
							tag, &fvec);
		ssdfs_pagecache_folio_ref_inc(fsi, folios_count);
		if (folios_count == 0) {
			if (!is_ssdfs_file_inline(ii) &&
			    is_ssdfs_dirty_batch_not_processed(batch)) {
				ret = ssdfs_issue_write_request(wbc,
						&pool, batch,
						SSDFS_EXTENT_BASED_REQUEST);
				if (ret < 0) {
					SSDFS_ERR("ino %llu, nr_to_write %lu, "
						  "range_start %llu, "
						  "range_end %llu, "
						  "writeback_index %llu, "
						  "wbc->range_cyclic %#x, "
						  "index %llu, end %llu, "
						  "done_index %llu\n",
						  ino, wbc->nr_to_write,
						  (u64)wbc->range_start,
						  (u64)wbc->range_end,
						  (u64)mapping->writeback_index,
						  wbc->range_cyclic,
						  (u64)index, (u64)end,
						  (u64)done_index);
					goto out_writepages;
				}
			}

			break;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("FOUND: folios_count %d\n", folios_count);
#endif /* CONFIG_SSDFS_DEBUG */

		for (i = 0; i < folios_count; i++) {
			struct folio *folio = fvec.folios[i];
			unsigned long nr;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, index %d, "
				  "folio->index %ld, end %llu\n",
				  folio, i, folio->index, (u64)end);
#endif /* CONFIG_SSDFS_DEBUG */

			ret = 0;

			/*
			 * At this point, the page may be truncated or
			 * invalidated (changing page->mapping to NULL), or
			 * even swizzled back from swapper_space to tmpfs file
			 * mapping. However, page->index will not change
			 * because we have a reference on the page.
			 */
			if (folio->index > end) {
				/*
				 * can't be range_cyclic (1st pass) because
				 * end == -1 in that case.
				 */
				done = 1;
				break;
			}

			done_index = folio->index + 1;

			if (!folio_trylock(folio)) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("folio %p, index %d, folio->index %ld, "
					  "is already locked by write path\n",
					  folio, i, folio->index);
#endif /* CONFIG_SSDFS_DEBUG */
				if (wbc->sync_mode != WB_SYNC_ALL)
					continue;
				ssdfs_folio_lock(folio);
			} else {
				ssdfs_account_locked_folio(folio);
			}

			/*
			 * Page truncated or invalidated. We can freely skip it
			 * then, even for data integrity operations: the page
			 * has disappeared concurrently, so there could be no
			 * real expectation of this data interity operation
			 * even if there is now a new, dirty page at the same
			 * pagecache address.
			 */
			if (unlikely(folio->mapping != mapping)) {
continue_unlock:
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("UNLOCK FOLIO: index %ld\n",
					  folio->index);
#endif /* CONFIG_SSDFS_DEBUG */
				ssdfs_folio_unlock(folio);
				continue;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, index %d, folio->index %ld, "
				  "folio_test_locked %#x, "
				  "folio_test_dirty %#x, "
				  "folio_test_writeback %#x\n",
				  folio, i, folio->index,
				  folio_test_locked(folio),
				  folio_test_dirty(folio),
				  folio_test_writeback(folio));
#endif /* CONFIG_SSDFS_DEBUG */

			if (!folio_test_dirty(folio)) {
				/* someone wrote it for us */
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("FOLIO IS NOT DIRTY: index %ld\n",
					  folio->index);
#endif /* CONFIG_SSDFS_DEBUG */
				goto continue_unlock;
			}

			if (folio_test_writeback(folio)) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("FOLIO IS UNDER WRITEBACK: "
					  "index %ld\n",
					  folio->index);
#endif /* CONFIG_SSDFS_DEBUG */

				if (wbc->sync_mode != WB_SYNC_NONE) {
#ifdef CONFIG_SSDFS_DEBUG
					SSDFS_DBG("WAIT WRITEBACK: "
						  "folio_index %ld\n",
						  folio->index);
#endif /* CONFIG_SSDFS_DEBUG */
					folio_wait_writeback(folio);
				} else
					goto continue_unlock;
			}

			BUG_ON(folio_test_writeback(folio));
			if (!folio_clear_dirty_for_io(folio))
				goto continue_unlock;

			ret = ssdfs_writepage_wrapper(folio, wbc,
						      &pool, batch,
						      __ssdfs_writepages);
			nr = folio_nr_pages(folio);

			if (ret) {
				if (ret == -EAGAIN) {
					/*
					 * Not all folios of the logical block
					 * is processed: continue processing folios
					 */
					done_index = folio->index + nr;
				} else if (ret == -EROFS) {
					/*
					 * continue to discard folios
					 */
					done_index = folio->index + nr;
				} else {
					/*
					 * done_index is set past this page,
					 * so media errors will not choke
					 * background writeout for the entire
					 * file. This has consequences for
					 * range_cyclic semantics (ie. it may
					 * not be suitable for data integrity
					 * writeout).
					 */
					done_index = folio->index + nr;
					done = 1;
					break;
				}
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, index %d, folio->index %ld, "
				  "folio_test_locked %#x, "
				  "folio_test_dirty %#x, "
				  "folio_test_writeback %#x\n",
				  folio, i, folio->index,
				  folio_test_locked(folio),
				  folio_test_dirty(folio),
				  folio_test_writeback(folio));
#endif /* CONFIG_SSDFS_DEBUG */

			/*
			 * We stop writing back only if we are not doing
			 * integrity sync. In case of integrity sync we have to
			 * keep going until we have written all the pages
			 * we tagged for writeback prior to entering this loop.
			 */
			wbc->nr_to_write -= nr;
			if (wbc->nr_to_write <= 0 &&
			    wbc->sync_mode == WB_SYNC_NONE) {
				done = 1;
				break;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("wbc->nr_to_write %lu, "
				  "wbc->sync_mode %#x, "
				  "done_index %llu, "
				  "done %#x\n",
				  wbc->nr_to_write,
				  wbc->sync_mode,
				  (u64)done_index,
				  done);
#endif /* CONFIG_SSDFS_DEBUG */
		}

		if (ret != -EAGAIN &&
		    !is_ssdfs_file_inline(ii) &&
		    is_ssdfs_dirty_batch_not_processed(batch)) {
			/*
			 * Keep the error of the failed folio. The batch
			 * contains the folios before the failed one.
			 */
			res = ssdfs_issue_write_request(wbc, &pool, batch,
						SSDFS_EXTENT_BASED_REQUEST);
			if (!ret)
				ret = res;

			if (res < 0) {
				SSDFS_ERR("ino %llu, nr_to_write %lu, "
					  "range_start %llu, range_end %llu, "
					  "writeback_index %llu, "
					  "wbc->range_cyclic %#x, "
					  "index %llu, end %llu, "
					  "done_index %llu\n",
					  ino, wbc->nr_to_write,
					  (u64)wbc->range_start,
					  (u64)wbc->range_end,
					  (u64)mapping->writeback_index,
					  wbc->range_cyclic,
					  (u64)index, (u64)end,
					  (u64)done_index);
				goto out_writepages;
			}
		}

		index = done_index;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("index %llu, end %llu, nr_to_write %lu\n",
			  (u64)index, (u64)end, wbc->nr_to_write);
#endif /* CONFIG_SSDFS_DEBUG */

		/*
		 * filemap_get_folios_tag() returns the folios with
		 * the elevated reference count. The processed folios
		 * are kept by the page cache: they are locked or
		 * under writeback till the requests' end.
		 */
		ssdfs_pagecache_folio_batch_release(fsi, &fvec);
		cond_resched();
	};

	/*
	 * The loop can stop in the middle of a logical block
	 * (ret == -EAGAIN): nr_to_write is exhausted, or the rest of
	 * the block is beyond the range's end. The block's folios
	 * are locked in the batch. Issue the batch: the request
	 * preparation adds the rest of the block from the page cache.
	 * Otherwise, the folios stay locked forever.
	 */
	if (!is_ssdfs_file_inline(ii) &&
	    is_ssdfs_dirty_batch_not_processed(batch)) {
		res = ssdfs_issue_write_request(wbc, &pool, batch,
					SSDFS_EXTENT_BASED_REQUEST);
		if (res < 0) {
			SSDFS_ERR("fail to issue write request: "
				  "ino %llu, err %d\n",
				  ino, res);
			ret = res;
		}
	}

	if (ret == -EAGAIN)
		ret = 0;

	/*
	 * If we hit the last page and there is more work to be done: wrap
	 * back the index back to the start of the file for the next
	 * time we are called.
	 */
	if (wbc->range_cyclic && !done)
		done_index = 0;

out_writepages:
	/*
	 * The requests of the pool are in the queues already.
	 * Flush threads still process them, even if writeback
	 * has failed. So, it needs to wait the end of requests
	 * processing before freeing them. Otherwise, the flush
	 * thread finishes the freed request.
	 */
	res = ssdfs_wait_write_pool_requests_end(fsi, &pool);
	if (unlikely(res)) {
		SSDFS_ERR("finish write request failed: "
			  "ino %llu, err %d\n", ino, res);

		if (!ret)
			ret = res;
	}

	ssdfs_pagecache_folio_batch_release(fsi, &fvec);

	if (wbc->range_cyclic || (range_whole && wbc->nr_to_write > 0))
		mapping->writeback_index = done_index;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, nr_to_write %lu, "
		  "range_whole %d, done_index %llu, done %#x, "
		  "range_start %llu, range_end %llu, "
		  "writeback_index %llu\n",
		  ino, wbc->nr_to_write,
		  range_whole, (u64)done_index, done,
		  (u64)wbc->range_start,
		  (u64)wbc->range_end,
		  (u64)mapping->writeback_index);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_dirty_folios_batch_free(batch);

	return ret;
}

static void ssdfs_write_failed(struct address_space *mapping, loff_t to)
{
	struct inode *inode = mapping->host;

	if (to > inode->i_size)
		truncate_pagecache(inode, inode->i_size);
}

static inline
struct folio *ssdfs_get_block_folio(struct file *file,
				    struct address_space *mapping,
				    pgoff_t index,
				    fgf_t extra_fgp)
{
	struct inode *inode = mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct folio *folio = NULL;
	fgf_t fgp_flags = FGP_WRITEBEGIN;
	unsigned int nofs_flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, index %lu\n",
		  inode->i_ino, index);
#endif /* CONFIG_SSDFS_DEBUG */

	folio = filemap_lock_folio(mapping, index);
	ssdfs_pagecache_account_folio(fsi, folio);
	if (!folio || IS_ERR(folio)) {
		fgp_flags |= fgf_set_order(fsi->pagesize) | extra_fgp;

		nofs_flags = memalloc_nofs_save();
		folio = __filemap_get_folio(mapping, index, fgp_flags,
					    mapping_gfp_mask(mapping));
		ssdfs_pagecache_account_folio(fsi, folio);
		memalloc_nofs_restore(nofs_flags);
	}

	if (!folio) {
		SSDFS_ERR("fail to grab folio: index %lu\n",
			  index);
		return ERR_PTR(-ENOMEM);
	} else if (IS_ERR(folio)) {
		SSDFS_ERR("fail to grab folio: index %lu, err %ld\n",
			  index, PTR_ERR(folio));
		return folio;
	}

	if (extra_fgp & FGP_DONTCACHE)
		__folio_set_dropbehind(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d, folio_index %lu, "
		  "folio_size %zu, page_size %u, "
		  "fgp_flags %#x, order %u\n",
		  folio, folio_ref_count(folio),
		  folio->index, folio_size(folio),
		  fsi->pagesize, fgp_flags,
		  FGF_GET_ORDER(fgp_flags));

	SSDFS_DBG("folio->index %ld, "
		  "folio_test_locked %#x, "
		  "folio_test_uptodate %#x, "
		  "folio_test_dirty %#x, "
		  "folio_test_writeback %#x\n",
		  folio->index,
		  folio_test_locked(folio),
		  folio_test_uptodate(folio),
		  folio_test_dirty(folio),
		  folio_test_writeback(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_account_locked_folio(folio);

	return folio;
}

static
int ssdfs_process_whole_block(struct file *file,
			      struct address_space *mapping,
			      struct folio *requested_folio,
			      loff_t pos, u32 len,
			      bool is_new_blk,
			      fgf_t extra_fgp)
{
	struct inode *inode = mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct folio *cur_folio;
	struct folio_batch fbatch;
	pgoff_t index;
	unsigned start;
	unsigned end;
	loff_t logical_offset;
	u32 processed_bytes = 0;
	bool need_read_block = false;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!requested_folio);

	SSDFS_DBG("ino %llu, pos %llu, len %u\n",
		  inode->i_ino, pos, len);
#endif /* CONFIG_SSDFS_DEBUG */

	folio_batch_init(&fbatch);

	logical_offset = (loff_t)requested_folio->index << PAGE_SHIFT;
	logical_offset >>= fsi->log_pagesize;
	logical_offset <<= fsi->log_pagesize;

	index = logical_offset >> PAGE_SHIFT;

	while (processed_bytes < fsi->pagesize) {
		if (index == requested_folio->index) {
			cur_folio = requested_folio;
		} else {
			cur_folio = ssdfs_get_block_folio(file, mapping,
							   index, extra_fgp);
			if (unlikely(IS_ERR_OR_NULL(cur_folio))) {
				err = IS_ERR(cur_folio) ?
						PTR_ERR(cur_folio) : -ERANGE;
				SSDFS_ERR("fail to get block's folio: "
					  "index %lu, err %d\n",
					  index, err);
				goto release_folios;
			}

			if (is_new_blk)
				set_folio_new(cur_folio);
		}

		if (folio_test_uptodate(cur_folio)) {
			folio_batch_add(&fbatch, cur_folio);
			goto check_next_folio;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("logical_offset %llu, inode_size %llu\n",
			  logical_offset, (u64)i_size_read(inode));
#endif /* CONFIG_SSDFS_DEBUG */

		start = offset_in_folio(cur_folio, logical_offset);
		end = folio_size(cur_folio) - start;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start %u, end %u, "
			  "len %u, processed_bytes %u, "
			  "folio_size %zu\n",
			  start, end, len, processed_bytes,
			  folio_size(cur_folio));

		BUG_ON(processed_bytes > fsi->pagesize);
#endif /* CONFIG_SSDFS_DEBUG */

		if ((logical_offset & PAGE_MASK) >= i_size_read(inode)) {
			/* Reading beyond i_size is simple: memset to zero */
			folio_zero_segments(cur_folio, 0, start, end,
					    folio_size(cur_folio));
			folio_mark_uptodate(cur_folio);
			flush_dcache_folio(cur_folio);
		} else if (len >= (folio_size(cur_folio) + processed_bytes)) {
			folio_zero_segments(cur_folio, 0, start, end,
					    folio_size(cur_folio));
			folio_mark_uptodate(cur_folio);
			flush_dcache_folio(cur_folio);
		} else {
			need_read_block = true;
		}

		folio_batch_add(&fbatch, cur_folio);

check_next_folio:
		processed_bytes += folio_size(cur_folio);
		index += folio_size(cur_folio) >> PAGE_SHIFT;
	}

	if (need_read_block) {
		err = ssdfs_read_block_nolock(file, &fbatch,
						SSDFS_CURRENT_THREAD_READ);
		if (unlikely(err)) {
			SSDFS_ERR("fail to read folio: "
				  "index %lu, err %d\n",
				  index, err);
			goto release_folios;
		}
	}

release_folios:
	for (i = 0; i < folio_batch_count(&fbatch); i++) {
		cur_folio = fbatch.folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!cur_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		/*
		 * The requested folio is returned to the caller locked
		 * and with the reference. The rest of block's folios
		 * have been received by ssdfs_get_block_folio() locked
		 * and with the elevated reference count.
		 */
		if (cur_folio != requested_folio) {
			ssdfs_folio_unlock(cur_folio);
			ssdfs_pagecache_folio_put(fsi, cur_folio);
		}
	}

	return err;
}

static
int ssdfs_write_begin_inline_file(struct file *file,
				  struct address_space *mapping,
				  loff_t pos, unsigned len,
				  struct folio **foliop, void **fsdata)
{
	struct inode *inode = mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	struct folio *first_folio;
	pgoff_t index = pos >> PAGE_SHIFT;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, pos %llu, len %u\n",
		  inode->i_ino, pos, len);

	if (!can_file_be_inline(inode, i_size_read(inode))) {
		SSDFS_ERR("not inline file: "
			  "ino %llu, pos %llu, "
			  "len %u, file size %llu\n",
			  inode->i_ino, pos, len,
			  (u64)i_size_read(inode));
		return -EINVAL;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	if (!ii->inline_file) {
		err = ssdfs_allocate_inline_file_buffer(inode);
		if (unlikely(err)) {
			SSDFS_ERR("fail to allocate inline buffer\n");
			return -EAGAIN;
		}

		/*
		 * TODO: pre-fetch file's content in buffer
		 *       (if inode size > 256 bytes)
		 */
	}

	atomic_or(SSDFS_INODE_HAS_INLINE_FILE,
		  &SSDFS_I(inode)->private_flags);

	first_folio = ssdfs_get_block_folio(file, mapping, index, 0);
	if (!first_folio) {
		SSDFS_ERR("fail to grab folio: index %lu\n",
			  index);
		return -ENOMEM;
	} else if (IS_ERR(first_folio)) {
		SSDFS_ERR("fail to grab folio: index %lu, err %ld\n",
			  index, PTR_ERR(first_folio));
		return PTR_ERR(first_folio);
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  first_folio, folio_ref_count(first_folio));
#endif /* CONFIG_SSDFS_DEBUG */

	*foliop = first_folio;

	if ((len == fsi->pagesize) || folio_test_uptodate(first_folio))
		return 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pos %llu, inode_size %llu\n",
		  pos, (u64)i_size_read(inode));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_process_whole_block(file, mapping, first_folio,
					pos, len, false, 0);
	if (unlikely(err)) {
		SSDFS_ERR("fail to process thw whole block: "
			  "ino %llu, pos %llu, len %u, err %d\n",
			  inode->i_ino, pos, len, err);
		return err;
	}

	return 0;
}

static
struct folio *ssdfs_write_begin_logical_block(struct file *file,
					      struct address_space *mapping,
					      loff_t pos, u32 len,
					      fgf_t extra_fgp)
{
	struct inode *inode = mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct folio *first_folio;
	pgoff_t index = pos >> PAGE_SHIFT;
	loff_t cur_blk;
	u64 last_blk = U64_MAX;
	bool is_new_blk = false;
#ifdef CONFIG_SSDFS_DEBUG
	u64 free_blocks = 0;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, pos %llu, len %u\n",
		  inode->i_ino, pos, len);
#endif /* CONFIG_SSDFS_DEBUG */

	atomic_and(~SSDFS_INODE_HAS_INLINE_FILE,
		   &SSDFS_I(inode)->private_flags);

	if (can_file_be_inline(inode, i_size_read(inode))) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("change from inline to regular file\n");
#endif /* CONFIG_SSDFS_DEBUG */

		len = pos + len;
		pos = 0;
		last_blk = U64_MAX;
	} else if (i_size_read(inode) > 0) {
		last_blk = (i_size_read(inode) - 1) >>
					fsi->log_pagesize;
	}

	cur_blk = pos >> fsi->log_pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("cur_blk %llu, last_blk %llu, index %llu\n",
		  (u64)cur_blk, (u64)last_blk, (u64)index);
#endif /* CONFIG_SSDFS_DEBUG */

	first_folio = ssdfs_get_block_folio(file, mapping, index, extra_fgp);
	if (!first_folio) {
		SSDFS_ERR("fail to grab folio: index %lu\n",
			  index);
		return ERR_PTR(-ENOMEM);
	} else if (IS_ERR(first_folio)) {
		SSDFS_ERR("fail to grab folio: index %lu, err %ld\n",
			  index, PTR_ERR(first_folio));
		return first_folio;
	}

	if (need_add_block(first_folio)) {
		/* space of the block has been reserved already */
		is_new_blk = true;
	} else if (last_blk >= U64_MAX) {
		is_new_blk = true;
	} else if (cur_blk > last_blk) {
		is_new_blk = true;
	} else if (folio_test_dirty(first_folio)) {
		/*
		 * The dirty folio has been checked when it was
		 * dirtied. It is not new block, otherwise,
		 * the folio would have been marked as new.
		 */
		is_new_blk = false;
	} else {
		/*
		 * The uptodate folio can be the hole's folio
		 * (for example, after the read of a hole).
		 * So, check the extents tree in any case.
		 */
		is_new_blk = !ssdfs_extents_tree_has_logical_block(cur_blk,
								   inode);
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("cur_blk %llu, is_new_blk %#x\n",
		  (u64)cur_blk, is_new_blk);
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_new_blk) {
		if (!ssdfs_block_has_new_folio(inode, first_folio)) {
			err = ssdfs_reserve_free_pages(fsi, 1,
						SSDFS_USER_DATA_PAGES);
		}

#ifdef CONFIG_SSDFS_DEBUG
		spin_lock(&fsi->volume_state_lock);
		free_blocks = fsi->free_pages;
		spin_unlock(&fsi->volume_state_lock);

		SSDFS_DBG("free_blocks %llu, err %d\n",
			  free_blocks, err);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err) {
			ssdfs_folio_unlock(first_folio);
			ssdfs_pagecache_folio_put(fsi, first_folio);

			ssdfs_write_failed(mapping, pos);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  first_folio, folio_ref_count(first_folio));
			SSDFS_DBG("volume hasn't free space\n");
#endif /* CONFIG_SSDFS_DEBUG */

			return ERR_PTR(err);
		}

		ssdfs_mark_block_folios_new(inode, first_folio);
	}

	if (pos % folio_size(first_folio)) {
		if (folio_test_uptodate(first_folio))
			return first_folio;
	}

	err = ssdfs_process_whole_block(file, mapping, first_folio,
					pos, len, is_new_blk, extra_fgp);
	if (unlikely(err)) {
		SSDFS_ERR("fail to process the whole block: "
			  "ino %llu, pos %llu, len %u, err %d\n",
			  inode->i_ino, pos, len, err);
		/*
		 * The caller doesn't receive the folio in the case
		 * of error. So, nobody else is going to unlock
		 * and release the folio.
		 */
		ssdfs_folio_unlock(first_folio);
		ssdfs_pagecache_folio_put(fsi, first_folio);
		ssdfs_write_failed(mapping, pos + len);
		return ERR_PTR(err);
	}

	return first_folio;
}

/*
 * The ssdfs_write_begin() is called by the generic
 * buffered write code to ask the filesystem to prepare
 * to write len bytes at the given offset in the file.
 */
static
int ssdfs_write_begin(const struct kiocb *iocb,
		      struct address_space *mapping,
		      loff_t pos, unsigned len,
		      struct folio **foliop, void **fsdata)
{
	struct file *file;
	struct inode *inode = mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct folio *first_folio = NULL;
	fgf_t extra_fgp = 0;
	loff_t cur_pos, next_pos;
	loff_t start_blk, end_blk, cur_blk;
	u32 processed_bytes = 0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, pos %llu, len %u\n",
		  inode->i_ino, pos, len);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(inode->i_sb)))
		return -EIO;

	if (inode->i_sb->s_flags & SB_RDONLY)
		return -EROFS;

	/*
	 * iocb may be NULL when called from the quota write path
	 * (ssdfs_quota_write) or from page_symlink() (ssdfs_symlink).
	 * In that case file is also NULL; the downstream helpers
	 * (ssdfs_get_block_folio, ssdfs_read_block_nolock) derive
	 * everything they need from mapping->host instead.
	 */
	if (iocb) {
		file = iocb->ki_filp;

		if (iocb->ki_flags & IOCB_DONTCACHE)
			extra_fgp = FGP_DONTCACHE;
	} else {
		file = NULL;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, large_folios_support %#x\n",
		  inode->i_ino,
		  mapping_large_folio_support(mapping));
#endif /* CONFIG_SSDFS_DEBUG */

	if (!can_file_be_inline(inode, i_size_read(inode))) {
		/*
		 * Process as regular file
		 */
		goto try_regular_write;
	} else if (can_file_be_inline(inode, pos + len)) {
		err = ssdfs_write_begin_inline_file(file, mapping,
						    pos, len,
						    foliop, fsdata);
		if (err == -EAGAIN) {
			/*
			 * Process as regular file
			 */
			err = 0;
			goto try_regular_write;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to process inline file: "
				  "ino %llu, pos %llu, len %u, err %d\n",
				  inode->i_ino, pos, len, err);
			goto finish_write_begin;
		} else
			goto finish_write_begin;
	} else {
try_regular_write:
		err = ssdfs_wait_for_flush_capacity(fsi);
		if (err)
			goto finish_write_begin;

		cur_pos = pos;
		start_blk = pos >> fsi->log_pagesize;
		end_blk = (pos + len + fsi->pagesize - 1) >> fsi->log_pagesize;

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(start_blk == end_blk);
#endif /* CONFIG_SSDFS_DEBUG */

		for (cur_blk = start_blk; cur_blk < end_blk; cur_blk++) {
			struct folio *folio;
			u32 cur_len;

#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(processed_bytes > len);
#endif /* CONFIG_SSDFS_DEBUG */

			next_pos = (cur_blk + 1) << fsi->log_pagesize;
			cur_len = min_t(u32, len - processed_bytes,
						next_pos - cur_pos);

			folio = ssdfs_write_begin_logical_block(file,
								mapping,
								cur_pos,
								cur_len,
								extra_fgp);
			if (IS_ERR_OR_NULL(folio)) {
				err = IS_ERR(folio) ? PTR_ERR(folio) : -ERANGE;
				SSDFS_ERR("fail to process folio: "
					  "ino %llu, pos %llu, err %d\n",
					  inode->i_ino, cur_pos, err);
				goto finish_write_begin;
			}

			if (!first_folio)
				first_folio = folio;

			processed_bytes += next_pos - cur_pos;
			cur_pos = next_pos;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  first_folio,
			  folio_ref_count(first_folio));
#endif /* CONFIG_SSDFS_DEBUG */

		*foliop = first_folio;
	}

finish_write_begin:
	return err;
}

/*
 * After a successful ssdfs_write_begin(), and data copy,
 * ssdfs_write_end() must be called.
 */
static
int ssdfs_write_end(const struct kiocb *iocb,
		    struct address_space *mapping,
		    loff_t pos, unsigned len, unsigned copied,
		    struct folio *folio, void *fsdata)
{
	struct inode *inode = mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	pgoff_t index = folio->index;
	unsigned start = offset_in_folio(folio, pos);
	unsigned end = start + copied;
	loff_t old_size = i_size_read(inode);
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, pos %llu, len %u, copied %u, "
		  "index %lu, start %u, end %u, old_size %llu, "
		  "folio_size %zu, need_add_block %#x, "
		  "folio_test_dirty %#x\n",
		  inode->i_ino, pos, len, copied,
		  index, start, end, old_size,
		  folio_size(folio),
		  need_add_block(folio),
		  folio_test_dirty(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	if (copied < len) {
		/*
		 * VFS copied less data to the folio that it intended and
		 * declared in its '->write_begin()' call via the @len
		 * argument. Just tell userspace to retry the entire block.
		 */
		if (!folio_test_uptodate(folio)) {
			copied = 0;
			goto out;
		}
	}

	if (!need_add_block(folio) && !folio_test_dirty(folio)) {
		u64 folio_offset;
		u32 offset_inside_folio;

		folio_offset = (u64)folio->index << PAGE_SHIFT;
		div_u64_rem(folio_offset, fsi->pagesize, &offset_inside_folio);

		if (offset_inside_folio == 0) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("ACCOUNT UPDATED USER DATA PAGES: "
				  "ino %llu, pos %llu, len %u, "
				  "folio_index %lu\n",
				  inode->i_ino, pos, len,
				  folio->index);
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_account_updated_user_data_pages(fsi,
					SSDFS_MEM_PAGES_PER_LOGICAL_BLOCK(fsi));
		}
	}

	if (old_size < (index << PAGE_SHIFT) + end) {
		i_size_write(inode, (index << PAGE_SHIFT) + end);
		mark_inode_dirty_sync(inode);
	}

	flush_dcache_folio(folio);

	folio_mark_uptodate(folio);
	if (!folio_test_dirty(folio))
		filemap_dirty_folio(mapping, folio);

out:
	ssdfs_folio_unlock(folio);
	ssdfs_pagecache_folio_put(fsi, folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d, "
		  "folio_test_dirty %#x, folio_test_uptodate %#x\n",
		  folio, folio_ref_count(folio),
		  folio_test_dirty(folio),
		  folio_test_uptodate(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return err ? err : copied;
}

/*
 * ssdfs_direct_IO_inline_read() - DIO inline read
 * @iocb: IO control block
 * @iter: destination iov_iter for user-space
 *
 * Execute direct IO inline read.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static inline
int ssdfs_direct_IO_inline_read(struct kiocb *iocb, struct iov_iter *iter)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file->f_mapping->host;
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	void *buf;
	loff_t pos = iocb->ki_pos;
	ssize_t count = iov_iter_count(iter);
	loff_t isize = i_size_read(inode);
	size_t inline_capacity = ssdfs_inode_inline_file_capacity(inode);
	ssize_t data_bytes;
	ssize_t done = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, pos %llu, count %zu, "
		  "isize %llu, inline_capacity %zd\n",
		  inode->i_ino, pos, (size_t)count,
		  isize, inline_capacity);
#endif /* CONFIG_SSDFS_DEBUG */

	if (pos >= isize)
		return 0;

	if (pos < inline_capacity) {
		data_bytes = min_t(ssize_t, inline_capacity - pos, count);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("ii->inline_file %px, data_bytes %zd\n",
			  ii->inline_file, data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

		buf = ssdfs_file_kzalloc(data_bytes, GFP_NOFS);
		if (!buf) {
			SSDFS_ERR("fail to allocate: data_bytes %zu\n",
				  data_bytes);
			return -ENOMEM;
		}

		ssdfs_memcpy(buf, 0, data_bytes,
			     ii->inline_file, pos, inline_capacity,
			     data_bytes);
		done = copy_to_iter(buf, data_bytes, iter);
		ssdfs_file_kfree(buf);

		if (done == 0) {
			SSDFS_ERR("fail to copy data: "
				  "pos %llu, data_bytes %zd\n",
				   pos, data_bytes);
			return -EFAULT;
		}

		iocb->ki_pos += done;
	} else {
		SSDFS_ERR("read out of inline capacity: "
			  "pos %llu, inline_capacity %zu\n",
			  pos, inline_capacity);
		return -EINVAL;
	}

	return 0;
}

/*
 * ssdfs_direct_read_block() - DIO read one logical block
 * @iocb: IO control block
 * @inode: inode object
 * @pos: logical byte offset in file
 * @data_bytes: number of bytes to copy to @iter
 * @iter: destination iov_iter for user-space
 *
 * Allocates a private bounce folio (not in page cache), issues a
 * synchronous block read via ssdfs_read_block_by_current_thread(),
 * waits for completion, then copies the data to @iter.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static int ssdfs_direct_read_block(struct kiocb *iocb,
				   struct inode *inode,
				   loff_t pos, u32 data_bytes,
				   struct iov_iter *iter)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	struct ssdfs_segment_request *req = NULL;
	struct folio *folio;
	size_t copied;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, pos %llu, data_bytes %u\n",
		  inode->i_ino, pos, data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_ssdfs_file_inline(ii))
		return ssdfs_direct_IO_inline_read(iocb, iter);

	folio = ssdfs_file_alloc_folio(GFP_KERNEL | __GFP_ZERO,
					get_order(fsi->pagesize));
	if (IS_ERR_OR_NULL(folio)) {
		err = (folio == NULL ? -ENOMEM : PTR_ERR(folio));
		SSDFS_ERR("fail to allocate bounce folio: "
			  "ino %llu, pos %llu, err %d\n",
			  inode->i_ino, pos, err);
		return err;
	}

	req = ssdfs_request_alloc();
	if (IS_ERR_OR_NULL(req)) {
		err = (req == NULL ? -ENOMEM : PTR_ERR(req));
		SSDFS_ERR("fail to allocate segment request: "
			  "ino %llu, pos %llu, err %d\n",
			  inode->i_ino, pos, err);
		goto free_folio;
	}

	ssdfs_request_init(req, fsi->pagesize);
	ssdfs_get_request(req);
	req->private.flags |= SSDFS_REQ_DONT_FREE_FOLIOS;

	ssdfs_request_prepare_logical_extent(inode->i_ino,
					     (u64)pos,
					     data_bytes,
					     0, 0, req);

	ssdfs_folio_lock(folio);

	err = ssdfs_request_add_folio(folio, 0, req);
	if (err) {
		SSDFS_ERR("fail to add folio into request: "
			  "ino %llu, pos %llu, err %d\n",
			  inode->i_ino, pos, err);
		goto cleanup;
	}

	err = ssdfs_read_block_by_current_thread(fsi, inode, req);
	if (err == -ENOENT) {
		/*
		 * Block is unallocated; folio is already zeroed (GFP_ZERO).
		 * Treat as a successful read of zero bytes from sparse area.
		 */
		err = 0;
		goto copy_to_user;
	} else if (err) {
		SSDFS_ERR("fail to read block: "
			  "ino %llu, pos %llu, err %d\n",
			  inode->i_ino, pos, err);
		goto cleanup;
	}

	err = SSDFS_WAIT_COMPLETION(&req->result.wait);
	if (unlikely(err)) {
		SSDFS_ERR("read request failed: "
			  "ino %llu, pos %llu, err %d\n",
			  inode->i_ino, pos, err);
		goto cleanup;
	}

	if (req->result.err) {
		err = req->result.err;
		SSDFS_ERR("read request result failed: "
			  "ino %llu, pos %llu, err %d\n",
			  inode->i_ino, pos, err);
		goto cleanup;
	}

copy_to_user:
	copied = copy_folio_to_iter(folio, 0, data_bytes, iter);
	if (copied != data_bytes) {
		err = -EFAULT;
		SSDFS_ERR("fail to copy folio to iter: "
			  "ino %llu, pos %llu, data_bytes %u, copied %zu\n",
			  inode->i_ino, pos, data_bytes, copied);
	}

cleanup:
	ssdfs_folio_unlock(folio);
	ssdfs_put_request(req);
	ssdfs_request_free(req, NULL);

free_folio:
	ssdfs_file_free_folio(folio);
	return err;
}

/*
 * ssdfs_direct_write_block() - DIO write one logical block
 * @iocb: IO control block
 * @mapping: file address space
 * @pos: logical byte offset in file
 * @data_bytes: number of bytes to write from @iter
 * @iter: source iov_iter from user-space
 *
 * Write-through approach: temporarily places data into the page cache
 * via ssdfs_write_begin()/ssdfs_write_end(), then forces synchronous
 * writeback and invalidates the cache range so the page cache is clean
 * on return.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static int ssdfs_direct_write_block(struct kiocb *iocb,
				    struct address_space *mapping,
				    loff_t pos, u32 data_bytes,
				    struct iov_iter *iter)
{
	struct inode *inode = mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	struct folio *folio = NULL;
	void *fsdata = NULL;
	size_t copied_from_iter;
	int written;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, pos %llu, data_bytes %u\n",
		  inode->i_ino, pos, data_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_write_begin(iocb, mapping, pos, data_bytes,
				&folio, &fsdata);
	if (err) {
		SSDFS_ERR("fail to begin write: "
			  "ino %llu, pos %llu, data_bytes %u, err %d\n",
			  inode->i_ino, pos, data_bytes, err);
		return err;
	}

	if (is_ssdfs_file_inline(ii)) {
		void *buf;
		size_t inline_capacity =
			ssdfs_inode_inline_file_capacity(inode);

		buf = ssdfs_file_kzalloc(data_bytes, GFP_NOFS);
		if (!buf) {
			SSDFS_ERR("fail to allocate: data_bytes %u\n",
				  data_bytes);
			return -ENOMEM;
		}

		copied_from_iter = copy_from_iter(buf, data_bytes, iter);

		ssdfs_memcpy(ii->inline_file, pos, inline_capacity,
			     buf, 0, data_bytes,
			     data_bytes);
		ssdfs_file_kfree(buf);
	} else {
		copied_from_iter =
			copy_folio_from_iter(folio, 0, data_bytes, iter);
	}

	written = ssdfs_write_end(iocb, mapping, pos, data_bytes,
				  (unsigned)copied_from_iter, folio, fsdata);
	if (written < 0) {
		SSDFS_ERR("fail to end write: "
			  "ino %llu, pos %llu, data_bytes %u, err %d\n",
			  inode->i_ino, pos, data_bytes, written);
		return written;
	}

	if (written == 0) {
		SSDFS_ERR("zero bytes written: "
			  "ino %llu, pos %llu, data_bytes %u\n",
			  inode->i_ino, pos, data_bytes);
		return -EIO;
	}

	/* Force synchronous writeback to storage */
	err = filemap_write_and_wait_range(mapping, pos,
					   pos + fsi->pagesize - 1);
	if (err) {
		SSDFS_ERR("fail to writeback block: "
			  "ino %llu, pos %llu, err %d\n",
			  inode->i_ino, pos, err);
		return err;
	}

	/* Invalidate page cache so DIO and cache stay coherent */
	invalidate_inode_pages2_range(mapping,
				      pos >> PAGE_SHIFT,
				      (pos + fsi->pagesize - 1) >> PAGE_SHIFT);

	return written;
}

/*
 * The ssdfs_direct_IO() is called by the generic read/write
 * routines to perform direct_IO - that is IO requests which
 * bypass the page cache and transfer data directly between
 * the storage and the application's address space.
 */
static ssize_t ssdfs_direct_IO(struct kiocb *iocb, struct iov_iter *iter)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file->f_mapping->host;
	struct address_space *mapping = file->f_mapping;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	loff_t pos = iocb->ki_pos;
	ssize_t count = iov_iter_count(iter);
	ssize_t done = 0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, pos %llu, count %zu, type %#x, rw %u\n",
		  inode->i_ino, pos, (size_t)count,
		  iov_iter_type(iter),
		  (unsigned)iov_iter_rw(iter));
#endif /* CONFIG_SSDFS_DEBUG */

	if (iov_iter_rw(iter) == WRITE) {
		if (inode->i_sb->s_flags & SB_RDONLY)
			return -EROFS;

		err = ssdfs_wait_for_flush_capacity(fsi);
		if (err)
			return err;
	}

	if (iov_iter_rw(iter) == READ) {
		loff_t isize = i_size_read(inode);

		if (pos >= isize)
			return 0;

		count = min_t(ssize_t, count, isize - pos);

		/*
		 * Flush and invalidate any dirty page-cache data in this
		 * range so that the DIO read sees the latest version.
		 */
		err = filemap_write_and_wait_range(mapping, pos,
						   pos + count - 1);
		if (err)
			return err;

		invalidate_inode_pages2_range(mapping,
					      pos >> PAGE_SHIFT,
					      (pos + count - 1) >> PAGE_SHIFT);
	}

	while (done < count) {
		loff_t block_pos = pos + done;
		u32 data_bytes = (u32)min_t(ssize_t, fsi->pagesize,
					    count - done);

		if (iov_iter_rw(iter) == READ) {
			err = ssdfs_direct_read_block(iocb, inode, block_pos,
						      data_bytes, iter);
		} else {
			err = ssdfs_direct_write_block(iocb, mapping,
						       block_pos,
						       data_bytes, iter);
		}

		if (err)
			break;

		done += data_bytes;
	}

	if (done > 0) {
		iocb->ki_pos += done;
		return done;
	}

	return err;
}

/*
 * ssdfs_issue_fsync_requests() - send FSYNC requests into segment's PEBs
 * @fsi: pointer on shared file system object
 * @si: user data segment object
 *
 * This method sends FSYNC request into every PEB of the segment
 * that has requests in create/update queues or dirty folios.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - fail to allocate memory.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_issue_fsync_requests(struct ssdfs_fs_info *fsi,
				struct ssdfs_segment_info *si)
{
	struct ssdfs_peb_container *pebc;
	struct ssdfs_segment_request *req;
	u16 i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !si);

	SSDFS_DBG("seg %llu, pebs_count %u\n",
		  si->seg_id, si->pebs_count);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < si->pebs_count; i++) {
		pebc = SEG2PEBC(si, i);
		if (!pebc)
			continue;

		if (!is_ssdfs_peb_container_need_sync(pebc))
			continue;

		req = ssdfs_request_alloc();
		if (IS_ERR_OR_NULL(req)) {
			err = (req == NULL ? -ENOMEM : PTR_ERR(req));
			SSDFS_ERR("fail to allocate segment request: "
				  "seg %llu, peb_index %u, err %d\n",
				  si->seg_id, i, err);
			return err;
		}

		ssdfs_request_init(req, fsi->pagesize);
		ssdfs_get_request(req);

		err = ssdfs_segment_process_fsync_async(si, SSDFS_REQ_ASYNC,
							i, req);
		if (unlikely(err)) {
			SSDFS_ERR("fail to send fsync request: "
				  "seg %llu, peb_index %u, err %d\n",
				  si->seg_id, i, err);
			ssdfs_put_request(req);
			ssdfs_request_free(req, si);
			return err;
		}
	}

	return 0;
}

/*
 * ssdfs_fsync_user_data_segment() - commit logs of one file's segment
 * @fsi: file system info object
 * @inode: regular file's inode
 * @seg_id: segment ID
 *
 * This method finds the segment object and sends FSYNC requests
 * into PEBs of the segment that need to commit the log.
 * If the segment object has been destroyed already, then
 * there is nothing to commit.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM       - fail to allocate memory.
 * %-ERANGE       - internal error.
 */
static
int ssdfs_fsync_user_data_segment(struct ssdfs_fs_info *fsi,
				  struct inode *inode,
				  u64 seg_id)
{
	struct ssdfs_segment_info *si;
	int err;

	si = ssdfs_segment_tree_find(fsi, seg_id);
	if (IS_ERR_OR_NULL(si)) {
		err = (si == NULL ? -ERANGE : PTR_ERR(si));
		if (err == -ENODATA) {
			/*
			 * Segment object has been destroyed.
			 * Its logs have been committed already.
			 */
			return 0;
		}

		SSDFS_ERR("fail to find segment: "
			  "ino %llu, seg %llu, err %d\n",
			  (u64)inode->i_ino, seg_id, err);
		return err;
	}

	err = ssdfs_issue_fsync_requests(fsi, si);
	ssdfs_segment_put_object(si);

	if (unlikely(err)) {
		SSDFS_ERR("fail to fsync segment: "
			  "ino %llu, seg %llu, err %d\n",
			  (u64)inode->i_ino, seg_id, err);
	}

	return err;
}

/*
 * ssdfs_fsync_user_data_segments() - commit logs of file's segments
 * @inode: regular file's inode
 *
 * This method traverses the inode's set of user data segments
 * that have received the file's data since the last fsync,
 * sends FSYNC requests into PEBs that need to commit the log,
 * and waits the end of the requests processing.
 *
 * The set is traversed in ascending order of segment IDs
 * by means of the cursor. Every segment is visited once.
 * Segments that are added behind the cursor during the traversal
 * (or returned back because of error) will be processed
 * by the next fsync.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM       - fail to allocate memory.
 * %-ERANGE       - internal error.
 * %-ERESTARTSYS  - waiting has been interrupted by fatal signal.
 */
static
int ssdfs_fsync_user_data_segments(struct inode *inode)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	unsigned long index = 0;
	u64 seg_id;
	int res;
	int err = 0;

	if (!S_ISREG(inode->i_mode))
		return 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, has user data segments %#x\n",
		  (u64)inode->i_ino,
		  !is_ssdfs_inode_fsync_segs_empty(ii));
#endif /* CONFIG_SSDFS_DEBUG */

	while (!ssdfs_inode_fsync_segs_extract_next(ii, &index, &seg_id)) {
		res = ssdfs_fsync_user_data_segment(fsi, inode, seg_id);
		if (unlikely(res)) {
			/* next fsync will try to sync the segment again */
			if (ssdfs_inode_fsync_segs_add(ii, seg_id)) {
				SSDFS_WARN("fail to return segment into the set: "
					   "ino %llu, seg %llu\n",
					   (u64)inode->i_ino, seg_id);
			}

			if (!err)
				err = res;
		}

		if (index == ULONG_MAX)
			break;

		index++;
	}

	/*
	 * Wait all fsync requests. The counter is shared
	 * with syncfs requests, so, it includes requests of
	 * concurrent fsync/sync_fs calls.
	 */
	res = ssdfs_wait_unfinished_sync_requests(fsi);
	if (unlikely(res)) {
		SSDFS_ERR("fail to wait fsync requests: "
			  "ino %llu, err %d\n",
			  (u64)inode->i_ino, res);

		if (!err)
			err = res;
	}

	return err;
}

/*
 * The ssdfs_fsync() is called by the fsync(2) system call.
 */
int ssdfs_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	struct inode *inode = file->f_mapping->host;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, start %llu, end %llu, datasync %#x\n",
		  inode->i_ino, (unsigned long long)start,
		  (unsigned long long)end, datasync);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(inode->i_sb)))
		return -EIO;

	trace_ssdfs_sync_file_enter(inode);

	err = filemap_write_and_wait_range(inode->i_mapping, start, end);
	if (err) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("fsync failed: ino %llu, start %llu, "
			  "end %llu, err %d\n",
			  inode->i_ino,
			  (unsigned long long)start,
			  (unsigned long long)end,
			  err);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_fsync;
	}

	/*
	 * Logs of user data PEBs have to be committed
	 * before the metadata flush.
	 */
	err = ssdfs_fsync_user_data_segments(inode);
	if (err) {
		SSDFS_ERR("fail to commit user data: "
			  "ino %llu, start %llu, end %llu, err %d\n",
			  inode->i_ino,
			  (unsigned long long)start,
			  (unsigned long long)end,
			  err);
		goto finish_fsync;
	}

	inode_lock(inode);
	sync_inode_metadata(inode, 1);
	blkdev_issue_flush(inode->i_sb->s_bdev);
	inode_unlock(inode);

	err = ssdfs_sync_metadata(fsi);
	if (err) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("metadata flush failed: ino %llu, start %llu, "
			  "end %llu, err %d\n",
			  inode->i_ino,
			  (unsigned long long)start,
			  (unsigned long long)end,
			  err);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_fsync;
	}

finish_fsync:
	trace_ssdfs_sync_file_exit(file, datasync, err);

	return err;
}

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
static int ssdfs_file_open(struct inode *inode, struct file *filp)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu\n", inode->i_ino);
#endif /* CONFIG_SSDFS_DEBUG */

	err = fscrypt_file_open(inode, filp);
	if (err)
		return err;

	return generic_file_open(inode, filp);
}
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

/*
 * ssdfs_page_mkwrite() - make the mapped folio writable
 * @vmf: fault description
 *
 * A write into a hole through mmap() doesn't go through
 * ->write_begin(). Reserve the space of new blocks here.
 * Otherwise, the flush logic would allocate the blocks
 * that nobody has reserved.
 */
static
vm_fault_t ssdfs_page_mkwrite(struct vm_fault *vmf)
{
	struct file *file = vmf->vma->vm_file;
	struct inode *inode = file_inode(file);
	struct address_space *mapping = inode->i_mapping;
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	struct folio *folio = page_folio(vmf->page);
	vm_fault_t ret = VM_FAULT_LOCKED;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, folio_index %lu\n",
		  inode->i_ino, folio->index);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(inode->i_sb)))
		return VM_FAULT_SIGBUS;

	sb_start_pagefault(inode->i_sb);
	file_update_time(file);

	folio_lock(folio);

	if (folio->mapping != mapping ||
	    folio_pos(folio) >= i_size_read(inode)) {
		folio_unlock(folio);
		ret = VM_FAULT_NOPAGE;
		goto finish_page_mkwrite;
	}

	if (!is_ssdfs_file_inline(ii)) {
		err = ssdfs_reserve_folio_new_blocks(inode, folio, true);
		if (unlikely(err)) {
			folio_unlock(folio);
			ret = vmf_fs_error(err);
			goto finish_page_mkwrite;
		}
	}

	/*
	 * Mark the folio dirty already here so that when freeze is in
	 * progress, writeback during freezing will see the dirty folio
	 * and writeprotect it again.
	 */
	folio_mark_dirty(folio);
	folio_wait_stable(folio);

finish_page_mkwrite:
	sb_end_pagefault(inode->i_sb);
	return ret;
}

static const struct vm_operations_struct ssdfs_file_vm_ops = {
	.fault		= filemap_fault,
	.map_pages	= filemap_map_pages,
	.page_mkwrite	= ssdfs_page_mkwrite,
};

static
int ssdfs_file_mmap_prepare(struct vm_area_desc *desc)
{
	int err;

	err = generic_file_mmap_prepare(desc);
	if (err)
		return err;

	desc->vm_ops = &ssdfs_file_vm_ops;
	return 0;
}

const struct file_operations ssdfs_file_operations = {
	.llseek		= generic_file_llseek,
	.read_iter	= ssdfs_file_read_iter,
	.write_iter	= generic_file_write_iter,
	.unlocked_ioctl	= ssdfs_ioctl,
	.mmap_prepare	= ssdfs_file_mmap_prepare,
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	.open		= ssdfs_file_open,
#else
	.open		= generic_file_open,
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */
	.fsync		= ssdfs_fsync,
	.splice_read	= filemap_splice_read,
	.splice_write	= iter_file_splice_write,
	.fop_flags	= FOP_DONTCACHE,
};

const struct inode_operations ssdfs_file_inode_operations = {
	.getattr	= ssdfs_getattr,
	.setattr	= ssdfs_setattr,
	.listxattr	= ssdfs_listxattr,
	.get_inode_acl	= ssdfs_get_acl,
	.set_acl	= ssdfs_set_acl,
};

const struct inode_operations ssdfs_special_inode_operations = {
	.getattr	= ssdfs_getattr,
	.setattr	= ssdfs_setattr,
	.listxattr	= ssdfs_listxattr,
	.get_inode_acl	= ssdfs_get_acl,
	.set_acl	= ssdfs_set_acl,
};

const struct inode_operations ssdfs_symlink_inode_operations = {
	.get_link	= page_get_link,
	.getattr	= ssdfs_getattr,
	.setattr	= ssdfs_setattr,
	.listxattr	= ssdfs_listxattr,
};

const struct address_space_operations ssdfs_aops = {
	.read_folio		= ssdfs_read_block,
	.readahead		= ssdfs_readahead,
	.writepages		= ssdfs_writepages,
	.write_begin		= ssdfs_write_begin,
	.write_end		= ssdfs_write_end,
	.migrate_folio		= filemap_migrate_folio,
	.dirty_folio		= filemap_dirty_folio,
	.direct_IO		= ssdfs_direct_IO,
};
