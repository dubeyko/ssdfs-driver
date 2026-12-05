/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/dev_bdev.c - Block device access code.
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

#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/folio_batch.h>
#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/backing-dev.h>

#include <kunit/visibility.h>
#include <kunit/static_stub.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"

#include <trace/events/ssdfs.h>

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_dev_bdev_folio_leaks;
atomic64_t ssdfs_dev_bdev_memory_leaks;
atomic64_t ssdfs_dev_bdev_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_dev_bdev_cache_leaks_increment(void *kaddr)
 * void ssdfs_dev_bdev_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_dev_bdev_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_dev_bdev_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_dev_bdev_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_dev_bdev_kfree(void *kaddr)
 * struct folio *ssdfs_dev_bdev_alloc_folio(gfp_t gfp_mask,
 *                                          unsigned int order)
 * struct folio *ssdfs_dev_bdev_add_batch_folio(struct folio_batch *batch,
 *                                              unsigned int order)
 * void ssdfs_dev_bdev_free_folio(struct folio *folio)
 * void ssdfs_dev_bdev_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(dev_bdev)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(dev_bdev)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_dev_bdev_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_dev_bdev_folio_leaks, 0);
	atomic64_set(&ssdfs_dev_bdev_memory_leaks, 0);
	atomic64_set(&ssdfs_dev_bdev_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_dev_bdev_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_dev_bdev_folio_leaks) != 0) {
		SSDFS_ERR("BLOCK DEV: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_dev_bdev_folio_leaks));
	}

	if (atomic64_read(&ssdfs_dev_bdev_memory_leaks) != 0) {
		SSDFS_ERR("BLOCK DEV: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_dev_bdev_memory_leaks));
	}

	if (atomic64_read(&ssdfs_dev_bdev_cache_leaks) != 0) {
		SSDFS_ERR("BLOCK DEV: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_dev_bdev_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static DECLARE_WAIT_QUEUE_HEAD(wq);

/*
 * ssdfs_bdev_device_name() - get device name
 * @sb: superblock object
 */
static const char *ssdfs_bdev_device_name(struct super_block *sb)
{
	return sb->s_id;
}

/*
 * ssdfs_bdev_device_size() - get partition size in bytes
 * @sb: superblock object
 */
static __u64 ssdfs_bdev_device_size(struct super_block *sb)
{
	return i_size_read(sb->s_bdev->bd_mapping->host);
}

static int ssdfs_bdev_open_zone(struct super_block *sb, loff_t offset)
{
	return -EOPNOTSUPP;
}

static int ssdfs_bdev_reopen_zone(struct super_block *sb, loff_t offset)
{
	return -EOPNOTSUPP;
}

static int ssdfs_bdev_close_zone(struct super_block *sb, loff_t offset)
{
	return -EOPNOTSUPP;
}

/*
 * ssdfs_bdev_bio_alloc() - allocate bio object
 * @bdev: block device
 * @nr_iovecs: number of items in biovec
 * @op: direction of I/O
 * @gfp_mask: mask of creation flags
 */
struct bio *ssdfs_bdev_bio_alloc(struct block_device *bdev,
				 unsigned int nr_iovecs,
				 blk_opf_t op,
				 gfp_t gfp_mask)
{
	struct bio *bio;

	bio = bio_alloc(bdev, nr_iovecs, op, gfp_mask);
	if (!bio) {
		SSDFS_ERR("fail to allocate bio\n");
		return ERR_PTR(-ENOMEM);
	}

	return bio;
}

/*
 * ssdfs_bdev_bio_put() - free bio object
 */
void ssdfs_bdev_bio_put(struct bio *bio)
{
	if (!bio)
		return;

	bio_put(bio);
}

/*
 * ssdfs_bdev_bio_add_folio() - add folio into bio
 * @bio: pointer on bio object
 * @folio: memory folio
 * @offset: vec entry offset
 */
int ssdfs_bdev_bio_add_folio(struct bio *bio, struct folio *folio,
			     unsigned int offset)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!bio || !folio);

	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	if (!bio_add_folio(bio, folio, folio_size(folio), offset)) {
		SSDFS_ERR("fail to add folio: "
			  "offset %u, size %zu\n",
			  offset, folio_size(folio));
		return -ERANGE;
	}

	return 0;
}

/*
 * ssdfs_bdev_submit_bio_wait() - submit bio and wait for completion
 * @bio: bio object
 *
 * This function submits @bio for processing and waits until the
 * operation completes. It is a thin wrapper around submit_bio_wait()
 * so that a KUnit test can redirect I/O away from a real block
 * device via kunit_activate_static_stub(), instead of blocking on
 * (or crashing against) actual hardware.
 */
VISIBLE_IF_KUNIT
int ssdfs_bdev_submit_bio_wait(struct bio *bio)
{
	KUNIT_STATIC_STUB_REDIRECT(ssdfs_bdev_submit_bio_wait, bio);
	return submit_bio_wait(bio);
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_submit_bio_wait);

/*
 * ssdfs_bdev_calc_sector() - calculate start sector of I/O request
 * @offset: offset in bytes from partition's begin
 * @block_size: logical block size in bytes
 *
 * This function converts a byte @offset (aligned down to the
 * block boundary) into device's start sector value.
 */
VISIBLE_IF_KUNIT
sector_t ssdfs_bdev_calc_sector(loff_t offset, u32 block_size)
{
	loff_t folio_index;

	folio_index = div_u64(offset, block_size);
	return (sector_t)(((u64)folio_index * block_size) >> SECTOR_SHIFT);
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_calc_sector);

/*
 * ssdfs_bdev_sync_folio_request() - submit folio request
 * @sb: superblock object
 * @folio: memory folio
 * @offset: offset in bytes from partition's begin
 * @op: direction of I/O
 * @op_flags: request op flags
 * @write_stream: FDP write-stream ID (SSDFS_FDP_STREAM_NONE for no hint)
 *
 * This is the entry point that actually builds and submits a bio
 * against @sb->s_bdev. A KUnit test can redirect the whole function
 * via kunit_activate_static_stub(), which lets ssdfs_bdev_read_block(),
 * ssdfs_bdev_read_blocks(), ssdfs_bdev_write_block(), and
 * ssdfs_bdev_write_blocks() be exercised end-to-end without ever
 * touching bio_alloc()/bio_set_dev() (and therefore without needing
 * a real struct block_device behind @sb->s_bdev).
 */
VISIBLE_IF_KUNIT
int ssdfs_bdev_sync_folio_request(struct super_block *sb,
				  struct folio *folio,
				  loff_t offset,
				  blk_opf_t op,
				  blk_opf_t op_flags,
				  u8 write_stream)
{
	struct bio *bio;
	sector_t sector;
	int err = 0;

	KUNIT_STATIC_STUB_REDIRECT(ssdfs_bdev_sync_folio_request,
				   sb, folio, offset, op, op_flags,
				   write_stream);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	sector = ssdfs_bdev_calc_sector(offset, folio_size(folio));

	bio = ssdfs_bdev_bio_alloc(sb->s_bdev, 1, op, GFP_NOIO);
	if (IS_ERR_OR_NULL(bio)) {
		err = !bio ? -ERANGE : PTR_ERR(bio);
		SSDFS_ERR("fail to allocate bio: err %d\n",
			  err);
		return err;
	}

	bio->bi_iter.bi_sector = sector;
	bio_set_dev(bio, sb->s_bdev);
	bio->bi_opf = op | op_flags;
	if (op == REQ_OP_WRITE)
		bio->bi_write_stream = write_stream;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_bdev_bio_add_folio(bio, folio, 0);
	if (unlikely(err)) {
		SSDFS_ERR("fail to add folio into bio: "
			  "err %d\n",
			  err);
		goto finish_sync_folio_request;
	}

	err = ssdfs_bdev_submit_bio_wait(bio);
	if (unlikely(err)) {
		SSDFS_ERR("fail to process request: "
			  "err %d\n",
			  err);
		goto finish_sync_folio_request;
	}

finish_sync_folio_request:
	ssdfs_bdev_bio_put(bio);

	return err;
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_sync_folio_request);

/*
 * ssdfs_bdev_sync_batch_request() - submit folio batch request
 * @sb: superblock object
 * @batch: folio batch
 * @offset: offset in bytes from partition's begin
 * @op: direction of I/O
 * @op_flags: request op flags
 * @write_stream: FDP write-stream ID (SSDFS_FDP_STREAM_NONE for no hint)
 *
 * See ssdfs_bdev_sync_folio_request() for why this is redirectable.
 */
VISIBLE_IF_KUNIT
int ssdfs_bdev_sync_batch_request(struct super_block *sb,
				  struct folio_batch *batch,
				  loff_t offset,
				  blk_opf_t op,
				  blk_opf_t op_flags,
				  u8 write_stream)
{
	struct bio *bio;
	sector_t sector;
	u32 block_size;
	int i;
	int err = 0;

	KUNIT_STATIC_STUB_REDIRECT(ssdfs_bdev_sync_batch_request,
				   sb, batch, offset, op, op_flags,
				   write_stream);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!batch);

	SSDFS_DBG("offset %llu, op %#x, op_flags %#x\n",
		  offset, op, op_flags);
#endif /* CONFIG_SSDFS_DEBUG */

	if (folio_batch_count(batch) == 0) {
		SSDFS_WARN("empty folio batch\n");
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!batch->folios[0]);
#endif /* CONFIG_SSDFS_DEBUG */

	block_size = folio_size(batch->folios[0]);
	sector = ssdfs_bdev_calc_sector(offset, block_size);

	bio = ssdfs_bdev_bio_alloc(sb->s_bdev, folio_batch_count(batch),
				   op, GFP_NOIO);
	if (IS_ERR_OR_NULL(bio)) {
		err = !bio ? -ERANGE : PTR_ERR(bio);
		SSDFS_ERR("fail to allocate bio: err %d\n",
			  err);
		return err;
	}

	bio->bi_iter.bi_sector = sector;
	bio_set_dev(bio, sb->s_bdev);
	bio->bi_opf = op | op_flags;
	if (op == REQ_OP_WRITE)
		bio->bi_write_stream = write_stream;

	for (i = 0; i < folio_batch_count(batch); i++) {
		struct folio *folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);

		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_bdev_bio_add_folio(bio, folio, 0);
		if (unlikely(err)) {
			SSDFS_ERR("fail to add folio %d into bio: "
				  "err %d\n",
				  i, err);
			goto finish_sync_batch_request;
		}
	}

	err = ssdfs_bdev_submit_bio_wait(bio);
	if (unlikely(err)) {
		SSDFS_ERR("fail to process request: "
			  "err %d\n",
			  err);
		goto finish_sync_batch_request;
	}

finish_sync_batch_request:
	ssdfs_bdev_bio_put(bio);

	return err;
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_sync_batch_request);

/*
 * ssdfs_bdev_read_block() - read logical block from the volume
 * @sb: superblock object
 * @folio: memory folio
 * @offset: offset in bytes from partition's begin
 *
 * This function tries to read data on @offset
 * from partition's begin in memory folio.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO         - I/O error.
 */
int ssdfs_bdev_read_block(struct super_block *sb, struct folio *folio,
			  loff_t offset)
{
	int err;

	err = ssdfs_bdev_sync_folio_request(sb, folio, offset,
					    REQ_OP_READ, REQ_SYNC,
					    SSDFS_FDP_STREAM_NONE);
	if (err) {
		folio_clear_uptodate(folio);
	} else {
		folio_mark_uptodate(folio);
		flush_dcache_folio(folio);
	}

	ssdfs_folio_unlock(folio);

	return err;
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_read_block);

/*
 * ssdfs_bdev_read_blocks() - read logical blocks from the volume
 * @sb: superblock object
 * @batch: folio batch
 * @offset: offset in bytes from partition's begin
 *
 * This function tries to read data on @offset
 * from partition's begin in folio batch.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO         - I/O error.
 */
int ssdfs_bdev_read_blocks(struct super_block *sb, struct folio_batch *batch,
			   loff_t offset)
{
	int i;
	int err = 0;

	err = ssdfs_bdev_sync_batch_request(sb, batch, offset,
					    REQ_OP_READ, REQ_RAHEAD,
					    SSDFS_FDP_STREAM_NONE);

	for (i = 0; i < folio_batch_count(batch); i++) {
		struct folio *folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		if (err) {
			folio_clear_uptodate(folio);
		} else {
			folio_mark_uptodate(folio);
			flush_dcache_folio(folio);
		}

		ssdfs_folio_unlock(folio);
	}

	return err;
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_read_blocks);

/*
 * ssdfs_bdev_calc_read_batch_range() - calculate folio range for read batch
 * @offset: offset in bytes from partition's begin
 * @len: size of the requested read region in bytes
 * @block_size: logical block size in bytes
 * @folio_start: first folio index covering @offset [out]
 * @folio_end: folio index just after the end of requested region [out]
 * @folios_count: number of folios covering [@offset, @offset + @len) [out]
 *
 * This function calculates how many folios are necessary for
 * covering the requested read region and checks that this
 * number doesn't exceed the maximal supported extent length.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE      - folios_count is bigger than SSDFS_EXTENT_LEN_MAX.
 */
VISIBLE_IF_KUNIT
int ssdfs_bdev_calc_read_batch_range(loff_t offset, size_t len,
				     u32 block_size,
				     loff_t *folio_start,
				     loff_t *folio_end,
				     u32 *folios_count)
{
	*folio_start = div_u64(offset, block_size);
	*folio_end = div_u64(offset + len + block_size - 1, block_size);
	*folios_count = (u32)(*folio_end - *folio_start);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("offset %llu, len %zu, block_size %u, "
		  "folio_start %llu, folio_end %llu, folios_count %u\n",
		  (unsigned long long)offset, len, block_size,
		  (unsigned long long)*folio_start,
		  (unsigned long long)*folio_end,
		  *folios_count);
#endif /* CONFIG_SSDFS_DEBUG */

	if (*folios_count > SSDFS_EXTENT_LEN_MAX) {
		SSDFS_WARN("folios_count %u > batch_capacity %u, "
			   "offset %llu, len %zu, block_size %u, "
			   "folio_start %llu, folio_end %llu\n",
			   *folios_count, SSDFS_EXTENT_LEN_MAX,
			   (unsigned long long)offset, len,
			   block_size, *folio_start, *folio_end);
		return -ERANGE;
	}

	return 0;
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_calc_read_batch_range);

/*
 * ssdfs_bdev_read_batch() - read from volume into buffer
 * @sb: superblock object
 * @block_size: block size in bytes
 * @offset: offset in bytes from partition's begin
 * @len: size of buffer in bytes
 * @buf: buffer
 * @read_bytes: pointer on read bytes [out]
 *
 * This function tries to read data on @offset
 * from partition's begin with @len bytes in size
 * from the volume into @buf.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO         - I/O error.
 */
static int ssdfs_bdev_read_batch(struct super_block *sb,
				 u32 block_size,
				 loff_t offset, size_t len,
				 void *buf, size_t *read_bytes)
{
	struct folio_batch batch;
	struct folio *folio;
	loff_t folio_start, folio_end;
	u32 folios_count;
	u32 read_len;
	loff_t cur_offset = offset;
	u32 offset_inside_folio;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("sb %p, block_size %u, offset %llu, len %zu, buf %p\n",
		  sb, block_size, (unsigned long long)offset, len, buf);
#endif /* CONFIG_SSDFS_DEBUG */

	*read_bytes = 0;

	err = ssdfs_bdev_calc_read_batch_range(offset, len, block_size,
						&folio_start, &folio_end,
						&folios_count);
	if (unlikely(err))
		return err;

	folio_batch_init(&batch);

	for (i = 0; i < folios_count; i++) {
		folio = ssdfs_dev_bdev_alloc_folio(GFP_KERNEL | __GFP_ZERO,
						   get_order(block_size));
		if (IS_ERR_OR_NULL(folio)) {
			err = (folio == NULL ? -ENOMEM : PTR_ERR(folio));
			SSDFS_ERR("unable to allocate memory folio\n");
			goto finish_bdev_read_batch;
		}

		ssdfs_folio_get(folio);
		ssdfs_folio_lock(folio);
		folio_batch_add(&batch, folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */
	}

	err = ssdfs_bdev_sync_batch_request(sb, &batch, offset,
					    REQ_OP_READ, REQ_SYNC,
					    SSDFS_FDP_STREAM_NONE);
	if (unlikely(err)) {
		SSDFS_ERR("fail to read folio batch: err %d\n",
			  err);
		goto finish_bdev_read_batch;
	}

	for (i = 0; i < folio_batch_count(&batch); i++) {
		folio = batch.folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		if (*read_bytes >= len) {
			err = -ERANGE;
			SSDFS_ERR("read_bytes %zu >= len %zu\n",
				  *read_bytes, len);
			goto finish_bdev_read_batch;
		}

		div_u64_rem(cur_offset, block_size, &offset_inside_folio);
		read_len = min_t(size_t, (size_t)(block_size -
							offset_inside_folio),
					 (size_t)(len - *read_bytes));

		err = __ssdfs_memcpy_from_folio(buf, *read_bytes,
						len,
						folio, offset_inside_folio,
						block_size,
						read_len);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: err %d\n", err);
			goto finish_bdev_read_batch;
		}

		*read_bytes += read_len;
		cur_offset += read_len;
	}

finish_bdev_read_batch:
	for (i = folio_batch_count(&batch) - 1; i >= 0; i--) {
		folio = batch.folios[i];

		if (folio) {
			ssdfs_folio_unlock(folio);
			ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("folio %p, count %d\n",
				  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

			ssdfs_dev_bdev_free_folio(folio);
			batch.folios[i] = NULL;
		}
	}

	folio_batch_reinit(&batch);

	if (*read_bytes != len) {
		err = -EIO;
		SSDFS_ERR("read_bytes (%zu) != len (%zu)\n",
			  *read_bytes, len);
	}

	return err;
}

/*
 * ssdfs_bdev_read() - read from volume into buffer
 * @sb: superblock object
 * @block_size: block size in bytes
 * @offset: offset in bytes from partition's begin
 * @len: size of buffer in bytes
 * @buf: buffer
 *
 * This function tries to read data on @offset
 * from partition's begin with @len bytes in size
 * from the volume into @buf.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EIO         - I/O error.
 */
int ssdfs_bdev_read(struct super_block *sb, u32 block_size,
		    loff_t offset, size_t len, void *buf)
{
	size_t read_bytes = 0;
	loff_t cur_offset = offset;
	u8 *ptr = (u8 *)buf;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("sb %p, block_size %u, offset %llu, len %zu, buf %p\n",
		  sb, block_size, (unsigned long long)offset, len, buf);
#endif /* CONFIG_SSDFS_DEBUG */

	if (len == 0) {
		SSDFS_WARN("len is zero\n");
		return 0;
	}

	while (read_bytes < len) {
		size_t iter_read;

		err = ssdfs_bdev_read_batch(sb, block_size,
					    cur_offset,
					    len - read_bytes,
					    ptr,
					    &iter_read);
		if (unlikely(err)) {
			SSDFS_ERR("fail to read batch: "
				  "block_size %u, cur_offset %llu, "
				  "read_bytes %zu, err %d\n",
				  block_size, cur_offset,
				  read_bytes, err);
			return err;
		}

		cur_offset += iter_read;
		ptr += iter_read;
		read_bytes += iter_read;
	}

	return 0;
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_read);

/*
 * ssdfs_bdev_can_write_block() - check that logical block can be written
 * @sb: superblock object
 * @block_size: size of block in bytes
 * @offset: offset in bytes from partition's begin
 * @need_check: make check or not?
 *
 * This function checks that logical block can be written.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EROFS       - file system in RO mode.
 * %-ENOMEM      - fail to allocate memory.
 * %-EIO         - I/O error.
 */
int ssdfs_bdev_can_write_block(struct super_block *sb, u32 block_size,
				loff_t offset, bool need_check)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct ssdfs_signature *magic;
	void *buf;
	bool is_ssdfs_log_found;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("sb %p, offset %llu, block_size %u, need_check %d\n",
		  sb, (unsigned long long)offset,
		  block_size, (int)need_check);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!need_check)
		return 0;

	buf = ssdfs_dev_bdev_kzalloc(block_size, GFP_KERNEL);
	if (!buf) {
		SSDFS_ERR("unable to allocate %d bytes\n", block_size);
		return -ENOMEM;
	}

	err = ssdfs_bdev_read(sb, block_size, offset, block_size, buf);
	if (err)
		goto free_buf;

	if (memchr_inv(buf, 0xff, block_size)) {
		if (memchr_inv(buf, 0x00, block_size)) {
			magic = (struct ssdfs_signature *)buf;

			is_ssdfs_log_found =
				__is_ssdfs_segment_header_magic_valid(magic) ||
				is_ssdfs_partial_log_header_magic_valid(magic) ||
				__is_ssdfs_log_footer_magic_valid(magic);

			if (is_ssdfs_log_found &&
			    is_ssdfs_uuid_and_fs_ctime_actual(fsi, buf)) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("area with offset %llu contains data\n",
					  (unsigned long long)offset);

				SSDFS_DBG("PAGE DUMP:\n");
				print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
						     buf,
						     block_size);
				SSDFS_DBG("\n");
#endif /* CONFIG_SSDFS_DEBUG */
				err = -EIO;
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("area with offset %llu contains data\n",
					  (unsigned long long)offset);
#endif /* CONFIG_SSDFS_DEBUG */
				err = -EIO;
			}
		}
	}

free_buf:
	ssdfs_dev_bdev_kfree(buf);
	return err;
}

/*
 * ssdfs_bdev_write_block() - write logical block to volume
 * @sb: superblock object
 * @offset: offset in bytes from partition's begin
 * @folio: memory folio
 * @write_stream: FDP write-stream ID (SSDFS_FDP_STREAM_NONE for no hint)
 *
 * This function tries to write from @folio data
 * on @offset from partition's begin.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EROFS       - file system in RO mode.
 * %-EIO         - I/O error.
 */
int ssdfs_bdev_write_block(struct super_block *sb, loff_t offset,
			   struct folio *folio, u8 write_stream)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
#ifdef CONFIG_SSDFS_DEBUG
	u32 remainder;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("sb %p, offset %llu, folio %p\n",
		  sb, offset, folio);
#endif /* CONFIG_SSDFS_DEBUG */

	if (sb->s_flags & SB_RDONLY) {
		SSDFS_WARN("unable to write on RO file system\n");
		/*
		 * The caller's reference is consumed in any case
		 * (as on success or I/O error path).
		 */
		if (folio)
			ssdfs_folio_put(folio);
		return -EROFS;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
	BUG_ON((offset >= ssdfs_bdev_device_size(sb)) ||
		(folio_size(folio) > (ssdfs_bdev_device_size(sb) - offset)));
	div_u64_rem((u64)offset, (u64)folio_size(folio), &remainder);
	BUG_ON(remainder);
	BUG_ON(!folio_test_dirty(folio));
	BUG_ON(folio_test_locked(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_folio_lock(folio);
	atomic_inc(&fsi->pending_bios);

	err = ssdfs_bdev_sync_folio_request(sb, folio, offset,
					    REQ_OP_WRITE, REQ_SYNC,
					    write_stream);
	if (err) {
		SSDFS_ERR("failed to write (err %d): offset %llu\n",
			  err, (unsigned long long)offset);
	} else {
		ssdfs_clear_dirty_folio(folio);
		folio_mark_uptodate(folio);
	}

	ssdfs_folio_unlock(folio);
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	if (atomic_dec_and_test(&fsi->pending_bios))
		wake_up_all(&wq);

	return err;
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_write_block);

/*
 * ssdfs_bdev_write_blocks() - write batch on volume
 * @sb: superblock object
 * @offset: offset in bytes from partition's begin
 * @batch: memory folios batch
 * @write_stream: FDP write-stream ID (SSDFS_FDP_STREAM_NONE for no hint)
 *
 * This function tries to write from @batch data
 * on @offset from partition's beginning.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EROFS       - file system in RO mode.
 * %-EIO         - I/O error.
 */
int ssdfs_bdev_write_blocks(struct super_block *sb, loff_t offset,
			    struct folio_batch *batch, u8 write_stream)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct folio *folio;
	int i;
#ifdef CONFIG_SSDFS_DEBUG
	u32 remainder;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("sb %p, offset %llu, batch %p\n",
		  sb, offset, batch);
#endif /* CONFIG_SSDFS_DEBUG */

	if (sb->s_flags & SB_RDONLY) {
		SSDFS_WARN("unable to write on RO file system\n");
		return -EROFS;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!batch);
	BUG_ON(offset >= ssdfs_bdev_device_size(sb));
#endif /* CONFIG_SSDFS_DEBUG */

	if (folio_batch_count(batch) == 0) {
		SSDFS_WARN("empty batch\n");
		return 0;
	}

#ifdef CONFIG_SSDFS_DEBUG
	div_u64_rem((u64)offset, (u64)folio_size(batch->folios[0]), &remainder);
	BUG_ON(remainder);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < folio_batch_count(batch); i++) {
		folio = batch->folios[i];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);

		SSDFS_DBG("folio_index %lu, folio_size %zu, "
			  "folio_dirty %#x\n",
			  folio->index, folio_size(folio),
			  folio_test_dirty(folio));

		BUG_ON(!folio_test_dirty(folio));
		BUG_ON(folio_test_locked(folio));
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_folio_lock(folio);
	}

	atomic_inc(&fsi->pending_bios);

	err = ssdfs_bdev_sync_batch_request(sb, batch, offset,
					    REQ_OP_WRITE, REQ_SYNC,
					    write_stream);

	for (i = 0; i < folio_batch_count(batch); i++) {
		folio = batch->folios[i];

		if (err) {
			SSDFS_ERR("failed to write (err %d): "
				  "folio_index %llu\n",
				  err,
				  (unsigned long long)folio->index);
		} else {
			ssdfs_clear_dirty_folio(folio);
			folio_mark_uptodate(folio);
		}

		ssdfs_folio_unlock(folio);
		ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("folio %p, count %d\n",
			  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */
	}

	if (atomic_dec_and_test(&fsi->pending_bios))
		wake_up_all(&wq);

	return err;
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_write_blocks);

/*
 * ssdfs_bdev_support_discard() - check that block device supports discard
 */
static inline bool ssdfs_bdev_support_discard(struct block_device *bdev)
{
	return bdev_max_discard_sectors(bdev) > 0;
}

/*
 * Whether discarded ranges read back as erased is a property of the
 * device. But reading a block back as erased proves something only
 * if the block contained data before the discard: a device that
 * ignores discard leaves an unused block erased too. A log always
 * begins at the first block of a PEB, so the first block of a used
 * PEB isn't erased.
 *
 * Every discard is followed by a check of the PEB's first block.
 * Discard becomes trusted when it has erased a first block that
 * contained data. Any failed check stops trusting discard for the
 * rest of the mount, and every later erase zero-fills.
 */
enum {
	SSDFS_DISCARD_UNVERIFIED,	/* fsi is zeroed: initial state */
	SSDFS_DISCARD_TRUSTED,
	SSDFS_DISCARD_UNTRUSTED,
};

/*
 * State of a block before discard. Only a block that contained data
 * and reads as erased after discard proves that discard works.
 */
enum ssdfs_bdev_block_state {
	SSDFS_BLOCK_STATE_UNKNOWN,	/* not checked or unreadable */
	SSDFS_BLOCK_STATE_ERASED,
	SSDFS_BLOCK_STATE_HAS_DATA,
};

/*
 * ssdfs_bdev_discard_check_folio() - get the folio for discard checks
 * @fsi: file system info object
 *
 * The folio is allocated on the first use, because fsi->pagesize
 * isn't known before the superblock has been read. It is freed by
 * ssdfs_bdev_discard_check_release() at unmount.
 *
 * The caller has to hold fsi->discard_check_lock.
 */
static struct folio *ssdfs_bdev_discard_check_folio(struct ssdfs_fs_info *fsi)
{
	struct folio *folio = fsi->discard_check_folio;

	lockdep_assert_held(&fsi->discard_check_lock);

	if (folio)
		return folio;

	folio = ssdfs_dev_bdev_alloc_folio(GFP_NOFS, get_order(fsi->pagesize));
	if (IS_ERR_OR_NULL(folio)) {
		SSDFS_ERR("unable to allocate folio for discard checks\n");
		return NULL;
	}

	fsi->discard_check_folio = folio;
	return folio;
}

/*
 * ssdfs_bdev_discard_check_release() - free the folio for discard checks
 * @fsi: file system info object
 */
void ssdfs_bdev_discard_check_release(struct ssdfs_fs_info *fsi)
{
	if (fsi->discard_check_folio) {
		ssdfs_dev_bdev_free_folio(fsi->discard_check_folio);
		fsi->discard_check_folio = NULL;
	}
}

/*
 * ssdfs_bdev_is_block_erased() - check that block reads as erased
 * @sb: superblock object
 * @folio: folio of fsi->pagesize bytes to read the block into
 * @offset: offset in bytes from partition's begin
 * @is_erased: is block uniformly 0x00 or uniformly 0xFF? [out]
 */
static int ssdfs_bdev_is_block_erased(struct super_block *sb,
				      struct folio *folio, loff_t offset,
				      bool *is_erased)
{
	u32 block_size = SSDFS_FS_I(sb)->pagesize;
	bool all_zeros = true, all_ones = true;
	u32 processed;
	void *kaddr;
	int err;

	ssdfs_folio_lock(folio);
	/* ssdfs_bdev_read_block() unlocks the folio */
	err = ssdfs_bdev_read_block(sb, folio, offset);
	if (err)
		return err;

	for (processed = 0; processed < block_size; processed += PAGE_SIZE) {
		kaddr = kmap_local_folio(folio, processed);
		all_zeros = all_zeros && !memchr_inv(kaddr, 0x00, PAGE_SIZE);
		all_ones = all_ones && !memchr_inv(kaddr, 0xff, PAGE_SIZE);
		kunmap_local(kaddr);
	}

	*is_erased = all_zeros || all_ones;
	return 0;
}

/*
 * ssdfs_bdev_get_block_state() - check whether block reads as erased
 * @sb: superblock object
 * @offset: offset in bytes from partition's begin
 *
 * RETURN:
 * %SSDFS_BLOCK_STATE_ERASED   - the block reads as erased.
 * %SSDFS_BLOCK_STATE_HAS_DATA - the block contains data.
 * %SSDFS_BLOCK_STATE_UNKNOWN  - the block couldn't be read.
 */
static enum ssdfs_bdev_block_state
ssdfs_bdev_get_block_state(struct super_block *sb, loff_t offset)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct folio *folio;
	bool is_erased = true;
	int err = -ENOMEM;

	mutex_lock(&fsi->discard_check_lock);
	folio = ssdfs_bdev_discard_check_folio(fsi);
	if (folio)
		err = ssdfs_bdev_is_block_erased(sb, folio, offset, &is_erased);
	mutex_unlock(&fsi->discard_check_lock);

	if (err)
		return SSDFS_BLOCK_STATE_UNKNOWN;

	return is_erased ? SSDFS_BLOCK_STATE_ERASED :
			   SSDFS_BLOCK_STATE_HAS_DATA;
}

/*
 * ssdfs_bdev_calc_trim_range() - calculate sector range for trim operation
 * @offset: offset in bytes from partition's begin
 * @len: size in bytes
 * @erase_size: erase block size in bytes
 * @start_sector: start sector of the range [out]
 * @sectors_count: number of sectors in the range [out]
 *
 * This function validates that @len is aligned on @erase_size
 * and converts the requested [@offset, @offset + @len) byte
 * range into the [@start_sector, @start_sector + @sectors_count)
 * sector range.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE      - @len isn't aligned on @erase_size, or resulting
 *                 range of pages is empty.
 */
VISIBLE_IF_KUNIT
int ssdfs_bdev_calc_trim_range(loff_t offset, size_t len, u32 erase_size,
			       sector_t *start_sector,
			       sector_t *sectors_count)
{
	loff_t page_start, page_end;
	u32 pages_count;
	u32 remainder;

	div_u64_rem((u64)len, (u64)erase_size, &remainder);
	if (remainder) {
		SSDFS_WARN("len %llu, erase_size %u, remainder %u\n",
			   (unsigned long long)len,
			   erase_size, remainder);
		return -ERANGE;
	}

	page_start = offset >> PAGE_SHIFT;
	page_end = (offset + len + PAGE_SIZE - 1) >> PAGE_SHIFT;
	pages_count = (u32)(page_end - page_start);

	if (pages_count == 0) {
		SSDFS_WARN("pages_count equals to zero\n");
		return -ERANGE;
	}

	*start_sector = page_start << (PAGE_SHIFT - SSDFS_SECTOR_SHIFT);
	*sectors_count = pages_count << (PAGE_SHIFT - SSDFS_SECTOR_SHIFT);

	return 0;
}
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_calc_trim_range);

/*
 * ssdfs_bdev_stop_trusting_discard() - zero-fill every later erase
 * @sb: superblock object
 *
 * A device whose discard doesn't erase is a property of the device,
 * not an error. The caller logs it once, when the state changes.
 *
 * RETURN:
 * [true]  - discard has been trusted or unverified until now.
 * [false] - discard has already been untrusted.
 */
static bool ssdfs_bdev_stop_trusting_discard(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);

	return atomic_xchg(&fsi->discard_state, SSDFS_DISCARD_UNTRUSTED) !=
						SSDFS_DISCARD_UNTRUSTED;
}

/*
 * ssdfs_bdev_discard_fits_erase_size() - can discard erase whole PEBs?
 * @sb: superblock object
 *
 * A device erases only whole discard granules, and it can silently
 * ignore the rest of a discarded range. If a PEB isn't made of whole
 * granules, then a part of it can stay unerased. Checking the PEB's
 * first block doesn't catch that, so don't use discard at all then.
 *
 * RETURN:
 * [true]  - discard can be used to erase PEBs.
 * [false] - discard has been switched off: zero-fill erased PEBs.
 */
static bool ssdfs_bdev_discard_fits_erase_size(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	unsigned int granularity = bdev_discard_granularity(sb->s_bdev);
	unsigned int alignment = bdev_discard_alignment(sb->s_bdev);

	if (granularity == 0)
		return true;

	if (fsi->erasesize % granularity == 0 &&
	    alignment % granularity == 0)
		return true;

	if (ssdfs_bdev_stop_trusting_discard(sb)) {
		SSDFS_INFO("device %s: discard granularity %u "
			   "(alignment %u) doesn't fit erase size %u: "
			   "zero-fill erased PEBs\n",
			   sb->s_id, granularity, alignment,
			   fsi->erasesize);
	}

	return false;
}

/*
 * ssdfs_bdev_discard_is_reliable() - decide whether a discard was enough
 * @sb: superblock object
 * @offset: offset of the discarded PEB in bytes from partition's begin
 * @prev_state: state of the PEB's first block before discard
 *
 * RETURN:
 * [true]  - the discarded PEB can be treated as erased.
 * [false] - the PEB has to be zero-filled.
 */
static bool
ssdfs_bdev_discard_is_reliable(struct super_block *sb, loff_t offset,
			       enum ssdfs_bdev_block_state prev_state)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);

	switch (ssdfs_bdev_get_block_state(sb, offset)) {
	case SSDFS_BLOCK_STATE_ERASED:
		if (prev_state == SSDFS_BLOCK_STATE_HAS_DATA) {
			atomic_cmpxchg(&fsi->discard_state,
					SSDFS_DISCARD_UNVERIFIED,
					SSDFS_DISCARD_TRUSTED);
		}
		return true;

	case SSDFS_BLOCK_STATE_HAS_DATA:
		if (ssdfs_bdev_stop_trusting_discard(sb)) {
			SSDFS_INFO("device %s: discarded block doesn't "
				   "read as erased: zero-fill erased PEBs\n",
				   sb->s_id);
		}
		return false;

	default:
		/* can't check: zero-fill this PEB only */
		return false;
	}
}

/*
 * ssdfs_bdev_trim() - initiate background erase operation
 * @sb: superblock object
 * @offset: offset in bytes from partition's begin
 * @len: size in bytes
 *
 * This function tries to initiate background erase operation.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EROFS       - file system in RO mode.
 * %-EFAULT      - erase operation error.
 */
int ssdfs_bdev_trim(struct super_block *sb, loff_t offset, size_t len)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	u32 erase_size = fsi->erasesize;
	sector_t start_sector;
	sector_t sectors_count;
#ifdef CONFIG_SSDFS_DEBUG
	u32 remainder;
#endif /* CONFIG_SSDFS_DEBUG */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("sb %p, offset %llu, len %zu\n",
		  sb, (unsigned long long)offset, len);

	div_u64_rem((u64)len, (u64)erase_size, &remainder);
	BUG_ON(remainder);
	div_u64_rem((u64)offset, (u64)erase_size, &remainder);
	BUG_ON(remainder);
#endif /* CONFIG_SSDFS_DEBUG */

	if (sb->s_flags & SB_RDONLY)
		return -EROFS;

	err = ssdfs_bdev_calc_trim_range(offset, len, erase_size,
					 &start_sector, &sectors_count);
	if (unlikely(err))
		return err;

	/*
	 * Prefer a plain discard (TRIM): it is fast and doesn't wear
	 * the flash. What a discarded range reads back as is device
	 * specific, so verify it and fall back to zero-filling when
	 * it doesn't read as erased (or discard isn't supported).
	 */
	if (ssdfs_bdev_support_discard(sb->s_bdev) &&
	    atomic_read(&fsi->discard_state) != SSDFS_DISCARD_UNTRUSTED) {
		enum ssdfs_bdev_block_state prev_state =
						SSDFS_BLOCK_STATE_UNKNOWN;

		if (atomic_read(&fsi->discard_state) ==
						SSDFS_DISCARD_UNVERIFIED) {
			if (!ssdfs_bdev_discard_fits_erase_size(sb))
				goto zero_fill;

			prev_state = ssdfs_bdev_get_block_state(sb, offset);
		}

		err = blkdev_issue_discard(sb->s_bdev,
					   start_sector, sectors_count,
					   GFP_NOFS);
		if (err) {
			if (ssdfs_bdev_stop_trusting_discard(sb)) {
				SSDFS_INFO("device %s: discard failed "
					   "(err %d): zero-fill erased PEBs\n",
					   sb->s_id, err);
			}
		} else if (ssdfs_bdev_discard_is_reliable(sb, offset,
							  prev_state))
			return 0;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("discard isn't enough, zero-fill: "
			  "start_sector %llu, sectors_count %llu, err %d\n",
			  start_sector, sectors_count, err);
#endif /* CONFIG_SSDFS_DEBUG */
	}

zero_fill:
	err = blkdev_issue_zeroout(sb->s_bdev,
				   start_sector, sectors_count,
				   GFP_NOFS, 0);

	if (unlikely(err)) {
		SSDFS_ERR("fail to discard: "
			  "start_sector %llu, sectors_count %llu, "
			  "err %d\n",
			  start_sector, sectors_count, err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_bdev_erase() - make erase operation
 * @sb: superblock object
 * @offset: offset in bytes from partition's begin
 * @len: size in bytes
 *
 * This function tries to make erase operation.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EROFS       - file system in RO mode.
 * %-EFAULT      - erase operation error.
 */
static int ssdfs_bdev_erase(struct super_block *sb, loff_t offset, size_t len)
{
	return ssdfs_bdev_trim(sb, offset, len);
}

/*
 * ssdfs_bdev_peb_isbad() - check that PEB is bad
 * @sb: superblock object
 * @offset: offset in bytes from partition's begin
 *
 * This function tries to detect that PEB is bad or not.
 */
static int ssdfs_bdev_peb_isbad(struct super_block *sb, loff_t offset)
{
	/* do nothing */
	return 0;
}

/*
 * ssdfs_bdev_mark_peb_bad() - mark PEB as bad
 * @sb: superblock object
 * @offset: offset in bytes from partition's begin
 *
 * This function tries to mark PEB as bad.
 */
static int ssdfs_bdev_mark_peb_bad(struct super_block *sb, loff_t offset)
{
	/* do nothing */
	return 0;
}

/*
 * ssdfs_bdev_sync() - make sync operation
 * @sb: superblock object
 */
static void ssdfs_bdev_sync(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("device %s\n", sb->s_id);
#endif /* CONFIG_SSDFS_DEBUG */

	wait_event(wq, atomic_read(&fsi->pending_bios) == 0);
}

const struct ssdfs_device_ops ssdfs_bdev_devops = {
	.device_name		= ssdfs_bdev_device_name,
	.device_size		= ssdfs_bdev_device_size,
	.open_zone		= ssdfs_bdev_open_zone,
	.reopen_zone		= ssdfs_bdev_reopen_zone,
	.close_zone		= ssdfs_bdev_close_zone,
	.read			= ssdfs_bdev_read,
	.read_block		= ssdfs_bdev_read_block,
	.read_blocks		= ssdfs_bdev_read_blocks,
	.can_write_block	= ssdfs_bdev_can_write_block,
	.write_block		= ssdfs_bdev_write_block,
	.write_blocks		= ssdfs_bdev_write_blocks,
	.erase			= ssdfs_bdev_erase,
	.trim			= ssdfs_bdev_trim,
	.peb_isbad		= ssdfs_bdev_peb_isbad,
	.mark_peb_bad		= ssdfs_bdev_mark_peb_bad,
	.sync			= ssdfs_bdev_sync,
};
EXPORT_SYMBOL_IF_KUNIT(ssdfs_bdev_devops);
