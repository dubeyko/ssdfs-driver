/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/ssdfs_inline.h - inline functions and macros.
 *
 * Copyright (c) 2019-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#ifndef _SSDFS_INLINE_H
#define _SSDFS_INLINE_H

#include <linux/slab.h>
#include <linux/swap.h>
#include <linux/kthread.h>

#define SSDFS_CRIT(fmt, ...) \
	pr_crit_ratelimited("pid %d:%s:%d %s(): " fmt, \
		 current->pid, __FILE__, __LINE__, __func__, ##__VA_ARGS__)

#define SSDFS_ERR(fmt, ...) \
	pr_err_ratelimited("pid %d:%s:%d %s(): " fmt, \
		 current->pid, __FILE__, __LINE__, __func__, ##__VA_ARGS__)

#define SSDFS_ERR_DBG(fmt, ...) \
	pr_err("pid %d:%s:%d %s(): " fmt, \
		 current->pid, __FILE__, __LINE__, __func__, ##__VA_ARGS__)

#define SSDFS_WARN(fmt, ...) \
	do { \
		pr_warn_ratelimited("pid %d:%s:%d %s(): " fmt, \
			current->pid, __FILE__, __LINE__, \
			__func__, ##__VA_ARGS__); \
		dump_stack(); \
	} while (0)

#define SSDFS_WARN_DBG(fmt, ...) \
	do { \
		pr_warn("pid %d:%s:%d %s(): " fmt, \
			current->pid, __FILE__, __LINE__, \
			__func__, ##__VA_ARGS__); \
		dump_stack(); \
	} while (0)

#define SSDFS_NOTICE(fmt, ...) \
	pr_notice(fmt, ##__VA_ARGS__)

#define SSDFS_INFO(fmt, ...) \
	pr_info(fmt, ##__VA_ARGS__)

#ifdef CONFIG_SSDFS_DEBUG

#define SSDFS_DBG(fmt, ...) \
	pr_debug("pid %d:%s:%d %s(): " fmt, \
		 current->pid, __FILE__, __LINE__, __func__, ##__VA_ARGS__)

#else /* CONFIG_SSDFS_DEBUG */

#define SSDFS_DBG(fmt, ...) \
	no_printk(KERN_DEBUG fmt, ##__VA_ARGS__)

#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
extern atomic64_t ssdfs_allocated_folios;
extern atomic64_t ssdfs_memory_leaks;

extern atomic64_t ssdfs_locked_folios;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

static inline
void ssdfs_memory_leaks_increment(void *kaddr)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_inc(&ssdfs_memory_leaks);

	SSDFS_DBG("memory %p, allocation count %lld\n",
		  kaddr,
		  atomic64_read(&ssdfs_memory_leaks));
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
void ssdfs_memory_leaks_decrement(void *kaddr)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_dec(&ssdfs_memory_leaks);

	SSDFS_DBG("memory %p, allocation count %lld\n",
		  kaddr,
		  atomic64_read(&ssdfs_memory_leaks));
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
void *ssdfs_kmalloc(size_t size, gfp_t flags)
{
	void *kaddr;
	unsigned int nofs_flags;

	nofs_flags = memalloc_nofs_save();
	kaddr = kmalloc(size, flags);
	memalloc_nofs_restore(nofs_flags);

	if (kaddr)
		ssdfs_memory_leaks_increment(kaddr);

	return kaddr;
}

static inline
void *ssdfs_kzalloc(size_t size, gfp_t flags)
{
	void *kaddr;
	unsigned int nofs_flags;

	nofs_flags = memalloc_nofs_save();
	kaddr = kzalloc(size, flags);
	memalloc_nofs_restore(nofs_flags);

	if (kaddr)
		ssdfs_memory_leaks_increment(kaddr);

	return kaddr;
}

static inline
void *ssdfs_kvzalloc(size_t size, gfp_t flags)
{
	void *kaddr;
	unsigned int nofs_flags;

	nofs_flags = memalloc_nofs_save();
	kaddr = kvzalloc(size, flags);
	memalloc_nofs_restore(nofs_flags);

	if (kaddr)
		ssdfs_memory_leaks_increment(kaddr);

	return kaddr;
}

static inline
void *ssdfs_kcalloc(size_t n, size_t size, gfp_t flags)
{
	void *kaddr;
	unsigned int nofs_flags;

	nofs_flags = memalloc_nofs_save();
	kaddr = kcalloc(n, size, flags);
	memalloc_nofs_restore(nofs_flags);

	if (kaddr)
		ssdfs_memory_leaks_increment(kaddr);

	return kaddr;
}

static inline
void ssdfs_kfree(void *kaddr)
{
	if (kaddr) {
		ssdfs_memory_leaks_decrement(kaddr);
		kfree(kaddr);
	}
}

static inline
void ssdfs_kvfree(void *kaddr)
{
	if (kaddr) {
		ssdfs_memory_leaks_decrement(kaddr);
		kvfree(kaddr);
	}
}

static inline
void ssdfs_folio_get(struct folio *folio)
{
	folio_get(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d, flags %#lx\n",
		  folio, folio_ref_count(folio), folio->flags.f);
#endif /* CONFIG_SSDFS_DEBUG */
}

static inline
void ssdfs_folio_put(struct folio *folio)
{
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));

	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));

	if (folio_ref_count(folio) < 1) {
		SSDFS_WARN("folio %p, count %d\n",
			   folio, folio_ref_count(folio));
	}
#endif /* CONFIG_SSDFS_DEBUG */

	folio_put(folio);
}

/*
 * Accounting of page cache folio references.
 *
 * Every reference of page cache folio that SSDFS code receives
 * (filemap_*_folio(), filemap_get_folios_tag(), extra folio_get())
 * has to be accounted by ssdfs_pagecache_folio_ref_inc() and
 * released by ssdfs_pagecache_folio_put() (or accounted release).
 * The counter has to be zero at unmount. Otherwise, leaked references
 * keep folios on file LRU forever after removal from the page cache.
 */
static inline
void ssdfs_pagecache_folio_ref_inc(struct ssdfs_fs_info *fsi, long count)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_add(count, &fsi->ssdfs_pagecache_folio_refs);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
void ssdfs_pagecache_folio_ref_dec(struct ssdfs_fs_info *fsi, long count)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	WARN_ON(atomic64_sub_return(count,
				    &fsi->ssdfs_pagecache_folio_refs) < 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
struct folio *ssdfs_pagecache_account_folio(struct ssdfs_fs_info *fsi,
					    struct folio *folio)
{
	if (!IS_ERR_OR_NULL(folio))
		ssdfs_pagecache_folio_ref_inc(fsi, 1);
	return folio;
}

static inline
void ssdfs_pagecache_folio_get(struct ssdfs_fs_info *fsi,
			       struct folio *folio)
{
	ssdfs_folio_get(folio);
	ssdfs_pagecache_folio_ref_inc(fsi, 1);
}

static inline
void ssdfs_pagecache_folio_put(struct ssdfs_fs_info *fsi,
			       struct folio *folio)
{
	ssdfs_pagecache_folio_ref_dec(fsi, 1);
	ssdfs_folio_put(folio);
}

static inline
void ssdfs_pagecache_folio_batch_release(struct ssdfs_fs_info *fsi,
					 struct folio_batch *fbatch)
{
	ssdfs_pagecache_folio_ref_dec(fsi, folio_batch_count(fbatch));
	folio_batch_release(fbatch);
}

static inline
void ssdfs_folio_lock(struct folio *folio)
{
	folio_lock(folio);

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_locked_folios) < 0) {
		SSDFS_WARN("ssdfs_locked_folios %lld\n",
			   atomic64_read(&ssdfs_locked_folios));
	}

	atomic64_inc(&ssdfs_locked_folios);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
void ssdfs_account_locked_folio(struct folio *folio)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (!folio)
		return;

	if (!folio_test_locked(folio)) {
		SSDFS_WARN("folio %p, folio_index %llu\n",
			   folio, (u64)folio->index);
	}

	if (atomic64_read(&ssdfs_locked_folios) < 0) {
		SSDFS_WARN("ssdfs_locked_folios %lld\n",
			   atomic64_read(&ssdfs_locked_folios));
	}

	atomic64_inc(&ssdfs_locked_folios);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
void ssdfs_folio_unlock(struct folio *folio)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (!folio_test_locked(folio)) {
		SSDFS_WARN("folio %p, folio_index %llu\n",
			   folio, (u64)folio->index);
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

	folio_unlock(folio);

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_dec(&ssdfs_locked_folios);

	if (atomic64_read(&ssdfs_locked_folios) < 0) {
		SSDFS_WARN("ssdfs_locked_folios %lld\n",
			   atomic64_read(&ssdfs_locked_folios));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
void ssdfs_folio_start_writeback(struct ssdfs_fs_info *fsi,
				 u64 seg_id, u64 logical_offset,
				 struct folio *folio)
{
	folio_start_writeback(folio);

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&fsi->ssdfs_writeback_folios) < 0) {
		SSDFS_WARN("ssdfs_writeback_folios %lld\n",
			   atomic64_read(&fsi->ssdfs_writeback_folios));
	}

	atomic64_inc(&fsi->ssdfs_writeback_folios);

#ifdef CONFIG_SSDFS_DEBUG
	if (folio->mapping && folio->mapping->host) {
		SSDFS_DBG("ino %llu, folio_index %lu, "
			   "seg_id %llu, logical_offset %llu, "
			   "ssdfs_writeback_folios %lld\n",
			   (u64)folio->mapping->host->i_ino,
			   folio->index,
			   seg_id, logical_offset,
			   atomic64_read(&fsi->ssdfs_writeback_folios));
	} else {
		SSDFS_DBG("seg_id %llu, logical_offset %llu, "
			  "folio_index %lu, ssdfs_writeback_folios %lld\n",
			  seg_id, logical_offset,
			  folio->index,
			  atomic64_read(&fsi->ssdfs_writeback_folios));
	}
#endif /* CONFIG_SSDFS_DEBUG */
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
void ssdfs_folio_end_writeback(struct ssdfs_fs_info *fsi,
				u64 seg_id, u64 logical_offset,
				struct folio *folio)
{
	folio_end_writeback(folio);

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_dec(&fsi->ssdfs_writeback_folios);

	if (atomic64_read(&fsi->ssdfs_writeback_folios) < 0) {
		SSDFS_WARN("ssdfs_writeback_folios %lld\n",
			   atomic64_read(&fsi->ssdfs_writeback_folios));
	}


#ifdef CONFIG_SSDFS_DEBUG
	if (folio->mapping && folio->mapping->host) {
		SSDFS_DBG("ino %llu, folio_index %lu, "
			  "seg_id %llu, logical_offset %llu, "
			  "ssdfs_writeback_folios %lld\n",
			  (u64)folio->mapping->host->i_ino,
			  folio->index,
			  seg_id, logical_offset,
			  atomic64_read(&fsi->ssdfs_writeback_folios));
	} else {
		SSDFS_DBG("seg_id %llu, logical_offset %llu, "
			  "folio_index %lu, ssdfs_writeback_folios %lld\n",
			  seg_id, logical_offset,
			  folio->index,
			  atomic64_read(&fsi->ssdfs_writeback_folios));
	}
#endif /* CONFIG_SSDFS_DEBUG */
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
struct folio *ssdfs_folio_alloc(gfp_t gfp_mask, unsigned int order)
{
	struct folio *folio;
	unsigned int nofs_flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mask %#x, order %u\n",
		  gfp_mask, order);

	if (order > get_order(SSDFS_128KB)) {
		SSDFS_WARN("invalid order %u\n",
			   order);
		return ERR_PTR(-ERANGE);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	/*
	 * High-order (costly) allocations trigger memory compaction which
	 * can stall the system and ultimately invoke the OOM killer.
	 * SSDFS always handles allocation failure gracefully, so prevent
	 * the allocator from doing expensive retries for order > 3.
	 */
	if (order > PAGE_ALLOC_COSTLY_ORDER)
		gfp_mask |= __GFP_NORETRY;

	nofs_flags = memalloc_nofs_save();
	folio = folio_alloc(gfp_mask, order);
	memalloc_nofs_restore(nofs_flags);

	if (unlikely(!folio)) {
		SSDFS_WARN("unable to allocate folio\n");
		return ERR_PTR(-ENOMEM);
	}

	ssdfs_folio_get(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d, "
		  "flags %#lx, folio_index %lu\n",
		  folio, folio_ref_count(folio),
		  folio->flags.f, folio->index);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_inc(&ssdfs_allocated_folios);

	SSDFS_DBG("folio %p, allocated_folios %lld\n",
		  folio, atomic64_read(&ssdfs_allocated_folios));
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

	return folio;
}

static inline
void ssdfs_folio_account(struct folio *folio)
{
	return;
}

static inline
void ssdfs_folio_forget(struct folio *folio)
{
	return;
}

/*
 * ssdfs_add_batch_folio() - add folio into batch
 * @batch: folio batch
 *
 * This function adds folio into batch.
 *
 * RETURN:
 * [success] - pointer on added folio.
 * [failure] - error code:
 *
 * %-ENOMEM     - fail to allocate memory.
 * %-E2BIG      - batch is full.
 */
static inline
struct folio *ssdfs_add_batch_folio(struct folio_batch *batch,
				    unsigned int order)
{
	struct folio *folio;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!batch);
#endif /* CONFIG_SSDFS_DEBUG */

	if (folio_batch_space(batch) == 0) {
		SSDFS_ERR("batch hasn't space\n");
		return ERR_PTR(-E2BIG);
	}

	folio = ssdfs_folio_alloc(GFP_KERNEL | __GFP_ZERO, order);
	if (IS_ERR_OR_NULL(folio)) {
		err = (folio == NULL ? -ENOMEM : PTR_ERR(folio));
		SSDFS_ERR("unable to allocate folio\n");
		return ERR_PTR(err);
	}

	folio_batch_add(batch, folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("batch %p, batch count %u\n",
		  batch, folio_batch_count(batch));
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	return folio;
}

static inline
void ssdfs_folio_free(struct folio *folio)
{
	if (!folio)
		return;

#ifdef CONFIG_SSDFS_DEBUG
	if (folio_test_locked(folio)) {
		SSDFS_WARN("folio %p is still locked\n",
			   folio);
	}

	if (folio_test_writeback(folio)) {
		SSDFS_WARN("folio %p is still under writeback\n",
			   folio);
	}

	if (folio_test_dirty(folio)) {
		SSDFS_WARN("folio %p is still dirty\n",
			   folio);
	}

	if (folio_test_private(folio)) {
		SSDFS_WARN("folio %p still has private data\n",
			   folio);
	}
#endif /* CONFIG_SSDFS_DEBUG */

	/* descrease reference counter */
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d, "
		  "flags %#lx, folio_index %lu\n",
		  folio, folio_ref_count(folio),
		  folio->flags.f, folio->index);

	if (folio_ref_count(folio) <= 0 ||
	    folio_ref_count(folio) >= 2) {
		SSDFS_WARN("folio %p, count %d\n",
			   folio, folio_ref_count(folio));
		BUG();
	}
#endif /* CONFIG_SSDFS_DEBUG */

	/* free folio */
	ssdfs_folio_put(folio);

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_dec(&ssdfs_allocated_folios);

	SSDFS_DBG("allocated_folios %lld\n",
		  atomic64_read(&ssdfs_allocated_folios));
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
void ssdfs_folio_batch_release(struct folio_batch *batch)
{
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("batch %p\n", batch);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!batch)
		return;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("batch count %u\n", folio_batch_count(batch));
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < folio_batch_count(batch); i++) {
		struct folio *folio = batch->folios[i];

		if (!folio)
			continue;

		ssdfs_folio_free(folio);

		batch->folios[i] = NULL;
	}

	folio_batch_reinit(batch);
}

#define SSDFS_MEMORY_LEAKS_CHECKER_FNS(name)				\
static inline								\
void ssdfs_##name##_cache_leaks_increment(void *kaddr)			\
{									\
	atomic64_inc(&ssdfs_##name##_cache_leaks);			\
	SSDFS_DBG("memory %p, allocation count %lld\n",			\
		  kaddr,						\
		  atomic64_read(&ssdfs_##name##_cache_leaks));		\
	ssdfs_memory_leaks_increment(kaddr);				\
}									\
static inline								\
void ssdfs_##name##_cache_leaks_decrement(void *kaddr)			\
{									\
	atomic64_dec(&ssdfs_##name##_cache_leaks);			\
	SSDFS_DBG("memory %p, allocation count %lld\n",			\
		  kaddr,						\
		  atomic64_read(&ssdfs_##name##_cache_leaks));		\
	ssdfs_memory_leaks_decrement(kaddr);				\
}									\
static inline								\
void *ssdfs_##name##_kmalloc(size_t size, gfp_t flags)			\
{									\
	void *kaddr = ssdfs_kmalloc(size, flags);			\
	if (kaddr) {							\
		atomic64_inc(&ssdfs_##name##_memory_leaks);		\
		SSDFS_DBG("memory %p, allocation count %lld\n",		\
			  kaddr,					\
			  atomic64_read(&ssdfs_##name##_memory_leaks));	\
	}								\
	return kaddr;							\
}									\
static inline								\
void *ssdfs_##name##_kzalloc(size_t size, gfp_t flags)			\
{									\
	void *kaddr = ssdfs_kzalloc(size, flags);			\
	if (kaddr) {							\
		atomic64_inc(&ssdfs_##name##_memory_leaks);		\
		SSDFS_DBG("memory %p, allocation count %lld\n",		\
			  kaddr,					\
			  atomic64_read(&ssdfs_##name##_memory_leaks));	\
	}								\
	return kaddr;							\
}									\
static inline								\
void *ssdfs_##name##_kvzalloc(size_t size, gfp_t flags)			\
{									\
	void *kaddr = ssdfs_kvzalloc(size, flags);			\
	if (kaddr) {							\
		atomic64_inc(&ssdfs_##name##_memory_leaks);		\
		SSDFS_DBG("memory %p, allocation count %lld\n",		\
			  kaddr,					\
			  atomic64_read(&ssdfs_##name##_memory_leaks));	\
	}								\
	return kaddr;							\
}									\
static inline								\
void *ssdfs_##name##_kcalloc(size_t n, size_t size, gfp_t flags)	\
{									\
	void *kaddr = ssdfs_kcalloc(n, size, flags);			\
	if (kaddr) {							\
		atomic64_inc(&ssdfs_##name##_memory_leaks);		\
		SSDFS_DBG("memory %p, allocation count %lld\n",		\
			  kaddr,					\
			  atomic64_read(&ssdfs_##name##_memory_leaks));	\
	}								\
	return kaddr;							\
}									\
static inline								\
void ssdfs_##name##_kfree(void *kaddr)					\
{									\
	if (kaddr) {							\
		atomic64_dec(&ssdfs_##name##_memory_leaks);		\
		SSDFS_DBG("memory %p, allocation count %lld\n",		\
			  kaddr,					\
			  atomic64_read(&ssdfs_##name##_memory_leaks));	\
	}								\
	ssdfs_kfree(kaddr);						\
}									\
static inline								\
void ssdfs_##name##_kvfree(void *kaddr)					\
{									\
	if (kaddr) {							\
		atomic64_dec(&ssdfs_##name##_memory_leaks);		\
		SSDFS_DBG("memory %p, allocation count %lld\n",		\
			  kaddr,					\
			  atomic64_read(&ssdfs_##name##_memory_leaks));	\
	}								\
	ssdfs_kvfree(kaddr);						\
}									\
static inline								\
struct folio *ssdfs_##name##_alloc_folio(gfp_t gfp_mask,		\
					 unsigned int order)		\
{									\
	struct folio *folio;						\
	folio = ssdfs_folio_alloc(gfp_mask, order);			\
	if (!IS_ERR_OR_NULL(folio)) {					\
		atomic64_inc(&ssdfs_##name##_folio_leaks);		\
		SSDFS_DBG("folio %p, allocated_folios %lld\n",		\
			  folio,					\
			  atomic64_read(&ssdfs_##name##_folio_leaks));	\
	}								\
	return folio;							\
}									\
static inline								\
void ssdfs_##name##_account_folio(struct folio *folio)			\
{									\
	if (folio) {							\
		atomic64_inc(&ssdfs_##name##_folio_leaks);		\
		SSDFS_DBG("folio %p, allocated_folios %lld\n",		\
			  folio,					\
			  atomic64_read(&ssdfs_##name##_folio_leaks));	\
	}								\
}									\
static inline								\
void ssdfs_##name##_forget_folio(struct folio *folio)			\
{									\
	if (folio) {							\
		atomic64_dec(&ssdfs_##name##_folio_leaks);		\
		SSDFS_DBG("folio %p, allocated_folios %lld\n",		\
			  folio,					\
			  atomic64_read(&ssdfs_##name##_folio_leaks));	\
	}								\
}									\
static inline								\
struct folio *ssdfs_##name##_add_batch_folio(struct folio_batch *batch,	\
					     unsigned int order)	\
{									\
	struct folio *folio;						\
	folio = ssdfs_add_batch_folio(batch, order);			\
	if (!IS_ERR_OR_NULL(folio)) {					\
		atomic64_inc(&ssdfs_##name##_folio_leaks);		\
		SSDFS_DBG("folio %p, allocated_folios %lld\n",		\
			  folio,					\
			  atomic64_read(&ssdfs_##name##_folio_leaks));	\
	}								\
	return folio;							\
}									\
static inline								\
void ssdfs_##name##_free_folio(struct folio *folio)			\
{									\
	if (folio) {							\
		atomic64_dec(&ssdfs_##name##_folio_leaks);		\
		SSDFS_DBG("folio %p, allocated_folios %lld\n",		\
			  folio,					\
			  atomic64_read(&ssdfs_##name##_folio_leaks));	\
	}								\
	ssdfs_folio_free(folio);					\
}									\
static inline								\
void ssdfs_##name##_folio_batch_release(struct folio_batch *batch)	\
{									\
	int i;								\
	if (batch) {							\
		for (i = 0; i < folio_batch_count(batch); i++) {	\
			struct folio *folio = batch->folios[i];		\
			if (!folio)					\
				continue;				\
			atomic64_dec(&ssdfs_##name##_folio_leaks);	\
			SSDFS_DBG("folio %p, allocated_folios %lld\n",	\
			    folio,					\
			    atomic64_read(&ssdfs_##name##_folio_leaks));\
		}							\
	}								\
	ssdfs_folio_batch_release(batch);				\
}									\

#define SSDFS_MEMORY_ALLOCATOR_FNS(name)				\
static inline								\
void ssdfs_##name##_cache_leaks_increment(void *kaddr)			\
{									\
	ssdfs_memory_leaks_increment(kaddr);				\
}									\
static inline								\
void ssdfs_##name##_cache_leaks_decrement(void *kaddr)			\
{									\
	ssdfs_memory_leaks_decrement(kaddr);				\
}									\
static inline								\
void *ssdfs_##name##_kmalloc(size_t size, gfp_t flags)			\
{									\
	return ssdfs_kmalloc(size, flags);				\
}									\
static inline								\
void *ssdfs_##name##_kzalloc(size_t size, gfp_t flags)			\
{									\
	return ssdfs_kzalloc(size, flags);				\
}									\
static inline								\
void *ssdfs_##name##_kvzalloc(size_t size, gfp_t flags)			\
{									\
	return ssdfs_kvzalloc(size, flags);				\
}									\
static inline								\
void *ssdfs_##name##_kcalloc(size_t n, size_t size, gfp_t flags)	\
{									\
	return ssdfs_kcalloc(n, size, flags);				\
}									\
static inline								\
void ssdfs_##name##_kfree(void *kaddr)					\
{									\
	ssdfs_kfree(kaddr);						\
}									\
static inline								\
void ssdfs_##name##_kvfree(void *kaddr)					\
{									\
	ssdfs_kvfree(kaddr);						\
}									\
static inline								\
struct folio *ssdfs_##name##_alloc_folio(gfp_t gfp_mask,		\
					 unsigned int order)		\
{									\
	return ssdfs_folio_alloc(gfp_mask, order);			\
}									\
static inline								\
void ssdfs_##name##_account_folio(struct folio *folio)			\
{									\
	ssdfs_folio_account(folio);					\
}									\
static inline								\
void ssdfs_##name##_forget_folio(struct folio *folio)			\
{									\
	ssdfs_folio_forget(folio);					\
}									\
static inline								\
struct folio *ssdfs_##name##_add_batch_folio(struct folio_batch *batch,	\
					     unsigned int order)	\
{									\
	return ssdfs_add_batch_folio(batch, order);			\
}									\
static inline								\
void ssdfs_##name##_free_folio(struct folio *folio)			\
{									\
	ssdfs_folio_free(folio);					\
}									\
static inline								\
void ssdfs_##name##_folio_batch_release(struct folio_batch *batch)	\
{									\
	ssdfs_folio_batch_release(batch);				\
}									\

static inline
__le32 ssdfs_crc32_le(void *data, size_t len)
{
	return cpu_to_le32(crc32(~0, data, len));
}

static inline
int ssdfs_calculate_csum(struct ssdfs_metadata_check *check,
			  void *buf, size_t buf_size)
{
	u16 bytes;
	u16 flags;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!check || !buf);
#endif /* CONFIG_SSDFS_DEBUG */

	bytes = le16_to_cpu(check->bytes);
	flags = le16_to_cpu(check->flags);

	if (bytes > buf_size) {
		SSDFS_ERR("corrupted size %d of checked data\n", bytes);
		return -EINVAL;
	}

	if (flags & SSDFS_CRC32) {
		check->csum = 0;
		check->csum = ssdfs_crc32_le(buf, bytes);
	} else {
		SSDFS_WARN("unknown flags set %#x\n", flags);

#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */

		return -EINVAL;
	}

	return 0;
}

static inline
bool is_csum_valid(struct ssdfs_metadata_check *check,
		   void *buf, size_t buf_size)
{
	__le32 old_csum;
	__le32 calc_csum;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!check);
#endif /* CONFIG_SSDFS_DEBUG */

	old_csum = check->csum;

	err = ssdfs_calculate_csum(check, buf, buf_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to calculate checksum\n");
		return false;
	}

	calc_csum = check->csum;
	check->csum = old_csum;

	if (old_csum != calc_csum) {
		SSDFS_ERR("old_csum %#x != calc_csum %#x\n",
			  __le32_to_cpu(old_csum),
			  __le32_to_cpu(calc_csum));
		print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
				     buf, buf_size);
		return false;
	}

	return true;
}

static inline
bool is_ssdfs_magic_valid(struct ssdfs_signature *magic)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!magic);
#endif /* CONFIG_SSDFS_DEBUG */

	if (le32_to_cpu(magic->common) != SSDFS_SUPER_MAGIC)
		return false;
	if (magic->version.major > SSDFS_MAJOR_REVISION ||
	    magic->version.minor > SSDFS_MINOR_REVISION) {
		SSDFS_INFO("Volume has unsupported %u.%u version. "
			   "Driver expects %u.%u version.\n",
			   magic->version.major,
			   magic->version.minor,
			   SSDFS_MAJOR_REVISION,
			   SSDFS_MINOR_REVISION);
		return false;
	}

	return true;
}

#define SSDFS_SEG_HDR(ptr) \
	((struct ssdfs_segment_header *)(ptr))
#define SSDFS_LF(ptr) \
	((struct ssdfs_log_footer *)(ptr))
#define SSDFS_VH(ptr) \
	((struct ssdfs_volume_header *)(ptr))
#define SSDFS_VS(ptr) \
	((struct ssdfs_volume_state *)(ptr))
#define SSDFS_PLH(ptr) \
	((struct ssdfs_partial_log_header *)(ptr))

/*
 * Flags for mount options.
 */
#define SSDFS_MOUNT_COMPR_MODE_NONE		(1 << 0)
#define SSDFS_MOUNT_COMPR_MODE_ZLIB		(1 << 1)
#define SSDFS_MOUNT_COMPR_MODE_LZO		(1 << 2)
#define SSDFS_MOUNT_ERRORS_CONT			(1 << 3)
#define SSDFS_MOUNT_ERRORS_RO			(1 << 4)
#define SSDFS_MOUNT_ERRORS_PANIC		(1 << 5)
#define SSDFS_MOUNT_IGNORE_FS_STATE		(1 << 6)
#define SSDFS_MOUNT_COMPR_MODE_LZ4		(1 << 7)
#define SSDFS_MOUNT_COMPR_MODE_ZSTD		(1 << 8)
#define SSDFS_MOUNT_SEGBMAP_PREFETCH		(1 << 9)

#define ssdfs_clear_opt(o, opt)		((o) &= ~SSDFS_MOUNT_##opt)
#define ssdfs_set_opt(o, opt)		((o) |= SSDFS_MOUNT_##opt)
#define ssdfs_test_opt(o, opt)		((o) & SSDFS_MOUNT_##opt)

/*
 * Runtime flags of the file system.
 * Use set_bit/test_bit/clear_bit: these bit operations are atomic.
 *
 * The constants are bit numbers (not masks).
 *
 * SSDFS_FLAGS_SHUTDOWN_BIT: forced shutdown in progress
 * SSDFS_FLAGS_DISCARD_DIRTY_METADATA_BIT: dirty metadata of RO volume
 *                                         can be discarded
 */
#define SSDFS_FLAGS_SHUTDOWN_BIT		0
#define SSDFS_FLAGS_DISCARD_DIRTY_METADATA_BIT	1

static inline bool ssdfs_forced_shutdown(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);

	return test_bit(SSDFS_FLAGS_SHUTDOWN_BIT, &fsi->global_fs_flags);
}

/*
 * ssdfs_can_discard_dirty_metadata() - check that dirty metadata can be lost
 * @fsi: pointer on shared file system object
 *
 * The failed remount into RW state can leave dirty metadata in memory
 * (for example, partially created inodes btree). The volume returns into
 * RO state and the dirty metadata is never flushed. The on-disk state
 * is consistent because the superblock has not been committed. So, such
 * dirty metadata has to be discarded during unmount without any complaint.
 */
static inline
bool ssdfs_can_discard_dirty_metadata(struct ssdfs_fs_info *fsi)
{
	bool can_discard;
	bool is_rdonly;

	can_discard = test_bit(SSDFS_FLAGS_DISCARD_DIRTY_METADATA_BIT,
				&fsi->global_fs_flags);
	is_rdonly = fsi->sb->s_flags & SB_RDONLY;

	return can_discard && is_rdonly;
}

#define SSDFS_LOG_FOOTER_OFF(seg_hdr)({ \
	u32 offset; \
	int index; \
	struct ssdfs_metadata_descriptor *desc; \
	index = SSDFS_LOG_FOOTER_INDEX; \
	desc = &SSDFS_SEG_HDR(seg_hdr)->desc_array[index]; \
	offset = le32_to_cpu(desc->offset); \
	offset; \
})

#define SSDFS_LOG_PAGES(seg_hdr) \
	(le16_to_cpu(SSDFS_SEG_HDR(seg_hdr)->log_pages))
#define SSDFS_SEG_TYPE(seg_hdr) \
	(le16_to_cpu(SSDFS_SEG_HDR(seg_hdr)->seg_type))

#define SSDFS_MAIN_SB_PEB(vh, type) \
	(le64_to_cpu(SSDFS_VH(vh)->sb_pebs[type][SSDFS_MAIN_SB_SEG].peb_id))
#define SSDFS_COPY_SB_PEB(vh, type) \
	(le64_to_cpu(SSDFS_VH(vh)->sb_pebs[type][SSDFS_COPY_SB_SEG].peb_id))
#define SSDFS_MAIN_SB_LEB(vh, type) \
	(le64_to_cpu(SSDFS_VH(vh)->sb_pebs[type][SSDFS_MAIN_SB_SEG].leb_id))
#define SSDFS_COPY_SB_LEB(vh, type) \
	(le64_to_cpu(SSDFS_VH(vh)->sb_pebs[type][SSDFS_COPY_SB_SEG].leb_id))

#define SSDFS_SEG_CNO(seg_hdr) \
	(le64_to_cpu(SSDFS_SEG_HDR(seg_hdr)->cno))

static inline
u64 ssdfs_current_timestamp(void)
{
	struct timespec64 cur_time;

	ktime_get_coarse_real_ts64(&cur_time);

	return (u64)timespec64_to_ns(&cur_time);
}

static inline
void ssdfs_init_boot_vs_mount_timediff(struct ssdfs_fs_info *fsi)
{
	struct timespec64 uptime;

	ktime_get_boottime_ts64(&uptime);
	fsi->boot_vs_mount_timediff = timespec64_to_ns(&uptime);
}

static inline
u64 ssdfs_current_cno(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct timespec64 uptime;
	u64 boot_vs_mount_timediff;
	u64 fs_mount_cno;

	spin_lock(&fsi->volume_state_lock);
	boot_vs_mount_timediff = fsi->boot_vs_mount_timediff;
	fs_mount_cno = fsi->fs_mount_cno;
	spin_unlock(&fsi->volume_state_lock);

	ktime_get_boottime_ts64(&uptime);
	return fs_mount_cno +
		timespec64_to_ns(&uptime) -
		boot_vs_mount_timediff;
}

#define SSDFS_MAPTBL_CACHE_HDR(ptr) \
	((struct ssdfs_maptbl_cache_header *)(ptr))

#define SSDFS_SEG_HDR_MAGIC(vh) \
	(le16_to_cpu(SSDFS_VH(vh)->magic.key))
#define SSDFS_SEG_TIME(seg_hdr) \
	(le64_to_cpu(SSDFS_SEG_HDR(seg_hdr)->timestamp))

#define SSDFS_VH_CNO(vh) \
	(le64_to_cpu(SSDFS_VH(vh)->create_cno))
#define SSDFS_VH_TIME(vh) \
	(le64_to_cpu(SSDFS_VH(vh)->create_timestamp)

#define SSDFS_VS_CNO(vs) \
	(le64_to_cpu(SSDFS_VS(vs)->cno))
#define SSDFS_VS_TIME(vs) \
	(le64_to_cpu(SSDFS_VS(vs)->timestamp)

#define SSDFS_POFFTH(ptr) \
	((struct ssdfs_phys_offset_table_header *)(ptr))
#define SSDFS_PHYSOFFD(ptr) \
	((struct ssdfs_phys_offset_descriptor *)(ptr))

/*
 * struct ssdfs_offset2folio - folio descriptor for offset
 * @block_size: logical block size in bytes
 * @offset: offset in bytes
 * @folio_index: folio index
 * @folio_offset: folio offset in bytes
 * @page_in_folio: page index in folio
 * @page_offset: page offset from folio's beginning in bytes
 * @offset_inside_page: offset inside of page in bytes
 */
struct ssdfs_offset2folio {
	u32 block_size;
	u64 offset;
	u32 folio_index;
	u64 folio_offset;
	u32 page_in_folio;
	u32 page_offset;
	u32 offset_inside_page;
};

/*
 * struct ssdfs_smart_folio - smart memory folio
 * @ptr: memory folio pointer
 * @desc: offset to folio descriptor
 */
struct ssdfs_smart_folio {
	struct folio *ptr;
	struct ssdfs_offset2folio desc;
};

/*
 * IS_SSDFS_OFF2FOLIO_VALID() - check offset to folio descriptor
 */
static inline
bool IS_SSDFS_OFF2FOLIO_VALID(struct ssdfs_offset2folio *desc)
{
	u64 calculated;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!desc);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (desc->block_size) {
	case SSDFS_4KB:
	case SSDFS_8KB:
	case SSDFS_16KB:
	case SSDFS_32KB:
	case SSDFS_64KB:
	case SSDFS_128KB:
		/* expected block size */
		break;

	default:
		SSDFS_ERR("unexpected logical block size %u\n",
			  desc->block_size);
		return false;
	}

	if (desc->folio_offset % desc->block_size) {
		SSDFS_ERR("unaligned folio offset: "
			  "folio_offset %llu, block_size %u\n",
			  desc->folio_offset,
			  desc->block_size);
		return false;
	}

	calculated = (u64)desc->folio_index * desc->block_size;
	if (calculated != desc->folio_offset) {
		SSDFS_ERR("invalid folio index: "
			  "folio_index %u, block_size %u, "
			  "folio_offset %llu\n",
			  desc->folio_index,
			  desc->block_size,
			  desc->folio_offset);
		return false;
	}

	if (desc->page_offset % PAGE_SIZE) {
		SSDFS_ERR("unaligned page offset: "
			  "page_offset %u, page_size %lu\n",
			  desc->page_offset,
			  PAGE_SIZE);
		return false;
	}

	calculated = (u64)desc->page_in_folio << PAGE_SHIFT;
	if (calculated != desc->page_offset) {
		SSDFS_ERR("invalid page in folio index: "
			  "page_index %u, page_offset %u\n",
			  desc->page_in_folio,
			  desc->page_offset);
		return false;
	}

	calculated = desc->folio_offset;
	calculated += desc->page_offset;
	calculated += desc->offset_inside_page;
	if (calculated != desc->offset) {
		SSDFS_ERR("invalid offset: "
			  "offset %llu, folio_offset %llu, "
			  "page_offset %u, offset_inside_page %u\n",
			  desc->offset,
			  desc->folio_offset,
			  desc->page_offset,
			  desc->offset_inside_page);
		return false;
	}

	return true;
}

/*
 * SSDFS_PAGE_OFFSET_IN_FOLIO() - calculate page offset in folio
 * @folio_size: size of folio in bytes
 * @offset: offset in bytes
 */
static inline
u32 SSDFS_PAGE_OFFSET_IN_FOLIO(u32 folio_size, u64 offset)
{
	u64 folio_offset;
	u64 index;
	u64 page_offset;

	index = div_u64(offset, folio_size);
	folio_offset = index * folio_size;

	index = (offset - folio_offset) >> PAGE_SHIFT;
	page_offset = index << PAGE_SHIFT;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(page_offset >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	return (u32)page_offset;
}

/*
 * SSDFS_OFF2FOLIO() - convert offset to folio
 * @block_size: size of block in bytes
 * @offset: offset in bytes
 * @desc: offset to folio descriptor [out]
 */
static inline
int SSDFS_OFF2FOLIO(u32 block_size, u64 offset,
		    struct ssdfs_offset2folio *desc)
{
	u64 index;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!desc);
	BUG_ON(offset >= U64_MAX);

	switch (block_size) {
	case SSDFS_4KB:
	case SSDFS_8KB:
	case SSDFS_16KB:
	case SSDFS_32KB:
	case SSDFS_64KB:
	case SSDFS_128KB:
		/* expected block size */
		break;

	default:
		SSDFS_ERR("unexpected logical block size %u\n",
			  block_size);
		return -EINVAL;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	desc->block_size = block_size;
	desc->offset = offset;

	desc->folio_index = div_u64(desc->offset, desc->block_size);
	desc->folio_offset = (u64)desc->folio_index * desc->block_size;

	index = (desc->offset - desc->folio_offset) >> PAGE_SHIFT;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(index >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	desc->page_in_folio = (u32)index;

	index <<= PAGE_SHIFT;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(index >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	desc->page_offset = (u32)index;

	desc->offset_inside_page = offset % PAGE_SIZE;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("block_size %u, offset %llu, "
		  "folio_index %u, folio_offset %llu, "
		  "page_in_folio %u, page_offset %u, "
		  "offset_inside_page %u\n",
		  desc->block_size, desc->offset,
		  desc->folio_index, desc->folio_offset,
		  desc->page_in_folio, desc->page_offset,
		  desc->offset_inside_page);

	if (!IS_SSDFS_OFF2FOLIO_VALID(desc)) {
		SSDFS_ERR("invalid descriptor\n");
		return -ERANGE;
	}
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

#define SSDFS_BLKBMP_HDR(ptr) \
	((struct ssdfs_block_bitmap_header *)(ptr))
#define SSDFS_SBMP_FRAG_HDR(ptr) \
	((struct ssdfs_segbmap_fragment_header *)(ptr))
#define SSDFS_BTN(ptr) \
	((struct ssdfs_btree_node *)(ptr))

static inline
bool can_be_merged_into_extent(struct folio *folio1, struct folio *folio2)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(folio1->mapping->host->i_sb);
	u64 ino1 = folio1->mapping->host->i_ino;
	u64 ino2 = folio2->mapping->host->i_ino;
	int pages_per_folio = fsi->pagesize >> PAGE_SHIFT;
	pgoff_t index1 = folio1->index;
	pgoff_t index2 = folio2->index;
	pgoff_t diff_index;
	pgoff_t expected_diff;
	bool has_identical_type;
	bool has_identical_ino;
	bool has_adjacent_index;

	has_identical_type = (folio_test_checked(folio1) &&
					folio_test_checked(folio2)) ||
				(!folio_test_checked(folio1) &&
					!folio_test_checked(folio2));
	has_identical_ino = ino1 == ino2;

	if (index1 >= index2) {
		diff_index = index1 - index2;
		expected_diff = folio_nr_pages(folio2);
	} else {
		diff_index = index2 - index1;
		expected_diff = folio_nr_pages(folio1);
	}

	has_adjacent_index = diff_index == expected_diff ||
					diff_index == pages_per_folio;

	return has_identical_type && has_identical_ino && has_adjacent_index;
}

static inline
bool need_add_block(struct folio *folio)
{
	return folio_test_checked(folio);
}

static inline
bool is_diff_folio(struct folio *folio)
{
	return folio_test_checked(folio);
}

static inline
void set_folio_new(struct folio *folio)
{
	folio_set_checked(folio);
}

static inline
void clear_folio_new(struct folio *folio)
{
	folio_clear_checked(folio);
}

static
inline void ssdfs_set_folio_private(struct folio *folio,
				    unsigned long private)
{
	folio_attach_private(folio, (void *)private);
}

static
inline void ssdfs_clear_folio_private(struct folio *folio)
{
	folio_detach_private(folio);
}

static inline
int ssdfs_memcpy(void *dst, u32 dst_off, u32 dst_size,
		 const void *src, u32 src_off, u32 src_size,
		 u32 copy_size)
{
#ifdef CONFIG_SSDFS_DEBUG
	if ((src_off + copy_size) > src_size) {
		SSDFS_WARN("fail to copy: "
			   "src_off %u, copy_size %u, src_size %u\n",
			   src_off, copy_size, src_size);
		return -ERANGE;
	}

	if ((dst_off + copy_size) > dst_size) {
		SSDFS_WARN("fail to copy: "
			   "dst_off %u, copy_size %u, dst_size %u\n",
			   dst_off, copy_size, dst_size);
		return -ERANGE;
	}

	SSDFS_DBG("dst %p, dst_off %u, dst_size %u, "
		  "src %p, src_off %u, src_size %u, "
		  "copy_size %u\n",
		  dst, dst_off, dst_size,
		  src, src_off, src_size,
		  copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	memcpy((u8 *)dst + dst_off, (u8 *)src + src_off, copy_size);
	return 0;
}

static inline
int ssdfs_iter_copy(void *dst_kaddr, u32 dst_offset,
		    void *src_kaddr, u32 src_offset,
		    u32 copy_size, u32 *copied_bytes)
{
	u32 src_offset_in_page;
	u32 dst_offset_in_page;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!copied_bytes);
	BUG_ON(copy_size == 0);

	SSDFS_DBG("src_kaddr %p, src_offset %u, "
		  "dst_kaddr %p, dst_offset %u, "
		  "copy_size %u\n",
		  src_kaddr, src_offset,
		  dst_kaddr, dst_offset,
		  copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	src_offset_in_page = src_offset % PAGE_SIZE;
	*copied_bytes = PAGE_SIZE - src_offset_in_page;

	dst_offset_in_page = dst_offset % PAGE_SIZE;
	*copied_bytes = min_t(u32, *copied_bytes,
				   PAGE_SIZE - dst_offset_in_page);

	*copied_bytes = min_t(u32, *copied_bytes, copy_size);

	err = ssdfs_memcpy(dst_kaddr, dst_offset_in_page, PAGE_SIZE,
			   src_kaddr, src_offset_in_page, PAGE_SIZE,
			   *copied_bytes);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: "
			  "src_kaddr %p, src_offset_in_page %u, "
			  "dst_kaddr %p, dst_offset_in_page %u, "
			  "copied_bytes %u, err %d\n",
			  src_kaddr, src_offset_in_page,
			  dst_kaddr, dst_offset_in_page,
			  *copied_bytes, err);
		return err;
	}

	return 0;
}

static inline
int ssdfs_iter_copy_from_folio(void *dst_kaddr, u32 dst_offset, u32 dst_size,
				void *src_kaddr, u32 src_offset,
				u32 copy_size, u32 *copied_bytes)
{
	u32 src_offset_in_page;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!copied_bytes);
	BUG_ON(copy_size == 0);

	SSDFS_DBG("src_kaddr %p, src_offset %u, "
		  "dst_kaddr %p, dst_offset %u, dst_size %u, "
		  "copy_size %u\n",
		  src_kaddr, src_offset,
		  dst_kaddr, dst_offset, dst_size,
		  copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	src_offset_in_page = src_offset % PAGE_SIZE;
	*copied_bytes = PAGE_SIZE - src_offset_in_page;
	*copied_bytes = min_t(u32, *copied_bytes, copy_size);

	err = ssdfs_memcpy(dst_kaddr, dst_offset, dst_size,
			   src_kaddr, src_offset_in_page, PAGE_SIZE,
			   *copied_bytes);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: "
			  "src_kaddr %p, src_offset_in_page %u, "
			  "dst_kaddr %p, dst_offset %u, "
			  "copied_bytes %u, err %d\n",
			  src_kaddr, src_offset_in_page,
			  dst_kaddr, dst_offset,
			  *copied_bytes, err);
		return err;
	}

	return 0;
}

static inline
int ssdfs_iter_copy_to_folio(void *dst_kaddr, u32 dst_offset,
			     void *src_kaddr, u32 src_offset, u32 src_size,
			     u32 copy_size, u32 *copied_bytes)
{
	u32 dst_offset_in_page;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!copied_bytes);
	BUG_ON(copy_size == 0);

	SSDFS_DBG("src_kaddr %p, src_offset %u, "
		  "dst_kaddr %p, dst_offset %u, "
		  "copy_size %u\n",
		  src_kaddr, src_offset,
		  dst_kaddr, dst_offset,
		  copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	dst_offset_in_page = dst_offset % PAGE_SIZE;
	*copied_bytes = PAGE_SIZE - dst_offset_in_page;
	*copied_bytes = min_t(u32, *copied_bytes, copy_size);

	err = ssdfs_memcpy(dst_kaddr, dst_offset_in_page, PAGE_SIZE,
			   src_kaddr, src_offset, src_size,
			   *copied_bytes);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: "
			  "src_kaddr %p, src_offset %u, src_size %u, "
			  "dst_kaddr %p, dst_offset_in_page %u, "
			  "copied_bytes %u, err %d\n",
			  src_kaddr, src_offset, src_size,
			  dst_kaddr, dst_offset_in_page,
			  *copied_bytes, err);
		return err;
	}

	return 0;
}

static inline
int __ssdfs_memcpy_folio(struct folio *dst_folio, u32 dst_off, u32 dst_size,
			 struct folio *src_folio, u32 src_off, u32 src_size,
			 u32 copy_size)
{
	void *src_kaddr;
	void *dst_kaddr;
	u32 src_page, dst_page;
	u32 copied_bytes = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst_folio || !src_folio);

	switch (dst_size) {
	case SSDFS_4KB:
	case SSDFS_8KB:
	case SSDFS_16KB:
	case SSDFS_32KB:
	case SSDFS_64KB:
	case SSDFS_128KB:
		/* expected block size */
		break;

	default:
		SSDFS_ERR("unexpected dst_size %u\n",
			  dst_size);
		return -EINVAL;
	}

	switch (src_size) {
	case SSDFS_4KB:
	case SSDFS_8KB:
	case SSDFS_16KB:
	case SSDFS_32KB:
	case SSDFS_64KB:
	case SSDFS_128KB:
		/* expected block size */
		break;

	default:
		SSDFS_ERR("unexpected src_size %u\n",
			  src_size);
		return -EINVAL;
	}

	if (dst_size > folio_size(dst_folio) ||
	    copy_size > folio_size(dst_folio)) {
		SSDFS_ERR("fail to copy: "
			  "dst_size %u, copy_size %u, folio_size %zu\n",
			  dst_size, copy_size, folio_size(dst_folio));
		return -ERANGE;
	}

	if (src_size > folio_size(src_folio) ||
	    copy_size > folio_size(src_folio)) {
		SSDFS_ERR("fail to copy: "
			  "src_size %u, copy_size %u, folio_size %zu\n",
			  src_size, copy_size, folio_size(src_folio));
		return -ERANGE;
	}

	if ((src_off + copy_size) > src_size) {
		SSDFS_ERR("fail to copy: "
			  "src_off %u, copy_size %u, src_size %u\n",
			  src_off, copy_size, src_size);
		return -ERANGE;
	}

	if ((dst_off + copy_size) > dst_size) {
		SSDFS_ERR("fail to copy: "
			  "dst_off %u, copy_size %u, dst_size %u\n",
			  dst_off, copy_size, dst_size);
		return -ERANGE;
	}

	SSDFS_DBG("dst_folio %p, dst_off %u, dst_size %u, "
		  "src_folio %p, src_off %u, src_size %u, "
		  "copy_size %u\n",
		  dst_folio, dst_off, dst_size,
		  src_folio, src_off, src_size,
		  copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	if (copy_size == 0) {
		SSDFS_ERR("copy_size == 0\n");
		return -ERANGE;
	}

	while (copied_bytes < copy_size) {
		u32 src_iter_offset;
		u32 dst_iter_offset;
		u32 iter_bytes;

		src_iter_offset = src_off + copied_bytes;
		src_page = src_iter_offset >> PAGE_SHIFT;

		dst_iter_offset = dst_off + copied_bytes;
		dst_page = dst_iter_offset >> PAGE_SHIFT;

		src_kaddr = kmap_local_folio(src_folio, src_page * PAGE_SIZE);
		dst_kaddr = kmap_local_folio(dst_folio, dst_page * PAGE_SIZE);
		err = ssdfs_iter_copy(dst_kaddr, dst_iter_offset,
				      src_kaddr, src_iter_offset,
				      copy_size - copied_bytes,
				      &iter_bytes);
		kunmap_local(dst_kaddr);
		kunmap_local(src_kaddr);

		if (unlikely(err)) {
			SSDFS_ERR("fail to copy folio: "
				  "src_page %u, src_iter_offset %u, "
				  "dst_page %u, dst_iter_offset %u, "
				  "iter_bytes %u, err %d\n",
				  src_page, src_iter_offset,
				  dst_page, dst_iter_offset,
				  iter_bytes, err);
			return err;
		}

		copied_bytes += iter_bytes;
	}

	if (copied_bytes != copy_size) {
		SSDFS_ERR("copied_bytes %u != copy_size %u\n",
			  copied_bytes, copy_size);
		return -ERANGE;
	}

	flush_dcache_folio(dst_folio);

	return 0;
}

static inline
int ssdfs_memcpy_folio(struct ssdfs_smart_folio *dst_folio,
			struct ssdfs_smart_folio *src_folio,
			u32 copy_size)
{
	u32 dst_off;
	u32 src_off;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst_folio || !src_folio);
#endif /* CONFIG_SSDFS_DEBUG */

	dst_off = dst_folio->desc.page_offset +
			dst_folio->desc.offset_inside_page;
	src_off = src_folio->desc.page_offset +
			src_folio->desc.offset_inside_page;

	return __ssdfs_memcpy_folio(dst_folio->ptr,
				    dst_off, dst_folio->desc.block_size,
				    src_folio->ptr,
				    src_off, src_folio->desc.block_size,
				    copy_size);
}

static inline
int __ssdfs_memcpy_from_folio(void *dst, u32 dst_off, u32 dst_size,
			      struct folio *folio, u32 src_off, u32 src_size,
			      u32 copy_size)
{
	void *src_kaddr;
	u32 src_page;
	u32 copied_bytes = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	switch (src_size) {
	case SSDFS_4KB:
	case SSDFS_8KB:
	case SSDFS_16KB:
	case SSDFS_32KB:
	case SSDFS_64KB:
	case SSDFS_128KB:
		/* expected block size */
		break;

	default:
		SSDFS_ERR("unexpected src_size %u\n",
			  src_size);
		return -EINVAL;
	}

	if (src_size > folio_size(folio) ||
	    copy_size > folio_size(folio)) {
		SSDFS_ERR("fail to copy: "
			  "src_size %u, copy_size %u, folio_size %zu\n",
			  src_size, copy_size, folio_size(folio));
		return -ERANGE;
	}

	if ((src_off + copy_size) > src_size) {
		SSDFS_ERR("fail to copy: "
			  "src_off %u, copy_size %u, src_size %u\n",
			  src_off, copy_size, src_size);
		return -ERANGE;
	}

	if ((dst_off + copy_size) > dst_size) {
		SSDFS_ERR("fail to copy: "
			  "dst_off %u, copy_size %u, dst_size %u\n",
			  dst_off, copy_size, dst_size);
		return -ERANGE;
	}

	SSDFS_DBG("dst %p, dst_off %u, dst_size %u, "
		  "folio %p, src_off %u, src_size %u, "
		  "copy_size %u\n",
		  dst, dst_off, dst_size,
		  folio, src_off, src_size,
		  copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	if (copy_size == 0) {
		SSDFS_ERR("copy_size == 0\n");
		return -ERANGE;
	}

	while (copied_bytes < copy_size) {
		u32 src_iter_offset;
		u32 dst_iter_offset;
		u32 iter_bytes;

		src_iter_offset = src_off + copied_bytes;
		src_page = src_iter_offset >> PAGE_SHIFT;

		dst_iter_offset = dst_off + copied_bytes;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("src_off %u, src_iter_offset %u, src_page %u, "
			  "dst_off %u, dst_iter_offset %u\n",
			  src_off, src_iter_offset, src_page,
			  dst_off, dst_iter_offset);
#endif /* CONFIG_SSDFS_DEBUG */

		src_kaddr = kmap_local_folio(folio, src_page * PAGE_SIZE);
		err = ssdfs_iter_copy_from_folio(dst, dst_iter_offset, dst_size,
						 src_kaddr, src_iter_offset,
						 copy_size - copied_bytes,
						 &iter_bytes);
		kunmap_local(src_kaddr);

		if (unlikely(err)) {
			SSDFS_ERR("fail to copy folio: "
				  "src_page %u, src_iter_offset %u, "
				  "dst_iter_offset %u, "
				  "iter_bytes %u, err %d\n",
				  src_page, src_iter_offset,
				  dst_iter_offset,
				  iter_bytes, err);
			return err;
		}

		copied_bytes += iter_bytes;
	}

	if (copied_bytes != copy_size) {
		SSDFS_ERR("copied_bytes %u != copy_size %u\n",
			  copied_bytes, copy_size);
		return -ERANGE;
	}

	return 0;
}

static inline
int ssdfs_memcpy_from_folio(void *dst, u32 dst_off, u32 dst_size,
			    struct ssdfs_smart_folio *src_folio,
			    u32 copy_size)
{
	u32 src_off;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst || !src_folio);
#endif /* CONFIG_SSDFS_DEBUG */

	src_off = src_folio->desc.page_offset +
			src_folio->desc.offset_inside_page;

	return __ssdfs_memcpy_from_folio(dst, dst_off, dst_size,
					 src_folio->ptr,
					 src_off, folio_size(src_folio->ptr),
					 copy_size);
}

static inline
int __ssdfs_memcpy_to_folio(struct folio *folio, u32 dst_off, u32 dst_size,
			    void *src, u32 src_off, u32 src_size,
			    u32 copy_size)
{
	void *dst_kaddr;
	u32 dst_page;
	u32 copied_bytes = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	switch (dst_size) {
	case SSDFS_4KB:
	case SSDFS_8KB:
	case SSDFS_16KB:
	case SSDFS_32KB:
	case SSDFS_64KB:
	case SSDFS_128KB:
		/* expected block size */
		break;

	default:
		SSDFS_ERR("unexpected dst_size %u\n",
			  dst_size);
		return -EINVAL;
	}

	if (dst_size > folio_size(folio) ||
	    copy_size > folio_size(folio)) {
		SSDFS_ERR("fail to copy: "
			  "dst_size %u, copy_size %u, folio_size %zu\n",
			  dst_size, copy_size, folio_size(folio));
		return -ERANGE;
	}

	if ((src_off + copy_size) > src_size) {
		SSDFS_ERR("fail to copy: "
			  "src_off %u, copy_size %u, src_size %u\n",
			  src_off, copy_size, src_size);
		return -ERANGE;
	}

	if ((dst_off + copy_size) > dst_size) {
		SSDFS_ERR("fail to copy: "
			  "dst_off %u, copy_size %u, dst_size %u\n",
			  dst_off, copy_size, dst_size);
		return -ERANGE;
	}

	SSDFS_DBG("folio %p, dst_off %u, dst_size %u, "
		  "src %p, src_off %u, src_size %u, "
		  "copy_size %u\n",
		  folio, dst_off, dst_size,
		  src, src_off, src_size,
		  copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	if (copy_size == 0) {
		SSDFS_ERR("copy_size == 0\n");
		return -ERANGE;
	}

	while (copied_bytes < copy_size) {
		u32 src_iter_offset;
		u32 dst_iter_offset;
		u32 iter_bytes;

		src_iter_offset = src_off + copied_bytes;

		dst_iter_offset = dst_off + copied_bytes;
		dst_page = dst_iter_offset >> PAGE_SHIFT;

		dst_kaddr = kmap_local_folio(folio, dst_page * PAGE_SIZE);
		err = ssdfs_iter_copy_to_folio(dst_kaddr, dst_iter_offset,
						src, src_iter_offset, src_size,
						copy_size - copied_bytes,
						&iter_bytes);
		kunmap_local(dst_kaddr);

		if (unlikely(err)) {
			SSDFS_ERR("fail to copy folio: "
				  "src_iter_offset %u, "
				  "dst_page %u, dst_iter_offset %u, "
				  "iter_bytes %u, err %d\n",
				  src_iter_offset,
				  dst_page, dst_iter_offset,
				  iter_bytes, err);
			return err;
		}

		copied_bytes += iter_bytes;
	}

	if (copied_bytes != copy_size) {
		SSDFS_ERR("copied_bytes %u != copy_size %u\n",
			  copied_bytes, copy_size);
		return -ERANGE;
	}

	flush_dcache_folio(folio);

	return 0;
}

static inline
int ssdfs_memcpy_to_folio(struct ssdfs_smart_folio *dst_folio,
			  void *src, u32 src_off, u32 src_size,
			  u32 copy_size)
{
	u32 dst_off;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst_folio);
#endif /* CONFIG_SSDFS_DEBUG */

	dst_off = dst_folio->desc.page_offset +
			dst_folio->desc.offset_inside_page;

	return __ssdfs_memcpy_to_folio(dst_folio->ptr,
					dst_off, dst_folio->desc.block_size,
					src, src_off, src_size,
					copy_size);
}

static inline
int ssdfs_memcpy_to_batch(struct folio_batch *batch, u32 dst_off,
			  void *src, u32 src_off, u32 src_size,
			  u32 copy_size)
{
	struct folio *folio = NULL;
	int index;
	u32 batch_size;
	u32 offset;
	u32 processed_bytes = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!batch || !src);

	SSDFS_DBG("dst_off %u, src_off %u, "
		  "src_size %u, copy_size %u\n",
		  dst_off, src_off, src_size, copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	batch_size = folio_batch_count(batch);
	offset = 0;
	for (index = 0; index < batch_size; index++) {
		folio = batch->folios[index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		offset += folio_size(folio);

		if (dst_off <= offset)
			break;
	}

	if (!folio) {
		SSDFS_ERR("fail to find folio: "
			  "dst_off %u\n",
			  dst_off);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(index >= folio_batch_count(batch));
#endif /* CONFIG_SSDFS_DEBUG */

	while (processed_bytes < copy_size) {
		u32 offset_inside_folio;
		u32 dst_size;
		u32 copied_bytes = 0;

		if (index >= folio_batch_count(batch)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("stop copy operation: "
				  "index %d, batch_size %u\n",
				  index,
				  folio_batch_count(batch));
#endif /* CONFIG_SSDFS_DEBUG */
			break;
		}

		folio = batch->folios[index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		offset_inside_folio = dst_off + processed_bytes;
		offset_inside_folio %= folio_size(folio);
		dst_size = folio_size(folio) - offset_inside_folio;

		copied_bytes = min_t(u32, src_size, dst_size);
		copied_bytes = min_t(u32, copied_bytes,
					copy_size - processed_bytes);

		err = __ssdfs_memcpy_to_folio(folio,
						offset_inside_folio,
						folio_size(folio),
						src,
						src_off + processed_bytes,
						src_size,
						copied_bytes);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: "
				  "offset_inside_folio %u, "
				  "folio_size %zu, "
				  "copied_bytes %u, err %d\n",
				  offset_inside_folio,
				  folio_size(folio),
				  copied_bytes,
				  err);
			return err;
		}

		processed_bytes += copied_bytes;

		index++;
	}

	if (processed_bytes < copy_size) {
		SSDFS_ERR("fail to copy: "
			  "processed_bytes %u < copy_size %u\n",
			  processed_bytes, copy_size);
		return -ERANGE;
	}

	return 0;
}

static inline
int ssdfs_memcpy_from_batch(void *dst, u32 dst_off, u32 dst_size,
			    struct folio_batch *batch, u32 src_off,
			    u32 copy_size)
{
	struct folio *folio = NULL;
	int index;
	u32 batch_size;
	u32 offset;
	u32 processed_bytes = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst || !batch);

	SSDFS_DBG("dst_off %u, src_off %u, "
		  "dst_size %u, copy_size %u\n",
		  dst_off, src_off, dst_size, copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	batch_size = folio_batch_count(batch);
	offset = 0;
	for (index = 0; index < batch_size; index++) {
		folio = batch->folios[index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		offset += folio_size(folio);

		if (src_off <= offset)
			break;
	}

	if (!folio) {
		SSDFS_ERR("fail to find folio: "
			  "dst_off %u\n",
			  dst_off);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("index %d, batch_size %u, "
		  "offset %u, src_off %u, "
		  "folio_size %zu\n",
		  index, batch_size,
		  offset, src_off,
		  folio_size(folio));

	BUG_ON(index >= folio_batch_count(batch));
#endif /* CONFIG_SSDFS_DEBUG */

	while (processed_bytes < copy_size) {
		u32 offset_inside_folio;
		u32 src_size;
		u32 copied_bytes = 0;

		if (index >= folio_batch_count(batch)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("stop copy operation: "
				  "index %d, batch_size %u\n",
				  index,
				  folio_batch_count(batch));
#endif /* CONFIG_SSDFS_DEBUG */
			break;
		}

		folio = batch->folios[index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

		offset_inside_folio = src_off + processed_bytes;
		offset_inside_folio %= folio_size(folio);
		src_size = folio_size(folio) - offset_inside_folio;

		copied_bytes = min_t(u32, src_size, dst_size);
		copied_bytes = min_t(u32, copied_bytes,
					copy_size - processed_bytes);

		err = __ssdfs_memcpy_from_folio(dst,
						dst_off,
						dst_size,
						folio,
						offset_inside_folio,
						folio_size(folio),
						copied_bytes);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: "
				  "offset_inside_folio %u, "
				  "folio_size %zu, "
				  "copied_bytes %u, err %d\n",
				  offset_inside_folio,
				  folio_size(folio),
				  copied_bytes,
				  err);
			return err;
		}

		processed_bytes += copied_bytes;

		index++;
	}

	if (processed_bytes < copy_size) {
		SSDFS_ERR("fail to copy: "
			  "processed_bytes %u < copy_size %u\n",
			  processed_bytes, copy_size);
		return -ERANGE;
	}

	return 0;
}

static inline
int ssdfs_memcpy_batch2batch(struct folio_batch *dst_batch, u32 dst_off,
			     struct folio_batch *src_batch, u32 src_off,
			     u32 copy_size)
{
	struct folio *src_folio = NULL;
	struct folio *dst_folio = NULL;
	int src_index, dst_index;
	u32 batch_size;
	u32 offset;
	u32 processed_bytes = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst_batch || !src_batch);

	SSDFS_DBG("dst_off %u, src_off %u, "
		  "copy_size %u\n",
		  dst_off, src_off, copy_size);
#endif /* CONFIG_SSDFS_DEBUG */

	batch_size = folio_batch_count(src_batch);
	offset = 0;
	for (src_index = 0; src_index < batch_size; src_index++) {
		src_folio = src_batch->folios[src_index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!src_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		offset += folio_size(src_folio);

		if (src_off <= offset)
			break;
	}

	if (!src_folio) {
		SSDFS_ERR("fail to find source folio: "
			  "src_off %u\n",
			  src_off);
		return -ERANGE;
	}

	batch_size = folio_batch_count(dst_batch);
	offset = 0;
	for (dst_index = 0; dst_index < batch_size; dst_index++) {
		dst_folio = dst_batch->folios[dst_index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!dst_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		offset += folio_size(dst_folio);

		if (dst_off <= offset)
			break;
	}

	if (!dst_folio) {
		SSDFS_ERR("fail to find destination folio: "
			  "dst_off %u\n",
			  dst_off);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(src_index >= folio_batch_count(src_batch));
	BUG_ON(dst_index >= folio_batch_count(dst_batch));
#endif /* CONFIG_SSDFS_DEBUG */

	while (processed_bytes < copy_size) {
		u32 src_offset_inside_folio;
		u32 dst_offset_inside_folio;
		u32 src_size;
		u32 dst_size;
		u32 copied_bytes = 0;

		if (src_index >= folio_batch_count(src_batch) ||
		    dst_index >= folio_batch_count(dst_batch)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("stop copy operation: "
				  "src_index %d, src_batch_size %u, "
				  "dst_index %d, dst_batch_size %u\n",
				  src_index,
				  folio_batch_count(src_batch),
				  dst_index,
				  folio_batch_count(dst_batch));
#endif /* CONFIG_SSDFS_DEBUG */
			break;
		}

		src_folio = src_batch->folios[src_index];
		dst_folio = dst_batch->folios[dst_index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!src_folio);
		BUG_ON(!dst_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		src_offset_inside_folio = src_off + processed_bytes;
		src_offset_inside_folio %= folio_size(src_folio);
		src_size = folio_size(src_folio) - src_offset_inside_folio;

		dst_offset_inside_folio = dst_off + processed_bytes;
		dst_offset_inside_folio %= folio_size(dst_folio);
		dst_size = folio_size(dst_folio) - dst_offset_inside_folio;

		copied_bytes = min_t(u32, src_size, dst_size);
		copied_bytes = min_t(u32, copied_bytes,
					copy_size - processed_bytes);

		err = __ssdfs_memcpy_folio(dst_folio,
					   dst_offset_inside_folio,
					   folio_size(dst_folio),
					   src_folio,
					   src_offset_inside_folio,
					   folio_size(src_folio),
					   copied_bytes);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: "
				  "src_offset_inside_folio %u, "
				  "src_folio_size %zu, "
				  "dst_offset_inside_folio %u, "
				  "dst_folio_size %zu, "
				  "copied_bytes %u, err %d\n",
				  src_offset_inside_folio,
				  folio_size(src_folio),
				  dst_offset_inside_folio,
				  folio_size(dst_folio),
				  copied_bytes,
				  err);
			return err;
		}

		processed_bytes += copied_bytes;

		src_index++;
		dst_index++;
	}

	if (processed_bytes < copy_size) {
		SSDFS_ERR("fail to copy: "
			  "processed_bytes %u < copy_size %u\n",
			  processed_bytes, copy_size);
		return -ERANGE;
	}

	return 0;
}

static inline
int ssdfs_memmove(void *dst, u32 dst_off, u32 dst_size,
		  const void *src, u32 src_off, u32 src_size,
		  u32 move_size)
{
#ifdef CONFIG_SSDFS_DEBUG
	if ((src_off + move_size) > src_size) {
		SSDFS_ERR("fail to move: "
			  "src_off %u, move_size %u, src_size %u\n",
			  src_off, move_size, src_size);
		return -ERANGE;
	}

	if ((dst_off + move_size) > dst_size) {
		SSDFS_ERR("fail to move: "
			  "dst_off %u, move_size %u, dst_size %u\n",
			  dst_off, move_size, dst_size);
		return -ERANGE;
	}

	SSDFS_DBG("dst %p, dst_off %u, dst_size %u, "
		  "src %p, src_off %u, src_size %u, "
		  "move_size %u\n",
		  dst, dst_off, dst_size,
		  src, src_off, src_size,
		  move_size);
#endif /* CONFIG_SSDFS_DEBUG */

	memmove((u8 *)dst + dst_off, (u8 *)src + src_off, move_size);
	return 0;
}

static inline
int ssdfs_memmove_folio(struct ssdfs_smart_folio *dst_folio,
			struct ssdfs_smart_folio *src_folio,
			u32 move_size)
{
	void *kaddr;
	u64 src_offset, dst_offset;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst_folio || !src_folio);
#endif /* CONFIG_SSDFS_DEBUG */

	if (src_folio->desc.folio_index == dst_folio->desc.folio_index &&
	    src_folio->desc.page_in_folio == dst_folio->desc.page_in_folio) {
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!src_folio->ptr);
#endif /* CONFIG_SSDFS_DEBUG */

		src_offset = src_folio->desc.offset_inside_page;
		dst_offset = dst_folio->desc.offset_inside_page;

		kaddr = kmap_local_folio(src_folio->ptr,
					 src_folio->desc.page_offset);
		err = ssdfs_memmove(kaddr, dst_offset, PAGE_SIZE,
				    kaddr, src_offset, PAGE_SIZE,
				    move_size);
		flush_dcache_folio(src_folio->ptr);
		kunmap_local(kaddr);
	} else {
		err = ssdfs_memcpy_folio(dst_folio, src_folio, move_size);
	}

	if (unlikely(err)) {
		SSDFS_ERR("fail to move: err %d\n", err);
		return err;
	}

	return 0;
}

static inline
int __ssdfs_memmove_folio(struct folio *dst_ptr, u32 dst_off, u32 dst_size,
			  struct folio *src_ptr, u32 src_off, u32 src_size,
			  u32 move_size)
{
	struct ssdfs_smart_folio src_folio, dst_folio;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst_ptr || !src_ptr);

	SSDFS_DBG("src_off %u, src_size %u, "
		  "dst_off %u, dst_size %u\n",
		  src_off, src_size,
		  dst_off, dst_size);
#endif /* CONFIG_SSDFS_DEBUG */

	err = SSDFS_OFF2FOLIO(folio_size(src_ptr), src_off, &src_folio.desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert offset into folio: "
			  "offset %u, err %d\n",
			  src_off, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!IS_SSDFS_OFF2FOLIO_VALID(&src_folio.desc));
#endif /* CONFIG_SSDFS_DEBUG */

	src_folio.ptr = src_ptr;

	err = SSDFS_OFF2FOLIO(folio_size(dst_ptr), dst_off, &dst_folio.desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert offset into folio: "
			  "offset %u, err %d\n",
			  dst_off, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!IS_SSDFS_OFF2FOLIO_VALID(&dst_folio.desc));
#endif /* CONFIG_SSDFS_DEBUG */

	dst_folio.ptr = dst_ptr;

	return ssdfs_memmove_folio(&dst_folio, &src_folio, move_size);
}

static inline
int ssdfs_memmove_inside_batch(struct folio_batch *batch,
				u32 dst_off, u32 src_off,
				u32 move_size)
{
	struct folio *src_folio = NULL;
	struct folio *dst_folio = NULL;
	int src_index, dst_index;
	u32 batch_size;
	u32 offset;
	u32 processed_bytes = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!batch);

	SSDFS_DBG("dst_off %u, src_off %u, move_size %u\n",
		  dst_off, src_off, move_size);
#endif /* CONFIG_SSDFS_DEBUG */

	batch_size = folio_batch_count(batch);

	offset = 0;
	for (src_index = 0; src_index < batch_size; src_index++) {
		src_folio = batch->folios[src_index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!src_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		offset += folio_size(src_folio);

		if (src_off <= offset)
			break;
	}

	if (!src_folio) {
		SSDFS_ERR("fail to find source folio: "
			  "src_off %u\n",
			  src_off);
		return -ERANGE;
	}

	offset = 0;
	for (dst_index = 0; dst_index < batch_size; dst_index++) {
		dst_folio = batch->folios[dst_index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!dst_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		offset += folio_size(dst_folio);

		if (dst_off <= offset)
			break;
	}

	if (!dst_folio) {
		SSDFS_ERR("fail to find destination folio: "
			  "dst_off %u\n",
			  dst_off);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("src_index %d, dst_index %d, batch_size %u\n",
		  src_index, dst_index,
		  folio_batch_count(batch));

	BUG_ON(src_index >= folio_batch_count(batch));
	BUG_ON(dst_index >= folio_batch_count(batch));
#endif /* CONFIG_SSDFS_DEBUG */

	while (processed_bytes < move_size) {
		u32 src_offset_inside_folio;
		u32 dst_offset_inside_folio;
		u32 src_size;
		u32 dst_size;
		u32 copied_bytes = 0;

		if (src_index >= folio_batch_count(batch) ||
		    dst_index >= folio_batch_count(batch)) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("stop copy operation: "
				  "src_index %d, dst_index %d, "
				  "batch_size %u\n",
				  src_index, dst_index,
				  folio_batch_count(batch));
#endif /* CONFIG_SSDFS_DEBUG */
			break;
		}

		src_folio = batch->folios[src_index];
		dst_folio = batch->folios[dst_index];

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!src_folio);
		BUG_ON(!dst_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		src_offset_inside_folio = src_off + processed_bytes;
		src_offset_inside_folio %= folio_size(src_folio);
		src_size = folio_size(src_folio) - src_offset_inside_folio;

		dst_offset_inside_folio = dst_off + processed_bytes;
		dst_offset_inside_folio %= folio_size(dst_folio);
		dst_size = folio_size(dst_folio) - dst_offset_inside_folio;

		copied_bytes = min_t(u32, src_size, dst_size);
		copied_bytes = min_t(u32, copied_bytes,
					move_size - processed_bytes);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("src_off %u, dst_off %u, processed_bytes %u, "
			  "src_offset_inside_folio %u, src_size %u, "
			  "dst_offset_inside_folio %u, dst_size %u, "
			  "move_size %u, copied_bytes %u\n",
			  src_off, dst_off, processed_bytes,
			  src_offset_inside_folio, src_size,
			  dst_offset_inside_folio, dst_size,
			  move_size, copied_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

		if (src_index == dst_index) {
			err = __ssdfs_memmove_folio(dst_folio,
						    dst_offset_inside_folio,
						    folio_size(dst_folio),
						    src_folio,
						    src_offset_inside_folio,
						    folio_size(src_folio),
						    copied_bytes);
		} else {
			err = __ssdfs_memcpy_folio(dst_folio,
						   dst_offset_inside_folio,
						   folio_size(dst_folio),
						   src_folio,
						   src_offset_inside_folio,
						   folio_size(src_folio),
						   copied_bytes);
		}

		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: "
				  "src_offset_inside_folio %u, "
				  "src_folio_size %zu, "
				  "dst_offset_inside_folio %u, "
				  "dst_folio_size %zu, "
				  "copied_bytes %u, err %d\n",
				  src_offset_inside_folio,
				  folio_size(src_folio),
				  dst_offset_inside_folio,
				  folio_size(dst_folio),
				  copied_bytes,
				  err);
			return err;
		}

		processed_bytes += copied_bytes;

		src_index++;
		dst_index++;
	}

	if (processed_bytes < move_size) {
		SSDFS_ERR("fail to move: "
			  "processed_bytes %u < move_size %u\n",
			  processed_bytes, move_size);
		return -ERANGE;
	}

	return 0;
}

static inline
int __ssdfs_memset_folio(struct folio *folio, u32 dst_off, u32 dst_size,
			 int value, u32 set_size)
{
	void *dst_kaddr;
	u32 dst_page;
	u32 processed_bytes = 0;

#ifdef CONFIG_SSDFS_DEBUG
	switch (dst_size) {
	case SSDFS_4KB:
	case SSDFS_8KB:
	case SSDFS_16KB:
	case SSDFS_32KB:
	case SSDFS_64KB:
	case SSDFS_128KB:
		/* expected block size */
		break;

	default:
		SSDFS_ERR("unexpected dst_size %u\n",
			  dst_size);
		return -EINVAL;
	}

	if (dst_size > folio_size(folio) ||
	    set_size > folio_size(folio)) {
		SSDFS_ERR("fail to copy: "
			  "dst_size %u, set_size %u, folio_size %zu\n",
			  dst_size, set_size, folio_size(folio));
		return -ERANGE;
	}

	if ((dst_off + set_size) > dst_size) {
		SSDFS_WARN("fail to memset: "
			   "dst_off %u, set_size %u, dst_size %u\n",
			   dst_off, set_size, dst_size);
		return -ERANGE;
	}

	SSDFS_DBG("folio %p, dst_off %u, dst_size %u, "
		  "value %#x, set_size %u\n",
		  folio, dst_off, dst_size,
		  value, set_size);
#endif /* CONFIG_SSDFS_DEBUG */

	if (set_size == 0) {
		SSDFS_ERR("set_size == 0\n");
		return -ERANGE;
	}

	while (processed_bytes < set_size) {
		u32 dst_iter_offset;
		u32 iter_bytes;

		dst_iter_offset = dst_off + processed_bytes;
		dst_page = dst_iter_offset >> PAGE_SHIFT;
		dst_iter_offset = dst_iter_offset % PAGE_SIZE;

		iter_bytes = min_t(u32, PAGE_SIZE - dst_iter_offset,
				   set_size - processed_bytes);

		dst_kaddr = kmap_local_folio(folio, dst_page * PAGE_SIZE);
		memset((u8 *)dst_kaddr + dst_iter_offset,
			value, iter_bytes);
		kunmap_local(dst_kaddr);

		processed_bytes += iter_bytes;
	}

	if (processed_bytes != set_size) {
		SSDFS_ERR("processed_bytes %u != set_size %u\n",
			  processed_bytes, set_size);
		return -ERANGE;
	}

	flush_dcache_folio(folio);

	return 0;
}

static inline
int ssdfs_memset_folio(struct ssdfs_smart_folio *dst_folio,
			int value, u32 set_size)
{
	u32 dst_off;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst_folio);
#endif /* CONFIG_SSDFS_DEBUG */

	dst_off = dst_folio->desc.page_offset +
			dst_folio->desc.offset_inside_page;

	return __ssdfs_memset_folio(dst_folio->ptr,
				    dst_off, dst_folio->desc.block_size,
				    value, set_size);
}

static inline
int __ssdfs_memzero_folio(struct folio *folio, u32 dst_off, u32 dst_size,
			  u32 set_size)
{
	return __ssdfs_memset_folio(folio, dst_off, dst_size,
				    0, set_size);
}

static inline
int ssdfs_memzero_folio(struct ssdfs_smart_folio *dst_folio,
			u32 set_size)
{
	u32 dst_off;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst_folio);
#endif /* CONFIG_SSDFS_DEBUG */

	dst_off = dst_folio->desc.page_offset +
				dst_folio->desc.offset_inside_page;

	return __ssdfs_memzero_folio(dst_folio->ptr,
				     dst_off, dst_folio->desc.block_size,
				     set_size);
}

static inline
u32 SSDFS_MEM_PAGES_PER_FOLIO(struct folio *folio)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	return (u32)folio_size(folio) >> PAGE_SHIFT;
}

static inline
u32 SSDFS_MEM_PAGES_PER_LOGICAL_BLOCK(struct ssdfs_fs_info *fsi)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	return fsi->pagesize >> PAGE_SHIFT;
}

static inline
bool is_ssdfs_file_inline(struct ssdfs_inode_info *ii)
{
	return atomic_read(&ii->private_flags) & SSDFS_INODE_HAS_INLINE_FILE;
}

static inline
size_t ssdfs_inode_inline_file_capacity(struct inode *inode)
{
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	size_t raw_inode_size;
	size_t metadata_len;

	raw_inode_size = ii->raw_inode_size;
	metadata_len = offsetof(struct ssdfs_inode, internal);

	if (raw_inode_size <= metadata_len) {
		SSDFS_ERR("corrupted raw inode: "
			  "raw_inode_size %zu, metadata_len %zu\n",
			  raw_inode_size, metadata_len);
		return 0;
	}

	return raw_inode_size - metadata_len;
}

/*
 * __ssdfs_generate_name_hash() - generate a name's hash
 * @name: pointer on the name's string
 * @len: length of the name
 * @inline_name_max_len: max length of inline name
 */
static inline
u64 __ssdfs_generate_name_hash(const char *name, size_t len,
				size_t inline_name_max_len)
{
	u32 hash32_lo, hash32_hi;
	size_t copy_len;
	u64 name_hash;
	u32 diff = 0;
	u8 symbol1, symbol2;
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!name);

	SSDFS_DBG("name %s, len %zu, inline_name_max_len %zu\n",
		  name, len, inline_name_max_len);
#endif /* CONFIG_SSDFS_DEBUG */

	if (len == 0) {
		SSDFS_ERR("invalid len %zu\n", len);
		return U64_MAX;
	}

	copy_len = min_t(size_t, len, inline_name_max_len);
	hash32_lo = full_name_hash(NULL, name, copy_len);

	if (len <= inline_name_max_len) {
		hash32_hi = len;

		for (i = 1; i < len; i++) {
			symbol1 = (u8)name[i - 1];
			symbol2 = (u8)name[i];
			diff = 0;

			if (symbol1 > symbol2)
				diff = symbol1 - symbol2;
			else
				diff = symbol2 - symbol1;

			hash32_hi += diff * symbol1;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("hash32_hi %x, symbol1 %x, "
				  "symbol2 %x, index %d, diff %u\n",
				  hash32_hi, symbol1, symbol2,
				  i, diff);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	} else {
		hash32_hi = full_name_hash(NULL,
					   name + inline_name_max_len,
					   len - copy_len);
	}

	name_hash = SSDFS_NAME_HASH(hash32_lo, hash32_hi);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("name %s, len %zu, name_hash %llx\n",
		  name, len, name_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	return name_hash;
}

/*
 * __is_ssdfs_segment_header_magic_valid() - check segment header's magic
 * @magic: pointer on magic value
 */
static inline
bool __is_ssdfs_segment_header_magic_valid(struct ssdfs_signature *magic)
{
	return le16_to_cpu(magic->key) == SSDFS_SEGMENT_HDR_MAGIC;
}

/*
 * is_ssdfs_segment_header_magic_valid() - check segment header's magic
 * @hdr: segment header
 */
static inline
bool is_ssdfs_segment_header_magic_valid(struct ssdfs_segment_header *hdr)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!hdr);
#endif /* CONFIG_SSDFS_DEBUG */

	return __is_ssdfs_segment_header_magic_valid(&hdr->volume_hdr.magic);
}

/*
 * is_ssdfs_partial_log_header_magic_valid() - check partial log header's magic
 * @magic: pointer on magic value
 */
static inline
bool is_ssdfs_partial_log_header_magic_valid(struct ssdfs_signature *magic)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!magic);
#endif /* CONFIG_SSDFS_DEBUG */

	return le16_to_cpu(magic->key) == SSDFS_PARTIAL_LOG_HDR_MAGIC;
}

/*
 * is_ssdfs_volume_header_csum_valid() - check volume header checksum
 * @vh_buf: volume header buffer
 * @buf_size: size of buffer in bytes
 */
static inline
bool is_ssdfs_volume_header_csum_valid(void *vh_buf, size_t buf_size)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!vh_buf);
#endif /* CONFIG_SSDFS_DEBUG */

	return is_csum_valid(&SSDFS_VH(vh_buf)->check, vh_buf, buf_size);
}

/*
 * is_ssdfs_partial_log_header_csum_valid() - check partial log header checksum
 * @plh_buf: partial log header buffer
 * @buf_size: size of buffer in bytes
 */
static inline
bool is_ssdfs_partial_log_header_csum_valid(void *plh_buf, size_t buf_size)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!plh_buf);
#endif /* CONFIG_SSDFS_DEBUG */

	return is_csum_valid(&SSDFS_PLH(plh_buf)->check, plh_buf, buf_size);
}

/*
 * __is_ssdfs_log_footer_magic_valid() - check log footer's magic
 * @magic: pointer on magic value
 */
static inline
bool __is_ssdfs_log_footer_magic_valid(struct ssdfs_signature *magic)
{
	return le16_to_cpu(magic->key) == SSDFS_LOG_FOOTER_MAGIC;
}

/*
 * is_ssdfs_log_footer_magic_valid() - check log footer's magic
 * @footer: log footer
 */
static inline
bool is_ssdfs_log_footer_magic_valid(struct ssdfs_log_footer *footer)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!footer);
#endif /* CONFIG_SSDFS_DEBUG */

	return __is_ssdfs_log_footer_magic_valid(&footer->volume_state.magic);
}

/*
 * is_ssdfs_log_footer_csum_valid() - check log footer's checksum
 * @buf: buffer with log footer
 * @size: size of buffer in bytes
 */
static inline
bool is_ssdfs_log_footer_csum_valid(void *buf, size_t buf_size)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!buf);
#endif /* CONFIG_SSDFS_DEBUG */

	return is_csum_valid(&SSDFS_LF(buf)->volume_state.check, buf, buf_size);
}

/*
 * is_ssdfs_uuid_and_fs_ctime_actual() - check that UUID and create time are equal
 * @fsi: shared file system info
 * @buf: logical block's buffer
 */
static inline
bool is_ssdfs_uuid_and_fs_ctime_actual(struct ssdfs_fs_info *fsi,
					const void *buf)
{
	struct ssdfs_volume_header *vh;
	struct ssdfs_signature *magic;
	struct ssdfs_segment_header *seg_hdr = NULL;
	struct ssdfs_partial_log_header *pl_hdr = NULL;
	struct ssdfs_log_footer *footer = NULL;
	__le8 *uuid = NULL;
	u64 create_time = U64_MAX;
	bool uuid_is_equal = false;
	bool fs_ctime_is_equal = false;

	vh = SSDFS_VH(buf);
	magic = (struct ssdfs_signature *)buf;

	if (is_ssdfs_magic_valid(&vh->magic)) {
		if (__is_ssdfs_segment_header_magic_valid(magic)) {
			seg_hdr = SSDFS_SEG_HDR(buf);
			uuid = seg_hdr->volume_hdr.uuid;
			create_time =
				le64_to_cpu(seg_hdr->volume_hdr.create_time);
		} else if (is_ssdfs_partial_log_header_magic_valid(magic)) {
			pl_hdr = SSDFS_PLH(buf);
			uuid = pl_hdr->uuid;
			create_time = le64_to_cpu(pl_hdr->volume_create_time);
		} else if (__is_ssdfs_log_footer_magic_valid(magic)) {
			footer = SSDFS_LF(buf);
			uuid = footer->volume_state.uuid;
			create_time = U64_MAX;
		} else
			goto finish_check;

		spin_lock(&fsi->volume_state_lock);
		uuid_is_equal = is_uuids_identical((u8 *)uuid, fsi->fs_uuid);
		spin_unlock(&fsi->volume_state_lock);

		if (create_time != U64_MAX)
			fs_ctime_is_equal = create_time == fsi->fs_ctime;
		else
			fs_ctime_is_equal = true;
	}

finish_check:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("uuid_is_equal %#x, fs_ctime_is_equal %#x\n",
		  uuid_is_equal, fs_ctime_is_equal);
#endif /* CONFIG_SSDFS_DEBUG */

	if (uuid_is_equal && fs_ctime_is_equal)
		return true;
	else
		return false;
}

/*
 * ssdfs_compare_fs_ctime() - compare FS creation times
 * @fsi: shared file system info
 * @buf: log header buffer
 */
static inline
int ssdfs_compare_fs_ctime(struct ssdfs_fs_info *fsi,
			   const void *buf)
{
	struct ssdfs_signature *magic;
	struct ssdfs_segment_header *seg_hdr = NULL;
	struct ssdfs_partial_log_header *pl_hdr = NULL;
	u64 create_time = U64_MAX;

	magic = (struct ssdfs_signature *)buf;
	BUG_ON(!is_ssdfs_magic_valid(magic));

	if (__is_ssdfs_segment_header_magic_valid(magic)) {
		seg_hdr = SSDFS_SEG_HDR(buf);
		create_time = le64_to_cpu(seg_hdr->volume_hdr.create_time);
	} else if (is_ssdfs_partial_log_header_magic_valid(magic)) {
		pl_hdr = SSDFS_PLH(buf);
		create_time = le64_to_cpu(pl_hdr->volume_create_time);
	} else
		BUG();


#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fsi->fs_ctime %llu, create_time %llu\n",
		  fsi->fs_ctime, create_time);
#endif /* CONFIG_SSDFS_DEBUG */


	if (fsi->fs_ctime < create_time)
		return 1;
	else if (fsi->fs_ctime > create_time)
		return -1;
	else
		return 0;
}

static inline
void ssdfs_increase_volume_free_pages(struct ssdfs_fs_info *fsi,
				      u64 new_free_pages)
{
	u64 free_pages;
	u64 volume_capacity;

	mutex_lock(&fsi->resize_mutex);
	volume_capacity = fsi->nsegs * fsi->pages_per_seg;
	mutex_unlock(&fsi->resize_mutex);

	spin_lock(&fsi->volume_state_lock);
	free_pages = fsi->free_pages;
	if ((fsi->free_pages + new_free_pages) < volume_capacity)
		fsi->free_pages += new_free_pages;
	else
		fsi->free_pages = volume_capacity;
	new_free_pages = fsi->free_pages;
	spin_unlock(&fsi->volume_state_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("free_pages %llu, new_free_pages %llu, "
		  "volume_capacity %llu\n",
		  free_pages, new_free_pages,
		  volume_capacity);
#endif /* CONFIG_SSDFS_DEBUG */
}

#define SSDFS_LOG_FOOTER_OFF(seg_hdr)({ \
	u32 offset; \
	int index; \
	struct ssdfs_metadata_descriptor *desc; \
	index = SSDFS_LOG_FOOTER_INDEX; \
	desc = &SSDFS_SEG_HDR(seg_hdr)->desc_array[index]; \
	offset = le32_to_cpu(desc->offset); \
	offset; \
})

#define SSDFS_WAITED_TOO_LONG_MSECS		(SSDFS_DEFAULT_TIMEOUT / 2)

static inline
void ssdfs_check_jiffies_left_till_timeout(unsigned long value)
{
#ifdef CONFIG_SSDFS_DEBUG
	unsigned int msecs;

	msecs = jiffies_to_msecs(SSDFS_DEFAULT_TIMEOUT - value);
	if (msecs >= SSDFS_WAITED_TOO_LONG_MSECS)
		SSDFS_WARN("function waited %u msecs\n", msecs);
#endif /* CONFIG_SSDFS_DEBUG */
}

#define SSDFS_WAIT_COMPLETION(end)({ \
	unsigned long res; \
	int err = 0; \
	res = wait_for_completion_timeout(end, SSDFS_DEFAULT_TIMEOUT); \
	if (res == 0) { \
		err = -ETIMEDOUT; \
	} else { \
		ssdfs_check_jiffies_left_till_timeout(res); \
	} \
	err; \
})

/*
 * ssdfs_wait_mount_end() - wait the end of mount operation
 * @fsi: pointer on shared file system object
 *
 * The mount operation can take a long time on a slow storage
 * device (for example, HDD or USB device) and a big volume.
 * The duration of mount doesn't mean the mount failure. The mount
 * logic completes @fsi->mount_end in the case of success and
 * failure. So, the thread keeps waiting the end of mount until
 * the mount_end completion or the request to stop the thread.
 * The thread sleeps in interruptible state to avoid the hung
 * task reports during waiting.
 *
 * RETURN:
 * [success] - mount operation has been finished or
 *             thread has been requested to stop.
 * [failure] - error code:
 *
 * %-ERESTARTSYS - waiting has been interrupted by a signal.
 */
static inline
int ssdfs_wait_mount_end(struct ssdfs_fs_info *fsi)
{
	long res;

	do {
		res = wait_for_completion_interruptible_timeout(&fsi->mount_end,
							SSDFS_DEFAULT_TIMEOUT);
		if (res > 0)
			return 0;
		else if (res < 0)
			return (int)res;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("mount is still in progress: keep waiting\n");
#endif /* CONFIG_SSDFS_DEBUG */
	} while (!kthread_should_stop());

	return 0;
}

#define SSDFS_FSI(ptr) \
	((struct ssdfs_fs_info *)(ptr))
#define SSDFS_BLKT(ptr) \
	((struct ssdfs_area_block_table *)(ptr))
#define SSDFS_FRAGD(ptr) \
	((struct ssdfs_fragment_desc *)(ptr))
#define SSDFS_BLKD(ptr) \
	((struct ssdfs_block_descriptor *)(ptr))
#define SSDFS_BLKSTOFF(ptr) \
	((struct ssdfs_blk_state_offset *)(ptr))
#define SSDFS_STNODE_HDR(ptr) \
	((struct ssdfs_segment_tree_node_header *)(ptr))
#define SSDFS_SNRU_HDR(ptr) \
	((struct ssdfs_snapshot_rules_header *)(ptr))
#define SSDFS_SNRU_INFO(ptr) \
	((struct ssdfs_snapshot_rule_info *)(ptr))
#define SSDFS_RAW_FORK(ptr) \
	((struct ssdfs_raw_fork *)(ptr))

#define SSDFS_LEB2SEG(fsi, leb) \
	((u64)ssdfs_get_seg_id_for_leb_id(fsi, leb))

#endif /* _SSDFS_INLINE_H */
