/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/peb_fsck_thread.c - fsck thread functionality.
 *
 * Copyright (c) 2023-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/kthread.h>
#include <linux/folio_batch.h>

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
#include "peb_mapping_table.h"
#include "request_queue.h"
#include "btree_search.h"
#include "btree_node.h"
#include "extents_queue.h"
#include "btree.h"
#include "diff_on_write.h"
#include "shared_extents_tree.h"
#include "invalidated_extents_tree.h"

#include <trace/events/ssdfs.h>

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_fsck_folio_leaks;
atomic64_t ssdfs_fsck_memory_leaks;
atomic64_t ssdfs_fsck_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_fsck_cache_leaks_increment(void *kaddr)
 * void ssdfs_fsck_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_fsck_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_fsck_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_fsck_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_fsck_kfree(void *kaddr)
 * struct folio *ssdfs_fsck_alloc_folio(gfp_t gfp_mask,
 *                                       unsigned int order)
 * struct folio *ssdfs_fsck_add_batch_folio(struct folio_batch *batch,
 *                                           unsigned int order)
 * void ssdfs_fsck_free_folio(struct folio *folio)
 * void ssdfs_fsck_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(fsck)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(fsck)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_fsck_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_fsck_folio_leaks, 0);
	atomic64_set(&ssdfs_fsck_memory_leaks, 0);
	atomic64_set(&ssdfs_fsck_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_fsck_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_fsck_folio_leaks) != 0) {
		SSDFS_ERR("FSCK THREAD: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_fsck_folio_leaks));
	}

	if (atomic64_read(&ssdfs_fsck_memory_leaks) != 0) {
		SSDFS_ERR("FSCK THREAD: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_fsck_memory_leaks));
	}

	if (atomic64_read(&ssdfs_fsck_cache_leaks) != 0) {
		SSDFS_ERR("FSCK THREAD: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_fsck_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

#define FSCK_THREAD_SHOULD_STOP(pebc) \
	(ssdfs_peb_thread_should_stop(pebc, SSDFS_PEB_FSCK_THREAD))
#define FSCK_THREAD_LONG_WAIT_TIMEOUT	(msecs_to_jiffies(3000))

/*
 * is_time_do_fsck_check() - check that it's good time for FSCK activity
 * @fsi: pointer on shared file system object
 * @io_stats: I/O load estimation [in|out]
 *
 * This method tries to estimate the I/O load with
 * the goal to define the good time for FSCK activity.
 */
static inline
int is_time_do_fsck_check(struct ssdfs_fs_info *fsi,
			  struct ssdfs_io_load_stats *io_stats)
{
	return is_time_collect_garbage(fsi, io_stats);
}

/*
 * ssdfs_peb_fsck_thread_sleep_timeout() - sleep till timeout expiration
 * @pebc: pointer on PEB container
 * @sleep_state: sleep state
 * @timeout: timeout in jiffies
 *
 * The thread sleeps till the timeout expiration. Only stop request
 * is able to interrupt the sleeping. The wake up of the FSCK wait
 * queue makes the thread to continue the sleeping.
 */
static
void ssdfs_peb_fsck_thread_sleep_timeout(struct ssdfs_peb_container *pebc,
					 int sleep_state,
					 unsigned long timeout)
{
	int type = SSDFS_PEB_FSCK_THREAD;

	pebc->fsck_wakeup_time = jiffies + timeout;
	ssdfs_peb_thread_prepare_sleep(pebc, type, sleep_state, NULL);
	ssdfs_peb_thread_schedule_timeout(pebc, type, timeout);
}

/*
 * ssdfs_peb_fsck_thread_func() - main fuction of FSCK thread
 * @pebc: pointer on PEB container
 *
 * This function executes one step of FSCK thread's logic.
 * The step ends when the thread needs to sleep. The thread
 * is woken up by the segment's FSCK wait queue. If FSCK
 * activity needs to wait the low I/O load, then the thread
 * is woken up by timeout.
 */
void ssdfs_peb_fsck_thread_func(struct ssdfs_peb_container *pebc)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_thread *thread;
	int type = SSDFS_PEB_FSCK_THREAD;
	int fsck_strategy;

#ifdef CONFIG_SSDFS_DEBUG
	if (!pebc) {
		SSDFS_ERR("pointer on PEB container is NULL\n");
		BUG();
	}

	SSDFS_DBG("fsck thread: seg %llu, peb_index %u\n",
		  pebc->parent_si->seg_id, pebc->peb_index);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = pebc->parent_si->fsi;
	thread = &pebc->thread[type];

	if (FSCK_THREAD_SHOULD_STOP(pebc)) {
		if (!is_ssdfs_requests_queue_empty(&pebc->fsck_rq))
			ssdfs_requests_queue_remove_all(fsi, &pebc->fsck_rq, 0);

		ssdfs_peb_thread_finish(pebc, type, thread->err);
		return;
	}

	switch (thread->sleep_state) {
	case SSDFS_PEB_THREAD_INIT:
		thread->timeout = FSCK_THREAD_LONG_WAIT_TIMEOUT;
		break;

	case SSDFS_PEB_THREAD_SLEEP_IO_LOAD:
	case SSDFS_PEB_THREAD_SLEEP_IDLE:
		if (time_before(jiffies, pebc->fsck_wakeup_time)) {
			/* only stop request can interrupt the sleeping */
			ssdfs_peb_thread_schedule_timeout(pebc, type,
					pebc->fsck_wakeup_time - jiffies);
			return;
		}

		if (thread->sleep_state == SSDFS_PEB_THREAD_SLEEP_IDLE) {
			/* continue I/O load estimation */
			ssdfs_peb_thread_awake(pebc, type);
			goto estimate_io_load;
		}

		/*
		 * The I/O load was high. Repeat the whole check
		 * because the state could be changed during sleeping.
		 */
		break;

	case SSDFS_PEB_THREAD_FAILED:
		/* only stop request can wake up the failed thread */
		return;

	default:
		/* continue logic */
		break;
	}

	ssdfs_peb_thread_awake(pebc, type);

	if (fsi->sb->s_flags & SB_RDONLY)
		goto sleep_fsck_thread;

	if (is_fsck_requests_queue_empty(pebc))
		goto sleep_fsck_thread;

	if (atomic_read(&fsi->fsck_priority) > 0)
		goto do_fsck_check_now;

	memset(&pebc->fsck_io_stats, 0, sizeof(struct ssdfs_io_load_stats));

estimate_io_load:
	fsck_strategy = is_time_do_fsck_check(fsi, &pebc->fsck_io_stats);

	switch (fsck_strategy) {
	case SSDFS_DO_FSCK_CHECK_NOW:
		goto do_fsck_check_now;

	case SSDFS_STOP_FSCK_ACTIVITY_NOW:
		ssdfs_peb_fsck_thread_sleep_timeout(pebc,
					SSDFS_PEB_THREAD_SLEEP_IO_LOAD,
					thread->timeout);
		thread->timeout = min_t(u64, thread->timeout * 2,
					(u64)SSDFS_DEFAULT_TIMEOUT);
		return;

	case SSDFS_FSCK_WAIT_IDLE_STATE:
		ssdfs_peb_fsck_thread_sleep_timeout(pebc,
					SSDFS_PEB_THREAD_SLEEP_IDLE,
					HZ);
		return;

	default:
		thread->err = -ERANGE;
		SSDFS_ERR("unexpected strategy %#x\n",
			  fsck_strategy);
		ssdfs_peb_thread_prepare_sleep(pebc, type,
						SSDFS_PEB_THREAD_FAILED, NULL);
		return;
	}

do_fsck_check_now:
	/* TODO: add main logic */

sleep_fsck_thread:
	ssdfs_peb_thread_prepare_sleep(pebc, type,
					SSDFS_PEB_THREAD_SLEEPING, NULL);
}
