/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/super.c - module and superblock management.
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

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/mtd/mtd.h>
#include <linux/mtd/super.h>
#include <linux/exportfs.h>
#include <linux/folio_batch.h>
#include <linux/blkdev.h>
#include <linux/backing-dev.h>
#include <linux/delay.h>
#include <linux/fs_parser.h>
#include <linux/fs_context.h>

#include <kunit/visibility.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"
#include "version.h"
#include "folio_array.h"
#include "segment_bitmap.h"
#include "peb.h"
#include "offset_translation_table.h"
#include "peb_container.h"
#include "segment.h"
#include "segment_tree.h"
#include "current_segment.h"
#include "peb_mapping_table.h"
#include "superblock_payload.h"
#include "btree_search.h"
#include "btree_node.h"
#include "extents_queue.h"
#include "btree.h"
#include "inodes_tree.h"
#include "shared_extents_tree.h"
#include "shared_dictionary.h"
#include "extents_tree.h"
#include "dentries_tree.h"
#include "xattr_tree.h"
#include "xattr.h"
#include "acl.h"
#include "snapshots_tree.h"
#include "snapshot_requests_queue.h"
#include "invalidated_extents_tree.h"
#include "fscrypt.h"
#ifdef CONFIG_SSDFS_QUOTA
#include "quota.h"
#endif /* CONFIG_SSDFS_QUOTA */

#define CREATE_TRACE_POINTS
#include <trace/events/ssdfs.h>

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_allocated_folios;
EXPORT_SYMBOL_IF_KUNIT(ssdfs_allocated_folios);

atomic64_t ssdfs_memory_leaks;
atomic64_t ssdfs_super_folio_leaks;
atomic64_t ssdfs_super_memory_leaks;
atomic64_t ssdfs_super_cache_leaks;

atomic64_t ssdfs_locked_folios;
EXPORT_SYMBOL_IF_KUNIT(ssdfs_locked_folios);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_super_cache_leaks_increment(void *kaddr)
 * void ssdfs_super_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_super_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_super_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_super_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_super_kfree(void *kaddr)
 * struct folio *ssdfs_super_alloc_folio(gfp_t gfp_mask,
 *                                       unsigned int order)
 * struct folio *ssdfs_super_add_batch_folio(struct folio_batch *batch,
 *                                           unsigned int order)
 * void ssdfs_super_free_folio(struct folio *folio)
 * void ssdfs_super_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(super)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(super)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

static inline
void ssdfs_super_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_super_folio_leaks, 0);
	atomic64_set(&ssdfs_super_memory_leaks, 0);
	atomic64_set(&ssdfs_super_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static inline
void ssdfs_super_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_super_folio_leaks) != 0) {
		SSDFS_ERR("SUPER: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_super_folio_leaks));
	}

	if (atomic64_read(&ssdfs_super_memory_leaks) != 0) {
		SSDFS_ERR("SUPER: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_super_memory_leaks));
	}

	if (atomic64_read(&ssdfs_super_cache_leaks) != 0) {
		SSDFS_ERR("SUPER: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_super_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static struct kmem_cache *ssdfs_inode_cachep;

static int ssdfs_prepare_sb_log(struct super_block *sb,
				struct ssdfs_peb_extent *last_sb_log);
static int ssdfs_commit_super(struct super_block *sb, u16 fs_state,
				struct ssdfs_peb_extent *last_sb_log,
				struct ssdfs_sb_log_payload *payload);
static int ssdfs_freeze_fs(struct super_block *sb);
static int ssdfs_unfreeze_fs(struct super_block *sb);
static void ssdfs_shutdown(struct super_block *sb);
static void ssdfs_put_super(struct super_block *sb);

/*
 * Maximum number of concurrently executed work items in every
 * workqueue of PEB containers' threads. It limits the number
 * of workers that PEB containers' threads use. Zero means
 * the default value of the workqueue subsystem.
 */
static int peb_wq_max_active = SSDFS_PEB_WQ_DEFAULT_MAX_ACTIVE;
module_param(peb_wq_max_active, int, 0444);
MODULE_PARM_DESC(peb_wq_max_active,
		 "Max active work items in every workqueue of PEBs' threads");

static const char * const ssdfs_peb_wq_name[SSDFS_PEB_WQ_TYPE_MAX] = {
	"maptbl",	/* SSDFS_PEB_MAPTBL_WQ */
	"read",		/* SSDFS_PEB_READ_WQ */
	"mflush",	/* SSDFS_PEB_METADATA_FLUSH_WQ */
	"dflush",	/* SSDFS_PEB_USER_DATA_FLUSH_WQ */
};

/*
 * ssdfs_create_peb_workqueues() - create workqueues of PEBs' threads
 * @fsi: pointer on shared file system object
 */
static
int ssdfs_create_peb_workqueues(struct ssdfs_fs_info *fsi)
{
	unsigned int flags = WQ_UNBOUND | WQ_MEM_RECLAIM;
	int max_active = peb_wq_max_active;
	int i;

	if (max_active < 0 || max_active > WQ_MAX_ACTIVE)
		max_active = 0;

	for (i = 0; i < SSDFS_PEB_WQ_TYPE_MAX; i++) {
		fsi->peb_wq[i] = alloc_workqueue("ssdfs-%s-%s", flags,
						 max_active,
						 ssdfs_peb_wq_name[i],
						 fsi->sb->s_id);
		if (!fsi->peb_wq[i]) {
			SSDFS_ERR("fail to create workqueue %s\n",
				  ssdfs_peb_wq_name[i]);
			return -ENOMEM;
		}
	}

	return 0;
}

/*
 * ssdfs_destroy_peb_workqueues() - destroy workqueues of PEBs' threads
 * @fsi: pointer on shared file system object
 */
static
void ssdfs_destroy_peb_workqueues(struct ssdfs_fs_info *fsi)
{
	int i;

	for (i = 0; i < SSDFS_PEB_WQ_TYPE_MAX; i++) {
		if (fsi->peb_wq[i]) {
			destroy_workqueue(fsi->peb_wq[i]);
			fsi->peb_wq[i] = NULL;
		}
	}
}
static void ssdfs_check_memory_leaks(void);

static void init_once(void *foo)
{
	struct ssdfs_inode_info *ii = (struct ssdfs_inode_info *)foo;

	inode_init_once(&ii->vfs_inode);
}

/*
 * This method is called by inode_alloc() to allocate memory
 * for struct inode and initialize it
 */
static inline
struct inode *ssdfs_alloc_inode(struct super_block *sb)
{
	struct ssdfs_inode_info *ii;
	unsigned int nofs_flags;

	nofs_flags = memalloc_nofs_save();
	ii = alloc_inode_sb(sb, ssdfs_inode_cachep, GFP_KERNEL);
	memalloc_nofs_restore(nofs_flags);

	if (!ii)
		return NULL;

	ssdfs_super_cache_leaks_increment(ii);

	init_once((void *)ii);

	atomic_set(&ii->private_flags, 0);
	init_rwsem(&ii->lock);
	ii->parent_ino = U64_MAX;
	ii->flags = 0;
	ii->name_hash = 0;
	ii->name_len = 0;
	ii->extents_tree = NULL;
	ii->dentries_tree = NULL;
	ii->xattrs_tree = NULL;
	ii->inline_file = NULL;
	ssdfs_inode_fsync_segs_init(ii);
	memset(&ii->raw_inode, 0, sizeof(struct ssdfs_inode));
#ifdef CONFIG_SSDFS_QUOTA
	memset(ii->i_dquot, 0, sizeof(ii->i_dquot));
#endif /* CONFIG_SSDFS_QUOTA */

	return &ii->vfs_inode;
}

void ssdfs_destroy_btree_of_inode(struct inode *inode)
{
	struct ssdfs_inode_info *ii = SSDFS_I(inode);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu\n", inode->i_ino);
#endif /* CONFIG_SSDFS_DEBUG */

	if (ii->extents_tree) {
		ssdfs_extents_tree_destroy(ii);
		ii->extents_tree = NULL;
	}

	if (ii->dentries_tree) {
		ssdfs_dentries_tree_destroy(ii);
		ii->dentries_tree = NULL;
	}

	if (ii->xattrs_tree) {
		ssdfs_xattrs_tree_destroy(ii);
		ii->xattrs_tree = NULL;
	}

	if (ii->inline_file) {
		ssdfs_destroy_inline_file_buffer(inode);
		ii->inline_file = NULL;
	}

	ssdfs_inode_fsync_segs_destroy(ii);
}

void ssdfs_destroy_and_decrement_btree_of_inode(struct inode *inode)
{
	struct ssdfs_inode_info *ii = SSDFS_I(inode);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu\n", inode->i_ino);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_destroy_btree_of_inode(inode);

	if (inode->i_ino == SSDFS_SEG_BMAP_INO ||
	    inode->i_ino == SSDFS_SEG_TREE_INO ||
	    inode->i_ino == SSDFS_TESTING_INO) {
		ssdfs_super_cache_leaks_decrement(ii);
	} else
		BUG();
}

/*
 * This method is called by destroy_inode() in process context.
 * The inode's b-trees are torn down here rather than in the RCU
 * callback: b-tree destruction takes locks and may sleep, and must
 * not run in softirq context. RCU-walk lookups never touch these
 * trees, so they can go before the grace period ends.
 */
static void ssdfs_destroy_inode(struct inode *inode)
{
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu\n", inode->i_ino);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_destroy_btree_of_inode(inode);
}

/*
 * This method is called after an RCU grace period to free
 * the memory of struct inode
 */
static void ssdfs_free_inode(struct inode *inode)
{
	struct ssdfs_inode_info *ii = SSDFS_I(inode);

	if (inode->i_ino == SSDFS_SEG_BMAP_INO ||
	    inode->i_ino == SSDFS_SEG_TREE_INO ||
	    inode->i_ino == SSDFS_TESTING_INO) {
		/*
		 * Do nothing.
		 * The ssdfs_destroy_and_decrement_btree_of_inode did it already.
		 */
	} else {
		ssdfs_super_cache_leaks_decrement(ii);
	}

	kmem_cache_free(ssdfs_inode_cachep, ii);
}

static void ssdfs_init_inode_once(void *obj)
{
	struct ssdfs_inode_info *ii = obj;
	inode_init_once(&ii->vfs_inode);
}

/*
 * ssdfs_wake_up_metadata_threads() - wake up metadata subsystems' threads
 * @fsi: pointer on shared file system object
 *
 * The threads of metadata subsystems sleep in READ-ONLY state.
 * This function wakes them up after remount into RW state.
 */
static
void ssdfs_wake_up_metadata_threads(struct ssdfs_fs_info *fsi)
{
	if (fsi->shdictree)
		wake_up_all(&fsi->shdictree->wait_queue);
	if (fsi->shextree)
		wake_up_all(&fsi->shextree->wait_queue);
	if (fsi->snapshots.tree)
		wake_up_all(&fsi->snapshots.tree->wait_queue);
	if (fsi->maptbl)
		wake_up_all(&fsi->maptbl->wait_queue);
}

static int ssdfs_remount_fs(struct fs_context *fc, struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct ssdfs_peb_extent last_sb_log = {0};
	struct ssdfs_sb_log_payload payload;
	unsigned int flags = fc->sb_flags;
	unsigned long old_sb_flags;
	unsigned long old_mount_opts;
	int err;

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("sb %p, flags %#x\n", sb, flags);
#else
	SSDFS_DBG("sb %p, flags %#x\n", sb, flags);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	old_sb_flags = sb->s_flags;
	old_mount_opts = fsi->mount_opts;

	err = ssdfs_sb_log_payload_create(&payload);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create sb log payload: err %d\n", err);
		return err;
	}

	set_posix_acl_flag(sb);

	if ((flags & SB_RDONLY) == (sb->s_flags & SB_RDONLY))
		goto out;

	if (flags & SB_RDONLY) {
		down_write(&fsi->volume_sem);

		err = ssdfs_prepare_sb_log(sb, &last_sb_log);
		if (unlikely(err)) {
			SSDFS_ERR("fail to prepare sb log: err %d\n",
				  err);
		} else {
			err = ssdfs_snapshot_sb_log_payload(sb, &payload);
			if (unlikely(err)) {
				SSDFS_ERR("fail to snapshot sb log's payload: "
					  "err %d\n", err);
			}
		}

		if (!err) {
			err = ssdfs_commit_super(sb, SSDFS_VALID_FS,
						 &last_sb_log,
						 &payload);
		} else {
			SSDFS_ERR("fail to prepare sb log payload: "
				  "err %d\n", err);
		}

		up_write(&fsi->volume_sem);

		if (err)
			SSDFS_ERR("fail to commit superblock info\n");

		sb->s_flags |= SB_RDONLY;
		SSDFS_DBG("remount in RO mode\n");
	} else {
		/*
		 * Clear SB_RDONLY at the very beginning because
		 * all next steps require RW state:
		 * (1) metadata threads wait for !sb_rdonly() and
		 *     go to sleep again if the flag is still set;
		 * (2) creation of deferred inodes btree allocates
		 *     btree nodes (segment bitmap, mapping table,
		 *     block bitmap, offset translation table) and
		 *     PEB flush threads refuse any work if SB_RDONLY
		 *     is set;
		 * (3) the superblock commit writes on the volume and
		 *     the device layer refuses any write operation
		 *     if SB_RDONLY is set.
		 * File creation can race with the remount after this
		 * point. The inodes btree refuses inode allocation
		 * (-EROFS) until the btree has been created.
		 * The old flags are restored by restore_opts logic
		 * in the case of failure.
		 */
		sb->s_flags &= ~SB_RDONLY;

		/*
		 * Metadata threads sleep in READ-ONLY state.
		 * Wake them up to continue the work in RW state.
		 */
		ssdfs_wake_up_metadata_threads(fsi);

		/*
		 * RO mount of fresh volume defers creation of
		 * inodes btree (it requires write operations).
		 */
		err = ssdfs_inodes_btree_finish_deferred_creation(fsi);
		if (unlikely(err)) {
			SSDFS_ERR("fail to create inodes btree: err %d\n",
				  err);
			goto restore_opts;
		}

		down_write(&fsi->volume_sem);

		/*
		 * The volume has been in RO state. Metadata has been
		 * flushed by remount into RO state and nothing has been
		 * written since that moment. It is safe to apply the tunefs
		 * request before the superblock commit, so that the new
		 * configuration is used right after the remount into
		 * RW state (tune.ssdfs --apply-now).
		 */
		mutex_lock(&fsi->tunefs_request.lock);
		ssdfs_tunefs_apply_new_config_request(fsi);
		mutex_unlock(&fsi->tunefs_request.lock);

		err = ssdfs_prepare_sb_log(sb, &last_sb_log);
		if (unlikely(err)) {
			SSDFS_ERR("fail to prepare sb log: err %d\n",
				  err);
		} else {
			err = ssdfs_snapshot_sb_log_payload(sb, &payload);
			if (unlikely(err)) {
				SSDFS_ERR("fail to snapshot sb log's payload: "
					  "err %d\n", err);
			}
		}

		if (!err) {
			err = ssdfs_commit_super(sb, SSDFS_MOUNTED_FS,
						 &last_sb_log,
						 &payload);
		} else {
			SSDFS_ERR("fail to prepare sb log payload: "
				  "err %d\n", err);
		}

		up_write(&fsi->volume_sem);

		if (err) {
			SSDFS_NOTICE("fail to commit superblock info\n");
			goto restore_opts;
		}

		SSDFS_DBG("remount in RW mode\n");
	}
out:
	ssdfs_sb_log_payload_destroy(&payload);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return 0;

restore_opts:
	sb->s_flags = old_sb_flags;
	fsi->mount_opts = old_mount_opts;
	ssdfs_sb_log_payload_destroy(&payload);
	return err;
}

static inline
bool unfinished_read_data_requests_exist(struct ssdfs_fs_info *fsi)
{
	u64 read_requests = 0;

	spin_lock(&fsi->volume_state_lock);
	read_requests = fsi->read_user_data_requests;
	spin_unlock(&fsi->volume_state_lock);

	return read_requests > 0;
}

static inline
void wait_unfinished_read_data_requests(struct ssdfs_fs_info *fsi)
{
	if (unfinished_read_data_requests_exist(fsi)) {
		wait_queue_head_t *wq = &fsi->finish_user_data_read_wq;
		u64 old_read_requests, new_read_requests;
		int number_of_tries = 0;

		while (number_of_tries < SSDFS_UNMOUNT_NUMBER_OF_TRIES) {
			spin_lock(&fsi->volume_state_lock);
			old_read_requests = fsi->read_user_data_requests;
			spin_unlock(&fsi->volume_state_lock);

			DEFINE_WAIT_FUNC(wait, woken_wake_function);
			add_wait_queue(wq, &wait);
			if (unfinished_read_data_requests_exist(fsi)) {
				wait_woken(&wait, TASK_INTERRUPTIBLE, HZ);
			}
			remove_wait_queue(wq, &wait);

			if (!unfinished_read_data_requests_exist(fsi))
				break;

			spin_lock(&fsi->volume_state_lock);
			new_read_requests = fsi->read_user_data_requests;
			spin_unlock(&fsi->volume_state_lock);

			if (old_read_requests != new_read_requests) {
				if (number_of_tries > 0)
					number_of_tries--;
			} else
				number_of_tries++;
		}

		if (unfinished_read_data_requests_exist(fsi)) {
			spin_lock(&fsi->volume_state_lock);
			new_read_requests = fsi->read_user_data_requests;
			spin_unlock(&fsi->volume_state_lock);

			SSDFS_WARN("there are unfinished requests: "
				   "unfinished_read_data_requests %llu, "
				   "number_of_tries %d\n",
				   new_read_requests,
				   number_of_tries);
		}
	}
}

static inline
bool unfinished_user_data_requests_exist(struct ssdfs_fs_info *fsi)
{
	u64 flush_requests = 0;

	flush_requests = atomic64_read(&fsi->flushing_user_data_requests);

	return flush_requests > 0;
}

#ifdef CONFIG_SSDFS_DEBUG
static inline
void ssdfs_show_unfinished_user_data_requests(struct ssdfs_fs_info *fsi)
{
	bool is_empty;
	struct list_head *this, *next;

	spin_lock(&fsi->requests_lock);
	is_empty = list_empty_careful(&fsi->user_data_requests_list);
	if (!is_empty) {
		list_for_each_safe(this, next, &fsi->user_data_requests_list) {
			struct ssdfs_segment_request *req;

			req = list_entry(this, struct ssdfs_segment_request,
					 user_data_requests_list);

			if (!req) {
				SSDFS_ERR_DBG("empty request ptr\n");
				continue;
			}

			SSDFS_ERR_DBG("request: "
				      "class %#x, cmd %#x, "
				      "type %#x, refs_count %u, "
				      "seg %llu, extent (start %u, len %u)\n",
				      req->private.class, req->private.cmd,
				      req->private.type,
				      atomic_read(&req->private.refs_count),
				      req->place.start.seg_id,
				      req->place.start.blk_index,
				      req->place.len);
		}
	}
	spin_unlock(&fsi->requests_lock);

	if (is_empty) {
		SSDFS_ERR_DBG("list is empty\n");
		return;
	}
}
#endif /* CONFIG_SSDFS_DEBUG */

static inline
void wait_unfinished_user_data_requests(struct ssdfs_fs_info *fsi)
{
	if (unfinished_user_data_requests_exist(fsi)) {
		wait_queue_head_t *wq = &fsi->finish_user_data_flush_wq;
		u64 old_flush_requests, new_flush_requests;
		int number_of_tries = 0;
		int err;

		while (number_of_tries < SSDFS_UNMOUNT_NUMBER_OF_TRIES) {
			old_flush_requests =
			    atomic64_read(&fsi->flushing_user_data_requests);

			DEFINE_WAIT_FUNC(wait, woken_wake_function);
			add_wait_queue(wq, &wait);
			if (unfinished_user_data_requests_exist(fsi)) {
				wait_woken(&wait, TASK_INTERRUPTIBLE, HZ);
			}
			remove_wait_queue(wq, &wait);

			if (!unfinished_user_data_requests_exist(fsi))
				break;

			new_flush_requests =
			    atomic64_read(&fsi->flushing_user_data_requests);

			if (old_flush_requests != new_flush_requests) {
				if (number_of_tries > 0)
					number_of_tries--;
			} else
				number_of_tries++;
		}

		if (unfinished_user_data_requests_exist(fsi)) {
			new_flush_requests =
			    atomic64_read(&fsi->flushing_user_data_requests);

			SSDFS_WARN("there are unfinished requests: "
				   "unfinished_user_data_requests %llu, "
				   "number_of_tries %d, err %d\n",
				   new_flush_requests,
				   number_of_tries, err);

#ifdef CONFIG_SSDFS_DEBUG
			ssdfs_show_unfinished_user_data_requests(fsi);
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}
}

int ssdfs_sync_metadata(struct ssdfs_fs_info *fsi)
{
	int err = 0, err1;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("fsi %p\n", fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	atomic_set(&fsi->global_fs_state, SSDFS_METADATA_UNDER_FLUSH);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("SSDFS_METADATA_UNDER_FLUSH\n");
#endif /* CONFIG_SSDFS_DEBUG */

	down_write(&fsi->volume_sem);

	if (fsi->fs_feature_compat &
			SSDFS_HAS_INVALID_EXTENTS_TREE_COMPAT_FLAG) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("flush invalidated extents btree\n");
#endif /* CONFIG_SSDFS_DEBUG */

		err1 = ssdfs_invextree_flush(fsi);
		if (err1) {
			SSDFS_ERR("fail to flush invalidated extents btree: "
				  "err %d\n", err1);
			err = err != 0 ? err : err1;
		}
	}

	if (fsi->fs_feature_compat & SSDFS_HAS_SHARED_EXTENTS_COMPAT_FLAG) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("flush shared extents btree\n");
#endif /* CONFIG_SSDFS_DEBUG */

		err1 = ssdfs_shextree_flush(fsi);
		if (err1) {
			SSDFS_ERR("fail to flush shared extents btree: "
				  "err %d\n", err1);
			err = err != 0 ? err : err1;
		}
	}

	if (fsi->fs_feature_compat & SSDFS_HAS_INODES_TREE_COMPAT_FLAG) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("flush inodes btree\n");
#endif /* CONFIG_SSDFS_DEBUG */

		err1 = ssdfs_inodes_btree_flush(fsi->inodes_tree);
		if (err1) {
			SSDFS_ERR("fail to flush inodes btree: "
				  "err %d\n", err1);
			err = err != 0 ? err : err1;
		}
	}

	if (fsi->fs_feature_compat & SSDFS_HAS_SHARED_DICT_COMPAT_FLAG) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("flush shared dictionary\n");
#endif /* CONFIG_SSDFS_DEBUG */

		err1 = ssdfs_shared_dict_btree_flush(fsi->shdictree);
		if (err1) {
			SSDFS_ERR("fail to flush shared dictionary: "
				  "err %d\n", err1);
			err = err != 0 ? err : err1;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("process the snapshots creation\n");
#endif /* CONFIG_SSDFS_DEBUG */

	err1 = ssdfs_execute_create_snapshots(fsi);
	if (err1) {
		SSDFS_ERR("fail to process the snapshots creation\n");
		err = err != 0 ? err : err1;
	}

	if (fsi->fs_feature_compat & SSDFS_HAS_SNAPSHOTS_TREE_COMPAT_FLAG) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("flush snapshots btree\n");
#endif /* CONFIG_SSDFS_DEBUG */

		err1 = ssdfs_snapshots_btree_flush(fsi);
		if (err1) {
			SSDFS_ERR("fail to flush snapshots btree: "
				  "err %d\n", err1);
			err = err != 0 ? err : err1;
		}
	}

	if (fsi->fs_feature_compat & SSDFS_HAS_SEGBMAP_COMPAT_FLAG) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("flush segment bitmap\n");
#endif /* CONFIG_SSDFS_DEBUG */

		err1 = ssdfs_segbmap_flush(fsi->segbmap);
		if (err1) {
			SSDFS_ERR("fail to flush segment bitmap: "
				  "err %d\n", err1);
			err = err != 0 ? err : err1;
		}
	}

	if (fsi->fs_feature_compat & SSDFS_HAS_MAPTBL_COMPAT_FLAG) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("flush mapping table\n");
#endif /* CONFIG_SSDFS_DEBUG */

		err1 = ssdfs_maptbl_flush(fsi->maptbl);
		if (err1) {
			SSDFS_ERR("fail to flush mapping table: "
				  "err %d\n", err1);
			err = err != 0 ? err : err1;
		}
	}

	up_write(&fsi->volume_sem);

	atomic_set(&fsi->global_fs_state, SSDFS_REGULAR_FS_OPERATIONS);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("SSDFS_REGULAR_FS_OPERATIONS\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_issue_syncfs_requests() - send SYNC_FS requests into segment's PEBs
 * @fsi: pointer on shared file system object
 * @si: user data segment object
 *
 * This method sends SYNC_FS request into every PEB of the segment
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
int ssdfs_issue_syncfs_requests(struct ssdfs_fs_info *fsi,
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

		err = ssdfs_segment_process_syncfs_async(si, SSDFS_REQ_ASYNC,
							 i, req);
		if (unlikely(err)) {
			SSDFS_ERR("fail to send syncfs request: "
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
 * ssdfs_sync_user_data_segments() - commit logs of user data segments
 * @fsi: pointer on shared file system object
 *
 * This method traverses the list of user data segments that
 * have received user data since the last sync_fs, sends
 * SYNC_FS requests into PEBs that need to commit the log,
 * and waits the end of the requests processing.
 *
 * The number of traversed segments is limited by the size
 * of the list at the beginning of the method. Segments
 * that are added into the list during the traversal
 * will be processed by the next sync_fs.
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
int ssdfs_sync_user_data_segments(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_segment_info *si;
	size_t count, i;
	int res;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	count = ssdfs_syncfs_segs_list_count(fsi);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("user data segments count %zu\n", count);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < count; i++) {
		si = ssdfs_syncfs_segs_list_extract_first(fsi);
		if (!si)
			break;

		res = ssdfs_issue_syncfs_requests(fsi, si);
		if (unlikely(res)) {
			SSDFS_ERR("fail to sync segment: "
				  "seg %llu, err %d\n",
				  si->seg_id, res);
			/* next sync_fs will try to sync the segment again */
			ssdfs_syncfs_segs_list_add(si);

			if (!err)
				err = res;
		}

		ssdfs_segment_put_object(si);
	}

	/*
	 * Wait all syncfs requests. The counter is shared
	 * with fsync requests, so, it includes requests
	 * of concurrent sync_fs/fsync calls.
	 */
	res = ssdfs_wait_unfinished_sync_requests(fsi);
	if (unlikely(res)) {
		SSDFS_ERR("fail to wait syncfs requests: err %d\n", res);

		if (!err)
			err = res;
	}

	return err;
}

static int ssdfs_sync_fs(struct super_block *sb, int wait)
{
	struct ssdfs_fs_info *fsi;
	int res;
	int err = 0;

	fsi = SSDFS_FS_I(sb);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("sb %p\n", sb);
#else
	SSDFS_DBG("sb %p\n", sb);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (ssdfs_forced_shutdown(sb))
		return 0;

#ifdef CONFIG_SSDFS_SHOW_CONSUMED_MEMORY
	SSDFS_ERR("SYNCFS is starting...\n");
	ssdfs_check_memory_leaks();
#endif /* CONFIG_SSDFS_SHOW_CONSUMED_MEMORY */

	atomic_set(&fsi->global_fs_state, SSDFS_METADATA_GOING_FLUSHING);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("SSDFS_METADATA_GOING_FLUSHING\n");
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up_all(&fsi->pending_wq);
	wait_unfinished_user_data_requests(fsi);

	/*
	 * Logs of user data PEBs have to be committed
	 * before the metadata flush.
	 */
	res = ssdfs_sync_user_data_segments(fsi);
	if (unlikely(res)) {
		SSDFS_ERR("fail to sync user data segments: err %d\n",
			  res);
	}

	err = ssdfs_sync_metadata(fsi);
	if (!err)
		err = res;

	wake_up_all(&fsi->pending_wq);

#ifdef CONFIG_SSDFS_SHOW_CONSUMED_MEMORY
	SSDFS_ERR("SYNCFS has been finished...\n");
	ssdfs_check_memory_leaks();
#endif /* CONFIG_SSDFS_SHOW_CONSUMED_MEMORY */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (unlikely(err))
		goto fail_sync_fs;

	trace_ssdfs_sync_fs(sb, wait);

	return 0;

fail_sync_fs:
	trace_ssdfs_sync_fs_exit(sb, wait, err);
	return err;
}

static struct inode *ssdfs_nfs_get_inode(struct super_block *sb,
					 u64 ino, u32 generation)
{
	struct inode *inode;

	if (ino < SSDFS_ROOT_INO)
		return ERR_PTR(-ESTALE);

	inode = ssdfs_iget(sb, ino);
	if (IS_ERR(inode))
		return ERR_CAST(inode);
	if (generation && inode->i_generation != generation) {
		iput(inode);
		return ERR_PTR(-ESTALE);
	}
	return inode;
}

/*
 * struct ssdfs_fid64 - file handle with 64-bit inode numbers
 * @ino: inode ID
 * @gen: inode generation
 * @parent_ino: parent inode ID (FILEID_INO64_GEN_PARENT only)
 * @parent_gen: parent inode generation (FILEID_INO64_GEN_PARENT only)
 */
struct ssdfs_fid64 {
	u64 ino;
	u32 gen;
	u64 parent_ino;
	u32 parent_gen;
} __packed;

#define SSDFS_FID64_LEN \
	(offsetof(struct ssdfs_fid64, parent_ino) / sizeof(u32))
#define SSDFS_FID64_PARENT_LEN \
	(sizeof(struct ssdfs_fid64) / sizeof(u32))

/*
 * SSDFS inode IDs are 64-bit, so generic_encode_ino32_fh() can't be used.
 * The VFS calls ->encode_fh() unconditionally (name_to_handle_at(),
 * fanotify, overlayfs, NFS export), so it must be defined.
 */
static int ssdfs_encode_fh(struct inode *inode, __u32 *fh, int *max_len,
			   struct inode *parent)
{
	struct ssdfs_fid64 *fid = (struct ssdfs_fid64 *)fh;
	int len = parent ? SSDFS_FID64_PARENT_LEN : SSDFS_FID64_LEN;

	if (*max_len < len) {
		*max_len = len;
		return FILEID_INVALID;
	}

	fid->ino = inode->i_ino;
	fid->gen = inode->i_generation;

	if (parent) {
		fid->parent_ino = parent->i_ino;
		fid->parent_gen = parent->i_generation;
	}

	*max_len = len;
	return parent ? FILEID_INO64_GEN_PARENT : FILEID_INO64_GEN;
}

static struct dentry *ssdfs_fh_to_dentry(struct super_block *sb,
					 struct fid *fid,
					 int fh_len, int fh_type)
{
	struct ssdfs_fid64 *fid64 = (struct ssdfs_fid64 *)fid;

	switch (fh_type) {
	case FILEID_INO64_GEN:
	case FILEID_INO64_GEN_PARENT:
		if (fh_len < SSDFS_FID64_LEN)
			return NULL;
		return d_obtain_alias(ssdfs_nfs_get_inode(sb, fid64->ino,
							  fid64->gen));
	default:
		break;
	}

	return generic_fh_to_dentry(sb, fid, fh_len, fh_type,
				    ssdfs_nfs_get_inode);
}

static struct dentry *ssdfs_fh_to_parent(struct super_block *sb,
					 struct fid *fid,
					 int fh_len, int fh_type)
{
	struct ssdfs_fid64 *fid64 = (struct ssdfs_fid64 *)fid;

	switch (fh_type) {
	case FILEID_INO64_GEN_PARENT:
		if (fh_len < SSDFS_FID64_PARENT_LEN)
			return NULL;
		return d_obtain_alias(ssdfs_nfs_get_inode(sb,
							  fid64->parent_ino,
							  fid64->parent_gen));
	case FILEID_INO64_GEN:
		return NULL;
	default:
		break;
	}

	return generic_fh_to_parent(sb, fid, fh_len, fh_type,
				    ssdfs_nfs_get_inode);
}

static struct dentry *ssdfs_get_parent(struct dentry *child)
{
	struct qstr dotdot = QSTR_INIT("..", 2);
	u64 ino;
	int err;

	down_read(&SSDFS_I(d_inode(child))->lock);
	err = ssdfs_inode_by_name(d_inode(child), &dotdot, &ino);
	up_read(&SSDFS_I(d_inode(child))->lock);

	if (unlikely(err))
		return ERR_PTR(err);

	return d_obtain_alias(ssdfs_iget(child->d_sb, ino));
}

static const struct export_operations ssdfs_export_ops = {
	.encode_fh	= ssdfs_encode_fh,
	.get_parent	= ssdfs_get_parent,
	.fh_to_dentry	= ssdfs_fh_to_dentry,
	.fh_to_parent	= ssdfs_fh_to_parent,
};

static const struct super_operations ssdfs_super_operations = {
	.alloc_inode	= ssdfs_alloc_inode,
	.destroy_inode	= ssdfs_destroy_inode,
	.free_inode	= ssdfs_free_inode,
	.evict_inode	= ssdfs_evict_inode,
	.write_inode	= ssdfs_write_inode,
	.statfs		= ssdfs_statfs,
	.show_options	= ssdfs_show_options,
	.put_super	= ssdfs_put_super,
	.sync_fs	= ssdfs_sync_fs,
	.freeze_fs	= ssdfs_freeze_fs,
	.unfreeze_fs	= ssdfs_unfreeze_fs,
	.shutdown	= ssdfs_shutdown,
#ifdef CONFIG_SSDFS_QUOTA
	.quota_read	= ssdfs_quota_read,
	.quota_write	= ssdfs_quota_write,
	.get_dquots	= ssdfs_get_dquots,
#endif /* CONFIG_SSDFS_QUOTA */
};

/*
 * ssdfs_define_sb_log_size() - define size of sb log
 * @sb: superblock object
 * @payload: snapshot of payload areas (NULL - estimate the size)
 * @log_size: size of the log in pages [out]
 *
 * If @payload is NULL, then the size of the log is estimated without
 * taking the snapshot of the payload areas (see
 * ssdfs_estimate_sb_log_layout()). Otherwise, the size of the log
 * is defined by the real sizes of @payload's areas.
 *
 * RETURN:
 * [success] - @log_size contains the size of the log in pages.
 * [failure] - error code.
 */
static int ssdfs_define_sb_log_size(struct super_block *sb,
				    struct ssdfs_sb_log_payload *payload,
				    u32 *log_size)
{
	struct ssdfs_sb_log_layout layout;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !log_size);

	SSDFS_DBG("sb %p, payload %p\n", sb, payload);
#endif /* CONFIG_SSDFS_DEBUG */

	*log_size = 0;

	if (payload) {
		ssdfs_define_sb_log_payload_layout(payload, &layout);
	} else {
		err = ssdfs_estimate_sb_log_layout(sb, &layout);
		if (unlikely(err)) {
			SSDFS_ERR("fail to estimate sb log's layout: "
				  "err %d\n", err);
			return err;
		}
	}

	*log_size = layout.log_pages;

	return 0;
}

static inline
int ssdfs_write_padding_block(struct super_block *sb,
			      struct folio *folio,
			      loff_t offset)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_padding_header *hdr;
	size_t hdr_size = sizeof(struct ssdfs_padding_header);
	u16 seg_type = SSDFS_SB_SEG_TYPE;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !folio);
	BUG_ON(!SSDFS_FS_I(sb)->devops);
	BUG_ON(!SSDFS_FS_I(sb)->devops->write_block);

	SSDFS_DBG("offset %llu\n", offset);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = SSDFS_FS_I(sb);

	/* ->writepage() calls put_folio() */
	ssdfs_folio_get(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_folio_lock(folio);

	err = __ssdfs_memset_folio(folio, hdr_size, folio_size(folio),
				   0xdada, folio_size(folio) - hdr_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to prepare padding block: err %d\n", err);
		ssdfs_folio_unlock(folio);
		goto unlock_folio;
	}

	hdr = (struct ssdfs_padding_header *)kmap_local_folio(folio, 0);
	hdr->magic.common = cpu_to_le32(SSDFS_SUPER_MAGIC);
	hdr->magic.key = cpu_to_le16(SSDFS_PADDING_HDR_MAGIC);
	hdr->magic.version.major = SSDFS_MAJOR_REVISION;
	hdr->magic.version.minor = SSDFS_MINOR_REVISION;
	hdr->blob = cpu_to_le64(SSDFS_PADDING_BLOB);
	hdr->check.bytes = cpu_to_le16(folio_size(folio));
	hdr->check.flags = cpu_to_le16(0);
	hdr->check.csum = cpu_to_le32(0xdada);
	kunmap_local(hdr);

	folio_mark_uptodate(folio);
	folio_set_dirty(folio);

	ssdfs_folio_unlock(folio);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("offset %llu\n", offset);
#endif /* CONFIG_SSDFS_DEBUG */

	err = fsi->devops->write_block(sb, offset, folio,
				       ssdfs_seg2fdp_stream(fsi, seg_type));
	if (err) {
		SSDFS_ERR("fail to write segment header: "
			  "offset %llu, size %zu\n",
			  (u64)offset, folio_size(folio));
	}

	ssdfs_folio_lock(folio);
	if (err)
		ssdfs_clear_dirty_folio(folio);
	folio_clear_uptodate(folio);
unlock_folio:
	ssdfs_folio_unlock(folio);

	return err;
}

static int ssdfs_write_padding(struct super_block *sb,
				loff_t offset, loff_t size)
{
	struct folio *folio;
	loff_t written = 0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb);
	BUG_ON(!SSDFS_FS_I(sb)->devops);
	BUG_ON(!SSDFS_FS_I(sb)->devops->write_block);

	SSDFS_DBG("offset %llu, size %llu\n", offset, size);
#endif /* CONFIG_SSDFS_DEBUG */

	if (size == 0 || size % PAGE_SIZE) {
		SSDFS_ERR("invalid size %llu\n", size);
		return -EINVAL;
	}

	folio = ssdfs_super_alloc_folio(GFP_KERNEL | __GFP_ZERO,
					get_order(PAGE_SIZE));
	if (IS_ERR_OR_NULL(folio)) {
		err = (folio == NULL ? -ENOMEM : PTR_ERR(folio));
		SSDFS_ERR("unable to allocate memory folio\n");
		return err;
	}

	while (written < size) {
		loff_t cur_offset = offset + written;

		err = ssdfs_write_padding_block(sb, folio, cur_offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to write padding block: "
				  "offset %llu\n", cur_offset);
			goto free_folio;
		}

		written += folio_size(folio);
	}

free_folio:
	ssdfs_super_free_folio(folio);

	return err;
}

static inline
int ssdfs_write_padding_in_sb_segs_pair(struct super_block *sb,
					u32 log_page)
{
	struct ssdfs_fs_info *fsi;
	u64 cur_peb;
	u32 pages_per_peb;
	loff_t peb_offset;
	loff_t padding_offset;
	loff_t padding_size;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb);
	BUG_ON(!SSDFS_FS_I(sb)->devops);
	BUG_ON(!SSDFS_FS_I(sb)->devops->write_block);

	SSDFS_DBG("log_page %u,\n", log_page);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = SSDFS_FS_I(sb);

	/*
	 * Superblock segment uses 4KB page always.
	 * It needs to calculate pages_per_peb value.
	 */
	pages_per_peb = fsi->erasesize / PAGE_SIZE;

	for (i = 0; i < SSDFS_SB_SEG_COPY_MAX; i++) {
		cur_peb = fsi->sb_pebs[SSDFS_CUR_SB_SEG][i];

		padding_size = pages_per_peb - log_page;
		padding_size <<= PAGE_SHIFT;

		peb_offset = cur_peb * fsi->pages_per_peb;
		peb_offset <<= fsi->log_pagesize;

		padding_offset = log_page;
		padding_offset <<= PAGE_SHIFT;
		padding_offset += peb_offset;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("cur_peb %llu, padding_offset %llu, "
			  "padding_size %llu\n",
			  cur_peb, (u64)padding_offset,
			  (u64)padding_size);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_write_padding(sb, padding_offset, padding_size);
		if (unlikely(err)) {
			SSDFS_ERR("fail to write padding: "
				  "padding_offset %llu, "
				  "padding_size %llu, "
				  "err %d\n",
				  padding_offset,
				  padding_size,
				  err);
			return err;
		}
	}

	return 0;
}

static int ssdfs_define_next_sb_log_place(struct super_block *sb,
					  struct ssdfs_peb_extent *last_sb_log,
					  u32 log_size)
{
	struct ssdfs_fs_info *fsi;
	u32 offset;
	u64 cur_peb, prev_peb;
	u64 cur_leb;
	u32 pages_per_peb;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !last_sb_log);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = SSDFS_FS_I(sb);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("sb %p, last_sb_log %p\n",
		  sb, last_sb_log);
	SSDFS_DBG("fsi->sbi.last_log: (leb_id %llu, peb_id %llu, "
		  "page_offset %u, pages_count %u), "
		  "last_sb_log: (leb_id %llu, peb_id %llu, "
		  "page_offset %u, pages_count %u)\n",
		  fsi->sbi.last_log.leb_id,
		  fsi->sbi.last_log.peb_id,
		  fsi->sbi.last_log.page_offset,
		  fsi->sbi.last_log.pages_count,
		  last_sb_log->leb_id,
		  last_sb_log->peb_id,
		  last_sb_log->page_offset,
		  last_sb_log->pages_count);
#endif /* CONFIG_SSDFS_DEBUG */

	/*
	 * Superblock segment uses 4KB page always.
	 * It needs to calculate pages_per_peb value.
	 */
	pages_per_peb = fsi->erasesize / PAGE_SIZE;

	offset = fsi->sbi.last_log.page_offset;

	if (log_size == 0 || log_size > pages_per_peb) {
		SSDFS_ERR("invalid log_size %u: pages_per_peb %u\n",
			  log_size, pages_per_peb);
		return -ERANGE;
	}

	if (offset > pages_per_peb || offset > (UINT_MAX - log_size)) {
		SSDFS_ERR("inconsistent metadata state: "
			  "last_sb_log.page_offset %u, "
			  "pages_per_peb %u, log_size %u\n",
			  offset, pages_per_peb, log_size);
		return -EINVAL;
	}

	for (err = -EINVAL, i = 0; i < SSDFS_SB_SEG_COPY_MAX; i++) {
		cur_peb = fsi->sb_pebs[SSDFS_CUR_SB_SEG][i];
		prev_peb = fsi->sb_pebs[SSDFS_PREV_SB_SEG][i];
		cur_leb = fsi->sb_lebs[SSDFS_CUR_SB_SEG][i];

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("cur_peb %llu, prev_peb %llu, "
			  "last_sb_log.peb_id %llu, log_size %u, "
			  "err %d\n",
			  cur_peb, prev_peb,
			  fsi->sbi.last_log.peb_id,
			  log_size, err);
#endif /* CONFIG_SSDFS_DEBUG */

		if (fsi->sbi.last_log.peb_id == cur_peb) {
			offset += fsi->sbi.last_log.pages_count;

			if (offset > pages_per_peb) {
				SSDFS_ERR("inconsistent metadata state: "
					  "last_sb_log.page_offset %u, "
					  "pages_per_peb %u, log_size %u\n",
					  offset, pages_per_peb,
					  fsi->sbi.last_log.pages_count);
				return -EIO;
			} else if (offset == pages_per_peb) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("sb PEB %llu is full: "
					  "offset %u, log_size %u, "
					  "pages_per_peb %u\n",
					  cur_peb, offset,
					  fsi->sbi.last_log.pages_count,
					  pages_per_peb);
#endif /* CONFIG_SSDFS_DEBUG */
				return -EFBIG;
			} else if ((offset + log_size) > pages_per_peb) {
				err  = ssdfs_write_padding_in_sb_segs_pair(sb,
									offset);
				if (unlikely(err)) {
					SSDFS_ERR("fail to write padding: "
						  "err %d\n", err);
					return err;
				}

#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("sb PEB %llu is full: "
					  "offset %u, log_size %u, "
					  "pages_per_peb %u\n",
					  cur_peb, offset,
					  fsi->sbi.last_log.pages_count,
					  pages_per_peb);
#endif /* CONFIG_SSDFS_DEBUG */
				return -EFBIG;
			}

			last_sb_log->leb_id = cur_leb;
			last_sb_log->peb_id = cur_peb;
			last_sb_log->page_offset = offset;
			last_sb_log->pages_count = log_size;

			err = 0;
			break;
		} else if (fsi->sbi.last_log.peb_id != cur_peb &&
			   fsi->sbi.last_log.peb_id == prev_peb) {

			last_sb_log->leb_id = cur_leb;
			last_sb_log->peb_id = cur_peb;
			last_sb_log->page_offset = 0;
			last_sb_log->pages_count = log_size;

			err = 0;
			break;
		} else {
			/* continue to check */
			err = -ERANGE;
		}
	}

	if (err) {
		SSDFS_ERR("inconsistent metadata state: "
			  "cur_peb %llu, prev_peb %llu, "
			  "last_sb_log.peb_id %llu\n",
			  cur_peb, prev_peb, fsi->sbi.last_log.peb_id);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("last_sb_log->leb_id %llu, "
		  "last_sb_log->peb_id %llu, "
		  "last_sb_log->page_offset %u, "
		  "last_sb_log->pages_count %u\n",
		  last_sb_log->leb_id,
		  last_sb_log->peb_id,
		  last_sb_log->page_offset,
		  last_sb_log->pages_count);
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < SSDFS_SB_SEG_COPY_MAX; i++) {
		last_sb_log->leb_id = fsi->sb_lebs[SSDFS_CUR_SB_SEG][i];
		last_sb_log->peb_id = fsi->sb_pebs[SSDFS_CUR_SB_SEG][i];
		err = ssdfs_can_write_sb_log(sb, last_sb_log);
		if (err) {
			SSDFS_DBG("possibly logical block has data: "
				  "PEB %llu: "
				  "last_sb_log->page_offset %u, "
				  "last_sb_log->pages_count %u\n",
				  last_sb_log->peb_id,
				  last_sb_log->page_offset,
				  last_sb_log->pages_count);
		}
	}

	last_sb_log->leb_id = cur_leb;
	last_sb_log->peb_id = cur_peb;

	if (fsi->sb_snapi.need_snapshot_sb) {
		struct ssdfs_peb_extent *last_sb_snap_log;

		last_sb_snap_log = &fsi->sb_snapi.last_log;

		offset = last_sb_snap_log->page_offset;

		if (offset >= pages_per_peb) {
			SSDFS_ERR("inconsistent metadata state: "
				  "last_sb_snap_log.page_offset %u, "
				  "pages_per_peb %u\n",
				  offset, pages_per_peb);
			return -EINVAL;
		}

		offset += last_sb_snap_log->pages_count;

		if (offset >= pages_per_peb) {
			SSDFS_ERR("inconsistent metadata state: "
				  "last_sb_snap_log.page_offset %u, "
				  "last_sb_snap_log.pages_count %u, "
				  "pages_per_peb %u\n",
				  last_sb_snap_log->page_offset,
				  last_sb_snap_log->pages_count,
				  pages_per_peb);
			return -ERANGE;
		}

		last_sb_snap_log->page_offset = offset;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("last_sb_snap_log (page_offset %u, pages_count %u)\n",
			  last_sb_snap_log->page_offset,
			  last_sb_snap_log->pages_count);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_can_write_sb_log(sb, last_sb_snap_log);
		if (err) {
			SSDFS_DBG("possibly logical block has data: "
				  "PEB %llu: "
				  "last_sb_log->page_offset %u, "
				  "last_sb_log->pages_count %u\n",
				  last_sb_log->peb_id,
				  last_sb_log->page_offset,
				  last_sb_log->pages_count);
		}
	}

	return 0;
}

#ifndef CONFIG_SSDFS_FIXED_SUPERBLOCK_SEGMENTS_SET
static u64 ssdfs_correct_start_leb_id(struct ssdfs_fs_info *fsi,
				      int seg_type, u64 leb_id)
{
	struct completion *init_end;
	struct ssdfs_maptbl_peb_relation pebr;
	struct ssdfs_maptbl_peb_descriptor *ptr;
	u8 peb_type = SSDFS_MAPTBL_UNKNOWN_PEB_TYPE;
	u32 pebs_per_seg;
	u64 seg_id;
	u64 cur_leb;
	u64 peb_id1, peb_id2;
	u64 found_peb_id;
	u64 peb_id_off;
	u16 pebs_per_fragment;
	u16 pebs_per_stripe;
	u16 stripes_per_fragment;
	u64 calculated_leb_id = leb_id;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);

	SSDFS_DBG("fsi %p, seg_type %#x, leb_id %llu\n",
		  fsi, seg_type, leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	found_peb_id = leb_id;
	peb_type = SEG2PEB_TYPE(seg_type);
	pebs_per_seg = fsi->pebs_per_seg;

	seg_id = ssdfs_get_seg_id_for_leb_id(fsi, leb_id);
	if (unlikely(seg_id >= U64_MAX)) {
		SSDFS_ERR("invalid seg_id: "
			  "leb_id %llu\n", leb_id);
		return -ERANGE;
	}

	err = ssdfs_maptbl_define_fragment_info(fsi, leb_id,
						&pebs_per_fragment,
						&pebs_per_stripe,
						&stripes_per_fragment);
	if (unlikely(err)) {
		SSDFS_ERR("fail to define fragment info: "
			  "err %d\n", err);
		return err;
	}

	for (i = 0; i < pebs_per_seg; i++) {
		cur_leb = ssdfs_get_leb_id_for_peb_index(fsi, seg_id, i);
		if (cur_leb >= U64_MAX) {
			SSDFS_ERR("fail to convert PEB index into LEB ID: "
				  "seg %llu, peb_index %u\n",
				  seg_id, i);
			return -ERANGE;
		}

		err = ssdfs_maptbl_convert_leb2peb(fsi, cur_leb,
						   peb_type, &pebr,
						   &init_end);
		if (err == -EAGAIN) {
			err = SSDFS_WAIT_COMPLETION(init_end);
			if (unlikely(err)) {
				SSDFS_ERR("maptbl init failed: "
					  "err %d\n", err);
				goto finish_leb_id_correction;
			}

			err = ssdfs_maptbl_convert_leb2peb(fsi, cur_leb,
							   peb_type, &pebr,
							   &init_end);
		}

		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("LEB is not mapped: leb_id %llu\n",
				  cur_leb);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_leb_id_correction;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to convert LEB to PEB: "
				  "leb_id %llu, peb_type %#x, err %d\n",
				  cur_leb, peb_type, err);
			goto finish_leb_id_correction;
		}

		ptr = &pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX];
		peb_id1 = ptr->peb_id;
		ptr = &pebr.pebs[SSDFS_MAPTBL_RELATION_INDEX];
		peb_id2 = ptr->peb_id;

		if (peb_id1 < U64_MAX)
			found_peb_id = max_t(u64, peb_id1, found_peb_id);

		if (peb_id2 < U64_MAX)
			found_peb_id = max_t(u64, peb_id2, found_peb_id);

		peb_id_off = found_peb_id % pebs_per_stripe;
		if (peb_id_off >= (pebs_per_stripe / 2)) {
			calculated_leb_id = found_peb_id / pebs_per_stripe;
			calculated_leb_id++;
			calculated_leb_id *= pebs_per_stripe;
		} else {
			calculated_leb_id = found_peb_id;
			calculated_leb_id++;
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("found_peb_id %llu, pebs_per_stripe %u, "
			  "calculated_leb_id %llu\n",
			  found_peb_id, pebs_per_stripe,
			  calculated_leb_id);
#endif /* CONFIG_SSDFS_DEBUG */
	}

finish_leb_id_correction:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("leb_id %llu, calculated_leb_id %llu\n",
		  leb_id, calculated_leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	return calculated_leb_id;
}
#endif /* CONFIG_SSDFS_FIXED_SUPERBLOCK_SEGMENTS_SET */

#ifndef CONFIG_SSDFS_FIXED_SUPERBLOCK_SEGMENTS_SET
static int __ssdfs_reserve_clean_segment(struct ssdfs_fs_info *fsi,
					 int sb_seg_type,
					 u64 start_search_id,
					 u64 *reserved_seg)
{
	struct ssdfs_segment_bmap *segbmap = fsi->segbmap;
	u64 start_seg = start_search_id;
	u64 end_seg = U64_MAX;
	struct ssdfs_maptbl_peb_relation pebr;
	struct completion *end;
	u8 peb_type = SSDFS_MAPTBL_SBSEG_PEB_TYPE;
	u64 leb_id;
	int attempt;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!reserved_seg);
	BUG_ON(sb_seg_type >= SSDFS_SB_SEG_COPY_MAX);

	SSDFS_DBG("fsi %p, sb_seg_type %#x, start_search_id %llu\n",
		  fsi, sb_seg_type, start_search_id);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (sb_seg_type) {
	case SSDFS_MAIN_SB_SEG:
	case SSDFS_COPY_SB_SEG:
		err = ssdfs_segment_detect_search_range(fsi,
							&start_seg,
							&end_seg);
		if (err == -ENOENT) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to find fragment for search: "
				  "start_seg %llu, end_seg %llu\n",
				  start_seg, end_seg);
#endif /* CONFIG_SSDFS_DEBUG */
			return err;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to define a search range: "
				  "start_seg %llu, err %d\n",
				  start_seg, err);
			return err;
		}
		break;

	default:
		BUG();
	};

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_seg %llu, end_seg %llu\n",
		  start_seg, end_seg);
#endif /* CONFIG_SSDFS_DEBUG */

	/*
	 * The search range can include several fragments of
	 * segment bitmap under initialization. Every -EAGAIN
	 * means one more fragment under initialization.
	 */
	for (attempt = 0; attempt <= segbmap->fragments_count; attempt++) {
		err = ssdfs_segbmap_reserve_clean_segment(segbmap,
							  start_seg, end_seg,
							  reserved_seg, &end);
		if (err != -EAGAIN)
			break;

		err = SSDFS_WAIT_COMPLETION(end);
		if (unlikely(err)) {
			SSDFS_ERR("segbmap init failed: "
				  "err %d\n", err);
			goto finish_search;
		}

		err = -EAGAIN;
	}

	if (err == -ENODATA) {
		err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to reserve segment: "
			  "type %#x, start_seg %llu, end_seg %llu\n",
			  sb_seg_type, start_seg, end_seg);
#endif /* CONFIG_SSDFS_DEBUG */
		goto finish_search;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to reserve segment: "
			  "type %#x, start_seg %llu, "
			   "end_seg %llu, err %d\n",
			  sb_seg_type, start_seg, end_seg, err);
		goto finish_search;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_seg %llu\n", *reserved_seg);
#endif /* CONFIG_SSDFS_DEBUG */

	leb_id = ssdfs_get_leb_id_for_peb_index(fsi, *reserved_seg, i);
	if (leb_id >= U64_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to convert PEB index into LEB ID: "
			  "seg %llu, peb_index %u\n",
			  *reserved_seg, i);
		goto finish_search;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("leb_id %llu\n", leb_id);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_maptbl_map_leb2peb(fsi, leb_id, peb_type,
					&pebr, &end);
	if (err == -EAGAIN) {
		err = SSDFS_WAIT_COMPLETION(end);
		if (unlikely(err)) {
			SSDFS_ERR("maptbl init failed: "
				  "err %d\n", err);
			goto finish_search;
		}

		err = ssdfs_maptbl_map_leb2peb(fsi, leb_id,
						peb_type,
						&pebr, &end);
	}

	if (unlikely(err)) {
		SSDFS_ERR("fail to map LEB to PEB: "
			  "reserved_seg %llu, leb_id %llu, "
			  "err %d\n",
			  *reserved_seg, leb_id, err);
		goto finish_search;
	}

finish_search:
	if (err == -ENOENT)
		*reserved_seg = end_seg;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("reserved_seg %llu\n", *reserved_seg);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}
#endif /* CONFIG_SSDFS_FIXED_SUPERBLOCK_SEGMENTS_SET */

#ifndef CONFIG_SSDFS_FIXED_SUPERBLOCK_SEGMENTS_SET
static int ssdfs_reserve_clean_segment(struct super_block *sb,
					int sb_seg_type, u64 start_leb,
					u64 *reserved_seg)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	u64 start_search_id;
	u64 cur_id;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!reserved_seg);
	BUG_ON(sb_seg_type >= SSDFS_SB_SEG_COPY_MAX);

	SSDFS_DBG("sb %p, sb_seg_type %#x, start_leb %llu\n",
		  sb, sb_seg_type, start_leb);
#endif /* CONFIG_SSDFS_DEBUG */

	*reserved_seg = U64_MAX;

	start_leb = ssdfs_correct_start_leb_id(fsi,
						SSDFS_SB_SEG_TYPE,
						start_leb);

	start_search_id = SSDFS_LEB2SEG(fsi, start_leb);
	if (start_search_id >= fsi->nsegs)
		start_search_id = 0;

	cur_id = start_search_id;

	while (cur_id < fsi->nsegs) {
		err = __ssdfs_reserve_clean_segment(fsi, sb_seg_type,
						    cur_id, reserved_seg);
		if (err == -ENOENT) {
			err = 0;
			cur_id = *reserved_seg;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("cur_id %llu\n", cur_id);
#endif /* CONFIG_SSDFS_DEBUG */
			continue;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find a new segment: "
				  "cur_id %llu, err %d\n",
				  cur_id, err);
			return err;
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("found seg_id %llu\n", *reserved_seg);
#endif /* CONFIG_SSDFS_DEBUG */
			return 0;
		}
	}

	cur_id = 0;

	while (cur_id < start_search_id) {
		err = __ssdfs_reserve_clean_segment(fsi, sb_seg_type,
						    cur_id, reserved_seg);
		if (err == -ENOENT) {
			err = 0;
			cur_id = *reserved_seg;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("cur_id %llu\n", cur_id);
#endif /* CONFIG_SSDFS_DEBUG */
			continue;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find a new segment: "
				  "cur_id %llu, err %d\n",
				  cur_id, err);
			return err;
		} else {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("found seg_id %llu\n", *reserved_seg);
#endif /* CONFIG_SSDFS_DEBUG */
			return 0;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("no free space for a new segment\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return -ENOSPC;
}
#endif /* CONFIG_SSDFS_FIXED_SUPERBLOCK_SEGMENTS_SET */

typedef u64 sb_pebs_array[SSDFS_SB_CHAIN_MAX][SSDFS_SB_SEG_COPY_MAX];

static int ssdfs_erase_dirty_prev_sb_segs(struct ssdfs_fs_info *fsi,
					  u64 prev_leb)
{
	struct completion *init_end;
	u8 peb_type = SSDFS_MAPTBL_UNKNOWN_PEB_TYPE;
	u32 pebs_per_seg;
	u64 seg_id;
	u64 cur_leb;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);

	SSDFS_DBG("fsi %p, prev_leb %llu\n",
		  fsi, prev_leb);
#endif /* CONFIG_SSDFS_DEBUG */

	peb_type = SEG2PEB_TYPE(SSDFS_SB_SEG_TYPE);
	pebs_per_seg = fsi->pebs_per_seg;

	seg_id = SSDFS_LEB2SEG(fsi, prev_leb);
	if (seg_id >= U64_MAX) {
		SSDFS_ERR("invalid seg_id for leb_id %llu\n",
			  prev_leb);
		return -ERANGE;
	}

	cur_leb = ssdfs_get_leb_id_for_peb_index(fsi, seg_id, 0);
	if (cur_leb >= U64_MAX) {
		SSDFS_ERR("invalid leb_id for seg_id %llu\n",
			  seg_id);
		return -ERANGE;
	}

	err = ssdfs_maptbl_erase_reserved_peb_now(fsi,
						  cur_leb,
						  peb_type,
						  &init_end);
	if (err == -EAGAIN) {
		err = SSDFS_WAIT_COMPLETION(init_end);
		if (unlikely(err)) {
			SSDFS_ERR("maptbl init failed: "
				  "err %d\n", err);
			return err;
		}

		err = ssdfs_maptbl_erase_reserved_peb_now(fsi,
							  cur_leb,
							  peb_type,
							  &init_end);
	}

	if (unlikely(err)) {
		SSDFS_ERR("fail to erase reserved dirty PEB: "
			  "leb_id %llu, err %d\n",
			  cur_leb, err);
		return err;
	}

	return 0;
}

#ifdef CONFIG_SSDFS_FIXED_SUPERBLOCK_SEGMENTS_SET
static int ssdfs_move_on_first_peb_next_sb_seg(struct super_block *sb,
						int sb_seg_type,
						sb_pebs_array *sb_lebs,
						sb_pebs_array *sb_pebs)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	u64 prev_leb, cur_leb, next_leb, reserved_leb;
	u64 prev_peb, cur_peb, next_peb, reserved_peb;
	loff_t offset;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !sb_lebs || !sb_pebs);

	if (sb_seg_type >= SSDFS_SB_SEG_COPY_MAX) {
		SSDFS_ERR("invalid sb_seg_type %#x\n",
			  sb_seg_type);
		return -EINVAL;
	}

	SSDFS_DBG("sb %p, sb_seg_type %#x\n", sb, sb_seg_type);
#endif /* CONFIG_SSDFS_DEBUG */

	prev_leb = (*sb_lebs)[SSDFS_PREV_SB_SEG][sb_seg_type];
	cur_leb = (*sb_lebs)[SSDFS_CUR_SB_SEG][sb_seg_type];
	next_leb = (*sb_lebs)[SSDFS_NEXT_SB_SEG][sb_seg_type];
	reserved_leb = (*sb_lebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type];

	prev_peb = (*sb_pebs)[SSDFS_PREV_SB_SEG][sb_seg_type];
	cur_peb = (*sb_pebs)[SSDFS_CUR_SB_SEG][sb_seg_type];
	next_peb = (*sb_pebs)[SSDFS_NEXT_SB_SEG][sb_seg_type];
	reserved_peb = (*sb_pebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type];

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("cur_peb %llu, next_peb %llu, "
		  "cur_leb %llu, next_leb %llu\n",
		  cur_peb, next_peb, cur_leb, next_leb);
#endif /* CONFIG_SSDFS_DEBUG */

	(*sb_lebs)[SSDFS_CUR_SB_SEG][sb_seg_type] = next_leb;
	(*sb_pebs)[SSDFS_CUR_SB_SEG][sb_seg_type] = next_peb;

	if (prev_leb >= U64_MAX) {
		(*sb_lebs)[SSDFS_PREV_SB_SEG][sb_seg_type] = cur_leb;
		(*sb_pebs)[SSDFS_PREV_SB_SEG][sb_seg_type] = cur_peb;

		(*sb_lebs)[SSDFS_NEXT_SB_SEG][sb_seg_type] = reserved_leb;
		(*sb_pebs)[SSDFS_NEXT_SB_SEG][sb_seg_type] = reserved_peb;

		(*sb_lebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type] = U64_MAX;
		(*sb_pebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type] = U64_MAX;
	} else {
		err = ssdfs_erase_dirty_prev_sb_segs(fsi, prev_leb);
		if (unlikely(err)) {
			SSDFS_ERR("fail erase dirty PEBs: "
				  "prev_leb %llu, err %d\n",
				  prev_leb, err);
			goto finish_move_sb_seg;
		}

		(*sb_lebs)[SSDFS_NEXT_SB_SEG][sb_seg_type] = prev_leb;
		(*sb_pebs)[SSDFS_NEXT_SB_SEG][sb_seg_type] = prev_peb;

		(*sb_lebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type] = U64_MAX;
		(*sb_pebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type] = U64_MAX;

		(*sb_lebs)[SSDFS_PREV_SB_SEG][sb_seg_type] = cur_leb;
		(*sb_pebs)[SSDFS_PREV_SB_SEG][sb_seg_type] = cur_peb;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("cur_leb %llu, cur_peb %llu, "
		  "next_leb %llu, next_peb %llu, "
		  "reserved_leb %llu, reserved_peb %llu, "
		  "prev_leb %llu, prev_peb %llu\n",
		  (*sb_lebs)[SSDFS_CUR_SB_SEG][sb_seg_type],
		  (*sb_pebs)[SSDFS_CUR_SB_SEG][sb_seg_type],
		  (*sb_lebs)[SSDFS_NEXT_SB_SEG][sb_seg_type],
		  (*sb_pebs)[SSDFS_NEXT_SB_SEG][sb_seg_type],
		  (*sb_lebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type],
		  (*sb_pebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type],
		  (*sb_lebs)[SSDFS_PREV_SB_SEG][sb_seg_type],
		  (*sb_pebs)[SSDFS_PREV_SB_SEG][sb_seg_type]);
#endif /* CONFIG_SSDFS_DEBUG */

	if (fsi->device.type == SSDFS_ZNS_DEVICE) {
		cur_peb = (*sb_pebs)[SSDFS_CUR_SB_SEG][sb_seg_type];
		offset = cur_peb * fsi->erasesize;

		err = fsi->devops->open_zone(fsi->sb, offset);
		if (unlikely(err)) {
			SSDFS_ERR("fail to open zone: "
				  "offset %llu, err %d\n",
				  offset, err);
			return err;
		}
	}

finish_move_sb_seg:
	return err;
}
#else
static int ssdfs_move_on_first_peb_next_sb_seg(struct super_block *sb,
						int sb_seg_type,
						sb_pebs_array *sb_lebs,
						sb_pebs_array *sb_pebs)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct ssdfs_segment_bmap *segbmap = fsi->segbmap;
	struct ssdfs_maptbl_cache *maptbl_cache = &fsi->maptbl_cache;
	u64 prev_leb, cur_leb, next_leb, reserved_leb;
	u64 prev_peb, cur_peb, next_peb, reserved_peb;
	u64 new_leb = U64_MAX, new_peb = U64_MAX;
	u64 reserved_seg;
	u64 prev_seg, cur_seg;
	struct ssdfs_maptbl_peb_relation pebr;
	u8 peb_type = SSDFS_MAPTBL_SBSEG_PEB_TYPE;
	struct completion *end = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !sb_lebs || !sb_pebs);

	if (sb_seg_type >= SSDFS_SB_SEG_COPY_MAX) {
		SSDFS_ERR("invalid sb_seg_type %#x\n",
			  sb_seg_type);
		return -EINVAL;
	}

	SSDFS_DBG("sb %p, sb_seg_type %#x\n", sb, sb_seg_type);
#endif /* CONFIG_SSDFS_DEBUG */

	prev_leb = (*sb_lebs)[SSDFS_PREV_SB_SEG][sb_seg_type];
	cur_leb = (*sb_lebs)[SSDFS_CUR_SB_SEG][sb_seg_type];
	next_leb = (*sb_lebs)[SSDFS_NEXT_SB_SEG][sb_seg_type];
	reserved_leb = (*sb_lebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type];

	prev_peb = (*sb_pebs)[SSDFS_PREV_SB_SEG][sb_seg_type];
	cur_peb = (*sb_pebs)[SSDFS_CUR_SB_SEG][sb_seg_type];
	next_peb = (*sb_pebs)[SSDFS_NEXT_SB_SEG][sb_seg_type];
	reserved_peb = (*sb_pebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type];

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("cur_peb %llu, next_peb %llu, "
		  "cur_leb %llu, next_leb %llu\n",
		  cur_peb, next_peb, cur_leb, next_leb);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_reserve_clean_segment(sb, sb_seg_type, cur_leb,
					  &reserved_seg);
	if (unlikely(err)) {
		SSDFS_ERR("fail to reserve clean segment: err %d\n", err);
		goto finish_move_sb_seg;
	}

	new_leb = ssdfs_get_leb_id_for_peb_index(fsi, reserved_seg, 0);
	if (new_leb >= U64_MAX) {
		err = -ERANGE;
		SSDFS_ERR("fail to convert PEB index into LEB ID: "
			  "seg %llu\n", reserved_seg);
		goto finish_move_sb_seg;
	}

	err = ssdfs_maptbl_convert_leb2peb(fsi, new_leb,
					   peb_type,
					   &pebr, &end);
	if (err == -EAGAIN) {
		err = SSDFS_WAIT_COMPLETION(end);
		if (unlikely(err)) {
			SSDFS_ERR("maptbl init failed: "
				  "err %d\n", err);
			goto finish_move_sb_seg;
		}

		err = ssdfs_maptbl_convert_leb2peb(fsi, new_leb,
						   peb_type,
						   &pebr, &end);
	}

	if (unlikely(err)) {
		SSDFS_ERR("fail to convert LEB %llu to PEB: err %d\n",
			  new_leb, err);
		goto finish_move_sb_seg;
	}

	new_peb = pebr.pebs[SSDFS_MAPTBL_MAIN_INDEX].peb_id;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(new_peb == U64_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	(*sb_lebs)[SSDFS_PREV_SB_SEG][sb_seg_type] = cur_leb;
	(*sb_pebs)[SSDFS_PREV_SB_SEG][sb_seg_type] = cur_peb;

	(*sb_lebs)[SSDFS_CUR_SB_SEG][sb_seg_type] = next_leb;
	(*sb_pebs)[SSDFS_CUR_SB_SEG][sb_seg_type] = next_peb;

	(*sb_lebs)[SSDFS_NEXT_SB_SEG][sb_seg_type] = reserved_leb;
	(*sb_pebs)[SSDFS_NEXT_SB_SEG][sb_seg_type] = reserved_peb;

	(*sb_lebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type] = new_leb;
	(*sb_pebs)[SSDFS_RESERVED_SB_SEG][sb_seg_type] = new_peb;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("cur_leb %llu, cur_peb %llu, "
		  "next_leb %llu, next_peb %llu, "
		  "reserved_leb %llu, reserved_peb %llu, "
		  "new_leb %llu, new_peb %llu\n",
		  cur_leb, cur_peb,
		  next_leb, next_peb,
		  reserved_leb, reserved_peb,
		  new_leb, new_peb);
#endif /* CONFIG_SSDFS_DEBUG */

	if (prev_leb == U64_MAX)
		goto finish_move_sb_seg;

	prev_seg = SSDFS_LEB2SEG(fsi, prev_leb);
	cur_seg = SSDFS_LEB2SEG(fsi, cur_leb);

	if (prev_seg != cur_seg) {
		err = ssdfs_segbmap_change_state(segbmap, prev_seg,
						 SSDFS_SEG_DIRTY, &end);
		if (err == -EAGAIN) {
			err = SSDFS_WAIT_COMPLETION(end);
			if (unlikely(err)) {
				SSDFS_ERR("segbmap init failed: "
					  "err %d\n", err);
				goto finish_move_sb_seg;
			}

			err = ssdfs_segbmap_change_state(segbmap, prev_seg,
							 SSDFS_SEG_DIRTY, &end);
		}

		if (unlikely(err)) {
			SSDFS_ERR("fail to change segment state: "
				  "seg %llu, state %#x, err %d\n",
				  prev_seg, SSDFS_SEG_DIRTY, err);
			goto finish_move_sb_seg;
		}
	}

	err = ssdfs_maptbl_wait_and_change_peb_state(fsi, prev_leb, peb_type,
						SSDFS_MAPTBL_DIRTY_PEB_STATE);
	if (unlikely(err)) {
		SSDFS_ERR("fail to change the PEB state: "
			  "leb_id %llu, new_state %#x, err %d\n",
			  prev_leb, SSDFS_MAPTBL_DIRTY_PEB_STATE, err);
		goto finish_move_sb_seg;
	}

	err = ssdfs_maptbl_cache_forget_leb2peb(maptbl_cache, prev_leb,
						SSDFS_PEB_STATE_CONSISTENT);
	if (unlikely(err)) {
		SSDFS_ERR("fail to forget prev_leb %llu, err %d\n",
			  prev_leb, err);
		goto finish_move_sb_seg;
	}

finish_move_sb_seg:
	return err;
}
#endif /* CONFIG_SSDFS_FIXED_SUPERBLOCK_SEGMENTS_SET */

static int ssdfs_move_on_next_sb_seg(struct super_block *sb,
				     int sb_seg_type,
				     sb_pebs_array *sb_lebs,
				     sb_pebs_array *sb_pebs)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	u64 cur_leb, next_leb;
	u64 cur_peb;
	u8 peb_type = SSDFS_MAPTBL_SBSEG_PEB_TYPE;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !sb_lebs || !sb_pebs);

	if (sb_seg_type >= SSDFS_SB_SEG_COPY_MAX) {
		SSDFS_ERR("invalid sb_seg_type %#x\n",
			  sb_seg_type);
		return -EINVAL;
	}

	SSDFS_DBG("sb %p, sb_seg_type %#x\n", sb, sb_seg_type);
#endif /* CONFIG_SSDFS_DEBUG */

	cur_leb = (*sb_lebs)[SSDFS_CUR_SB_SEG][sb_seg_type];
	cur_peb = (*sb_pebs)[SSDFS_CUR_SB_SEG][sb_seg_type];

	next_leb = cur_leb + 1;

	err = ssdfs_maptbl_wait_and_change_peb_state(fsi, cur_leb, peb_type,
						SSDFS_MAPTBL_USED_PEB_STATE);
	if (unlikely(err)) {
		SSDFS_ERR("fail to change the PEB state: "
			  "leb_id %llu, new_state %#x, err %d\n",
			  cur_leb, SSDFS_MAPTBL_USED_PEB_STATE, err);
		return err;
	}

	err = ssdfs_move_on_first_peb_next_sb_seg(sb, sb_seg_type,
						sb_lebs, sb_pebs);
	if (unlikely(err)) {
		SSDFS_ERR("fail to move on next sb segment: "
			  "sb_seg_type %#x, cur_leb %llu, "
			  "cur_peb %llu, err %d\n",
			  sb_seg_type, cur_leb,
			  cur_peb, err);
		return err;
	}

	return 0;
}

static int ssdfs_snapshot_new_sb_pebs_array(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_peb_extent *last_log;
	struct ssdfs_segment_request *req;
	struct ssdfs_requests_queue *rq;
	u64 offset;
	u32 log_blocks;
	u32 pages_per_peb;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb);

	SSDFS_DBG("sb %p", sb);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = SSDFS_FS_I(sb);

	fsi->sb_snapi.need_snapshot_sb = true;

	/*
	 * Superblock snapshot segment uses 4KB page always.
	 * It needs to calculate pages_per_peb value.
	 */
	pages_per_peb = fsi->erasesize / PAGE_SIZE;

	last_log = &fsi->sb_snapi.last_log;
	offset = last_log->page_offset + last_log->pages_count;
	log_blocks = last_log->pages_count;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("last_log (page_offset %u, pages_count %u)\n",
		  last_log->page_offset, last_log->pages_count);
#endif /* CONFIG_SSDFS_DEBUG */

	if (offset > pages_per_peb) {
		SSDFS_ERR("last log has inconsistent state: "
			  "offset %llu > pages_per_peb %u\n",
			  offset, pages_per_peb);
		return -ERANGE;
	} else if ((offset + log_blocks) > pages_per_peb) {
		req = ssdfs_request_alloc();
		if (IS_ERR_OR_NULL(req)) {
			err = (req == NULL ? -ENOMEM : PTR_ERR(req));
			SSDFS_ERR("fail to allocate segment request: err %d\n",
				  err);
			return err;
		}

		ssdfs_request_init(req, fsi->pagesize);
		ssdfs_get_request(req);

		ssdfs_request_prepare_internal_data(SSDFS_GLOBAL_FSCK_REQ,
					SSDFS_FSCK_ERASE_RE_WRITE_SB_SNAP_SEG,
					SSDFS_REQ_ASYNC_NO_FREE,
					ssdfs_current_cno(sb),
					req);

		rq = &fsi->global_fsck.rq;
		ssdfs_requests_queue_add_tail_inc(fsi, rq, req);
		fsi->sb_snapi.req = req;
		wake_up_all(&fsi->global_fsck.wait_queue);

		last_log->page_offset = 0;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("last_log (page_offset %u, pages_count %u)\n",
			  last_log->page_offset, last_log->pages_count);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	return 0;
}

static int ssdfs_move_on_next_sb_segs_pair(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	sb_pebs_array sb_lebs;
	sb_pebs_array sb_pebs;
	size_t array_size;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("sb %p", sb);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!(fsi->fs_feature_compat & SSDFS_HAS_SEGBMAP_COMPAT_FLAG) ||
	    !(fsi->fs_feature_compat & SSDFS_HAS_MAPTBL_COMPAT_FLAG)) {
		SSDFS_ERR("volume hasn't segbmap or maptbl\n");
		return -EIO;
	}

	array_size = sizeof(u64);
	array_size *= SSDFS_SB_CHAIN_MAX;
	array_size *= SSDFS_SB_SEG_COPY_MAX;

	down_read(&fsi->sb_segs_sem);
	ssdfs_memcpy(sb_lebs, 0, array_size,
		     fsi->sb_lebs, 0, array_size,
		     array_size);
	ssdfs_memcpy(sb_pebs, 0, array_size,
		     fsi->sb_pebs, 0, array_size,
		     array_size);
	up_read(&fsi->sb_segs_sem);

	for (i = 0; i < SSDFS_SB_SEG_COPY_MAX; i++) {
		err = ssdfs_move_on_next_sb_seg(sb, i, &sb_lebs, &sb_pebs);
		if (unlikely(err)) {
			SSDFS_ERR("fail to move on next sb PEB: err %d\n",
				  err);
			return err;
		}
	}

	down_write(&fsi->sb_segs_sem);
	ssdfs_memcpy(fsi->sb_lebs, 0, array_size,
		     sb_lebs, 0, array_size,
		     array_size);
	ssdfs_memcpy(fsi->sb_pebs, 0, array_size,
		     sb_pebs, 0, array_size,
		     array_size);
	up_write(&fsi->sb_segs_sem);

	err = ssdfs_snapshot_new_sb_pebs_array(sb);
	if (unlikely(err)) {
		SSDFS_ERR("fail to prepare snapshot of new superblock chain: "
			  "err %d\n", err);
		return err;
	}

	return 0;
}

/*
 * __ssdfs_prepare_sb_log() - define place of sb log
 * @sb: superblock object
 * @payload: snapshot of payload areas (NULL - estimate the log's size)
 * @last_sb_log: place of the log [out]
 */
static
int __ssdfs_prepare_sb_log(struct super_block *sb,
			   struct ssdfs_sb_log_payload *payload,
			   struct ssdfs_peb_extent *last_sb_log)
{
	u32 log_size;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !last_sb_log);

	SSDFS_DBG("sb %p, payload %p, last_sb_log %p\n",
		  sb, payload, last_sb_log);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_define_sb_log_size(sb, payload, &log_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to define sb log size: err %d\n", err);
		return err;
	}

	err = ssdfs_define_next_sb_log_place(sb, last_sb_log, log_size);
	switch (err) {
	case -EFBIG: /* current sb segment is exhausted */
	case -EIO: /* current sb segment is corrupted */
		err = ssdfs_move_on_next_sb_segs_pair(sb);
		if (err) {
			SSDFS_ERR("fail to move on next sb segs pair: err %d\n",
				  err);
			return err;
		}

		err = ssdfs_define_sb_log_size(sb, payload, &log_size);
		if (unlikely(err)) {
			SSDFS_ERR("fail to define sb log size: err %d\n", err);
			return err;
		}

		err = ssdfs_define_next_sb_log_place(sb, last_sb_log,
						     log_size);
		if (unlikely(err)) {
			SSDFS_ERR("unable to define next sb log place: err %d\n",
				  err);
			return err;
		}
		break;

	default:
		if (err) {
			SSDFS_ERR("unable to define next sb log place: err %d\n",
				  err);
			return err;
		}
		break;
	}

	return 0;
}

/*
 * ssdfs_prepare_sb_log() - define place of sb log
 * @sb: superblock object
 * @last_sb_log: place of the log [out]
 *
 * The place of the log is defined by the estimated size of the log
 * because the payload areas are snapshotted later. The real log can be
 * bigger than the estimated one. The commit checks that the real log
 * fits into the PEB (see ssdfs_check_sb_log_place()).
 */
static
int ssdfs_prepare_sb_log(struct super_block *sb,
			 struct ssdfs_peb_extent *last_sb_log)
{
	return __ssdfs_prepare_sb_log(sb, NULL, last_sb_log);
}

/*
 * ssdfs_check_sb_log_place() - check that the real log fits into the PEB
 * @sb: superblock object
 * @payload: snapshot of payload areas
 * @last_sb_log: place of the log [in|out]
 *
 * The place of the log has been defined by the estimated size of
 * the log (see ssdfs_prepare_sb_log()). If the real log is bigger
 * than the estimated one and the real log doesn't fit into the rest
 * of the PEB, then the place of the log is defined again by the real
 * size of the log (the padding is written and the log is placed into
 * the next superblock segments' pair).
 *
 * The caller has to hold fsi->volume_sem.
 */
static
int ssdfs_check_sb_log_place(struct super_block *sb,
			     struct ssdfs_sb_log_payload *payload,
			     struct ssdfs_peb_extent *last_sb_log)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct ssdfs_sb_log_layout layout;
	u32 pages_per_peb;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !payload || !last_sb_log);
#endif /* CONFIG_SSDFS_DEBUG */

	/*
	 * Superblock segment uses 4KB page always.
	 * It needs to calculate pages_per_peb value.
	 */
	pages_per_peb = fsi->erasesize / PAGE_SIZE;

	ssdfs_define_sb_log_payload_layout(payload, &layout);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("page_offset %u, reserved pages %u, "
		  "real log_pages %u, pages_per_peb %u\n",
		  last_sb_log->page_offset, last_sb_log->pages_count,
		  layout.log_pages, pages_per_peb);
#endif /* CONFIG_SSDFS_DEBUG */

	if (last_sb_log->page_offset <= pages_per_peb &&
	    layout.log_pages <= (pages_per_peb - last_sb_log->page_offset)) {
		/* the real log fits into the PEB */
		last_sb_log->pages_count = layout.log_pages;
		return 0;
	}

	SSDFS_DBG("real log doesn't fit into the PEB: "
		  "page_offset %u, reserved pages %u, "
		  "real log_pages %u, pages_per_peb %u\n",
		  last_sb_log->page_offset, last_sb_log->pages_count,
		  layout.log_pages, pages_per_peb);

	err = __ssdfs_prepare_sb_log(sb, payload, last_sb_log);
	if (unlikely(err)) {
		SSDFS_ERR("fail to define place of sb log: err %d\n", err);
		return err;
	}

	return 0;
}

static
int ssdfs_prepare_snapshot_rules_for_commit(struct ssdfs_fs_info *fsi,
					struct ssdfs_metadata_descriptor *desc,
					u32 offset)
{
	struct ssdfs_snapshot_rules_header *hdr;
	size_t hdr_size = sizeof(struct ssdfs_snapshot_rules_header);
	size_t info_size = sizeof(struct ssdfs_snapshot_rule_info);
	struct ssdfs_snapshot_rule_item *item = NULL;
	u32 payload_off;
	u32 item_off;
	u32 pagesize = fsi->pagesize;
	u16 items_count = 0;
	u16 items_capacity = 0;
	u32 area_size = 0;
	struct list_head *this, *next;
	u32 csum = ~0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !desc);

	SSDFS_DBG("fsi %p, offset %u\n",
		  fsi, offset);
#endif /* CONFIG_SSDFS_DEBUG */

	if (is_ssdfs_snapshot_rules_list_empty(&fsi->snapshots.rules_list)) {
		SSDFS_DBG("snapshot rules list is empty\n");
		return -ENODATA;
	}

	payload_off = offsetof(struct ssdfs_log_footer, payload);
	hdr = SSDFS_SNRU_HDR((u8 *)fsi->sbi.vs_buf + payload_off);
	memset(hdr, 0, hdr_size);
	area_size = pagesize - payload_off;
	item_off = payload_off + hdr_size;

	items_capacity = (u16)((area_size - hdr_size) / info_size);
	area_size = min_t(u32, area_size, (u32)items_capacity * info_size);

	spin_lock(&fsi->snapshots.rules_list.lock);
	list_for_each_safe(this, next, &fsi->snapshots.rules_list.list) {
		item = list_entry(this, struct ssdfs_snapshot_rule_item, list);

		err = ssdfs_memcpy(fsi->sbi.vs_buf, item_off, pagesize,
				   &item->rule, 0, info_size,
				   info_size);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy: err %d\n", err);
			goto finish_copy_items;
		}

		item_off += info_size;
		items_count++;
	}
finish_copy_items:
	spin_unlock(&fsi->snapshots.rules_list.lock);

	if (unlikely(err))
		return err;

	hdr->magic = cpu_to_le32(SSDFS_SNAPSHOT_RULES_MAGIC);
	hdr->item_size = cpu_to_le16(info_size);
	hdr->flags = cpu_to_le16(0);

	if (items_count == 0 || items_count > items_capacity) {
		SSDFS_ERR("invalid items number: "
			  "items_count %u, items_capacity %u, "
			  "area_size %u, item_size %zu\n",
			  items_count, items_capacity,
			  area_size, info_size);
		return -ERANGE;
	}

	hdr->items_count = cpu_to_le16(items_count);
	hdr->items_capacity = cpu_to_le16(items_capacity);
	hdr->area_size = cpu_to_le32(area_size);

	desc->offset = cpu_to_le32(offset);
	desc->size = cpu_to_le32(area_size);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(area_size >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	desc->check.bytes = cpu_to_le16(area_size);
	desc->check.flags = cpu_to_le16(SSDFS_CRC32);

	csum = crc32(csum, hdr, area_size);
	desc->check.csum = cpu_to_le32(csum);

	return 0;
}

/*
 * ssdfs_sb_log_folio_cancel_write() - restore folio state after failed write
 * @folio: folio that has been prepared for write
 *
 * The folio is marked as uptodate and dirty before ->write_block().
 * If the write operation fails then the folio has to be clean,
 * otherwise the folio's release logic complains about the dirty folio.
 * The reference taken for ->write_block() is not dropped here because
 * ->write_block() consumes this reference in any case.
 */
static inline
void ssdfs_sb_log_folio_cancel_write(struct folio *folio)
{
	ssdfs_folio_lock(folio);
	ssdfs_clear_dirty_folio(folio);
	folio_clear_uptodate(folio);
	ssdfs_folio_unlock(folio);
}

/*
 * ssdfs_write_payload_folios() - write a payload area's folios into the log
 * @sb: superblock object
 * @vector: payload area's folios (can be empty: nothing to do then)
 * @sb_offset: current offset in the log; advanced past the area [in|out]
 * @peb_offset: offset of the PEB that contains the log
 * @name: area's name, for error messages
 *
 * This is the common tail of every superblock log's payload area: the
 * PEB mapping table cache, and (if any) the segment bitmap's and the
 * PEB mapping table's overflow extents.
 */
static
int ssdfs_write_payload_folios(struct super_block *sb,
			       struct ssdfs_folio_vector *vector,
			       loff_t *sb_offset, loff_t peb_offset,
			       const char *name)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct folio *payload_folio;
	u16 seg_type;
	u32 i;
	int err;

	for (i = 0; i < ssdfs_folio_vector_count(vector); i++) {
		payload_folio = ssdfs_folio_vector_get(vector, i);

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!payload_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		if (*sb_offset >= (peb_offset + fsi->erasesize)) {
			SSDFS_ERR("invalid offset: "
				  "offset %llu, peb_offset %llu, erasesize %u\n",
				  *sb_offset, peb_offset, fsi->erasesize);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#else
			return -ERANGE;
#endif /* CONFIG_SSDFS_DEBUG */
		}

		if (fsi->devops->can_write_block) {
			err = fsi->devops->can_write_block(sb, PAGE_SIZE,
							   *sb_offset, true);
			if (err) {
				SSDFS_ERR("page already contain data: "
					  "sb_offset %llu, err %d\n",
					  (u64)*sb_offset, err);
				return err;
			}
		}

		/*
		 * Take the reference and mark the folio dirty only
		 * after the checks: an early return must leave the folio
		 * as ssdfs_folio_vector_release() expects it.
		 * ->writepage() calls put_folio().
		 */
		ssdfs_folio_get(payload_folio);

#ifdef CONFIG_SSDFS_DEBUG
		{
			void *kaddr;

			SSDFS_DBG("folio %p, count %d\n",
				  payload_folio,
				  folio_ref_count(payload_folio));

			kaddr = kmap_local_folio(payload_folio, 0);
			SSDFS_DBG("%s PAYLOAD FOLIO %u\n", name, i);
			print_hex_dump_bytes("", DUMP_PREFIX_OFFSET,
					     kaddr, PAGE_SIZE);
			kunmap_local(kaddr);
		}
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_folio_lock(payload_folio);
		folio_mark_uptodate(payload_folio);
		folio_set_dirty(payload_folio);
		ssdfs_folio_unlock(payload_folio);

		seg_type = SSDFS_SB_SEG_TYPE;
		err = fsi->devops->write_block(sb, *sb_offset, payload_folio,
						ssdfs_seg2fdp_stream(fsi,
								     seg_type));
		if (err) {
			SSDFS_ERR("fail to write %s page: "
				  "offset %llu, folio_index %u, size %zu\n",
				  name, (u64)*sb_offset, i, PAGE_SIZE);
			/* ->write_block() has consumed the reference */
			ssdfs_sb_log_folio_cancel_write(payload_folio);
			return err;
		}

		ssdfs_folio_lock(payload_folio);
		folio_clear_uptodate(payload_folio);
		ssdfs_folio_unlock(payload_folio);

		*sb_offset += PAGE_SIZE;
	}

	return 0;
}

/*
 * ssdfs_sb_log_copy_area() - copy payload area into the log's body
 * @body: folios of the log's body
 * @offset: offset of the area from the log's beginning
 * @src: folios of the payload area
 * @len: size of the area in bytes
 *
 * The content of the payload area is a contiguous sequence of bytes
 * in @src's folios. The area is copied into @body starting from
 * @offset; the area can cross the boundary of @body's pages.
 */
static
int ssdfs_sb_log_copy_area(struct ssdfs_folio_vector *body, u32 offset,
			   struct ssdfs_folio_vector *src, u32 len)
{
	struct folio *sfolio, *dfolio;
	u32 copied = 0;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!body || !src);

	SSDFS_DBG("offset %u, len %u\n", offset, len);
#endif /* CONFIG_SSDFS_DEBUG */

	while (copied < len) {
		u32 src_index = copied / PAGE_SIZE;
		u32 src_off = copied % PAGE_SIZE;
		u32 dst_index = (offset + copied) / PAGE_SIZE;
		u32 dst_off = (offset + copied) % PAGE_SIZE;
		u32 bytes;

		bytes = min_t(u32, PAGE_SIZE - src_off, PAGE_SIZE - dst_off);
		bytes = min_t(u32, bytes, len - copied);

		sfolio = ssdfs_folio_vector_get(src, src_index);
		dfolio = ssdfs_folio_vector_get(body, dst_index);
		if (!sfolio || !dfolio) {
			SSDFS_ERR("folio is absent: "
				  "src_index %u, dst_index %u\n",
				  src_index, dst_index);
			return -ERANGE;
		}

		ssdfs_folio_lock(sfolio);
		ssdfs_folio_lock(dfolio);
		err = __ssdfs_memcpy_folio(dfolio, dst_off, PAGE_SIZE,
					   sfolio, src_off, PAGE_SIZE,
					   bytes);
		ssdfs_folio_unlock(dfolio);
		ssdfs_folio_unlock(sfolio);

		if (unlikely(err)) {
			SSDFS_ERR("fail to copy area: "
				  "offset %u, copied %u, err %d\n",
				  offset, copied, err);
			return err;
		}

		copied += bytes;
	}

	return 0;
}

/*
 * ssdfs_prepare_sb_log_body() - prepare the log's body
 * @fsi: file system info object
 * @payload: payload areas
 * @layout: layout of the log
 * @body: folios of the log's body [out]
 *
 * The body of the log is the segment header and every payload area
 * placed in accordance with @layout. The segment header has to be
 * prepared already. @body has to be created (empty) by the caller and
 * the caller is responsible for releasing @body.
 */
static
int ssdfs_prepare_sb_log_body(struct ssdfs_fs_info *fsi,
			      struct ssdfs_sb_log_payload *payload,
			      struct ssdfs_sb_log_layout *layout,
			      struct ssdfs_folio_vector *body)
{
	struct ssdfs_folio_vector *areas[SSDFS_SB_LOG_AREAS_MAX] = {
		[SSDFS_SB_LOG_SEGBMAP_EXTENTS] =
				&payload->segbmap_meta_extents.batch,
		[SSDFS_SB_LOG_MAPTBL_EXTENTS] =
				&payload->maptbl_meta_extents.batch,
		[SSDFS_SB_LOG_MAPTBL_CACHE] = &payload->maptbl_cache.batch,
	};
	size_t hdr_size = sizeof(struct ssdfs_segment_header);
	struct folio *folio;
	u32 i;
	int err;

	err = ssdfs_folio_vector_inflate(body, layout->body_pages);
	if (unlikely(err)) {
		SSDFS_ERR("fail to inflate folio vector: err %d\n", err);
		return err;
	}

	for (i = 0; i < layout->body_pages; i++) {
		folio = ssdfs_folio_vector_allocate(body);
		if (IS_ERR_OR_NULL(folio)) {
			err = !folio ? -ENOMEM : PTR_ERR(folio);
			SSDFS_ERR("fail to allocate folio: err %d\n", err);
			return err;
		}
	}

	folio = ssdfs_folio_vector_get(body, 0);
	if (!folio) {
		SSDFS_ERR("first folio is absent\n");
		return -ERANGE;
	}

	ssdfs_folio_lock(folio);
	err = __ssdfs_memcpy_to_folio(folio, 0, PAGE_SIZE,
				      fsi->sbi.vh_buf, 0, hdr_size,
				      hdr_size);
	ssdfs_folio_unlock(folio);

	if (unlikely(err)) {
		SSDFS_ERR("fail to copy segment header: err %d\n", err);
		return err;
	}

	for (i = 0; i < SSDFS_SB_LOG_AREAS_MAX; i++) {
		if (layout->size[i] == 0)
			continue;

		err = ssdfs_sb_log_copy_area(body, layout->offset[i],
					     areas[i], layout->size[i]);
		if (unlikely(err)) {
			SSDFS_ERR("fail to copy payload area: "
				  "area %u, err %d\n", i, err);
			return err;
		}
	}

	return 0;
}

/*
 * ssdfs_write_sb_log_block() - write one block of superblock segment
 * @sb: superblock object
 * @folio: block's content
 * @offset: block's offset on the volume
 * @peb_offset: offset of the PEB that contains the block
 * @seg_type: segment type
 * @name: block's name, for error messages
 */
static
int ssdfs_write_sb_log_block(struct super_block *sb, struct folio *folio,
			     loff_t offset, loff_t peb_offset, u16 seg_type,
			     const char *name)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	int err;

	if (offset >= (peb_offset + fsi->erasesize)) {
		SSDFS_ERR("invalid offset: "
			  "offset %llu, peb_offset %llu, erasesize %u\n",
			  offset, peb_offset, fsi->erasesize);
		return -ERANGE;
	}

	if (fsi->devops->can_write_block) {
		err = fsi->devops->can_write_block(sb, PAGE_SIZE,
						   offset, true);
		if (err) {
			SSDFS_ERR("page already contain data: "
				  "%s, offset %llu, err %d\n",
				  name, (u64)offset, err);
			return err;
		}
	}

	/* ->writepage() calls put_folio() */
	ssdfs_folio_get(folio);

	ssdfs_folio_lock(folio);
	folio_mark_uptodate(folio);
	folio_set_dirty(folio);
	ssdfs_folio_unlock(folio);

	err = fsi->devops->write_block(sb, offset, folio,
					ssdfs_seg2fdp_stream(fsi, seg_type));
	if (err) {
		SSDFS_ERR("fail to write %s: offset %llu, err %d\n",
			  name, (u64)offset, err);
		/* ->write_block() has consumed the reference */
		ssdfs_sb_log_folio_cancel_write(folio);
		return err;
	}

	ssdfs_folio_lock(folio);
	folio_clear_uptodate(folio);
	ssdfs_folio_unlock(folio);

	return 0;
}

/*
 * ssdfs_sb_snapshot_log_offset() - offset of the snapshot sb log
 * @fsi: file system info object
 * @peb_offset: offset of the PEB that contains the log [out]
 */
static inline
loff_t ssdfs_sb_snapshot_log_offset(struct ssdfs_fs_info *fsi,
				    loff_t *peb_offset)
{
	struct ssdfs_peb_extent *last_sb_snap_log = &fsi->sb_snapi.last_log;

	*peb_offset = last_sb_snap_log->peb_id * fsi->pages_per_peb;
	*peb_offset <<= fsi->log_pagesize;

	return *peb_offset +
		((loff_t)last_sb_snap_log->page_offset << PAGE_SHIFT);
}

/*
 * ssdfs_write_sb_snapshot_header() - write header of the snapshot sb log
 * @sb: superblock object
 * @folio: memory folio for the header's block
 *
 * The log of the initial snapshot segment consists of the segment
 * header and the log footer only. The header is the copy of the current
 * superblock segment's header. But the initial snapshot segment doesn't
 * keep the payload of superblock segment's log (PEB mapping table cache,
 * metadata extents of segment bitmap and PEB mapping table). So, all
 * metadata descriptors, except the log footer's one, are cleared.
 */
static
int ssdfs_write_sb_snapshot_header(struct super_block *sb,
				   struct folio *folio)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct ssdfs_segment_header *hdr;
	struct ssdfs_metadata_descriptor *footer_desc;
	size_t hdr_size = sizeof(struct ssdfs_segment_header);
	size_t footer_size = sizeof(struct ssdfs_log_footer);
	loff_t peb_offset, offset;
	int err;

	offset = ssdfs_sb_snapshot_log_offset(fsi, &peb_offset);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("offset %llu\n", offset);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_folio_lock(folio);
	__ssdfs_memset_folio(folio, 0, PAGE_SIZE, 0, PAGE_SIZE);
	__ssdfs_memcpy_to_folio(folio, 0, PAGE_SIZE,
				fsi->sbi.vh_buf, 0, hdr_size,
				hdr_size);
	hdr = SSDFS_SEG_HDR(kmap_local_folio(folio, 0));
	hdr->seg_id = cpu_to_le64(SSDFS_INITIAL_SNAPSHOT_SEG_ID);
	hdr->leb_id = cpu_to_le64(SSDFS_INITIAL_SNAPSHOT_SEG_LEB_ID);
	hdr->peb_id = cpu_to_le64(SSDFS_INITIAL_SNAPSHOT_SEG_PEB_ID);
	hdr->seg_type = cpu_to_le16(SSDFS_INITIAL_SNAPSHOT_SEG_TYPE);
	hdr->seg_flags = cpu_to_le32(SSDFS_LOG_HAS_FOOTER);
	hdr->log_pages = cpu_to_le16(2); /* header + footer */

	memset(hdr->desc_array, 0, sizeof(hdr->desc_array));
	/* offsets of metadata descriptors are relative to the PEB */
	footer_desc = &hdr->desc_array[SSDFS_LOG_FOOTER_INDEX];
	footer_desc->offset = cpu_to_le32((u32)(offset - peb_offset +
						PAGE_SIZE));
	footer_desc->size = cpu_to_le32(footer_size);

	hdr->volume_hdr.check.bytes = cpu_to_le16(hdr_size);
	hdr->volume_hdr.check.flags = cpu_to_le16(SSDFS_CRC32);
	err = ssdfs_calculate_csum(&hdr->volume_hdr.check,
				   hdr, hdr_size);
	flush_dcache_folio(folio);
	kunmap_local(hdr);
	ssdfs_folio_unlock(folio);

	if (unlikely(err)) {
		SSDFS_ERR("unable to calculate checksum: err %d\n", err);
		return err;
	}

	return ssdfs_write_sb_log_block(sb, folio, offset, peb_offset,
					SSDFS_INITIAL_SNAPSHOT_SEG_TYPE,
					"snapshot segment header");
}

/*
 * ssdfs_write_sb_snapshot_footer() - write footer of the snapshot sb log
 * @sb: superblock object
 * @folio: memory folio with the log footer
 */
static
int ssdfs_write_sb_snapshot_footer(struct super_block *sb,
				   struct folio *folio)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct ssdfs_log_footer *footer;
	size_t footer_size = sizeof(struct ssdfs_log_footer);
	loff_t peb_offset, offset;
	int err;

	offset = ssdfs_sb_snapshot_log_offset(fsi, &peb_offset);
	offset += PAGE_SIZE;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("offset %llu\n", offset);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_folio_lock(folio);
	footer = SSDFS_LF(kmap_local_folio(folio, 0));
	footer->log_bytes = cpu_to_le32(2 * PAGE_SIZE); /* header + footer */
	footer->volume_state.check.bytes = cpu_to_le16(footer_size);
	footer->volume_state.check.flags = cpu_to_le16(SSDFS_CRC32);
	err = ssdfs_calculate_csum(&footer->volume_state.check,
				   footer, footer_size);
	flush_dcache_folio(folio);
	kunmap_local(footer);
	ssdfs_folio_unlock(folio);

	if (unlikely(err)) {
		SSDFS_ERR("unable to calculate checksum: err %d\n", err);
		return err;
	}

	return ssdfs_write_sb_log_block(sb, folio, offset, peb_offset,
					SSDFS_INITIAL_SNAPSHOT_SEG_TYPE,
					"snapshot log footer");
}

/*
 * __ssdfs_commit_sb_log() - commit superblock segment's log
 * @sb: superblock object
 * @timestamp: timestamp of the commit
 * @cno: checkpoint of the commit
 * @last_sb_log: place of the log
 * @payload: payload areas
 * @layout: layout of the log
 *
 * The log consists of the body (segment header and every payload
 * area, see struct ssdfs_sb_log_layout) and the log footer. If all
 * payload areas fit into the inline area of the header's page, then
 * the body is one page and the log is two pages.
 */
static int __ssdfs_commit_sb_log(struct super_block *sb,
				 u64 timestamp, u64 cno,
				 struct ssdfs_peb_extent *last_sb_log,
				 struct ssdfs_sb_log_payload *payload,
				 struct ssdfs_sb_log_layout *layout)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_metadata_descriptor hdr_desc[SSDFS_SEG_HDR_DESC_MAX];
	struct ssdfs_metadata_descriptor footer_desc[SSDFS_LOG_FOOTER_DESC_MAX];
	size_t desc_size = sizeof(struct ssdfs_metadata_descriptor);
	size_t hdr_array_bytes = desc_size * SSDFS_SEG_HDR_DESC_MAX;
	size_t footer_array_bytes = desc_size * SSDFS_LOG_FOOTER_DESC_MAX;
	struct ssdfs_metadata_descriptor *cur_hdr_desc;
	struct ssdfs_folio_vector body;
	struct folio *folio = NULL;
	struct ssdfs_segment_header *hdr;
	struct ssdfs_log_footer *footer;
	size_t footer_size = sizeof(struct ssdfs_log_footer);
	loff_t peb_offset;
	loff_t log_offset, footer_offset;
	loff_t sb_offset;
	u32 area_offset;
	u32 flags = 0;
	u32 seg_flags;
	u64 seg_id;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !last_sb_log || !payload || !layout);
	BUG_ON(!SSDFS_FS_I(sb)->devops);
	BUG_ON(!SSDFS_FS_I(sb)->devops->write_block);
	BUG_ON((last_sb_log->page_offset + last_sb_log->pages_count) >
		(ULLONG_MAX >> PAGE_SHIFT));
	BUG_ON((last_sb_log->leb_id * SSDFS_FS_I(sb)->pebs_per_seg) >=
		SSDFS_FS_I(sb)->nsegs);
	BUG_ON(last_sb_log->peb_id >
		div_u64(ULLONG_MAX, SSDFS_FS_I(sb)->pages_per_peb));
	BUG_ON((last_sb_log->peb_id * SSDFS_FS_I(sb)->pages_per_peb) >
		(ULLONG_MAX >> SSDFS_FS_I(sb)->log_pagesize));

	SSDFS_DBG("sb %p, last_sb_log->leb_id %llu, last_sb_log->peb_id %llu, "
		  "last_sb_log->page_offset %u, last_sb_log->pages_count %u, "
		  "body_pages %u, log_pages %u\n",
		  sb, last_sb_log->leb_id, last_sb_log->peb_id,
		  last_sb_log->page_offset, last_sb_log->pages_count,
		  layout->body_pages, layout->log_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = SSDFS_FS_I(sb);
	hdr = SSDFS_SEG_HDR(fsi->sbi.vh_buf);
	footer = SSDFS_LF(fsi->sbi.vs_buf);

	memset(hdr_desc, 0, hdr_array_bytes);
	memset(footer_desc, 0, footer_array_bytes);

	/* offsets of metadata descriptors are relative to the PEB */
	log_offset = (loff_t)last_sb_log->page_offset << PAGE_SHIFT;
	footer_offset = log_offset +
			((loff_t)layout->body_pages << PAGE_SHIFT);

	if ((footer_offset + PAGE_SIZE) > fsi->erasesize) {
		SSDFS_ERR("log is out of PEB: "
			  "page_offset %u, log_pages %u, erasesize %u\n",
			  last_sb_log->page_offset, layout->log_pages,
			  fsi->erasesize);
		return -ERANGE;
	}

	seg_flags = SSDFS_LOG_HAS_FOOTER;

	if (layout->size[SSDFS_SB_LOG_SEGBMAP_EXTENTS] > 0) {
		area_offset = log_offset +
				layout->offset[SSDFS_SB_LOG_SEGBMAP_EXTENTS];
		cur_hdr_desc = &hdr_desc[SSDFS_SEGBMAP_META_EXTENTS_INDEX];
		ssdfs_prepare_meta_extents_descriptor(cur_hdr_desc,
					area_offset,
					&payload->segbmap_meta_extents);
		seg_flags |= SSDFS_LOG_HAS_SEGBMAP_EXT_CHAIN;
	}

	if (layout->size[SSDFS_SB_LOG_MAPTBL_EXTENTS] > 0) {
		area_offset = log_offset +
				layout->offset[SSDFS_SB_LOG_MAPTBL_EXTENTS];
		cur_hdr_desc = &hdr_desc[SSDFS_MAPTBL_META_EXTENTS_INDEX];
		ssdfs_prepare_meta_extents_descriptor(cur_hdr_desc,
					area_offset,
					&payload->maptbl_meta_extents);
		seg_flags |= SSDFS_LOG_HAS_MAPTBL_EXT_CHAIN;
	}

	if (layout->size[SSDFS_SB_LOG_MAPTBL_CACHE] > 0) {
		area_offset = log_offset +
				layout->offset[SSDFS_SB_LOG_MAPTBL_CACHE];
		cur_hdr_desc = &hdr_desc[SSDFS_MAPTBL_CACHE_INDEX];
		ssdfs_prepare_maptbl_cache_descriptor(cur_hdr_desc,
					area_offset,
					&payload->maptbl_cache,
					layout->size[SSDFS_SB_LOG_MAPTBL_CACHE]);
		seg_flags |= SSDFS_LOG_HAS_MAPTBL_CACHE;
	}

	cur_hdr_desc = &hdr_desc[SSDFS_LOG_FOOTER_INDEX];
	cur_hdr_desc->offset = cpu_to_le32((u32)footer_offset);
	cur_hdr_desc->size = cpu_to_le32(footer_size);

	ssdfs_memcpy(hdr->desc_array, 0, hdr_array_bytes,
		     hdr_desc, 0, hdr_array_bytes,
		     hdr_array_bytes);

	hdr->peb_migration_id[SSDFS_PREV_MIGRATING_PEB] =
					SSDFS_PEB_UNKNOWN_MIGRATION_ID;
	hdr->peb_migration_id[SSDFS_CUR_MIGRATING_PEB] =
					SSDFS_PEB_UNKNOWN_MIGRATION_ID;

	seg_id = ssdfs_get_seg_id_for_leb_id(fsi, last_sb_log->leb_id);

	err = ssdfs_prepare_segment_header_for_commit(fsi,
						     seg_id,
						     last_sb_log->leb_id,
						     last_sb_log->peb_id,
						     U64_MAX,
						     layout->log_pages,
						     SSDFS_SB_SEG_TYPE,
						     seg_flags,
						     timestamp, cno,
						     hdr);
	if (err) {
		SSDFS_ERR("fail to prepare segment header: err %d\n", err);
		return err;
	}

	sb_offset = footer_offset + offsetof(struct ssdfs_log_footer, payload);
	cur_hdr_desc = &footer_desc[SSDFS_SNAPSHOT_RULES_AREA_INDEX];

	err = ssdfs_prepare_snapshot_rules_for_commit(fsi, cur_hdr_desc,
						      (u32)sb_offset);
	if (err == -ENODATA) {
		err = 0;
		SSDFS_DBG("snapshot rules list is empty\n");
	} else if (err) {
		SSDFS_ERR("fail to prepare snapshot rules: err %d\n", err);
		return err;
	} else
		flags |= SSDFS_LOG_FOOTER_HAS_SNAPSHOT_RULES;

	ssdfs_memcpy(footer->desc_array, 0, footer_array_bytes,
		     footer_desc, 0, footer_array_bytes,
		     footer_array_bytes);

	err = ssdfs_prepare_log_footer_for_commit(fsi, SSDFS_SB_SEG_TYPE,
						  PAGE_SIZE,
						  layout->log_pages,
						  flags, timestamp,
						  cno, footer);
	if (err) {
		SSDFS_ERR("fail to prepare log footer: err %d\n", err);
		return err;
	}

	err = ssdfs_folio_vector_create(&body, get_order(PAGE_SIZE),
					layout->body_pages);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create folio vector: err %d\n", err);
		return err;
	}

	err = ssdfs_prepare_sb_log_body(fsi, payload, layout, &body);
	if (unlikely(err)) {
		SSDFS_ERR("fail to prepare log's body: err %d\n", err);
		goto release_body;
	}

	folio = ssdfs_super_alloc_folio(GFP_KERNEL | __GFP_ZERO,
					get_order(PAGE_SIZE));
	if (IS_ERR_OR_NULL(folio)) {
		err = (folio == NULL ? -ENOMEM : PTR_ERR(folio));
		SSDFS_ERR("unable to allocate memory folio\n");
		folio = NULL;
		goto release_body;
	}

	/* write segment header and payload areas */
	peb_offset = last_sb_log->peb_id * fsi->pages_per_peb;
	peb_offset <<= fsi->log_pagesize;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(peb_offset > (ULLONG_MAX - (footer_offset + PAGE_SIZE)));
#endif /* CONFIG_SSDFS_DEBUG */

	sb_offset = peb_offset + log_offset;

	err = ssdfs_write_payload_folios(sb, &body, &sb_offset, peb_offset,
					 "sb log body");
	if (err) {
		SSDFS_ERR("fail to write log's body: err %d\n", err);
		goto free_folio;
	}

	if (fsi->sb_snapi.need_snapshot_sb) {
		err = ssdfs_write_sb_snapshot_header(sb, folio);
		if (unlikely(err)) {
			/*
			 * The snapshot log is optional. But the superblock
			 * log without the footer is corrupted. So, finish
			 * the superblock log anyway.
			 */
			SSDFS_ERR("fail to write snapshot log's header: "
				  "err %d\n", err);
			fsi->sb_snapi.need_snapshot_sb = false;
			err = 0;
		}
	}

	/* write log footer */
	ssdfs_folio_lock(folio);
	__ssdfs_memset_folio(folio, 0, PAGE_SIZE,
			     0, PAGE_SIZE);
	__ssdfs_memcpy_to_folio(folio, 0, PAGE_SIZE,
				fsi->sbi.vs_buf, 0, fsi->sbi.vs_buf_size,
				PAGE_SIZE);
	ssdfs_folio_unlock(folio);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(sb_offset != (peb_offset + footer_offset));
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_write_sb_log_block(sb, folio, sb_offset, peb_offset,
				       SSDFS_SB_SEG_TYPE, "log footer");
	if (err)
		goto free_folio;

	if (fsi->sb_snapi.need_snapshot_sb) {
		err = ssdfs_write_sb_snapshot_footer(sb, folio);
		if (unlikely(err)) {
			/* the superblock log has been committed already */
			SSDFS_ERR("fail to write snapshot log's footer: "
				  "err %d\n", err);
			err = 0;
		}
	}

	fsi->sb_snapi.need_snapshot_sb = false;

free_folio:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("folio %p, count %d\n",
		  folio, folio_ref_count(folio));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_super_free_folio(folio);

release_body:
	ssdfs_folio_vector_release(&body);
	ssdfs_folio_vector_destroy(&body);

	return err;
}

/*
 * ssdfs_cancel_sb_snapshot_log() - cancel the planned snapshot log
 * @fsi: pointer on shared file system object
 *
 * The place of the snapshot log is reserved by
 * ssdfs_define_next_sb_log_place() before the commit.
 * If the snapshot log will not be written, then the reserved
 * place has to be given back. Otherwise, the hole in the snapshot
 * segment is left. The search of the latest snapshot log stops
 * on the first empty block during the next mount. As a result,
 * the next snapshot log is written into the place before the hole
 * and the following one fails because the block contains data.
 *
 * The superblock log is committed for every copy of superblock
 * segment, but only the first commit writes the snapshot log.
 * So, the place is given back only if the snapshot log is planned.
 */
static
void ssdfs_cancel_sb_snapshot_log(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_peb_extent *last_log = &fsi->sb_snapi.last_log;

	if (!fsi->sb_snapi.need_snapshot_sb)
		return;

	fsi->sb_snapi.need_snapshot_sb = false;

	if (last_log->page_offset < last_log->pages_count) {
		SSDFS_WARN("invalid snapshot log place: "
			   "page_offset %u, pages_count %u\n",
			   last_log->page_offset,
			   last_log->pages_count);
		return;
	}

	last_log->page_offset -= last_log->pages_count;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("last_log (page_offset %u, pages_count %u)\n",
		  last_log->page_offset, last_log->pages_count);
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * ssdfs_commit_sb_log() - commit superblock segment's log
 * @sb: superblock object
 * @timestamp: timestamp of the commit
 * @cno: checkpoint of the commit
 * @last_sb_log: place of the log
 * @payload: payload areas
 * @log_pages: real size of the committed log in pages [out]
 */
static int ssdfs_commit_sb_log(struct super_block *sb,
				u64 timestamp, u64 cno,
				struct ssdfs_peb_extent *last_sb_log,
				struct ssdfs_sb_log_payload *payload,
				u32 *log_pages)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct ssdfs_sb_log_layout layout;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !last_sb_log || !payload || !log_pages);

	SSDFS_DBG("sb %p, last_sb_log->leb_id %llu, last_sb_log->peb_id %llu, "
		  "last_sb_log->page_offset %u, last_sb_log->pages_count %u\n",
		  sb, last_sb_log->leb_id, last_sb_log->peb_id,
		  last_sb_log->page_offset, last_sb_log->pages_count);
#endif /* CONFIG_SSDFS_DEBUG */

	*log_pages = 0;

	ssdfs_define_sb_log_payload_layout(payload, &layout);

	if (fsi->sb_snapi.req != NULL) {
		struct ssdfs_segment_request *req = fsi->sb_snapi.req;

		switch (atomic_read(&req->result.state)) {
		case SSDFS_REQ_CREATED:
		case SSDFS_REQ_STARTED:
			ssdfs_cancel_sb_snapshot_log(fsi);
			break;

		case SSDFS_REQ_FINISHED:
			ssdfs_request_free(fsi->sb_snapi.req, NULL);
			fsi->sb_snapi.req = NULL;
			break;

		case SSDFS_REQ_FAILED:
			SSDFS_ERR("erase and re-write request failed\n");
			ssdfs_request_free(fsi->sb_snapi.req, NULL);
			fsi->sb_snapi.req = NULL;
			ssdfs_cancel_sb_snapshot_log(fsi);
			break;

		default:
			SSDFS_ERR("invalid result's state %#x\n",
				  atomic_read(&req->result.state));
			ssdfs_request_free(fsi->sb_snapi.req, NULL);
			fsi->sb_snapi.req = NULL;
			ssdfs_cancel_sb_snapshot_log(fsi);
			break;
		}
	}

	err = __ssdfs_commit_sb_log(sb, timestamp, cno,
				    last_sb_log, payload, &layout);
	if (unlikely(err)) {
		SSDFS_ERR("fail to commit sb log: err %d\n", err);
		return err;
	}

	*log_pages = layout.log_pages;

	return 0;
}

static
int ssdfs_commit_super(struct super_block *sb, u16 fs_state,
			struct ssdfs_peb_extent *last_sb_log,
			struct ssdfs_sb_log_payload *payload)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	__le64 cur_segs[SSDFS_CUR_SEGS_COUNT];
	size_t size = sizeof(__le64) * SSDFS_CUR_SEGS_COUNT;
	u64 timestamp = ssdfs_current_timestamp();
	u64 cno = ssdfs_current_cno(sb);
	u32 log_pages[SSDFS_SB_SEG_COPY_MAX];
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!sb || !last_sb_log || !payload);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("sb %p, fs_state %u", sb, fs_state);
#else
	SSDFS_DBG("sb %p, fs_state %u", sb, fs_state);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	BUG_ON(fs_state > SSDFS_LAST_KNOWN_FS_STATE);

	if (le16_to_cpu(fsi->vs->state) == SSDFS_ERROR_FS &&
	    !ssdfs_test_opt(fsi->mount_opts, IGNORE_FS_STATE)) {
		SSDFS_DBG("refuse commit superblock: fs erroneous state\n");
		return 0;
	}

	err = ssdfs_check_sb_log_place(sb, payload, last_sb_log);
	if (unlikely(err)) {
		SSDFS_ERR("fail to check place of sb log: err %d\n", err);
		return err;
	}

	mutex_lock(&fsi->tunefs_request.lock);

	if (fs_state == SSDFS_VALID_FS &&
	    atomic_read(&fsi->global_fs_state) ==
				SSDFS_UNMOUNT_COMMIT_SUPERBLOCK) {
		/*
		 * The last superblock commit of unmount operation.
		 * Segment bitmap and mapping table have been flushed
		 * already. It is safe to apply the tunefs request.
		 * New configuration will be used after next mount.
		 */
		ssdfs_tunefs_apply_new_config_request(fsi);
	}

	err = ssdfs_prepare_volume_header_for_commit(fsi, fsi->vh);
	if (unlikely(err)) {
		SSDFS_CRIT("volume header is inconsistent: err %d\n", err);
		goto finish_commit_super;
	}

	err = ssdfs_prepare_current_segment_ids(fsi, cur_segs, size);
	if (unlikely(err)) {
		SSDFS_CRIT("fail to prepare current segments IDs: err %d\n",
			   err);
		goto finish_commit_super;
	}

	err = ssdfs_prepare_volume_state_info_for_commit(fsi, fs_state,
							 cur_segs, size,
							 timestamp,
							 cno,
							 fsi->vs);
	if (unlikely(err)) {
		SSDFS_CRIT("volume state info is inconsistent: err %d\n", err);
		goto finish_commit_super;
	}

	for (i = 0; i < SSDFS_SB_SEG_COPY_MAX; i++) {
		last_sb_log->leb_id = fsi->sb_lebs[SSDFS_CUR_SB_SEG][i];
		last_sb_log->peb_id = fsi->sb_pebs[SSDFS_CUR_SB_SEG][i];
		err = ssdfs_commit_sb_log(sb, timestamp, cno,
					  last_sb_log, payload,
					  &log_pages[i]);
		if (err) {
			SSDFS_ERR("fail to commit superblock log: "
				  "leb_id %llu, peb_id %llu, "
				  "page_offset %u, pages_count %u, "
				  "err %d\n",
				  last_sb_log->leb_id,
				  last_sb_log->peb_id,
				  last_sb_log->page_offset,
				  last_sb_log->pages_count,
				  err);
			goto finish_commit_super;
		}
	}

	for (i = 1; i < SSDFS_SB_SEG_COPY_MAX; i++) {
		if (log_pages[i] != log_pages[SSDFS_MAIN_SB_SEG]) {
			err = -ERANGE;
			SSDFS_ERR("sb segment copies have different logs: "
				  "copy %d, log_pages %u, main log_pages %u\n",
				  i, log_pages[i],
				  log_pages[SSDFS_MAIN_SB_SEG]);
			goto finish_commit_super;
		}
	}

	last_sb_log->leb_id = fsi->sb_lebs[SSDFS_CUR_SB_SEG][SSDFS_MAIN_SB_SEG];
	last_sb_log->peb_id = fsi->sb_pebs[SSDFS_CUR_SB_SEG][SSDFS_MAIN_SB_SEG];
	/* the next log is placed right after the real log */
	last_sb_log->pages_count = log_pages[SSDFS_MAIN_SB_SEG];

	ssdfs_memcpy(&fsi->sbi.last_log,
		     0, sizeof(struct ssdfs_peb_extent),
		     last_sb_log,
		     0, sizeof(struct ssdfs_peb_extent),
		     sizeof(struct ssdfs_peb_extent));

finish_commit_super:
	mutex_unlock(&fsi->tunefs_request.lock);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished: err %d\n", err);
#else
	SSDFS_DBG("finished: err %d\n", err);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

static void ssdfs_memory_folio_locks_checker_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_locked_folios, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static void ssdfs_check_memory_folio_locks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_locked_folios) != 0) {
		SSDFS_WARN("Lock keeps %lld memory folios\n",
			   atomic64_read(&ssdfs_locked_folios));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static void ssdfs_memory_leaks_checker_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_allocated_folios, 0);
	atomic64_set(&ssdfs_memory_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

#ifdef CONFIG_SSDFS_POSIX_ACL
	ssdfs_acl_memory_leaks_init();
#endif /* CONFIG_SSDFS_POSIX_ACL */

	ssdfs_block_bmap_memory_leaks_init();
	ssdfs_btree_memory_leaks_init();
	ssdfs_btree_hierarchy_memory_leaks_init();
	ssdfs_btree_node_memory_leaks_init();
	ssdfs_btree_search_memory_leaks_init();

#ifdef CONFIG_SSDFS_ZLIB
	ssdfs_zlib_memory_leaks_init();
#endif /* CONFIG_SSDFS_ZLIB */

#ifdef CONFIG_SSDFS_LZO
	ssdfs_lzo_memory_leaks_init();
#endif /* CONFIG_SSDFS_LZO */

#ifdef CONFIG_SSDFS_LZ4
	ssdfs_lz4_memory_leaks_init();
#endif /* CONFIG_SSDFS_LZ4 */

#ifdef CONFIG_SSDFS_ZSTD
	ssdfs_zstd_memory_leaks_init();
#endif /* CONFIG_SSDFS_ZSTD */

	ssdfs_compr_memory_leaks_init();
	ssdfs_cur_seg_memory_leaks_init();
	ssdfs_dentries_memory_leaks_init();

#ifdef CONFIG_SSDFS_MTD_DEVICE
	ssdfs_dev_mtd_memory_leaks_init();
#elif defined(CONFIG_SSDFS_BLOCK_DEVICE)
	ssdfs_dev_bdev_memory_leaks_init();
	ssdfs_dev_zns_memory_leaks_init();
#else
	BUILD_BUG();
#endif

	ssdfs_dir_memory_leaks_init();

#ifdef CONFIG_SSDFS_DIFF_ON_WRITE_USER_DATA
	ssdfs_diff_memory_leaks_init();
#endif /* CONFIG_SSDFS_DIFF_ON_WRITE_USER_DATA */

	ssdfs_dynamic_array_memory_leaks_init();
	ssdfs_ext_queue_memory_leaks_init();
	ssdfs_ext_tree_memory_leaks_init();

#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
	ssdfs_fingerprint_array_memory_leaks_init();
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */

	ssdfs_file_memory_leaks_init();
	ssdfs_fs_error_memory_leaks_init();

	ssdfs_global_fsck_memory_leaks_init();

#ifdef CONFIG_SSDFS_ONLINE_FSCK
	ssdfs_fsck_memory_leaks_init();
#endif /* CONFIG_SSDFS_ONLINE_FSCK */

	ssdfs_inode_memory_leaks_init();
	ssdfs_ino_tree_memory_leaks_init();
	ssdfs_invext_tree_memory_leaks_init();
	ssdfs_blk2off_memory_leaks_init();
	ssdfs_farray_memory_leaks_init();
	ssdfs_folio_vector_memory_leaks_init();
	ssdfs_flush_memory_leaks_init();
	ssdfs_gc_memory_leaks_init();
	ssdfs_map_queue_memory_leaks_init();
	ssdfs_map_tbl_memory_leaks_init();
	ssdfs_map_cache_memory_leaks_init();
	ssdfs_map_thread_memory_leaks_init();
	ssdfs_migration_memory_leaks_init();
	ssdfs_peb_memory_leaks_init();
	ssdfs_peb_container_memory_leaks_init();
	ssdfs_read_memory_leaks_init();
	ssdfs_recovery_memory_leaks_init();
	ssdfs_req_queue_memory_leaks_init();
	ssdfs_seg_obj_memory_leaks_init();
	ssdfs_seg_bmap_memory_leaks_init();
	ssdfs_seg_blk_memory_leaks_init();
	ssdfs_seg_tree_memory_leaks_init();
	ssdfs_seq_arr_memory_leaks_init();
	ssdfs_dict_memory_leaks_init();
	ssdfs_shextree_memory_leaks_init();
	ssdfs_super_memory_leaks_init();
	ssdfs_xattr_memory_leaks_init();
	ssdfs_snap_reqs_queue_memory_leaks_init();
	ssdfs_snap_rules_list_memory_leaks_init();
	ssdfs_snap_tree_memory_leaks_init();
}

static void ssdfs_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_POSIX_ACL
	ssdfs_acl_check_memory_leaks();
#endif /* CONFIG_SSDFS_POSIX_ACL */

	ssdfs_block_bmap_check_memory_leaks();
	ssdfs_btree_check_memory_leaks();
	ssdfs_btree_hierarchy_check_memory_leaks();
	ssdfs_btree_node_check_memory_leaks();
	ssdfs_btree_search_check_memory_leaks();

#ifdef CONFIG_SSDFS_ZLIB
	ssdfs_zlib_check_memory_leaks();
#endif /* CONFIG_SSDFS_ZLIB */

#ifdef CONFIG_SSDFS_LZO
	ssdfs_lzo_check_memory_leaks();
#endif /* CONFIG_SSDFS_LZO */

#ifdef CONFIG_SSDFS_LZ4
	ssdfs_lz4_check_memory_leaks();
#endif /* CONFIG_SSDFS_LZ4 */

#ifdef CONFIG_SSDFS_ZSTD
	ssdfs_zstd_check_memory_leaks();
#endif /* CONFIG_SSDFS_ZSTD */

	ssdfs_compr_check_memory_leaks();
	ssdfs_cur_seg_check_memory_leaks();
	ssdfs_dentries_check_memory_leaks();

#ifdef CONFIG_SSDFS_MTD_DEVICE
	ssdfs_dev_mtd_check_memory_leaks();
#elif defined(CONFIG_SSDFS_BLOCK_DEVICE)
	ssdfs_dev_bdev_check_memory_leaks();
	ssdfs_dev_zns_check_memory_leaks();
#else
	BUILD_BUG();
#endif

	ssdfs_dir_check_memory_leaks();

#ifdef CONFIG_SSDFS_DIFF_ON_WRITE_USER_DATA
	ssdfs_diff_check_memory_leaks();
#endif /* CONFIG_SSDFS_DIFF_ON_WRITE_USER_DATA */

	ssdfs_dynamic_array_check_memory_leaks();
	ssdfs_ext_queue_check_memory_leaks();
	ssdfs_ext_tree_check_memory_leaks();

#ifdef CONFIG_SSDFS_PEB_DEDUPLICATION
	ssdfs_fingerprint_array_check_memory_leaks();
#endif /* CONFIG_SSDFS_PEB_DEDUPLICATION */

	ssdfs_file_check_memory_leaks();
	ssdfs_fs_error_check_memory_leaks();

	ssdfs_global_fsck_check_memory_leaks();

#ifdef CONFIG_SSDFS_ONLINE_FSCK
	ssdfs_fsck_check_memory_leaks();
#endif /* CONFIG_SSDFS_ONLINE_FSCK */

	ssdfs_inode_check_memory_leaks();
	ssdfs_ino_tree_check_memory_leaks();
	ssdfs_invext_tree_check_memory_leaks();
	ssdfs_blk2off_check_memory_leaks();
	ssdfs_farray_check_memory_leaks();
	ssdfs_folio_vector_check_memory_leaks();
	ssdfs_flush_check_memory_leaks();
	ssdfs_gc_check_memory_leaks();
	ssdfs_map_queue_check_memory_leaks();
	ssdfs_map_tbl_check_memory_leaks();
	ssdfs_map_cache_check_memory_leaks();
	ssdfs_map_thread_check_memory_leaks();
	ssdfs_migration_check_memory_leaks();
	ssdfs_peb_check_memory_leaks();
	ssdfs_peb_container_check_memory_leaks();
	ssdfs_read_check_memory_leaks();
	ssdfs_recovery_check_memory_leaks();
	ssdfs_req_queue_check_memory_leaks();
	ssdfs_seg_obj_check_memory_leaks();
	ssdfs_seg_bmap_check_memory_leaks();
	ssdfs_seg_blk_check_memory_leaks();
	ssdfs_seg_tree_check_memory_leaks();
	ssdfs_seq_arr_check_memory_leaks();
	ssdfs_dict_check_memory_leaks();
	ssdfs_shextree_check_memory_leaks();
	ssdfs_super_check_memory_leaks();
	ssdfs_xattr_check_memory_leaks();
	ssdfs_snap_reqs_queue_check_memory_leaks();
	ssdfs_snap_rules_list_check_memory_leaks();
	ssdfs_snap_tree_check_memory_leaks();

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
#ifdef CONFIG_SSDFS_SHOW_CONSUMED_MEMORY
	if (atomic64_read(&ssdfs_allocated_folios) != 0) {
		SSDFS_ERR("Memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_allocated_folios));
	}

	if (atomic64_read(&ssdfs_memory_leaks) != 0) {
		SSDFS_ERR("Memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_memory_leaks));
	}
#else
	if (atomic64_read(&ssdfs_allocated_folios) != 0) {
		SSDFS_WARN("Memory leaks include %lld folios\n",
			   atomic64_read(&ssdfs_allocated_folios));
	}

	if (atomic64_read(&ssdfs_memory_leaks) != 0) {
		SSDFS_WARN("Memory allocator suffers from %lld leaks\n",
			   atomic64_read(&ssdfs_memory_leaks));
	}
#endif /* CONFIG_SSDFS_SHOW_CONSUMED_MEMORY */
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

/*
 * Limit in-flight user data flush requests to keep peak memory
 * consumption bounded.  Each request may hold up to
 * SSDFS_EXTENT_LEN_MAX folios of fsi->pagesize bytes; we cap the
 * total at 1/8 of available RAM, with a floor of 16 so that
 * small-RAM systems do not stall completely.
 */
static inline
u64 ssdfs_calculate_max_user_data_flush_reqs(struct ssdfs_fs_info *fsi)
{
	u64 ram_pages = totalram_pages();
	u32 mem_pages_per_block = fsi->pagesize >> PAGE_SHIFT;
	u64 max_reqs;

	mem_pages_per_block = max(mem_pages_per_block, 1u);
	max_reqs = div64_u64(ram_pages,
			(u64)8 * SSDFS_EXTENT_LEN_MAX * mem_pages_per_block);

	if (max_reqs < 16)
		max_reqs = 16;

	return max_reqs;
}

/*
 * ssdfs_discard_dirty_metadata_of_failed_mount() - allow to discard metadata
 * @fsi: pointer on shared file system object
 *
 * The failed mount can leave dirty metadata in memory (for example,
 * the mapping table's fragments are modified during the first mount
 * of the volume). Such metadata is never flushed because the volume
 * is destroyed. The on-disk state is consistent because the superblock
 * has not been committed by the failed mount (the mount fails before
 * the initial commit of superblock). Otherwise, the folios of dirty
 * metadata are leaked during destruction.
 */
static inline
void ssdfs_discard_dirty_metadata_of_failed_mount(struct ssdfs_fs_info *fsi)
{
	set_bit(SSDFS_FLAGS_DISCARD_DIRTY_METADATA_BIT, &fsi->global_fs_flags);
	fsi->sb->s_flags |= SB_RDONLY;
}

static int ssdfs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct ssdfs_fs_info *fs_info;
	struct ssdfs_mount_context *ctx = fc->fs_private;
	struct ssdfs_peb_extent last_sb_log = {0};
	struct ssdfs_sb_log_payload payload;
	struct inode *root_i;
	int silent = fc->sb_flags & SB_SILENT;
	u64 fs_feature_compat;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("sb %p, silent %#x\n", sb, silent);
#else
	SSDFS_DBG("sb %p, silent %#x\n", sb, silent);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("segment header size %zu, "
		  "partial log header size %zu, "
		  "footer size %zu\n",
		  sizeof(struct ssdfs_segment_header),
		  sizeof(struct ssdfs_partial_log_header),
		  sizeof(struct ssdfs_log_footer));
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_memory_folio_locks_checker_init();
	ssdfs_memory_leaks_checker_init();

	sb->s_fs_info = NULL;

	fs_info = kzalloc(sizeof(*fs_info), GFP_KERNEL);
	if (!fs_info)
		return -ENOMEM;

	fs_info->sb = sb;
	sb->s_fs_info = fs_info;

	err = ssdfs_create_peb_workqueues(fs_info);
	if (unlikely(err))
		return err;

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&fs_info->ssdfs_writeback_folios, 0);
	atomic64_set(&fs_info->ssdfs_pagecache_folio_refs, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

	fs_info->fs_ctime = U64_MAX;

#ifdef CONFIG_SSDFS_DEBUG
	spin_lock_init(&fs_info->requests_lock);
	INIT_LIST_HEAD(&fs_info->user_data_requests_list);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_snapshot_reqs_queue_init(&fs_info->snapshots.reqs_queue);
	ssdfs_snapshot_rules_list_init(&fs_info->snapshots.rules_list);

	/* set initial block size value for valid log search */
	fs_info->log_pagesize = ilog2(SSDFS_4KB);
	fs_info->pagesize = SSDFS_4KB;

#ifdef CONFIG_SSDFS_TESTING
	fs_info->do_fork_invalidation = true;
#endif /* CONFIG_SSDFS_TESTING */

	fs_info->device.zns.max_open_zones = 0;
	fs_info->device.type = SSDFS_UNKNOWN_DEVICE_TYPE;
	fs_info->device.zns.zone_size = U64_MAX;
	fs_info->device.zns.zone_capacity = U64_MAX;
	atomic_set(&fs_info->device.zns.open_zones, 0);

#ifdef CONFIG_SSDFS_ONLINE_FSCK
	atomic_set(&fs_info->fsck_priority, 0);
#endif /* CONFIG_SSDFS_ONLINE_FSCK */

	mutex_init(&fs_info->tunefs_request.lock);
	mutex_init(&fs_info->discard_check_lock);
	fs_info->tunefs_request.state = SSDFS_IGNORE_OPTION;
	memset(&fs_info->tunefs_request.new_config, 0,
		sizeof(struct ssdfs_tunefs_config_request));

#ifdef CONFIG_SSDFS_MTD_DEVICE
	fs_info->device.type = SSDFS_MTD_DEVICE;
	fs_info->mtd = sb->s_mtd;
	fs_info->devops = &ssdfs_mtd_devops;
#elif defined(CONFIG_SSDFS_BLOCK_DEVICE)
	fs_info->device.type = SSDFS_REGULAR_DEVICE;

	if (bdev_is_zoned(sb->s_bdev)) {
		fs_info->devops = &ssdfs_zns_devops;
		fs_info->device.type = SSDFS_ZNS_DEVICE;
		fs_info->device.zns.max_open_zones =
				bdev_max_open_zones(sb->s_bdev);

		fs_info->device.zns.zone_size =
			ssdfs_zns_zone_size(sb, SSDFS_RESERVED_VBR_SIZE);
		if (fs_info->device.zns.zone_size >= U64_MAX) {
			SSDFS_ERR("fail to get zone size\n");
			return -ERANGE;
		}

		fs_info->device.zns.zone_capacity =
				ssdfs_zns_zone_capacity(sb,
						SSDFS_RESERVED_VBR_SIZE);
		if (fs_info->device.zns.zone_capacity >= U64_MAX) {
			SSDFS_ERR("fail to get zone capacity\n");
			return -ERANGE;
		} else if (fs_info->device.zns.zone_capacity >
					fs_info->device.zns.zone_size) {
			SSDFS_ERR("invalid zone capacity: "
				  "capacity %llu, size %llu\n",
				  fs_info->device.zns.zone_capacity,
				  fs_info->device.zns.zone_size);
			return -ERANGE;
		}
	} else {
		fs_info->devops = &ssdfs_bdev_devops;
		ssdfs_bdev_detect_fdp(fs_info);
	}

	atomic_set(&fs_info->pending_bios, 0);
#else
	BUILD_BUG();
#endif

	atomic64_set(&fs_info->flush_reqs, 0);
	init_waitqueue_head(&fs_info->pending_wq);
	init_waitqueue_head(&fs_info->finish_user_data_read_wq);
	init_waitqueue_head(&fs_info->finish_user_data_flush_wq);
	init_waitqueue_head(&fs_info->finish_commit_log_flush_wq);
	ssdfs_syncfs_segs_list_init(&fs_info->syncfs_segs);
	ssdfs_sync_requests_counter_init(&fs_info->syncfs_reqs);
	atomic_set(&fs_info->maptbl_users, 0);
	init_waitqueue_head(&fs_info->maptbl_users_wq);
	atomic_set(&fs_info->segbmap_users, 0);
	init_waitqueue_head(&fs_info->segbmap_users_wq);
	ssdfs_btree_nodes_list_init(&fs_info->btree_nodes);
	atomic_set(&fs_info->global_fs_state, SSDFS_UNKNOWN_GLOBAL_FS_STATE);
	spin_lock_init(&fs_info->volume_state_lock);
	init_completion(&fs_info->mount_end);

	ssdfs_seg_objects_queue_init(&fs_info->pre_destroyed_segs_rq);

	init_waitqueue_head(&fs_info->global_fsck.wait_queue);
	ssdfs_requests_queue_init(&fs_info->global_fsck.rq);

	for (i = 0; i < SSDFS_GC_THREAD_TYPE_MAX; i++) {
		init_waitqueue_head(&fs_info->gc_wait_queue[i]);
		atomic_set(&fs_info->gc_should_act[i], 1);
	}

	fs_info->mount_opts = ctx->s_mount_opts;

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("gather superblock info started...\n");
#else
	SSDFS_DBG("gather superblock info started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	err = ssdfs_gather_superblock_info(fs_info, silent);
	if (err) {
		complete_all(&fs_info->mount_end);
		goto out_free;
	}

	spin_lock(&fs_info->volume_state_lock);
	fs_feature_compat = fs_info->fs_feature_compat;
	spin_unlock(&fs_info->volume_state_lock);

	fs_info->max_user_data_flush_reqs =
			ssdfs_calculate_max_user_data_flush_reqs(fs_info);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create device group started...\n");
#else
	SSDFS_DBG("create device group started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	err = ssdfs_sysfs_create_device_group(sb);
	if (err) {
		complete_all(&fs_info->mount_end);
		goto release_maptbl_cache;
	}

	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_magic = SSDFS_SUPER_MAGIC;
	sb->s_op = &ssdfs_super_operations;
	sb->s_export_op = &ssdfs_export_ops;
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	sb->s_cop = &ssdfs_cryptops;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */
#ifdef CONFIG_SSDFS_QUOTA
	sb->s_qcop = &ssdfs_qctl_operations;
	sb->dq_op = &ssdfs_dquot_operations;
	sb->s_quota_types = QTYPE_MASK_USR | QTYPE_MASK_GRP | QTYPE_MASK_PRJ;
#endif /* CONFIG_SSDFS_QUOTA */

	sb->s_xattr = ssdfs_xattr_handlers;
	set_posix_acl_flag(sb);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create snapshots subsystem started...\n");
#else
	SSDFS_DBG("create snapshots subsystem started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	err = ssdfs_snapshot_subsystem_init(fs_info);
	if (err == -EINTR) {
		/*
		 * Ignore this error.
		 */
		err = 0;
		complete_all(&fs_info->mount_end);
		goto destroy_sysfs_device_group;
	} else if (err) {
		complete_all(&fs_info->mount_end);
		goto destroy_sysfs_device_group;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create segment tree started...\n");
#else
	SSDFS_DBG("create segment tree started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	down_write(&fs_info->volume_sem);
	err = ssdfs_segment_tree_create(fs_info);
	up_write(&fs_info->volume_sem);
	if (err) {
		complete_all(&fs_info->mount_end);
		goto destroy_snapshot_subsystem;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create mapping table started...\n");
#else
	SSDFS_DBG("create mapping table started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (fs_feature_compat & SSDFS_HAS_MAPTBL_COMPAT_FLAG) {
		down_write(&fs_info->volume_sem);
		err = ssdfs_maptbl_create(fs_info);
		up_write(&fs_info->volume_sem);

		if (err == -EINTR) {
			/*
			 * Ignore this error.
			 */
			err = 0;
			complete_all(&fs_info->mount_end);
			goto destroy_segments_tree;
		} else if (err) {
			complete_all(&fs_info->mount_end);
			goto destroy_segments_tree;
		}
	} else {
		err = -EIO;
		SSDFS_WARN("volume hasn't mapping table\n");
		complete_all(&fs_info->mount_end);
		goto destroy_segments_tree;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create segment bitmap started...\n");
#else
	SSDFS_DBG("create segment bitmap started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (fs_feature_compat & SSDFS_HAS_SEGBMAP_COMPAT_FLAG) {
		down_write(&fs_info->volume_sem);
		err = ssdfs_segbmap_create(fs_info);
		up_write(&fs_info->volume_sem);

		if (err == -EINTR) {
			/*
			 * Ignore this error.
			 */
			err = 0;
			complete_all(&fs_info->mount_end);
			goto destroy_maptbl;
		} else if (err) {
			complete_all(&fs_info->mount_end);
			goto destroy_maptbl;
		}
	} else {
		err = -EIO;
		SSDFS_WARN("volume hasn't segment bitmap\n");
		complete_all(&fs_info->mount_end);
		goto destroy_maptbl;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create shared extents tree started...\n");
#else
	SSDFS_DBG("create shared extents tree started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (fs_info->fs_feature_compat & SSDFS_HAS_SHARED_EXTENTS_COMPAT_FLAG) {
		down_write(&fs_info->volume_sem);
		err = ssdfs_shextree_create(fs_info);
		up_write(&fs_info->volume_sem);
		if (err) {
			complete_all(&fs_info->mount_end);
			goto destroy_segbmap;
		}
	} else {
		err = -EIO;
		SSDFS_WARN("volume hasn't shared extents tree\n");
		complete_all(&fs_info->mount_end);
		goto destroy_segbmap;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create invalidated extents btree started...\n");
#else
	SSDFS_DBG("create invalidated extents btree started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (fs_feature_compat & SSDFS_HAS_INVALID_EXTENTS_TREE_COMPAT_FLAG) {
		down_write(&fs_info->volume_sem);
		err = ssdfs_invextree_create(fs_info);
		up_write(&fs_info->volume_sem);
		if (err) {
			complete_all(&fs_info->mount_end);
			goto destroy_shextree;
		}
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create current segment array started...\n");
#else
	SSDFS_DBG("create current segment array started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	down_write(&fs_info->volume_sem);
	err = ssdfs_current_segment_array_create(fs_info);
	up_write(&fs_info->volume_sem);
	if (err) {
		complete_all(&fs_info->mount_end);
		goto destroy_invext_btree;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create shared dictionary started...\n");
#else
	SSDFS_DBG("create shared dictionary started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (fs_feature_compat & SSDFS_HAS_SHARED_DICT_COMPAT_FLAG) {
		down_write(&fs_info->volume_sem);

		err = ssdfs_shared_dict_btree_create(fs_info);
		if (err) {
			up_write(&fs_info->volume_sem);
			complete_all(&fs_info->mount_end);
			goto destroy_current_segment_array;
		}

		err = ssdfs_shared_dict_btree_init(fs_info);
		if (err) {
			up_write(&fs_info->volume_sem);
			complete_all(&fs_info->mount_end);
			goto destroy_shdictree;
		}

		up_write(&fs_info->volume_sem);
	} else {
		err = -EIO;
		SSDFS_WARN("volume hasn't shared dictionary\n");
		complete_all(&fs_info->mount_end);
		goto destroy_current_segment_array;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("create inodes btree started...\n");
#else
	SSDFS_DBG("create inodes btree started...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (fs_feature_compat & SSDFS_HAS_INODES_TREE_COMPAT_FLAG) {
		down_write(&fs_info->volume_sem);
		err = ssdfs_inodes_btree_create(fs_info);
		up_write(&fs_info->volume_sem);
		if (err == -ENOSPC) {
			err = 0;
			fs_info->sb->s_flags |= SB_RDONLY;
			SSDFS_DBG("unable to create inodes btree\n");
		} else if (err) {
			complete_all(&fs_info->mount_end);
			goto destroy_shdictree;
		}
	} else {
		err = -EIO;
		SSDFS_WARN("volume hasn't inodes btree\n");
		complete_all(&fs_info->mount_end);
		goto destroy_shdictree;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("getting root inode...\n");
#else
	SSDFS_DBG("getting root inode...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	root_i = ssdfs_iget(sb, SSDFS_ROOT_INO);
	if (IS_ERR(root_i)) {
		SSDFS_DBG("getting root inode failed\n");
		err = PTR_ERR(root_i);
		complete_all(&fs_info->mount_end);
		goto destroy_inodes_btree;
	}

	if (!S_ISDIR(root_i->i_mode) || !root_i->i_blocks || !root_i->i_size) {
		err = -ERANGE;
		iput(root_i);
		SSDFS_ERR("corrupted root inode\n");
		complete_all(&fs_info->mount_end);
		goto destroy_inodes_btree;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("d_make_root()\n");
#else
	SSDFS_DBG("d_make_root()\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	sb->s_root = d_make_root(root_i);
	if (!sb->s_root) {
		err = -ENOMEM;
		complete_all(&fs_info->mount_end);
		goto put_root_inode;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("starting global FSCK thread...\n");
#else
	SSDFS_DBG("starting global FSCK thread...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	err = ssdfs_start_global_fsck_thread(fs_info);
	if (err == -EINTR) {
		/*
		 * Ignore this error.
		 */
		err = 0;
		complete_all(&fs_info->mount_end);
		goto put_root_inode;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to start global FSCK thread: "
			  "err %d\n", err);
		complete_all(&fs_info->mount_end);
		goto put_root_inode;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("starting GC threads...\n");
#else
	SSDFS_DBG("starting GC threads...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	for (i = 0; i < SSDFS_GC_THREAD_TYPE_MAX; i++) {
		err = ssdfs_start_gc_thread(fs_info, i);
		if (err == -EINTR) {
			/*
			 * Ignore this error.
			 */
			err = 0;
			for (i--; i >= 0; i--)
				ssdfs_stop_gc_thread(fs_info, i);
			complete_all(&fs_info->mount_end);
			goto stop_global_fsck_thread;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to start GC threads: "
				  "type %#x, err %d\n",
				  i, err);
			for (i--; i >= 0; i--)
				ssdfs_stop_gc_thread(fs_info, i);
			complete_all(&fs_info->mount_end);
			goto stop_global_fsck_thread;
		}
	}

	if (!(sb->s_flags & SB_RDONLY)) {
		err = ssdfs_sb_log_payload_create(&payload);
		if (unlikely(err)) {
			SSDFS_ERR("fail to create sb log payload: err %d\n",
				  err);
			goto finish_initial_sb_commit;
		}

		down_write(&fs_info->volume_sem);

		err = ssdfs_prepare_sb_log(sb, &last_sb_log);
		if (unlikely(err)) {
			SSDFS_ERR("fail to prepare sb log: err %d\n",
				  err);
		} else {
			err = ssdfs_snapshot_sb_log_payload(sb, &payload);
			if (unlikely(err)) {
				SSDFS_ERR("fail to snapshot sb log's payload: err %d\n",
					  err);
			}
		}

		if (!err) {
			err = ssdfs_commit_super(sb, SSDFS_MOUNTED_FS,
						 &last_sb_log,
						 &payload);
		} else {
			SSDFS_ERR("fail to prepare sb log payload: "
				  "err %d\n", err);
		}

		up_write(&fs_info->volume_sem);

		ssdfs_sb_log_payload_destroy(&payload);

finish_initial_sb_commit:
		if (err) {
			SSDFS_NOTICE("fail to commit superblock info: "
				     "remount filesystem in RO mode\n");
			sb->s_flags |= SB_RDONLY;
		}
	}

	atomic_set_release(&fs_info->global_fs_state,
			   SSDFS_REGULAR_FS_OPERATIONS);
	complete_all(&fs_info->mount_end);

	/* the snapshots tree thread waits the end of mount */
	if (fs_info->snapshots.tree)
		wake_up_all(&fs_info->snapshots.tree->wait_queue);

	if (sb->s_flags & SB_RDONLY) {
		SSDFS_INFO("%s (page %s, erase block %s, segment %s) has been mounted READ-ONLY on device %s\n",
			   SSDFS_VERSION,
			   GRANULARITY2STRING(fs_info->pagesize),
			   GRANULARITY2STRING(fs_info->erasesize),
			   GRANULARITY2STRING(fs_info->segsize),
			   fs_info->devops->device_name(sb));
	} else {
		SSDFS_INFO("%s (page %s, erase block %s, segment %s) has been mounted on device %s\n",
			   SSDFS_VERSION,
			   GRANULARITY2STRING(fs_info->pagesize),
			   GRANULARITY2STRING(fs_info->erasesize),
			   GRANULARITY2STRING(fs_info->segsize),
			   fs_info->devops->device_name(sb));
	}

	return 0;

stop_global_fsck_thread:
	ssdfs_discard_dirty_metadata_of_failed_mount(fs_info);
	ssdfs_stop_global_fsck_thread(fs_info);

put_root_inode:
	ssdfs_discard_dirty_metadata_of_failed_mount(fs_info);
	iput(root_i);

destroy_inodes_btree:
	ssdfs_discard_dirty_metadata_of_failed_mount(fs_info);
	ssdfs_inodes_btree_destroy(fs_info);

destroy_shdictree:
	ssdfs_discard_dirty_metadata_of_failed_mount(fs_info);
	ssdfs_shared_dict_stop_thread(fs_info->shdictree);
	ssdfs_shared_dict_btree_destroy(fs_info);

destroy_current_segment_array:
	ssdfs_discard_dirty_metadata_of_failed_mount(fs_info);
	ssdfs_destroy_all_curent_segments(fs_info);

destroy_invext_btree:
	ssdfs_discard_dirty_metadata_of_failed_mount(fs_info);
	ssdfs_invextree_destroy(fs_info);

destroy_shextree:
	ssdfs_discard_dirty_metadata_of_failed_mount(fs_info);
	for (i = SSDFS_INVALIDATION_QUEUE_NUMBER - 1; i >= 0; i--)
		ssdfs_shextree_stop_thread(fs_info->shextree, i);
	ssdfs_shextree_destroy(fs_info);

destroy_segbmap:
	ssdfs_discard_dirty_metadata_of_failed_mount(fs_info);
	ssdfs_segbmap_destroy(fs_info);

destroy_maptbl:
	ssdfs_discard_dirty_metadata_of_failed_mount(fs_info);
	ssdfs_maptbl_stop_thread(fs_info->maptbl);
	ssdfs_maptbl_destroy(fs_info);

destroy_segments_tree:
	ssdfs_segment_tree_destroy(fs_info);
	ssdfs_current_segment_array_destroy(fs_info);

destroy_snapshot_subsystem:
	ssdfs_stop_snapshots_btree_thread(fs_info);
	ssdfs_snapshot_subsystem_destroy(fs_info);

destroy_sysfs_device_group:
	ssdfs_sysfs_delete_device_group(fs_info);

release_maptbl_cache:
	ssdfs_maptbl_cache_destroy(&fs_info->maptbl_cache);

out_free:
	ssdfs_snapshot_rules_list_remove_all(&fs_info->snapshots.rules_list);
	ssdfs_destruct_sb_info(&fs_info->sbi);
	ssdfs_destruct_sb_info(&fs_info->sbi_backup);
	ssdfs_destruct_sb_snap_info(&fs_info->sb_snapi);

#ifdef CONFIG_SSDFS_BLOCK_DEVICE
	ssdfs_bdev_discard_check_release(fs_info);
#endif /* CONFIG_SSDFS_BLOCK_DEVICE */

	ssdfs_free_workspaces();

	rcu_barrier();

	ssdfs_check_memory_folio_locks();
	ssdfs_check_memory_leaks();
	return err;
}

static inline
bool unfinished_commit_log_requests_exist(struct ssdfs_fs_info *fsi)
{
	u64 commit_log_requests = 0;

	spin_lock(&fsi->volume_state_lock);
	commit_log_requests = fsi->commit_log_requests;
	spin_unlock(&fsi->volume_state_lock);

	return commit_log_requests > 0;
}

static inline
void wait_unfinished_commit_log_requests(struct ssdfs_fs_info *fsi)
{
	if (unfinished_commit_log_requests_exist(fsi)) {
		wait_queue_head_t *wq = &fsi->finish_commit_log_flush_wq;
		u64 old_commit_requests, new_commit_requests;
		int number_of_tries = 0;
		int err;

		while (number_of_tries < SSDFS_UNMOUNT_NUMBER_OF_TRIES) {
			spin_lock(&fsi->volume_state_lock);
			old_commit_requests = fsi->commit_log_requests;
			spin_unlock(&fsi->volume_state_lock);

			DEFINE_WAIT_FUNC(wait, woken_wake_function);
			add_wait_queue(wq, &wait);
			if (unfinished_commit_log_requests_exist(fsi)) {
				wait_woken(&wait, TASK_INTERRUPTIBLE, HZ);
			}
			remove_wait_queue(wq, &wait);

			if (!unfinished_commit_log_requests_exist(fsi))
				break;

			spin_lock(&fsi->volume_state_lock);
			new_commit_requests = fsi->commit_log_requests;
			spin_unlock(&fsi->volume_state_lock);

			if (old_commit_requests != new_commit_requests) {
				if (number_of_tries > 0)
					number_of_tries--;
			} else
				number_of_tries++;
		}

		if (unfinished_commit_log_requests_exist(fsi)) {
			spin_lock(&fsi->volume_state_lock);
			new_commit_requests = fsi->commit_log_requests;
			spin_unlock(&fsi->volume_state_lock);

			SSDFS_WARN("there are unfinished commit log requests: "
				   "commit_log_requests %llu, "
				   "number_of_tries %d, err %d\n",
				   new_commit_requests,
				   number_of_tries, err);
		}
	}
}

static void ssdfs_quiesce(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	struct ssdfs_peb_extent last_sb_log = {0};
	struct ssdfs_sb_log_payload payload;
	u64 fs_feature_compat;
	u16 fs_state;
	bool can_commit_super = true;
	int i;
	int res;
	int err;

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("sb %p\n", sb);
#else
	SSDFS_DBG("sb %p\n", sb);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	atomic_set(&fsi->global_fs_state, SSDFS_UNMOUNT_METADATA_GOING_FLUSHING);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("SSDFS_UNMOUNT_METADATA_GOING_FLUSHING\n");
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up_all(&fsi->pending_wq);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("STOP THREADS...\n");
#else
	SSDFS_DBG("STOP THREADS...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	for (i = 0; i < SSDFS_GC_THREAD_TYPE_MAX; i++) {
		err = ssdfs_stop_gc_thread(fsi, i);
		if (err) {
			SSDFS_ERR("fail to stop GC thread: "
				  "type %#x, err %d\n", i, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("GC threads have been stoped\n");
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_shared_dict_stop_thread(fsi->shdictree);
	if (err == -EIO) {
		ssdfs_fs_error(fsi->sb,
				__FILE__, __func__, __LINE__,
				"thread I/O issue\n");
	} else if (unlikely(err)) {
		SSDFS_WARN("thread stopping issue: err %d\n",
			   err);
#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("shared dictionary thread has been stoped\n");
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = SSDFS_INVALIDATION_QUEUE_NUMBER - 1; i >= 0; i--) {
		err = ssdfs_shextree_stop_thread(fsi->shextree, i);
		if (err == -EIO) {
			ssdfs_fs_error(fsi->sb,
					__FILE__, __func__, __LINE__,
					"thread I/O issue\n");
		} else if (unlikely(err)) {
			SSDFS_WARN("thread stopping issue: ID %d, err %d\n",
				   i, err);
#ifdef CONFIG_SSDFS_DEBUG
			BUG();
#endif /* CONFIG_SSDFS_DEBUG */
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("shared extents threads have been stoped\n");
#endif /* CONFIG_SSDFS_DEBUG */

	if (!(sb->s_flags & SB_RDONLY)) {
#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("Execute create snapshots...\n");
#else
		SSDFS_DBG("Execute create snapshots...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		/*
		 * Process the snapshot requests and rules (for example,
		 * a periodic snapshot rule triggered by the final syncfs)
		 * before stopping the snapshots btree thread. The created
		 * snapshot requests are queued to the snapshots btree
		 * thread. The thread processes all queued requests
		 * before finishing its work.
		 */
		err = ssdfs_execute_create_snapshots(fsi);
		if (err) {
			SSDFS_ERR("fail to process the snapshots creation\n");
		}
	}

	err = ssdfs_stop_snapshots_btree_thread(fsi);
	if (err == -EIO) {
		ssdfs_fs_error(fsi->sb,
				__FILE__, __func__, __LINE__,
				"thread I/O issue\n");
	} else if (unlikely(err)) {
		SSDFS_WARN("thread stopping issue: err %d\n",
			   err);
#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("snaphots btree thread has been stoped\n");
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_maptbl_stop_thread(fsi->maptbl);
	if (unlikely(err)) {
		SSDFS_WARN("maptbl thread stopping issue: err %d\n",
			   err);
#ifdef CONFIG_SSDFS_DEBUG
		BUG();
#endif /* CONFIG_SSDFS_DEBUG */
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("mapping table thread has been stoped\n");
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&fsi->volume_state_lock);
	fs_feature_compat = fsi->fs_feature_compat;
	fs_state = fsi->fs_state;
	spin_unlock(&fsi->volume_state_lock);

	err = ssdfs_sb_log_payload_create(&payload);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create sb log payload: err %d\n", err);
		can_commit_super = false;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("Wait unfinished user data requests...\n");
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up_all(&fsi->pending_wq);
	wait_unfinished_read_data_requests(fsi);
	wait_unfinished_user_data_requests(fsi);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("Wait unfinished commit log requests...\n");
#endif /* CONFIG_SSDFS_DEBUG */

	wake_up_all(&fsi->pending_wq);
	wait_unfinished_commit_log_requests(fsi);

	if (!(sb->s_flags & SB_RDONLY)) {
		atomic_set(&fsi->global_fs_state,
				SSDFS_UNMOUNT_METADATA_UNDER_FLUSH);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("SSDFS_UNMOUNT_METADATA_UNDER_FLUSH\n");
#endif /* CONFIG_SSDFS_DEBUG */

		down_write(&fsi->volume_sem);

		err = ssdfs_prepare_sb_log(sb, &last_sb_log);
		if (unlikely(err)) {
			can_commit_super = false;
			SSDFS_ERR("fail to prepare sb log: err %d\n",
				  err);
		}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("Flush invalidated extents b-tree...\n");
#else
		SSDFS_DBG("Flush invalidated extents b-tree...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		if (fsi->fs_feature_compat &
				SSDFS_HAS_INVALID_EXTENTS_TREE_COMPAT_FLAG) {
			err = ssdfs_invextree_flush(fsi);
			if (err) {
				SSDFS_ERR("fail to flush invalidated extents btree: "
					  "err %d\n", err);
			}
		}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("Flush shared extents b-tree...\n");
#else
		SSDFS_DBG("Flush shared extents b-tree...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		if (fsi->fs_feature_compat &
				SSDFS_HAS_SHARED_EXTENTS_COMPAT_FLAG) {
			err = ssdfs_shextree_flush(fsi);
			if (err) {
				SSDFS_ERR("fail to flush shared extents btree: "
					  "err %d\n", err);
			}
		}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("Flush inodes b-tree...\n");
#else
		SSDFS_DBG("Flush inodes b-tree...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		if (fs_feature_compat & SSDFS_HAS_INODES_TREE_COMPAT_FLAG) {
			err = ssdfs_inodes_btree_flush(fsi->inodes_tree);
			if (err) {
				SSDFS_ERR("fail to flush inodes btree: "
					  "err %d\n", err);
			}
		}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("Flush shared dictionary b-tree...\n");
#else
		SSDFS_DBG("Flush shared dictionary b-tree...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		if (fs_feature_compat & SSDFS_HAS_SHARED_DICT_COMPAT_FLAG) {
			err = ssdfs_shared_dict_btree_flush(fsi->shdictree);
			if (err) {
				SSDFS_ERR("fail to flush shared dictionary: "
					  "err %d\n", err);
			}
		}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("Flush snapshots b-tree...\n");
#else
		SSDFS_DBG("Flush snapshots b-tree...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		if (fsi->fs_feature_compat &
				SSDFS_HAS_SNAPSHOTS_TREE_COMPAT_FLAG) {
			err = ssdfs_snapshots_btree_flush(fsi);
			if (err) {
				SSDFS_ERR("fail to flush snapshots btree: "
					  "err %d\n", err);
			}
		}

		if (atomic_read(&fsi->segbmap_users) > 0) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("Wait absence of segment bitmap's users...\n");
#endif /* CONFIG_SSDFS_DEBUG */

			res = wait_event_killable_timeout(fsi->segbmap_users_wq,
					atomic_read(&fsi->segbmap_users) <= 0,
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

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("Flush segment bitmap...\n");
#else
		SSDFS_DBG("Flush segment bitmap...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		if (fs_feature_compat & SSDFS_HAS_SEGBMAP_COMPAT_FLAG) {
			err = ssdfs_segbmap_flush(fsi->segbmap);
			if (err) {
				SSDFS_ERR("fail to flush segbmap: "
					  "err %d\n", err);
			}
		}

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("Wait unfinished commit log requests...\n");
#endif /* CONFIG_SSDFS_DEBUG */

		wake_up_all(&fsi->pending_wq);
		wait_unfinished_commit_log_requests(fsi);

		if (atomic_read(&fsi->maptbl_users) > 0) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("Wait absence of mapping table users...\n");
#endif /* CONFIG_SSDFS_DEBUG */

			res = wait_event_killable_timeout(fsi->maptbl_users_wq,
					atomic_read(&fsi->maptbl_users) <= 0,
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

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("Flush PEB mapping table...\n");
#else
		SSDFS_DBG("Flush PEB mapping table...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		atomic_set(&fsi->global_fs_state,
				SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("SSDFS_UNMOUNT_MAPTBL_UNDER_FLUSH\n");
#endif /* CONFIG_SSDFS_DEBUG */

		if (fs_feature_compat & SSDFS_HAS_MAPTBL_COMPAT_FLAG) {
			err = ssdfs_maptbl_flush(fsi->maptbl);
			if (err) {
				SSDFS_ERR("fail to flush maptbl: "
					  "err %d\n", err);
			}

			wait_unfinished_commit_log_requests(fsi);
			set_maptbl_going_to_be_destroyed(fsi);
		}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
		SSDFS_ERR("Commit superblock...\n");
#else
		SSDFS_DBG("Commit superblock...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

		atomic_set(&fsi->global_fs_state,
				SSDFS_UNMOUNT_COMMIT_SUPERBLOCK);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("SSDFS_UNMOUNT_COMMIT_SUPERBLOCK\n");
#endif /* CONFIG_SSDFS_DEBUG */

		if (can_commit_super) {
			err = ssdfs_snapshot_sb_log_payload(sb, &payload);
			if (unlikely(err)) {
				SSDFS_ERR("fail to snapshot sb log's payload: "
					  "err %d\n", err);
			} else {
				err = ssdfs_commit_super(sb, SSDFS_VALID_FS,
							 &last_sb_log,
							 &payload);
			}
		} else {
			/* prepare error code */
			err = -ERANGE;
		}

		if (err) {
			SSDFS_ERR("fail to commit superblock info: "
				  "err %d\n", err);
		}

		up_write(&fsi->volume_sem);
	} else {
		if (fs_state == SSDFS_ERROR_FS && can_commit_super) {
			down_write(&fsi->volume_sem);

			err = ssdfs_prepare_sb_log(sb, &last_sb_log);
			if (unlikely(err)) {
				SSDFS_ERR("fail to prepare sb log: "
					  "err %d\n", err);
			} else {
				err = ssdfs_snapshot_sb_log_payload(sb,
								    &payload);
				if (unlikely(err)) {
					SSDFS_ERR("fail to snapshot sb log's "
						  "payload: err %d\n", err);
				}
			}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
			SSDFS_ERR("Commit superblock...\n");
#else
			SSDFS_DBG("Commit superblock...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

			atomic_set(&fsi->global_fs_state,
					SSDFS_UNMOUNT_COMMIT_SUPERBLOCK);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("SSDFS_UNMOUNT_COMMIT_SUPERBLOCK\n");
#endif /* CONFIG_SSDFS_DEBUG */

			if (!err) {
				err = ssdfs_commit_super(sb, SSDFS_ERROR_FS,
							 &last_sb_log,
							 &payload);
			}

			up_write(&fsi->volume_sem);

			if (err) {
				SSDFS_ERR("fail to commit superblock info: "
					  "err %d\n", err);
			}
		}
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("STOP GLOBAL FSCK THREAD...\n");
#else
	SSDFS_DBG("STOP GLOBAL FSCK THREAD...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	err = ssdfs_stop_global_fsck_thread(fsi);
	if (err) {
		SSDFS_ERR("fail to stop global FSCK thread: "
			  "err %d\n", err);
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("Global FSCK thread has been stoped\n");
#endif /* CONFIG_SSDFS_DEBUG */

	for (i = 0; i < ssdfs_folio_vector_count(&payload.maptbl_cache.batch); i++) {
		struct folio *payload_folio =
				ssdfs_folio_vector_get(&payload.maptbl_cache.batch, i);

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!payload_folio);
#endif /* CONFIG_SSDFS_DEBUG */

		ssdfs_folio_lock(payload_folio);
		folio_clear_uptodate(payload_folio);
		ssdfs_folio_unlock(payload_folio);
	}

	ssdfs_sb_log_payload_destroy(&payload);
	fsi->devops->sync(sb);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */
}

static int ssdfs_freeze_fs(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);
	int err;

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("sb %p\n", sb);
#else
	SSDFS_DBG("sb %p\n", sb);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	/*
	 * Read-only mounts have no dirty metadata to flush.
	 * Skip the sync entirely; the VFS freeze mechanism still
	 * quiesces new write attempts via sb->s_writers.
	 */
	if (sb_rdonly(sb))
		return 0;

	/*
	 * sync_filesystem() was already called by the VFS freeze_super
	 * before invoking this callback, so all user data and metadata
	 * have been synced.  Drain any in-flight I/O from background
	 * threads (GC, maptbl, shextree) that do not use sb_start_intwrite
	 * and are therefore not blocked by the VFS freeze mechanism.
	 */
	wake_up_all(&fsi->pending_wq);
	wait_unfinished_read_data_requests(fsi);
	wait_unfinished_user_data_requests(fsi);
	wait_unfinished_commit_log_requests(fsi);

	err = ssdfs_sync_metadata(fsi);
	if (unlikely(err)) {
		SSDFS_ERR("fail to sync metadata: err %d\n", err);
		return err;
	}

	wake_up_all(&fsi->pending_wq);
	wait_unfinished_commit_log_requests(fsi);

	atomic_set(&fsi->global_fs_state, SSDFS_FS_FROZEN);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return 0;
}

static int ssdfs_unfreeze_fs(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("sb %p\n", sb);
#else
	SSDFS_DBG("sb %p\n", sb);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	/*
	 * freeze_fs was a no-op for read-only mounts, so there is
	 * no SSDFS_FS_FROZEN state to undo and no threads to wake.
	 */
	if (sb_rdonly(sb))
		return 0;

	atomic_set(&fsi->global_fs_state, SSDFS_REGULAR_FS_OPERATIONS);
	wake_up_all(&fsi->pending_wq);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return 0;
}

static void ssdfs_shutdown(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("sb %p\n", sb);
#else
	SSDFS_DBG("sb %p\n", sb);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	/*
	 * Always quiesce the filesystem to flush outstanding metadata,
	 * regardless of whether a forced shutdown was requested via ioctl.
	 *
	 * The SSDFS_FLAGS_SHUTDOWN_BIT flag (set by SSDFS_IOC_SHUTDOWN) only
	 * gates new write operations (write_inode, sync_fs) so nothing
	 * new enters the filesystem after the ioctl.  It does not mean
	 * the quiesce can be skipped here:
	 *
	 *  - GOING_DOWN_DEFAULT/FULLSYNC: ioctl pre-synced via freeze_super,
	 *    so quiesce will find little to do and return quickly.
	 *  - GOING_DOWN_NOSYNC: ioctl skipped sync intentionally; the VFS
	 *    shutdown path is responsible for the final metadata flush.
	 */
	ssdfs_quiesce(sb);

	atomic_set(&fsi->global_fs_state, SSDFS_SHUTDOWN_COMMITTED);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	SSDFS_INFO("shutdown committed for %s on device %s\n",
		   SSDFS_VERSION, fsi->devops->device_name(sb));
}

static void ssdfs_put_super(struct super_block *sb)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("sb %p\n", sb);
#else
	SSDFS_DBG("sb %p\n", sb);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (atomic_read(&fsi->global_fs_state) != SSDFS_SHUTDOWN_COMMITTED)
		ssdfs_quiesce(sb);

	atomic_set(&fsi->global_fs_state, SSDFS_UNMOUNT_DESTROY_METADATA);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("SSDFS_UNMOUNT_DESTROY_METADATA\n");
#endif /* CONFIG_SSDFS_DEBUG */

	/*
	 * Make sure all delayed rcu free inodes are flushed
	 * before destroying the metadata structures.
	 */
	rcu_barrier();

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("All delayed rcu free inodes has been flushed\n");
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("Starting destroy the metadata structures...\n");
#else
	SSDFS_DBG("Starting destroy the metadata structures...\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	SSDFS_INFO("%s has been unmounted from device %s\n",
		   SSDFS_VERSION, fsi->devops->device_name(sb));

	ssdfs_snapshot_subsystem_destroy(fsi);
	ssdfs_invextree_destroy(fsi);
	ssdfs_shextree_destroy(fsi);
	ssdfs_inodes_btree_destroy(fsi);
	ssdfs_shared_dict_btree_destroy(fsi);
	ssdfs_segbmap_destroy(fsi);
	ssdfs_maptbl_destroy(fsi);
	ssdfs_maptbl_cache_destroy(&fsi->maptbl_cache);
	ssdfs_destroy_all_curent_segments(fsi);
	ssdfs_segment_tree_destroy(fsi);
	ssdfs_current_segment_array_destroy(fsi);
	ssdfs_sysfs_delete_device_group(fsi);

	ssdfs_destruct_sb_info(&fsi->sbi);
	ssdfs_destruct_sb_info(&fsi->sbi_backup);
	ssdfs_destruct_sb_snap_info(&fsi->sb_snapi);

#ifdef CONFIG_SSDFS_BLOCK_DEVICE
	ssdfs_bdev_discard_check_release(fsi);
#endif /* CONFIG_SSDFS_BLOCK_DEVICE */

	ssdfs_free_workspaces();

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&fsi->ssdfs_pagecache_folio_refs) != 0) {
		SSDFS_ERR("LEAKED page cache folio references: %lld\n",
			  atomic64_read(&fsi->ssdfs_pagecache_folio_refs));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

	ssdfs_check_memory_folio_locks();
	ssdfs_check_memory_leaks();

	SSDFS_INFO("All metadata structures have been freed\n");
}

static int ssdfs_reconfigure(struct fs_context *fc)
{
	struct ssdfs_mount_context *ctx = fc->fs_private;
	struct super_block *sb = fc->root->d_sb;
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(sb);

	sync_filesystem(sb);
	fsi->mount_opts = ctx->s_mount_opts;

	return ssdfs_remount_fs(fc, sb);
}

static int ssdfs_get_tree(struct fs_context *fc)
{
#ifdef CONFIG_SSDFS_MTD_DEVICE
	return get_tree_mtd(fc, ssdfs_fill_super);
#elif defined(CONFIG_SSDFS_BLOCK_DEVICE)
	return get_tree_bdev(fc, ssdfs_fill_super);
#else
	BUILD_BUG();
	return -EOPNOTSUPP;
#endif
}

static void ssdfs_fc_free(struct fs_context *fc)
{
	struct ssdfs_mount_context *ctx = fc->fs_private;

	if (!ctx)
		return;

	kfree(ctx);
}

static const struct fs_context_operations ssdfs_context_ops = {
	.parse_param	= ssdfs_parse_param,
	.get_tree	= ssdfs_get_tree,
	.reconfigure	= ssdfs_reconfigure,
	.free		= ssdfs_fc_free,
};

static int ssdfs_init_fs_context(struct fs_context *fc)
{
	struct ssdfs_mount_context *ctx;

	ctx = kzalloc(sizeof(struct ssdfs_mount_context), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;

	/*
	 * Remount keeps the current mount options. The options
	 * that are given to remount override the current ones.
	 * Otherwise, remount without options (for example,
	 * mount(2) with MS_REMOUNT and empty data) silently
	 * resets the mount options into default state.
	 */
	if (fc->purpose == FS_CONTEXT_FOR_RECONFIGURE && fc->root)
		ctx->s_mount_opts = SSDFS_FS_I(fc->root->d_sb)->mount_opts;

	fc->fs_private = ctx;
	fc->ops = &ssdfs_context_ops;

	return 0;
}

static void kill_ssdfs_sb(struct super_block *sb)
{
#ifdef CONFIG_SSDFS_MTD_DEVICE
	kill_mtd_super(sb);
#elif defined(CONFIG_SSDFS_BLOCK_DEVICE)
	kill_block_super(sb);
#else
	BUILD_BUG();
#endif

	if (sb->s_fs_info) {
		ssdfs_destroy_peb_workqueues(SSDFS_FS_I(sb));
		kfree(sb->s_fs_info);
		sb->s_fs_info = NULL;
	}
}

static struct file_system_type ssdfs_fs_type = {
	.name		= "ssdfs",
	.owner		= THIS_MODULE,
	.init_fs_context = ssdfs_init_fs_context,
	.kill_sb	= kill_ssdfs_sb,
#ifdef CONFIG_SSDFS_BLOCK_DEVICE
	.fs_flags	= FS_REQUIRES_DEV | FS_ALLOW_IDMAP,
#else
	.fs_flags	= FS_ALLOW_IDMAP,
#endif
};
MODULE_ALIAS_FS(SSDFS_VERSION);

static void ssdfs_destroy_caches(void)
{
	/*
	 * Make sure all delayed rcu free inodes are flushed before we
	 * destroy cache.
	 */
	rcu_barrier();

	if (ssdfs_inode_cachep)
		kmem_cache_destroy(ssdfs_inode_cachep);

	ssdfs_destroy_seg_req_obj_cache();
	ssdfs_destroy_dirty_folios_obj_cache();
	ssdfs_destroy_btree_search_obj_cache();
	ssdfs_destroy_free_ino_desc_cache();
	ssdfs_destroy_btree_node_obj_cache();
	ssdfs_destroy_peb_container_obj_cache();
	ssdfs_destroy_seg_obj_cache();
	ssdfs_destroy_extent_info_cache();
	ssdfs_destroy_peb_mapping_info_cache();
	ssdfs_destroy_blk2off_frag_obj_cache();
	ssdfs_destroy_name_info_cache();
	ssdfs_destroy_seg_object_info_cache();
	ssdfs_destroy_snap_rule_window_ctx_cache();
}

static int ssdfs_init_caches(void)
{
	int err;

	ssdfs_zero_peb_container_obj_cache_ptr();
	ssdfs_zero_seg_obj_cache_ptr();
	ssdfs_zero_seg_req_obj_cache_ptr();
	ssdfs_zero_dirty_folios_obj_cache_ptr();
	ssdfs_zero_extent_info_cache_ptr();
	ssdfs_zero_btree_node_obj_cache_ptr();
	ssdfs_zero_btree_search_obj_cache_ptr();
	ssdfs_zero_free_ino_desc_cache_ptr();
	ssdfs_zero_peb_mapping_info_cache_ptr();
	ssdfs_zero_blk2off_frag_obj_cache_ptr();
	ssdfs_zero_name_info_cache_ptr();
	ssdfs_zero_seg_object_info_cache_ptr();
	ssdfs_zero_snap_rule_window_ctx_cache_ptr();

	ssdfs_inode_cachep = kmem_cache_create_usercopy("ssdfs_inode_cache",
					sizeof(struct ssdfs_inode_info), 0,
					SLAB_RECLAIM_ACCOUNT | SLAB_ACCOUNT,
					offsetof(struct ssdfs_inode_info,
						 raw_inode) +
					offsetof(struct ssdfs_inode, internal),
					sizeof_field(struct ssdfs_inode,
						     internal),
					ssdfs_init_inode_once);
	if (!ssdfs_inode_cachep) {
		SSDFS_ERR("unable to create inode cache\n");
		return -ENOMEM;
	}

	err = ssdfs_init_peb_container_obj_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create PEB container object cache: "
			  "err %d\n", err);
		goto destroy_caches;
	}

	err = ssdfs_init_seg_obj_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create segment object cache: err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_seg_req_obj_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create segment request object cache: "
			  "err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_dirty_folios_obj_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create dirty folios object cache: "
			  "err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_extent_info_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create extent info object cache: "
			  "err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_btree_node_obj_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create btree node object cache: err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_btree_search_obj_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create btree search object cache: "
			  "err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_free_ino_desc_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create free inode descriptors cache: "
			  "err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_peb_mapping_info_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create PEB mapping descriptors cache: "
			  "err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_blk2off_frag_obj_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create blk2off fragments cache: "
			  "err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_name_info_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create name info cache: "
			  "err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_seg_object_info_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create segment object info cache: "
			  "err %d\n",
			  err);
		goto destroy_caches;
	}

	err = ssdfs_init_snap_rule_window_ctx_cache();
	if (unlikely(err)) {
		SSDFS_ERR("unable to create snapshot rule's window "
			  "context cache: err %d\n",
			  err);
		goto destroy_caches;
	}

	return 0;

destroy_caches:
	ssdfs_destroy_caches();
	return -ENOMEM;
}

static inline void ssdfs_print_info(void)
{
	SSDFS_INFO("%s loaded\n", SSDFS_VERSION);
}

static int __init ssdfs_init(void)
{
	int err;

	err = ssdfs_init_caches();
	if (err) {
		SSDFS_ERR("failed to initialize caches\n");
		goto failed_init;
	}

	err = ssdfs_compressors_init();
	if (err) {
		SSDFS_ERR("failed to initialize compressors\n");
		goto free_caches;
	}

	err = ssdfs_sysfs_init();
	if (err) {
		SSDFS_ERR("failed to initialize sysfs subsystem\n");
		goto stop_compressors;
	}

	err = register_filesystem(&ssdfs_fs_type);
	if (err) {
		SSDFS_ERR("failed to register filesystem\n");
		goto sysfs_exit;
	}

	ssdfs_print_info();

	return 0;

sysfs_exit:
	ssdfs_sysfs_exit();

stop_compressors:
	ssdfs_compressors_exit();

free_caches:
	ssdfs_destroy_caches();

failed_init:
	return err;
}

static void __exit ssdfs_exit(void)
{
	ssdfs_destroy_caches();
	unregister_filesystem(&ssdfs_fs_type);
	ssdfs_sysfs_exit();
	ssdfs_compressors_exit();
}

module_init(ssdfs_init);
module_exit(ssdfs_exit);

MODULE_DESCRIPTION("SSDFS -- SSD-oriented File System");
MODULE_AUTHOR("HGST, San Jose Research Center, Storage Architecture Group");
MODULE_AUTHOR("Viacheslav Dubeyko <slava@dubeyko.com>");
MODULE_LICENSE("Dual BSD/GPL");
