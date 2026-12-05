/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/snapshots_tree.c - snapshots btree implementation.
 *
 * Copyright (c) 2021-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * Copyright (c) 2022-2023 Bytedance Ltd. and/or its affiliates.
 *              https://www.bytedance.com/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 *
 * Acknowledgement: Cong Wang
 */

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/uuid.h>
#include <linux/folio_batch.h>
#include <linux/time.h>
#include <linux/time64.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"
#include "btree_search.h"
#include "btree_node.h"
#include "btree.h"
#include "shared_dictionary.h"
#include "dentries_tree.h"
#include "snapshot.h"
#include "snapshots_tree.h"

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_snap_tree_folio_leaks;
atomic64_t ssdfs_snap_tree_memory_leaks;
atomic64_t ssdfs_snap_tree_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_snap_tree_cache_leaks_increment(void *kaddr)
 * void ssdfs_snap_tree_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_snap_tree_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_snap_tree_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_snap_tree_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_snap_tree_kfree(void *kaddr)
 * struct folio *ssdfs_snap_tree_alloc_folio(gfp_t gfp_mask,
 *                                           unsigned int order)
 * struct folio *ssdfs_snap_tree_add_batch_folio(struct folio_batch *batch,
 *                                               unsigned int order)
 * void ssdfs_snap_tree_free_folio(struct folio *folio)
 * void ssdfs_snap_tree_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(snap_tree)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(snap_tree)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_snap_tree_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_snap_tree_folio_leaks, 0);
	atomic64_set(&ssdfs_snap_tree_memory_leaks, 0);
	atomic64_set(&ssdfs_snap_tree_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_snap_tree_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_snap_tree_folio_leaks) != 0) {
		SSDFS_ERR("SNAPSHOTS TREE: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_snap_tree_folio_leaks));
	}

	if (atomic64_read(&ssdfs_snap_tree_memory_leaks) != 0) {
		SSDFS_ERR("SNAPSHOTS TREE: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_snap_tree_memory_leaks));
	}

	if (atomic64_read(&ssdfs_snap_tree_cache_leaks) != 0) {
		SSDFS_ERR("SNAPSHOTS TREE: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_snap_tree_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

/******************************************************************************
 *                     SNAPSHOTS TREE OBJECT FUNCTIONALITY                    *
 ******************************************************************************/

/*
 * ssdfs_snapshots_btree_create() - create snapshots btree
 * @fsi: pointer on shared file system object
 *
 * This method tries to create snapshots btree object.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ENOMEM     - unable to allocate memory.
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshots_btree_create(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_snapshots_btree_info *ptr;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("fsi %p\n", fsi);
#else
	SSDFS_DBG("fsi %p\n", fsi);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	fsi->snapshots.tree = NULL;

	ptr = ssdfs_snap_tree_kzalloc(sizeof(struct ssdfs_snapshots_btree_info),
				      GFP_KERNEL);
	if (!ptr) {
		SSDFS_ERR("fail to allocate snapshots tree\n");
		return -ENOMEM;
	}

	atomic_set(&ptr->state, SSDFS_SNAPSHOTS_BTREE_UNKNOWN_STATE);

	fsi->snapshots.tree = ptr;
	ptr->fsi = fsi;

	err = ssdfs_btree_create(fsi,
				 SSDFS_SNAPSHOTS_BTREE_INO,
				 &ssdfs_snapshots_btree_desc_ops,
				 &ssdfs_snapshots_btree_ops,
				 &ptr->generic_tree);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create snapshots tree: err %d\n",
			  err);
		goto fail_create_snapshots_tree;
	}

	init_rwsem(&ptr->lock);

	atomic64_set(&ptr->snapshots_count, 0);

	/*
	 * Unmount operation could interrupt and stop
	 * process of converting PEBs from
	 * snapshot into pre-erase state. So, initiate
	 * the continuation of converting process here.
	 */
	atomic64_set(&ptr->deleted_snapshots, 1);
	atomic64_set(&ptr->last_create_time, 0);

	init_waitqueue_head(&ptr->wait_queue);
	ssdfs_snapshot_reqs_queue_init(&ptr->requests.queue);

	atomic_set(&ptr->state, SSDFS_SNAPSHOTS_BTREE_CREATED);

	err = ssdfs_start_snapshots_btree_thread(fsi);
	if (unlikely(err)) {
		SSDFS_ERR("fail to start snapshots tree's thread: "
			  "err %d\n", err);
		goto destroy_snapshots_tree_object;
	}

	err = ssdfs_sysfs_create_snapshots_tree_group(fsi);
	if (err)
		goto destroy_snapshots_tree_object;

	ssdfs_debug_snapshots_btree_object(ptr);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("DONE: create snapshots tree\n");
#else
	SSDFS_DBG("DONE: create snapshots tree\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return 0;

destroy_snapshots_tree_object:
	ssdfs_btree_destroy(&ptr->generic_tree);

fail_create_snapshots_tree:
	ssdfs_snap_tree_kfree(ptr);
	fsi->snapshots.tree = NULL;
	return err;
}

/*
 * ssdfs_snapshots_btree_destroy - destroy snapshots btree
 * @fsi: pointer on shared file system object
 */
void ssdfs_snapshots_btree_destroy(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_snapshots_btree_info *tree;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("tree %p\n", fsi->snapshots.tree);
#else
	SSDFS_DBG("tree %p\n", fsi->snapshots.tree);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	if (!fsi->snapshots.tree)
		return;

	tree = fsi->snapshots.tree;

	ssdfs_debug_snapshots_btree_object(tree);

	ssdfs_sysfs_delete_snapshots_tree_group(fsi);

	ssdfs_snapshot_reqs_queue_remove_all(&tree->requests.queue);

	ssdfs_btree_destroy(&tree->generic_tree);

	ssdfs_snap_tree_kfree(tree);
	fsi->snapshots.tree = NULL;

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */
}

/*
 * ssdfs_snapshots_btree_flush() - flush dirty snapshots btree
 * @fsi: pointer on shared file system object
 *
 * This method tries to flush the dirty snapshots btree.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshots_btree_flush(struct ssdfs_fs_info *fsi)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
	BUG_ON(!rwsem_is_locked(&fsi->volume_sem));
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("tree %p\n", fsi->snapshots.tree);
#else
	SSDFS_DBG("tree %p\n", fsi->snapshots.tree);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	err = ssdfs_btree_flush(&fsi->snapshots.tree->generic_tree);
	if (unlikely(err)) {
		SSDFS_ERR("fail to flush snapshots btree: err %d\n",
			  err);
		return err;
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#else
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	ssdfs_debug_snapshots_btree_object(fsi->snapshots.tree);

	return 0;
}

/******************************************************************************
 *                     SNAPSHOTS TREE OBJECT FUNCTIONALITY                    *
 ******************************************************************************/

/*
 * need_initialize_snapshots_btree_search() - check necessity to init the search
 * @id: snapshot ID
 * @range: timestamps range
 * @search: search object
 */
static inline
bool need_initialize_snapshots_btree_search(struct ssdfs_snapshot_id *id,
					    struct ssdfs_timestamp_range *range,
					    struct ssdfs_btree_search *search)
{
	bool need_init1 = false;
	bool need_init2 = false;

	if (id != NULL)
		need_init1 = search->request.start.hash != id->timestamp;

	if (range != NULL) {
		need_init2 = search->request.start.hash != range->start ||
				search->request.end.hash != range->end;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("request (start_hash %llx, end_hash %llx), "
		  "range (start %llx, end %llx), "
		  "need_init1 %#x, need_init2 %#x\n",
		  search->request.start.hash,
		  search->request.end.hash,
		  range->start, range->end,
		  need_init1, need_init2);
#endif /* CONFIG_SSDFS_DEBUG */

	return need_initialize_btree_search(search) || need_init1 || need_init2;
}

/*
 * ssdfs_snapshots_btree_find() - find snapshot
 * @tree: pointer on snapshots btree object
 * @id: snapshot ID
 * @search: pointer on search request object
 *
 * This method tries to find a snapshot.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshots_btree_find(struct ssdfs_snapshots_btree_info *tree,
				struct ssdfs_snapshot_id *id,
				struct ssdfs_btree_search *search)
{
	int err;

	size_t len;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !id || !search);

	SSDFS_DBG("tree %p, timestamp %llu, search %p\n",
		  tree, id->timestamp, search);
#endif /* CONFIG_SSDFS_DEBUG */

	search->request.type = SSDFS_BTREE_SEARCH_FIND_ITEM;

	if (need_initialize_snapshots_btree_search(id, NULL, search)) {
		ssdfs_btree_search_init(search);
		search->request.type = SSDFS_BTREE_SEARCH_FIND_ITEM;
		search->request.flags = SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE;
		search->request.start.hash = id->timestamp;
		search->request.end.hash = id->timestamp;
		if (id->uuid) {
			search->request.start.uuid = id->uuid;
			search->request.end.uuid = id->uuid;
			search->request.flags |=
				SSDFS_BTREE_SEARCH_HAS_VALID_UUID;
		}
		if (id->name) {
			search->request.start.name = id->name;
			search->request.end.name = id->name;
			len = strnlen(id->name, SSDFS_MAX_NAME_LEN);
			search->request.start.name_len = len;
			search->request.end.name_len = len;
			search->request.flags |=
				SSDFS_BTREE_SEARCH_HAS_VALID_NAME;
		}
		search->request.count = 1;
	}

	down_read(&tree->lock);
	err = ssdfs_btree_find_item(&tree->generic_tree, search);
	up_read(&tree->lock);

	return err;
}

/*
 * ssdfs_snapshots_btree_find_range() - find range of snapshots
 * @tree: pointer on snapshots btree object
 * @range: timestamp range
 * @search: pointer on search request object
 *
 * This method tries to find the range of snapshots.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshots_btree_find_range(struct ssdfs_snapshots_btree_info *tree,
				     struct ssdfs_timestamp_range *range,
				     struct ssdfs_btree_search *search)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !range || !search);

	SSDFS_DBG("tree %p, range (start %llu, end %llu), search %p\n",
		  tree, range->start, range->end, search);
#endif /* CONFIG_SSDFS_DEBUG */

	search->request.type = SSDFS_BTREE_SEARCH_FIND_RANGE;

	if (need_initialize_snapshots_btree_search(NULL, range, search)) {
		ssdfs_btree_search_init(search);
		search->request.type = SSDFS_BTREE_SEARCH_FIND_RANGE;
		search->request.flags = SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE;
		search->request.start.hash = range->start;
		search->request.end.hash = range->end;
	}

	down_read(&tree->lock);
	err = ssdfs_btree_find_range(&tree->generic_tree, search);
	up_read(&tree->lock);

	return err;
}

/* prepare the search object for the check of snapshots range */
static
void ssdfs_snapshots_btree_prepare_check_range(struct ssdfs_timestamp_range *range,
					       struct ssdfs_btree_search *search)
{
	search->request.type = SSDFS_BTREE_SEARCH_FIND_RANGE;

	if (need_initialize_snapshots_btree_search(NULL, range, search)) {
		ssdfs_btree_search_init(search);
		search->request.type = SSDFS_BTREE_SEARCH_FIND_RANGE;
		search->request.flags = SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE |
					SSDFS_BTREE_SEARCH_DONT_EXTRACT_RECORD;
		search->request.start.hash = range->start;
		search->request.end.hash = range->end;
	}
}

/*
 * ssdfs_snapshots_btree_check_range() - check range of snapshots
 * @tree: pointer on snapshots btree object
 * @range: timestamp range
 * @search: pointer on search request object
 *
 * This method tries to check that there is any snapshot for
 * the time range.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshots_btree_check_range(struct ssdfs_snapshots_btree_info *tree,
				      struct ssdfs_timestamp_range *range,
				      struct ssdfs_btree_search *search)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !range || !search);

	SSDFS_DBG("tree %p, range (start %llx, end %llx), search %p\n",
		  tree, range->start, range->end, search);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_snapshots_btree_prepare_check_range(range, search);

	down_read(&tree->lock);
	err = ssdfs_btree_find_range(&tree->generic_tree, search);
	up_read(&tree->lock);

	return err;
}

/*
 * ssdfs_snapshots_tree_find_leaf_node() - find a leaf node in the tree
 * @tree: snapshots tree
 * @range: timestamp range
 * @search: search object
 *
 * This method tries to find a leaf node for the requested @range->start.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshots_tree_find_leaf_node(struct ssdfs_snapshots_btree_info *tree,
					struct ssdfs_timestamp_range *range,
					struct ssdfs_btree_search *search)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !range || !search);

	SSDFS_DBG("tree %p, range (start %llx, end %llx), search %p\n",
		  tree, range->start, range->end, search);
#endif /* CONFIG_SSDFS_DEBUG */

	search->request.type = SSDFS_BTREE_SEARCH_FIND_ITEM;

	if (need_initialize_snapshots_btree_search(NULL, range, search)) {
		ssdfs_btree_search_init(search);
		search->request.type = SSDFS_BTREE_SEARCH_FIND_ITEM;
		search->request.flags = SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE;
		search->request.start.hash = range->start;
		search->request.end.hash = range->start;
		search->request.count = 1;
	}

	down_read(&tree->lock);
	err = ssdfs_btree_find_item(&tree->generic_tree, search);
	up_read(&tree->lock);

	if (err == -ENODATA) {
		switch (search->result.state) {
		case SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND:
		case SSDFS_BTREE_SEARCH_OUT_OF_RANGE:
		case SSDFS_BTREE_SEARCH_PLEASE_ADD_NODE:
			/* expected state */
			break;

		default:
			err = -ERANGE;
			SSDFS_ERR("unexpected result's state %#x\n",
				  search->result.state);
			goto finish_find_leaf_node;
		}

		switch (search->node.state) {
		case SSDFS_BTREE_SEARCH_FOUND_LEAF_NODE_DESC:
		case SSDFS_BTREE_SEARCH_FOUND_INDEX_NODE_DESC:
			/* expected state */
			err = 0;
			break;

		case SSDFS_BTREE_SEARCH_NODE_DESC_EMPTY:
		case SSDFS_BTREE_SEARCH_ROOT_NODE_DESC:
			/* tree has no leaf nodes */
			err = -ENODATA;
			SSDFS_DBG("snapshots tree is empty\n");
			break;

		default:
			err = -ERANGE;
			SSDFS_ERR("unexpected node state %#x\n",
				  search->node.state);
			break;
		}
	}

finish_find_leaf_node:
	return err;
}

/*
 * ssdfs_snapshots_tree_get_start_hash() - get starting hash of the tree
 * @tree: snapshots tree
 * @start_hash: extracted start hash [out]
 *
 * This method tries to extract a start hash of the tree.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshots_tree_get_start_hash(struct ssdfs_snapshots_btree_info *tree,
					u64 *start_hash)
{
	struct ssdfs_btree_node *node;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !start_hash);

	SSDFS_DBG("tree %p, start_hash %p\n",
		  tree, start_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	*start_hash = U64_MAX;

	switch (atomic_read(&tree->state)) {
	case SSDFS_SNAPSHOTS_BTREE_CREATED:
	case SSDFS_SNAPSHOTS_BTREE_INITIALIZED:
	case SSDFS_SNAPSHOTS_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid snapshots tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	down_read(&tree->lock);

	err = ssdfs_btree_radix_tree_find(&tree->generic_tree,
					  SSDFS_BTREE_ROOT_NODE_ID,
					  &node);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find root node in radix tree: "
			  "err %d\n", err);
		goto finish_get_start_hash;
	} else if (!node) {
		err = -ENOENT;
		SSDFS_WARN("empty node pointer\n");
		goto finish_get_start_hash;
	}

	down_read(&node->header_lock);
	if (node->index_area.index_count == 0)
		err = -ENOENT;
	else
		*start_hash = node->index_area.start_hash;
	up_read(&node->header_lock);

finish_get_start_hash:
	up_read(&tree->lock);

	if (!err && *start_hash >= U64_MAX) {
		/* warn about invalid hash code */
		SSDFS_WARN("hash_code is invalid\n");
	}

	return err;
}

/*
 * ssdfs_snapshots_tree_node_hash_range() - get node's hash range
 * @tree: snapshots tree
 * @search: search object
 * @start_hash: extracted start hash [out]
 * @end_hash: extracted end hash [out]
 * @items_count: extracted number of items in node [out]
 *
 * This method tries to extract start hash, end hash,
 * and items count in a node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshots_tree_node_hash_range(struct ssdfs_snapshots_btree_info *tree,
					 struct ssdfs_btree_search *search,
					 u64 *start_hash, u64 *end_hash,
					 u16 *items_count)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!search || !start_hash || !end_hash || !items_count);

	SSDFS_DBG("search %p, start_hash %p, "
		  "end_hash %p, items_count %p\n",
		  search, start_hash, end_hash, items_count);
#endif /* CONFIG_SSDFS_DEBUG */

	*start_hash = *end_hash = U64_MAX;
	*items_count = 0;

	switch (atomic_read(&tree->state)) {
	case SSDFS_SNAPSHOTS_BTREE_CREATED:
	case SSDFS_SNAPSHOTS_BTREE_INITIALIZED:
	case SSDFS_SNAPSHOTS_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid snapshots tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	err = ssdfs_btree_node_get_hash_range(search,
					      start_hash,
					      end_hash,
					      items_count);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get hash range: err %d\n",
			  err);
		goto finish_extract_hash_range;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_hash %llx, end_hash %llx, items_count %u\n",
		  *start_hash, *end_hash, *items_count);
#endif /* CONFIG_SSDFS_DEBUG */

finish_extract_hash_range:
	return err;
}

/*
 * ssdfs_snapshots_tree_extract_range() - extract range of items
 * @tree: snapshots tree
 * @start_index: start item index in the node
 * @count: requested count of items
 * @search: search object
 *
 * This method tries to extract a range of items from the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENOMEM     - fail to allocate memory.
 * %-ENOENT     - unable to extract any items.
 */
int ssdfs_snapshots_tree_extract_range(struct ssdfs_snapshots_btree_info *tree,
				       u16 start_index, u16 count,
				       struct ssdfs_btree_search *search)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !search);

	SSDFS_DBG("tree %p, start_index %u, count %u, search %p\n",
		  tree, start_index, count, search);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (atomic_read(&tree->state)) {
	case SSDFS_SNAPSHOTS_BTREE_CREATED:
	case SSDFS_SNAPSHOTS_BTREE_INITIALIZED:
	case SSDFS_SNAPSHOTS_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid snapshots tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	down_read(&tree->lock);
	err = ssdfs_btree_extract_range(&tree->generic_tree,
					start_index, count,
					search);
	up_read(&tree->lock);

	if (unlikely(err)) {
		SSDFS_ERR("fail to extract the range: "
			  "start_index %u, count %u, err %d\n",
			  start_index, count, err);
	}

	return err;
}

/*
 * ssdfs_snapshots_tree_check_search_result() - check result of search
 * @search: search object
 */
int ssdfs_snapshots_tree_check_search_result(struct ssdfs_btree_search *search)
{
	size_t desc_size = sizeof(struct ssdfs_snapshot);
	u16 items_count;
	size_t buf_size;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!search);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (search->result.state) {
	case SSDFS_BTREE_SEARCH_VALID_ITEM:
		/* expected state */
		break;

	default:
		SSDFS_ERR("unexpected result's state %#x\n",
			  search->result.state);
		return  -ERANGE;
	}

	switch (search->result.raw_buf.state) {
	case SSDFS_BTREE_SEARCH_INLINE_BUFFER:
	case SSDFS_BTREE_SEARCH_EXTERNAL_BUFFER:
		if (!search->result.raw_buf.place.ptr) {
			SSDFS_ERR("buffer pointer is NULL\n");
			return -ERANGE;
		}
		break;

	default:
		SSDFS_ERR("unexpected buffer's state\n");
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(search->result.raw_buf.items_count >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	items_count = (u16)search->result.raw_buf.items_count;

	if (items_count == 0) {
		SSDFS_ERR("items_in_buffer %u\n",
			  items_count);
		return -ENOENT;
	} else if (items_count != search->result.count) {
		SSDFS_ERR("items_count %u != search->result.count %u\n",
			  items_count, search->result.count);
		return -ERANGE;
	}

	buf_size = desc_size * items_count;

	if (buf_size != search->result.raw_buf.size) {
		SSDFS_ERR("buf_size %zu != search->result.raw_buf.size %zu\n",
			  buf_size,
			  search->result.raw_buf.size);
		return -ERANGE;
	}

	return 0;
}

/*
 * ssdfs_snapshots_tree_get_next_hash() - get next node's starting hash
 * @tree: snapshots tree
 * @search: search object
 * @next_hash: next node's starting hash [out]
 */
int ssdfs_snapshots_tree_get_next_hash(struct ssdfs_snapshots_btree_info *tree,
					struct ssdfs_btree_search *search,
					u64 *next_hash)
{
	u64 old_hash;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !search || !next_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	old_hash = le64_to_cpu(search->node.found_index.index.hash);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("search %p, next_hash %p, old (node %u, hash %llx)\n",
		  search, next_hash, search->node.id, old_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	down_read(&tree->lock);
	err = ssdfs_btree_get_next_hash(&tree->generic_tree, search, next_hash);
	up_read(&tree->lock);

	return err;
}

/*
 * ssdfs_prepare_snapshot_info() - prepare snapshot info
 * @tree: pointer on snapshots btree object
 * @snr: snapshot request
 * @create_time: create timestamp
 * @create_cno: create checkpoint
 * @search: pointer on search request object
 *
 * This method tries to prepare a snapshot info.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_prepare_snapshot_info(struct ssdfs_snapshots_btree_info *tree,
				struct ssdfs_snapshot_request *snr,
				u64 create_time,
				u64 create_cno,
				struct ssdfs_btree_search *search)
{
	struct ssdfs_snapshot *desc;
	u64 name_hash = U64_MAX;
	size_t len;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !tree->fsi || !snr || !search);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (search->result.raw_buf.state) {
	case SSDFS_BTREE_SEARCH_UNKNOWN_BUFFER_STATE:
		search->result.raw_buf.state = SSDFS_BTREE_SEARCH_INLINE_BUFFER;
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */
		search->result.raw_buf.place.ptr = &search->raw.snapshot;
		search->result.raw_buf.size = sizeof(struct ssdfs_snapshot);
		search->result.raw_buf.item_size =
						sizeof(struct ssdfs_snapshot);
		search->result.raw_buf.items_count = 1;
		break;

	case SSDFS_BTREE_SEARCH_INLINE_BUFFER:
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!search->result.raw_buf.place.ptr);
		BUG_ON(search->result.raw_buf.size !=
				sizeof(struct ssdfs_snapshot));
		BUG_ON(search->result.raw_buf.items_count != 1);
#endif /* CONFIG_SSDFS_DEBUG */
		break;

	default:
		SSDFS_ERR("unexpected buffer state %#x\n",
			  search->result.raw_buf.state);
		return -ERANGE;
	}

	desc = &search->raw.snapshot;

	memset(desc, 0, sizeof(struct ssdfs_snapshot));

	desc->magic = cpu_to_le16(SSDFS_SNAPSHOT_RECORD_MAGIC);
	desc->flags = snr->snapshot_flags & SSDFS_SNAPSHOT_CREATED_BY_RULE;

	if (!memchr_inv(snr->info.uuid, 0, SSDFS_UUID_SIZE)) {
		/* snapshot has to be identified by unique UUID */
		generate_random_uuid(snr->info.uuid);
	}

	ssdfs_memcpy(desc->uuid, 0, SSDFS_UUID_SIZE,
		     snr->info.uuid, 0, SSDFS_UUID_SIZE,
		     SSDFS_UUID_SIZE);
	ssdfs_memcpy(desc->name, 0, SSDFS_MAX_SNAPSHOT_NAME_LEN,
		     snr->info.name, 0, SSDFS_MAX_NAME_LEN,
		     SSDFS_MAX_SNAPSHOT_NAME_LEN);

	if (!is_ssdfs_snapshot_mode_correct(snr->info.mode)) {
		SSDFS_ERR("invalid mode %#x\n",
			  snr->info.mode);
		return -EINVAL;
	}

	desc->mode = (u8)snr->info.mode;

	if (!is_ssdfs_snapshot_expiration_correct(snr->info.expiration)) {
		SSDFS_ERR("invalid expiration %#x\n",
			  snr->info.expiration);
		return -EINVAL;
	}

	desc->expiration = (u8)snr->info.expiration;

	desc->create_time = cpu_to_le64(create_time);
	desc->create_cno = cpu_to_le64(create_cno);

	desc->ino = cpu_to_le64(snr->ino);

	len = strnlen(snr->info.name, SSDFS_MAX_NAME_LEN);

	if (len != 0) {
		name_hash = __ssdfs_generate_name_hash(snr->info.name, len,
						SSDFS_MAX_SNAPSHOT_NAME_LEN);
		if (name_hash == U64_MAX) {
			SSDFS_ERR("fail to generate name hash\n");
			return -ERANGE;
		}

		desc->name_hash = cpu_to_le64(name_hash);

		if (len > SSDFS_MAX_SNAPSHOT_NAME_LEN) {
			struct ssdfs_shared_dict_btree_info *dict;
			struct qstr str = QSTR_INIT(snr->info.name, len);

			dict = tree->fsi->shdictree;
			if (!dict) {
				SSDFS_ERR("shared dict is absent\n");
				return -ERANGE;
			}

			err = ssdfs_shared_dict_save_name(dict,
							  name_hash,
							  &str);
			if (unlikely(err)) {
				SSDFS_ERR("fail to store name: "
					  "hash %llx, err %d\n",
					  name_hash, err);
				return err;
			}

			desc->flags |= SSDFS_SNAPSHOT_HAS_EXTERNAL_STRING;
		}
	} else
		desc->name_hash = cpu_to_le64(U64_MAX);

	search->request.flags |= SSDFS_BTREE_SEARCH_INLINE_BUF_HAS_NEW_ITEM;

	return 0;
}

/*
 * ssdfs_snapshots_tree_unique_timestamp() - get unique creation timestamp
 * @tree: snapshots tree
 *
 * The (create_time, ino) pair is the key of snapshot in the tree.
 * The current timestamp has coarse granularity. As a result, several
 * snapshots of the same object requested at once could receive
 * the identical keys. This method guarantees that every snapshot
 * receives strictly increasing creation timestamp.
 */
static
u64 ssdfs_snapshots_tree_unique_timestamp(struct ssdfs_snapshots_btree_info *tree)
{
	u64 cur_time = ssdfs_current_timestamp();
	u64 last_time = atomic64_read(&tree->last_create_time);
	u64 new_time;

	do {
		new_time = max_t(u64, cur_time, last_time + 1);
	} while (!atomic64_try_cmpxchg(&tree->last_create_time,
					(s64 *)&last_time, new_time));

	return new_time;
}

/*
 * ssdfs_snapshots_btree_add() - add snapshot info into the tree
 * @tree: pointer on snapshots btree object
 * @snr: snapshot request
 * @search: search object
 *
 * This method tries to add snapshot info into the tree.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EEXIST     - snapshot exists in the tree.
 */
int ssdfs_snapshots_btree_add(struct ssdfs_snapshots_btree_info *tree,
			      struct ssdfs_snapshot_request *snr,
			      struct ssdfs_btree_search *search)
{
	u64 create_time;
	u64 create_cno;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !tree->fsi || !snr || !search);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("tree %p, snr %p, search %p\n",
		  tree, snr, search);
#else
	SSDFS_DBG("tree %p, snr %p, search %p\n",
		  tree, snr, search);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	create_time = ssdfs_snapshots_tree_unique_timestamp(tree);
	create_cno = ssdfs_current_cno(tree->fsi->sb);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("create_time %#llx, create_cno %#llx, ino %llu\n",
		  create_time, create_cno, snr->ino);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_btree_search_init(search);
	search->request.type = SSDFS_BTREE_SEARCH_ADD_ITEM;
	search->request.flags = SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE |
				SSDFS_BTREE_SEARCH_HAS_VALID_INO;
	search->request.start.hash = create_time;
	search->request.start.ino = snr->ino;
	search->request.end.hash = create_time;
	search->request.end.ino = snr->ino;
	search->request.count = 1;

	switch (atomic_read(&tree->state)) {
	case SSDFS_SNAPSHOTS_BTREE_CREATED:
	case SSDFS_SNAPSHOTS_BTREE_INITIALIZED:
	case SSDFS_SNAPSHOTS_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid snapshots tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	down_write(&tree->lock);

	err = ssdfs_btree_find_item(&tree->generic_tree, search);
	if (err == -ENODATA) {
		/*
		 * Snapshot doesn't exist.
		 */
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find the snapshot: "
			  "timestamp %llu, err %d\n",
			  create_time, err);
		goto finish_add_snapshot;
	}

	if (err == -ENODATA) {
		err = ssdfs_prepare_snapshot_info(tree,
						  snr, create_time,
						  create_cno, search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to prepare snapshot info: "
				  "err %d\n", err);
			goto finish_add_snapshot;
		}

		search->request.type = SSDFS_BTREE_SEARCH_ADD_ITEM;

		switch (search->result.state) {
		case SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND:
		case SSDFS_BTREE_SEARCH_OUT_OF_RANGE:
		case SSDFS_BTREE_SEARCH_PLEASE_ADD_NODE:
		case SSDFS_BTREE_SEARCH_OBSOLETE_RESULT:
			/* expected state */
			break;

		default:
			err = -ERANGE;
			SSDFS_ERR("invalid search result's state %#x\n",
				  search->result.state);
			goto finish_add_snapshot;
		}

		if (search->result.raw_buf.state !=
					SSDFS_BTREE_SEARCH_INLINE_BUFFER) {
			err = -ERANGE;
			SSDFS_ERR("invalid buf_state %#x\n",
				  search->result.raw_buf.state);
			goto finish_add_snapshot;
		}

		err = ssdfs_btree_add_item(&tree->generic_tree, search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to add snapshot into the tree: "
				  "err %d\n", err);
			goto finish_add_snapshot;
		}

		atomic_set(&tree->state, SSDFS_SNAPSHOTS_BTREE_DIRTY);

		ssdfs_btree_search_forget_parent_node(search);
		ssdfs_btree_search_forget_child_node(search);

		if (unlikely(err)) {
			SSDFS_ERR("fail to add snapshot: "
				  "err %d\n", err);
			goto finish_add_snapshot;
		}
	} else {
		err = -EEXIST;
		SSDFS_DBG("snapshot exists in the tree\n");
		goto finish_add_snapshot;
	}

finish_add_snapshot:
	up_write(&tree->lock);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	ssdfs_debug_snapshots_btree_object(tree);

	return err;
}

/*
 * ssdfs_prepare_empty_peb2time_set() - prepare empty PEB2time set
 * @search: search object
 *
 * This method tries to prepare empty PEB2time set into
 * @search object.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_prepare_empty_peb2time_set(struct ssdfs_btree_search *search)
{
	size_t item_size = sizeof(struct ssdfs_peb2time_set);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!search);

	SSDFS_DBG("search %p\n", search);
	SSDFS_DBG("search->result: (state %#x, err %d, "
		  "start_index %u, count %u, buf_state %#x, buf %p, "
		  "buf_size %zu, items_in_buffer %u)\n",
		  search->result.state,
		  search->result.err,
		  search->result.start_index,
		  search->result.count,
		  search->result.raw_buf.state,
		  search->result.raw_buf.place.ptr,
		  search->result.raw_buf.size,
		  search->result.raw_buf.items_count);
#endif /* CONFIG_SSDFS_DEBUG */

	search->result.err = 0;
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(search->result.start_index >= U16_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (search->result.raw_buf.state) {
	case SSDFS_BTREE_SEARCH_INLINE_BUFFER:
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */
		search->result.raw_buf.state = SSDFS_BTREE_SEARCH_INLINE_BUFFER;
		search->result.raw_buf.place.ptr = &search->raw.peb2time;
		search->result.raw_buf.size = item_size;
		search->result.raw_buf.item_size = item_size;
		search->result.raw_buf.items_count = 1;
		break;

	case SSDFS_BTREE_SEARCH_EXTERNAL_BUFFER:
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */
		ssdfs_btree_search_free_result_buf(search);
		search->result.raw_buf.state = SSDFS_BTREE_SEARCH_INLINE_BUFFER;
		search->result.raw_buf.place.ptr = &search->raw.peb2time;
		search->result.raw_buf.size = item_size;
		search->result.raw_buf.item_size = item_size;
		search->result.raw_buf.items_count = 1;
		break;

	default:
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */
		search->result.raw_buf.state = SSDFS_BTREE_SEARCH_INLINE_BUFFER;
		search->result.raw_buf.place.ptr = &search->raw.peb2time;
		search->result.raw_buf.size = item_size;
		search->result.raw_buf.item_size = item_size;
		search->result.raw_buf.items_count = 1;
		break;
	}

	memset(&search->raw.peb2time, 0xFF, item_size);

	search->raw.peb2time.magic = cpu_to_le16(SSDFS_PEB2TIME_RECORD_MAGIC);
	search->raw.peb2time.pairs_count = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("search->result: (state %#x, err %d, "
		  "start_index %u, count %u, buf_state %#x, buf %p, "
		  "buf_size %zu, items_in_buffer %u)\n",
		  search->result.state,
		  search->result.err,
		  search->result.start_index,
		  search->result.count,
		  search->result.raw_buf.state,
		  search->result.raw_buf.place.ptr,
		  search->result.raw_buf.size,
		  search->result.raw_buf.items_count);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_add_peb2time_into_set() - add PEB2time into the set
 * @peb2time: PEB2time pair
 * @search: search object
 *
 * This method tries to add PEB2time pair into the set.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENODATA    - PEB2time set doesn't exist.
 * %-ENOSPC     - need to add a new PEB2time set in the tree.
 * %-EEXIST     - PEB2time pair exists in the set.
 */
static
int ssdfs_add_peb2time_into_set(struct ssdfs_peb_timestamps *peb2time,
				struct ssdfs_btree_search *search)
{
	struct ssdfs_peb2time_set *set;
	struct ssdfs_peb2time_pair *pair;
	size_t set_size = sizeof(struct ssdfs_peb2time_set);
	size_t pair_size = sizeof(struct ssdfs_peb2time_pair);
	size_t array_size = pair_size * SSDFS_PEB2TIME_ARRAY_CAPACITY;
	u64 peb_id;
	u64 create_time;
	u64 last_log_time;
	u16 magic;
	int i;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!peb2time || !search);

	SSDFS_DBG("peb_id %llu, create_time %llu, "
		  "last_log_time %llu, search %p\n",
		  peb2time->peb_id, peb2time->create_time,
		  peb2time->last_log_time, search);
#endif /* CONFIG_SSDFS_DEBUG */

	peb_id = peb2time->peb_id;
	create_time = peb2time->create_time;
	last_log_time = peb2time->last_log_time;

	switch (search->result.state) {
	case SSDFS_BTREE_SEARCH_EMPTY_RESULT:
		SSDFS_DBG("no PEB2time set in search object\n");
		return -ENODATA;

	case SSDFS_BTREE_SEARCH_VALID_ITEM:
	case SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND:
	case SSDFS_BTREE_SEARCH_OUT_OF_RANGE:
	case SSDFS_BTREE_SEARCH_PLEASE_ADD_NODE:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid search object state %#x\n",
			  search->result.state);
		return -ERANGE;
	}

	if (search->result.raw_buf.state != SSDFS_BTREE_SEARCH_INLINE_BUFFER) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("search buffer state %#x\n",
			  search->result.raw_buf.state);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ENODATA;
	}

	if (search->result.raw_buf.size != set_size ||
	    search->result.raw_buf.items_count != 1) {
		SSDFS_ERR("invalid search buffer state %#x\n",
			  search->result.raw_buf.state);
		return -ERANGE;
	}

	set = &search->raw.peb2time;

	magic = le16_to_cpu(set->magic);
	if (magic != SSDFS_PEB2TIME_RECORD_MAGIC) {
		SSDFS_ERR("invalid magic %#x\n", magic);
		return -ERANGE;
	}

	if (set->pairs_count == 0) {
		set->create_time = cpu_to_le64(create_time);

		pair = &set->array[0];
		pair->peb_id = cpu_to_le64(peb_id);
		pair->last_log_time = cpu_to_le64(last_log_time);

		set->pairs_count++;
	} else if (set->pairs_count == SSDFS_PEB2TIME_ARRAY_CAPACITY) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("set is full: create_time %llu, pairs_count %u\n",
			  le64_to_cpu(set->create_time),
			  set->pairs_count);

		for (i = 0; i < SSDFS_PEB2TIME_ARRAY_CAPACITY; i++) {
			pair = &set->array[i];

			SSDFS_DBG("PAIR #%d: peb_id %llu, "
				  "last_log_time %llu\n",
				  i,
				  le64_to_cpu(pair->peb_id),
				  le64_to_cpu(pair->last_log_time));
		}
#endif /* CONFIG_SSDFS_DEBUG */

		return -ENOSPC;
	} else if (set->pairs_count > SSDFS_PEB2TIME_ARRAY_CAPACITY) {
		SSDFS_ERR("corrupted set: create_time %llu, pairs_count %u\n",
			  le64_to_cpu(set->create_time),
			  set->pairs_count);

		for (i = 0; i < SSDFS_PEB2TIME_ARRAY_CAPACITY; i++) {
			pair = &set->array[i];

			SSDFS_ERR("PAIR #%d: peb_id %llu, "
				  "last_log_time %llu\n",
				  i,
				  le64_to_cpu(pair->peb_id),
				  le64_to_cpu(pair->last_log_time));
		}

		return -ERANGE;
	} else {
		for (i = 0; i < set->pairs_count; i++) {
			pair = &set->array[i];

			if (peb_id == le64_to_cpu(pair->peb_id)) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("PEB2time pair exists already: "
					  "index %d, peb_id %llu, "
					  "last_log_time %llu\n",
					  i, peb_id,
					  le64_to_cpu(pair->last_log_time));
#endif /* CONFIG_SSDFS_DEBUG */
				return -EEXIST;
			}

			/* pairs are sorted by last log time */
			if (le64_to_cpu(pair->last_log_time) > last_log_time) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("found pair: (index %d, peb_id %llu, "
					  "last_log_time %llu), "
					  "requested: (peb_id %llu, "
					  "last_log_time %llu)\n",
					  i, le64_to_cpu(pair->peb_id),
					  le64_to_cpu(pair->last_log_time),
					  peb_id, last_log_time);
#endif /* CONFIG_SSDFS_DEBUG */
				break;
			}
		}

		if (i < set->pairs_count) {
			size_t len;

			len = set->pairs_count - i;
			len *= pair_size;

			if (len == 0 || len >= array_size) {
				SSDFS_ERR("invalid length %zu\n", len);
				return -ERANGE;
			}

			memmove(&set->array[i + 1], &set->array[i], len);
		}

		pair = &set->array[i];
		pair->peb_id = cpu_to_le64(peb_id);
		pair->last_log_time = cpu_to_le64(last_log_time);

		set->pairs_count++;
	}

	/* the set is placed by its sorting key */
	search->request.start.hash = ssdfs_get_peb2time_set_key(set);
	search->request.end.hash = search->request.start.hash;
	search->request.count = 1;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("search (request.start.hash %llx, "
		  "request.end.hash %llx, request.count %d)\n",
		  search->request.start.hash,
		  search->request.end.hash,
		  search->request.count);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

static
int ssdfs_snapshots_btree_node_get_item(struct ssdfs_btree_node *node,
				struct ssdfs_btree_node_items_area *area,
				u16 item_index,
				union ssdfs_snapshot_item *item);
static
int ssdfs_find_peb2time_position(struct ssdfs_btree_node *node,
				 struct ssdfs_btree_node_items_area *area,
				 struct ssdfs_btree_search *search);

/*
 * ssdfs_find_mergeable_peb2time_set() - find set for merging the PEB
 * @tree: pointer on snapshots btree object
 * @peb2time: PEB2time pair
 * @search: search object (result of the failed search)
 * @set: found PEB2time set [out]
 *
 * The new PEB2time pair can be added into the set that is located
 * directly before the position of the new set in the same node
 * (the position is defined by ssdfs_find_peb2time_position() because
 * the start_index of the failed search is not the exact position).
 * The set cannot be the first item of the node because the starting
 * hash of the node is used by the parent's index. Then, sorting
 * key of the set grows up to @peb2time->last_log_time and the order
 * of items is kept because no items exist between the set and
 * the found position. The set can include PEBs with creation time
 * that is bigger or equal to the creation time of the first PEB
 * in the set.
 *
 * RETURN:
 * [success] - the set can be used for merging.
 * [failure] - error code:
 *
 * %-ENOENT     - no set for merging.
 * %-EEXIST     - the PEB exists in the set.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_find_mergeable_peb2time_set(struct ssdfs_snapshots_btree_info *tree,
				      struct ssdfs_peb_timestamps *peb2time,
				      struct ssdfs_btree_search *search,
				      struct ssdfs_peb2time_set *set)
{
	struct ssdfs_btree_node *node;
	struct ssdfs_btree_node_items_area area;
	union ssdfs_snapshot_item item;
	u16 item_index;
	u16 set_index;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !peb2time || !search || !set);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (search->result.state) {
	case SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND:
	case SSDFS_BTREE_SEARCH_OUT_OF_RANGE:
		/* position is inside or after the end of the node */
		break;

	default:
		return -ENOENT;
	}

	node = search->node.child;
	if (!node)
		return -ENOENT;

	down_read(&node->full_lock);
	down_read(&node->header_lock);

	ssdfs_memcpy(&area, 0, sizeof(struct ssdfs_btree_node_items_area),
		     &node->items_area,
		     0, sizeof(struct ssdfs_btree_node_items_area),
		     sizeof(struct ssdfs_btree_node_items_area));

	if (area.items_count == 0 || area.items_count == U16_MAX) {
		err = -ENOENT;
		goto finish_check;
	}

	/* request.end.hash is the last log time of the PEB */
	err = ssdfs_find_peb2time_position(node, &area, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find position: err %d\n", err);
		goto finish_check;
	}

	/* position of the new set */
	item_index = search->result.start_index;

	if (item_index == 0 || item_index > area.items_count) {
		err = -ENOENT;
		goto finish_check;
	}

	/* the set located directly before the position of the new set */
	set_index = item_index - 1;

	if (set_index == 0) {
		/*
		 * The first item of the node cannot be changed:
		 * the starting hash of the node would be changed.
		 */
		err = -ENOENT;
		goto finish_check;
	}

	err = ssdfs_snapshots_btree_node_get_item(node, &area,
						  set_index, &item);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get item: index %u, err %d\n",
			  set_index, err);
		goto finish_check;
	}

finish_check:
	up_read(&node->header_lock);
	up_read(&node->full_lock);

	if (err)
		return err;

	if (!is_item_peb2time_record(&item))
		return -ENOENT;

	if (item.peb2time.pairs_count == 0 ||
	    item.peb2time.pairs_count > SSDFS_PEB2TIME_ARRAY_CAPACITY) {
		SSDFS_ERR("corrupted set: pairs_count %u\n",
			  item.peb2time.pairs_count);
		return -ERANGE;
	}

	for (i = 0; i < item.peb2time.pairs_count; i++) {
		if (le64_to_cpu(item.peb2time.array[i].peb_id) ==
							peb2time->peb_id)
			return -EEXIST;
	}

	if (item.peb2time.pairs_count >= SSDFS_PEB2TIME_ARRAY_CAPACITY)
		return -ENOENT;

	if (le64_to_cpu(item.peb2time.create_time) > peb2time->create_time)
		return -ENOENT;

	if (ssdfs_get_peb2time_set_key(&item.peb2time) >
						peb2time->last_log_time) {
		SSDFS_ERR("invalid position: set_key %llx, last_log_time %llx\n",
			  ssdfs_get_peb2time_set_key(&item.peb2time),
			  peb2time->last_log_time);
		return -ERANGE;
	}

	ssdfs_memcpy(set, 0, sizeof(struct ssdfs_peb2time_set),
		     &item.peb2time, 0, sizeof(struct ssdfs_peb2time_set),
		     sizeof(struct ssdfs_peb2time_set));

	return 0;
}

/*
 * ssdfs_merge_peb2time_into_set() - add PEB2time pair into existing set
 * @tree: pointer on snapshots btree object
 * @peb2time: PEB2time pair
 * @set: existing set for merging
 * @search: search object
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_merge_peb2time_into_set(struct ssdfs_snapshots_btree_info *tree,
				  struct ssdfs_peb_timestamps *peb2time,
				  struct ssdfs_peb2time_set *set,
				  struct ssdfs_btree_search *search)
{
	struct ssdfs_peb_timestamps first;
	u64 set_key = ssdfs_get_peb2time_set_key(set);
	int err;

	/* find the set by its first PEB */
	first.peb_id = le64_to_cpu(set->array[0].peb_id);
	first.create_time = le64_to_cpu(set->create_time);
	first.last_log_time = le64_to_cpu(set->array[0].last_log_time);

	ssdfs_btree_search_init(search);
	search->request.type = SSDFS_BTREE_SEARCH_FIND_ITEM;
	search->request.flags = SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE |
				SSDFS_BTREE_SEARCH_HAS_PEB2TIME_PAIR;
	search->request.start.hash = set_key;
	search->request.start.peb2time = &first;
	search->request.end.hash = set_key;
	search->request.end.peb2time = &first;
	search->request.count = 1;

	err = ssdfs_btree_find_item(&tree->generic_tree, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find the set: "
			  "set_key %llx, peb_id %llu, err %d\n",
			  set_key, first.peb_id, err);
		return err == -ENODATA ? -ERANGE : err;
	}

	err = ssdfs_add_peb2time_into_set(peb2time, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to add PEB into set: "
			  "peb_id %llu, err %d\n",
			  peb2time->peb_id, err);
		return err;
	}

	/*
	 * The changing item is found by the current sorting key.
	 * The new key of the set is defined by the item itself.
	 */
	search->request.type = SSDFS_BTREE_SEARCH_CHANGE_ITEM;
	search->request.start.hash = set_key;
	search->request.end.hash = set_key;
	search->request.start.peb2time = peb2time;
	search->request.end.peb2time = peb2time;
	search->request.count = 1;

	err = ssdfs_btree_change_item(&tree->generic_tree, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to change PEB2time set: "
			  "set_key %llx, err %d\n",
			  set_key, err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_snapshots_btree_add_peb2time() - add PEB2time pair into the tree
 * @tree: pointer on snapshots btree object
 * @peb2time: PEB2time pair
 * @search: search object
 *
 * This method tries to add PEB2time pair into the tree.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EEXIST     - PEB2time pair exists in the tree.
 */
int ssdfs_snapshots_btree_add_peb2time(struct ssdfs_snapshots_btree_info *tree,
					struct ssdfs_peb_timestamps *peb2time,
					struct ssdfs_btree_search *search)
{
	struct ssdfs_peb2time_set set;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !tree->fsi || !peb2time || !search);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("tree %p, peb2time %p, search %p\n",
		  tree, peb2time, search);
#else
	SSDFS_DBG("tree %p, peb2time %p, search %p\n",
		  tree, peb2time, search);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	ssdfs_btree_search_init(search);
	search->request.type = SSDFS_BTREE_SEARCH_ADD_ITEM;
	search->request.flags = SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE |
				SSDFS_BTREE_SEARCH_HAS_PEB2TIME_PAIR;
	/*
	 * The new PEB2time set is placed after all snapshots
	 * that were created before the last log of the PEB.
	 */
	search->request.start.hash = peb2time->last_log_time;
	search->request.start.peb2time = peb2time;
	search->request.end.hash = peb2time->last_log_time;
	search->request.end.peb2time = peb2time;
	search->request.count = 1;

	switch (atomic_read(&tree->state)) {
	case SSDFS_SNAPSHOTS_BTREE_CREATED:
	case SSDFS_SNAPSHOTS_BTREE_INITIALIZED:
	case SSDFS_SNAPSHOTS_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid snapshots tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	down_write(&tree->lock);

	err = ssdfs_btree_find_item(&tree->generic_tree, search);
	if (err == -ENODATA) {
		/*
		 * PEB to time pair doesn't exist.
		 */
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find the peb2time pair: "
			  "timestamp %llu, err %d\n",
			  peb2time->create_time, err);
		goto finish_add_peb2time;
	}

	if (err == -ENODATA) {
		search->request.type = SSDFS_BTREE_SEARCH_ADD_ITEM;

		switch (search->result.state) {
		case SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND:
		case SSDFS_BTREE_SEARCH_OUT_OF_RANGE:
		case SSDFS_BTREE_SEARCH_PLEASE_ADD_NODE:
			/* expected state */
			break;

		default:
			err = -ERANGE;
			SSDFS_ERR("invalid search result's state %#x\n",
				  search->result.state);
			goto finish_add_peb2time;
		}

		ssdfs_debug_btree_search_object(search);

		err = ssdfs_find_mergeable_peb2time_set(tree, peb2time,
							search, &set);
		if (err == -EEXIST) {
			goto finish_add_peb2time;
		} else if (!err) {
			ssdfs_btree_search_forget_parent_node(search);
			ssdfs_btree_search_forget_child_node(search);

			err = ssdfs_merge_peb2time_into_set(tree, peb2time,
							    &set, search);
			if (unlikely(err)) {
				SSDFS_ERR("fail to merge PEB into set: "
					  "peb_id %llu, err %d\n",
					  peb2time->peb_id, err);
				goto finish_add_peb2time;
			}

			atomic_set(&tree->state, SSDFS_SNAPSHOTS_BTREE_DIRTY);
			ssdfs_btree_search_forget_parent_node(search);
			ssdfs_btree_search_forget_child_node(search);
			goto finish_add_peb2time;
		} else if (err != -ENOENT) {
			SSDFS_ERR("fail to find set for merging: err %d\n",
				  err);
			goto finish_add_peb2time;
		}

		err = 0;

		/* it prepares the inline buffer for the new item */
		err = ssdfs_prepare_empty_peb2time_set(search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to prepare empty fork: "
				  "err %d\n",
				  err);
			goto finish_add_peb2time;
		}

		if (search->result.raw_buf.state !=
					SSDFS_BTREE_SEARCH_INLINE_BUFFER) {
			err = -ERANGE;
			SSDFS_ERR("invalid buf_state %#x\n",
				  search->result.raw_buf.state);
			goto finish_add_peb2time;
		}

		ssdfs_debug_btree_search_object(search);

		err = ssdfs_add_peb2time_into_set(peb2time, search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to add extent into fork: "
				  "err %d\n",
				  err);
			goto finish_add_peb2time;
		}

		ssdfs_debug_btree_search_object(search);

		err = ssdfs_btree_add_item(&tree->generic_tree, search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to add PEB2time pair into the tree: "
				  "err %d\n", err);
			goto finish_add_peb2time;
		}

		atomic_set(&tree->state, SSDFS_SNAPSHOTS_BTREE_DIRTY);

		ssdfs_btree_search_forget_parent_node(search);
		ssdfs_btree_search_forget_child_node(search);

		if (unlikely(err)) {
			SSDFS_ERR("fail to add PEB2time pair: "
				  "err %d\n", err);
			goto finish_add_peb2time;
		}
	} else {
		ssdfs_debug_btree_search_object(search);

		err = ssdfs_add_peb2time_into_set(peb2time, search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to add extent into fork: "
				  "err %d\n",
				  err);
			goto finish_add_peb2time;
		}

		ssdfs_debug_btree_search_object(search);

		search->request.type = SSDFS_BTREE_SEARCH_CHANGE_ITEM;
		err = ssdfs_btree_change_item(&tree->generic_tree, search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to change PEB2time set in the tree: "
				  "err %d\n", err);
			goto finish_add_peb2time;
		}
	}

finish_add_peb2time:
	up_write(&tree->lock);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	ssdfs_debug_snapshots_btree_object(tree);

	return err;
}

/*
 * ssdfs_convert_time2timestamp_range() - convert timestamp range
 * @fsi: pointer on shared file system object
 * @range1: input time range
 * @range2: output time range in nanoseconds [out]
 *
 * This method tries to convert input time range into nanoseconds.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 */
int ssdfs_convert_time2timestamp_range(struct ssdfs_fs_info *fsi,
					struct ssdfs_time_range *range1,
					struct ssdfs_timestamp_range *range2)
{
	u32 year;
	u32 month1 = 1, month2 = 12;
	u32 day1 = 1, day2 = 31;
	u32 hour1 = 0, hour2 = 24;
	u32 minute1 = 0, minute2 = 60;
	u32 second1 = 0, second2 = 60;
	struct timespec64 timestamp = {0};
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !range1 || !range2);
#endif /* CONFIG_SSDFS_DEBUG */

	range2->start = U64_MAX;
	range2->end = U64_MAX;

	if (range1->year == SSDFS_ANY_YEAR) {
		range2->start = fsi->fs_ctime;
		range2->end = ssdfs_current_timestamp();
		goto finish_conversion;
	}

	err = check_year(range1->year);
	if (unlikely(err)) {
		SSDFS_ERR("invalid year value %u\n",
			  range1->year);
		goto finish_conversion;
	} else
		year = range1->year;

	if (range1->month == SSDFS_ANY_MONTH)
		goto calculate_timestamp_range;

	err = check_month(range1->month);
	if (unlikely(err)) {
		SSDFS_ERR("invalid month value %u\n",
			  range1->month);
		goto finish_conversion;
	} else
		month1 = month2 = range1->month;

	if (range1->day == SSDFS_ANY_DAY)
		goto calculate_timestamp_range;

	err = check_day(range1->day);
	if (unlikely(err)) {
		SSDFS_ERR("invalid day value %u\n",
			  range1->day);
		goto finish_conversion;
	} else
		day1 = day2 = range1->day;

	if (range1->hour == SSDFS_ANY_HOUR)
		goto calculate_timestamp_range;

	err = check_hour(range1->hour);
	if (unlikely(err)) {
		SSDFS_ERR("invalid hour value %u\n",
			  range1->hour);
		goto finish_conversion;
	} else
		hour1 = hour2 = range1->hour;

	if (range1->minute == SSDFS_ANY_MINUTE)
		goto calculate_timestamp_range;

	err = check_minute(range1->minute);
	if (unlikely(err)) {
		SSDFS_ERR("invalid minute value %u\n",
			  range1->minute);
		goto finish_conversion;
	} else
		minute1 = minute2 = range1->minute;

calculate_timestamp_range:
	timestamp.tv_sec = mktime64(year, month1, day1,
				    hour1, minute1, second1);
	range2->start = timespec64_to_ns(&timestamp);

	timestamp.tv_sec = mktime64(year, month2, day2,
				    hour2, minute2, second2);
	range2->end = timespec64_to_ns(&timestamp);

finish_conversion:
	return err;
}

/*
 * ssdfs_modify_snapshot() - change a snapshot
 * @snr: snapshot request
 * @search: search object
 *
 * This method tries to prepare a new state of the snapshot object.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
static
int ssdfs_modify_snapshot(struct ssdfs_snapshot_request *snr,
			  struct ssdfs_btree_search *search)
{
	struct ssdfs_snapshot *desc;
	u64 name_hash = U64_MAX;
	size_t len;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!snr || !search);

	SSDFS_DBG("ino %llu, UUID %pUb\n",
		  snr->ino, snr->info.uuid);
#endif /* CONFIG_SSDFS_DEBUG */

	if (search->result.raw_buf.state != SSDFS_BTREE_SEARCH_INLINE_BUFFER ||
	    !search->result.raw_buf.place.ptr ||
	    search->result.raw_buf.size != sizeof(struct ssdfs_snapshot)) {
		SSDFS_ERR("invalid buffer state: "
			  "state %#x, buf %p\n",
			  search->result.raw_buf.state,
			  search->result.raw_buf.place.ptr);
		return -ERANGE;
	}

	desc = &search->raw.snapshot;

	if (!is_uuids_identical(desc->uuid, snr->info.uuid)) {
		SSDFS_ERR("not identical: UUID1 %pUb, UUID2 %pUb\n",
			  desc->uuid, snr->info.uuid);
		return -ERANGE;
	}

	if (!is_ssdfs_snapshot_mode_correct(snr->info.mode)) {
		SSDFS_ERR("invalid mode %#x\n",
			  snr->info.mode);
		return -EINVAL;
	}

	desc->mode = (u8)snr->info.mode;

	if (!is_ssdfs_snapshot_expiration_correct(snr->info.expiration)) {
		SSDFS_ERR("invalid expiration %#x\n",
			  snr->info.expiration);
		return -EINVAL;
	}

	desc->expiration = (u8)snr->info.expiration;

	len = strnlen(snr->info.name, SSDFS_MAX_NAME_LEN);

	if (len != 0) {
		ssdfs_memcpy(desc->name, 0, SSDFS_MAX_SNAPSHOT_NAME_LEN,
			     snr->info.name, 0, SSDFS_MAX_NAME_LEN,
			     SSDFS_MAX_SNAPSHOT_NAME_LEN);

		name_hash = __ssdfs_generate_name_hash(snr->info.name, len,
						SSDFS_MAX_SNAPSHOT_NAME_LEN);
		if (name_hash == U64_MAX) {
			SSDFS_ERR("fail to generate name hash\n");
			return -ERANGE;
		}

		desc->name_hash = cpu_to_le64(name_hash);
	}

	return 0;
}

/*
 * ssdfs_snapshots_btree_change() - change snapshot in the tree
 * @tree: snapshots tree
 * @snr: snapshot request
 * @search: search object
 *
 * This method tries to change snapshot in the tree.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENODATA    - snapshot doesn't exist in the tree.
 */
int ssdfs_snapshots_btree_change(struct ssdfs_snapshots_btree_info *tree,
				 struct ssdfs_snapshot_request *snr,
				 struct ssdfs_btree_search *search)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_timestamp_range time_range;
	struct ssdfs_snapshot_id id;
	size_t len;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !tree->fsi || !snr || !search);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("tree %p, snr %p, search %p\n",
		  tree, snr, search);
#else
	SSDFS_DBG("tree %p, snr %p, search %p\n",
		  tree, snr, search);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	switch (atomic_read(&tree->state)) {
	case SSDFS_SNAPSHOTS_BTREE_CREATED:
	case SSDFS_SNAPSHOTS_BTREE_INITIALIZED:
	case SSDFS_SNAPSHOTS_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid snapshots tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	fsi = tree->fsi;

	err = ssdfs_convert_time2timestamp_range(fsi,
						 &snr->info.time_range,
						 &time_range);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert time range: err %d\n",
			  err);
		return err;
	}

	if (snr->create_time != U64_MAX) {
		/* exact key of the snapshot has been resolved */
		time_range.start = snr->create_time;
		time_range.end = snr->create_time;
	}

	id.timestamp = time_range.start;
	id.uuid = snr->info.uuid;
	id.name = snr->info.name;

	search->request.type = SSDFS_BTREE_SEARCH_CHANGE_ITEM;

	if (need_initialize_snapshots_btree_search(&id, &time_range, search)) {
		ssdfs_btree_search_init(search);
		search->request.type = SSDFS_BTREE_SEARCH_CHANGE_ITEM;
		search->request.flags =
			SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE |
				SSDFS_BTREE_SEARCH_HAS_VALID_INO;
		search->request.start.hash = time_range.start;
		search->request.start.ino = snr->ino;
		search->request.end.hash = time_range.end;
		search->request.end.ino = snr->ino;
		if (id.uuid) {
			search->request.start.uuid = id.uuid;
			search->request.end.uuid = id.uuid;
			search->request.flags |=
				SSDFS_BTREE_SEARCH_HAS_VALID_UUID;
		}
		if (id.name) {
			search->request.start.name = id.name;
			search->request.end.name = id.name;
			len = strnlen(id.name, SSDFS_MAX_NAME_LEN);
			search->request.start.name_len = len;
			search->request.end.name_len = len;
			search->request.flags |=
				SSDFS_BTREE_SEARCH_HAS_VALID_NAME;
		}
		search->request.count = 1;
	}

	down_write(&tree->lock);

	err = ssdfs_btree_find_item(&tree->generic_tree, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find the snapshot: "
			  "time range (start %llu, end %llu), err %d\n",
			  time_range.start, time_range.end, err);
		goto finish_change_snapshot;
	}

	err = ssdfs_modify_snapshot(snr, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to change snapshot: err %d\n",
			  err);
		goto finish_change_snapshot;
	}

	search->request.type = SSDFS_BTREE_SEARCH_CHANGE_ITEM;

	if (search->result.state != SSDFS_BTREE_SEARCH_VALID_ITEM) {
		err = -ERANGE;
		SSDFS_ERR("invalid search result's state %#x\n",
			  search->result.state);
		goto finish_change_snapshot;
	}

	if (search->result.raw_buf.state != SSDFS_BTREE_SEARCH_INLINE_BUFFER) {
		err = -ERANGE;
		SSDFS_ERR("invalid buf_state %#x\n",
			  search->result.raw_buf.state);
		goto finish_change_snapshot;
	}

	err = ssdfs_btree_change_item(&tree->generic_tree, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to change snapshot in the tree: "
			  "err %d\n", err);
		goto finish_change_snapshot;
	}

	atomic_set(&tree->state, SSDFS_SNAPSHOTS_BTREE_DIRTY);

	ssdfs_btree_search_forget_parent_node(search);
	ssdfs_btree_search_forget_child_node(search);

finish_change_snapshot:
	up_write(&tree->lock);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	ssdfs_debug_snapshots_btree_object(tree);

	return err;
}

/*
 * ssdfs_snapshots_btree_delete() - delete snapshot from the tree
 * @tree: snapshots tree
 * @snr: snapshot request
 * @search: search object
 *
 * This method tries to delete snapshot from the tree.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENODATA    - snapshot doesn't exist in the tree.
 */
int ssdfs_snapshots_btree_delete(struct ssdfs_snapshots_btree_info *tree,
				 struct ssdfs_snapshot_request *snr,
				 struct ssdfs_btree_search *search)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_timestamp_range time_range;
	struct ssdfs_snapshot_id id;
	struct ssdfs_snapshot *desc;
	s64 snapshots_count;
	size_t len;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !tree->fsi || !snr || !search);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("tree %p, snr %p, search %p\n",
		  tree, snr, search);
#else
	SSDFS_DBG("tree %p, snr %p, search %p\n",
		  tree, snr, search);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	switch (atomic_read(&tree->state)) {
	case SSDFS_SNAPSHOTS_BTREE_CREATED:
	case SSDFS_SNAPSHOTS_BTREE_INITIALIZED:
	case SSDFS_SNAPSHOTS_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid snapshots tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	fsi = tree->fsi;

	err = ssdfs_convert_time2timestamp_range(fsi,
						 &snr->info.time_range,
						 &time_range);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert time range: err %d\n",
			  err);
		return err;
	}

	if (snr->create_time != U64_MAX) {
		/* exact key of the snapshot has been resolved */
		time_range.start = snr->create_time;
		time_range.end = snr->create_time;
	}

	id.timestamp = time_range.start;
	id.uuid = snr->info.uuid;
	id.name = snr->info.name;

	search->request.type = SSDFS_BTREE_SEARCH_DELETE_ITEM;

	if (need_initialize_snapshots_btree_search(&id, &time_range, search)) {
		ssdfs_btree_search_init(search);
		search->request.type = SSDFS_BTREE_SEARCH_DELETE_ITEM;
		search->request.flags =
			SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE |
				SSDFS_BTREE_SEARCH_HAS_VALID_INO;
		search->request.start.hash = time_range.start;
		search->request.start.ino = snr->ino;
		search->request.end.hash = time_range.end;
		search->request.end.ino = snr->ino;
		if (id.uuid) {
			search->request.start.uuid = id.uuid;
			search->request.end.uuid = id.uuid;
			search->request.flags |=
				SSDFS_BTREE_SEARCH_HAS_VALID_UUID;
		}
		if (id.name) {
			search->request.start.name = id.name;
			search->request.end.name = id.name;
			len = strnlen(id.name, SSDFS_MAX_NAME_LEN);
			search->request.start.name_len = len;
			search->request.end.name_len = len;
			search->request.flags |=
				SSDFS_BTREE_SEARCH_HAS_VALID_NAME;
		}
		search->request.count = 1;
	}

	down_write(&tree->lock);

	err = ssdfs_btree_find_item(&tree->generic_tree, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find the snapshot: "
			  "time range (start %llu, end %llu), err %d\n",
			  time_range.start, time_range.end, err);
		goto finish_delete_snapshot;
	}

	search->request.type = SSDFS_BTREE_SEARCH_DELETE_ITEM;

	if (search->result.state != SSDFS_BTREE_SEARCH_VALID_ITEM) {
		err = -ERANGE;
		SSDFS_ERR("invalid search result's state %#x\n",
			  search->result.state);
		goto finish_delete_snapshot;
	}

	if (search->result.raw_buf.state != SSDFS_BTREE_SEARCH_INLINE_BUFFER) {
		err = -ERANGE;
		SSDFS_ERR("invalid buf_state %#x\n",
			  search->result.raw_buf.state);
		goto finish_delete_snapshot;
	}

	desc = &search->raw.snapshot;

	switch (search->result.state) {
	case SSDFS_BTREE_SEARCH_VALID_ITEM:
		if (!is_uuids_identical(desc->uuid, snr->info.uuid)) {
			err = -ERANGE;
			SSDFS_ERR("not identical: UUID1 %pUb, UUID2 %pUb\n",
				  desc->uuid, snr->info.uuid);
			goto finish_delete_snapshot;
		}
		break;

	default:
		err = -ERANGE;
		SSDFS_WARN("unexpected result state %#x\n",
			   search->result.state);
		goto finish_delete_snapshot;
	}

	snapshots_count = atomic64_read(&tree->snapshots_count);
	if (snapshots_count == 0) {
		err = -ENOENT;
		SSDFS_DBG("empty tree\n");
		goto finish_delete_snapshot;
	}

	if (search->result.start_index >= snapshots_count) {
		err = -ENODATA;
		SSDFS_ERR("invalid search result: "
			  "start_index %u, snapshots_count %lld\n",
			  search->result.start_index,
			  snapshots_count);
		goto finish_delete_snapshot;
	}

	err = ssdfs_btree_delete_item(&tree->generic_tree,
				      search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to delete snapshot from the tree: "
			  "err %d\n", err);
		goto finish_delete_snapshot;
	}

	atomic_set(&tree->state, SSDFS_SNAPSHOTS_BTREE_DIRTY);

	ssdfs_btree_search_forget_parent_node(search);
	ssdfs_btree_search_forget_child_node(search);

	atomic64_inc(&tree->deleted_snapshots);
	snapshots_count = atomic64_read(&tree->snapshots_count);

	if (snapshots_count == 0) {
		/* snapshot has been deleted successfully */
		err = 0;
		SSDFS_DBG("tree is empty now\n");
		goto finish_delete_snapshot;
	} else if (snapshots_count < 0) {
		err = -ERANGE;
		SSDFS_WARN("invalid snapshots_count %lld\n",
			   snapshots_count);
		atomic_set(&tree->state, SSDFS_SNAPSHOTS_BTREE_CORRUPTED);
		goto finish_delete_snapshot;
	}

finish_delete_snapshot:
	up_write(&tree->lock);

	wake_up_all(&tree->wait_queue);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	ssdfs_debug_snapshots_btree_object(tree);

	return err;
}

/*
 * ssdfs_delete_peb2time_from_set() - remove PEB2time from the set
 * @peb2time: PEB2time pair
 * @search: search object
 *
 * This method tries to remove PEB2time pair from the set.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENODATA    - PEB2time set needs to be deleted.
 */
static
int ssdfs_delete_peb2time_from_set(struct ssdfs_peb_timestamps *peb2time,
				   struct ssdfs_btree_search *search)
{
	struct ssdfs_peb2time_set *set;
	struct ssdfs_peb2time_pair *pair;
	size_t set_size = sizeof(struct ssdfs_peb2time_set);
	size_t pair_size = sizeof(struct ssdfs_peb2time_pair);
	size_t array_size = pair_size * SSDFS_PEB2TIME_ARRAY_CAPACITY;
	u64 peb_id;
	u64 create_time;
	u64 last_log_time;
	u16 magic;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!peb2time || !search);

	SSDFS_DBG("peb_id %llu, create_time %llu, "
		  "last_log_time %llu, search %p\n",
		  peb2time->peb_id, peb2time->create_time,
		  peb2time->last_log_time, search);
#endif /* CONFIG_SSDFS_DEBUG */

	peb_id = peb2time->peb_id;
	create_time = peb2time->create_time;
	last_log_time = peb2time->last_log_time;

	switch (search->result.state) {
	case SSDFS_BTREE_SEARCH_VALID_ITEM:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid search object state %#x\n",
			  search->result.state);
		return -ERANGE;
	}

	if (search->result.raw_buf.state != SSDFS_BTREE_SEARCH_INLINE_BUFFER) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("search buffer state %#x\n",
			  search->result.raw_buf.state);
#endif /* CONFIG_SSDFS_DEBUG */
		return -ERANGE;
	}

	if (search->result.raw_buf.size != set_size ||
	    search->result.raw_buf.items_count != 1) {
		SSDFS_ERR("invalid search buffer state %#x\n",
			  search->result.raw_buf.state);
		return -ERANGE;
	}

	set = &search->raw.peb2time;

	magic = le16_to_cpu(set->magic);
	if (magic != SSDFS_PEB2TIME_RECORD_MAGIC) {
		SSDFS_ERR("invalid magic %#x\n", magic);
		return -ERANGE;
	}

	if (set->pairs_count == 0) {
		SSDFS_ERR("set is empty\n");
		return -ERANGE;
	} else if (set->pairs_count > SSDFS_PEB2TIME_ARRAY_CAPACITY) {
		SSDFS_ERR("corrupted set: create_time %llu, pairs_count %u\n",
			  le64_to_cpu(set->create_time),
			  set->pairs_count);

		for (i = 0; i < SSDFS_PEB2TIME_ARRAY_CAPACITY; i++) {
			pair = &set->array[i];

			SSDFS_ERR("PAIR #%d: peb_id %llu, "
				  "last_log_time %llu\n",
				  i,
				  le64_to_cpu(pair->peb_id),
				  le64_to_cpu(pair->last_log_time));
		}

		return -ERANGE;
	} else {
		for (i = 0; i < set->pairs_count; i++) {
			pair = &set->array[i];

			if (peb_id == le64_to_cpu(pair->peb_id)) {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("PEB2time pair has been found: "
					  "index %d, peb_id %llu, "
					  "last_log_time %llu\n",
					  i, peb_id,
					  le64_to_cpu(pair->last_log_time));
#endif /* CONFIG_SSDFS_DEBUG */
				break;
			}
		}

		if (i >= set->pairs_count) {
			SSDFS_ERR("PEB2time pair is absent: peb_id %llu\n",
				  peb_id);
			return -ENOENT;
		}

		if (i == (set->pairs_count - 1) && set->pairs_count > 1) {
			/*
			 * The last pair defines the sorting key of the set.
			 * The PEBs of the set are released in the order of
			 * last log time (the snapshots range of every next
			 * pair includes the range of the previous one).
			 */
			SSDFS_ERR("unexpected deletion of the last pair: "
				  "peb_id %llu, pairs_count %u\n",
				  peb_id, set->pairs_count);
			return -ERANGE;
		}

		if (i < (set->pairs_count - 1)) {
			size_t len;

			len = set->pairs_count - i - 1;
			len *= pair_size;

			if (len == 0 || len >= array_size) {
				SSDFS_ERR("invalid length %zu\n", len);
				return -ERANGE;
			}

			memmove(&set->array[i], &set->array[i + 1], len);
		}

		set->pairs_count--;

		memset(&set->array[set->pairs_count], 0xFF, pair_size);
	}

	if (set->pairs_count == 0) {
		/* delete empty set */
		err = -ENODATA;
	}

	return err;
}

/*
 * ssdfs_snapshots_btree_delete_peb2time() - delete PEB2time pair from the tree
 * @tree: snapshots tree
 * @peb2time: PEB2time pair
 * @set_key: key of the PEB2time set in the tree (last log time of
 *           the set's last pair); the pair's own last log time can be
 *           smaller, so the set cannot be found by @peb2time
 * @search: search object
 *
 * This method tries to delete PEB2time pair from the tree.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENODATA    - PEB2time pair doesn't exist in the tree.
 */
int
ssdfs_snapshots_btree_delete_peb2time(struct ssdfs_snapshots_btree_info *tree,
					struct ssdfs_peb_timestamps *peb2time,
					u64 set_key,
					struct ssdfs_btree_search *search)
{
	struct ssdfs_fs_info *fsi;
	s64 snapshots_count;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !tree->fsi || !peb2time || !search);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("tree %p, peb2time %p, search %p\n",
		  tree, peb2time, search);
#else
	SSDFS_DBG("tree %p, peb2time %p, search %p\n",
		  tree, peb2time, search);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	switch (atomic_read(&tree->state)) {
	case SSDFS_SNAPSHOTS_BTREE_CREATED:
	case SSDFS_SNAPSHOTS_BTREE_INITIALIZED:
	case SSDFS_SNAPSHOTS_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid snapshots tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	fsi = tree->fsi;

	search->request.type = SSDFS_BTREE_SEARCH_DELETE_ITEM;

	ssdfs_btree_search_init(search);
	search->request.type = SSDFS_BTREE_SEARCH_DELETE_ITEM;
	search->request.flags = SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE |
				SSDFS_BTREE_SEARCH_HAS_PEB2TIME_PAIR;
	/* the set is found by its sorting key */
	search->request.start.hash = set_key;
	search->request.start.peb2time = peb2time;
	search->request.end.hash = set_key;
	search->request.end.peb2time = peb2time;
	search->request.count = 1;

	down_write(&tree->lock);

	err = ssdfs_btree_find_item(&tree->generic_tree, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find PEB2time set: "
			  "peb_id %llu, create_time %llu, "
			  "last_log_time %llu, err %d\n",
			  peb2time->peb_id, peb2time->create_time,
			  peb2time->last_log_time, err);
		goto finish_delete_peb2time_pair;
	}

	if (search->result.state != SSDFS_BTREE_SEARCH_VALID_ITEM) {
		err = -ERANGE;
		SSDFS_ERR("invalid search result's state %#x\n",
			  search->result.state);
		goto finish_delete_peb2time_pair;
	}

	if (search->result.raw_buf.state != SSDFS_BTREE_SEARCH_INLINE_BUFFER) {
		err = -ERANGE;
		SSDFS_ERR("invalid buf_state %#x\n",
			  search->result.raw_buf.state);
		goto finish_delete_peb2time_pair;
	}

	switch (search->result.state) {
	case SSDFS_BTREE_SEARCH_VALID_ITEM:
		/* continue logic */
		break;

	default:
		err = -ERANGE;
		SSDFS_WARN("unexpected result state %#x\n",
			   search->result.state);
		goto finish_delete_peb2time_pair;
	}

	ssdfs_debug_btree_search_object(search);

	err = ssdfs_delete_peb2time_from_set(peb2time, search);
	if (err == -ENODATA) {
		search->request.type = SSDFS_BTREE_SEARCH_DELETE_ITEM;

		ssdfs_debug_btree_search_object(search);

		snapshots_count = atomic64_read(&tree->snapshots_count);
		if (snapshots_count == 0) {
			err = -ENOENT;
			SSDFS_DBG("empty tree\n");
			goto finish_delete_peb2time_pair;
		}

		if (search->result.start_index >= snapshots_count) {
			err = -ENODATA;
			SSDFS_ERR("invalid search result: "
				  "start_index %u, snapshots_count %lld\n",
				  search->result.start_index,
				  snapshots_count);
			goto finish_delete_peb2time_pair;
		}

		err = ssdfs_btree_delete_item(&tree->generic_tree,
					      search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to delete PEB2time set from the tree: "
				  "err %d\n", err);
			goto finish_delete_peb2time_pair;
		}
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to delete PEB2tine pair from set: "
			  "peb_id %llu, create_time %llu, "
			  "last_log_time %llu, err %d\n",
			  peb2time->peb_id, peb2time->create_time,
			  peb2time->last_log_time, err);
		goto finish_delete_peb2time_pair;
	} else {
		ssdfs_debug_btree_search_object(search);

		search->request.type = SSDFS_BTREE_SEARCH_CHANGE_ITEM;

		err = ssdfs_btree_change_item(&tree->generic_tree, search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to change PEB2time set in the tree: "
				  "err %d\n", err);
			goto finish_delete_peb2time_pair;
		}
	}

	atomic_set(&tree->state, SSDFS_SNAPSHOTS_BTREE_DIRTY);

	ssdfs_btree_search_forget_parent_node(search);
	ssdfs_btree_search_forget_child_node(search);

	snapshots_count = atomic64_read(&tree->snapshots_count);

	if (snapshots_count == 0) {
		/*
		 * The last PEB2time set has been deleted.
		 * It is the expected result of releasing
		 * the last PEB when all snapshots are deleted.
		 */
		SSDFS_DBG("tree is empty now\n");
		goto finish_delete_peb2time_pair;
	} else if (snapshots_count < 0) {
		err = -ERANGE;
		SSDFS_WARN("invalid snapshots_count %lld\n",
			   snapshots_count);
		atomic_set(&tree->state, SSDFS_SNAPSHOTS_BTREE_CORRUPTED);
		goto finish_delete_peb2time_pair;
	}

finish_delete_peb2time_pair:
	up_write(&tree->lock);

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	ssdfs_debug_snapshots_btree_object(tree);

	return err;
}

/*
 * ssdfs_snapshots_btree_delete_all() - delete all snapshots in the tree
 * @tree: snapshots tree
 *
 * This method tries to delete all snapshots in the tree.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshots_btree_delete_all(struct ssdfs_snapshots_btree_info *tree)
{
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree);
#endif /* CONFIG_SSDFS_DEBUG */

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("tree %p\n", tree);
#else
	SSDFS_DBG("tree %p\n", tree);
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	switch (atomic_read(&tree->state)) {
	case SSDFS_SNAPSHOTS_BTREE_CREATED:
	case SSDFS_SNAPSHOTS_BTREE_INITIALIZED:
	case SSDFS_SNAPSHOTS_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid snapshots tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	down_write(&tree->lock);
	err = ssdfs_btree_delete_all(&tree->generic_tree);
	if (!err)
		atomic64_set(&tree->snapshots_count, 0);
	up_write(&tree->lock);

	if (unlikely(err)) {
		SSDFS_ERR("fail to delete the all snapshots: "
			  "err %d\n",
			  err);
	}

#ifdef CONFIG_SSDFS_TRACK_API_CALL
	SSDFS_ERR("finished\n");
#endif /* CONFIG_SSDFS_TRACK_API_CALL */

	return err;
}

/******************************************************************************
 *             SPECIALIZED SNAPSHOTS BTREE DESCRIPTOR OPERATIONS              *
 ******************************************************************************/

/*
 * ssdfs_snapshots_btree_desc_init() - specialized btree descriptor init
 * @fsi: pointer on shared file system object
 * @tree: pointer on inodes btree object
 */
static
int ssdfs_snapshots_btree_desc_init(struct ssdfs_fs_info *fsi,
				    struct ssdfs_btree *tree)
{
	struct ssdfs_btree_descriptor *desc;
	u32 erasesize;
	u32 node_size;
	size_t snapshot_desc_size = sizeof(struct ssdfs_snapshot);
	u16 item_size;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !tree);
	BUG_ON(!rwsem_is_locked(&fsi->volume_sem));

	SSDFS_DBG("fsi %p, tree %p\n",
		  fsi, tree);
#endif /* CONFIG_SSDFS_DEBUG */

	erasesize = fsi->erasesize;

	desc = &fsi->vs->snapshots_btree.desc;

	if (le32_to_cpu(desc->magic) != SSDFS_SNAPSHOTS_BTREE_MAGIC) {
		err = -EIO;
		SSDFS_ERR("invalid magic %#x\n",
			  le32_to_cpu(desc->magic));
		goto finish_btree_desc_init;
	}

	/* TODO: check flags */

	if (desc->type != SSDFS_SNAPSHOTS_BTREE) {
		err = -EIO;
		SSDFS_ERR("invalid btree type %#x\n",
			  desc->type);
		goto finish_btree_desc_init;
	}

	node_size = 1 << desc->log_node_size;
	if (node_size < SSDFS_4KB || node_size > erasesize) {
		err = -EIO;
		SSDFS_ERR("invalid node size: "
			  "log_node_size %u, node_size %u, erasesize %u\n",
			  desc->log_node_size,
			  node_size, erasesize);
		goto finish_btree_desc_init;
	}

	item_size = le16_to_cpu(desc->item_size);

	if (item_size != snapshot_desc_size) {
		err = -EIO;
		SSDFS_ERR("invalid item size %u\n",
			  item_size);
		goto finish_btree_desc_init;
	}

	if (le16_to_cpu(desc->index_area_min_size) !=
					(4 * snapshot_desc_size)) {
		err = -EIO;
		SSDFS_ERR("invalid index_area_min_size %u\n",
			  le16_to_cpu(desc->index_area_min_size));
		goto finish_btree_desc_init;
	}

	err = ssdfs_btree_desc_init(fsi, tree, desc, (u8)item_size, item_size);

finish_btree_desc_init:
	if (unlikely(err)) {
		SSDFS_ERR("fail to init btree descriptor: err %d\n",
			  err);
	}

	return err;
}

/*
 * ssdfs_snapshots_btree_desc_flush() - specialized btree's descriptor flush
 * @tree: pointer on inodes btree object
 */
static
int ssdfs_snapshots_btree_desc_flush(struct ssdfs_btree *tree)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_btree_descriptor desc;
	size_t snapshot_desc_size = sizeof(struct ssdfs_snapshot);
	u32 erasesize;
	u32 node_size;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !tree->fsi);
	BUG_ON(!rwsem_is_locked(&tree->fsi->volume_sem));

	SSDFS_DBG("owner_ino %llu, type %#x, state %#x\n",
		  tree->owner_ino, tree->type,
		  atomic_read(&tree->state));
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = tree->fsi;

	memset(&desc, 0xFF, sizeof(struct ssdfs_btree_descriptor));

	desc.magic = cpu_to_le32(SSDFS_SNAPSHOTS_BTREE_MAGIC);
	desc.item_size = cpu_to_le16(snapshot_desc_size);

	err = ssdfs_btree_desc_flush(tree, &desc);
	if (unlikely(err)) {
		SSDFS_ERR("invalid btree descriptor: err %d\n",
			  err);
		return err;
	}

	if (desc.type != SSDFS_SNAPSHOTS_BTREE) {
		SSDFS_ERR("invalid btree type %#x\n",
			  desc.type);
		return -ERANGE;
	}

	erasesize = fsi->erasesize;
	node_size = 1 << desc.log_node_size;

	if (node_size < SSDFS_4KB || node_size > erasesize) {
		SSDFS_ERR("invalid node size: "
			  "log_node_size %u, node_size %u, erasesize %u\n",
			  desc.log_node_size,
			  node_size, erasesize);
		return -ERANGE;
	}

	if (le16_to_cpu(desc.index_area_min_size) != (4 * snapshot_desc_size)) {
		SSDFS_ERR("invalid index_area_min_size %u\n",
			  le16_to_cpu(desc.index_area_min_size));
		return -ERANGE;
	}

	ssdfs_memcpy(&fsi->vs->snapshots_btree.desc,
		     0, sizeof(struct ssdfs_btree_descriptor),
		     &desc,
		     0, sizeof(struct ssdfs_btree_descriptor),
		     sizeof(struct ssdfs_btree_descriptor));

	return 0;
}

/******************************************************************************
 *                   SPECIALIZED SNAPSHOTS BTREE OPERATIONS                   *
 ******************************************************************************/

/*
 * ssdfs_snapshots_btree_create_root_node() - specialized root node creation
 * @fsi: pointer on shared file system object
 * @node: pointer on node object [out]
 */
static
int ssdfs_snapshots_btree_create_root_node(struct ssdfs_fs_info *fsi,
					   struct ssdfs_btree_node *node)
{
	struct ssdfs_btree_inline_root_node *root_node;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !fsi->vs || !node);
	BUG_ON(!rwsem_is_locked(&fsi->volume_sem));

	SSDFS_DBG("fsi %p, node %p\n",
		  fsi, node);
#endif /* CONFIG_SSDFS_DEBUG */

	root_node = &fsi->vs->snapshots_btree.root_node;
	err = ssdfs_btree_create_root_node(node, root_node);
	if (unlikely(err)) {
		SSDFS_ERR("fail to create root node: err %d\n",
			  err);
	}

	return err;
}

/*
 * ssdfs_snapshots_btree_pre_flush_root_node() - specialized root node pre-flush
 * @node: pointer on node object
 */
static
int ssdfs_snapshots_btree_pre_flush_root_node(struct ssdfs_btree_node *node)
{
	struct ssdfs_btree *tree;
	struct ssdfs_state_bitmap *bmap;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node);

	SSDFS_DBG("node_id %u, state %#x\n",
		  node->node_id, atomic_read(&node->state));
#endif /* CONFIG_SSDFS_DEBUG */

	switch (atomic_read(&node->state)) {
	case SSDFS_BTREE_NODE_DIRTY:
		/* expected state */
		break;

	case SSDFS_BTREE_NODE_INITIALIZED:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("node %u is clean\n",
			  node->node_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;

	case SSDFS_BTREE_NODE_CORRUPTED:
		SSDFS_WARN("node %u is corrupted\n",
			   node->node_id);
		down_read(&node->bmap_array.lock);
		bmap = &node->bmap_array.bmap[SSDFS_BTREE_NODE_DIRTY_BMAP];
		spin_lock(&bmap->lock);
		bitmap_clear(bmap->ptr, 0, node->bmap_array.bits_count);
		spin_unlock(&bmap->lock);
		up_read(&node->bmap_array.lock);
		clear_ssdfs_btree_node_dirty(node);
		return -EFAULT;

	default:
		SSDFS_ERR("invalid node state %#x\n",
			  atomic_read(&node->state));
		return -ERANGE;
	}

	tree = node->tree;
	if (!tree) {
		SSDFS_ERR("node hasn't pointer on tree\n");
		return -ERANGE;
	}

	if (tree->type != SSDFS_SNAPSHOTS_BTREE) {
		SSDFS_WARN("invalid tree type %#x\n",
			   tree->type);
		return -ERANGE;
	}

	down_write(&node->full_lock);
	down_write(&node->header_lock);

	err = ssdfs_btree_pre_flush_root_node(node);
	if (unlikely(err)) {
		SSDFS_ERR("fail to pre-flush root node: "
			  "node_id %u, err %d\n",
			  node->node_id, err);
	}

	up_write(&node->header_lock);
	up_write(&node->full_lock);

	return err;
}

/*
 * ssdfs_snapshots_btree_flush_root_node() - specialized root node flush
 * @node: pointer on node object
 */
static
int ssdfs_snapshots_btree_flush_root_node(struct ssdfs_btree_node *node)
{
	struct ssdfs_btree_inline_root_node *root_node;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !node->tree || !node->tree->fsi);
	BUG_ON(!rwsem_is_locked(&node->tree->fsi->volume_sem));

	SSDFS_DBG("node_id %u, state %#x\n",
		  node->node_id, atomic_read(&node->state));
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_ssdfs_btree_node_dirty(node)) {
		SSDFS_WARN("node %u is not dirty\n",
			   node->node_id);
		return 0;
	}

	root_node = &node->tree->fsi->vs->snapshots_btree.root_node;
	ssdfs_btree_flush_root_node(node, root_node);

	return 0;
}

/*
 * ssdfs_snapshots_btree_create_node() - specialized node creation
 * @node: pointer on node object
 */
static
int ssdfs_snapshots_btree_create_node(struct ssdfs_btree_node *node)
{
	struct ssdfs_btree *tree;
	void *addr[SSDFS_BTREE_NODE_BMAP_COUNT];
	size_t hdr_size = sizeof(struct ssdfs_snapshots_btree_node_header);
	u32 node_size;
	u32 items_area_size = 0;
	u16 item_size = 0;
	u16 index_size = 0;
	u16 index_area_min_size;
	u16 items_capacity = 0;
	u16 index_capacity = 0;
	u32 index_area_size = 0;
	size_t bmap_bytes;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !node->tree);
	WARN_ON(atomic_read(&node->state) != SSDFS_BTREE_NODE_CREATED);

	SSDFS_DBG("node_id %u, state %#x\n",
		  node->node_id, atomic_read(&node->state));
#endif /* CONFIG_SSDFS_DEBUG */

	tree = node->tree;
	node_size = tree->node_size;
	index_area_min_size = tree->index_area_min_size;

	node->node_ops = &ssdfs_snapshots_btree_node_ops;

	switch (atomic_read(&node->type)) {
	case SSDFS_BTREE_INDEX_NODE:
		switch (atomic_read(&node->index_area.state)) {
		case SSDFS_BTREE_NODE_INDEX_AREA_EXIST:
			/* expected state */
			break;

		default:
			SSDFS_ERR("invalid index area's state %#x\n",
				  atomic_read(&node->items_area.state));
			return -ERANGE;
		}

		switch (atomic_read(&node->items_area.state)) {
		case SSDFS_BTREE_NODE_AREA_ABSENT:
			/* expected state */
			break;

		default:
			SSDFS_ERR("invalid items area's state %#x\n",
				  atomic_read(&node->items_area.state));
			return -ERANGE;
		}
		break;

	case SSDFS_BTREE_HYBRID_NODE:
		switch (atomic_read(&node->index_area.state)) {
		case SSDFS_BTREE_NODE_INDEX_AREA_EXIST:
			/* expected state */
			break;

		default:
			SSDFS_ERR("invalid index area's state %#x\n",
				  atomic_read(&node->items_area.state));
			return -ERANGE;
		}

		switch (atomic_read(&node->items_area.state)) {
		case SSDFS_BTREE_NODE_ITEMS_AREA_EXIST:
			/* expected state */
			break;

		default:
			SSDFS_ERR("invalid items area's state %#x\n",
				  atomic_read(&node->items_area.state));
			return -ERANGE;
		}
		break;

	case SSDFS_BTREE_LEAF_NODE:
		switch (atomic_read(&node->index_area.state)) {
		case SSDFS_BTREE_NODE_AREA_ABSENT:
			/* expected state */
			break;

		default:
			SSDFS_ERR("invalid index area's state %#x\n",
				  atomic_read(&node->items_area.state));
			return -ERANGE;
		}

		switch (atomic_read(&node->items_area.state)) {
		case SSDFS_BTREE_NODE_ITEMS_AREA_EXIST:
			/* expected state */
			break;

		default:
			SSDFS_ERR("invalid items area's state %#x\n",
				  atomic_read(&node->items_area.state));
			return -ERANGE;
		}
		break;

	default:
		SSDFS_WARN("invalid node type %#x\n",
			   atomic_read(&node->type));
		return -ERANGE;
	}

	down_write(&node->header_lock);
	down_write(&node->bmap_array.lock);

	switch (atomic_read(&node->type)) {
	case SSDFS_BTREE_INDEX_NODE:
		node->index_area.offset = (u32)hdr_size;
		node->index_area.area_size = node_size - hdr_size;

		index_area_size = node->index_area.area_size;
		index_size = node->index_area.index_size;

		node->index_area.index_capacity = index_area_size / index_size;
		index_capacity = node->index_area.index_capacity;

		node->bmap_array.index_start_bit =
			SSDFS_BTREE_NODE_HEADER_INDEX + 1;
		node->bmap_array.item_start_bit =
			node->bmap_array.index_start_bit + index_capacity;
		break;

	case SSDFS_BTREE_HYBRID_NODE:
		node->index_area.offset = (u32)hdr_size;

		if (index_area_min_size == 0 ||
		    index_area_min_size >= (node_size - hdr_size)) {
			err = -ERANGE;
			SSDFS_ERR("invalid index area desc: "
				  "index_area_min_size %u, "
				  "node_size %u, hdr_size %zu\n",
				  index_area_min_size,
				  node_size, hdr_size);
			goto finish_create_node;
		}

		node->index_area.area_size = index_area_min_size;

		index_area_size = node->index_area.area_size;
		index_size = node->index_area.index_size;
		node->index_area.index_capacity = index_area_size / index_size;
		index_capacity = node->index_area.index_capacity;

		node->items_area.offset = node->index_area.offset +
						node->index_area.area_size;

		if (node->items_area.offset >= node_size) {
			err = -ERANGE;
			SSDFS_ERR("invalid items area desc: "
				  "area_offset %u, node_size %u\n",
				  node->items_area.offset,
				  node_size);
			goto finish_create_node;
		}

		node->items_area.area_size = node_size -
						node->items_area.offset;
		node->items_area.free_space = node->items_area.area_size;
		node->items_area.item_size = tree->item_size;
		node->items_area.min_item_size = tree->min_item_size;
		node->items_area.max_item_size = tree->max_item_size;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("node_size %u, hdr_size %zu, free_space %u\n",
			  node_size, hdr_size,
			  node->items_area.free_space);
#endif /* CONFIG_SSDFS_DEBUG */

		items_area_size = node->items_area.area_size;
		item_size = node->items_area.item_size;

		node->items_area.items_count = 0;
		node->items_area.items_capacity = items_area_size / item_size;
		items_capacity = node->items_area.items_capacity;

		if (node->items_area.items_capacity == 0) {
			err = -ERANGE;
			SSDFS_ERR("items area's capacity %u\n",
				  node->items_area.items_capacity);
			goto finish_create_node;
		}

		node->items_area.end_hash = node->items_area.start_hash +
					    node->items_area.items_capacity - 1;

		node->bmap_array.index_start_bit =
			SSDFS_BTREE_NODE_HEADER_INDEX + 1;
		node->bmap_array.item_start_bit =
			node->bmap_array.index_start_bit + index_capacity;
		break;

	case SSDFS_BTREE_LEAF_NODE:
		node->items_area.offset = (u32)hdr_size;
		node->items_area.area_size = node_size - hdr_size;
		node->items_area.free_space = node->items_area.area_size;
		node->items_area.item_size = tree->item_size;
		node->items_area.min_item_size = tree->min_item_size;
		node->items_area.max_item_size = tree->max_item_size;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("node_size %u, hdr_size %zu, free_space %u\n",
			  node_size, hdr_size,
			  node->items_area.free_space);
#endif /* CONFIG_SSDFS_DEBUG */

		items_area_size = node->items_area.area_size;
		item_size = node->items_area.item_size;

		node->items_area.items_count = 0;
		node->items_area.items_capacity = items_area_size / item_size;
		items_capacity = node->items_area.items_capacity;

		node->items_area.end_hash = node->items_area.start_hash +
					    node->items_area.items_capacity - 1;

		node->bmap_array.item_start_bit =
				SSDFS_BTREE_NODE_HEADER_INDEX + 1;
		break;

	default:
		err = -ERANGE;
		SSDFS_WARN("invalid node type %#x\n",
			   atomic_read(&node->type));
		goto finish_create_node;
	}

	node->bmap_array.bits_count = index_capacity + items_capacity + 1;

	if (item_size > 0)
		items_capacity = node_size / item_size;
	else
		items_capacity = 0;

	if (index_size > 0)
		index_capacity = node_size / index_size;
	else
		index_capacity = 0;

	bmap_bytes = index_capacity + items_capacity + 1;
	bmap_bytes += BITS_PER_LONG + (BITS_PER_LONG - 1);
	bmap_bytes /= BITS_PER_BYTE;

	node->bmap_array.bmap_bytes = bmap_bytes;

	if (bmap_bytes == 0 || bmap_bytes > SSDFS_SNAPSHOTS_BMAP_SIZE) {
		err = -EIO;
		SSDFS_ERR("invalid bmap_bytes %zu\n",
			  bmap_bytes);
		goto finish_create_node;
	}

	node->raw.snapshots_header.snapshots_count = cpu_to_le32(0);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("node_id %u, snapshots_count %u\n",
		  node->node_id,
		  le32_to_cpu(node->raw.snapshots_header.snapshots_count));
	SSDFS_DBG("items_count %u, items_capacity %u, "
		  "start_hash %llx, end_hash %llx\n",
		  node->items_area.items_count,
		  node->items_area.items_capacity,
		  node->items_area.start_hash,
		  node->items_area.end_hash);
	SSDFS_DBG("index_count %u, index_capacity %u, "
		  "start_hash %llx, end_hash %llx\n",
		  node->index_area.index_count,
		  node->index_area.index_capacity,
		  node->index_area.start_hash,
		  node->index_area.end_hash);
#endif /* CONFIG_SSDFS_DEBUG */

finish_create_node:
	up_write(&node->bmap_array.lock);
	up_write(&node->header_lock);

	if (unlikely(err))
		return err;

	err = ssdfs_btree_node_allocate_bmaps(addr, bmap_bytes);
	if (unlikely(err)) {
		SSDFS_ERR("fail to allocate node's bitmaps: "
			  "bmap_bytes %zu, err %d\n",
			  bmap_bytes, err);
		return err;
	}

	down_write(&node->bmap_array.lock);
	for (i = 0; i < SSDFS_BTREE_NODE_BMAP_COUNT; i++) {
		spin_lock(&node->bmap_array.bmap[i].lock);
		node->bmap_array.bmap[i].ptr = addr[i];
		addr[i] = NULL;
		spin_unlock(&node->bmap_array.bmap[i].lock);
	}
	up_write(&node->bmap_array.lock);

	err = ssdfs_btree_node_allocate_content_space(node, node_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to allocate content space: "
			  "node_size %u, err %d\n",
			  node_size, err);
		return err;
	}

	ssdfs_debug_btree_node_object(node);

	return err;
}

/*
 * ssdfs_snapshots_btree_init_node() - init snapshots tree's node
 * @node: pointer on node object
 *
 * This method tries to init the node of snapshots btree.
 *
 *       It makes sense to allocate the bitmap with taking into
 *       account that we will resize the node. So, it needs
 *       to allocate the index area in bitmap is equal to
 *       the whole node and items area is equal to the whole node.
 *       This technique provides opportunity not to resize or
 *       to shift the content of the bitmap.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - unable to allocate memory.
 * %-ERANGE     - internal error.
 * %-EIO        - invalid node's header content
 */
static
int ssdfs_snapshots_btree_init_node(struct ssdfs_btree_node *node)
{
	struct ssdfs_btree *tree;
	struct ssdfs_snapshots_btree_info *tree_info = NULL;
	struct ssdfs_snapshots_btree_node_header *hdr;
	size_t hdr_size = sizeof(struct ssdfs_snapshots_btree_node_header);
	void *addr[SSDFS_BTREE_NODE_BMAP_COUNT];
	struct folio *folio;
	void *kaddr;
	u64 start_hash, end_hash;
	u32 node_size;
	u16 item_size;
	u32 snapshots_count;
	u16 items_capacity;
	u32 items_count;
	u16 free_space = 0;
	u32 calculated_used_space;
	u16 flags;
	u8 index_size;
	u32 index_area_size = 0;
	u16 index_capacity = 0;
	size_t bmap_bytes;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node);

	SSDFS_DBG("node_id %u, state %#x\n",
		  node->node_id, atomic_read(&node->state));
#endif /* CONFIG_SSDFS_DEBUG */

	tree = node->tree;
	if (!tree) {
		SSDFS_ERR("node hasn't pointer on tree\n");
		return -ERANGE;
	}

	if (node->tree->type == SSDFS_SNAPSHOTS_BTREE)
		tree_info = container_of(tree,
					 struct ssdfs_snapshots_btree_info,
					 generic_tree);
	else {
		SSDFS_ERR("invalid tree type %#x\n",
			  node->tree->type);
		return -ERANGE;
	}

	if (atomic_read(&node->state) != SSDFS_BTREE_NODE_CONTENT_PREPARED) {
		SSDFS_WARN("fail to init node: id %u, state %#x\n",
			   node->node_id, atomic_read(&node->state));
		return -ERANGE;
	}

	down_read(&node->full_lock);

	if (node->content.count == 0) {
		err = -ERANGE;
		SSDFS_ERR("empty node's content: id %u\n",
			  node->node_id);
		goto finish_init_node;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(folio_batch_count(&node->content.blocks[0].batch) == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	folio = node->content.blocks[0].batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	kaddr = kmap_local_folio(folio, 0);

	hdr = (struct ssdfs_snapshots_btree_node_header *)kaddr;

	if (!is_csum_valid(&hdr->node.check, hdr, hdr_size)) {
		err = -EIO;
		SSDFS_ERR("invalid checksum: node_id %u\n",
			  node->node_id);
		goto finish_init_operation;
	}

	if (le32_to_cpu(hdr->node.magic.common) != SSDFS_SUPER_MAGIC ||
	    le16_to_cpu(hdr->node.magic.key) != SSDFS_SNAPSHOTS_BNODE_MAGIC) {
		err = -EIO;
		SSDFS_ERR("invalid magic: common %#x, key %#x\n",
			  le32_to_cpu(hdr->node.magic.common),
			  le16_to_cpu(hdr->node.magic.key));
		goto finish_init_operation;
	}

	down_write(&node->header_lock);

	ssdfs_memcpy(&node->raw.snapshots_header, 0, hdr_size,
		     hdr, 0, hdr_size,
		     hdr_size);

	err = ssdfs_btree_init_node(node, &hdr->node,
				    hdr_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to init node: id %u, err %d\n",
			  node->node_id, err);
		goto finish_header_init;
	}

	flags = atomic_read(&node->flags);

	start_hash = le64_to_cpu(hdr->node.start_hash);
	end_hash = le64_to_cpu(hdr->node.end_hash);
	node_size = 1 << hdr->node.log_node_size;
	index_size = hdr->node.index_size;
	item_size = hdr->node.min_item_size;
	items_capacity = le16_to_cpu(hdr->node.items_capacity);
	snapshots_count = le32_to_cpu(hdr->snapshots_count);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_hash %llx, end_hash %llx, "
		  "items_capacity %u, snapshots_count %u\n",
		  start_hash, end_hash,
		  items_capacity, snapshots_count);
#endif /* CONFIG_SSDFS_DEBUG */

	if (item_size == 0 || node_size % item_size) {
		err = -EIO;
		SSDFS_ERR("invalid size: item_size %u, node_size %u\n",
			  item_size, node_size);
		goto finish_header_init;
	}

	if (item_size != sizeof(struct ssdfs_snapshot)) {
		err = -EIO;
		SSDFS_ERR("invalid item_size: "
			  "size %u, expected size %zu\n",
			  item_size,
			  sizeof(struct ssdfs_snapshot));
		goto finish_header_init;
	}

	calculated_used_space = hdr_size;
	calculated_used_space += snapshots_count * item_size;

	if (flags & SSDFS_BTREE_NODE_HAS_INDEX_AREA) {
		index_area_size = 1 << hdr->node.log_index_area_size;
		calculated_used_space += index_area_size;
	}

	switch (atomic_read(&node->type)) {
	case SSDFS_BTREE_ROOT_NODE:
		/* do nothing */
		break;

	case SSDFS_BTREE_INDEX_NODE:
		if (flags & SSDFS_BTREE_NODE_HAS_INDEX_AREA) {
			if (index_area_size != node->node_size) {
				err = -EIO;
				SSDFS_ERR("invalid index area's size: "
					  "node_id %u, index_area_size %u, "
					  "node_size %u\n",
					  node->node_id,
					  index_area_size,
					  node->node_size);
				goto finish_header_init;
			}

			calculated_used_space -= hdr_size;
		} else {
			err = -EIO;
			SSDFS_ERR("invalid set of flags: "
				  "node_id %u, flags %#x\n",
				  node->node_id, flags);
			goto finish_header_init;
		}

		free_space = 0;
		break;

	case SSDFS_BTREE_HYBRID_NODE:
		if (flags & SSDFS_BTREE_NODE_HAS_INDEX_AREA) {
			/*
			 * expected state
			 */
		} else {
			err = -EIO;
			SSDFS_ERR("invalid set of flags: "
				  "node_id %u, flags %#x\n",
				  node->node_id, flags);
			goto finish_header_init;
		}
		/* FALLTHRU */
		fallthrough;
	case SSDFS_BTREE_LEAF_NODE:
		if (snapshots_count > 0 &&
		    (start_hash >= U64_MAX || end_hash >= U64_MAX)) {
			err = -EIO;
			SSDFS_ERR("invalid hash range: "
				  "start_hash %llx, end_hash %llx\n",
				  start_hash, end_hash);
			goto finish_header_init;
		}

		if (item_size == 0 || node_size % item_size) {
			err = -EIO;
			SSDFS_ERR("invalid size: item_size %u, node_size %u\n",
				  item_size, node_size);
			goto finish_header_init;
		}

		if (item_size != sizeof(struct ssdfs_snapshot)) {
			err = -EIO;
			SSDFS_ERR("invalid item_size: "
				  "size %u, expected size %zu\n",
				  item_size,
				  sizeof(struct ssdfs_snapshot));
			goto finish_header_init;
		}

		if (items_capacity == 0 ||
		    items_capacity > (node_size / item_size)) {
			err = -EIO;
			SSDFS_ERR("invalid items_capacity %u\n",
				  items_capacity);
			goto finish_header_init;
		}

		if (snapshots_count > items_capacity) {
			err = -EIO;
			SSDFS_ERR("items_capacity %u != snapshots_count %u\n",
				  items_capacity,
				  snapshots_count);
			goto finish_header_init;
		}

		free_space =
			(u32)(items_capacity - snapshots_count) * item_size;
		if (free_space > node->items_area.area_size) {
			err = -EIO;
			SSDFS_ERR("free_space %u > area_size %u\n",
				  free_space,
				  node->items_area.area_size);
			goto finish_header_init;
		}
		break;

	default:
		BUG();
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("free_space %u, index_area_size %u, "
		  "hdr_size %zu, snapshots_count %u, "
		  "item_size %u\n",
		  free_space, index_area_size, hdr_size,
		  snapshots_count, item_size);
#endif /* CONFIG_SSDFS_DEBUG */

	if (free_space != (node_size - calculated_used_space)) {
		err = -EIO;
		SSDFS_ERR("free_space %u, node_size %u, "
			  "calculated_used_space %u\n",
			  free_space, node_size,
			  calculated_used_space);
		goto finish_header_init;
	}

	node->items_area.free_space = free_space;
	node->items_area.items_count = (u16)snapshots_count;
	node->items_area.items_capacity = items_capacity;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("items_count %u, items_capacity %u, "
		  "start_hash %llx, end_hash %llx\n",
		  node->items_area.items_count,
		  node->items_area.items_capacity,
		  node->items_area.start_hash,
		  node->items_area.end_hash);
	SSDFS_DBG("index_count %u, index_capacity %u, "
		  "start_hash %llx, end_hash %llx\n",
		  node->index_area.index_count,
		  node->index_area.index_capacity,
		  node->index_area.start_hash,
		  node->index_area.end_hash);
#endif /* CONFIG_SSDFS_DEBUG */

finish_header_init:
	up_write(&node->header_lock);

	if (unlikely(err))
		goto finish_init_operation;

	items_count = node_size / item_size;

	if (item_size > 0)
		items_capacity = node_size / item_size;
	else
		items_capacity = 0;

	if (index_size > 0)
		index_capacity = node_size / index_size;
	else
		index_capacity = 0;

	bmap_bytes = index_capacity + items_capacity + 1;
	bmap_bytes += BITS_PER_LONG + (BITS_PER_LONG - 1);
	bmap_bytes /= BITS_PER_BYTE;

	if (bmap_bytes == 0 || bmap_bytes > SSDFS_SNAPSHOTS_BMAP_SIZE) {
		err = -EIO;
		SSDFS_ERR("invalid bmap_bytes %zu\n",
			  bmap_bytes);
		goto finish_init_operation;
	}

	err = ssdfs_btree_node_allocate_bmaps(addr, bmap_bytes);
	if (unlikely(err)) {
		SSDFS_ERR("fail to allocate node's bitmaps: "
			  "bmap_bytes %zu, err %d\n",
			  bmap_bytes, err);
		goto finish_init_operation;
	}

	down_write(&node->bmap_array.lock);

	if (flags & SSDFS_BTREE_NODE_HAS_INDEX_AREA) {
		node->bmap_array.index_start_bit =
			SSDFS_BTREE_NODE_HEADER_INDEX + 1;
		/*
		 * Reserve the whole node space as
		 * potential space for indexes.
		 */
		index_capacity = node_size / index_size;
		node->bmap_array.item_start_bit =
			node->bmap_array.index_start_bit + index_capacity;
	} else if (flags & SSDFS_BTREE_NODE_HAS_ITEMS_AREA) {
		node->bmap_array.item_start_bit =
				SSDFS_BTREE_NODE_HEADER_INDEX + 1;
	} else
		BUG();

	node->bmap_array.bits_count = index_capacity + items_capacity + 1;
	node->bmap_array.bmap_bytes = bmap_bytes;

	ssdfs_btree_node_init_bmaps(node, addr);

	spin_lock(&node->bmap_array.bmap[SSDFS_BTREE_NODE_ALLOC_BMAP].lock);
	bitmap_set(node->bmap_array.bmap[SSDFS_BTREE_NODE_ALLOC_BMAP].ptr,
		   0, snapshots_count);
	spin_unlock(&node->bmap_array.bmap[SSDFS_BTREE_NODE_ALLOC_BMAP].lock);

	up_write(&node->bmap_array.lock);
finish_init_operation:
	kunmap_local(kaddr);

	if (unlikely(err))
		goto finish_init_node;

	atomic64_add((u64)snapshots_count, &tree_info->snapshots_count);

finish_init_node:
	up_read(&node->full_lock);

	ssdfs_debug_btree_node_object(node);

	return err;
}

static
void ssdfs_snapshots_btree_destroy_node(struct ssdfs_btree_node *node)
{
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("operation is unavailable\n");
#endif /* CONFIG_SSDFS_DEBUG */
}

/*
 * ssdfs_snapshots_btree_add_node() - add node into snapshots btree
 * @node: pointer on node object
 *
 * This method tries to finish addition of node into snapshots btree.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_snapshots_btree_add_node(struct ssdfs_btree_node *node)
{
	struct ssdfs_btree *tree;
	int type;
	u16 items_capacity = 0;
	u64 start_hash = U64_MAX;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node);

	SSDFS_DBG("node_id %u, state %#x\n",
		  node->node_id, atomic_read(&node->state));
#endif /* CONFIG_SSDFS_DEBUG */

	switch (atomic_read(&node->state)) {
	case SSDFS_BTREE_NODE_CREATED:
	case SSDFS_BTREE_NODE_INITIALIZED:
	case SSDFS_BTREE_NODE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_WARN("invalid node: id %u, state %#x\n",
			   node->node_id, atomic_read(&node->state));
		return -ERANGE;
	}

	type = atomic_read(&node->type);

	switch (type) {
	case SSDFS_BTREE_INDEX_NODE:
	case SSDFS_BTREE_HYBRID_NODE:
	case SSDFS_BTREE_LEAF_NODE:
		/* expected states */
		break;

	default:
		SSDFS_WARN("invalid node type %#x\n", type);
		return -ERANGE;
	};

	tree = node->tree;
	if (!tree) {
		SSDFS_ERR("node hasn't pointer on tree\n");
		return -ERANGE;
	}

	down_read(&node->header_lock);

	switch (atomic_read(&node->items_area.state)) {
	case SSDFS_BTREE_NODE_ITEMS_AREA_EXIST:
		items_capacity = node->items_area.items_capacity;
		start_hash = node->items_area.start_hash;
		break;
	default:
		items_capacity = 0;
		break;
	};

	if (items_capacity == 0) {
		if (type == SSDFS_BTREE_LEAF_NODE ||
		    type == SSDFS_BTREE_HYBRID_NODE) {
			err = -ERANGE;
			SSDFS_ERR("invalid node state: "
				  "type %#x, items_capacity %u\n",
				  type, items_capacity);
			goto finish_add_node;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("node_id %u, snapshots_count %u\n",
		  node->node_id,
		  le32_to_cpu(node->raw.snapshots_header.snapshots_count));
	SSDFS_DBG("items_count %u, items_capacity %u, "
		  "start_hash %llx, end_hash %llx\n",
		  node->items_area.items_count,
		  node->items_area.items_capacity,
		  node->items_area.start_hash,
		  node->items_area.end_hash);
	SSDFS_DBG("index_count %u, index_capacity %u, "
		  "start_hash %llx, end_hash %llx\n",
		  node->index_area.index_count,
		  node->index_area.index_capacity,
		  node->index_area.start_hash,
		  node->index_area.end_hash);
#endif /* CONFIG_SSDFS_DEBUG */

finish_add_node:
	up_read(&node->header_lock);

	ssdfs_debug_btree_node_object(node);

	if (err)
		return err;

	err = ssdfs_btree_update_parent_node_pointer(tree, node);
	if (unlikely(err)) {
		SSDFS_ERR("fail to update parent pointer: "
			  "node_id %u, err %d\n",
			  node->node_id, err);
		return err;
	}

	return 0;
}

static
int ssdfs_snapshots_btree_delete_node(struct ssdfs_btree_node *node)
{
	/* TODO: implement */
	SSDFS_DBG("TODO: implement\n");
	return 0;

/*
 * TODO: it needs to add special free space descriptor in the
 *       index area for the case of deleted nodes. Code of
 *       allocation of new items should create empty node
 *       with completely free items during passing through
 *       index level.
 */



/*
 * TODO: node can be really deleted/invalidated. But index
 *       area should contain index for deleted node with
 *       special flag. In this case it will be clear that
 *       we have some capacity without real node allocation.
 *       If some item will be added in the node then node
 *       has to be allocated. It means that if you delete
 *       a node then index hierachy will be the same without
 *       necessity to delete or modify it.
 */
}

/*
 * ssdfs_snapshots_btree_pre_flush_node() - pre-flush node's header
 * @node: pointer on node object
 *
 * This method tries to flush node's header.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 */
static
int ssdfs_snapshots_btree_pre_flush_node(struct ssdfs_btree_node *node)
{
	struct ssdfs_snapshots_btree_node_header snapshots_header;
	size_t hdr_size = sizeof(struct ssdfs_snapshots_btree_node_header);
	struct ssdfs_btree *tree;
	struct ssdfs_snapshots_btree_info *tree_info = NULL;
	struct ssdfs_state_bitmap *bmap;
	struct folio *folio;
	u16 items_count;
	u32 items_area_size;
	u32 snapshots_count;
	u32 used_space;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node);

	SSDFS_DBG("node_id %u, state %#x\n",
		  node->node_id, atomic_read(&node->state));

	ssdfs_debug_btree_node_object(node);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (atomic_read(&node->state)) {
	case SSDFS_BTREE_NODE_DIRTY:
		/* expected state */
		break;

	case SSDFS_BTREE_NODE_INITIALIZED:
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("node %u is clean\n",
			  node->node_id);
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;

	case SSDFS_BTREE_NODE_CORRUPTED:
		SSDFS_WARN("node %u is corrupted\n",
			   node->node_id);
		down_read(&node->bmap_array.lock);
		bmap = &node->bmap_array.bmap[SSDFS_BTREE_NODE_DIRTY_BMAP];
		spin_lock(&bmap->lock);
		bitmap_clear(bmap->ptr, 0, node->bmap_array.bits_count);
		spin_unlock(&bmap->lock);
		up_read(&node->bmap_array.lock);
		clear_ssdfs_btree_node_dirty(node);
		return -EFAULT;

	default:
		SSDFS_ERR("invalid node state %#x\n",
			  atomic_read(&node->state));
		return -ERANGE;
	}

	tree = node->tree;
	if (!tree) {
		SSDFS_ERR("node hasn't pointer on tree\n");
		return -ERANGE;
	}

	if (tree->type != SSDFS_SNAPSHOTS_BTREE) {
		SSDFS_WARN("invalid tree type %#x\n",
			   tree->type);
		return -ERANGE;
	} else {
		tree_info = container_of(tree,
					 struct ssdfs_snapshots_btree_info,
					 generic_tree);
	}

	down_write(&node->full_lock);
	down_write(&node->header_lock);

	ssdfs_memcpy(&snapshots_header, 0, hdr_size,
		     &node->raw.snapshots_header, 0, hdr_size,
		     hdr_size);

	snapshots_header.node.magic.common = cpu_to_le32(SSDFS_SUPER_MAGIC);
	snapshots_header.node.magic.key =
				cpu_to_le16(SSDFS_SNAPSHOTS_BNODE_MAGIC);
	snapshots_header.node.magic.version.major = SSDFS_MAJOR_REVISION;
	snapshots_header.node.magic.version.minor = SSDFS_MINOR_REVISION;

	err = ssdfs_btree_node_pre_flush_header(node, &snapshots_header.node);
	if (unlikely(err)) {
		SSDFS_ERR("fail to flush generic header: "
			  "node_id %u, err %d\n",
			  node->node_id, err);
		goto finish_snapshots_header_preparation;
	}

	items_count = node->items_area.items_count;
	items_area_size = node->items_area.area_size;
	snapshots_count = le32_to_cpu(snapshots_header.snapshots_count);

	if (snapshots_count != items_count) {
		err = -ERANGE;
		SSDFS_ERR("snapshots_count %u != items_count %u\n",
			  snapshots_count, items_count);
		goto finish_snapshots_header_preparation;
	}

	used_space = (u32)items_count * sizeof(struct ssdfs_snapshot);

	if (used_space > items_area_size) {
		err = -ERANGE;
		SSDFS_ERR("used_space %u > items_area_size %u\n",
			  used_space, items_area_size);
		goto finish_snapshots_header_preparation;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("snapshots_count %u, "
		  "items_area_size %u, item_size %zu\n",
		  snapshots_count, items_area_size,
		  sizeof(struct ssdfs_snapshot));
#endif /* CONFIG_SSDFS_DEBUG */

	snapshots_header.node.check.bytes = cpu_to_le16((u16)hdr_size);
	snapshots_header.node.check.flags = cpu_to_le16(SSDFS_CRC32);

	err = ssdfs_calculate_csum(&snapshots_header.node.check,
				   &snapshots_header, hdr_size);
	if (unlikely(err)) {
		SSDFS_ERR("unable to calculate checksum: err %d\n", err);
		goto finish_snapshots_header_preparation;
	}

	ssdfs_memcpy(&node->raw.snapshots_header, 0, hdr_size,
		     &snapshots_header, 0, hdr_size,
		     hdr_size);

finish_snapshots_header_preparation:
	up_write(&node->header_lock);

	if (unlikely(err))
		goto finish_node_pre_flush;

	if (node->content.count < 1) {
		err = -ERANGE;
		SSDFS_ERR("folio batch is empty\n");
		goto finish_node_pre_flush;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(folio_batch_count(&node->content.blocks[0].batch) == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	folio = node->content.blocks[0].batch.folios[0];

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!folio);
#endif /* CONFIG_SSDFS_DEBUG */

	__ssdfs_memcpy_to_folio(folio, 0, PAGE_SIZE,
				&snapshots_header, 0, hdr_size,
				hdr_size);

finish_node_pre_flush:
	up_write(&node->full_lock);

	return err;
}

/*
 * ssdfs_snapshots_btree_flush_node() - flush node
 * @node: pointer on node object
 *
 * This method tries to flush node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 */
static
int ssdfs_snapshots_btree_flush_node(struct ssdfs_btree_node *node)
{
	struct ssdfs_fs_info *fsi;
	struct ssdfs_btree *tree;
	u64 fs_feature_compat;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node);

	SSDFS_DBG("node %p, node_id %u\n",
		  node, node->node_id);
#endif /* CONFIG_SSDFS_DEBUG */

	tree = node->tree;
	if (!tree) {
		SSDFS_ERR("node hasn't pointer on tree\n");
		return -ERANGE;
	}

	if (tree->type != SSDFS_SNAPSHOTS_BTREE) {
		SSDFS_WARN("invalid tree type %#x\n",
			   tree->type);
		return -ERANGE;
	}

	fsi = node->tree->fsi;

	spin_lock(&fsi->volume_state_lock);
	fs_feature_compat = fsi->fs_feature_compat;
	spin_unlock(&fsi->volume_state_lock);

	if (fs_feature_compat & SSDFS_HAS_SNAPSHOTS_TREE_COMPAT_FLAG) {
		err = ssdfs_btree_common_node_flush(node);
		if (unlikely(err)) {
			SSDFS_ERR("fail to flush node: "
				  "node_id %u, height %u, err %d\n",
				  node->node_id,
				  atomic_read(&node->height),
				  err);
		}
	} else {
		err = -EFAULT;
		SSDFS_CRIT("snapshots tree is absent\n");
	}

	ssdfs_debug_btree_node_object(node);

	return err;
}

/******************************************************************************
 *               SPECIALIZED SNAPSHOTS BTREE NODE OPERATIONS                  *
 ******************************************************************************/

/*
 * ssdfs_convert_lookup2item_index() - convert lookup into item index
 * @node_size: size of the node in bytes
 * @lookup_index: lookup index
 */
static inline
u16 ssdfs_convert_lookup2item_index(u32 node_size, u16 lookup_index)
{
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("node_size %u, lookup_index %u\n",
		  node_size, lookup_index);
#endif /* CONFIG_SSDFS_DEBUG */

	return __ssdfs_convert_lookup2item_index(lookup_index, node_size,
					sizeof(struct ssdfs_snapshot),
					SSDFS_SNAPSHOTS_BTREE_LOOKUP_TABLE_SIZE);
}

/*
 * ssdfs_convert_item2lookup_index() - convert item into lookup index
 * @node_size: size of the node in bytes
 * @item_index: item index
 */
static inline
u16 ssdfs_convert_item2lookup_index(u32 node_size, u16 item_index)
{
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("node_size %u, item_index %u\n",
		  node_size, item_index);
#endif /* CONFIG_SSDFS_DEBUG */

	return __ssdfs_convert_item2lookup_index(item_index, node_size,
					sizeof(struct ssdfs_snapshot),
					SSDFS_SNAPSHOTS_BTREE_LOOKUP_TABLE_SIZE);
}

/*
 * is_hash_for_lookup_table() - should item's hash be into lookup table?
 * @node_size: size of the node in bytes
 * @item_index: item index
 */
static inline
bool is_hash_for_lookup_table(u32 node_size, u16 item_index)
{
	u16 lookup_index;
	u16 calculated;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("node_size %u, item_index %u\n",
		  node_size, item_index);
#endif /* CONFIG_SSDFS_DEBUG */

	lookup_index = ssdfs_convert_item2lookup_index(node_size, item_index);
	calculated = ssdfs_convert_lookup2item_index(node_size, lookup_index);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("lookup_index %u, calculated %u\n",
		  lookup_index, calculated);
#endif /* CONFIG_SSDFS_DEBUG */

	return calculated == item_index;
}

/*
 * ssdfs_snapshots_btree_node_find_lookup_index() - find lookup index
 * @node: node object
 * @search: search object
 * @lookup_index: lookup index [out]
 *
 * This method tries to find a lookup index for requested items.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENODATA    - lookup index doesn't exist for requested hash.
 */
static
int ssdfs_snapshots_btree_node_find_lookup_index(struct ssdfs_btree_node *node,
					    struct ssdfs_btree_search *search,
					    u16 *lookup_index)
{
	__le64 *lookup_table;
	int array_size = SSDFS_SNAPSHOTS_BTREE_LOOKUP_TABLE_SIZE;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search || !lookup_index);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	down_read(&node->header_lock);
	lookup_table = node->raw.snapshots_header.lookup_table;
	err = ssdfs_btree_node_find_lookup_index_nolock(search,
							lookup_table,
							array_size,
							lookup_index);
	up_read(&node->header_lock);

	return err;
}

/*
 * __ssdfs_check_snapshot_for_request() - check snapshot
 * @fsi:  pointer on shared file system object
 * @snapshot: pointer on snapshot object
 * @search: search object
 *
 * This method tries to check @snapshot for the @search request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - continue the search.
 * %-ENODATA    - possible place was found.
 */
static
int __ssdfs_check_snapshot_for_request(struct ssdfs_fs_info *fsi,
				       struct ssdfs_snapshot *snapshot,
				       struct ssdfs_btree_search *search)
{
	struct ssdfs_shared_dict_btree_info *dict;
	u32 req_flags;
	u64 req_ino;
	const char *req_name;
	size_t req_name_len;
	u64 create_time;
	u64 ino;
	u64 name_hash;
	u8 name_len;
	u16 flags;
	int res, err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !snapshot || !search);

	SSDFS_DBG("fsi %p, snapshot %p, search %p\n",
		  fsi, snapshot, search);
#endif /* CONFIG_SSDFS_DEBUG */

	dict = fsi->shdictree;
	if (!dict) {
		SSDFS_ERR("shared dictionary is absent\n");
		return -ERANGE;
	}

	if (!is_item_snapshot(snapshot)) {
		SSDFS_ERR("item is not snapshot\n");
		return -ERANGE;
	}

	req_flags = search->request.flags;
	req_ino = search->request.start.ino;
	req_name = search->request.start.name;
	req_name_len = search->request.start.name_len;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_hash %llx, end_hash %llx, req_ino %llu\n",
		  search->request.start.hash,
		  search->request.end.hash,
		  req_ino);
#endif /* CONFIG_SSDFS_DEBUG */

	ino = le64_to_cpu(snapshot->ino);
	create_time = le64_to_cpu(snapshot->create_time);
	name_hash = le64_to_cpu(snapshot->name_hash);
	flags = snapshot->flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("create_time %llx, ino %llu\n",
		  create_time, ino);
#endif /* CONFIG_SSDFS_DEBUG */

	if (create_time > search->request.end.hash) {
		err = -ENODATA;
		goto finish_check_snapshot;
	} else if (search->request.start.hash > create_time) {
		/* continue the search */
		err = -EAGAIN;
		goto finish_check_snapshot;
	} else {
		/* create_time is inside [start_hash, end_hash] */

		if (req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_INO) {
			if (req_ino < ino) {
				err = -ENODATA;
				goto finish_check_snapshot;
			} else if (req_ino == ino) {
				/* check UUID */
				goto check_uuid;
			} else {
				/* continue the search */
				err = -EAGAIN;
				goto finish_check_snapshot;
			}
		} else {
			/* valid item */
			goto finish_check_snapshot;
		}

check_uuid:
		if (req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_UUID) {
			if (is_uuids_identical(search->request.start.uuid,
						snapshot->uuid)) {
				/* valid item */
				goto finish_check_snapshot;
			} else {
				err = -ENODATA;
				goto finish_check_snapshot;
			}
		}

		if (req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_NAME) {
			if (!req_name) {
				SSDFS_ERR("empty name pointer\n");
				return -ERANGE;
			}

			name_len = min_t(u8, name_len,
					 SSDFS_MAX_SNAPSHOT_NAME_LEN);
			res = strncmp(req_name, snapshot->name,
					name_len);
			if (res < 0) {
				/* hash collision case */
				err = -ENODATA;
				goto finish_check_snapshot;
			} else if (res == 0) {
				/* valid item */
				goto extract_full_name;
			} else {
				/* hash collision case */
				/* continue the search */
				err = -EAGAIN;
				goto finish_check_snapshot;
			}

extract_full_name:
			if (!(flags & SSDFS_SNAPSHOT_HAS_EXTERNAL_STRING))
				goto finish_check_snapshot;

			err = ssdfs_shared_dict_get_name(dict, name_hash,
							 &search->name.string);
			if (unlikely(err)) {
				SSDFS_ERR("fail to extract the name: "
					  "hash %llx, err %d\n",
					  name_hash, err);
				goto finish_check_snapshot;
			}

			res = strncmp(req_name, search->name.string.str,
					req_name_len);
			if (res < 0) {
				/* hash collision case */
				err = -ENODATA;
				goto finish_check_snapshot;
			} else if (res == 0) {
				/* valid item */
				goto finish_check_snapshot;
			} else {
				/* hash collision case */
				/* continue the search */
				err = -EAGAIN;
				goto finish_check_snapshot;
			}
		}
	}

finish_check_snapshot:
	return err;
}

/*
 * ssdfs_check_snapshot_for_request() - check snapshot
 * @fsi:  pointer on shared file system object
 * @snapshot: pointer on snapshot object
 * @search: search object
 *
 * This method tries to check @snapshot for the @search request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - continue the search.
 * %-ENODATA    - possible place was found.
 */
static inline
int ssdfs_check_snapshot_for_request(struct ssdfs_fs_info *fsi,
				     struct ssdfs_snapshot *snapshot,
				     struct ssdfs_btree_search *search)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !snapshot || !search);

	SSDFS_DBG("fsi %p, snapshot %p, search %p\n",
		  fsi, snapshot, search);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_check_snapshot_for_request(fsi, snapshot, search);
	if (err == -EAGAIN) {
		/* continue the search */
		return err;
	} else if (err == -ENODATA) {
		search->result.err = -ENODATA;
		search->result.state =
			SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND;
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to check snapshot: err %d\n",
			  err);
		return err;
	} else {
		/* valid item found */
		search->result.state = SSDFS_BTREE_SEARCH_VALID_ITEM;
	}

	return 0;
}

/*
 * ssdfs_get_snapshot_hash_range() - get snapshot's hash range
 * @kaddr: pointer on snapshot object
 * @start_hash: pointer on start_hash value [out]
 * @end_hash: pointer on end_hash value [out]
 */
static
void ssdfs_get_snapshot_hash_range(void *kaddr,
				   u64 *start_hash,
				   u64 *end_hash)
{
	struct ssdfs_snapshot *snapshot;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!kaddr || !start_hash || !end_hash);

	SSDFS_DBG("kaddr %p\n", kaddr);
#endif /* CONFIG_SSDFS_DEBUG */

	snapshot = (struct ssdfs_snapshot *)kaddr;
	*start_hash = le64_to_cpu(snapshot->create_time);
	*end_hash = *start_hash;
}

/*
 * ssdfs_check_found_snapshot() - check found snapshot
 * @fsi: pointer on shared file system object
 * @search: search object
 * @kaddr: pointer on snapshot object
 * @item_index: index of the snapshot
 * @start_hash: pointer on start_hash value [out]
 * @end_hash: pointer on end_hash value [out]
 * @found_index: pointer on found index [out]
 *
 * This method tries to check the found snapshot.
 *
 * RETURN:
 * [success] - @found_index contains the index of the found snapshot.
 *             If the item is not a snapshot (PEB2time set) or the snapshot
 *             doesn't match the request, @found_index is U16_MAX and
 *             the search continues with the next item.
 * [failure] - error code:
 *
 * %-ERANGE     - corrupted snapshot.
 * %-ENODATA    - possible place was found.
 */
static
int ssdfs_check_found_snapshot(struct ssdfs_fs_info *fsi,
			       struct ssdfs_btree_search *search,
			       void *kaddr,
			       u16 item_index,
			       u64 *start_hash,
			       u64 *end_hash,
			       u16 *found_index)
{
	struct ssdfs_snapshot *snapshot;
	u64 ino;
	u8 mode;
	u8 expiration;
	u64 create_time;
	u64 create_cno;
	u64 cno;
	u64 name_hash;
	u32 req_flags;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!search || !kaddr || !found_index);
	BUG_ON(!start_hash || !end_hash);

	SSDFS_DBG("item_index %u\n", item_index);
#endif /* CONFIG_SSDFS_DEBUG */

	*start_hash = U64_MAX;
	*end_hash = U64_MAX;
	*found_index = U16_MAX;

	if (!is_item_snapshot(kaddr)) {
		/* PEB2time set: skip it and continue to search */
		return 0;
	}

	snapshot = (struct ssdfs_snapshot *)kaddr;
	ino = le64_to_cpu(snapshot->ino);
	mode = snapshot->mode;
	expiration = snapshot->expiration;
	create_time = le64_to_cpu(snapshot->create_time);
	create_cno = le64_to_cpu(snapshot->create_cno);
	name_hash = le64_to_cpu(snapshot->name_hash);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("UUID %pUb, name_hash %llx, ino %llu, "
		  "mode %#x, expiration %#x, create_cno %llx\n",
		  snapshot->uuid, name_hash, ino,
		  mode, expiration, create_cno);
#endif /* CONFIG_SSDFS_DEBUG */

	req_flags = search->request.flags;

	if (ino >= U64_MAX) {
		SSDFS_ERR("corrupted snapshot: "
			  "ino %llu\n", ino);
		return -ERANGE;
	}

	if (!is_ssdfs_snapshot_mode_correct(mode)) {
		SSDFS_ERR("corrupted snapshot: "
			  "mode %#x\n", mode);
		return -ERANGE;
	}

	if (!is_ssdfs_snapshot_expiration_correct(expiration)) {
		SSDFS_ERR("corrupted snapshot: "
			  "expiration %#x\n", expiration);
		return -ERANGE;
	}

	if (create_time >= U64_MAX) {
		SSDFS_ERR("corrupted snapshot: "
			  "create_time %llx\n", create_time);
		return -ERANGE;
	}

	cno = ssdfs_current_cno(fsi->sb);

	if (create_cno < fsi->fs_cno || create_cno >= cno) {
		SSDFS_ERR("corrupted snapshot: "
			  "fs create cno %llx, current cno %llx, "
			  "snapshot create_cno %llx\n",
			  fsi->fs_cno, cno, create_cno);
		return -ERANGE;
	}

	if (!(req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE)) {
		SSDFS_ERR("invalid request: hash is absent\n");
		return -ERANGE;
	}

	ssdfs_get_snapshot_hash_range(kaddr, start_hash, end_hash);

	err = ssdfs_check_snapshot_for_request(fsi, snapshot, search);
	if (err == -ENODATA) {
		search->result.state =
			SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND;
		search->result.err = err;
		search->result.start_index = item_index;
		search->result.count = 1;

		switch (search->request.type) {
		case SSDFS_BTREE_SEARCH_ADD_ITEM:
		case SSDFS_BTREE_SEARCH_ADD_RANGE:
		case SSDFS_BTREE_SEARCH_CHANGE_ITEM:
			/* do nothing */
			break;

		default:
			ssdfs_btree_search_free_result_buf(search);
			break;
		}
	} else if (err == -EAGAIN) {
		/* continue to search */
		err = 0;
		*found_index = U16_MAX;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to check snapshot: err %d\n",
			  err);
	} else {
		*found_index = item_index;
		search->result.state =
			SSDFS_BTREE_SEARCH_VALID_ITEM;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_hash %llx, end_hash %llx, "
		  "found_index %u\n",
		  *start_hash, *end_hash,
		  *found_index);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_get_peb2time_hash_range() - get PEB2time set's hash range
 * @kaddr: pointer on PEB2time set object
 * @start_hash: pointer on start_hash value [out]
 * @end_hash: pointer on end_hash value [out]
 */
static
void ssdfs_get_peb2time_hash_range(void *kaddr,
				   u64 *start_hash,
				   u64 *end_hash)
{
	struct ssdfs_peb2time_set *peb2time;
	struct ssdfs_peb2time_pair *pair;
	u8 pairs_count;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!kaddr || !start_hash || !end_hash);

	SSDFS_DBG("kaddr %p\n", kaddr);
#endif /* CONFIG_SSDFS_DEBUG */

	peb2time = (struct ssdfs_peb2time_set *)kaddr;
	*start_hash = le64_to_cpu(peb2time->create_time);
	*end_hash = *start_hash;

	pairs_count = peb2time->pairs_count;
	if (pairs_count > 0) {
		if (pairs_count > SSDFS_PEB2TIME_ARRAY_CAPACITY) {
			pairs_count = SSDFS_PEB2TIME_ARRAY_CAPACITY;
			SSDFS_WARN("pairs_count %u is bigger than limit\n",
				   pairs_count);
		}

		pair = &peb2time->array[pairs_count - 1];
		*end_hash = le64_to_cpu(pair->last_log_time);
	}
}

/*
 * __ssdfs_check_peb2time_for_request() - check PEB to time pair
 * @fsi:  pointer on shared file system object
 * @peb2time: pointer on PEB to time pair object
 * @search: search object
 *
 * This method tries to check @peb2time for the @search request.
 * The request contains the sorting key of the requested set.
 * The set is found if it has the same sorting key and
 * it contains the requested PEB.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - continue the search.
 * %-ENODATA    - possible place was found.
 */
static
int __ssdfs_check_peb2time_for_request(struct ssdfs_fs_info *fsi,
					struct ssdfs_peb2time_set *peb2time,
					struct ssdfs_btree_search *search)
{
	u64 req_key;
	u64 set_key;
	u64 peb_id;
	u8 pairs_count;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !peb2time || !search);
	BUG_ON(!search->request.start.peb2time ||
		!search->request.end.peb2time);

	SSDFS_DBG("fsi %p, peb2time %p, search %p\n",
		  fsi, peb2time, search);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_item_peb2time_record(peb2time)) {
		SSDFS_ERR("item is not PEB2time set\n");
		return -ERANGE;
	}

	if (!is_peb2time_record_requested(search)) {
		SSDFS_ERR("invalid set of flags: req_flags %#x\n",
			  search->request.flags);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!search->request.start.peb2time ||
		!search->request.end.peb2time);
#endif /* CONFIG_SSDFS_DEBUG */

	req_key = search->request.end.hash;
	peb_id = search->request.start.peb2time->peb_id;
	set_key = ssdfs_get_peb2time_set_key(peb2time);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("req_key %llx, peb_id %llu, set_key %llx\n",
		  req_key, peb_id, set_key);
#endif /* CONFIG_SSDFS_DEBUG */

	if (set_key > req_key) {
		err = -ENODATA;
		goto finish_check_peb2time;
	} else if (set_key < req_key) {
		/* continue the search */
		err = -EAGAIN;
		goto finish_check_peb2time;
	}

	pairs_count = min_t(u8, peb2time->pairs_count,
			    SSDFS_PEB2TIME_ARRAY_CAPACITY);

	for (i = 0; i < pairs_count; i++) {
		if (le64_to_cpu(peb2time->array[i].peb_id) == peb_id) {
			/* requested set has been found */
			err = 0;
			goto finish_check_peb2time;
		}
	}

	/* another set with the same key: continue the search */
	err = -EAGAIN;

finish_check_peb2time:
	return err;
}

/*
 * ssdfs_check_peb2time_for_request() - check PEB2time set
 * @fsi:  pointer on shared file system object
 * @peb2time: pointer on PEB2time set
 * @search: search object
 *
 * This method tries to check @peb2time for the @search request.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-EAGAIN     - continue the search.
 * %-ENODATA    - possible place was found.
 */
static inline
int ssdfs_check_peb2time_for_request(struct ssdfs_fs_info *fsi,
				     struct ssdfs_peb2time_set *peb2time,
				     struct ssdfs_btree_search *search)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !peb2time || !search);

	SSDFS_DBG("fsi %p, peb2time %p, search %p\n",
		  fsi, peb2time, search);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_check_peb2time_for_request(fsi, peb2time, search);
	if (err == -EAGAIN) {
		/* continue the search */
		return err;
	} else if (err == -ENODATA) {
		search->result.err = -ENODATA;
		search->result.state =
			SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND;
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to check peb2time: err %d\n",
			  err);
		return err;
	} else {
		/* valid item found */
		search->result.state = SSDFS_BTREE_SEARCH_VALID_ITEM;
	}

	return 0;
}

/*
 * ssdfs_check_found_peb2time() - check found PEB2time set
 * @fsi: pointer on shared file system object
 * @search: search object
 * @kaddr: pointer on PEB2time set object
 * @item_index: index of the PEB2time set
 * @start_hash: pointer on start_hash value [out]
 * @end_hash: pointer on end_hash value [out]
 * @found_index: pointer on found index [out]
 *
 * This method tries to check the found PEB2time set.
 *
 * RETURN:
 * [success] - @found_index contains the index of the found PEB2time set.
 *             If the item is a snapshot created not later than
 *             the requested key or the PEB2time set doesn't match
 *             the request, @found_index is U16_MAX and the search
 *             continues with the next item.
 * [failure] - error code:
 *
 * %-ERANGE     - corrupted PEB2time set.
 * %-ENODATA    - possible place was found (including a snapshot
 *                created later than the requested key).
 */
static
int ssdfs_check_found_peb2time(struct ssdfs_fs_info *fsi,
			       struct ssdfs_btree_search *search,
			       void *kaddr,
			       u16 item_index,
			       u64 *start_hash,
			       u64 *end_hash,
			       u16 *found_index)
{
	struct ssdfs_peb2time_set *peb2time;
	u8 pairs_count;
	u64 create_time;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!search || !kaddr || !found_index);
	BUG_ON(!start_hash || !end_hash);

	SSDFS_DBG("item_index %u\n", item_index);
#endif /* CONFIG_SSDFS_DEBUG */

	*start_hash = U64_MAX;
	*end_hash = U64_MAX;
	*found_index = U16_MAX;

	if (is_item_snapshot(kaddr)) {
		struct ssdfs_snapshot *snapshot = kaddr;

		/*
		 * PEB2time set is located after all snapshots
		 * with creation time not bigger than set's key.
		 */
		if (le64_to_cpu(snapshot->create_time) <=
						search->request.end.hash) {
			/* continue to search */
			return 0;
		}

		search->result.state =
			SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND;
		search->result.err = -ENODATA;
		search->result.start_index = item_index;
		search->result.count = 1;

		switch (search->request.type) {
		case SSDFS_BTREE_SEARCH_ADD_ITEM:
		case SSDFS_BTREE_SEARCH_ADD_RANGE:
		case SSDFS_BTREE_SEARCH_CHANGE_ITEM:
			/* do nothing */
			break;

		default:
			ssdfs_btree_search_free_result_buf(search);
			break;
		}

		return -ENODATA;
	} else if (!is_item_peb2time_record(kaddr)) {
		SSDFS_ERR("corrupted record: magic %#x\n",
			  le16_to_cpu(((struct ssdfs_snapshot *)kaddr)->magic));
		return -ERANGE;
	}

	peb2time = (struct ssdfs_peb2time_set *)kaddr;
	pairs_count = peb2time->pairs_count;
	create_time = le64_to_cpu(peb2time->create_time);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("pairs_count %u, create_time %llu\n",
		  pairs_count, create_time);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!is_peb2time_record_requested(search)) {
		SSDFS_ERR("invalid request: peb2time is absent\n");
		return -ERANGE;
	}

	ssdfs_get_peb2time_hash_range(kaddr, start_hash, end_hash);

	err = ssdfs_check_peb2time_for_request(fsi, peb2time, search);
	if (err == -ENODATA) {
		search->result.state =
			SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND;
		search->result.err = err;
		search->result.start_index = item_index;
		search->result.count = 1;

		switch (search->request.type) {
		case SSDFS_BTREE_SEARCH_ADD_ITEM:
		case SSDFS_BTREE_SEARCH_ADD_RANGE:
		case SSDFS_BTREE_SEARCH_CHANGE_ITEM:
			/* do nothing */
			break;

		default:
			ssdfs_btree_search_free_result_buf(search);
			break;
		}
	} else if (err == -EAGAIN) {
		/* continue to search */
		err = 0;
		*found_index = U16_MAX;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to check PEB2time set: err %d\n",
			  err);
	} else {
		*found_index = item_index;
		search->result.state =
			SSDFS_BTREE_SEARCH_VALID_ITEM;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_hash %llx, end_hash %llx, "
		  "found_index %u\n",
		  *start_hash, *end_hash,
		  *found_index);
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * ssdfs_prepare_snapshots_buffer() - prepare buffer for snapshots
 * @search: search object
 * @found_index: found index of snapshot
 * @start_hash: starting hash
 * @end_hash: ending hash
 * @items_count: count of items in the sequence
 * @item_size: size of the item
 */
static
int ssdfs_prepare_snapshots_buffer(struct ssdfs_btree_search *search,
				   u16 found_index,
				   u64 start_hash,
				   u64 end_hash,
				   u16 items_count,
				   size_t item_size)
{
	u16 found_snapshots = 0;
	size_t buf_size = sizeof(struct ssdfs_snapshot);
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!search);

	SSDFS_DBG("found_index %u, start_hash %llx, end_hash %llx, "
		  "items_count %u, item_size %zu\n",
		   found_index, start_hash, end_hash,
		   items_count, item_size);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_btree_search_free_result_buf(search);

	if (start_hash == end_hash) {
		/* use inline buffer */
		found_snapshots = 1;
	} else {
		/* use external buffer */
		if (found_index >= items_count) {
			SSDFS_ERR("found_index %u >= items_count %u\n",
				  found_index, items_count);
			return -ERANGE;
		}
		found_snapshots = items_count - found_index;
	}

	if (found_snapshots == 1) {
		search->result.raw_buf.state =
			SSDFS_BTREE_SEARCH_INLINE_BUFFER;
		search->result.raw_buf.place.ptr = &search->raw.snapshot;
		search->result.raw_buf.size = buf_size;
		search->result.raw_buf.item_size = sizeof(search->raw.snapshot);
		search->result.raw_buf.items_count = 0;

		search->result.name_buf.state =
			SSDFS_BTREE_SEARCH_INLINE_BUFFER;
		search->result.name_buf.place.name = &search->name.string;
		search->result.name_buf.size =
				sizeof(struct ssdfs_name_string);
		search->result.name_buf.item_size =
				sizeof(struct ssdfs_name_string);
		search->result.name_buf.items_count = 0;
	} else {
		if (search->result.raw_buf.place.ptr) {
			SSDFS_WARN("search->result.raw_buf.place.ptr %p, "
				   "search->result.buf_state %#x\n",
				   search->result.raw_buf.place.ptr,
				   search->result.raw_buf.state);
		}

		err = ssdfs_btree_search_alloc_result_buf(search,
						buf_size * found_snapshots);
		if (unlikely(err)) {
			SSDFS_ERR("fail to allocate memory for buffer\n");
			return err;
		}

		err = ssdfs_btree_search_alloc_result_name(search,
				(size_t)found_snapshots *
					sizeof(struct ssdfs_name_string));
		if (unlikely(err)) {
			SSDFS_ERR("fail to allocate memory for buffer\n");
			ssdfs_btree_search_free_result_buf(search);
			return err;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("found_snapshots %u, "
		  "search->result.raw_buf.items_count %u\n",
		  found_snapshots,
		  search->result.raw_buf.items_count);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_prepare_peb2time_buffer() - prepare buffer for PEB to time pairs
 * @search: search object
 * @found_index: found index of peb2time pair
 * @start_hash: starting hash
 * @end_hash: ending hash
 * @items_count: count of items in the sequence
 * @item_size: size of the item
 */
static
int ssdfs_prepare_peb2time_buffer(struct ssdfs_btree_search *search,
				   u16 found_index,
				   u64 start_hash,
				   u64 end_hash,
				   u16 items_count,
				   size_t item_size)
{
	u16 found_peb2time_sets = 0;
	size_t buf_size = sizeof(struct ssdfs_peb2time_set);
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!search);

	SSDFS_DBG("found_index %u, start_hash %llx, end_hash %llx, "
		  "items_count %u, item_size %zu\n",
		   found_index, start_hash, end_hash,
		   items_count, item_size);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_btree_search_free_result_buf(search);

	/*
	 * PEB2time request looks for one set with
	 * the requested sorting key and PEB.
	 */
	found_peb2time_sets = 1;

	if (found_peb2time_sets == 1) {
		search->result.raw_buf.state =
			SSDFS_BTREE_SEARCH_INLINE_BUFFER;
		search->result.raw_buf.place.ptr = &search->raw.peb2time;
		search->result.raw_buf.size = buf_size;
		search->result.raw_buf.item_size = sizeof(search->raw.peb2time);
		search->result.raw_buf.items_count = 0;
	} else {
		if (search->result.raw_buf.place.ptr) {
			SSDFS_WARN("search->result.raw_buf.place.ptr %p, "
				   "search->result.raw_buf.state %#x\n",
				   search->result.raw_buf.place.ptr,
				   search->result.raw_buf.state);
		}

		err = ssdfs_btree_search_alloc_result_buf(search,
						buf_size * found_peb2time_sets);
		if (unlikely(err)) {
			SSDFS_ERR("fail to allocate memory for buffer\n");
			return err;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("found_peb2pime_sets %u, "
		  "search->result.raw_buf.items_count %u\n",
		  found_peb2time_sets,
		  search->result.raw_buf.items_count);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_extract_found_snapshot() - extract found snapshot
 * @fsi: pointer on shared file system object
 * @search: search object
 * @item_size: size of the item
 * @kaddr: pointer on snapshot
 * @start_hash: pointer on start_hash value [out]
 * @end_hash: pointer on end_hash value [out]
 *
 * This method tries to extract the found snapshot.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_extract_found_snapshot(struct ssdfs_fs_info *fsi,
				 struct ssdfs_btree_search *search,
				 size_t item_size,
				 void *kaddr,
				 u64 *start_hash,
				 u64 *end_hash)
{
	struct ssdfs_shared_dict_btree_info *dict;
	struct ssdfs_snapshot *snapshot;
	size_t buf_size = sizeof(struct ssdfs_snapshot);
	struct ssdfs_name_string *name;
	size_t name_size = sizeof(struct ssdfs_name_string);
	u64 name_hash;
	u32 calculated;
	u8 flags;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !search || !kaddr);
	BUG_ON(!start_hash || !end_hash);

	SSDFS_DBG("kaddr %p\n", kaddr);
#endif /* CONFIG_SSDFS_DEBUG */

	*start_hash = U64_MAX;
	*end_hash = U64_MAX;

	if (!is_item_snapshot(kaddr)) {
		SSDFS_DBG("item is not snapshot\n");
		return 0;
	}

	dict = fsi->shdictree;
	if (!dict) {
		SSDFS_ERR("shared dictionary is absent\n");
		return -ERANGE;
	}

	calculated = search->result.raw_buf.items_count * buf_size;
	if (calculated > search->result.raw_buf.size) {
		SSDFS_ERR("calculated %u > buf_size %zu\n",
			  calculated, search->result.raw_buf.size);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("search->result.raw_buf.items_count %u, "
		  "calculated %u\n",
		  search->result.raw_buf.items_count,
		  calculated);

	BUG_ON(!search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */

	snapshot = (struct ssdfs_snapshot *)kaddr;
	ssdfs_get_snapshot_hash_range(snapshot, start_hash, end_hash);

	err = __ssdfs_check_snapshot_for_request(fsi, snapshot, search);
	if (err == -ENODATA) {
		SSDFS_DBG("current snapshot is out of requested range\n");
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to check snapshot: err %d\n",
			  err);
		return err;
	}

	err = ssdfs_memcpy(search->result.raw_buf.place.ptr,
			   calculated, search->result.raw_buf.size,
			   snapshot, 0, item_size,
			   item_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: calculated %u, "
			  "search->result.raw_buf.size %zu, err %d\n",
			  calculated, search->result.raw_buf.size, err);
		return err;
	}

	search->result.raw_buf.items_count++;

	flags = snapshot->flags;
	if (flags & SSDFS_SNAPSHOT_HAS_EXTERNAL_STRING) {
		calculated = search->result.name_buf.items_count * name_size;
		if (calculated >= search->result.name_buf.size) {
			SSDFS_ERR("calculated %u >= name_buf.size %zu\n",
				  calculated,
				  search->result.name_buf.size);
			return -ERANGE;
		}

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(!search->result.name_buf.place.name);
#endif /* CONFIG_SSDFS_DEBUG */

		name_hash = le64_to_cpu(snapshot->name_hash);
		name = search->result.name_buf.place.name +
					search->result.name_buf.items_count;

		err = ssdfs_shared_dict_get_name(dict, name_hash, name);
		if (unlikely(err)) {
			SSDFS_ERR("fail to extract the name: "
				  "name_hash %llx, err %d\n",
				  name_hash, err);
			return err;
		}

		search->result.name_buf.items_count++;
	}

	search->result.count++;
	search->result.state = SSDFS_BTREE_SEARCH_VALID_ITEM;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_hash %llx, end_hash %llx, "
		  "search->result.count %u\n",
		  *start_hash, *end_hash,
		  search->result.count);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_extract_found_peb2time() - extract found PEB2time set
 * @fsi: pointer on shared file system object
 * @search: search object
 * @item_size: size of the item
 * @kaddr: pointer on PEB2time set
 * @start_hash: pointer on start_hash value [out]
 * @end_hash: pointer on end_hash value [out]
 *
 * This method tries to extract the found PEB2time set.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_extract_found_peb2time(struct ssdfs_fs_info *fsi,
				 struct ssdfs_btree_search *search,
				 size_t item_size,
				 void *kaddr,
				 u64 *start_hash,
				 u64 *end_hash)
{
	struct ssdfs_peb2time_set *peb2time;
	size_t buf_size = sizeof(struct ssdfs_peb2time_set);
	u32 calculated;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !search || !kaddr);
	BUG_ON(!start_hash || !end_hash);

	SSDFS_DBG("kaddr %p\n", kaddr);
#endif /* CONFIG_SSDFS_DEBUG */

	*start_hash = U64_MAX;
	*end_hash = U64_MAX;

	if (!is_item_peb2time_record(kaddr)) {
		SSDFS_DBG("item is not PEB2time set\n");
		return 0;
	}

	calculated = search->result.raw_buf.items_count * buf_size;
	if (calculated > search->result.raw_buf.size) {
		SSDFS_ERR("calculated %u > buf_size %zu\n",
			  calculated, search->result.raw_buf.size);
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("search->result.raw_buf.items_count %u, "
		  "calculated %u\n",
		  search->result.raw_buf.items_count,
		  calculated);

	BUG_ON(!search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */

	peb2time = (struct ssdfs_peb2time_set *)kaddr;
	ssdfs_get_peb2time_hash_range(peb2time, start_hash, end_hash);

	err = __ssdfs_check_peb2time_for_request(fsi, peb2time, search);
	if (err == -ENODATA) {
		SSDFS_DBG("current peb2time set is out of requested range\n");
		return err;
	} else if (err == -EAGAIN) {
		/* it is not the requested set */
		return 0;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to check peb2time set: err %d\n",
			  err);
		return err;
	}

	err = ssdfs_memcpy(search->result.raw_buf.place.ptr,
			   calculated, search->result.raw_buf.size,
			   peb2time, 0, item_size,
			   item_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: calculated %u, "
			  "search->result.buf_size %zu, err %d\n",
			  calculated, search->result.raw_buf.size, err);
		return err;
	}

	search->result.raw_buf.items_count++;

	search->result.count++;
	search->result.state = SSDFS_BTREE_SEARCH_VALID_ITEM;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_hash %llx, end_hash %llx, "
		  "search->result.count %u\n",
		  *start_hash, *end_hash,
		  search->result.count);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_extract_range_by_lookup_index() - extract a range of items
 * @node: pointer on node object
 * @lookup_index: lookup index for requested range
 * @search: pointer on search request object
 *
 * This method tries to extract a range of items from the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENODATA    - requested range is out of the node.
 */
static
int ssdfs_extract_range_by_lookup_index(struct ssdfs_btree_node *node,
					u16 lookup_index,
					struct ssdfs_btree_search *search)
{
	int capacity = SSDFS_SNAPSHOTS_BTREE_LOOKUP_TABLE_SIZE;
	size_t item_size = sizeof(struct ssdfs_snapshot);
	size_t peb2time_size = sizeof(struct ssdfs_peb2time_set);
	int err = 0;

	if (is_peb2time_record_requested(search)) {
		err = __ssdfs_extract_range_by_lookup_index(node, lookup_index,
						capacity, peb2time_size,
						search,
						ssdfs_check_found_peb2time,
						ssdfs_prepare_peb2time_buffer,
						ssdfs_extract_found_peb2time);
	} else {
		err = __ssdfs_extract_range_by_lookup_index(node, lookup_index,
						capacity, item_size,
						search,
						ssdfs_check_found_snapshot,
						ssdfs_prepare_snapshots_buffer,
						ssdfs_extract_found_snapshot);
	}

	return err;
}

/*
 * ssdfs_btree_search_result_no_data() - prepare result state for no data case
 * @node: pointer on node object
 * @lookup_index: lookup index
 * @search: pointer on search request object [in|out]
 *
 * This method prepares result state for no data case.
 */
static inline
void ssdfs_btree_search_result_no_data(struct ssdfs_btree_node *node,
					u16 lookup_index,
					struct ssdfs_btree_search *search)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	search->result.state = SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND;
	search->result.err = -ENODATA;
	search->result.start_index =
			ssdfs_convert_lookup2item_index(node->node_size,
							lookup_index);
	search->result.count = search->request.count;
	search->result.search_cno = ssdfs_current_cno(node->tree->fsi->sb);

	if (!is_btree_search_contains_new_item(search)) {
		switch (search->request.type) {
		case SSDFS_BTREE_SEARCH_ADD_ITEM:
		case SSDFS_BTREE_SEARCH_ADD_RANGE:
		case SSDFS_BTREE_SEARCH_CHANGE_ITEM:
			/* do nothing */
			break;

		default:
			ssdfs_btree_search_free_result_buf(search);
			break;
		}
	}
}

/*
 * ssdfs_snapshots_btree_node_find_range() - find a range of items into the node
 * @node: pointer on node object
 * @search: pointer on search request object
 *
 * This method tries to find a range of items into the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENODATA    - requested range is out of the node.
 * %-ENOMEM     - unable to allocate memory.
 */
static
int ssdfs_snapshots_btree_node_find_range(struct ssdfs_btree_node *node,
					  struct ssdfs_btree_search *search)
{
	int state;
	u16 items_count;
	u16 items_capacity;
	u64 start_hash;
	u64 end_hash;
	u16 lookup_index;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	down_read(&node->header_lock);
	state = atomic_read(&node->items_area.state);
	items_count = node->items_area.items_count;
	items_capacity = node->items_area.items_capacity;
	start_hash = node->items_area.start_hash;
	end_hash = node->items_area.end_hash;
	up_read(&node->header_lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("request (start_hash %llx, end_hash %llx), "
		  "node (start_hash %llx, end_hash %llx)\n",
		  search->request.start.hash,
		  search->request.end.hash,
		  start_hash, end_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	if (state != SSDFS_BTREE_NODE_ITEMS_AREA_EXIST) {
		SSDFS_ERR("invalid area state %#x\n",
			  state);
		return -ERANGE;
	}

	if (items_capacity == 0 || items_count > items_capacity) {
		SSDFS_ERR("corrupted node description: "
			  "items_count %u, items_capacity %u\n",
			  items_count,
			  items_capacity);
		return -ERANGE;
	}

	if (search->request.count == 0 ||
	    search->request.count > items_capacity) {
		SSDFS_ERR("invalid request: "
			  "count %u, items_capacity %u\n",
			  search->request.count,
			  items_capacity);
		return -ERANGE;
	}

	err = ssdfs_btree_node_check_hash_range(node,
						items_count,
						items_capacity,
						start_hash,
						end_hash,
						search);
	if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to extract range: "
			  "node (start_hash %llx, end_hash %llx), "
			  "request (start_hash %llx, end_hash %llx), "
			  "err %d\n",
			  start_hash, end_hash,
			  search->request.start.hash,
			  search->request.end.hash,
			  err);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (err)
		return err;

	err = ssdfs_snapshots_btree_node_find_lookup_index(node, search,
							   &lookup_index);
	if (err == -ENODATA) {
		switch (search->request.type) {
		case SSDFS_BTREE_SEARCH_CHANGE_ITEM:
		case SSDFS_BTREE_SEARCH_DELETE_ITEM:
			/*
			 * Change request is represented by time range.
			 * It needs to check UUID value.
			 */
			goto try_extract_range_by_lookup_index;

		default:
			/* do nothing */
			break;
		}

		ssdfs_btree_search_result_no_data(node, lookup_index, search);
		return -ENODATA;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find the index: "
			  "start_hash %llx, end_hash %llx, err %d\n",
			  search->request.start.hash,
			  search->request.end.hash,
			  err);
		return err;
	}

try_extract_range_by_lookup_index:

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(lookup_index >= SSDFS_SNAPSHOTS_BTREE_LOOKUP_TABLE_SIZE);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!(search->request.flags & SSDFS_BTREE_SEARCH_DONT_EXTRACT_RECORD)) {
		err = ssdfs_extract_range_by_lookup_index(node, lookup_index,
							  search);
	}

	search->result.search_cno = ssdfs_current_cno(node->tree->fsi->sb);

	if (err == -EAGAIN) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("node contains not all requested snapshots: "
			  "node (start_hash %llx, end_hash %llx), "
			  "request (start_hash %llx, end_hash %llx)\n",
			  start_hash, end_hash,
			  search->request.start.hash,
			  search->request.end.hash);
#endif /* CONFIG_SSDFS_DEBUG */
		return err;
	} else if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("unable to extract range: "
			  "node (start_hash %llx, end_hash %llx), "
			  "request (start_hash %llx, end_hash %llx), "
			  "err %d\n",
			  start_hash, end_hash,
			  search->request.start.hash,
			  search->request.end.hash,
			  err);
#endif /* CONFIG_SSDFS_DEBUG */
		ssdfs_btree_search_result_no_data(node, lookup_index, search);
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to extract range: "
			  "node (start_hash %llx, end_hash %llx), "
			  "request (start_hash %llx, end_hash %llx), "
			  "err %d\n",
			  start_hash, end_hash,
			  search->request.start.hash,
			  search->request.end.hash,
			  err);
		return err;
	}

	search->request.flags &= ~SSDFS_BTREE_SEARCH_INLINE_BUF_HAS_NEW_ITEM;

	return 0;
}

/*
 * ssdfs_snapshots_btree_node_find_item() - find item into node
 * @node: pointer on node object
 * @search: pointer on search request object
 *
 * This method tries to find an item into the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_snapshots_btree_node_find_item(struct ssdfs_btree_node *node,
					 struct ssdfs_btree_search *search)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	if (search->request.count != 1) {
		SSDFS_ERR("invalid request state: "
			  "count %d, start_hash %llx, end_hash %llx\n",
			  search->request.count,
			  search->request.start.hash,
			  search->request.end.hash);
		return -ERANGE;
	}

	return ssdfs_snapshots_btree_node_find_range(node, search);
}

static
int ssdfs_snapshots_btree_node_allocate_item(struct ssdfs_btree_node *node,
					     struct ssdfs_btree_search *search)
{
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("operation is unavailable\n");
#endif /* CONFIG_SSDFS_DEBUG */
	return -EOPNOTSUPP;
}

static
int ssdfs_snapshots_btree_node_allocate_range(struct ssdfs_btree_node *node,
					      struct ssdfs_btree_search *search)
{
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("operation is unavailable\n");
#endif /* CONFIG_SSDFS_DEBUG */
	return -EOPNOTSUPP;
}

/*
 * __ssdfs_snapshots_btree_node_get_item() - extract the snapshot item
 * @fsi: pointer on shared file system object
 * @content: btree node's content
 * @area_offset: area offset from the node's beginning
 * @area_size: area size
 * @node_size: size of the node
 * @item_index: index of the item in the node
 * @item: pointer on snapshot item's buffer [out]
 *
 * This method tries to extract the snapshot item from the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_snapshots_btree_node_get_item(struct ssdfs_fs_info *fsi,
					  struct ssdfs_btree_node_content *content,
					  u32 area_offset,
					  u32 area_size,
					  u32 node_size,
					  u16 item_index,
					  union ssdfs_snapshot_item *item)
{
	struct ssdfs_smart_folio folio;
	struct folio_batch *batch;
	size_t item_size = sizeof(union ssdfs_snapshot_item);
	u32 item_offset;
	u32 src_offset;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !content || !item);

	SSDFS_DBG("area_offset %u, area_size %u, item_index %u\n",
		  area_offset, area_size, item_index);
#endif /* CONFIG_SSDFS_DEBUG */

	item_offset = (u32)item_index * item_size;
	if (item_offset >= area_size) {
		SSDFS_ERR("item_offset %u >= area_size %u\n",
			  item_offset, area_size);
		return -ERANGE;
	}

	item_offset += area_offset;
	if (item_offset >= node_size) {
		SSDFS_ERR("item_offset %u >= node_size %u\n",
			  item_offset, node_size);
		return -ERANGE;
	}

	err = SSDFS_OFF2FOLIO(fsi->pagesize, item_offset, &folio.desc);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert offset into folio: "
			  "item_offset %u, err %d\n",
			  item_offset, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!IS_SSDFS_OFF2FOLIO_VALID(&folio.desc));
#endif /* CONFIG_SSDFS_DEBUG */

	if (folio.desc.folio_index >= content->count) {
		SSDFS_ERR("invalid folio_index: "
			  "index %d, blks_count %u\n",
			  folio.desc.folio_index,
			  content->count);
		return -ERANGE;
	}

	batch = &content->blocks[folio.desc.folio_index].batch;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(folio_batch_count(batch) == 0);
#endif /* CONFIG_SSDFS_DEBUG */

	src_offset = folio.desc.offset - folio.desc.folio_offset;

	err = ssdfs_memcpy_from_batch(item, 0, item_size,
				      batch, src_offset,
				      item_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to copy: err %d, err\n", err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_snapshots_btree_node_get_item() - extract snapshot item from the node
 * @node: pointer on node object
 * @area: items area descriptor
 * @item_index: index of the item
 * @item: pointer on extracted snapshot item [out]
 *
 * This method tries to extract the snapshot item from the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_snapshots_btree_node_get_item(struct ssdfs_btree_node *node,
				struct ssdfs_btree_node_items_area *area,
				u16 item_index,
				union ssdfs_snapshot_item *item)
{
	struct ssdfs_fs_info *fsi;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area || !item);
	BUG_ON(!rwsem_is_locked(&node->full_lock));

	SSDFS_DBG("node_id %u, item_index %u\n",
		  node->node_id, item_index);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = node->tree->fsi;

	return __ssdfs_snapshots_btree_node_get_item(fsi,
						     &node->content,
						     area->offset,
						     area->area_size,
						     node->node_size,
						     item_index,
						     item);
}

/*
 * is_requested_snapshot_position_correct() - is requested position correct?
 * @snapshot: snapshot item
 * @search: search object
 *
 * This method tries to check that requested position of a snapshot
 * into the node is correct.
 *
 * RETURN:
 * [success]
 *
 * %SSDFS_CORRECT_POSITION        - requested position is correct.
 * %SSDFS_SEARCH_LEFT_DIRECTION   - correct position from the left.
 * %SSDFS_SEARCH_RIGHT_DIRECTION  - correct position from the right.
 *
 * [failure] - error code:
 *
 * %SSDFS_CHECK_POSITION_FAILURE  - internal error.
 */
static
int is_requested_snapshot_position_correct(struct ssdfs_snapshot *snapshot,
					   struct ssdfs_btree_search *search)
{
	u64 ino;
	u64 create_time;
	u64 name_hash;
	u32 req_flags;
	int direction = SSDFS_CHECK_POSITION_FAILURE;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!snapshot || !search);
#endif /* CONFIG_SSDFS_DEBUG */

	ino = le64_to_cpu(snapshot->ino);
	create_time = le64_to_cpu(snapshot->create_time);
	name_hash = le64_to_cpu(snapshot->name_hash);
	req_flags = search->request.flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, create_time %llx, "
		  "name_hash %llx, req_flags %#x\n",
		  ino, create_time, name_hash, req_flags);
#endif /* CONFIG_SSDFS_DEBUG */

	if (search->request.end.hash < create_time)
		direction = SSDFS_SEARCH_LEFT_DIRECTION;
	else if (create_time < search->request.start.hash)
		direction = SSDFS_SEARCH_RIGHT_DIRECTION;
	else {
		/* search->request.start.hash == create_time */

		if (is_peb2time_record_requested(search)) {
			direction = SSDFS_SEARCH_RIGHT_DIRECTION;
			goto finish_check_position;
		}

		if (req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_INO) {
			if (search->request.start.ino < ino)
				direction = SSDFS_SEARCH_LEFT_DIRECTION;
			else if (ino < search->request.start.ino)
				direction = SSDFS_SEARCH_RIGHT_DIRECTION;
			else
				direction = SSDFS_CORRECT_POSITION;
		} else {
			/*
			 * The request defines the range by hashes only
			 * (for example, the generic btree moves the items
			 * range between nodes). The creation time is unique,
			 * so the hash identifies the snapshot.
			 */
			direction = SSDFS_CORRECT_POSITION;
		}

		if (direction != SSDFS_CORRECT_POSITION)
			goto finish_check_position;

		if (req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_UUID) {
			if (is_uuids_identical(search->request.start.uuid,
						snapshot->uuid)) {
				direction = SSDFS_CORRECT_POSITION;
				goto finish_check_position;
			} else {
				SSDFS_ERR("invalid request: "
					  "UUID1 %pUb, UUID2 %pUb\n",
					  search->request.start.uuid,
					  snapshot->uuid);
				return SSDFS_CHECK_POSITION_FAILURE;
			}
		}
	}

finish_check_position:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, create_time %llx, "
		  "search (start_hash %llx, ino %llu; "
		  "end_hash %llx, ino %llu), "
		  "direction %#x\n",
		  ino, create_time,
		  search->request.start.hash,
		  search->request.start.ino,
		  search->request.end.hash,
		  search->request.end.ino,
		  direction);
#endif /* CONFIG_SSDFS_DEBUG */

	return direction;
}

/*
 * is_requested_peb2time_position_correct() - is requested position correct?
 * @peb2time: PEB2time item
 * @search: search object
 *
 * This method tries to check that requested position of a PEB2time record
 * into the node is correct.
 *
 * RETURN:
 * [success]
 *
 * %SSDFS_CORRECT_POSITION        - requested position is correct.
 * %SSDFS_SEARCH_LEFT_DIRECTION   - correct position from the left.
 * %SSDFS_SEARCH_RIGHT_DIRECTION  - correct position from the right.
 *
 * [failure] - error code:
 *
 * %SSDFS_CHECK_POSITION_FAILURE  - internal error.
 */
static
int is_requested_peb2time_position_correct(struct ssdfs_peb2time_set *peb2time,
					   struct ssdfs_btree_search *search)
{
	u64 create_time;
	u32 req_flags;
	int direction = SSDFS_CHECK_POSITION_FAILURE;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!peb2time || !search);
#endif /* CONFIG_SSDFS_DEBUG */

	/* sorting key of the set */
	create_time = ssdfs_get_peb2time_set_key(peb2time);
	req_flags = search->request.flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("create_time %llx, req_flags %#x\n",
		  create_time, req_flags);
#endif /* CONFIG_SSDFS_DEBUG */

	if (search->request.end.hash < create_time)
		direction = SSDFS_SEARCH_LEFT_DIRECTION;
	else if (create_time < search->request.start.hash)
		direction = SSDFS_SEARCH_RIGHT_DIRECTION;
	else {
		/* search->request.start.hash == create_time */

		if (!is_peb2time_record_requested(search))
			direction = SSDFS_SEARCH_LEFT_DIRECTION;
		else
			direction = SSDFS_CORRECT_POSITION;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("create_time %llx, "
		  "search (start_hash %llx, ino %llu; "
		  "end_hash %llx, ino %llu), "
		  "direction %#x\n",
		  create_time,
		  search->request.start.hash,
		  search->request.start.ino,
		  search->request.end.hash,
		  search->request.end.ino,
		  direction);
#endif /* CONFIG_SSDFS_DEBUG */

	return direction;
}

/*
 * is_requested_position_correct() - check that requested position is correct
 * @node: pointer on node object
 * @area: items area descriptor
 * @search: search object
 *
 * This method tries to check that requested position of a snapshot
 * into the node is correct.
 *
 * RETURN:
 * [success]
 *
 * %SSDFS_CORRECT_POSITION        - requested position is correct.
 * %SSDFS_SEARCH_LEFT_DIRECTION   - correct position from the left.
 * %SSDFS_SEARCH_RIGHT_DIRECTION  - correct position from the right.
 *
 * [failure] - error code:
 *
 * %SSDFS_CHECK_POSITION_FAILURE  - internal error.
 */
static
int is_requested_position_correct(struct ssdfs_btree_node *node,
				  struct ssdfs_btree_node_items_area *area,
				  struct ssdfs_btree_search *search)
{
	union ssdfs_snapshot_item item;
	u16 item_index;
	int direction = SSDFS_CHECK_POSITION_FAILURE;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area || !search);
	BUG_ON(!rwsem_is_locked(&node->full_lock));

	SSDFS_DBG("node_id %u, item_index %u\n",
		  node->node_id, search->result.start_index);
#endif /* CONFIG_SSDFS_DEBUG */

	item_index = search->result.start_index;
	if ((item_index + search->request.count) > area->items_capacity) {
		SSDFS_ERR("invalid request: "
			  "item_index %u, count %u\n",
			  item_index, search->request.count);
		return SSDFS_CHECK_POSITION_FAILURE;
	}

	if (item_index >= area->items_count) {
		if (area->items_count == 0)
			item_index = area->items_count;
		else
			item_index = area->items_count - 1;

		search->result.start_index = item_index;
	}

	if (area->items_count == 0) {
		/* empty node: any position is correct for insertion */
		return SSDFS_CORRECT_POSITION;
	}

	err = ssdfs_snapshots_btree_node_get_item(node, area,
						  item_index, &item);
	if (unlikely(err)) {
		SSDFS_ERR("fail to extract the snapshot item: "
			  "item_index %u, err %d\n",
			  item_index, err);
		return SSDFS_CHECK_POSITION_FAILURE;
	}

	if (is_item_snapshot(&item)) {
		direction =
			is_requested_snapshot_position_correct(&item.snapshot,
								search);
	} else if (is_item_peb2time_record(&item)) {
		direction =
			is_requested_peb2time_position_correct(&item.peb2time,
								search);
	} else {
		SSDFS_ERR("corrupted record: magic %#x\n",
			  le16_to_cpu(item.magic));
		return SSDFS_CHECK_POSITION_FAILURE;
	}

	return direction;
}

/*
 * ssdfs_check_snapshot_from_left() - check snapshot from the left
 * @snapshot: snapshot record
 * @item_index: index of item
 * @search: search object
 *
 * This method tries to check the snapshot record from the left.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - continue search.
 */
static
int ssdfs_check_snapshot_from_left(struct ssdfs_snapshot *snapshot,
				   int item_index,
				   struct ssdfs_btree_search *search)
{
	u64 ino;
	u64 create_time;
	u32 req_flags;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!snapshot || !search);
	BUG_ON(!is_item_snapshot(snapshot));
#endif /* CONFIG_SSDFS_DEBUG */

	ino = le64_to_cpu(snapshot->ino);
	create_time = le64_to_cpu(snapshot->create_time);
	req_flags = search->request.flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, create_time %llx, "
		  "req_flags %#x\n",
		  ino, create_time, req_flags);
#endif /* CONFIG_SSDFS_DEBUG */

	if (search->request.start.hash == create_time) {
		if (req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_INO) {
			if (ino == search->request.start.ino) {
				/* continue logic */
				goto check_uuid;
			} else if (ino < search->request.start.ino) {
				search->result.start_index =
						(u16)(item_index + 1);
				return 0;
			} else
				return -EAGAIN;
		} else {
			SSDFS_ERR("invalid request: "
				  "req_flags %#x\n",
				  req_flags);
			return -ERANGE;
		}

check_uuid:
		if (req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_UUID) {
			u8 *uuid = search->request.start.uuid;
			if (is_uuids_identical(uuid, snapshot->uuid)) {
				/*
				 * continue logic.
				 */
			} else {
				SSDFS_ERR("invalid request: "
					  "UUID1 %pUb, UUID2 %pUb\n",
					  search->request.start.uuid,
					  snapshot->uuid);
				return -ERANGE;
			}
		} else {
			SSDFS_ERR("invalid request: "
				  "req_flags %#x\n",
				  req_flags);
			return -ERANGE;
		}

		search->result.start_index = (u16)item_index;
		return 0;
	} else if (create_time < search->request.start.hash) {
		search->result.start_index = (u16)(item_index + 1);
		return 0;
	}

	return -EAGAIN;
}

/*
 * ssdfs_check_peb2time_from_left() - check PEB2time from the left
 * @peb2time: PEB2time record
 * @item_index: index of item
 * @search: search object
 *
 * This method tries to check the PEB2time record from the left.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - continue search.
 */
static
int ssdfs_check_peb2time_from_left(struct ssdfs_peb2time_set *peb2time,
				   int item_index,
				   struct ssdfs_btree_search *search)
{
	u64 create_time;
	u32 req_flags;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!peb2time || !search);
	BUG_ON(!is_item_peb2time_record(peb2time));
#endif /* CONFIG_SSDFS_DEBUG */

	/* sorting key of the set */
	create_time = ssdfs_get_peb2time_set_key(peb2time);
	req_flags = search->request.flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("create_time %llx, req_flags %#x\n",
		  create_time, req_flags);
#endif /* CONFIG_SSDFS_DEBUG */

	if (search->request.start.hash == create_time) {
		search->result.start_index = (u16)item_index;
		return 0;
	} else if (create_time < search->request.start.hash) {
		search->result.start_index = (u16)(item_index + 1);
		return 0;
	}

	return -EAGAIN;
}

/*
 * ssdfs_find_correct_position_from_left() - find position from the left
 * @node: pointer on node object
 * @area: items area descriptor
 * @search: search object
 *
 * This method tries to find a correct position of the snapshot
 * from the left side of snapshots' sequence in the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_find_correct_position_from_left(struct ssdfs_btree_node *node,
				    struct ssdfs_btree_node_items_area *area,
				    struct ssdfs_btree_search *search)
{
	union ssdfs_snapshot_item item;
	int item_index;
	u32 req_flags;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area || !search);
	BUG_ON(!rwsem_is_locked(&node->full_lock));

	SSDFS_DBG("node_id %u, item_index %u\n",
		  node->node_id, search->result.start_index);
#endif /* CONFIG_SSDFS_DEBUG */

	item_index = search->result.start_index;
	if ((item_index + search->request.count) > area->items_capacity) {
		SSDFS_ERR("invalid request: "
			  "item_index %u, count %u\n",
			  item_index, search->request.count);
		return -ERANGE;
	}

	if (item_index >= area->items_count) {
		if (area->items_count == 0)
			item_index = area->items_count;
		else
			item_index = area->items_count - 1;

		search->result.start_index = (u16)item_index;
		return 0;
	}

	req_flags = search->request.flags;

	for (; item_index >= 0; item_index--) {
		err = ssdfs_snapshots_btree_node_get_item(node, area,
							  (u16)item_index,
							  &item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to extract the snapshot item: "
				  "item_index %d, err %d\n",
				  item_index, err);
			return err;
		}

		if (is_item_snapshot(&item)) {
			err = ssdfs_check_snapshot_from_left(&item.snapshot,
							     item_index,
							     search);
			if (err == -EAGAIN) {
				err = 0;
				continue;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to check item: "
					  "item_index %d, err %d\n",
					  item_index, err);
				return err;
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("found snapshot: item_index %d\n",
					  item_index);
#endif /* CONFIG_SSDFS_DEBUG */
				return 0;
			}
		} else if (is_item_peb2time_record(&item)) {
			err = ssdfs_check_peb2time_from_left(&item.peb2time,
							     item_index,
							     search);
			if (err == -EAGAIN) {
				err = 0;
				continue;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to check item: "
					  "item_index %d, err %d\n",
					  item_index, err);
				return err;
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("found peb2time record: "
					  "item_index %d\n",
					  item_index);
#endif /* CONFIG_SSDFS_DEBUG */
				return 0;
			}
		} else {
			SSDFS_ERR("corrupted record: magic %#x\n",
				  le16_to_cpu(item.magic));
			return -ERANGE;
		}
	}

	search->result.start_index = 0;
	return 0;
}

/*
 * ssdfs_check_snapshot_from_right() - check snapshot from the right
 * @snapshot: snapshot record
 * @item_index: index of item
 * @search: search object
 *
 * This method tries to check the snapshot record from the right.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - continue search.
 */
static
int ssdfs_check_snapshot_from_right(struct ssdfs_snapshot *snapshot,
				    int item_index,
				    struct ssdfs_btree_search *search)
{
	u64 ino;
	u64 create_time;
	u32 req_flags;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!snapshot || !search);
	BUG_ON(!is_item_snapshot(snapshot));
#endif /* CONFIG_SSDFS_DEBUG */

	ino = le64_to_cpu(snapshot->ino);
	create_time = le64_to_cpu(snapshot->create_time);
	req_flags = search->request.flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("ino %llu, create_time %llx, "
		  "req_flags %#x\n",
		  ino, create_time, req_flags);
#endif /* CONFIG_SSDFS_DEBUG */

	if (search->request.start.hash == create_time) {
		if (req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_INO) {
			if (ino == search->request.start.ino) {
				/* continue logic */
				goto check_uuid;
			} else if (search->request.start.ino < ino) {
				if (item_index == 0) {
					search->result.start_index =
							(u16)item_index;
				} else {
					search->result.start_index =
							(u16)(item_index - 1);
				}

				return 0;
			} else
				return -EAGAIN;
		} else {
			SSDFS_ERR("invalid request: "
				  "req_flags %#x\n",
				  req_flags);
			return -ERANGE;
		}

check_uuid:
		if (req_flags & SSDFS_BTREE_SEARCH_HAS_VALID_UUID) {
			u8 *uuid = search->request.start.uuid;
			if (is_uuids_identical(uuid, snapshot->uuid)) {
				/*
				 * continue logic.
				 */
			} else {
				SSDFS_ERR("invalid request: "
					  "UUID1 %pUb, UUID2 %pUb\n",
					  search->request.start.uuid,
					  snapshot->uuid);
				return -ERANGE;
			}
		} else {
			SSDFS_ERR("invalid request: "
				  "req_flags %#x\n",
				  req_flags);
			return -ERANGE;
		}

		search->result.start_index = (u16)item_index;
		return 0;
	} else if (search->request.end.hash < create_time) {
		if (item_index == 0) {
			search->result.start_index =
					(u16)item_index;
		} else {
			search->result.start_index =
					(u16)(item_index - 1);
		}

		return 0;
	}

	return -EAGAIN;
}

/*
 * ssdfs_check_peb2time_from_right() - check PEB2time from the right
 * @peb2time: PEB2time record
 * @item_index: index of item
 * @search: search object
 *
 * This method tries to check the PEB2time record from the right.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EAGAIN     - continue search.
 */
static
int ssdfs_check_peb2time_from_right(struct ssdfs_peb2time_set *peb2time,
				    int item_index,
				    struct ssdfs_btree_search *search)
{
	u64 create_time;
	u32 req_flags;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!peb2time || !search);
	BUG_ON(!is_item_peb2time_record(peb2time));
#endif /* CONFIG_SSDFS_DEBUG */

	/* sorting key of the set */
	create_time = ssdfs_get_peb2time_set_key(peb2time);
	req_flags = search->request.flags;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("create_time %llx, req_flags %#x\n",
		  create_time, req_flags);
#endif /* CONFIG_SSDFS_DEBUG */

	if (search->request.start.hash == create_time) {
		search->result.start_index = (u16)item_index;
		return 0;
	} else if (search->request.end.hash < create_time) {
		if (item_index == 0) {
			search->result.start_index =
					(u16)item_index;
		} else {
			search->result.start_index =
					(u16)(item_index - 1);
		}

		return 0;
	}

	return -EAGAIN;
}

/*
 * ssdfs_find_correct_position_from_right() - find position from the right
 * @node: pointer on node object
 * @area: items area descriptor
 * @search: search object
 *
 * This method tries to find a correct position of the snapshot item
 * from the right side of snapshot items' sequence in the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_find_correct_position_from_right(struct ssdfs_btree_node *node,
				    struct ssdfs_btree_node_items_area *area,
				    struct ssdfs_btree_search *search)
{
	union ssdfs_snapshot_item item;
	int item_index;
	u32 req_flags;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area || !search);
	BUG_ON(!rwsem_is_locked(&node->full_lock));

	SSDFS_DBG("node_id %u, item_index %u\n",
		  node->node_id, search->result.start_index);
#endif /* CONFIG_SSDFS_DEBUG */

	item_index = search->result.start_index;
	if ((item_index + search->request.count) > area->items_capacity) {
		SSDFS_ERR("invalid request: "
			  "item_index %u, count %u\n",
			  item_index, search->request.count);
		return -ERANGE;
	}

	if (item_index >= area->items_count) {
		if (area->items_count == 0)
			item_index = area->items_count;
		else
			item_index = area->items_count - 1;

		search->result.start_index = (u16)item_index;
		return 0;
	}

	req_flags = search->request.flags;

	for (; item_index >= 0; item_index--) {
		err = ssdfs_snapshots_btree_node_get_item(node, area,
							  (u16)item_index,
							  &item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to extract the snapshot item: "
				  "item_index %d, err %d\n",
				  item_index, err);
			return err;
		}

		if (is_item_snapshot(&item)) {
			err = ssdfs_check_snapshot_from_right(&item.snapshot,
							      item_index,
							      search);
			if (err == -EAGAIN) {
				err = 0;
				continue;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to check item: "
					  "item_index %d, err %d\n",
					  item_index, err);
				return err;
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("found snapshot: item_index %d\n",
					  item_index);
#endif /* CONFIG_SSDFS_DEBUG */
				return 0;
			}
		} else if (is_item_peb2time_record(&item)) {
			err = ssdfs_check_peb2time_from_right(&item.peb2time,
							      item_index,
							      search);
			if (err == -EAGAIN) {
				err = 0;
				continue;
			} else if (unlikely(err)) {
				SSDFS_ERR("fail to check item: "
					  "item_index %d, err %d\n",
					  item_index, err);
				return err;
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("found peb2time record: "
					  "item_index %d\n",
					  item_index);
#endif /* CONFIG_SSDFS_DEBUG */
				return 0;
			}
		} else {
			SSDFS_ERR("corrupted record: magic %#x\n",
				  le16_to_cpu(item.magic));
			return -ERANGE;
		}
	}

	search->result.start_index = area->items_count;
	return 0;
}

/*
 * ssdfs_clean_lookup_table() - clean unused space of lookup table
 * @node: pointer on node object
 * @area: items area descriptor
 * @start_index: starting index
 *
 * This method tries to clean the unused space of lookup table.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_clean_lookup_table(struct ssdfs_btree_node *node,
			     struct ssdfs_btree_node_items_area *area,
			     u16 start_index)
{
	__le64 *lookup_table;
	u16 lookup_index;
	u16 item_index;
	u16 items_count;
	u16 items_capacity;
	u16 cleaning_indexes;
	u32 cleaning_bytes;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area);
	BUG_ON(!rwsem_is_locked(&node->full_lock));
	BUG_ON(!rwsem_is_locked(&node->header_lock));

	SSDFS_DBG("node_id %u, start_index %u\n",
		  node->node_id, start_index);
#endif /* CONFIG_SSDFS_DEBUG */

	items_capacity = node->items_area.items_capacity;
	if (start_index >= items_capacity) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("start_index %u >= items_capacity %u\n",
			  start_index, items_capacity);
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;
	}

	lookup_table = node->raw.snapshots_header.lookup_table;

	lookup_index = ssdfs_convert_item2lookup_index(node->node_size,
						       start_index);
	if (unlikely(lookup_index >= SSDFS_SNAPSHOTS_BTREE_LOOKUP_TABLE_SIZE)) {
		SSDFS_ERR("invalid lookup_index %u\n",
			  lookup_index);
		return -ERANGE;
	}

	items_count = node->items_area.items_count;
	item_index = ssdfs_convert_lookup2item_index(node->node_size,
						     lookup_index);
	if (unlikely(item_index >= items_capacity)) {
		SSDFS_ERR("item_index %u >= items_capacity %u\n",
			  item_index, items_capacity);
		return -ERANGE;
	}

	if (item_index != start_index)
		lookup_index++;

	cleaning_indexes =
		SSDFS_SNAPSHOTS_BTREE_LOOKUP_TABLE_SIZE - lookup_index;
	cleaning_bytes = cleaning_indexes * sizeof(__le64);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("lookup_index %u, cleaning_indexes %u, cleaning_bytes %u\n",
		  lookup_index, cleaning_indexes, cleaning_bytes);
#endif /* CONFIG_SSDFS_DEBUG */

	memset(&lookup_table[lookup_index], 0xFF, cleaning_bytes);

	return 0;
}

/*
 * ssdfs_correct_lookup_table() - correct lookup table of the node
 * @node: pointer on node object
 * @area: items area descriptor
 * @start_index: starting index of the range
 * @range_len: number of items in the range
 *
 * This method tries to correct the lookup table of the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_correct_lookup_table(struct ssdfs_btree_node *node,
				struct ssdfs_btree_node_items_area *area,
				u16 start_index, u16 range_len)
{
	__le64 *lookup_table;
	union ssdfs_snapshot_item item;
	int i;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area);
	BUG_ON(!rwsem_is_locked(&node->full_lock));
	BUG_ON(!rwsem_is_locked(&node->header_lock));

	SSDFS_DBG("node_id %u, start_index %u, range_len %u\n",
		  node->node_id, start_index, range_len);
#endif /* CONFIG_SSDFS_DEBUG */

	if (range_len == 0) {
		SSDFS_DBG("range_len == 0\n");
		return 0;
	}

	lookup_table = node->raw.snapshots_header.lookup_table;

	for (i = 0; i < range_len; i++) {
		int item_index = start_index + i;
		u16 lookup_index;

		if (is_hash_for_lookup_table(node->node_size, item_index)) {
			lookup_index =
				ssdfs_convert_item2lookup_index(node->node_size,
								item_index);

			err = ssdfs_snapshots_btree_node_get_item(node, area,
								(u16)item_index,
								&item);
			if (unlikely(err)) {
				SSDFS_ERR("fail to extract snapshot item: "
					  "item_index %d, err %d\n",
					  item_index, err);
				return err;
			}

			if (is_item_snapshot(&item)) {
				lookup_table[lookup_index] =
					item.snapshot.create_time;
			} else if (is_item_peb2time_record(&item)) {
				u64 set_key =
				    ssdfs_get_peb2time_set_key(&item.peb2time);

				lookup_table[lookup_index] =
						cpu_to_le64(set_key);
			} else {
				SSDFS_ERR("corrupted record: magic %#x\n",
					  le16_to_cpu(item.magic));
				return -ERANGE;
			}
		}
	}

	return 0;
}

/*
 * ssdfs_initialize_lookup_table() - initialize lookup table
 * @node: pointer on node object
 */
static
void ssdfs_initialize_lookup_table(struct ssdfs_btree_node *node)
{
	__le64 *lookup_table;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node);
	BUG_ON(!rwsem_is_locked(&node->header_lock));

	SSDFS_DBG("node_id %u\n", node->node_id);
#endif /* CONFIG_SSDFS_DEBUG */

	lookup_table = node->raw.snapshots_header.lookup_table;
	memset(lookup_table, 0xFF,
		sizeof(__le64) * SSDFS_SNAPSHOTS_BTREE_LOOKUP_TABLE_SIZE);
}

/*
 * ssdfs_show_snapshot_items() - show snapshot items
 * @node: pointer on node object
 * @items_area: items area descriptor
 */
static inline
void ssdfs_show_snapshot_items(struct ssdfs_btree_node *node,
				struct ssdfs_btree_node_items_area *items_area)
{
	union ssdfs_snapshot_item item;
	int i;
	int err;

	for (i = 0; i < items_area->items_count; i++) {
		err = ssdfs_snapshots_btree_node_get_item(node,
							  items_area,
							  i,
							  &item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get snapshot item: "
				  "err %d\n", err);
			return;
		}

		if (is_item_snapshot(&item)) {
			SSDFS_ERR("SNAPSHOT: index %d, "
				  "ino %llu, create_time %llx\n",
				  i,
				  le64_to_cpu(item.snapshot.ino),
				  le64_to_cpu(item.snapshot.create_time));
		} else if (is_item_peb2time_record(&item)) {
			SSDFS_ERR("PEB2TIME: index %d, "
				  "create_time %llx, key %llx, "
				  "pairs_count %u\n",
				  i,
				  le64_to_cpu(item.peb2time.create_time),
				  ssdfs_get_peb2time_set_key(&item.peb2time),
				  item.peb2time.pairs_count);
		} else {
			SSDFS_ERR("corrupted record: magic %#x\n",
				  le16_to_cpu(item.magic));
			return;
		}
	}
}

/*
 * ssdfs_find_peb2time_position() - find position of PEB2time set
 * @node: pointer on node object
 * @area: items area descriptor
 * @search: search object
 *
 * This method finds the position of a new PEB2time set in the node:
 * the set is placed before the first item with the sorting key
 * bigger than the set's key. The items of the node are sorted by
 * ssdfs_get_snapshot_item_key(), so the position is found by binary search.
 *
 * RETURN:
 * [success] - search->result.start_index contains the position.
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_find_peb2time_position(struct ssdfs_btree_node *node,
				 struct ssdfs_btree_node_items_area *area,
				 struct ssdfs_btree_search *search)
{
	union ssdfs_snapshot_item item;
	u64 key = search->request.end.hash;
	int lower = 0;
	int upper = area->items_count;
	int middle;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area || !search);
	BUG_ON(!rwsem_is_locked(&node->full_lock));
#endif /* CONFIG_SSDFS_DEBUG */

	while (lower < upper) {
		middle = lower + (upper - lower) / 2;

		err = ssdfs_snapshots_btree_node_get_item(node, area,
							  (u16)middle,
							  &item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to extract the snapshot item: "
				  "item_index %d, err %d\n",
				  middle, err);
			return err;
		}

		if (ssdfs_get_snapshot_item_key(&item) > key)
			upper = middle;
		else
			lower = middle + 1;
	}

	search->result.start_index = (u16)lower;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("node_id %u, key %llx, position %d\n",
		  node->node_id, key, lower);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * __ssdfs_snapshots_btree_node_insert() - insert range into node
 * @node: pointer on node object
 * @search: search object
 *
 * This method tries to insert the range of items into the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 */
static
int __ssdfs_snapshots_btree_node_insert(struct ssdfs_btree_node *node,
					struct ssdfs_btree_search *search)
{
	struct ssdfs_btree *tree;
	struct ssdfs_snapshots_btree_info *tree_info;
	struct ssdfs_snapshots_btree_node_header *hdr;
	struct ssdfs_btree_node_items_area items_area;
	union ssdfs_snapshot_item item;
	size_t item_size = sizeof(union ssdfs_snapshot_item);
	u64 old_hash;
	u64 start_hash = U64_MAX, end_hash = U64_MAX;
	u64 cur_hash;
	u16 item_index;
	int free_items;
	u16 range_len;
	u16 selected_items = 0;
	u32 used_space;
	u64 ino;
	int direction;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (atomic_read(&node->items_area.state)) {
	case SSDFS_BTREE_NODE_ITEMS_AREA_EXIST:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid items_area state %#x\n",
			  atomic_read(&node->items_area.state));
		return -ERANGE;
	}

	tree = node->tree;

	switch (tree->type) {
	case SSDFS_SNAPSHOTS_BTREE:
		/* expected btree type */
		break;

	default:
		SSDFS_ERR("invalid btree type %#x\n", tree->type);
		return -ERANGE;
	}

	tree_info = container_of(tree,
				 struct ssdfs_snapshots_btree_info,
				 generic_tree);

	down_read(&node->header_lock);
	ssdfs_memcpy(&items_area,
		     0, sizeof(struct ssdfs_btree_node_items_area),
		     &node->items_area,
		     0, sizeof(struct ssdfs_btree_node_items_area),
		     sizeof(struct ssdfs_btree_node_items_area));
	old_hash = node->items_area.start_hash;
	up_read(&node->header_lock);

	if (items_area.items_capacity == 0 ||
	    items_area.items_capacity < items_area.items_count) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("invalid items accounting: "
			  "node_id %u, items_capacity %u, items_count %u\n",
			  node->node_id, items_area.items_capacity,
			  items_area.items_count);
		return -EFAULT;
	}

	if (items_area.min_item_size != item_size ||
	    items_area.max_item_size != item_size) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("min_item_size %u, max_item_size %u, "
			  "item_size %zu\n",
			  items_area.min_item_size, items_area.max_item_size,
			  item_size);
		return -EFAULT;
	}

	if (items_area.area_size == 0 ||
	    items_area.area_size >= node->node_size) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("invalid area_size %u\n",
			  items_area.area_size);
		return -EFAULT;
	}

	if (items_area.free_space > items_area.area_size) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("free_space %u > area_size %u\n",
			  items_area.free_space, items_area.area_size);
		return -EFAULT;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("items_capacity %u, items_count %u\n",
		  items_area.items_capacity,
		  items_area.items_count);
	SSDFS_DBG("items_area: start_hash %llx, end_hash %llx\n",
		  items_area.start_hash, items_area.end_hash);
	SSDFS_DBG("area_size %u, free_space %u\n",
		  items_area.area_size,
		  items_area.free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	free_items = items_area.items_capacity - items_area.items_count;
	if (unlikely(free_items < 0)) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_WARN("invalid free_items %d\n",
			   free_items);
		return -EFAULT;
	} else if (free_items == 0) {
		SSDFS_DBG("node hasn't free items\n");
		return -ENOSPC;
	}

	if (((u64)free_items * item_size) > items_area.free_space) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("invalid free_items: "
			  "free_items %d, item_size %zu, free_space %u\n",
			  free_items, item_size, items_area.free_space);
		return -EFAULT;
	}

	item_index = search->result.start_index;
	if ((item_index + search->request.count) > items_area.items_capacity) {
		SSDFS_ERR("invalid request: "
			  "item_index %u, count %u\n",
			  item_index, search->request.count);
		return -ERANGE;
	}

	down_write(&node->full_lock);
	down_write(&node->header_lock);

	if (is_peb2time_record_requested(search)) {
		err = ssdfs_find_peb2time_position(node, &items_area, search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to find position of PEB2time set: "
				  "err %d\n", err);
			goto finish_detect_affected_items;
		}

		direction = SSDFS_CORRECT_POSITION;
	} else {
		direction = is_requested_position_correct(node, &items_area,
							  search);
	}

	switch (direction) {
	case SSDFS_CORRECT_POSITION:
		/* do nothing */
		break;

	case SSDFS_SEARCH_LEFT_DIRECTION:
		err = ssdfs_find_correct_position_from_left(node, &items_area,
							    search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to find the correct position: "
				  "err %d\n",
				  err);
			goto finish_detect_affected_items;
		}
		break;

	case SSDFS_SEARCH_RIGHT_DIRECTION:
		err = ssdfs_find_correct_position_from_right(node, &items_area,
							     search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to find the correct position: "
				  "err %d\n",
				  err);
			goto finish_detect_affected_items;
		}
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("fail to check requested position\n");
		goto finish_detect_affected_items;
	}

	range_len = items_area.items_count - search->result.start_index;
	selected_items = range_len + search->request.count;

	item_index = search->result.start_index;
	if ((item_index + selected_items) > items_area.items_capacity) {
		err = -ERANGE;
		SSDFS_ERR("invalid snapshots_count: "
			  "item_index %u, snapshots_count %u, "
			  "items_capacity %u\n",
			  item_index, selected_items,
			  items_area.items_capacity);
		goto finish_detect_affected_items;
	}

	if (items_area.items_count == 0)
		goto lock_items_range;

	start_hash = search->request.start.hash;
	end_hash = search->request.end.hash;

	if (item_index > 0) {
		err = ssdfs_snapshots_btree_node_get_item(node,
							  &items_area,
							  item_index - 1,
							  &item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get snapshot item: "
				  "err %d\n", err);
			goto finish_detect_affected_items;
		}

		if (is_item_snapshot(&item)) {
			ino = le64_to_cpu(item.snapshot.ino);
			cur_hash = le64_to_cpu(item.snapshot.create_time);

			/* items are sorted by (create_time, ino) */
			if (cur_hash < start_hash ||
			    (cur_hash == start_hash &&
			     (is_peb2time_record_requested(search) ||
			      ino < search->request.start.ino))) {
				/*
				 * expected state
				 */
			} else {
				SSDFS_ERR("invalid range: item_index %u, "
					  "cur_hash %llx, "
					  "start_hash %llx, end_hash %llx\n",
					  item_index, cur_hash,
					  start_hash, end_hash);

				ssdfs_show_snapshot_items(node, &items_area);

				err = -ERANGE;
				goto finish_detect_affected_items;
			}
		} else if (is_item_peb2time_record(&item)) {
			cur_hash = ssdfs_get_peb2time_set_key(&item.peb2time);

			/*
			 * The snapshot with the same time as set's key
			 * is located before the set.
			 */
			if (cur_hash < start_hash ||
			    (cur_hash == start_hash &&
			     is_peb2time_record_requested(search))) {
				/*
				 * expected state
				 */
			} else {
				SSDFS_ERR("invalid range: item_index %u, "
					  "cur_hash %llx, "
					  "start_hash %llx, end_hash %llx\n",
					  item_index, cur_hash,
					  start_hash, end_hash);

				ssdfs_show_snapshot_items(node, &items_area);

				err = -ERANGE;
				goto finish_detect_affected_items;
			}
		} else {
			err = -ERANGE;
			SSDFS_ERR("corrupted record: magic %#x\n",
				  le16_to_cpu(item.magic));
			goto finish_detect_affected_items;
		}
	}

	if (item_index < items_area.items_count) {
		err = ssdfs_snapshots_btree_node_get_item(node,
							  &items_area,
							  item_index,
							  &item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get snapshot item: "
				  "err %d\n", err);
			goto finish_detect_affected_items;
		}

		if (is_item_snapshot(&item)) {
			ino = le64_to_cpu(item.snapshot.ino);
			cur_hash = le64_to_cpu(item.snapshot.create_time);

			/* items are sorted by (create_time, ino) */
			if (end_hash < cur_hash ||
			    (end_hash == cur_hash &&
			     !is_peb2time_record_requested(search) &&
			     search->request.end.ino < ino)) {
				/*
				 * expected state
				 */
			} else {
				SSDFS_ERR("invalid range: item_index %u, "
					  "cur_hash %llx, "
					  "start_hash %llx, end_hash %llx\n",
					  item_index, cur_hash,
					  start_hash, end_hash);

				ssdfs_show_snapshot_items(node, &items_area);

				err = -ERANGE;
				goto finish_detect_affected_items;
			}
		} else if (is_item_peb2time_record(&item)) {
			cur_hash = ssdfs_get_peb2time_set_key(&item.peb2time);

			if (end_hash < cur_hash ||
			    (end_hash == cur_hash &&
			     !is_peb2time_record_requested(search))) {
				/*
				 * expected state
				 */
			} else {
				SSDFS_ERR("invalid range: item_index %u, "
					  "cur_hash %llx, "
					  "start_hash %llx, end_hash %llx\n",
					  item_index, cur_hash,
					  start_hash, end_hash);

				ssdfs_show_snapshot_items(node, &items_area);

				err = -ERANGE;
				goto finish_detect_affected_items;
			}
		} else {
			err = -ERANGE;
			SSDFS_ERR("corrupted record: magic %#x\n",
				  le16_to_cpu(item.magic));
			goto finish_detect_affected_items;
		}
	}

lock_items_range:
	err = ssdfs_lock_items_range(node, item_index, selected_items);
	if (err == -ENOENT) {
		up_write(&node->header_lock);
		up_write(&node->full_lock);
		wake_up_all(&node->wait_queue);
		return -ERANGE;
	} else if (err == -ENODATA) {
		up_write(&node->header_lock);
		up_write(&node->full_lock);
		wake_up_all(&node->wait_queue);
		return -ERANGE;
	} else if (unlikely(err))
		BUG();

finish_detect_affected_items:
	downgrade_write(&node->full_lock);

	if (unlikely(err)) {
		downgrade_write(&node->header_lock);
		goto finish_insert_item;
	}

	err = ssdfs_shift_range_right(node, &items_area, item_size,
				      item_index, range_len,
				      search->request.count);
	if (unlikely(err)) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("fail to shift dentries range: "
			  "start %u, count %u, err %d\n",
			  item_index, search->request.count,
			  err);
		downgrade_write(&node->header_lock);
		goto unlock_items_range;
	}

	ssdfs_debug_btree_node_object(node);

	err = ssdfs_generic_insert_range(node, &items_area,
					 item_size, search);
	if (unlikely(err)) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("fail to insert item: err %d\n",
			  err);
		downgrade_write(&node->header_lock);
		goto unlock_items_range;
	}

	node->items_area.items_count += search->request.count;
	if (node->items_area.items_count > node->items_area.items_capacity) {
		err = -ERANGE;
		SSDFS_ERR("items_count %u > items_capacity %u\n",
			  node->items_area.items_count,
			  node->items_area.items_capacity);
		goto finish_items_area_correction;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("items_capacity %u, items_count %u\n",
		  items_area.items_capacity,
		  items_area.items_count);
#endif /* CONFIG_SSDFS_DEBUG */

	used_space = (u32)search->request.count * item_size;
	if (used_space > node->items_area.free_space) {
		err = -ERANGE;
		SSDFS_ERR("used_space %u > free_space %u\n",
			  used_space,
			  node->items_area.free_space);
		goto finish_items_area_correction;
	}
	node->items_area.free_space -= used_space;

	err = ssdfs_snapshots_btree_node_get_item(node, &node->items_area,
						  0, &item);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get snapshot item: "
			  "err %d\n", err);
		goto finish_items_area_correction;
	}

	if (is_item_snapshot(&item))
		start_hash = le64_to_cpu(item.snapshot.create_time);
	else if (is_item_peb2time_record(&item))
		start_hash = ssdfs_get_peb2time_set_key(&item.peb2time);
	else
		start_hash = U64_MAX;

	err = ssdfs_snapshots_btree_node_get_item(node,
					&node->items_area,
					node->items_area.items_count - 1,
					&item);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get snapshot item: "
			  "err %d\n", err);
		goto finish_items_area_correction;
	}

	if (is_item_snapshot(&item))
		end_hash = le64_to_cpu(item.snapshot.create_time);
	else if (is_item_peb2time_record(&item))
		end_hash = ssdfs_get_peb2time_set_key(&item.peb2time);
	else
		end_hash = U64_MAX;

	if (start_hash >= U64_MAX || end_hash >= U64_MAX) {
		err = -ERANGE;
		SSDFS_ERR("start_hash %llx, end_hash %llx\n",
			  start_hash, end_hash);
		goto finish_items_area_correction;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("BEFORE: node_id %u, start_hash %llx, end_hash %llx\n",
		  node->node_id,
		  node->items_area.start_hash,
		  node->items_area.end_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	node->items_area.start_hash = start_hash;
	node->items_area.end_hash = end_hash;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("AFTER: node_id %u, start_hash %llx, end_hash %llx\n",
		  node->node_id, start_hash, end_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_correct_lookup_table(node, &node->items_area,
					 item_index, selected_items);
	if (unlikely(err)) {
		SSDFS_ERR("fail to correct lookup table: "
			  "err %d\n", err);
		goto finish_items_area_correction;
	}

	hdr = &node->raw.snapshots_header;

	le32_add_cpu(&hdr->snapshots_count, search->request.count);
	atomic64_add(search->request.count, &tree_info->snapshots_count);

finish_items_area_correction:
	downgrade_write(&node->header_lock);

	if (unlikely(err)) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		goto unlock_items_range;
	}

	err = ssdfs_set_node_header_dirty(node, items_area.items_capacity);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set header dirty: err %d\n",
			  err);
		goto unlock_items_range;
	}

	err = ssdfs_set_dirty_items_range(node, items_area.items_capacity,
					  item_index, selected_items);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set items range as dirty: "
			  "start %u, count %u, err %d\n",
			  item_index, selected_items, err);
		goto unlock_items_range;
	}

unlock_items_range:
	ssdfs_unlock_items_range(node, item_index, selected_items);

finish_insert_item:
	up_read(&node->header_lock);
	up_read(&node->full_lock);

	switch (atomic_read(&node->type)) {
	case SSDFS_BTREE_HYBRID_NODE:
		if (items_area.items_count == 0) {
			struct ssdfs_btree_index_key key;

			spin_lock(&node->descriptor_lock);
			ssdfs_memcpy(&key,
				     0, sizeof(struct ssdfs_btree_index_key),
				     &node->node_index,
				     0, sizeof(struct ssdfs_btree_index_key),
				     sizeof(struct ssdfs_btree_index_key));
			spin_unlock(&node->descriptor_lock);

			key.index.hash = cpu_to_le64(start_hash);

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("node_id %u, node_type %#x, "
				  "node_height %u, hash %llx\n",
				  le32_to_cpu(key.node_id),
				  key.node_type,
				  key.height,
				  le64_to_cpu(key.index.hash));
#endif /* CONFIG_SSDFS_DEBUG */

			err = ssdfs_btree_node_add_index(node, &key);
			if (unlikely(err)) {
				SSDFS_ERR("fail to add index: err %d\n", err);
				return err;
			}
		} else if (old_hash != start_hash) {
			struct ssdfs_btree_index_key old_key, new_key;

			spin_lock(&node->descriptor_lock);
			ssdfs_memcpy(&old_key,
				     0, sizeof(struct ssdfs_btree_index_key),
				     &node->node_index,
				     0, sizeof(struct ssdfs_btree_index_key),
				     sizeof(struct ssdfs_btree_index_key));
			ssdfs_memcpy(&new_key,
				     0, sizeof(struct ssdfs_btree_index_key),
				     &node->node_index,
				     0, sizeof(struct ssdfs_btree_index_key),
				     sizeof(struct ssdfs_btree_index_key));
			spin_unlock(&node->descriptor_lock);

			old_key.index.hash = cpu_to_le64(old_hash);
			new_key.index.hash = cpu_to_le64(start_hash);

			err = ssdfs_btree_node_change_index(node,
							&old_key, &new_key);
			if (unlikely(err)) {
				SSDFS_ERR("fail to change index: err %d\n",
					  err);
				return err;
			}
		}
		break;

	default:
		/* do nothing */
		break;
	}

	ssdfs_debug_btree_node_object(node);

	return err;
}

/*
 * ssdfs_snapshots_btree_node_insert_item() - insert item in the node
 * @node: pointer on node object
 * @search: pointer on search request object
 *
 * This method tries to insert an item in the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENOSPC     - node hasn't free items.
 * %-ENOMEM     - fail to allocate memory.
 */
static
int ssdfs_snapshots_btree_node_insert_item(struct ssdfs_btree_node *node,
					   struct ssdfs_btree_search *search)
{
	int state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
	SSDFS_DBG("free_space %u\n", node->items_area.free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (search->result.state) {
	case SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND:
	case SSDFS_BTREE_SEARCH_OUT_OF_RANGE:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid result's state %#x\n",
			  search->result.state);
		return -ERANGE;
	}

	if (search->result.err == -ENODATA) {
		search->result.err = 0;
		/*
		 * Node doesn't contain requested item.
		 */
	} else if (search->result.err) {
		SSDFS_WARN("invalid search result: err %d\n",
			   search->result.err);
		return search->result.err;
	}

	if (is_btree_search_contains_new_item(search)) {
		switch (search->result.raw_buf.state) {
		case SSDFS_BTREE_SEARCH_UNKNOWN_BUFFER_STATE:
			search->result.raw_buf.state =
					SSDFS_BTREE_SEARCH_INLINE_BUFFER;
#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */
			search->result.raw_buf.place.ptr =
						&search->raw.snapshot;
			search->result.raw_buf.size =
						sizeof(struct ssdfs_snapshot);
			search->result.raw_buf.item_size =
						sizeof(struct ssdfs_snapshot);
			search->result.raw_buf.items_count = 1;
			break;

		case SSDFS_BTREE_SEARCH_INLINE_BUFFER:
#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!search->result.raw_buf.place.ptr);
			BUG_ON(search->result.raw_buf.size !=
					sizeof(struct ssdfs_snapshot));
			BUG_ON(search->result.raw_buf.items_count != 1);
#endif /* CONFIG_SSDFS_DEBUG */
			break;

		default:
			SSDFS_ERR("unexpected buffer state %#x\n",
				  search->result.raw_buf.state);
			return -ERANGE;
		}
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(search->result.count != 1);
		BUG_ON(!search->result.raw_buf.place.ptr);
		BUG_ON(search->result.raw_buf.state !=
				SSDFS_BTREE_SEARCH_INLINE_BUFFER);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	state = atomic_read(&node->items_area.state);
	if (state != SSDFS_BTREE_NODE_ITEMS_AREA_EXIST) {
		SSDFS_ERR("invalid area state %#x\n",
			  state);
		return -ERANGE;
	}

	err = __ssdfs_snapshots_btree_node_insert(node, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to insert item: "
			  "node_id %u, err %d\n",
			  node->node_id, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("free_space %u\n", node->items_area.free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_snapshots_btree_node_insert_range() - insert range of items
 * @node: pointer on node object
 * @search: pointer on search request object
 *
 * This method tries to insert a range of items in the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-ENOSPC     - node hasn't free items.
 * %-ENOMEM     - fail to allocate memory.
 */
static
int ssdfs_snapshots_btree_node_insert_range(struct ssdfs_btree_node *node,
					    struct ssdfs_btree_search *search)
{
	int state;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
	SSDFS_DBG("free_space %u\n", node->items_area.free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (search->result.state) {
	case SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND:
	case SSDFS_BTREE_SEARCH_OUT_OF_RANGE:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid result's state %#x\n",
			  search->result.state);
		return -ERANGE;
	}

	if (search->result.err == -ENODATA) {
		/*
		 * Node doesn't contain inserting items.
		 */
	} else if (search->result.err) {
		SSDFS_WARN("invalid search result: err %d\n",
			   search->result.err);
		return search->result.err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(search->result.count < 1);
	BUG_ON(!search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */

	state = atomic_read(&node->items_area.state);
	if (state != SSDFS_BTREE_NODE_ITEMS_AREA_EXIST) {
		SSDFS_ERR("invalid area state %#x\n",
			  state);
		return -ERANGE;
	}

	err = __ssdfs_snapshots_btree_node_insert(node, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to insert range: "
			  "node_id %u, err %d\n",
			  node->node_id, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("free_space %u\n", node->items_area.free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * ssdfs_change_item_only() - change snapshot in the node
 * @node: pointer on node object
 * @area: pointer on items area's descriptor
 * @search: pointer on search request object
 *
 * This method tries to change an item in the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 */
static
int ssdfs_change_item_only(struct ssdfs_btree_node *node,
			   struct ssdfs_btree_node_items_area *area,
			   struct ssdfs_btree_search *search)
{
	union ssdfs_snapshot_item item;
	size_t item_size = sizeof(union ssdfs_snapshot_item);
	u16 range_len;
	u16 item_index;
	u64 start_hash, end_hash;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area || !search);
	BUG_ON(!rwsem_is_locked(&node->full_lock));
	BUG_ON(!rwsem_is_locked(&node->header_lock));

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	range_len = search->request.count;

	if (range_len == 0) {
		err = -ERANGE;
		SSDFS_ERR("empty range\n");
		return err;
	}

	item_index = search->result.start_index;
	if ((item_index + range_len) > area->items_count) {
		err = -ERANGE;
		SSDFS_ERR("invalid request: "
			  "item_index %u, range_len %u, items_count %u\n",
			  item_index, range_len,
			  area->items_count);
		return err;
	}

	err = ssdfs_snapshots_btree_node_get_item(node, area,
						  item_index, &item);
	if (unlikely(err)) {
		SSDFS_ERR("fail to get snapshot: err %d\n", err);
		return err;
	}

	err = ssdfs_generic_insert_range(node, area,
					 item_size, search);
	if (unlikely(err)) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("fail to insert range: err %d\n",
			  err);
		return err;
	}

	start_hash = node->items_area.start_hash;
	end_hash = node->items_area.end_hash;

	if (item_index == 0) {
		err = ssdfs_snapshots_btree_node_get_item(node,
							  &node->items_area,
							  item_index, &item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get snapshot: err %d\n", err);
			goto finish_items_area_correction;
		}

		if (is_item_snapshot(&item))
			start_hash = le64_to_cpu(item.snapshot.create_time);
		else if (is_item_peb2time_record(&item))
			start_hash = ssdfs_get_peb2time_set_key(&item.peb2time);
		else
			BUG();
	}

	if ((item_index + range_len) == node->items_area.items_count) {
		err = ssdfs_snapshots_btree_node_get_item(node,
						&node->items_area,
						item_index + range_len - 1,
						&item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get snapshot: err %d\n", err);
			goto finish_items_area_correction;
		}

		if (is_item_snapshot(&item))
			end_hash = le64_to_cpu(item.snapshot.create_time);
		else if (is_item_peb2time_record(&item))
			end_hash = ssdfs_get_peb2time_set_key(&item.peb2time);
		else
			BUG();
	} else if ((item_index + range_len) > node->items_area.items_count) {
		err = -ERANGE;
		SSDFS_ERR("invalid range_len: "
			  "item_index %u, range_len %u, items_count %u\n",
			  item_index, range_len,
			  node->items_area.items_count);
		goto finish_items_area_correction;
	}

	node->items_area.start_hash = start_hash;
	node->items_area.end_hash = end_hash;

	err = ssdfs_correct_lookup_table(node, &node->items_area,
					 item_index, range_len);
	if (unlikely(err)) {
		SSDFS_ERR("fail to correct lookup table: "
			  "err %d\n", err);
		goto finish_items_area_correction;
	}

finish_items_area_correction:
	if (unlikely(err))
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);

	return err;
}

/*
 * ssdfs_snapshots_btree_node_change_item() - change item in the node
 * @node: pointer on node object
 * @search: pointer on search request object
 *
 * This method tries to change an item in the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 */
static
int ssdfs_snapshots_btree_node_change_item(struct ssdfs_btree_node *node,
					   struct ssdfs_btree_search *search)
{
	struct ssdfs_btree_node_items_area items_area;
	size_t item_size = sizeof(union ssdfs_snapshot_item);
	u16 item_index;
	int direction;
	u16 range_len;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	if (search->result.state != SSDFS_BTREE_SEARCH_VALID_ITEM) {
		SSDFS_ERR("invalid result's state %#x\n",
			  search->result.state);
		return -ERANGE;
	}

	if (search->result.err) {
		SSDFS_WARN("invalid search result: err %d\n",
			   search->result.err);
		return search->result.err;
	}

	if (is_btree_search_contains_new_item(search)) {
		switch (search->result.raw_buf.state) {
		case SSDFS_BTREE_SEARCH_UNKNOWN_BUFFER_STATE:
			search->result.raw_buf.state =
					SSDFS_BTREE_SEARCH_INLINE_BUFFER;
#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */
			search->result.raw_buf.place.ptr =
						&search->raw.snapshot;
			search->result.raw_buf.size =
						sizeof(struct ssdfs_snapshot);
			search->result.raw_buf.item_size =
						sizeof(struct ssdfs_snapshot);
			search->result.raw_buf.items_count = 1;
			break;

		case SSDFS_BTREE_SEARCH_INLINE_BUFFER:
#ifdef CONFIG_SSDFS_DEBUG
			BUG_ON(!search->result.raw_buf.place.ptr);
			BUG_ON(search->result.raw_buf.size !=
					sizeof(struct ssdfs_snapshot));
			BUG_ON(search->result.raw_buf.items_count != 1);
#endif /* CONFIG_SSDFS_DEBUG */
			break;

		default:
			SSDFS_ERR("unexpected buffer state %#x\n",
				  search->result.raw_buf.state);
			return -ERANGE;
		}
	} else {
#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(search->result.count != 1);
		BUG_ON(!search->result.raw_buf.place.ptr);
		BUG_ON(search->result.raw_buf.state !=
				SSDFS_BTREE_SEARCH_INLINE_BUFFER);
		BUG_ON(search->result.raw_buf.items_count != 1);
#endif /* CONFIG_SSDFS_DEBUG */
	}

	switch (atomic_read(&node->items_area.state)) {
	case SSDFS_BTREE_NODE_ITEMS_AREA_EXIST:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid items_area state %#x\n",
			  atomic_read(&node->items_area.state));
		return -ERANGE;
	}

	down_read(&node->header_lock);
	ssdfs_memcpy(&items_area,
		     0, sizeof(struct ssdfs_btree_node_items_area),
		     &node->items_area,
		     0, sizeof(struct ssdfs_btree_node_items_area),
		     sizeof(struct ssdfs_btree_node_items_area));
	up_read(&node->header_lock);

	if (items_area.items_capacity == 0 ||
	    items_area.items_capacity < items_area.items_count) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("invalid items accounting: "
			  "node_id %u, items_capacity %u, items_count %u\n",
			  node->node_id, items_area.items_capacity,
			  items_area.items_count);
		return -EFAULT;
	}

	if (items_area.min_item_size != item_size ||
	    items_area.max_item_size != item_size) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("min_item_size %u, max_item_size %u, "
			  "item_size %zu\n",
			  items_area.min_item_size, items_area.max_item_size,
			  item_size);
		return -EFAULT;
	}

	if (items_area.area_size == 0 ||
	    items_area.area_size >= node->node_size) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("invalid area_size %u\n",
			  items_area.area_size);
		return -EFAULT;
	}

	down_write(&node->full_lock);
	down_write(&node->header_lock);

	direction = is_requested_position_correct(node, &items_area,
						  search);
	switch (direction) {
	case SSDFS_CORRECT_POSITION:
		/* do nothing */
		break;

	case SSDFS_SEARCH_LEFT_DIRECTION:
		err = ssdfs_find_correct_position_from_left(node, &items_area,
							    search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to find the correct position: "
				  "err %d\n",
				  err);
			goto finish_define_changing_items;
		}
		break;

	case SSDFS_SEARCH_RIGHT_DIRECTION:
		err = ssdfs_find_correct_position_from_right(node, &items_area,
							     search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to find the correct position: "
				  "err %d\n",
				  err);
			goto finish_define_changing_items;
		}
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("fail to check requested position\n");
		goto finish_define_changing_items;
	}

	range_len = search->request.count;

	if (range_len == 0) {
		err = -ERANGE;
		SSDFS_ERR("empty range\n");
		goto finish_define_changing_items;
	}

	item_index = search->result.start_index;
	if ((item_index + range_len) > items_area.items_count) {
		err = -ERANGE;
		SSDFS_ERR("invalid request: "
			  "item_index %u, range_len %u, items_count %u\n",
			  item_index, range_len,
			  items_area.items_count);
		goto finish_define_changing_items;
	}

	switch (search->request.type) {
	case SSDFS_BTREE_SEARCH_CHANGE_ITEM:
		/* expected type */
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid request type: %#x\n",
			  search->request.type);
		goto finish_define_changing_items;
	}

	err = ssdfs_lock_items_range(node, item_index, range_len);
	if (err == -ENOENT) {
		up_write(&node->header_lock);
		up_write(&node->full_lock);
		wake_up_all(&node->wait_queue);
		return -ERANGE;
	} else if (err == -ENODATA) {
		up_write(&node->header_lock);
		up_write(&node->full_lock);
		wake_up_all(&node->wait_queue);
		return -ERANGE;
	} else if (unlikely(err))
		BUG();

finish_define_changing_items:
	downgrade_write(&node->full_lock);

	if (unlikely(err)) {
		downgrade_write(&node->header_lock);
		goto finish_change_item;
	}

	err = ssdfs_change_item_only(node, &items_area, search);
	downgrade_write(&node->header_lock);

	if (unlikely(err)) {
		SSDFS_ERR("fail to change item: err %d\n",
			  err);
		goto unlock_items_range;
	}

	err = ssdfs_set_node_header_dirty(node, items_area.items_capacity);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set header dirty: err %d\n",
			  err);
		goto unlock_items_range;
	}

	err = ssdfs_set_dirty_items_range(node, items_area.items_capacity,
					  item_index, range_len);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set items range as dirty: "
			  "start %u, count %u, err %d\n",
			  item_index, range_len, err);
		goto unlock_items_range;
	}

unlock_items_range:
	ssdfs_unlock_items_range(node, item_index, range_len);

finish_change_item:
	up_read(&node->header_lock);
	up_read(&node->full_lock);

	ssdfs_debug_btree_node_object(node);

	return err;
}

/*
 * __ssdfs_invalidate_items_area() - invalidate the items area
 * @node: pointer on node object
 * @area: pointer on items area's descriptor
 * @start_index: starting index of the item
 * @range_len: number of items in the range
 * @search: pointer on search request object
 *
 * The method tries to invalidate the items area.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int __ssdfs_invalidate_items_area(struct ssdfs_btree_node *node,
				  struct ssdfs_btree_node_items_area *area,
				  u16 start_index, u16 range_len,
				  struct ssdfs_btree_search *search)
{
	struct ssdfs_btree_node *parent = NULL;
	bool is_hybrid = false;
	bool has_index_area = false;
	bool index_area_empty = false;
	bool items_area_empty = false;
	int parent_type = SSDFS_BTREE_LEAF_NODE;
	spinlock_t  *lock;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area || !search);
	BUG_ON(!rwsem_is_locked(&node->full_lock));
	BUG_ON(!rwsem_is_locked(&node->header_lock));

	SSDFS_DBG("node_id %u, start_index %u, range_len %u\n",
		  node->node_id, start_index, range_len);
#endif /* CONFIG_SSDFS_DEBUG */

	if (((u32)start_index + range_len) > area->items_count) {
		SSDFS_ERR("start_index %u, range_len %u, items_count %u\n",
			  start_index, range_len,
			  area->items_count);
		return -ERANGE;
	}

	switch (atomic_read(&node->type)) {
	case SSDFS_BTREE_HYBRID_NODE:
		is_hybrid = true;
		break;

	case SSDFS_BTREE_LEAF_NODE:
		is_hybrid = false;
		break;

	default:
		SSDFS_WARN("invalid node type %#x\n",
			   atomic_read(&node->type));
		return -ERANGE;
	}

	switch (atomic_read(&node->items_area.state)) {
	case SSDFS_BTREE_NODE_ITEMS_AREA_EXIST:
		if (node->items_area.items_count == range_len)
			items_area_empty = true;
		else
			items_area_empty = false;
		break;

	default:
		items_area_empty = false;
		break;
	}

	switch (atomic_read(&node->index_area.state)) {
	case SSDFS_BTREE_NODE_INDEX_AREA_EXIST:
		has_index_area = true;
		if (node->index_area.index_count == 0)
			index_area_empty = true;
		else
			index_area_empty = false;
		break;

	default:
		has_index_area = false;
		index_area_empty = false;
		break;
	}

	if (unlikely(err)) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		return err;
	}

	switch (search->request.type) {
	case SSDFS_BTREE_SEARCH_DELETE_ITEM:
	case SSDFS_BTREE_SEARCH_DELETE_RANGE:
		if (is_hybrid && has_index_area && !index_area_empty) {
			search->result.state =
				SSDFS_BTREE_SEARCH_OBSOLETE_RESULT;
		} else if (items_area_empty) {
			search->result.state =
				SSDFS_BTREE_SEARCH_PLEASE_DELETE_NODE;
		} else {
			search->result.state =
				SSDFS_BTREE_SEARCH_OBSOLETE_RESULT;
		}
		break;

	case SSDFS_BTREE_SEARCH_DELETE_ALL:
		search->result.state =
			SSDFS_BTREE_SEARCH_OBSOLETE_RESULT;

		parent = node;

		do {
			lock = &parent->descriptor_lock;
			spin_lock(lock);
			parent = parent->parent_node;
			spin_unlock(lock);
			lock = NULL;

			if (!parent) {
				SSDFS_ERR("node %u hasn't parent\n",
					  node->node_id);
				return -ERANGE;
			}

			parent_type = atomic_read(&parent->type);
			switch (parent_type) {
			case SSDFS_BTREE_ROOT_NODE:
			case SSDFS_BTREE_INDEX_NODE:
			case SSDFS_BTREE_HYBRID_NODE:
				/* expected state */
				break;

			default:
				SSDFS_ERR("invalid parent node's type %#x\n",
					  parent_type);
				return -ERANGE;
			}
		} while (parent_type != SSDFS_BTREE_ROOT_NODE);

		down_write(&parent->full_lock);
		down_write(&parent->header_lock);
		err = ssdfs_invalidate_root_node_hierarchy(parent, search);
		up_write(&parent->header_lock);
		up_write(&parent->full_lock);
		if (unlikely(err)) {
			SSDFS_ERR("fail to invalidate root node hierarchy: "
				  "err %d\n", err);
			return -ERANGE;
		}
		break;

	default:
		atomic_set(&node->state,
			   SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("invalid request type %#x\n",
			  search->request.type);
		return -ERANGE;
	}

	return 0;
}

/*
 * ssdfs_invalidate_whole_items_area() - invalidate the whole items area
 * @node: pointer on node object
 * @area: pointer on items area's descriptor
 * @search: pointer on search request object
 *
 * The method tries to invalidate the items area.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_invalidate_whole_items_area(struct ssdfs_btree_node *node,
				      struct ssdfs_btree_node_items_area *area,
				      struct ssdfs_btree_search *search)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area || !search);
	BUG_ON(!rwsem_is_locked(&node->full_lock));

	SSDFS_DBG("node_id %u, area %p, search %p\n",
		  node->node_id, area, search);
#endif /* CONFIG_SSDFS_DEBUG */

	return __ssdfs_invalidate_items_area(node, area,
					     0, area->items_count,
					     search);
}

/*
 * ssdfs_invalidate_items_area_partially() - invalidate the items area
 * @node: pointer on node object
 * @area: pointer on items area's descriptor
 * @start_index: starting index
 * @range_len: number of items in the range
 * @search: pointer on search request object
 *
 * The method tries to invalidate the items area partially.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 */
static
int ssdfs_invalidate_items_area_partially(struct ssdfs_btree_node *node,
				    struct ssdfs_btree_node_items_area *area,
				    u16 start_index, u16 range_len,
				    struct ssdfs_btree_search *search)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !area || !search);
	BUG_ON(!rwsem_is_locked(&node->full_lock));

	SSDFS_DBG("node_id %u, start_index %u, range_len %u\n",
		  node->node_id, start_index, range_len);
#endif /* CONFIG_SSDFS_DEBUG */

	return __ssdfs_invalidate_items_area(node, area,
					     start_index, range_len,
					     search);
}

/*
 * __ssdfs_snapshots_btree_node_delete_range() - delete range of items
 * @node: pointer on node object
 * @search: pointer on search request object
 *
 * This method tries to delete a range of items in the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 * %-EAGAIN     - continue deletion in the next node.
 */
static
int __ssdfs_snapshots_btree_node_delete_range(struct ssdfs_btree_node *node,
					      struct ssdfs_btree_search *search)
{
	struct ssdfs_btree *tree;
	struct ssdfs_snapshots_btree_info *tree_info;
	struct ssdfs_snapshots_btree_node_header *hdr;
	struct ssdfs_btree_node_items_area items_area;
	union ssdfs_snapshot_item item;
	size_t item_size = sizeof(union ssdfs_snapshot_item);
	u16 index_count = 0;
	int free_items;
	u16 item_index;
	int direction;
	u16 range_len;
	u16 shift_range_len = 0;
	u16 locked_len = 0;
	u32 deleted_space, free_space;
	u64 start_hash = U64_MAX;
	u64 end_hash = U64_MAX;
	u64 old_hash;
	u32 old_snapshots_count = 0, snapshots_count = 0;
	u32 snapshots_diff;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	switch (search->result.state) {
	case SSDFS_BTREE_SEARCH_VALID_ITEM:
	case SSDFS_BTREE_SEARCH_POSSIBLE_PLACE_FOUND:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid result state %#x\n",
			  search->result.state);
		return -ERANGE;
	}

	if (search->result.err) {
		SSDFS_WARN("invalid search result: err %d\n",
			   search->result.err);
		return search->result.err;
	}

	switch (atomic_read(&node->items_area.state)) {
	case SSDFS_BTREE_NODE_ITEMS_AREA_EXIST:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid items_area state %#x\n",
			  atomic_read(&node->items_area.state));
		return -ERANGE;
	}

	tree = node->tree;

	switch (tree->type) {
	case SSDFS_SNAPSHOTS_BTREE:
		/* expected btree type */
		break;

	default:
		SSDFS_ERR("invalid btree type %#x\n", tree->type);
		return -ERANGE;
	}

	tree_info = container_of(tree,
				 struct ssdfs_snapshots_btree_info,
				 generic_tree);

	down_read(&node->header_lock);
	ssdfs_memcpy(&items_area,
		     0, sizeof(struct ssdfs_btree_node_items_area),
		     &node->items_area,
		     0, sizeof(struct ssdfs_btree_node_items_area),
		     sizeof(struct ssdfs_btree_node_items_area));
	old_hash = node->items_area.start_hash;
	up_read(&node->header_lock);

	if (items_area.items_capacity == 0 ||
	    items_area.items_capacity < items_area.items_count) {
		SSDFS_ERR("invalid items accounting: "
			  "node_id %u, items_capacity %u, items_count %u\n",
			  search->node.id,
			  items_area.items_capacity,
			  items_area.items_count);
		return -ERANGE;
	}

	if (items_area.min_item_size != item_size ||
	    items_area.max_item_size != item_size) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("min_item_size %u, max_item_size %u, "
			  "item_size %zu\n",
			  items_area.min_item_size, items_area.max_item_size,
			  item_size);
		return -EFAULT;
	}

	if (items_area.area_size == 0 ||
	    items_area.area_size >= node->node_size) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("invalid area_size %u\n",
			  items_area.area_size);
		return -EFAULT;
	}

	if (items_area.free_space > items_area.area_size) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("free_space %u > area_size %u\n",
			  items_area.free_space, items_area.area_size);
		return -EFAULT;
	}

	free_items = items_area.items_capacity - items_area.items_count;
	if (unlikely(free_items < 0)) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_WARN("invalid free_items %d\n",
			   free_items);
		return -EFAULT;
	}

	if (((u64)free_items * item_size) > items_area.free_space) {
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("invalid free_items: "
			  "free_items %d, item_size %zu, free_space %u\n",
			  free_items, item_size, items_area.free_space);
		return -EFAULT;
	}

	snapshots_count = items_area.items_count;
	item_index = search->result.start_index;

	range_len = search->request.count;
	if (range_len == 0) {
		SSDFS_ERR("range_len == 0\n");
		return -ERANGE;
	}

	switch (search->request.type) {
	case SSDFS_BTREE_SEARCH_DELETE_ITEM:
		if ((item_index + range_len) > items_area.items_count) {
			SSDFS_ERR("invalid request: "
				  "item_index %u, range_len %u, "
				  "items_count %u\n",
				  item_index, range_len,
				  items_area.items_count);
			return -ERANGE;
		}
		break;

	case SSDFS_BTREE_SEARCH_DELETE_RANGE:
	case SSDFS_BTREE_SEARCH_DELETE_ALL:
		/* request can be distributed between several nodes */
		break;

	default:
		atomic_set(&node->state,
			   SSDFS_BTREE_NODE_CORRUPTED);
		SSDFS_ERR("invalid request type %#x\n",
			  search->request.type);
		return -ERANGE;
	}

	down_write(&node->full_lock);
	down_write(&node->header_lock);

	direction = is_requested_position_correct(node, &items_area,
						  search);
	switch (direction) {
	case SSDFS_CORRECT_POSITION:
		/* do nothing */
		break;

	case SSDFS_SEARCH_LEFT_DIRECTION:
		err = ssdfs_find_correct_position_from_left(node, &items_area,
							    search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to find the correct position: "
				  "err %d\n",
				  err);
			goto finish_detect_affected_items;
		}
		break;

	case SSDFS_SEARCH_RIGHT_DIRECTION:
		err = ssdfs_find_correct_position_from_right(node, &items_area,
							     search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to find the correct position: "
				  "err %d\n",
				  err);
			goto finish_detect_affected_items;
		}
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("fail to check requested position\n");
		goto finish_detect_affected_items;
	}

	item_index = search->result.start_index;

	switch (search->request.type) {
	case SSDFS_BTREE_SEARCH_DELETE_ITEM:
		if ((item_index + range_len) > items_area.items_count) {
			err = -ERANGE;
			SSDFS_ERR("invalid items_count: "
				  "item_index %u, items_count %u, "
				  "items_count %u\n",
				  item_index, range_len,
				  items_area.items_count);
			goto finish_detect_affected_items;
		}
		break;

	case SSDFS_BTREE_SEARCH_DELETE_RANGE:
	case SSDFS_BTREE_SEARCH_DELETE_ALL:
		/* request can be distributed between several nodes */
		range_len = min_t(unsigned int, range_len,
				  items_area.items_count - item_index);
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("node_id %u, item_index %u, "
			  "request.count %u, items_count %u\n",
			  node->node_id, item_index,
			  search->request.count,
			  items_area.items_count);
#endif /* CONFIG_SSDFS_DEBUG */
		break;

	default:
		BUG();
	}

	locked_len = items_area.items_count - item_index;

	err = ssdfs_lock_items_range(node, item_index, locked_len);
	if (err == -ENOENT) {
		up_write(&node->header_lock);
		up_write(&node->full_lock);
		wake_up_all(&node->wait_queue);
		return -ERANGE;
	} else if (err == -ENODATA) {
		up_write(&node->header_lock);
		up_write(&node->full_lock);
		wake_up_all(&node->wait_queue);
		return -ERANGE;
	} else if (unlikely(err))
		BUG();

finish_detect_affected_items:
	downgrade_write(&node->full_lock);

	if (unlikely(err)) {
		downgrade_write(&node->header_lock);
		goto finish_delete_range;
	}

	err = ssdfs_btree_node_clear_range(node, &node->items_area,
					   item_size, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to clear items range: err %d\n",
			  err);
		downgrade_write(&node->header_lock);
		goto finish_delete_range;
	}

	if (range_len == items_area.items_count) {
		/* items area is empty */
		err = ssdfs_invalidate_whole_items_area(node, &items_area,
							search);
	} else {
		err = ssdfs_invalidate_items_area_partially(node, &items_area,
							    item_index,
							    range_len,
							    search);
	}

	if (unlikely(err)) {
		SSDFS_ERR("fail to invalidate items area: "
			  "node_id %u, start_index %u, "
			  "range_len %u, err %d\n",
			  node->node_id, item_index,
			  range_len, err);
		downgrade_write(&node->header_lock);
		goto finish_delete_range;
	}

	shift_range_len = locked_len - range_len;
	if (shift_range_len != 0) {
		err = ssdfs_shift_range_left(node, &items_area, item_size,
					     item_index + range_len,
					     shift_range_len, range_len);
		if (unlikely(err)) {
			atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);
			SSDFS_ERR("fail to shift the range: "
				  "start %u, count %u, err %d\n",
				  item_index + range_len,
				  shift_range_len,
				  err);
			downgrade_write(&node->header_lock);
			goto finish_delete_range;
		}

		err = __ssdfs_btree_node_clear_range(node,
						&items_area, item_size,
						item_index + shift_range_len,
						range_len);
		if (unlikely(err)) {
			SSDFS_ERR("fail to clear range: "
				  "start %u, count %u, err %d\n",
				  item_index + range_len,
				  shift_range_len,
				  err);
			downgrade_write(&node->header_lock);
			goto finish_delete_range;
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("INITIAL STATE: node_id %u, "
		  "items_count %u, free_space %u\n",
		  node->node_id,
		  node->items_area.items_count,
		  node->items_area.free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	if (node->items_area.items_count < search->request.count)
		node->items_area.items_count = 0;
	else
		node->items_area.items_count -= search->request.count;

	deleted_space = (u32)search->request.count * item_size;
	free_space = node->items_area.free_space;
	if ((free_space + deleted_space) > node->items_area.area_size) {
		err = -ERANGE;
		SSDFS_ERR("deleted_space %u, free_space %u, area_size %u\n",
			  deleted_space,
			  node->items_area.free_space,
			  node->items_area.area_size);
		goto finish_items_area_correction;
	}
	node->items_area.free_space += deleted_space;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("NEW STATE: node_id %u, "
		  "items_count %u, free_space %u\n",
		  node->node_id,
		  node->items_area.items_count,
		  node->items_area.free_space);
#endif /* CONFIG_SSDFS_DEBUG */

	if (node->items_area.items_count == 0) {
		start_hash = node->items_area.start_hash;
		end_hash = start_hash;
	} else {
		err = ssdfs_snapshots_btree_node_get_item(node,
							  &node->items_area,
							  0, &item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get snapshot: err %d\n", err);
			goto finish_items_area_correction;
		}

		if (is_item_snapshot(&item))
			start_hash = le64_to_cpu(item.snapshot.create_time);
		else if (is_item_peb2time_record(&item))
			start_hash = ssdfs_get_peb2time_set_key(&item.peb2time);
		else
			BUG();

		err = ssdfs_snapshots_btree_node_get_item(node,
					&node->items_area,
					node->items_area.items_count - 1,
					&item);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get snapshot: err %d\n", err);
			goto finish_items_area_correction;
		}

		if (is_item_snapshot(&item))
			end_hash = le64_to_cpu(item.snapshot.create_time);
		else if (is_item_peb2time_record(&item))
			end_hash = ssdfs_get_peb2time_set_key(&item.peb2time);
		else
			BUG();
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("BEFORE: node_id %u, items_area.start_hash %llx, "
		  "items_area.end_hash %llx\n",
		  node->node_id,
		  node->items_area.start_hash,
		  node->items_area.end_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	node->items_area.start_hash = start_hash;
	node->items_area.end_hash = end_hash;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("AFTER: node_id %u, items_area.start_hash %llx, "
		  "items_area.end_hash %llx\n",
		  node->node_id,
		  node->items_area.start_hash,
		  node->items_area.end_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	if (node->items_area.items_count == 0)
		ssdfs_initialize_lookup_table(node);
	else {
		err = ssdfs_clean_lookup_table(node,
						&node->items_area,
						node->items_area.items_count);
		if (unlikely(err)) {
			SSDFS_ERR("fail to clean the rest of lookup table: "
				  "start_index %u, err %d\n",
				  node->items_area.items_count, err);
			goto finish_items_area_correction;
		}

		if (shift_range_len != 0) {
			int start_index =
				node->items_area.items_count - shift_range_len;

			if (start_index < 0) {
				err = -ERANGE;
				SSDFS_ERR("invalid start_index %d\n",
					  start_index);
				goto finish_items_area_correction;
			}

			err = ssdfs_correct_lookup_table(node,
						&node->items_area,
						start_index,
						shift_range_len);
			if (unlikely(err)) {
				SSDFS_ERR("fail to correct lookup table: "
					  "err %d\n", err);
				goto finish_items_area_correction;
			}
		}
	}

	hdr = &node->raw.snapshots_header;

	old_snapshots_count = le32_to_cpu(hdr->snapshots_count);

	if (node->items_area.items_count == 0) {
		hdr->snapshots_count = cpu_to_le32(0);
	} else {
		if (old_snapshots_count < search->request.count) {
			hdr->snapshots_count = cpu_to_le32(0);
		} else {
			snapshots_count = le32_to_cpu(hdr->snapshots_count);
			snapshots_count -= search->request.count;
			hdr->snapshots_count = cpu_to_le32(snapshots_count);
		}
	}

	snapshots_count = le32_to_cpu(hdr->snapshots_count);
	snapshots_diff = old_snapshots_count - snapshots_count;
	atomic64_sub(snapshots_diff, &tree_info->snapshots_count);

	ssdfs_memcpy(&items_area,
		     0, sizeof(struct ssdfs_btree_node_items_area),
		     &node->items_area,
		     0, sizeof(struct ssdfs_btree_node_items_area),
		     sizeof(struct ssdfs_btree_node_items_area));

	err = ssdfs_set_node_header_dirty(node, items_area.items_capacity);
	if (unlikely(err)) {
		SSDFS_ERR("fail to set header dirty: err %d\n",
			  err);
		goto finish_items_area_correction;
	}

	if (snapshots_count != 0) {
		err = ssdfs_set_dirty_items_range(node,
					items_area.items_capacity,
					item_index,
					old_snapshots_count - item_index);
		if (unlikely(err)) {
			SSDFS_ERR("fail to set items range as dirty: "
				  "start %u, count %u, err %d\n",
				  item_index,
				  old_snapshots_count - item_index,
				  err);
			goto finish_items_area_correction;
		}
	}

finish_items_area_correction:
	downgrade_write(&node->header_lock);

	if (unlikely(err))
		atomic_set(&node->state, SSDFS_BTREE_NODE_CORRUPTED);

finish_delete_range:
	ssdfs_unlock_items_range(node, item_index, locked_len);
	up_read(&node->header_lock);
	up_read(&node->full_lock);

	if (unlikely(err))
		return err;

	switch (atomic_read(&node->type)) {
	case SSDFS_BTREE_HYBRID_NODE:
		if (snapshots_count == 0) {
			int state;

			down_read(&node->header_lock);
			state = atomic_read(&node->index_area.state);
			index_count = node->index_area.index_count;
			end_hash = node->index_area.end_hash;
			up_read(&node->header_lock);

			if (state != SSDFS_BTREE_NODE_INDEX_AREA_EXIST) {
				SSDFS_ERR("invalid area state %#x\n",
					  state);
				return -ERANGE;
			}

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("index_count %u, end_hash %llx, "
				  "old_hash %llx\n",
				  index_count, end_hash, old_hash);
#endif /* CONFIG_SSDFS_DEBUG */

			if (index_count <= 1 || end_hash == old_hash) {
				err = ssdfs_btree_node_delete_index(node,
								    old_hash);
				if (unlikely(err)) {
					SSDFS_ERR("fail to delete index: "
						  "old_hash %llx, err %d\n",
						  old_hash, err);
					return err;
				}

				if (index_count > 0)
					index_count--;
			}
		} else if (old_hash != start_hash) {
			struct ssdfs_btree_index_key old_key, new_key;

			spin_lock(&node->descriptor_lock);
			ssdfs_memcpy(&old_key,
				     0, sizeof(struct ssdfs_btree_index_key),
				     &node->node_index,
				     0, sizeof(struct ssdfs_btree_index_key),
				     sizeof(struct ssdfs_btree_index_key));
			ssdfs_memcpy(&new_key,
				     0, sizeof(struct ssdfs_btree_index_key),
				     &node->node_index,
				     0, sizeof(struct ssdfs_btree_index_key),
				     sizeof(struct ssdfs_btree_index_key));
			spin_unlock(&node->descriptor_lock);

			old_key.index.hash = cpu_to_le64(old_hash);
			new_key.index.hash = cpu_to_le64(start_hash);

			err = ssdfs_btree_node_change_index(node,
							&old_key, &new_key);
			if (unlikely(err)) {
				SSDFS_ERR("fail to change index: err %d\n",
					  err);
				return err;
			}
		}
		break;

	default:
		/* do nothing */
		break;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("node_type %#x, snapshots_count %u, index_count %u\n",
		  atomic_read(&node->type),
		  snapshots_count, index_count);
#endif /* CONFIG_SSDFS_DEBUG */

	if (snapshots_count == 0 && index_count == 0)
		search->result.state = SSDFS_BTREE_SEARCH_PLEASE_DELETE_NODE;
	else
		search->result.state = SSDFS_BTREE_SEARCH_OBSOLETE_RESULT;

	if (search->request.type == SSDFS_BTREE_SEARCH_DELETE_RANGE) {
		if (search->request.count > range_len) {
			search->request.start.hash = items_area.end_hash;
			search->request.count -= range_len;
			return -EAGAIN;
		}
	}

	ssdfs_debug_btree_node_object(node);

	return 0;
}

/*
 * ssdfs_snapshots_btree_node_delete_item() - delete an item from node
 * @node: pointer on node object
 * @search: pointer on search request object
 *
 * This method tries to delete an item from the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 */
static
int ssdfs_snapshots_btree_node_delete_item(struct ssdfs_btree_node *node,
					   struct ssdfs_btree_search *search)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p, "
		  "search->result.count %d\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child,
		  search->result.count);

	BUG_ON(search->result.count != 1);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_snapshots_btree_node_delete_range(node, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to delete snapshot: err %d\n",
			  err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_snapshots_btree_node_delete_range() - delete range of items from node
 * @node: pointer on node object
 * @search: pointer on search request object
 *
 * This method tries to delete a range of items from the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 */
static
int ssdfs_snapshots_btree_node_delete_range(struct ssdfs_btree_node *node,
					    struct ssdfs_btree_search *search)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_hash %llx, end_hash %llx, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  search->request.start.hash, search->request.end.hash,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	err = __ssdfs_snapshots_btree_node_delete_range(node, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to delete snapshots range: err %d\n",
			  err);
		return err;
	}

	return 0;
}

/*
 * ssdfs_snapshots_btree_node_extract_range() - extract range of items from node
 * @node: pointer on node object
 * @start_index: starting index of the range
 * @count: count of items in the range
 * @search: pointer on search request object
 *
 * This method tries to extract a range of items from the node.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 * %-ENOMEM     - fail to allocate memory.
 * %-ENODATA    - no such range in the node.
 */
static
int ssdfs_snapshots_btree_node_extract_range(struct ssdfs_btree_node *node,
					     u16 start_index, u16 count,
					     struct ssdfs_btree_search *search)
{
	union ssdfs_snapshot_item *item;
	size_t item_size = sizeof(union ssdfs_snapshot_item);
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !search);

	SSDFS_DBG("type %#x, flags %#x, "
		  "start_index %u, count %u, "
		  "state %#x, node_id %u, height %u, "
		  "parent %p, child %p\n",
		  search->request.type, search->request.flags,
		  start_index, count,
		  atomic_read(&node->state), node->node_id,
		  atomic_read(&node->height), search->node.parent,
		  search->node.child);
#endif /* CONFIG_SSDFS_DEBUG */

	down_read(&node->full_lock);
	err = __ssdfs_btree_node_extract_range(node, start_index, count,
						item_size, search);
	up_read(&node->full_lock);

	if (unlikely(err)) {
		SSDFS_ERR("fail to extract a range: "
			  "start %u, count %u, err %d\n",
			  start_index, count, err);
		return err;
	}

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!search->result.raw_buf.place.ptr);
#endif /* CONFIG_SSDFS_DEBUG */

	search->request.flags =
			SSDFS_BTREE_SEARCH_HAS_VALID_HASH_RANGE |
			SSDFS_BTREE_SEARCH_HAS_VALID_COUNT;
	item = (union ssdfs_snapshot_item *)search->result.raw_buf.place.ptr;

	if (is_item_snapshot(item)) {
		search->request.start.hash =
			le64_to_cpu(item->snapshot.create_time);
	} else if (is_item_peb2time_record(item)) {
		search->request.start.hash =
			ssdfs_get_peb2time_set_key(&item->peb2time);
	} else {
		SSDFS_ERR("corrupted record: magic %#x\n",
			  le16_to_cpu(item->snapshot.magic));
		return -EFAULT;
	}

	item += search->result.count - 1;

	if (is_item_snapshot(item)) {
		search->request.end.hash =
			le64_to_cpu(item->snapshot.create_time);
	} else if (is_item_peb2time_record(item)) {
		search->request.end.hash =
			ssdfs_get_peb2time_set_key(&item->peb2time);
	} else {
		SSDFS_ERR("corrupted record: magic %#x\n",
			  le16_to_cpu(item->snapshot.magic));
		return -EFAULT;
	}

	search->request.count = count;

	return 0;
}

/*
 * ssdfs_snapshots_btree_resize_items_area() - resize items area of the node
 * @node: node object
 * @new_size: new size of the items area
 *
 * This method tries to resize the items area of the node.
 *
 * It makes sense to allocate the bitmap with taking into
 * account that we will resize the node. So, it needs
 * to allocate the index area in bitmap is equal to
 * the whole node and items area is equal to the whole node.
 * This technique provides opportunity not to resize or
 * to shift the content of the bitmap.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error.
 * %-EFAULT     - node is corrupted.
 */
static
int ssdfs_snapshots_btree_resize_items_area(struct ssdfs_btree_node *node,
					    u32 new_size)
{
	struct ssdfs_fs_info *fsi;
	size_t item_size = sizeof(union ssdfs_snapshot_item);
	size_t index_size;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!node || !node->tree || !node->tree->fsi);
	BUG_ON(!rwsem_is_locked(&node->full_lock));
	BUG_ON(!rwsem_is_locked(&node->header_lock));

	SSDFS_DBG("node_id %u, new_size %u\n",
		  node->node_id, new_size);
#endif /* CONFIG_SSDFS_DEBUG */

	fsi = node->tree->fsi;
	index_size = le16_to_cpu(fsi->vs->snapshots_btree.desc.index_size);

	err = __ssdfs_btree_node_resize_items_area(node,
						   item_size,
						   index_size,
						   new_size);
	if (unlikely(err)) {
		SSDFS_ERR("fail to resize items area: "
			  "node_id %u, new_size %u, err %d\n",
			  node->node_id, new_size, err);
		return err;
	}

	return 0;
}

void ssdfs_debug_snapshots_btree_object(struct ssdfs_snapshots_btree_info *tree)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree);

	SSDFS_DBG("SNAPSHOTS TREE: state %#x, "
		  "snapshots_count %llu, is_locked %d, fsi %p\n",
		  atomic_read(&tree->state),
		  (u64)atomic64_read(&tree->snapshots_count),
		  rwsem_is_locked(&tree->lock),
		  tree->fsi);

	ssdfs_debug_btree_object(&tree->generic_tree);
#endif /* CONFIG_SSDFS_DEBUG */
}

const struct ssdfs_btree_descriptor_operations ssdfs_snapshots_btree_desc_ops = {
	.init		= ssdfs_snapshots_btree_desc_init,
	.flush		= ssdfs_snapshots_btree_desc_flush,
};

const struct ssdfs_btree_operations ssdfs_snapshots_btree_ops = {
	.create_root_node	= ssdfs_snapshots_btree_create_root_node,
	.create_node		= ssdfs_snapshots_btree_create_node,
	.init_node		= ssdfs_snapshots_btree_init_node,
	.destroy_node		= ssdfs_snapshots_btree_destroy_node,
	.add_node		= ssdfs_snapshots_btree_add_node,
	.delete_node		= ssdfs_snapshots_btree_delete_node,
	.pre_flush_root_node	= ssdfs_snapshots_btree_pre_flush_root_node,
	.flush_root_node	= ssdfs_snapshots_btree_flush_root_node,
	.pre_flush_node		= ssdfs_snapshots_btree_pre_flush_node,
	.flush_node		= ssdfs_snapshots_btree_flush_node,
};

const struct ssdfs_btree_node_operations ssdfs_snapshots_btree_node_ops = {
	.find_item		= ssdfs_snapshots_btree_node_find_item,
	.find_range		= ssdfs_snapshots_btree_node_find_range,
	.extract_range		= ssdfs_snapshots_btree_node_extract_range,
	.allocate_item		= ssdfs_snapshots_btree_node_allocate_item,
	.allocate_range		= ssdfs_snapshots_btree_node_allocate_range,
	.insert_item		= ssdfs_snapshots_btree_node_insert_item,
	.insert_range		= ssdfs_snapshots_btree_node_insert_range,
	.change_item		= ssdfs_snapshots_btree_node_change_item,
	.delete_item		= ssdfs_snapshots_btree_node_delete_item,
	.delete_range		= ssdfs_snapshots_btree_node_delete_range,
	.resize_items_area	= ssdfs_snapshots_btree_resize_items_area,
};
