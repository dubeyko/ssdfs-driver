/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/snapshot_requests_queue.c - snapshot requests queue implementation.
 *
 * Copyright (c) 2021-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#include <linux/slab.h>
#include <linux/folio_batch.h>
#include <linux/uaccess.h>
#include <linux/uuid.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"
#include "btree_search.h"
#include "btree_node.h"
#include "btree.h"
#include "dentries_tree.h"
#include "shared_dictionary.h"
#include "snapshots_tree.h"
#include "snapshot_requests_queue.h"

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_snap_reqs_queue_folio_leaks;
atomic64_t ssdfs_snap_reqs_queue_memory_leaks;
atomic64_t ssdfs_snap_reqs_queue_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_snap_reqs_queue_cache_leaks_increment(void *kaddr)
 * void ssdfs_snap_reqs_queue_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_snap_reqs_queue_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_snap_reqs_queue_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_snap_reqs_queue_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_snap_reqs_queue_kfree(void *kaddr)
 * struct folio *ssdfs_snap_reqs_queue_alloc_folio(gfp_t gfp_mask,
 *                                                 unsigned int order)
 * struct folio *ssdfs_snap_reqs_queue_add_batch_folio(struct folio_batch *batch,
 *                                                     unsigned int order)
 * void ssdfs_snap_reqs_queue_free_folio(struct folio *folio)
 * void ssdfs_snap_reqs_queue_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(snap_reqs_queue)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(snap_reqs_queue)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_snap_reqs_queue_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_snap_reqs_queue_folio_leaks, 0);
	atomic64_set(&ssdfs_snap_reqs_queue_memory_leaks, 0);
	atomic64_set(&ssdfs_snap_reqs_queue_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_snap_reqs_queue_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_snap_reqs_queue_folio_leaks) != 0) {
		SSDFS_ERR("SNAPSHOT REQUESTS QUEUE: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_snap_reqs_queue_folio_leaks));
	}

	if (atomic64_read(&ssdfs_snap_reqs_queue_memory_leaks) != 0) {
		SSDFS_ERR("SNAPSHOT REQUESTS QUEUE: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_snap_reqs_queue_memory_leaks));
	}

	if (atomic64_read(&ssdfs_snap_reqs_queue_cache_leaks) != 0) {
		SSDFS_ERR("SNAPSHOT REQUESTS QUEUE: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_snap_reqs_queue_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

/*
 * ssdfs_snapshot_reqs_queue_init() - initialize snapshot requests queue
 * @rq: snapshot requests queue
 */
void ssdfs_snapshot_reqs_queue_init(struct ssdfs_snapshot_reqs_queue *rq)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rq);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock_init(&rq->lock);
	INIT_LIST_HEAD(&rq->list);
}

/*
 * is_ssdfs_snapshot_reqs_queue_empty() - check that snap reqs queue is empty
 * @rq: snapshot requests queue
 */
bool is_ssdfs_snapshot_reqs_queue_empty(struct ssdfs_snapshot_reqs_queue *rq)
{
	bool is_empty;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rq);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&rq->lock);
	is_empty = list_empty_careful(&rq->list);
	spin_unlock(&rq->lock);

	return is_empty;
}

/*
 * ssdfs_snapshot_reqs_queue_add_head() - add request at the head of queue
 * @rq: snapshot requests queue
 * @snr: snapshot request
 */
void ssdfs_snapshot_reqs_queue_add_head(struct ssdfs_snapshot_reqs_queue *rq,
					struct ssdfs_snapshot_request *snr)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rq || !snr);

	SSDFS_DBG("operation %#x\n",
		  snr->operation);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&rq->lock);
	list_add(&snr->list, &rq->list);
	spin_unlock(&rq->lock);
}

/*
 * ssdfs_snapshot_reqs_queue_add_tail() - add request at the tail of queue
 * @rq: snapshot requests queue
 * @snr: snapshot request
 */
void ssdfs_snapshot_reqs_queue_add_tail(struct ssdfs_snapshot_reqs_queue *rq,
					struct ssdfs_snapshot_request *snr)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rq || !snr);

	SSDFS_DBG("operation %#x\n",
		  snr->operation);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&rq->lock);
	list_add_tail(&snr->list, &rq->list);
	spin_unlock(&rq->lock);
}

/*
 * ssdfs_snapshot_reqs_queue_remove_first() - get request and remove from queue
 * @rq: snapshot requests queue
 * @snr: first snapshot request [out]
 *
 * This function get first snapshot request in @rq, remove it from queue
 * and return as @snr.
 *
 * RETURN:
 * [success] - @snr contains pointer on snapshot request.
 * [failure] - error code:
 *
 * %-ENODATA     - queue is empty.
 * %-ENOENT      - first entry is NULL.
 */
int ssdfs_snapshot_reqs_queue_remove_first(struct ssdfs_snapshot_reqs_queue *rq,
					   struct ssdfs_snapshot_request **snr)
{
	bool is_empty;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rq || !snr);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&rq->lock);
	is_empty = list_empty_careful(&rq->list);
	if (!is_empty) {
		*snr = list_first_entry_or_null(&rq->list,
						struct ssdfs_snapshot_request,
						list);
		if (!*snr) {
			SSDFS_WARN("first entry is NULL\n");
			err = -ENOENT;
		} else
			list_del(&(*snr)->list);
	}
	spin_unlock(&rq->lock);

	if (is_empty) {
		SSDFS_WARN("snapshot requests queue is empty\n");
		err = -ENODATA;
	}

	return err;
}

/*
 * ssdfs_snapshot_reqs_queue_remove_all() - remove all requests from queue
 * @rq: snapshot requests queue
 *
 * This function removes all snapshot requests from the queue.
 */
void ssdfs_snapshot_reqs_queue_remove_all(struct ssdfs_snapshot_reqs_queue *rq)
{
	bool is_empty;
	LIST_HEAD(tmp_list);
	struct list_head *this, *next;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rq);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&rq->lock);
	is_empty = list_empty_careful(&rq->list);
	if (!is_empty)
		list_replace_init(&rq->list, &tmp_list);
	spin_unlock(&rq->lock);

	if (is_empty)
		return;

	list_for_each_safe(this, next, &tmp_list) {
		struct ssdfs_snapshot_request *snr;

		snr = list_entry(this, struct ssdfs_snapshot_request, list);
		list_del(&snr->list);

		switch (snr->operation) {
		case SSDFS_CREATE_SNAPSHOT:
		case SSDFS_LIST_SNAPSHOTS:
		case SSDFS_MODIFY_SNAPSHOT:
		case SSDFS_REMOVE_SNAPSHOT:
		case SSDFS_REMOVE_RANGE:
		case SSDFS_SHOW_SNAPSHOT_DETAILS:
			SSDFS_WARN("delete snapshot request: "
				   "operation %#x\n",
				   snr->operation);
			break;

		default:
			SSDFS_WARN("invalid snapshot request: "
				   "operation %#x\n",
				   snr->operation);
			break;
		}

		ssdfs_snapshot_request_free(snr);
	}
}

/*
 * ssdfs_snapshot_request_alloc() - allocate memory for snapshot request object
 */
struct ssdfs_snapshot_request *ssdfs_snapshot_request_alloc(void)
{
	struct ssdfs_snapshot_request *snr;
	size_t desc_size = sizeof(struct ssdfs_snapshot_request);

	snr = ssdfs_snap_reqs_queue_kzalloc(desc_size, GFP_KERNEL);
	if (!snr) {
		SSDFS_ERR("fail to allocate memory for snapshot request\n");
		return NULL;
	}

	snr->create_time = U64_MAX;

	return snr;
}

/*
 * ssdfs_snapshot_request_free() - free memory of snapshot request object
 */
void ssdfs_snapshot_request_free(struct ssdfs_snapshot_request *snr)
{
	if (!snr)
		return;

	ssdfs_snap_reqs_queue_kfree(snr);
}

/*
 * ssdfs_create_snapshot() - create snapshot
 * @fsi: pointer on shared file system object
 * @snr: snapshot request
 *
 * This function tries to create a snapshot.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error
 */
static inline
int ssdfs_create_snapshot(struct ssdfs_fs_info *fsi,
			  struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshots_btree_info *tree;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !snr);

	SSDFS_DBG("SNAPSHOT INFO: ");
	SSDFS_DBG("name %s, ", snr->info.name);
	SSDFS_DBG("UUID %pUb, ", snr->info.uuid);
	SSDFS_DBG("mode %#x, type %#x, expiration %#x, "
		  "frequency %#x, snapshots_threshold %u, "
		  "TIME_RANGE (day %u, month %u, year %u)\n",
		  snr->info.mode, snr->info.type, snr->info.expiration,
		  snr->info.frequency, snr->info.snapshots_threshold,
		  snr->info.time_range.day,
		  snr->info.time_range.month,
		  snr->info.time_range.year);
#endif /* CONFIG_SSDFS_DEBUG */

	tree = fsi->snapshots.tree;
	ssdfs_snapshot_reqs_queue_add_tail(&tree->requests.queue, snr);
	wake_up_all(&tree->wait_queue);

	return 0;
}

/*
 * ssdfs_add_snapshot_rule() - add snapshot rule into list
 * @fsi: pointer on shared file system object
 * @snr: snapshot request
 *
 * This function tries to add a snapshot rule in into the list.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENOMEM     - fail to allocate memory.
 */
static
int ssdfs_add_snapshot_rule(struct ssdfs_fs_info *fsi,
			    struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshot_rules_list *rl = NULL;
	struct ssdfs_snapshot_rule_item *ptr = NULL;
	size_t len;
	u64 name_hash;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !snr);
	BUG_ON(snr->info.type != SSDFS_PERIODIC_SNAPSHOT);
#endif /* CONFIG_SSDFS_DEBUG */

	rl = &fsi->snapshots.rules_list;

	ptr = ssdfs_snapshot_rule_alloc();
	if (!ptr) {
		SSDFS_ERR("fail to allocate snapshot rule\n");
		return -ENOMEM;
	}

	len = strnlen(snr->info.name, SSDFS_MAX_NAME_LEN);

	if (len == 0) {
		memset(ptr->rule.name, 0, SSDFS_MAX_SNAP_RULE_NAME_LEN);
	} else if (len > SSDFS_MAX_SNAP_RULE_NAME_LEN) {
		struct ssdfs_shared_dict_btree_info *dict;
		struct qstr str = QSTR_INIT(snr->info.name, len);

		dict = fsi->shdictree;
		if (!dict) {
			err = -ERANGE;
			SSDFS_ERR("shared dictionary is absent\n");
			goto fail_add_snapshot_rule;
		}

		name_hash = __ssdfs_generate_name_hash(snr->info.name, len,
						SSDFS_MAX_SNAP_RULE_NAME_LEN);
		if (name_hash == U64_MAX) {
			err = -ERANGE;
			SSDFS_ERR("fail to generate name hash\n");
			goto fail_add_snapshot_rule;
		}

		err = ssdfs_shared_dict_save_name(dict,
						  name_hash,
						  &str);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store name: "
				  "hash %llx, err %d\n",
				  name_hash, err);
			goto fail_add_snapshot_rule;
		}

		ssdfs_memcpy(ptr->rule.name, 0, SSDFS_MAX_SNAP_RULE_NAME_LEN,
			     snr->info.name, 0, SSDFS_MAX_NAME_LEN,
			     SSDFS_MAX_SNAP_RULE_NAME_LEN);

		ptr->rule.name_hash = cpu_to_le64(name_hash);
	} else {
		name_hash = __ssdfs_generate_name_hash(snr->info.name, len,
						SSDFS_MAX_SNAP_RULE_NAME_LEN);
		if (name_hash == U64_MAX) {
			err = -ERANGE;
			SSDFS_ERR("fail to generate name hash\n");
			goto fail_add_snapshot_rule;
		}

		ssdfs_memcpy(ptr->rule.name, 0, SSDFS_MAX_SNAP_RULE_NAME_LEN,
			     snr->info.name, 0, SSDFS_MAX_NAME_LEN,
			     len);

		ptr->rule.name_hash = cpu_to_le64(name_hash);
	}

	/*
	 * The rule is identified by its UUID (it is used to modify
	 * or to remove the rule). Generate UUID if it isn't defined.
	 */
	if (!memchr_inv(snr->info.uuid, 0, SSDFS_UUID_SIZE))
		generate_random_uuid(snr->info.uuid);

	ssdfs_memcpy(ptr->rule.uuid, 0, SSDFS_UUID_SIZE,
		     snr->info.uuid, 0, SSDFS_UUID_SIZE,
		     SSDFS_UUID_SIZE);

	if (!is_ssdfs_snapshot_mode_correct(snr->info.mode)) {
		err = -EINVAL;
		SSDFS_ERR("invalid snapshot mode %#x\n",
			  snr->info.mode);
		goto fail_add_snapshot_rule;
	}

	ptr->rule.mode = (u8)snr->info.mode;

	if (!is_ssdfs_snapshot_type_correct(snr->info.type)) {
		err = -EINVAL;
		SSDFS_ERR("invalid snapshot type %#x\n",
			  snr->info.type);
		goto fail_add_snapshot_rule;
	}

	ptr->rule.type = (u8)snr->info.type;

	if (!is_ssdfs_snapshot_expiration_correct(snr->info.expiration)) {
		err = -EINVAL;
		SSDFS_ERR("invalid snapshot expiration %#x\n",
			  snr->info.expiration);
		goto fail_add_snapshot_rule;
	}

	ptr->rule.expiration = (u8)snr->info.expiration;

	if (!is_ssdfs_snapshot_frequency_correct(snr->info.frequency)) {
		err = -EINVAL;
		SSDFS_ERR("invalid snapshot frequency %#x\n",
			  snr->info.frequency);
		goto fail_add_snapshot_rule;
	}

	ptr->rule.frequency = (u8)snr->info.frequency;

	if (snr->info.snapshots_threshold > SSDFS_INFINITE_SNAPSHOTS_NUMBER)
		snr->info.snapshots_threshold = SSDFS_INFINITE_SNAPSHOTS_NUMBER;

	ptr->rule.snapshots_threshold =
			cpu_to_le16((u16)snr->info.snapshots_threshold);
	ptr->rule.snapshots_number = cpu_to_le16(0);

	ptr->rule.ino = cpu_to_le64(snr->ino);

	ptr->rule.last_snapshot_cno = cpu_to_le64(SSDFS_INVALID_CNO);

	ssdfs_snapshot_rules_list_add_tail(rl, ptr);

	return 0;

fail_add_snapshot_rule:
	ssdfs_snapshot_rule_free(ptr);
	return err;
}

/*
 * ssdfs_execute_create_snapshots() - process the snapshot requests queue
 * @fsi: pointer on shared file system object
 *
 * This function tries to process the queue of snapshot requests
 * and to create the snapshots.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error
 */
int ssdfs_execute_create_snapshots(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_snapshot_reqs_queue *rq = NULL;
	struct ssdfs_snapshot_rules_list *rl = NULL;
	struct ssdfs_snapshot_request *snr = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);

	SSDFS_DBG("fsi %p\n", fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	rq = &fsi->snapshots.reqs_queue;
	rl = &fsi->snapshots.rules_list;

	if (is_ssdfs_snapshot_reqs_queue_empty(rq) &&
	    is_ssdfs_snapshot_rules_list_empty(rl)) {
		SSDFS_DBG("requests queue and rules list are empty\n");
		return 0;
	}

	 while (!is_ssdfs_snapshot_reqs_queue_empty(rq)) {
		err = ssdfs_snapshot_reqs_queue_remove_first(rq, &snr);
		if (err == -ENODATA) {
			/* empty queue */
			err = 0;
			break;
		} else if (err == -ENOENT) {
			SSDFS_WARN("request queue contains NULL request\n");
			err = 0;
			continue;
		} else if (unlikely(err < 0)) {
			SSDFS_CRIT("fail to get request from the queue: "
				   "err %d\n",
				   err);
			return err;
		} else if (!snr) {
			err = -ERANGE;
			SSDFS_WARN("request is NULL\n");
			return err;
		}

		if (is_snapshot_rule_requested(snr)) {
			err = ssdfs_add_snapshot_rule(fsi, snr);
			ssdfs_snapshot_request_free(snr);
			if (unlikely(err)) {
				SSDFS_ERR("fail to add rule: err %d\n",
					  err);
				ssdfs_snapshot_reqs_queue_remove_all(rq);
				return err;
			}
		} else {
			err = ssdfs_create_snapshot(fsi, snr);
			if (unlikely(err)) {
				SSDFS_ERR("fail to create snapshot: err %d\n",
					  err);
				ssdfs_snapshot_request_free(snr);
				ssdfs_snapshot_reqs_queue_remove_all(rq);
				return err;
			}
		}
	};

	err = ssdfs_process_snapshot_rules(fsi);
	if (unlikely(err)) {
		SSDFS_ERR("fail to process snaphot rules: err %d\n",
			  err);
		return err;
	}

	return 0;
}

static inline
int ssdfs_copy_snapshot_details(void __user *dst,
				struct ssdfs_snapshot_details *src)
{
	size_t desc_size = sizeof(struct ssdfs_snapshot_details);

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dst || !src);
#endif /* CONFIG_SSDFS_DEBUG */

	if (copy_to_user(dst, src, desc_size)) {
		SSDFS_ERR("fail to copy snapshot details\n");
		return -EFAULT;
	}

	return 0;
}

/* Iteration actor's return codes */
#define SSDFS_SNAPSHOT_ITERATION_CONTINUE	(0)
#define SSDFS_SNAPSHOT_ITERATION_STOP		(1)

typedef int (*ssdfs_snapshot_actor)(struct ssdfs_snapshot *snapshot,
				    void *priv);

/*
 * ssdfs_snapshots_tree_iterate() - iterate over snapshots in time range
 * @tree: snapshots tree
 * @range: timestamp range
 * @actor: method that is called for every snapshot in the range
 * @priv: private data of the actor
 *
 * This function walks through leaf nodes of the snapshots tree
 * and calls @actor for every snapshot record (PEB2time records
 * are skipped) in the @range. The snapshots are visited in the order
 * of creation time. The actor can stop the iteration by returning
 * SSDFS_SNAPSHOT_ITERATION_STOP or a negative error code.
 *
 * RETURN:
 * [success] - the range has been processed or iteration was stopped.
 * [failure] - error code:
 *
 * %-ENOMEM     - fail to allocate memory.
 * %-ERANGE     - internal error.
 * %-E2BIG      - (or any other actor's error code)
 */
static
int ssdfs_snapshots_tree_iterate(struct ssdfs_snapshots_btree_info *tree,
				 struct ssdfs_timestamp_range *range,
				 ssdfs_snapshot_actor actor,
				 void *priv)
{
	struct ssdfs_btree_search *search = NULL;
	struct ssdfs_timestamp_range cursor = *range;
	size_t snapshot_size = sizeof(struct ssdfs_snapshot);
	u64 start_timestamp = U64_MAX;
	u64 end_timestamp = U64_MAX;
	u64 processed = range->start;
	u64 next_hash;
	u64 create_time;
	u16 items_count;
	int i;
	int err = 0;

	search = ssdfs_btree_search_alloc();
	if (!search) {
		SSDFS_ERR("fail to allocate btree search object\n");
		return -ENOMEM;
	}

	do {
		ssdfs_btree_search_init(search);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("range (start %llx, end %llx)\n",
			  cursor.start, cursor.end);
#endif /* CONFIG_SSDFS_DEBUG */

		err = ssdfs_snapshots_tree_find_leaf_node(tree, &cursor,
							  search);
		if (err == -ENODATA) {
			SSDFS_DBG("unable to find a leaf node\n");
			goto finish_iteration;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find a leaf node: "
				  "range (start %llx, end %llx), err %d\n",
				  cursor.start, cursor.end, err);
			goto finish_iteration;
		}

		/*
		 * The cursor.start cannot be overwritten
		 * by node's start hash.
		 */
		err = ssdfs_btree_node_get_hash_range(search,
						      &start_timestamp,
						      &end_timestamp,
						      &items_count);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get node's hash range: "
				  "err %d\n", err);
			goto finish_iteration;
		}

		if (items_count == 0) {
			/* empty tree */
			err = -ENODATA;
			goto finish_iteration;
		}

		if (cursor.start > end_timestamp) {
			/*
			 * The requested hash is in the gap between
			 * the found node and the next one.
			 */
			goto try_next_node;
		}

		down_read(&tree->lock);
		err = ssdfs_btree_extract_range(&tree->generic_tree,
						0, items_count,
						search);
		up_read(&tree->lock);

		if (unlikely(err)) {
			SSDFS_ERR("fail to extract the range: "
				  "items_count %u, err %d\n",
				  items_count, err);
			goto finish_iteration;
		}

		err = ssdfs_snapshots_tree_check_search_result(search);
		if (unlikely(err)) {
			SSDFS_ERR("corrupted search result: "
				  "err %d\n", err);
			goto finish_iteration;
		}

		items_count = search->result.count;

		for (i = 0; i < items_count; i++) {
			u8 *start_ptr = (u8 *)search->result.raw_buf.place.ptr;
			struct ssdfs_snapshot *snapshot;

			snapshot = (struct ssdfs_snapshot *)(start_ptr +
							(i * snapshot_size));

			if (!is_item_snapshot(snapshot)) {
				/* PEB2time record */
				continue;
			}

			create_time = le64_to_cpu(snapshot->create_time);

			if (create_time < processed) {
				/* has been processed already */
				continue;
			}

			if (create_time > cursor.end) {
				err = 0;
				goto finish_iteration;
			}

			err = actor(snapshot, priv);
			if (err == SSDFS_SNAPSHOT_ITERATION_STOP) {
				err = 0;
				goto finish_iteration;
			} else if (err)
				goto finish_iteration;
		}

		if (end_timestamp >= cursor.end) {
			/* requested range has been processed */
			err = 0;
			goto finish_iteration;
		}

try_next_node:
		processed = max_t(u64, processed, end_timestamp + 1);

		/*
		 * The next node cannot be found by (end_timestamp + 1):
		 * the hashes of the nodes could have gaps and the search
		 * of a hash in the gap returns the previous node.
		 * The next node is defined by the parent's index.
		 */
		err = ssdfs_snapshots_tree_get_next_hash(tree, search,
							 &next_hash);
		if (err == -ENOENT || err == -ENODATA) {
			/* no more nodes */
			err = 0;
			goto finish_iteration;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to get next hash: err %d\n", err);
			goto finish_iteration;
		}

		if (next_hash <= cursor.start) {
			err = -ERANGE;
			SSDFS_ERR("invalid next hash: "
				  "next_hash %llx, cursor.start %llx\n",
				  next_hash, cursor.start);
			goto finish_iteration;
		}

		cursor.start = max_t(u64, next_hash, processed);

		ssdfs_btree_search_forget_parent_node(search);
		ssdfs_btree_search_forget_child_node(search);
	} while (cursor.start <= cursor.end);

finish_iteration:
	ssdfs_btree_search_free(search);

	if (err == -ENODATA || err == -ENOENT) {
		/* end of the tree */
		err = 0;
	}

	return err;
}

/*
 * struct ssdfs_snapshot_list_ctx - context of snapshots list operation
 * @buf: user-space buffer (NULL for size query)
 * @buf_size: size of user-space buffer in bytes
 * @written_bytes: number of written bytes
 * @required_bytes: size of the full list in bytes
 */
struct ssdfs_snapshot_list_ctx {
	struct ssdfs_snapshot_details __user *buf;
	u64 buf_size;
	u64 written_bytes;
	u64 required_bytes;
};

static
int ssdfs_snapshot_list_actor(struct ssdfs_snapshot *snapshot, void *priv)
{
	struct ssdfs_snapshot_list_ctx *ctx = priv;
	size_t desc_size = sizeof(struct ssdfs_snapshot_details);
	struct ssdfs_snapshot_details tmp = {0};
	u8 __user *dst;
	int err;

	/* the size of the full list is always calculated */
	ctx->required_bytes += desc_size;

	if (!ctx->buf) {
		/* query of required buffer size */
		return SSDFS_SNAPSHOT_ITERATION_CONTINUE;
	}

	if ((ctx->written_bytes + desc_size) > ctx->buf_size) {
		/*
		 * The buffer is full. The list is truncated:
		 * continue to calculate the size of the full list.
		 */
		return SSDFS_SNAPSHOT_ITERATION_CONTINUE;
	}

	tmp.create_time = le64_to_cpu(snapshot->create_time);
	tmp.cno = le64_to_cpu(snapshot->create_cno);
	tmp.mode = snapshot->mode;
	tmp.expiration = snapshot->expiration;
	tmp.ino = le64_to_cpu(snapshot->ino);
	memcpy(tmp.uuid, snapshot->uuid, SSDFS_UUID_SIZE);

	dst = (u8 __user *)ctx->buf + ctx->written_bytes;

	err = ssdfs_copy_snapshot_details(dst, &tmp);
	if (unlikely(err))
		return err;

	ctx->written_bytes += desc_size;
	return SSDFS_SNAPSHOT_ITERATION_CONTINUE;
}

/*
 * ssdfs_execute_list_snapshots_request() - get list of snapshots
 * @ptr: snapshots subsystem
 * @snr: snapshot request
 *
 * This function tries to get a list of snapshots in the requested
 * time range. If snr->info.buf is zero, then the function only
 * calculates the required buffer size. Otherwise, the buffer is filled
 * by as many whole snapshot details as it can keep. On success,
 * snr->info.buf_size contains the size of the full list in bytes.
 * If it is bigger than the size of the buffer, then the list
 * has been truncated.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - no snapshots in the requested range.
 * %-E2BIG      - buffer cannot keep even one snapshot's details.
 * %-EFAULT     - fail to copy into user-space buffer.
 * %-ERANGE     - internal error
 */
int ssdfs_execute_list_snapshots_request(struct ssdfs_snapshot_subsystem *ptr,
					 struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshots_btree_info *tree;
	struct ssdfs_timestamp_range range = {0};
	struct ssdfs_snapshot_list_ctx ctx = {0};
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr || !snr);

	SSDFS_DBG("SNAPSHOT INFO: ");
	SSDFS_DBG("name %s, ", snr->info.name);
	SSDFS_DBG("UUID %pUb, ", snr->info.uuid);
	SSDFS_DBG("mode %#x, type %#x, expiration %#x, "
		  "frequency %#x, snapshots_threshold %u, "
		  "TIME_RANGE (day %u, month %u, year %u)\n",
		  snr->info.mode, snr->info.type, snr->info.expiration,
		  snr->info.frequency, snr->info.snapshots_threshold,
		  snr->info.time_range.day,
		  snr->info.time_range.month,
		  snr->info.time_range.year);
#endif /* CONFIG_SSDFS_DEBUG */

	tree = ptr->tree;

	err = ssdfs_convert_time2timestamp_range(tree->fsi,
						 &snr->info.time_range,
						 &range);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert time to timestamp range: "
			  "err %d\n", err);
		return err;
	}

	/*
	 * The tree is walked even for the size query, because
	 * the snapshots_count of the tree reflects only the loaded
	 * nodes and it ignores the requested time range.
	 */
	ctx.buf = u64_to_user_ptr(snr->info.buf);
	ctx.buf_size = snr->info.buf_size;

	if (ctx.buf && ctx.buf_size < sizeof(struct ssdfs_snapshot_details)) {
		SSDFS_DBG("buffer cannot keep any details: "
			  "buf_size %llu\n", ctx.buf_size);
		return -E2BIG;
	}

	err = ssdfs_snapshots_tree_iterate(tree, &range,
					   ssdfs_snapshot_list_actor, &ctx);
	if (err)
		return err;

	if (ctx.buf && ctx.required_bytes == 0)
		return -ENODATA;

	/* inform user-space about the size of the full list */
	snr->info.buf_size = ctx.required_bytes;

	return 0;
}

/*
 * struct ssdfs_snapshot_resolve_ctx - context of UUID resolving
 * @uuid: requested UUID
 * @create_time: found snapshot's creation time [out]
 * @ino: found snapshot's inode ID [out]
 * @found: has snapshot been found? [out]
 */
struct ssdfs_snapshot_resolve_ctx {
	u8 *uuid;
	u64 create_time;
	u64 ino;
	bool found;
};

static
int ssdfs_snapshot_resolve_actor(struct ssdfs_snapshot *snapshot, void *priv)
{
	struct ssdfs_snapshot_resolve_ctx *ctx = priv;

	if (!is_uuids_identical(snapshot->uuid, ctx->uuid))
		return SSDFS_SNAPSHOT_ITERATION_CONTINUE;

	ctx->create_time = le64_to_cpu(snapshot->create_time);
	ctx->ino = le64_to_cpu(snapshot->ino);
	ctx->found = true;

	return SSDFS_SNAPSHOT_ITERATION_STOP;
}

#define SSDFS_SNAPSHOT_COLLECT_MAX	(64)

/*
 * struct ssdfs_snapshot_collect_ctx - context of snapshot keys collecting
 * @keys: array of collected keys
 * @count: number of collected keys
 */
struct ssdfs_snapshot_collect_ctx {
	struct {
		u64 create_time;
		u64 ino;
		u8 uuid[SSDFS_UUID_SIZE];
	} keys[SSDFS_SNAPSHOT_COLLECT_MAX];
	int count;
};

static
int ssdfs_snapshot_collect_actor(struct ssdfs_snapshot *snapshot, void *priv)
{
	struct ssdfs_snapshot_collect_ctx *ctx = priv;

	ctx->keys[ctx->count].create_time = le64_to_cpu(snapshot->create_time);
	ctx->keys[ctx->count].ino = le64_to_cpu(snapshot->ino);
	memcpy(ctx->keys[ctx->count].uuid, snapshot->uuid, SSDFS_UUID_SIZE);
	ctx->count++;

	if (ctx->count >= SSDFS_SNAPSHOT_COLLECT_MAX)
		return SSDFS_SNAPSHOT_ITERATION_STOP;

	return SSDFS_SNAPSHOT_ITERATION_CONTINUE;
}

static
int ssdfs_snapshot_exists_actor(struct ssdfs_snapshot *snapshot, void *priv)
{
	enum ssdfs_snapshots_range_state *state = priv;

	*state = SSDFS_SNAPSHOTS_RANGE_HAS_SNAPSHOT;
	return SSDFS_SNAPSHOT_ITERATION_STOP;
}

/*
 * ssdfs_snapshots_btree_has_snapshot() - check that range has a snapshot
 * @tree: snapshots tree
 * @range: timestamp range
 *
 * This method checks that the snapshots tree contains any snapshot
 * with creation time inside of the @range. It walks through all
 * leaf nodes of the range, PEB2time sets are ignored.
 *
 * RETURN:
 * %SSDFS_SNAPSHOTS_RANGE_HAS_SNAPSHOT     - the range contains a snapshot.
 * %SSDFS_SNAPSHOTS_RANGE_HAS_NO_SNAPSHOTS - the range contains no snapshots.
 * %SSDFS_SNAPSHOTS_RANGE_CHECK_FAILED     - fail to check the range
 *                                           (the error is reported).
 */
enum ssdfs_snapshots_range_state
ssdfs_snapshots_btree_has_snapshot(struct ssdfs_snapshots_btree_info *tree,
				   struct ssdfs_timestamp_range *range)
{
	enum ssdfs_snapshots_range_state state =
				SSDFS_SNAPSHOTS_RANGE_HAS_NO_SNAPSHOTS;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !range);
#endif /* CONFIG_SSDFS_DEBUG */

	err = ssdfs_snapshots_tree_iterate(tree, range,
					   ssdfs_snapshot_exists_actor,
					   &state);
	if (unlikely(err)) {
		SSDFS_ERR("fail to check range: "
			  "range (start %llx, end %llx), err %d\n",
			  range->start, range->end, err);
		return SSDFS_SNAPSHOTS_RANGE_CHECK_FAILED;
	}

	return state;
}

/*
 * struct ssdfs_snapshot_rule_window_ctx - context of rule's snapshots search
 * @rule: snapshot rule
 * @count: number of found snapshots of the rule [out]
 * @limit: max number of keys to collect (zero - count only)
 * @collect: collected keys of the oldest snapshots of the rule [out]
 */
struct ssdfs_snapshot_rule_window_ctx {
	struct ssdfs_snapshot_rule_info *rule;
	u64 count;
	u64 limit;
	struct ssdfs_snapshot_collect_ctx collect;
};

static struct kmem_cache *ssdfs_snap_rule_window_ctx_cachep;

void ssdfs_zero_snap_rule_window_ctx_cache_ptr(void)
{
	ssdfs_snap_rule_window_ctx_cachep = NULL;
}

void ssdfs_shrink_snap_rule_window_ctx_cache(void)
{
	if (ssdfs_snap_rule_window_ctx_cachep)
		kmem_cache_shrink(ssdfs_snap_rule_window_ctx_cachep);
}

void ssdfs_destroy_snap_rule_window_ctx_cache(void)
{
	if (ssdfs_snap_rule_window_ctx_cachep)
		kmem_cache_destroy(ssdfs_snap_rule_window_ctx_cachep);
}

int ssdfs_init_snap_rule_window_ctx_cache(void)
{
	ssdfs_snap_rule_window_ctx_cachep =
		kmem_cache_create("ssdfs_snap_rule_window_ctx_cache",
			sizeof(struct ssdfs_snapshot_rule_window_ctx), 0,
			SLAB_RECLAIM_ACCOUNT | SLAB_ACCOUNT, NULL);
	if (!ssdfs_snap_rule_window_ctx_cachep) {
		SSDFS_ERR("unable to create rule's window context cache\n");
		return -ENOMEM;
	}

	return 0;
}

/*
 * ssdfs_snap_rule_window_ctx_alloc() - allocate rule's window context
 *
 * The context is zeroed because the count of rule's snapshots
 * starts from zero. The removing of snapshots range uses
 * the collecting context (@collect field) of the allocated object.
 */
static
struct ssdfs_snapshot_rule_window_ctx *ssdfs_snap_rule_window_ctx_alloc(void)
{
	struct ssdfs_snapshot_rule_window_ctx *ctx;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ssdfs_snap_rule_window_ctx_cachep);
#endif /* CONFIG_SSDFS_DEBUG */

	ctx = kmem_cache_zalloc(ssdfs_snap_rule_window_ctx_cachep, GFP_KERNEL);
	if (!ctx)
		return NULL;

	ssdfs_snap_reqs_queue_cache_leaks_increment(ctx);

	return ctx;
}

/*
 * ssdfs_snap_rule_window_ctx_free() - free rule's window context
 * @ctx: rule's window context
 */
static void
ssdfs_snap_rule_window_ctx_free(struct ssdfs_snapshot_rule_window_ctx *ctx)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ssdfs_snap_rule_window_ctx_cachep);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!ctx)
		return;

	ssdfs_snap_reqs_queue_cache_leaks_decrement(ctx);
	kmem_cache_free(ssdfs_snap_rule_window_ctx_cachep, ctx);
}

static inline
bool is_snapshot_created_by_rule(struct ssdfs_snapshot *snapshot,
				 struct ssdfs_snapshot_rule_info *rule)
{
	if (!(snapshot->flags & SSDFS_SNAPSHOT_CREATED_BY_RULE))
		return false;

	if (le64_to_cpu(snapshot->ino) != le64_to_cpu(rule->ino))
		return false;

	return memcmp(snapshot->uuid, rule->uuid,
		      SSDFS_SNAPSHOT_RULE_UUID_PREFIX_LEN) == 0;
}

static
int ssdfs_snapshot_rule_window_actor(struct ssdfs_snapshot *snapshot,
				     void *priv)
{
	struct ssdfs_snapshot_rule_window_ctx *ctx = priv;
	struct ssdfs_snapshot_collect_ctx *collect = &ctx->collect;

	if (!is_snapshot_created_by_rule(snapshot, ctx->rule))
		return SSDFS_SNAPSHOT_ITERATION_CONTINUE;

	ctx->count++;

	if (ctx->limit == 0) {
		/* count only */
		return SSDFS_SNAPSHOT_ITERATION_CONTINUE;
	}

	/*
	 * Snapshots are visited from the oldest one.
	 * The limit is not bigger than SSDFS_SNAPSHOT_COLLECT_MAX.
	 */
	ssdfs_snapshot_collect_actor(snapshot, collect);

	if (collect->count >= ctx->limit)
		return SSDFS_SNAPSHOT_ITERATION_STOP;

	return SSDFS_SNAPSHOT_ITERATION_CONTINUE;
}

/*
 * ssdfs_snapshot_rule_rotate() - keep the rolling window of rule's snapshots
 * @fsi: pointer on shared file system object
 * @rule: snapshot rule
 * @window: max number of rule's snapshots
 *
 * This function is called before the creation of a new snapshot
 * by the @rule. It counts the rule's snapshots in the snapshots tree
 * and deletes the oldest ones so that the tree keeps (@window - 1)
 * snapshots of the rule and the new snapshot fills the window.
 * The snapshots that are waiting in the requests queue are not
 * counted yet: the window could be exceeded temporarily and it is
 * corrected by the next call.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENOMEM     - fail to allocate memory.
 * %-ERANGE     - internal error.
 */
int ssdfs_snapshot_rule_rotate(struct ssdfs_fs_info *fsi,
				struct ssdfs_snapshot_rule_info *rule,
				u32 window)
{
	struct ssdfs_snapshots_btree_info *tree;
	struct ssdfs_timestamp_range range = {
		.start = 0,
		.end = U64_MAX,
	};
	struct ssdfs_snapshot_rule_window_ctx *ctx = NULL;
	struct ssdfs_snapshot_request *cur = NULL;
	struct ssdfs_btree_search *search = NULL;
	u64 excess;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !rule);
#endif /* CONFIG_SSDFS_DEBUG */

	tree = fsi->snapshots.tree;
	if (!tree || window == 0)
		return 0;

	ctx = ssdfs_snap_rule_window_ctx_alloc();
	if (!ctx) {
		SSDFS_ERR("fail to allocate rule's window context\n");
		return -ENOMEM;
	}

	ctx->rule = rule;

	/* count the rule's snapshots */
	err = ssdfs_snapshots_tree_iterate(tree, &range,
					   ssdfs_snapshot_rule_window_actor,
					   ctx);
	if (unlikely(err)) {
		SSDFS_ERR("fail to count rule's snapshots: err %d\n", err);
		goto finish_rotate;
	}

	/* the new snapshot will be added into the window */
	if ((ctx->count + 1) <= window)
		goto finish_rotate;

	excess = ctx->count + 1 - window;

	SSDFS_DBG("rule's snapshots %llu, window %u, excess %llu\n",
		  ctx->count, window, excess);

	search = ssdfs_btree_search_alloc();
	if (!search) {
		err = -ENOMEM;
		SSDFS_ERR("fail to allocate btree search object\n");
		goto finish_rotate;
	}

	cur = ssdfs_snapshot_request_alloc();
	if (!cur) {
		err = -ENOMEM;
		SSDFS_ERR("fail to allocate snapshot request\n");
		goto finish_rotate;
	}

	while (excess > 0) {
		ctx->count = 0;
		ctx->limit = min_t(u64, excess, SSDFS_SNAPSHOT_COLLECT_MAX);
		ctx->collect.count = 0;

		err = ssdfs_snapshots_tree_iterate(tree, &range,
					ssdfs_snapshot_rule_window_actor,
					ctx);
		if (unlikely(err)) {
			SSDFS_ERR("fail to collect rule's snapshots: "
				  "err %d\n", err);
			goto finish_rotate;
		}

		if (ctx->collect.count == 0)
			break;

		for (i = 0; i < ctx->collect.count; i++) {
			memset(&cur->info, 0, sizeof(cur->info));
			cur->info.time_range.minute = SSDFS_ANY_MINUTE;
			cur->info.time_range.hour = SSDFS_ANY_HOUR;
			cur->info.time_range.day = SSDFS_ANY_DAY;
			cur->info.time_range.month = SSDFS_ANY_MONTH;
			cur->info.time_range.year = SSDFS_ANY_YEAR;
			cur->operation = SSDFS_REMOVE_SNAPSHOT;
			cur->create_time = ctx->collect.keys[i].create_time;
			cur->ino = ctx->collect.keys[i].ino;
			memcpy(cur->info.uuid, ctx->collect.keys[i].uuid,
			       SSDFS_UUID_SIZE);

			ssdfs_btree_search_init(search);
			err = ssdfs_snapshots_btree_delete(tree, cur, search);
			if (unlikely(err)) {
				SSDFS_ERR("fail to delete rule's snapshot: "
					  "create_time %llx, ino %llu, "
					  "err %d\n",
					  cur->create_time, cur->ino, err);
				goto finish_rotate;
			}
		}

		excess -= ctx->collect.count;
	}

finish_rotate:
	if (cur)
		ssdfs_snapshot_request_free(cur);
	if (search)
		ssdfs_btree_search_free(search);
	ssdfs_snap_rule_window_ctx_free(ctx);

	return err;
}

/*
 * ssdfs_snapshot_resolve_uuid() - find snapshot's key by UUID
 * @ptr: snapshots subsystem
 * @snr: snapshot request
 *
 * The (create_time, ino) pair is the key of snapshot in the tree.
 * User-space identifies a snapshot by UUID. This function finds
 * the snapshot with requested UUID in the requested time range
 * and stores the key into snr->create_time and snr->ino.
 * Nothing is done if UUID has not been requested (zero UUID).
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - snapshot with requested UUID doesn't exist.
 * %-ERANGE     - internal error
 */
static
int ssdfs_snapshot_resolve_uuid(struct ssdfs_snapshot_subsystem *ptr,
				struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_timestamp_range range = {0};
	struct ssdfs_snapshot_resolve_ctx ctx = {0};
	int err;

	if (!memchr_inv(snr->info.uuid, 0, SSDFS_UUID_SIZE)) {
		/* UUID is not requested */
		return 0;
	}

	err = ssdfs_convert_time2timestamp_range(ptr->tree->fsi,
						 &snr->info.time_range,
						 &range);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert time to timestamp range: "
			  "err %d\n", err);
		return err;
	}

	ctx.uuid = snr->info.uuid;

	err = ssdfs_snapshots_tree_iterate(ptr->tree, &range,
					   ssdfs_snapshot_resolve_actor, &ctx);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find snapshot: err %d\n", err);
		return err;
	}

	if (!ctx.found) {
		SSDFS_DBG("unable to find snapshot: UUID %pUb\n",
			  snr->info.uuid);
		return -ENODATA;
	}

	snr->create_time = ctx.create_time;
	snr->ino = ctx.ino;

	return 0;
}

/*
 * ssdfs_execute_list_snapshot_rules_request() - get list of rules
 * @fsi: pointer on shared file system object
 * @snr: snapshot request
 *
 * This function tries to get a list of snapshot rules.
 * If snr->info.buf is zero, then the function only calculates
 * the required buffer size. Otherwise, the buffer is filled by
 * as many whole rule details as it can keep. On success,
 * snr->info.buf_size contains the size of the full list in bytes.
 * If it is bigger than the size of the buffer, then the list
 * has been truncated.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ENODATA    - no snapshot rules.
 * %-E2BIG      - buffer cannot keep even one rule's details.
 * %-ENOMEM     - fail to allocate memory.
 * %-EFAULT     - fail to copy into user-space buffer.
 */
int ssdfs_execute_list_snapshot_rules_request(struct ssdfs_fs_info *fsi,
					struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshot_rules_list *rules_list;
	struct list_head *this, *next;
	struct ssdfs_snapshot_rule_item *ptr = NULL;
	struct ssdfs_snapshot_rule_details *details = NULL;
	struct ssdfs_snapshot_rule_details *cur_details = NULL;
	size_t details_size = sizeof(struct ssdfs_snapshot_rule_details);
	u64 rules_count = 0;
	u64 buf_capacity;
	u64 capacity;
	u64 index = 0;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !snr);

	SSDFS_DBG("SNAPSHOT INFO: ");
	SSDFS_DBG("name %s, ", snr->info.name);
	SSDFS_DBG("UUID %pUb, ", snr->info.uuid);
	SSDFS_DBG("mode %#x, type %#x, expiration %#x, "
		  "frequency %#x, snapshots_threshold %u, "
		  "TIME_RANGE (day %u, month %u, year %u)\n",
		  snr->info.mode, snr->info.type, snr->info.expiration,
		  snr->info.frequency, snr->info.snapshots_threshold,
		  snr->info.time_range.day,
		  snr->info.time_range.month,
		  snr->info.time_range.year);
#endif /* CONFIG_SSDFS_DEBUG */

	rules_list = &fsi->snapshots.rules_list;

	spin_lock(&rules_list->lock);
	list_for_each_safe(this, next, &rules_list->list) {
		rules_count++;
	}
	spin_unlock(&rules_list->lock);

	if (!snr->info.buf) {
		/* query of required buffer size */
		err = 0;
		snr->info.buf_size = rules_count * details_size;

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("buf_size %llu\n",
			  snr->info.buf_size);
#endif /* CONFIG_SSDFS_DEBUG */
	} else {
		/*
		 * User-space buffer cannot be accessed under spinlock.
		 * Prepare the details in kernel buffer at first and
		 * copy them into user-space buffer after that.
		 */
		buf_capacity = div_u64(snr->info.buf_size, details_size);

		if (rules_count == 0) {
			err = -ENODATA;
			SSDFS_DBG("snapshot rules list is empty\n");
			goto finish_execute_list_snapshot_rules;
		}

		if (buf_capacity == 0) {
			err = -E2BIG;
			SSDFS_DBG("buffer cannot keep any details: "
				  "buf_size %llu, details_size %zu\n",
				  snr->info.buf_size, details_size);
			goto finish_execute_list_snapshot_rules;
		}

		/*
		 * The rules list could grow after the counting.
		 * The buffer is filled by the rules that it can keep.
		 */
		capacity = min_t(u64, buf_capacity, rules_count);

		details = ssdfs_snap_reqs_queue_kcalloc(capacity, details_size,
							GFP_KERNEL);
		if (!details) {
			err = -ENOMEM;
			SSDFS_ERR("fail to allocate buffer: "
				  "capacity %llu\n", capacity);
			goto finish_execute_list_snapshot_rules;
		}

		/* count the rules again: the list could be changed */
		rules_count = 0;

		spin_lock(&rules_list->lock);
		list_for_each_safe(this, next, &rules_list->list) {
			ptr = list_entry(this, struct ssdfs_snapshot_rule_item,
					 list);

			rules_count++;

			if (index >= capacity) {
				/*
				 * The buffer is full. The list is truncated:
				 * continue to calculate the size of
				 * the full list.
				 */
				continue;
			}

			cur_details = &details[index];

			cur_details->mode = ptr->rule.mode;
			cur_details->type = ptr->rule.type;
			cur_details->expiration = ptr->rule.expiration;
			cur_details->frequency = ptr->rule.frequency;
			cur_details->snapshots_threshold =
				le16_to_cpu(ptr->rule.snapshots_threshold);
			cur_details->snapshots_number =
				le16_to_cpu(ptr->rule.snapshots_number);
			cur_details->last_snapshot_cno =
				le64_to_cpu(ptr->rule.last_snapshot_cno);
			cur_details->ino = le64_to_cpu(ptr->rule.ino);
			memcpy(cur_details->uuid, ptr->rule.uuid,
			       SSDFS_UUID_SIZE);

			index++;
		}
		spin_unlock(&rules_list->lock);

		if (rules_count == 0) {
			err = -ENODATA;
			SSDFS_DBG("snapshot rules list is empty\n");
		}

		if (!err && index > 0 &&
		    copy_to_user(u64_to_user_ptr(snr->info.buf), details,
				 index * details_size)) {
			err = -EFAULT;
			SSDFS_ERR("fail to copy snapshot rules details\n");
		}

		if (!err) {
			/* inform user-space about the size of the full list */
			snr->info.buf_size = rules_count * details_size;
		}

		ssdfs_snap_reqs_queue_kfree(details);
	}

finish_execute_list_snapshot_rules:
	return err;
}

/*
 * ssdfs_modify_snapshot() - modify snapshot's features
 * @ptr: snapshots subsystem
 * @snr: snapshot request
 *
 * This function tries to change a snapshot's features.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error
 */
static
int ssdfs_modify_snapshot(struct ssdfs_snapshot_subsystem *ptr,
			  struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshots_btree_info *tree;
	struct ssdfs_btree_search *search = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr || !ptr->tree || !snr);

	SSDFS_DBG("SNAPSHOT INFO: ");
	SSDFS_DBG("name %s, ", snr->info.name);
	SSDFS_DBG("UUID %pUb, ", snr->info.uuid);
	SSDFS_DBG("mode %#x, type %#x, expiration %#x, "
		  "frequency %#x, snapshots_threshold %u, "
		  "TIME_RANGE (day %u, month %u, year %u)\n",
		  snr->info.mode, snr->info.type, snr->info.expiration,
		  snr->info.frequency, snr->info.snapshots_threshold,
		  snr->info.time_range.day,
		  snr->info.time_range.month,
		  snr->info.time_range.year);
#endif /* CONFIG_SSDFS_DEBUG */

	tree = ptr->tree;

	err = ssdfs_snapshot_resolve_uuid(ptr, snr);
	if (err == -ENODATA) {
		SSDFS_DBG("unable to find snapshot\n");
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to resolve snapshot's UUID: err %d\n", err);
		return err;
	}

	search = ssdfs_btree_search_alloc();
	if (!search) {
		SSDFS_ERR("fail to allocate btree search object\n");
		return -ENOMEM;
	}

	ssdfs_btree_search_init(search);
	err = ssdfs_snapshots_btree_change(tree, snr, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to modify snapshot: err %d\n",
			  err);
		SHOW_SNAPSHOT_INFO(snr);
	}

	ssdfs_btree_search_free(search);

	return err;
}

/*
 * ssdfs_execute_modify_snapshot_request() - modify snapshot's features
 * @fsi: pointer on shared file system object
 * @snr: snapshot request
 *
 * This function tries to change a snapshot's features.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error
 */
int ssdfs_execute_modify_snapshot_request(struct ssdfs_fs_info *fsi,
					  struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshot_rules_list *rl = NULL;
	int err1 = 0, err2 = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !snr);
#endif /* CONFIG_SSDFS_DEBUG */

	rl = &fsi->snapshots.rules_list;

	if (!is_ssdfs_snapshot_rules_list_empty(rl)) {
		err1 = ssdfs_modify_snapshot_rule(fsi, snr);
		if (err1 == -ENODATA) {
			SSDFS_DBG("unable to find snapshot rule\n");
		} else if (unlikely(err1)) {
			SSDFS_ERR("fail to modify snapshot rule: "
				  "err %d\n", err1);
		}
	}

	err2 = ssdfs_modify_snapshot(&fsi->snapshots, snr);
	if (err2 == -ENODATA) {
		SSDFS_DBG("unable to find snapshot\n");
	} else if (unlikely(err2)) {
		SSDFS_ERR("fail to modify snapshot: "
			  "err %d\n", err2);
	}

	if (err1 || err2) {
		if (err1 == -ENODATA && err2 == -ENODATA) {
			SSDFS_ERR("fail to modify snapshot: "
				  "err %d\n", err1);
			return -ENODATA;
		} else if (!err1) {
			if (err2 != -ENODATA)
				return err2;
			else
				return 0;
		} else if (!err2) {
			if (err1 != -ENODATA)
				return err1;
			else
				return 0;
		} else
			return -ERANGE;
	}

	return 0;
}

/*
 * ssdfs_remove_snapshot() - remove snapshot
 * @ptr: snapshots subsystem
 * @snr: snapshot request
 *
 * This function tries to remove a snapshot.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error
 */
static
int ssdfs_remove_snapshot(struct ssdfs_snapshot_subsystem *ptr,
			  struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshots_btree_info *tree;
	struct ssdfs_btree_search *search = NULL;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr || !ptr->tree || !snr);

	SSDFS_DBG("SNAPSHOT INFO: ");
	SSDFS_DBG("name %s, ", snr->info.name);
	SSDFS_DBG("UUID %pUb, ", snr->info.uuid);
	SSDFS_DBG("mode %#x, type %#x, expiration %#x, "
		  "frequency %#x, snapshots_threshold %u, "
		  "TIME_RANGE (day %u, month %u, year %u)\n",
		  snr->info.mode, snr->info.type, snr->info.expiration,
		  snr->info.frequency, snr->info.snapshots_threshold,
		  snr->info.time_range.day,
		  snr->info.time_range.month,
		  snr->info.time_range.year);
#endif /* CONFIG_SSDFS_DEBUG */

	tree = ptr->tree;

	err = ssdfs_snapshot_resolve_uuid(ptr, snr);
	if (err == -ENODATA) {
		SSDFS_DBG("unable to find snapshot\n");
		return err;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to resolve snapshot's UUID: err %d\n", err);
		return err;
	}

	search = ssdfs_btree_search_alloc();
	if (!search) {
		SSDFS_ERR("fail to allocate btree search object\n");
		return -ENOMEM;
	}

	ssdfs_btree_search_init(search);
	err = ssdfs_snapshots_btree_delete(tree, snr, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to delete snapshot: err %d\n",
			  err);
		SHOW_SNAPSHOT_INFO(snr);
	}

	ssdfs_btree_search_free(search);

	return err;
}

/*
 * ssdfs_execute_remove_snapshot_request() - remove snapshot
 * @ptr: snapshots subsystem
 * @snr: snapshot request
 *
 * This function tries to delete a snapshot.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error
 */
int ssdfs_execute_remove_snapshot_request(struct ssdfs_snapshot_subsystem *ptr,
					  struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshot_rules_list *rl = NULL;
	int err1 = 0, err2 = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr || !snr);
#endif /* CONFIG_SSDFS_DEBUG */

	rl = &ptr->rules_list;

	if (!is_ssdfs_snapshot_rules_list_empty(rl)) {
		err1 = ssdfs_remove_snapshot_rule(ptr, snr);
		if (err1 == -ENODATA) {
			SSDFS_DBG("unable to find snapshot rule\n");
		} else if (unlikely(err1)) {
			SSDFS_ERR("fail to remove snapshot rule: "
				  "err %d\n", err1);
		}
	}

	err2 = ssdfs_remove_snapshot(ptr, snr);
	if (err2 == -ENODATA) {
		SSDFS_DBG("unable to find snapshot\n");
	} else if (unlikely(err2)) {
		SSDFS_ERR("fail to delete snapshot: "
			  "err %d\n", err2);
	}

	if (err1 || err2) {
		if (err1 == -ENODATA && err2 == -ENODATA) {
			SSDFS_ERR("fail to remove snapshot: "
				  "err %d\n", err1);
			return -ENODATA;
		} else if (!err1) {
			if (err2 != -ENODATA)
				return err2;
			else
				return 0;
		} else if (!err2) {
			if (err1 != -ENODATA)
				return err1;
			else
				return 0;
		} else
			return -ERANGE;
	}

	return 0;
}

/*
 * ssdfs_execute_remove_range_request() - remove range of snapshots
 * @ptr: snapshots subsystem
 * @snr: snapshot request
 *
 * This function tries to delete a range of snapshots.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error
 */
int ssdfs_execute_remove_range_request(struct ssdfs_snapshot_subsystem *ptr,
					struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshots_btree_info *tree;
	struct ssdfs_btree_search *search = NULL;
	struct ssdfs_snapshot_request *cur = NULL;
	struct ssdfs_timestamp_range range = {0};
	struct ssdfs_snapshot_rule_window_ctx *wctx = NULL;
	struct ssdfs_snapshot_collect_ctx *ctx = NULL;
	u64 removed = 0;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr || !ptr->tree || !snr);

	SSDFS_DBG("SNAPSHOT INFO: ");
	SSDFS_DBG("name %s, ", snr->info.name);
	SSDFS_DBG("UUID %pUb, ", snr->info.uuid);
	SSDFS_DBG("mode %#x, type %#x, expiration %#x, "
		  "frequency %#x, snapshots_threshold %u, "
		  "TIME_RANGE (day %u, month %u, year %u)\n",
		  snr->info.mode, snr->info.type, snr->info.expiration,
		  snr->info.frequency, snr->info.snapshots_threshold,
		  snr->info.time_range.day,
		  snr->info.time_range.month,
		  snr->info.time_range.year);
#endif /* CONFIG_SSDFS_DEBUG */

	tree = ptr->tree;

	err = ssdfs_convert_time2timestamp_range(tree->fsi,
						 &snr->info.time_range,
						 &range);
	if (unlikely(err)) {
		SSDFS_ERR("fail to convert time to timestamp range: "
			  "err %d\n", err);
		return err;
	}

	search = ssdfs_btree_search_alloc();
	if (!search) {
		SSDFS_ERR("fail to allocate btree search object\n");
		return -ENOMEM;
	}

	/* the collecting context is a part of rule's window context */
	wctx = ssdfs_snap_rule_window_ctx_alloc();
	if (!wctx) {
		err = -ENOMEM;
		SSDFS_ERR("fail to allocate collecting context\n");
		goto finish_remove_range;
	}

	ctx = &wctx->collect;

	cur = ssdfs_snapshot_request_alloc();
	if (!cur) {
		err = -ENOMEM;
		SSDFS_ERR("fail to allocate snapshot request\n");
		goto finish_remove_range;
	}

	/*
	 * Collect the keys of snapshots in the range by portions
	 * and delete every snapshot by exact key. The deleted
	 * snapshots are not found by the next iteration.
	 */
	do {
		ctx->count = 0;

		err = ssdfs_snapshots_tree_iterate(tree, &range,
						   ssdfs_snapshot_collect_actor,
						   ctx);
		if (unlikely(err)) {
			SSDFS_ERR("fail to collect snapshots: err %d\n", err);
			goto finish_remove_range;
		}

		for (i = 0; i < ctx->count; i++) {
			memcpy(cur, snr, sizeof(*cur));
			INIT_LIST_HEAD(&cur->list);
			cur->create_time = ctx->keys[i].create_time;
			cur->ino = ctx->keys[i].ino;
			memcpy(cur->info.uuid, ctx->keys[i].uuid,
			       SSDFS_UUID_SIZE);

			ssdfs_btree_search_init(search);
			err = ssdfs_snapshots_btree_delete(tree, cur, search);
			if (unlikely(err)) {
				SSDFS_ERR("fail to delete snapshot: "
					  "create_time %llx, ino %llu, "
					  "err %d\n",
					  cur->create_time, cur->ino, err);
				SHOW_SNAPSHOT_INFO(cur);
				goto finish_remove_range;
			}

			removed++;
		}
	} while (ctx->count == SSDFS_SNAPSHOT_COLLECT_MAX);

	if (removed == 0)
		err = -ENODATA;

finish_remove_range:
	if (cur)
		ssdfs_snapshot_request_free(cur);
	ssdfs_snap_rule_window_ctx_free(wctx);
	ssdfs_btree_search_free(search);

	return err;
}

/*
 * ssdfs_execute_show_details_request() - show snapshot's details
 * @ptr: snapshots subsystem
 * @snr: snapshot request
 *
 * This function tries to extract a snapshot's details.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error
 */
int ssdfs_execute_show_details_request(struct ssdfs_snapshot_subsystem *ptr,
					struct ssdfs_snapshot_request *snr)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr || !snr);

	SSDFS_DBG("SNAPSHOT INFO: ");
	SSDFS_DBG("name %s, ", snr->info.name);
	SSDFS_DBG("UUID %pUb, ", snr->info.uuid);
	SSDFS_DBG("mode %#x, type %#x, expiration %#x, "
		  "frequency %#x, snapshots_threshold %u, "
		  "TIME_RANGE (day %u, month %u, year %u)\n",
		  snr->info.mode, snr->info.type, snr->info.expiration,
		  snr->info.frequency, snr->info.snapshots_threshold,
		  snr->info.time_range.day,
		  snr->info.time_range.month,
		  snr->info.time_range.year);
#endif /* CONFIG_SSDFS_DEBUG */

	return ssdfs_execute_list_snapshots_request(ptr, snr);
}
