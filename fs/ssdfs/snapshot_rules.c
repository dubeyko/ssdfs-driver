/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/snapshot_rules.c - snapshot rules implementation.
 *
 * Copyright (c) 2021-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#include <linux/slab.h>
#include <linux/uuid.h>
#include <linux/unaligned.h>
#include <linux/folio_batch.h>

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
#include "snapshot_rules.h"

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_snap_rules_list_folio_leaks;
atomic64_t ssdfs_snap_rules_list_memory_leaks;
atomic64_t ssdfs_snap_rules_list_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_snap_rules_list_cache_leaks_increment(void *kaddr)
 * void ssdfs_snap_rules_list_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_snap_rules_list_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_snap_rules_list_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_snap_rules_list_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_snap_rules_list_kfree(void *kaddr)
 * struct folio *ssdfs_snap_rules_list_alloc_folio(gfp_t gfp_mask,
 *                                                 unsigned int order)
 * struct folio *ssdfs_snap_rules_list_add_batch_folio(struct folio_batch *batch,
 *                                                     unsigned int order)
 * void ssdfs_snap_rules_list_free_folio(struct folio *folio)
 * void ssdfs_snap_rules_list_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(snap_rules_list)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(snap_rules_list)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_snap_rules_list_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_snap_rules_list_folio_leaks, 0);
	atomic64_set(&ssdfs_snap_rules_list_memory_leaks, 0);
	atomic64_set(&ssdfs_snap_rules_list_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_snap_rules_list_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_snap_rules_list_folio_leaks) != 0) {
		SSDFS_ERR("SNAPSHOT RULES LIST: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_snap_rules_list_folio_leaks));
	}

	if (atomic64_read(&ssdfs_snap_rules_list_memory_leaks) != 0) {
		SSDFS_ERR("SNAPSHOT RULES LIST: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_snap_rules_list_memory_leaks));
	}

	if (atomic64_read(&ssdfs_snap_rules_list_cache_leaks) != 0) {
		SSDFS_ERR("SNAPSHOT RULES LIST: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_snap_rules_list_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

/*
 * ssdfs_snapshot_rules_list_init() - initialize snapshot rules list
 * @rl: snapshot rules list
 */
void ssdfs_snapshot_rules_list_init(struct ssdfs_snapshot_rules_list *rl)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rl);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock_init(&rl->lock);
	INIT_LIST_HEAD(&rl->list);
}

/*
 * is_ssdfs_snapshot_rules_list_empty() - check that snap rules list is empty
 * @rl: snapshot rules_list
 */
bool is_ssdfs_snapshot_rules_list_empty(struct ssdfs_snapshot_rules_list *rl)
{
	bool is_empty;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rl);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&rl->lock);
	is_empty = list_empty_careful(&rl->list);
	spin_unlock(&rl->lock);

	return is_empty;
}

/*
 * ssdfs_snapshot_rules_list_add_head() - add rule at the head of list
 * @rl: snapshot rules list
 * @ri: snapshot rule item
 */
void ssdfs_snapshot_rules_list_add_head(struct ssdfs_snapshot_rules_list *rl,
					struct ssdfs_snapshot_rule_item *ri)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rl || !ri);

	SSDFS_DBG("rl %p, ri %p\n",
		  rl, ri);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&rl->lock);
	list_add(&ri->list, &rl->list);
	spin_unlock(&rl->lock);
}

/*
 * ssdfs_snapshot_rules_list_add_tail() - add rule at the tail of list
 * @rl: snapshot rules list
 * @ri: snapshot rule item
 */
void ssdfs_snapshot_rules_list_add_tail(struct ssdfs_snapshot_rules_list *rl,
					struct ssdfs_snapshot_rule_item *ri)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rl || !ri);

	SSDFS_DBG("rl %p, ri %p\n",
		  rl, ri);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&rl->lock);
	list_add_tail(&ri->list, &rl->list);
	spin_unlock(&rl->lock);
}

/*
 * ssdfs_snapshot_rules_list_remove_all() - remove all rules from list
 * @rl: snapshot rules list
 *
 * This function removes all snapshot rules from the list.
 */
void ssdfs_snapshot_rules_list_remove_all(struct ssdfs_snapshot_rules_list *rl)
{
	bool is_empty;
	LIST_HEAD(tmp_list);
	struct list_head *this, *next;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rl);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&rl->lock);
	is_empty = list_empty_careful(&rl->list);
	if (!is_empty)
		list_replace_init(&rl->list, &tmp_list);
	spin_unlock(&rl->lock);

	if (is_empty)
		return;

	list_for_each_safe(this, next, &tmp_list) {
		struct ssdfs_snapshot_rule_item *ri;

		ri = list_entry(this, struct ssdfs_snapshot_rule_item, list);
		list_del(&ri->list);

		ssdfs_snapshot_rule_free(ri);
	}
}

/*
 * ssdfs_snapshot_rule_alloc() - allocate memory for snapshot rule object
 */
struct ssdfs_snapshot_rule_item *ssdfs_snapshot_rule_alloc(void)
{
	struct ssdfs_snapshot_rule_item *ri;
	size_t desc_size = sizeof(struct ssdfs_snapshot_rule_item);

	ri = ssdfs_snap_rules_list_kzalloc(desc_size, GFP_KERNEL);
	if (!ri) {
		SSDFS_ERR("fail to allocate memory for snapshot rule\n");
		return ERR_PTR(-ENOMEM);
	}

	INIT_LIST_HEAD(&ri->list);

	return ri;
}

/*
 * ssdfs_snapshot_rule_free() - free memory of snapshot rule object
 */
void ssdfs_snapshot_rule_free(struct ssdfs_snapshot_rule_item *ri)
{
	if (!ri)
		return;

	ssdfs_snap_rules_list_kfree(ri);
}

struct folio *
ssdfs_snapshot_rules_add_batch_folio(struct folio_batch *batch,
				     unsigned int order)
{
	struct folio *folio;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!batch);

	SSDFS_DBG("batch %p\n", batch);
#endif /* CONFIG_SSDFS_DEBUG */

	folio = ssdfs_snap_rules_list_add_batch_folio(batch, order);
	if (unlikely(IS_ERR_OR_NULL(folio))) {
		err = !folio ? -ENOMEM : PTR_ERR(folio);
		SSDFS_ERR("fail to add folio into batch: err %d\n",
			  err);
	}

	return folio;
}

void ssdfs_snapshot_rules_folio_batch_release(struct folio_batch *batch)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!batch);

	SSDFS_DBG("batch %p\n", batch);
#endif /* CONFIG_SSDFS_DEBUG */

	ssdfs_snap_rules_list_folio_batch_release(batch);
}

/* the max number of snapshots of the rule that never expires */
#define SSDFS_SNAPSHOT_RULE_NUMBER_MAX	(SSDFS_INFINITE_SNAPSHOTS_NUMBER - 1)

#define SSDFS_HOURS_PER_WEEK	(SSDFS_HOURS_PER_DAY * SSDFS_DAYS_PER_WEEK)
#define SSDFS_HOURS_PER_MONTH	(SSDFS_HOURS_PER_DAY * SSDFS_DAYS_PER_MONTH)
#define SSDFS_HOURS_PER_YEAR	(SSDFS_HOURS_PER_DAY * SSDFS_DAYS_PER_YEAR)

/*
 * ssdfs_snapshot_rule_window() - calculate rolling window of the rule
 * @rule: snapshot rule
 *
 * The rule with SSDFS_INFINITE_SNAPSHOTS_NUMBER threshold keeps
 * the rolling window of snapshots. The window is the number of
 * snapshots that the rule creates during the expiration period
 * with the rule's frequency. The SYNCFS frequency is considered
 * as HOUR one.
 *
 * RETURN: the window's size or zero if snapshots never expire
 *         (or the window cannot be calculated).
 */
static
u32 ssdfs_snapshot_rule_window(struct ssdfs_snapshot_rule_info *rule)
{
	u32 expiration_hours;
	u32 frequency_hours;

	switch (rule->expiration) {
	case SSDFS_EXPIRATION_IN_WEEK:
		expiration_hours = SSDFS_HOURS_PER_WEEK;
		break;

	case SSDFS_EXPIRATION_IN_MONTH:
		expiration_hours = SSDFS_HOURS_PER_MONTH;
		break;

	case SSDFS_EXPIRATION_IN_YEAR:
		expiration_hours = SSDFS_HOURS_PER_YEAR;
		break;

	default:
		/* SSDFS_NEVER_EXPIRED */
		return 0;
	}

	switch (rule->frequency) {
	case SSDFS_SYNCFS_FREQUENCY:
	case SSDFS_HOUR_FREQUENCY:
		frequency_hours = 1;
		break;

	case SSDFS_DAY_FREQUENCY:
		frequency_hours = SSDFS_HOURS_PER_DAY;
		break;

	case SSDFS_WEEK_FREQUENCY:
		frequency_hours = SSDFS_HOURS_PER_WEEK;
		break;

	case SSDFS_MONTH_FREQUENCY:
		frequency_hours = SSDFS_HOURS_PER_MONTH;
		break;

	default:
		return 0;
	}

	return max_t(u32, expiration_hours / frequency_hours, 1);
}

/*
 * is_snapshot_rule_expired() - has snapshot rule being expired
 * @ptr: snapshot rule
 *
 * This function tries to check that snapshot rule has been expired.
 * The rule expires when the number of created snapshots reaches
 * the threshold. The rule with SSDFS_INFINITE_SNAPSHOTS_NUMBER
 * threshold never expires (it keeps the rolling window of snapshots),
 * except the case when the snapshots never expire: then the rule
 * expires when the number of created snapshots reaches
 * SSDFS_SNAPSHOT_RULE_NUMBER_MAX.
 */
static inline
bool is_snapshot_rule_expired(struct ssdfs_snapshot_rule_item *ptr)
{
	u16 snapshots_number;
	u16 snapshots_threshold;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr);
#endif /* CONFIG_SSDFS_DEBUG */

	snapshots_number = le16_to_cpu(ptr->rule.snapshots_number);
	snapshots_threshold = le16_to_cpu(ptr->rule.snapshots_threshold);

	if (snapshots_threshold == SSDFS_INFINITE_SNAPSHOTS_NUMBER) {
		if (ptr->rule.expiration == SSDFS_NEVER_EXPIRED)
			return snapshots_number >= SSDFS_SNAPSHOT_RULE_NUMBER_MAX;

		return false;
	}

	return snapshots_number >= snapshots_threshold;
}

/*
 * is_time_create_snapshot() - is it time to create snapshot
 * @fsi: pointer on shared file system object
 * @ptr: snapshot rule
 *
 * This function tries to check that it's time to create snapshot.
 */
static inline
bool is_time_create_snapshot(struct ssdfs_fs_info *fsi,
			     struct ssdfs_snapshot_rule_info *ptr)
{
	u8 frequency;
	u64 last_snapshot_cno;
	u64 cno;
	u64 diff_cno;
	u64 diff_secs;
	u64 secs_per_day = (u64)SSDFS_HOURS_PER_DAY * SSDFS_SECS_PER_HOUR;
	u64 secs_per_week = secs_per_day * SSDFS_DAYS_PER_WEEK;
	u64 secs_per_month = secs_per_day * SSDFS_DAYS_PER_MONTH;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr);
#endif /* CONFIG_SSDFS_DEBUG */

	frequency = ptr->frequency;
	last_snapshot_cno = le64_to_cpu(ptr->last_snapshot_cno);

	if (last_snapshot_cno >= SSDFS_INVALID_CNO)
		return true;

	cno = ssdfs_current_cno(fsi->sb);

	if (last_snapshot_cno >= cno) {
		SSDFS_ERR("last_snapshot_cno %llu >= cno %llu\n",
			  last_snapshot_cno, cno);
		return false;
	}

	diff_cno = cno - last_snapshot_cno;
	diff_secs = div64_u64(diff_cno, SSDFS_NANOSECS_PER_SEC);

	switch (frequency) {
	case SSDFS_SYNCFS_FREQUENCY:
		return true;

	case SSDFS_HOUR_FREQUENCY:
		return diff_secs >= SSDFS_SECS_PER_HOUR;

	case SSDFS_DAY_FREQUENCY:
		return diff_secs >= secs_per_day;

	case SSDFS_WEEK_FREQUENCY:
		return diff_secs >= secs_per_week;

	case SSDFS_MONTH_FREQUENCY:
		return diff_secs >= secs_per_month;

	default:
		/* do nothing */
		SSDFS_ERR("unexpected frequency %#x\n",
			  frequency);
	}

	return false;
}

/*
 * ssdfs_create_snapshot() - create snapshot
 * @fsi: pointer on shared file system object
 * @ptr: snapshot rule
 *
 * This function tries to create a snapshot.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-ERANGE     - internal error
 */
static
int ssdfs_create_snapshot(struct ssdfs_fs_info *fsi,
			  struct ssdfs_snapshot_rule_info *ptr)
{
	struct ssdfs_snapshots_btree_info *tree;
	struct ssdfs_snapshot_request *snr = NULL;
	u16 snapshots_threshold;
	u16 snapshots_number;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!ptr);
#endif /* CONFIG_SSDFS_DEBUG */

	snapshots_threshold = le16_to_cpu(ptr->snapshots_threshold);
	snapshots_number = le16_to_cpu(ptr->snapshots_number);

	if (snapshots_number == U16_MAX) {
		SSDFS_ERR("corrupted rule: "
			  "snapshots_number %u, "
			  "snapshots_threshold %u\n",
			  snapshots_number, snapshots_threshold);
		return -ERANGE;
	}

	if (snapshots_threshold == SSDFS_INFINITE_SNAPSHOTS_NUMBER) {
		/* rule never expires */
	} else if (snapshots_number > snapshots_threshold) {
		SSDFS_ERR("snapshots_number %u > snapshots_threshold %u\n",
			  snapshots_number, snapshots_threshold);
		return -ERANGE;
	}

	if (snapshots_number == snapshots_threshold) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("nothing should be done: "
			  "snapshots_number %u, snapshots_threshold %u\n",
			  snapshots_number, snapshots_threshold);
#endif /* CONFIG_SSDFS_DEBUG */
		return 0;
	}

	if (snapshots_threshold == SSDFS_INFINITE_SNAPSHOTS_NUMBER) {
		u32 window = ssdfs_snapshot_rule_window(ptr);

		if (window > 0) {
			/* delete the oldest snapshots of the rule */
			err = ssdfs_snapshot_rule_rotate(fsi, ptr, window);
			if (unlikely(err)) {
				SSDFS_ERR("fail to rotate rule's snapshots: "
					  "window %u, err %d\n",
					  window, err);
				return err;
			}
		}
	}

	snr = ssdfs_snapshot_request_alloc();
	if (!snr) {
		SSDFS_ERR("fail to allocate snaphot request\n");
		return -ENOMEM;
	}

	snr->operation = SSDFS_CREATE_SNAPSHOT;
	snr->ino = le64_to_cpu(ptr->ino);

	/*
	 * Every snapshot is a separate object that is identified
	 * by its own UUID. The snapshot's UUID starts from the prefix
	 * of the rule's UUID (it links the snapshot with the rule)
	 * and the rest is the checkpoint of the snapshot creation.
	 * The rule creates a snapshot only if the checkpoint has been
	 * changed since the last snapshot, so the UUID is unique.
	 */
	memcpy(snr->info.uuid, ptr->uuid, SSDFS_SNAPSHOT_RULE_UUID_PREFIX_LEN);
	put_unaligned_be64(ssdfs_current_cno(fsi->sb),
			   snr->info.uuid + SSDFS_SNAPSHOT_RULE_UUID_PREFIX_LEN);
	snr->snapshot_flags = SSDFS_SNAPSHOT_CREATED_BY_RULE;
	ssdfs_memcpy(snr->info.name, 0, SSDFS_MAX_SNAPSHOT_NAME_LEN,
		     ptr->name, 0, SSDFS_MAX_SNAP_RULE_NAME_LEN,
		     SSDFS_MAX_SNAPSHOT_NAME_LEN);

	snr->info.mode = ptr->mode;
	snr->info.type = ptr->type;
	snr->info.expiration = ptr->expiration;
	snr->info.frequency = ptr->frequency;
	snr->info.snapshots_threshold = le16_to_cpu(ptr->snapshots_threshold);

#ifdef CONFIG_SSDFS_DEBUG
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
 * ssdfs_process_snapshot_rules() - process existing snapshot rules
 * @fsi: pointer on shared file system object
 *
 * This function tries to process the existing snapshot rules
 * and to create snapshots.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENOMEM     - fail to allocate memory.
 */
int ssdfs_process_snapshot_rules(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_snapshot_rules_list *rl = NULL;
	struct list_head *this, *next;
	struct ssdfs_snapshot_rule_item *ptr = NULL;
	struct ssdfs_snapshot_rule_info rule;
	size_t rule_size = sizeof(struct ssdfs_snapshot_rule_info);
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);

	SSDFS_DBG("fsi %p\n", fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	rl = &fsi->snapshots.rules_list;

	if (is_ssdfs_snapshot_rules_list_empty(rl)) {
		SSDFS_DBG("snapshot rules list is empty\n");
		return 0;
	}

	spin_lock(&rl->lock);
	list_for_each_safe(this, next, &rl->list) {
		ptr = list_entry(this, struct ssdfs_snapshot_rule_item, list);

		if (is_snapshot_rule_expired(ptr)) {
			list_del(&ptr->list);
			ssdfs_snapshot_rule_free(ptr);
			continue;
		}

		ssdfs_memcpy(&rule, 0, rule_size,
			     &ptr->rule, 0, rule_size,
			     rule_size);

		spin_unlock(&rl->lock);

		if (rule.type != SSDFS_PERIODIC_SNAPSHOT) {
			err = -ERANGE;
			SSDFS_ERR("invalid rule type %#x\n",
				  rule.type);
			goto try_next_rule;
		}

		if (is_time_create_snapshot(fsi, &rule)) {
			err = ssdfs_create_snapshot(fsi, &rule);
			if (unlikely(err)) {
				SSDFS_ERR("fail to create snapshot: "
					  "UUID %pUb, err %d\n",
					  rule.uuid, err);
			}
		}

try_next_rule:
		spin_lock(&rl->lock);

		if (!err) {
			ptr = list_entry(this, struct ssdfs_snapshot_rule_item,
					 list);
			/*
			 * The counter of the rule with infinite
			 * threshold saturates (U16_MAX means
			 * corrupted rule).
			 */
			if (le16_to_cpu(ptr->rule.snapshots_number) <
					SSDFS_SNAPSHOT_RULE_NUMBER_MAX) {
				le16_add_cpu(&ptr->rule.snapshots_number, 1);
			}
			ptr->rule.last_snapshot_cno =
				cpu_to_le64(ssdfs_current_cno(fsi->sb));
		}
	}
	spin_unlock(&rl->lock);

	return err;
}

/*
 * is_name_the_same() - compare the hash of two names
 * @ptr: pointer on snapshot rule item
 * @name_hash: hash of second name
 */
static inline
bool is_name_the_same(struct ssdfs_snapshot_rule_item *ptr,
		      u64 name_hash)
{
	if (name_hash == U64_MAX)
		return true;

	return le64_to_cpu(ptr->rule.name_hash) == name_hash;
}

/*
 * ssdfs_modify_snapshot_rule() - modify existing snapshot rule
 * @fsi: pointer on shared file system object
 * @snr: snapshot request
 *
 * This function tries to modify the existing snapshot rule.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENODATA    - no such snapshot rule.
 */
int ssdfs_modify_snapshot_rule(struct ssdfs_fs_info *fsi,
				struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshot_rules_list *rl = NULL;
	struct list_head *this, *next;
	struct ssdfs_snapshot_rule_item *ptr = NULL;
	size_t len;
	u64 name_hash = U64_MAX;
	int err = -ENODATA;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !snr);

	SSDFS_DBG("MODIFICATION REQUEST: ");
	SSDFS_DBG("name %s, ", snr->info.name);
	SSDFS_DBG("UUID %pUb, ", snr->info.uuid);
	SSDFS_DBG("mode %#x, type %#x, expiration %#x, "
		  "frequency %#x, snapshots_threshold %u\n",
		  snr->info.mode, snr->info.type,
		  snr->info.expiration, snr->info.frequency,
		  snr->info.snapshots_threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	rl = &fsi->snapshots.rules_list;

	if (is_ssdfs_snapshot_rules_list_empty(rl)) {
		SSDFS_DBG("snapshot rules list is empty\n");
		return -ENODATA;
	}

	len = strnlen(snr->info.name, SSDFS_MAX_NAME_LEN);

	if (len != 0) {
		name_hash = __ssdfs_generate_name_hash(snr->info.name, len,
						SSDFS_MAX_SNAP_RULE_NAME_LEN);
		if (name_hash == U64_MAX) {
			SSDFS_ERR("fail to generate name hash\n");
			return -ERANGE;
		}
	}

	spin_lock(&rl->lock);
	list_for_each_safe(this, next, &rl->list) {
		ptr = list_entry(this, struct ssdfs_snapshot_rule_item, list);

		if (!is_uuids_identical(ptr->rule.uuid, snr->info.uuid))
			continue;

		if (!is_name_the_same(ptr, name_hash)) {
			ptr->rule.name_hash = cpu_to_le64(name_hash);

			ssdfs_memcpy(ptr->rule.name, 0,
				     SSDFS_MAX_SNAP_RULE_NAME_LEN,
				     snr->info.name, 0, SSDFS_MAX_NAME_LEN,
				     SSDFS_MAX_SNAP_RULE_NAME_LEN);
		}

		if (is_ssdfs_snapshot_mode_correct(snr->info.mode))
			ptr->rule.mode = (u8)snr->info.mode;

		if (is_ssdfs_snapshot_expiration_correct(snr->info.expiration))
			ptr->rule.expiration = (u8)snr->info.expiration;

		if (is_ssdfs_snapshot_frequency_correct(snr->info.frequency))
			ptr->rule.frequency = (u8)snr->info.frequency;

		/*
		 * SSDFS_UNDEFINED_SNAPSHOTS_NUMBER means that
		 * the threshold should not be changed.
		 */
		if (snr->info.snapshots_threshold !=
					SSDFS_UNDEFINED_SNAPSHOTS_NUMBER) {
			u32 threshold = min_t(u32,
					      snr->info.snapshots_threshold,
					      SSDFS_INFINITE_SNAPSHOTS_NUMBER);

			ptr->rule.snapshots_threshold =
					cpu_to_le16((u16)threshold);
		}

		err = 0;
		goto finish_process_rules;
	}
finish_process_rules:
	spin_unlock(&rl->lock);

	if (err == -ENODATA)
		goto finish_modify_rule;

	if (len > SSDFS_MAX_SNAP_RULE_NAME_LEN) {
		struct ssdfs_shared_dict_btree_info *dict;
		struct qstr str = QSTR_INIT(snr->info.name, len);

		dict = fsi->shdictree;
		if (!dict) {
			err = -ERANGE;
			SSDFS_ERR("shared dict is absent\n");
			goto finish_modify_rule;
		}

		err = ssdfs_shared_dict_save_name(dict,
						  name_hash,
						  &str);
		if (unlikely(err)) {
			SSDFS_ERR("fail to store name: "
				  "hash %llx, err %d\n",
				  name_hash, err);
			goto finish_modify_rule;
		}
	}

finish_modify_rule:
	return err;
}

/*
 * ssdfs_remove_snapshot_rule() - delete existing snapshot rule
 * @snapshots: snapshots subsystem
 * @snr: snapshot request
 *
 * This function tries to delete the existing snapshot rule.
 *
 * RETURN:
 * [success]
 * [failure] - error code:
 *
 * %-EINVAL     - invalid input.
 * %-ERANGE     - internal error.
 * %-ENODATA    - no such snapshot rule.
 */
int ssdfs_remove_snapshot_rule(struct ssdfs_snapshot_subsystem *snapshots,
				struct ssdfs_snapshot_request *snr)
{
	struct ssdfs_snapshot_rules_list *rl = NULL;
	struct list_head *this, *next;
	struct ssdfs_snapshot_rule_item *ptr = NULL;
	size_t len;
	u64 name_hash = U64_MAX;
	int err = -ENODATA;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!snapshots || !snr);

	SSDFS_DBG("REMOVE REQUEST: ");
	SSDFS_DBG("name %s, ", snr->info.name);
	SSDFS_DBG("UUID %pUb, ", snr->info.uuid);
	SSDFS_DBG("mode %#x, type %#x, expiration %#x, "
		  "frequency %#x, snapshots_threshold %u\n",
		  snr->info.mode, snr->info.type,
		  snr->info.expiration, snr->info.frequency,
		  snr->info.snapshots_threshold);
#endif /* CONFIG_SSDFS_DEBUG */

	rl = &snapshots->rules_list;

	if (is_ssdfs_snapshot_rules_list_empty(rl)) {
		SSDFS_DBG("snapshot rules list is empty\n");
		return -ENODATA;
	}

	len = strnlen(snr->info.name, SSDFS_MAX_NAME_LEN);

	if (len != 0) {
		name_hash = __ssdfs_generate_name_hash(snr->info.name, len,
						SSDFS_MAX_SNAP_RULE_NAME_LEN);
		if (name_hash == U64_MAX) {
			SSDFS_ERR("fail to generate name hash\n");
			return -ERANGE;
		}
	}

	spin_lock(&rl->lock);
	list_for_each_safe(this, next, &rl->list) {
		ptr = list_entry(this, struct ssdfs_snapshot_rule_item, list);

		if (!is_uuids_identical(ptr->rule.uuid, snr->info.uuid))
			continue;

		if (!is_name_the_same(ptr, name_hash))
			continue;

		err = 0;
		list_del(&ptr->list);
		ssdfs_snapshot_rule_free(ptr);
		goto finish_process_rules;
	}
finish_process_rules:
	spin_unlock(&rl->lock);

	return err;
}
