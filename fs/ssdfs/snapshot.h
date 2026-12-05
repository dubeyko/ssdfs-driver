/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/snapshot.h - snapshot's declarations.
 *
 * Copyright (c) 2021-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#ifndef _SSDFS_SNAPSHOT_H
#define _SSDFS_SNAPSHOT_H

#include <linux/ssdfs_ioctl.h>

/*
 * The snapshot IOCTL structures (struct ssdfs_time_range,
 * struct ssdfs_snapshot_info, struct ssdfs_snapshot_details,
 * struct ssdfs_snapshot_rule_details) are declared
 * in <linux/ssdfs_ioctl.h>.
 */

/* Requested operation */
enum {
	SSDFS_UNKNOWN_OPERATION,
	SSDFS_CREATE_SNAPSHOT,
	SSDFS_LIST_SNAPSHOTS,
	SSDFS_MODIFY_SNAPSHOT,
	SSDFS_REMOVE_SNAPSHOT,
	SSDFS_REMOVE_RANGE,
	SSDFS_SHOW_SNAPSHOT_DETAILS,
	SSDFS_LIST_SNAPSHOT_RULES,
	SSDFS_ADD_PEB2TIME,
	SSDFS_OPERATION_TYPE_MAX
};

/*
 * struct ssdfs_snapshot_request - snapshot request
 * @list: snapshot requests queue list
 * @operation: requested operation
 * @ino: inode ID of object under snapshot
 * @create_time: resolved snapshot's creation time (U64_MAX if unknown)
 * @snapshot_flags: flags of the created snapshot (SSDFS_SNAPSHOT_CREATED_BY_RULE)
 * @info: snapshot request's info (all operations except SSDFS_ADD_PEB2TIME)
 * @peb2time: PEB2time pair's details (SSDFS_ADD_PEB2TIME only)
 * @peb2time.peb_id: PEB ID of PEB2time pair
 * @peb2time.last_log_time: last log time of PEB2time pair
 *
 * The (@create_time, @ino) pair is the key of snapshot in the tree.
 * The @create_time is resolved from the requested UUID before
 * modify or remove operation. The SSDFS_ADD_PEB2TIME request uses
 * @create_time as PEB's creation time.
 */
struct ssdfs_snapshot_request {
	struct list_head list;
	int operation;
	u64 ino;
	u64 create_time;
	u8 snapshot_flags;
	union {
		struct ssdfs_snapshot_info info;
		struct {
			u64 peb_id;
			u64 last_log_time;
		} peb2time;
	};
};

/*
 * struct ssdfs_snapshot_rule_item - snapshot rule item
 * @list: snapshot rules list
 * @rule: snapshot rule's info
 */
struct ssdfs_snapshot_rule_item {
	struct list_head list;
	struct ssdfs_snapshot_rule_info rule;
};

/*
 * struct ssdfs_timestamp_range - range of timestamps
 * @start: starting timestamp
 * @end: ending timestamp
 */
struct ssdfs_timestamp_range {
	u64 start;
	u64 end;
};

/*
 * struct ssdfs_snapshot_id - snapshot ID
 * @timestamp: snapshot timestamp
 * @uuid: snapshot UUID (could be NULL)
 * @name: snapshot name (could be NULL)
 */
struct ssdfs_snapshot_id {
	u64 timestamp;
	u8 *uuid;
	char *name;
};

#define SSDFS_UNKNOWN_TIMESTAMP		(0)


struct ssdfs_snapshot_subsystem;
struct ssdfs_fs_info;

/*
 * Inline functions
 */

static inline
bool is_snapshot_rule_requested(struct ssdfs_snapshot_request *snr)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!snr);
#endif /* CONFIG_SSDFS_DEBUG */

	return snr->info.type == SSDFS_PERIODIC_SNAPSHOT;
}

static inline
bool is_ssdfs_snapshot_mode_correct(int mode)
{
	switch (mode) {
	case SSDFS_READ_ONLY_SNAPSHOT:
	case SSDFS_READ_WRITE_SNAPSHOT:
		return true;

	default:
		/* do nothing */
		break;
	}

	return false;
}

static inline
bool is_ssdfs_snapshot_type_correct(int type)
{
	switch (type) {
	case SSDFS_ONE_TIME_SNAPSHOT:
	case SSDFS_PERIODIC_SNAPSHOT:
		return true;

	default:
		/* do nothing */
		break;
	}

	return false;
}

static inline
bool is_ssdfs_snapshot_expiration_correct(int expiration)
{
	switch (expiration) {
	case SSDFS_EXPIRATION_IN_WEEK:
	case SSDFS_EXPIRATION_IN_MONTH:
	case SSDFS_EXPIRATION_IN_YEAR:
	case SSDFS_NEVER_EXPIRED:
		return true;

	default:
		/* do nothing */
		break;
	}

	return false;
}

static inline
bool is_ssdfs_snapshot_frequency_correct(int frequency)
{
	switch (frequency) {
	case SSDFS_SYNCFS_FREQUENCY:
	case SSDFS_HOUR_FREQUENCY:
	case SSDFS_DAY_FREQUENCY:
	case SSDFS_WEEK_FREQUENCY:
	case SSDFS_MONTH_FREQUENCY:
		return true;

	default:
		/* do nothing */
		break;
	}

	return false;
}

/*
 * is_uuids_identical() - check the UUIDs identity
 * @uuid1: first UUID instance
 * @uuid2: second UUID instance
 */
static inline
bool is_uuids_identical(const u8 *uuid1, const u8 *uuid2)
{
	return memcmp(uuid1, uuid2, SSDFS_UUID_SIZE) == 0;
}

/*
 * Snapshots subsystem's API
 */
int ssdfs_snapshot_subsystem_init(struct ssdfs_fs_info *fsi);
int ssdfs_snapshot_subsystem_destroy(struct ssdfs_fs_info *fsi);

int ssdfs_convert_time2timestamp_range(struct ssdfs_fs_info *fsi,
					struct ssdfs_time_range *range1,
					struct ssdfs_timestamp_range *range2);

/* snapshot_requests_queue.c */
int ssdfs_snapshot_rule_rotate(struct ssdfs_fs_info *fsi,
				struct ssdfs_snapshot_rule_info *rule,
				u32 window);

#endif /* _SSDFS_SNAPSHOT_H */
