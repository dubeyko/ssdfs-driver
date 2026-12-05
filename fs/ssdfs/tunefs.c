// SPDX-License-Identifier: BSD-3-Clause-Clear
/*
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/tunefs.c - tunefs request processing functionality.
 *
 * Copyright (c) 2023-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/log2.h>
#include <linux/string.h>
#include <linux/folio_batch.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"
#include "version.h"
#include "compression.h"
#include "folio_array.h"
#include "segment_bitmap.h"
#include "peb.h"
#include "offset_translation_table.h"
#include "peb_container.h"
#include "segment.h"
#include "segment_tree.h"
#include "current_segment.h"
#include "peb_mapping_table.h"
#include "recovery.h"

/*
 * IS_TUNEFS_REQUESTED() - check that tunefs requested changing configuration
 * @request: configuration request
 */
bool IS_TUNEFS_REQUESTED(struct ssdfs_tunefs_request_copy *request)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!request);
	BUG_ON(!mutex_is_locked(&request->lock));

	SSDFS_DBG("request %p, state %#x\n",
		  request, request->state);
#endif /* CONFIG_SSDFS_DEBUG */

	return request->state == SSDFS_ENABLE_OPTION;
}

/*
 * IS_OPTION_ENABLE_REQUESTED() - check that option enabling has been requested
 * @option: configuration option
 */
bool IS_OPTION_ENABLE_REQUESTED(struct ssdfs_tunefs_option *option)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!option);

	SSDFS_DBG("option %p, state %#x\n",
		  option, option->state);
#endif /* CONFIG_SSDFS_DEBUG */

	return option->state == SSDFS_ENABLE_OPTION;
}

/*
 * IS_OPTION_DISABLE_REQUESTED() - check that option disabling has been requested
 * @option: configuration option
 */
bool IS_OPTION_DISABLE_REQUESTED(struct ssdfs_tunefs_option *option)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!option);

	SSDFS_DBG("option %p, state %#x\n",
		  option, option->state);
#endif /* CONFIG_SSDFS_DEBUG */

	return option->state == SSDFS_DISABLE_OPTION;
}

/*
 * IS_VOLUME_LABEL_NEED2CHANGE() - check that volume label needs to be changed
 * @option: configuration option
 */
bool IS_VOLUME_LABEL_NEED2CHANGE(struct ssdfs_tunefs_volume_label_option *option)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!option);

	SSDFS_DBG("option %p, state %#x\n",
		  option, option->state);
#endif /* CONFIG_SSDFS_DEBUG */

	return option->state == SSDFS_ENABLE_OPTION;
}

/*
 * ssdfs_tunefs_get_current_volume_config() - get current volume config
 * @fsi: pointer on shared file system object
 * @config: current volume config [out]
 */
void ssdfs_tunefs_get_current_volume_config(struct ssdfs_fs_info *fsi,
				struct ssdfs_current_volume_config *config)
{
	struct ssdfs_segment_bmap *segbmap;
	struct ssdfs_peb_mapping_table *maptbl;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !config);

	SSDFS_DBG("fsi %p, config %p\n", fsi, config);
#endif /* CONFIG_SSDFS_DEBUG */

	spin_lock(&fsi->volume_state_lock);
	ssdfs_memcpy(config->fs_uuid, 0, SSDFS_UUID_SIZE,
		     fsi->fs_uuid, 0, SSDFS_UUID_SIZE,
		     SSDFS_UUID_SIZE);
	ssdfs_memcpy(config->fs_label, 0, SSDFS_VOLUME_LABEL_MAX,
		     fsi->fs_label, 0, SSDFS_VOLUME_LABEL_MAX,
		     SSDFS_VOLUME_LABEL_MAX);
	config->migration_threshold = fsi->migration_threshold;
	spin_unlock(&fsi->volume_state_lock);

	mutex_lock(&fsi->resize_mutex);
	config->nsegs = fsi->nsegs;
	mutex_unlock(&fsi->resize_mutex);

	config->pagesize = fsi->pagesize;
	config->erasesize = fsi->erasesize;
	config->segsize = fsi->segsize;
	config->pebs_per_seg = fsi->pebs_per_seg;
	config->pages_per_peb = fsi->pages_per_peb;
	config->pages_per_seg = fsi->pages_per_seg;
	config->leb_pages_capacity = fsi->leb_pages_capacity;
	config->peb_pages_capacity = fsi->peb_pages_capacity;
	config->fs_ctime = fsi->fs_ctime;
	config->raw_inode_size = fsi->raw_inode_size;
	config->create_threads_per_seg = fsi->create_threads_per_seg;

	config->metadata_options.blk_bmap.flags =
				fsi->metadata_options.blk_bmap.flags;
	config->metadata_options.blk_bmap.compression =
				fsi->metadata_options.blk_bmap.compression;
	config->metadata_options.blk2off_tbl.flags =
				fsi->metadata_options.blk2off_tbl.flags;
	config->metadata_options.blk2off_tbl.compression =
				fsi->metadata_options.blk2off_tbl.compression;
	config->metadata_options.user_data.flags =
				fsi->metadata_options.user_data.flags;
	config->metadata_options.user_data.compression =
				fsi->metadata_options.user_data.compression;
	config->metadata_options.user_data.migration_threshold =
			fsi->metadata_options.user_data.migration_threshold;

	down_read(&fsi->volume_sem);
	config->sb_seg_log_pages = fsi->sb_seg_log_pages;
	config->segbmap_log_pages = fsi->segbmap_log_pages;
	config->maptbl_log_pages = fsi->maptbl_log_pages;
	config->lnodes_seg_log_pages = fsi->lnodes_seg_log_pages;
	config->hnodes_seg_log_pages = fsi->hnodes_seg_log_pages;
	config->inodes_seg_log_pages = fsi->inodes_seg_log_pages;
	config->user_data_log_pages = fsi->user_data_log_pages;
	up_read(&fsi->volume_sem);

	segbmap = fsi->segbmap;
	if (segbmap)
		config->segbmap_flags = READ_ONCE(segbmap->flags);
	else
		config->segbmap_flags = fsi->metadata_options.segbmap.flags;

	maptbl = fsi->maptbl;
	if (maptbl)
		config->maptbl_flags = (u16)atomic_read(&maptbl->flags);
	else
		config->maptbl_flags = fsi->metadata_options.maptbl.flags;

	config->is_zns_device = fsi->device.type == SSDFS_ZNS_DEVICE;
	config->zone_size = fsi->device.zns.zone_size;
	config->zone_capacity = fsi->device.zns.zone_capacity;
	config->max_open_zones = fsi->device.zns.max_open_zones;
}

/*
 * Empty log (without payload) contains header and footer only
 */
#define SSDFS_EMPTY_LOG_PAGES_MIN	(2)

/*
 * Minimal size of full log that tunefs accepts: 128KB (the minimal
 * erase block size) of 16KB pages. If erase block contains
 * fewer pages, then the whole erase block is the minimal full log.
 */
#define SSDFS_FULL_LOG_PAGES_MIN	(SSDFS_128KB / SSDFS_16KB)

/*
 * is_ssdfs_tunefs_option_state_valid() - check request's state of option
 * @option: configuration option
 */
static inline
bool is_ssdfs_tunefs_option_state_valid(struct ssdfs_tunefs_option *option)
{
	switch (option->state) {
	case SSDFS_IGNORE_OPTION:
	case SSDFS_ENABLE_OPTION:
	case SSDFS_DISABLE_OPTION:
		return true;

	default:
		/* do nothing */
		break;
	}

	return false;
}

/*
 * ssdfs_tunefs_reject_unrecognized_option() - reject option with wrong state
 * @option: configuration option [in|out]
 */
static inline
int ssdfs_tunefs_reject_unrecognized_option(struct ssdfs_tunefs_option *option)
{
	if (!is_ssdfs_tunefs_option_state_valid(option)) {
		option->state = SSDFS_UNRECOGNIZED_VALUE;
		option->recommended_value = SSDFS_IGNORE_OPTION;
		return -EINVAL;
	}

	return 0;
}

/*
 * ssdfs_tunefs_make_option_unsupported() - mark option as unsupported
 * @option: configuration option [in|out]
 *
 * The option cannot be changed for already created volume
 * (the value is defined by mkfs.ssdfs only).
 */
static inline
int ssdfs_tunefs_make_option_unsupported(struct ssdfs_tunefs_option *option)
{
	int err;

	if (option->state == SSDFS_IGNORE_OPTION)
		return 0;

	err = ssdfs_tunefs_reject_unrecognized_option(option);
	if (err)
		return err;

	option->state = SSDFS_DONT_SUPPORT_OPTION;
	return -EINVAL;
}

/*
 * ssdfs_tunefs_check_log_pages_value() - check requested log pages
 * @pages_per_peb: pages per erase block
 * @min_log_pages: minimal acceptable value of log pages
 * @log_pages: log pages option [in|out]
 *
 * The full log size should be a power of two (the erase block
 * has to contain an integral number of full logs), it should
 * not be bigger than erase block, and it should be not smaller
 * than @min_log_pages.
 */
static
int ssdfs_tunefs_check_log_pages_value(u32 pages_per_peb,
				       u32 min_log_pages,
				       struct ssdfs_tunefs_option *log_pages)
{
	u32 recommended;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!log_pages);

	SSDFS_DBG("log_pages %d, pages_per_peb %u, min_log_pages %u\n",
		  log_pages->value, pages_per_peb, min_log_pages);
#endif /* CONFIG_SSDFS_DEBUG */

	if (log_pages->state == SSDFS_IGNORE_OPTION)
		return 0;

	err = ssdfs_tunefs_reject_unrecognized_option(log_pages);
	if (err)
		return err;

	if (pages_per_peb == 0 || !is_power_of_2(pages_per_peb)) {
		log_pages->state = SSDFS_DONT_SUPPORT_OPTION;
		return -EINVAL;
	}

	min_log_pages = max_t(u32, min_log_pages,
			      min_t(u32, SSDFS_FULL_LOG_PAGES_MIN,
				    pages_per_peb));

	if (min_log_pages > pages_per_peb) {
		log_pages->state = SSDFS_DONT_SUPPORT_OPTION;
		return -EINVAL;
	}

	recommended = roundup_pow_of_two(min_log_pages);
	recommended = min_t(u32, recommended, pages_per_peb);

	if (log_pages->value <= 0 || log_pages->value < min_log_pages) {
		log_pages->state = SSDFS_USE_RECOMMENDED_VALUE;
		log_pages->recommended_value = recommended;
		return -EINVAL;
	}

	if ((u32)log_pages->value > pages_per_peb) {
		log_pages->state = SSDFS_USE_RECOMMENDED_VALUE;
		log_pages->recommended_value = pages_per_peb;
		return -EINVAL;
	}

	if (pages_per_peb % (u32)log_pages->value) {
		u32 value = rounddown_pow_of_two((u32)log_pages->value);

		log_pages->state = SSDFS_USE_RECOMMENDED_VALUE;
		log_pages->recommended_value = max_t(u32, value, recommended);
		return -EINVAL;
	}

	return 0;
}

/*
 * ssdfs_tunefs_check_requested_compression() - check requested compression
 * @option: tunefs option [in|out]
 */
static inline
int ssdfs_tunefs_check_requested_compression(struct ssdfs_tunefs_option *option)
{
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!option);

	SSDFS_DBG("option %p\n", option);
#endif /* CONFIG_SSDFS_DEBUG */

	if (option->state == SSDFS_IGNORE_OPTION)
		return 0;

	err = ssdfs_tunefs_reject_unrecognized_option(option);
	if (err)
		return err;

	switch (option->value) {
	case SSDFS_COMPR_NONE:
	case SSDFS_COMPR_ZLIB:
	case SSDFS_COMPR_LZO:
	case SSDFS_COMPR_LZ4:
	case SSDFS_COMPR_ZSTD:
		/* expected value */
		break;

	default:
		option->state = SSDFS_UNRECOGNIZED_VALUE;
		option->recommended_value = SSDFS_COMPR_NONE;
		return -EINVAL;
	}

	if (!ssdfs_is_compression_type_supported(option->value)) {
		/* compressor is not built into the driver */
		option->state = SSDFS_DONT_SUPPORT_OPTION;
		return -EINVAL;
	}

	/* normalize the state */
	option->state = SSDFS_ENABLE_OPTION;
	return 0;
}

/*
 * ssdfs_tunefs_check_backup_copy_value() - check backup copy option
 * @option: tunefs option [in|out]
 */
static inline
int ssdfs_tunefs_check_backup_copy_value(struct ssdfs_tunefs_option *option)
{
	int err;

	if (option->state == SSDFS_IGNORE_OPTION)
		return 0;

	err = ssdfs_tunefs_reject_unrecognized_option(option);
	if (err)
		return err;

	switch (option->value) {
	case SSDFS_ENABLE_OPTION:
	case SSDFS_DISABLE_OPTION:
		/* expected value */
		break;

	default:
		option->state = SSDFS_UNRECOGNIZED_VALUE;
		option->recommended_value = SSDFS_ENABLE_OPTION;
		return -EINVAL;
	}

	return 0;
}

/*
 * ssdfs_tunefs_check_user_data_migration_threshold() - check threshold
 * @pebs_per_seg: count of PEBs in segment
 * @option: tunefs option [in|out]
 */
static inline
int ssdfs_tunefs_check_user_data_migration_threshold(u32 pebs_per_seg,
					struct ssdfs_tunefs_option *option)
{
	int err;

	if (option->state == SSDFS_IGNORE_OPTION)
		return 0;

	err = ssdfs_tunefs_reject_unrecognized_option(option);
	if (err)
		return err;

	if (option->value <= 0 || (u32)option->value > pebs_per_seg ||
	    option->value >= U16_MAX) {
		option->state = SSDFS_USE_RECOMMENDED_VALUE;
		option->recommended_value = min_t(u32, pebs_per_seg,
						  U16_MAX - 1);
		return -EINVAL;
	}

	return 0;
}

/*
 * ssdfs_tunefs_check_volume_label() - check volume label option
 * @option: volume label option [in|out]
 */
static inline
int ssdfs_tunefs_check_volume_label(struct ssdfs_tunefs_volume_label_option *option)
{
	switch (option->state) {
	case SSDFS_IGNORE_OPTION:
		return 0;

	case SSDFS_ENABLE_OPTION:
		/* continue logic */
		break;

	default:
		option->state = SSDFS_DONT_SUPPORT_OPTION;
		return -EINVAL;
	}

	if (strnlen(option->volume_label, SSDFS_VOLUME_LABEL_MAX) >=
						SSDFS_VOLUME_LABEL_MAX) {
		/* label has to be NULL terminated */
		option->state = SSDFS_DONT_SUPPORT_OPTION;
		return -EINVAL;
	}

	return 0;
}

/*
 * ssdfs_tunefs_btree_node_pages() - define the biggest btree node in pages
 * @fsi: pointer on shared file system object
 */
static
u32 ssdfs_tunefs_btree_node_pages(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_btree_descriptor *desc[] = {
		&fsi->vh->dentries_btree.desc,
		&fsi->vh->extents_btree.desc,
		&fsi->vh->xattr_btree.desc,
		&fsi->vh->invextree.desc,
		&fsi->vs->inodes_btree.desc,
		&fsi->vs->shared_extents_btree.desc,
		&fsi->vs->shared_dict_btree.desc,
		&fsi->vs->snapshots_btree.desc,
	};
	u32 max_node_size = fsi->pagesize;
	int i;

	for (i = 0; i < ARRAY_SIZE(desc); i++) {
		u8 log_node_size = desc[i]->log_node_size;

		if (log_node_size == 0 || log_node_size >= 32)
			continue;

		max_node_size = max_t(u32, max_node_size,
					(u32)1 << log_node_size);
	}

	return DIV_ROUND_UP(max_node_size, fsi->pagesize);
}

/*
 * ssdfs_tunefs_check_requested_volume_config() - check requested volume config
 * @fsi: pointer on shared file system object
 * @options: tunefs options [in|out]
 *
 * This function checks the requested configuration. Every option
 * that cannot be accepted receives the state that explains
 * the reason of rejection (and recommended value, if possible).
 * The accepted options keep the requested state.
 *
 * RETURN:
 * [success] - requested configuration is valid.
 * [failure] - error code:
 *
 * %-EINVAL     - requested configuration is invalid.
 */
int ssdfs_tunefs_check_requested_volume_config(struct ssdfs_fs_info *fsi,
					struct ssdfs_tunefs_options *options)
{
	struct ssdfs_tunefs_volume_label_option *label;
	struct ssdfs_tunefs_blkbmap_options *blkbmap;
	struct ssdfs_tunefs_blk2off_table_options *blk2off_tbl;
	struct ssdfs_tunefs_segbmap_options *segbmap;
	struct ssdfs_tunefs_maptbl_options *maptbl;
	struct ssdfs_tunefs_btree_options *btree;
	struct ssdfs_tunefs_user_data_options *user_data;
	u32 pages_per_peb;
	u32 pebs_per_seg;
	u32 node_log_pages_min;
	bool is_config_valid = true;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !options);

	SSDFS_DBG("fsi %p, options %p\n", fsi, options);
#endif /* CONFIG_SSDFS_DEBUG */

	pages_per_peb = options->old_config.pages_per_peb;
	pebs_per_seg = options->old_config.pebs_per_seg;

	/* volume label */
	label = &options->new_config.label;
	if (ssdfs_tunefs_check_volume_label(label))
		is_config_valid = false;

	/* block bitmap */
	blkbmap = &options->new_config.blkbmap;
	if (ssdfs_tunefs_check_backup_copy_value(&blkbmap->has_backup_copy))
		is_config_valid = false;
	if (ssdfs_tunefs_check_requested_compression(&blkbmap->compression))
		is_config_valid = false;

	/* offsets translation table */
	blk2off_tbl = &options->new_config.blk2off_tbl;
	if (ssdfs_tunefs_check_backup_copy_value(&blk2off_tbl->has_backup_copy))
		is_config_valid = false;
	if (ssdfs_tunefs_check_requested_compression(&blk2off_tbl->compression))
		is_config_valid = false;

	/* segment bitmap */
	segbmap = &options->new_config.segbmap;
	/* backup copy requires reserved segments (mkfs only) */
	if (ssdfs_tunefs_make_option_unsupported(&segbmap->has_backup_copy))
		is_config_valid = false;
	/*
	 * Segment bitmap's log has to keep all fragments of PEB.
	 * It is safe to increase the log size only.
	 */
	if (ssdfs_tunefs_check_log_pages_value(pages_per_peb,
					options->old_config.segbmap_log_pages,
					&segbmap->log_pages))
		is_config_valid = false;
	/* segment bitmap has no dedicated migration threshold on volume */
	if (ssdfs_tunefs_make_option_unsupported(&segbmap->migration_threshold))
		is_config_valid = false;
	if (ssdfs_tunefs_check_requested_compression(&segbmap->compression))
		is_config_valid = false;

	/* PEB mapping table */
	maptbl = &options->new_config.maptbl;
	/* backup copy requires reserved segments (mkfs only) */
	if (ssdfs_tunefs_make_option_unsupported(&maptbl->has_backup_copy))
		is_config_valid = false;
	/*
	 * Mapping table's log has to keep all fragments of PEB.
	 * It is safe to increase the log size only.
	 */
	if (ssdfs_tunefs_check_log_pages_value(pages_per_peb,
					options->old_config.maptbl_log_pages,
					&maptbl->log_pages))
		is_config_valid = false;
	/* mapping table has no dedicated migration threshold on volume */
	if (ssdfs_tunefs_make_option_unsupported(&maptbl->migration_threshold))
		is_config_valid = false;
	/* reserved PEBs are part of mapping table's layout (mkfs only) */
	if (ssdfs_tunefs_make_option_unsupported(&maptbl->reserved_pebs_per_fragment))
		is_config_valid = false;
	if (ssdfs_tunefs_check_requested_compression(&maptbl->compression))
		is_config_valid = false;

	/* btrees */
	btree = &options->new_config.btree;
	/*
	 * Every btree has its own fixed minimal index area size
	 * that is checked during volume's mount. It cannot be changed.
	 */
	if (ssdfs_tunefs_make_option_unsupported(&btree->min_index_area_size))
		is_config_valid = false;

	/* log has to keep header, footer, and at least one btree node */
	node_log_pages_min = ssdfs_tunefs_btree_node_pages(fsi) +
				SSDFS_EMPTY_LOG_PAGES_MIN;

	if (ssdfs_tunefs_check_log_pages_value(pages_per_peb,
						node_log_pages_min,
						&btree->lnode_log_pages))
		is_config_valid = false;
	if (ssdfs_tunefs_check_log_pages_value(pages_per_peb,
						node_log_pages_min,
						&btree->hnode_log_pages))
		is_config_valid = false;
	if (ssdfs_tunefs_check_log_pages_value(pages_per_peb,
						node_log_pages_min,
						&btree->inode_log_pages))
		is_config_valid = false;

	/* user data */
	user_data = &options->new_config.user_data_seg;
	if (ssdfs_tunefs_check_log_pages_value(pages_per_peb,
						SSDFS_FULL_LOG_PAGES_MIN,
						&user_data->log_pages))
		is_config_valid = false;
	if (ssdfs_tunefs_check_user_data_migration_threshold(pebs_per_seg,
					&user_data->migration_threshold))
		is_config_valid = false;
	if (ssdfs_tunefs_check_requested_compression(&user_data->compression))
		is_config_valid = false;

	if (!is_config_valid) {
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("requested volume config is invalid\n");
#endif /* CONFIG_SSDFS_DEBUG */
		return -EINVAL;
	}

	return 0;
}

/*
 * ssdfs_tunefs_get_new_config_request() - get tunefs request
 * @fsi: pointer on shared file system object
 * @new_config: new config request
 */
void ssdfs_tunefs_get_new_config_request(struct ssdfs_fs_info *fsi,
				struct ssdfs_tunefs_config_request *new_config)
{
#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !new_config);

	SSDFS_DBG("fsi %p, new_config %p\n", fsi, new_config);
#endif /* CONFIG_SSDFS_DEBUG */

	mutex_lock(&fsi->tunefs_request.lock);
	if (fsi->tunefs_request.state == SSDFS_ENABLE_OPTION) {
		ssdfs_memcpy(new_config,
			     0, sizeof(struct ssdfs_tunefs_config_request),
			     &fsi->tunefs_request.new_config,
			     0, sizeof(struct ssdfs_tunefs_config_request),
			     sizeof(struct ssdfs_tunefs_config_request));
	} else {
		memset(new_config, 0,
			sizeof(struct ssdfs_tunefs_config_request));
	}
	mutex_unlock(&fsi->tunefs_request.lock);
}

/*
 * ssdfs_tunefs_merge_option() - merge requested option into saved request
 * @dst: saved option [out]
 * @src: requested option
 *
 * RETURN: true, if option has been requested.
 */
static inline
bool ssdfs_tunefs_merge_option(struct ssdfs_tunefs_option *dst,
				struct ssdfs_tunefs_option *src)
{
	if (src->state == SSDFS_IGNORE_OPTION)
		return false;

	*dst = *src;
	return true;
}

/*
 * ssdfs_tunefs_save_new_config_request() - save tunefs request
 * @fsi: pointer on shared file system object
 * @options: tunefs options
 *
 * This function merges the requested options with the saved
 * (but not applied yet) request. The latest request of an option
 * overrides the previous request of the same option.
 */
void ssdfs_tunefs_save_new_config_request(struct ssdfs_fs_info *fsi,
					struct ssdfs_tunefs_options *options)
{
	struct ssdfs_tunefs_config_request *src;
	struct ssdfs_tunefs_config_request *dst;
	bool requested = false;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi || !options);

	SSDFS_DBG("fsi %p, options %p\n", fsi, options);
#endif /* CONFIG_SSDFS_DEBUG */

	src = &options->new_config;

	mutex_lock(&fsi->tunefs_request.lock);

	dst = &fsi->tunefs_request.new_config;

	if (fsi->tunefs_request.state != SSDFS_ENABLE_OPTION)
		memset(dst, 0, sizeof(struct ssdfs_tunefs_config_request));

	if (src->label.state == SSDFS_ENABLE_OPTION) {
		ssdfs_memcpy(&dst->label,
			     0, sizeof(struct ssdfs_tunefs_volume_label_option),
			     &src->label,
			     0, sizeof(struct ssdfs_tunefs_volume_label_option),
			     sizeof(struct ssdfs_tunefs_volume_label_option));
		requested = true;
	}

	requested |= ssdfs_tunefs_merge_option(&dst->blkbmap.has_backup_copy,
					&src->blkbmap.has_backup_copy);
	requested |= ssdfs_tunefs_merge_option(&dst->blkbmap.compression,
					&src->blkbmap.compression);

	requested |= ssdfs_tunefs_merge_option(&dst->blk2off_tbl.has_backup_copy,
					&src->blk2off_tbl.has_backup_copy);
	requested |= ssdfs_tunefs_merge_option(&dst->blk2off_tbl.compression,
					&src->blk2off_tbl.compression);

	requested |= ssdfs_tunefs_merge_option(&dst->segbmap.log_pages,
					&src->segbmap.log_pages);
	requested |= ssdfs_tunefs_merge_option(&dst->segbmap.compression,
					&src->segbmap.compression);

	requested |= ssdfs_tunefs_merge_option(&dst->maptbl.log_pages,
					&src->maptbl.log_pages);
	requested |= ssdfs_tunefs_merge_option(&dst->maptbl.compression,
					&src->maptbl.compression);

	requested |= ssdfs_tunefs_merge_option(&dst->btree.lnode_log_pages,
					&src->btree.lnode_log_pages);
	requested |= ssdfs_tunefs_merge_option(&dst->btree.hnode_log_pages,
					&src->btree.hnode_log_pages);
	requested |= ssdfs_tunefs_merge_option(&dst->btree.inode_log_pages,
					&src->btree.inode_log_pages);

	requested |= ssdfs_tunefs_merge_option(&dst->user_data_seg.log_pages,
					&src->user_data_seg.log_pages);
	requested |=
		ssdfs_tunefs_merge_option(&dst->user_data_seg.migration_threshold,
					&src->user_data_seg.migration_threshold);
	requested |= ssdfs_tunefs_merge_option(&dst->user_data_seg.compression,
					&src->user_data_seg.compression);

	if (requested)
		fsi->tunefs_request.state = SSDFS_ENABLE_OPTION;

	mutex_unlock(&fsi->tunefs_request.lock);
}

/*
 * IS_OPTION_REQUESTED() - check that option has been requested
 * @option: configuration option
 */
static inline
bool IS_OPTION_REQUESTED(struct ssdfs_tunefs_option *option)
{
	return IS_OPTION_ENABLE_REQUESTED(option) ||
		IS_OPTION_DISABLE_REQUESTED(option);
}

/*
 * ssdfs_tunefs_apply_backup_copy() - apply backup copy option on flags
 * @option: configuration option
 * @flags: flags [in|out]
 * @copy_flag: flag of backup copy
 */
static inline
void ssdfs_tunefs_apply_backup_copy(struct ssdfs_tunefs_option *option,
				    u16 *flags, u16 copy_flag)
{
	if (!IS_OPTION_REQUESTED(option))
		return;

	if (option->value == SSDFS_ENABLE_OPTION)
		*flags |= copy_flag;
	else if (option->value == SSDFS_DISABLE_OPTION)
		*flags &= ~copy_flag;

	option->state = SSDFS_OPTION_HAS_BEEN_APPLIED;
}

/*
 * ssdfs_tunefs_apply_compression() - apply compression option
 * @option: configuration option
 * @flags: flags [in|out]
 * @compression: compression type [in|out]
 * @compr_flag: flag that enables compression
 *
 * The SSDFS_COMPR_* values are identical to on-disk compression types
 * of block bitmap, offsets translation table, and user data.
 */
static inline
void ssdfs_tunefs_apply_compression(struct ssdfs_tunefs_option *option,
				    u16 *flags, u8 *compression,
				    u16 compr_flag)
{
	if (!IS_OPTION_ENABLE_REQUESTED(option))
		return;

	switch (option->value) {
	case SSDFS_COMPR_NONE:
		*flags &= ~compr_flag;
		*compression = SSDFS_COMPR_NONE;
		break;

	case SSDFS_COMPR_ZLIB:
	case SSDFS_COMPR_LZO:
	case SSDFS_COMPR_LZ4:
	case SSDFS_COMPR_ZSTD:
		*flags |= compr_flag;
		*compression = (u8)option->value;
		break;

	default:
		SSDFS_WARN("unexpected compression type %d\n",
			   option->value);
		return;
	}

	option->state = SSDFS_OPTION_HAS_BEEN_APPLIED;
}

/*
 * ssdfs_tunefs_segbmap_compr_flag() - convert compression type into flag
 * @type: compression type
 */
static inline
u16 ssdfs_tunefs_segbmap_compr_flag(int type)
{
	switch (type) {
	case SSDFS_COMPR_ZLIB:
		return SSDFS_SEGBMAP_MAKE_ZLIB_COMPR;
	case SSDFS_COMPR_LZO:
		return SSDFS_SEGBMAP_MAKE_LZO_COMPR;
	case SSDFS_COMPR_LZ4:
		return SSDFS_SEGBMAP_MAKE_LZ4_COMPR;
	case SSDFS_COMPR_ZSTD:
		return SSDFS_SEGBMAP_MAKE_ZSTD_COMPR;
	default:
		/* do nothing */
		break;
	}

	return 0;
}

/*
 * ssdfs_tunefs_maptbl_compr_flag() - convert compression type into flag
 * @type: compression type
 */
static inline
u16 ssdfs_tunefs_maptbl_compr_flag(int type)
{
	switch (type) {
	case SSDFS_COMPR_ZLIB:
		return SSDFS_MAPTBL_MAKE_ZLIB_COMPR;
	case SSDFS_COMPR_LZO:
		return SSDFS_MAPTBL_MAKE_LZO_COMPR;
	case SSDFS_COMPR_LZ4:
		return SSDFS_MAPTBL_MAKE_LZ4_COMPR;
	case SSDFS_COMPR_ZSTD:
		return SSDFS_MAPTBL_MAKE_ZSTD_COMPR;
	default:
		/* do nothing */
		break;
	}

	return 0;
}

#define SSDFS_TUNEFS_SEGBMAP_COMPR_MASK \
	(SSDFS_SEGBMAP_MAKE_ZLIB_COMPR | SSDFS_SEGBMAP_MAKE_LZO_COMPR | \
	 SSDFS_SEGBMAP_MAKE_LZ4_COMPR | SSDFS_SEGBMAP_MAKE_ZSTD_COMPR)

#define SSDFS_TUNEFS_MAPTBL_COMPR_MASK \
	(SSDFS_MAPTBL_MAKE_ZLIB_COMPR | SSDFS_MAPTBL_MAKE_LZO_COMPR | \
	 SSDFS_MAPTBL_MAKE_LZ4_COMPR | SSDFS_MAPTBL_MAKE_ZSTD_COMPR)

/*
 * ssdfs_tunefs_apply_log_pages() - apply log pages option
 * @option: configuration option
 * @fsi_log_pages: in-core value of log pages [out]
 * @vh_log_pages: volume header's value of log pages [out]
 */
static inline
void ssdfs_tunefs_apply_log_pages(struct ssdfs_tunefs_option *option,
				  u16 *fsi_log_pages,
				  __le16 *vh_log_pages)
{
	if (!IS_OPTION_ENABLE_REQUESTED(option))
		return;

	if (option->value <= 0 || option->value >= U16_MAX) {
		SSDFS_WARN("unexpected log pages %d\n", option->value);
		return;
	}

	*fsi_log_pages = (u16)option->value;
	*vh_log_pages = cpu_to_le16((u16)option->value);

	option->state = SSDFS_OPTION_HAS_BEEN_APPLIED;
}

/*
 * ssdfs_tunefs_apply_new_config_request() - apply saved tunefs request
 * @fsi: pointer on shared file system object
 *
 * This function applies the saved tunefs request on the volume
 * header, volume state, and in-core configuration. It is called
 * before the last superblock commit of unmount operation or
 * during remount from RO into RW state. In both cases, metadata
 * is not under flush. Compression, backup copy, migration threshold,
 * and volume label are used by the driver right away. Log size of
 * user data and b-tree segments is used by segment objects created
 * after this call. Log size of segment bitmap and mapping table
 * is used after the next mount. The caller has to hold
 * fsi->tunefs_request.lock and fsi->volume_sem.
 */
void ssdfs_tunefs_apply_new_config_request(struct ssdfs_fs_info *fsi)
{
	struct ssdfs_tunefs_config_request *config;
	struct ssdfs_volume_header *vh;
	struct ssdfs_volume_state *vs;
	u16 flags;
	u8 compression;
	u16 compr_flag;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!fsi);
	BUG_ON(!mutex_is_locked(&fsi->tunefs_request.lock));
	BUG_ON(!rwsem_is_locked(&fsi->volume_sem));

	SSDFS_DBG("fsi %p\n", fsi);
#endif /* CONFIG_SSDFS_DEBUG */

	if (!IS_TUNEFS_REQUESTED(&fsi->tunefs_request))
		return;

	config = &fsi->tunefs_request.new_config;
	vh = fsi->vh;
	vs = fsi->vs;

	/* volume label */
	if (IS_VOLUME_LABEL_NEED2CHANGE(&config->label)) {
		config->label.volume_label[SSDFS_VOLUME_LABEL_MAX - 1] = '\0';

		spin_lock(&fsi->volume_state_lock);
		memset(fsi->fs_label, 0, SSDFS_VOLUME_LABEL_MAX);
		strscpy(fsi->fs_label, config->label.volume_label,
			SSDFS_VOLUME_LABEL_MAX);
		ssdfs_memcpy(vs->label, 0, SSDFS_VOLUME_LABEL_MAX,
			     fsi->fs_label, 0, SSDFS_VOLUME_LABEL_MAX,
			     SSDFS_VOLUME_LABEL_MAX);
		spin_unlock(&fsi->volume_state_lock);

		config->label.state = SSDFS_OPTION_HAS_BEEN_APPLIED;

		SSDFS_INFO("tunefs: volume label has been changed: %s\n",
			   fsi->fs_label);
	}

	/* block bitmap */
	flags = le16_to_cpu(vs->blkbmap.flags);
	compression = vs->blkbmap.compression;
	ssdfs_tunefs_apply_backup_copy(&config->blkbmap.has_backup_copy,
					&flags, SSDFS_BLK_BMAP_CREATE_COPY);
	ssdfs_tunefs_apply_compression(&config->blkbmap.compression,
					&flags, &compression,
					SSDFS_BLK_BMAP_MAKE_COMPRESSION);
	vs->blkbmap.flags = cpu_to_le16(flags);
	vs->blkbmap.compression = compression;
	fsi->metadata_options.blk_bmap.flags = flags;
	fsi->metadata_options.blk_bmap.compression = compression;

	/* offsets translation table */
	flags = le16_to_cpu(vs->blk2off_tbl.flags);
	compression = vs->blk2off_tbl.compression;
	ssdfs_tunefs_apply_backup_copy(&config->blk2off_tbl.has_backup_copy,
					&flags, SSDFS_BLK2OFF_TBL_CREATE_COPY);
	ssdfs_tunefs_apply_compression(&config->blk2off_tbl.compression,
					&flags, &compression,
					SSDFS_BLK2OFF_TBL_MAKE_COMPRESSION);
	vs->blk2off_tbl.flags = cpu_to_le16(flags);
	vs->blk2off_tbl.compression = compression;
	fsi->metadata_options.blk2off_tbl.flags = flags;
	fsi->metadata_options.blk2off_tbl.compression = compression;

	/* user data */
	flags = le16_to_cpu(vs->user_data.flags);
	compression = vs->user_data.compression;
	ssdfs_tunefs_apply_compression(&config->user_data_seg.compression,
					&flags, &compression,
					SSDFS_USER_DATA_MAKE_COMPRESSION);
	vs->user_data.flags = cpu_to_le16(flags);
	vs->user_data.compression = compression;
	fsi->metadata_options.user_data.flags = flags;
	fsi->metadata_options.user_data.compression = compression;

	if (IS_OPTION_ENABLE_REQUESTED(&config->user_data_seg.migration_threshold)) {
		u16 threshold =
			(u16)config->user_data_seg.migration_threshold.value;

		vs->user_data.migration_threshold = cpu_to_le16(threshold);
		fsi->metadata_options.user_data.migration_threshold = threshold;
		config->user_data_seg.migration_threshold.state =
						SSDFS_OPTION_HAS_BEEN_APPLIED;
	}

	ssdfs_tunefs_apply_log_pages(&config->user_data_seg.log_pages,
				     &fsi->user_data_log_pages,
				     &vh->user_data_log_pages);

	/* segment bitmap */
	if (IS_OPTION_ENABLE_REQUESTED(&config->segbmap.compression)) {
		compr_flag =
		    ssdfs_tunefs_segbmap_compr_flag(config->segbmap.compression.value);
		flags = le16_to_cpu(vh->segbmap.flags);
		flags &= ~SSDFS_TUNEFS_SEGBMAP_COMPR_MASK;
		flags |= compr_flag;
		vh->segbmap.flags = cpu_to_le16(flags);
		fsi->metadata_options.segbmap.flags = flags;
		fsi->metadata_options.segbmap.compression =
				ssdfs_segbmap_compression_type(flags);

		/*
		 * Segment bitmap's flush saves the flags of the in-core
		 * object into the volume header. Update the object too,
		 * otherwise the next flush reverts the request.
		 * The caller guarantees that the segment bitmap is not
		 * under flush right now (unmount or RO->RW remount).
		 */
		if (fsi->segbmap) {
			u16 seg_flags = READ_ONCE(fsi->segbmap->flags);

			seg_flags &= ~SSDFS_TUNEFS_SEGBMAP_COMPR_MASK;
			seg_flags |= compr_flag;
			WRITE_ONCE(fsi->segbmap->flags, seg_flags);
		}

		config->segbmap.compression.state =
				SSDFS_OPTION_HAS_BEEN_APPLIED;
	}

	ssdfs_tunefs_apply_log_pages(&config->segbmap.log_pages,
				     &fsi->segbmap_log_pages,
				     &vh->segbmap_log_pages);

	/* PEB mapping table */
	if (IS_OPTION_ENABLE_REQUESTED(&config->maptbl.compression)) {
		compr_flag =
		    ssdfs_tunefs_maptbl_compr_flag(config->maptbl.compression.value);
		flags = le16_to_cpu(vh->maptbl.flags);
		flags &= ~SSDFS_TUNEFS_MAPTBL_COMPR_MASK;
		flags |= compr_flag;
		vh->maptbl.flags = cpu_to_le16(flags);
		fsi->metadata_options.maptbl.flags = flags;
		fsi->metadata_options.maptbl.compression =
				ssdfs_maptbl_compression_type(flags);

		/*
		 * Mapping table's flush saves the flags of the in-core
		 * object into the volume header. Update the object too.
		 */
		if (fsi->maptbl) {
			atomic_andnot(SSDFS_TUNEFS_MAPTBL_COMPR_MASK,
				      &fsi->maptbl->flags);
			atomic_or(compr_flag, &fsi->maptbl->flags);
		}

		config->maptbl.compression.state =
				SSDFS_OPTION_HAS_BEEN_APPLIED;
	}

	ssdfs_tunefs_apply_log_pages(&config->maptbl.log_pages,
				     &fsi->maptbl_log_pages,
				     &vh->maptbl_log_pages);

	/* btree nodes */
	ssdfs_tunefs_apply_log_pages(&config->btree.lnode_log_pages,
				     &fsi->lnodes_seg_log_pages,
				     &vh->lnodes_seg_log_pages);
	ssdfs_tunefs_apply_log_pages(&config->btree.hnode_log_pages,
				     &fsi->hnodes_seg_log_pages,
				     &vh->hnodes_seg_log_pages);
	ssdfs_tunefs_apply_log_pages(&config->btree.inode_log_pages,
				     &fsi->inodes_seg_log_pages,
				     &vh->inodes_seg_log_pages);

	/*
	 * Segment objects are created with the log size of
	 * the segments tree. Segments created from now on will
	 * use the new log size. Segment objects that exist
	 * already keep the old log size until the next mount.
	 */
	WRITE_ONCE(fsi->segs_tree.user_data_log_pages,
		   fsi->user_data_log_pages);
	WRITE_ONCE(fsi->segs_tree.lnodes_seg_log_pages,
		   fsi->lnodes_seg_log_pages);
	WRITE_ONCE(fsi->segs_tree.hnodes_seg_log_pages,
		   fsi->hnodes_seg_log_pages);
	WRITE_ONCE(fsi->segs_tree.inodes_seg_log_pages,
		   fsi->inodes_seg_log_pages);

	/* the request has been applied */
	fsi->tunefs_request.state = SSDFS_IGNORE_OPTION;

	SSDFS_INFO("tunefs: new volume configuration has been applied\n");
}
