/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/ioctl.h - IOCTL related declaration.
 *
 * Copyright (c) 2019-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#ifndef _SSDFS_IOCTL_H
#define _SSDFS_IOCTL_H

#include <linux/stddef.h>
#include <linux/build_bug.h>

/*
 * SSDFS IOCTL interface (commands and structures) is declared
 * by the shared header that is used by ssdfs-tools too.
 */
#include <linux/ssdfs_ioctl.h>

/*
 * The IOCTL structures are shared with ssdfs-tools and must have
 * the same layout for 32-bit and 64-bit user-space. Every structure
 * keeps the padding as explicit __reserved fields. Check that the
 * compiler has added no padding of its own: the size of a structure
 * has to be equal to the sum of the sizes of its members. Nested
 * structures are checked by their own assertions.
 */
#define SSDFS_FSZ(type, member) \
	sizeof_field(struct type, member)

#define SSDFS_ASSERT_NO_PADDING(type, members_size) \
	static_assert(sizeof(struct type) == (members_size), \
		      "struct " #type " has implicit padding")

/* Testing (SSDFS_IOC_DO_TESTING) */
SSDFS_ASSERT_NO_PADDING(ssdfs_dentries_tree_testing,
	SSDFS_FSZ(ssdfs_dentries_tree_testing, files_number_threshold));
SSDFS_ASSERT_NO_PADDING(ssdfs_extents_tree_testing,
	SSDFS_FSZ(ssdfs_extents_tree_testing, file_size_threshold) +
	SSDFS_FSZ(ssdfs_extents_tree_testing, extent_len_threshold) +
	SSDFS_FSZ(ssdfs_extents_tree_testing, __reserved1) +
	SSDFS_FSZ(ssdfs_extents_tree_testing, __reserved2));
SSDFS_ASSERT_NO_PADDING(ssdfs_block_bitmap_testing,
	SSDFS_FSZ(ssdfs_block_bitmap_testing, capacity) +
	SSDFS_FSZ(ssdfs_block_bitmap_testing, pre_alloc_blks_per_iteration) +
	SSDFS_FSZ(ssdfs_block_bitmap_testing, alloc_blks_per_iteration) +
	SSDFS_FSZ(ssdfs_block_bitmap_testing, invalidate_blks_per_iteration) +
	SSDFS_FSZ(ssdfs_block_bitmap_testing,
		  reserved_metadata_blks_per_iteration));
SSDFS_ASSERT_NO_PADDING(ssdfs_blk2off_testing,
	SSDFS_FSZ(ssdfs_blk2off_testing, capacity));
SSDFS_ASSERT_NO_PADDING(ssdfs_peb_mapping_table_testing,
	SSDFS_FSZ(ssdfs_peb_mapping_table_testing, iterations_number) +
	SSDFS_FSZ(ssdfs_peb_mapping_table_testing,
		  peb_mappings_per_iteration) +
	SSDFS_FSZ(ssdfs_peb_mapping_table_testing,
		  add_migrations_per_iteration) +
	SSDFS_FSZ(ssdfs_peb_mapping_table_testing,
		  exclude_migrations_per_iteration));
SSDFS_ASSERT_NO_PADDING(ssdfs_memory_primitives_testing,
	SSDFS_FSZ(ssdfs_memory_primitives_testing, iterations_number) +
	SSDFS_FSZ(ssdfs_memory_primitives_testing, __reserved) +
	SSDFS_FSZ(ssdfs_memory_primitives_testing, capacity) +
	SSDFS_FSZ(ssdfs_memory_primitives_testing, count) +
	SSDFS_FSZ(ssdfs_memory_primitives_testing, item_size) +
	SSDFS_FSZ(ssdfs_memory_primitives_testing, test_types));
SSDFS_ASSERT_NO_PADDING(ssdfs_segment_bitmap_testing,
	SSDFS_FSZ(ssdfs_segment_bitmap_testing, iterations_number) +
	SSDFS_FSZ(ssdfs_segment_bitmap_testing, using_segs_per_iteration) +
	SSDFS_FSZ(ssdfs_segment_bitmap_testing, used_segs_per_iteration) +
	SSDFS_FSZ(ssdfs_segment_bitmap_testing,
		  pre_dirty_segs_per_iteration) +
	SSDFS_FSZ(ssdfs_segment_bitmap_testing, dirty_segs_per_iteration) +
	SSDFS_FSZ(ssdfs_segment_bitmap_testing,
		  cleaned_segs_per_iteration));
SSDFS_ASSERT_NO_PADDING(ssdfs_shared_dictionary_testing,
	SSDFS_FSZ(ssdfs_shared_dictionary_testing, names_number) +
	SSDFS_FSZ(ssdfs_shared_dictionary_testing, name_len) +
	SSDFS_FSZ(ssdfs_shared_dictionary_testing, step_factor));
SSDFS_ASSERT_NO_PADDING(ssdfs_xattr_tree_testing,
	SSDFS_FSZ(ssdfs_xattr_tree_testing, xattrs_number) +
	SSDFS_FSZ(ssdfs_xattr_tree_testing, name_len) +
	SSDFS_FSZ(ssdfs_xattr_tree_testing, step_factor) +
	SSDFS_FSZ(ssdfs_xattr_tree_testing, blob_len) +
	SSDFS_FSZ(ssdfs_xattr_tree_testing, blob_pattern));
SSDFS_ASSERT_NO_PADDING(ssdfs_shextree_testing,
	SSDFS_FSZ(ssdfs_shextree_testing, extents_number_threshold) +
	SSDFS_FSZ(ssdfs_shextree_testing, extent_len) +
	SSDFS_FSZ(ssdfs_shextree_testing, ref_count_threshold));
SSDFS_ASSERT_NO_PADDING(ssdfs_snapshots_tree_testing,
	SSDFS_FSZ(ssdfs_snapshots_tree_testing,
		  snapshots_number_threshold));
SSDFS_ASSERT_NO_PADDING(ssdfs_testing_environment,
	SSDFS_FSZ(ssdfs_testing_environment, subsystems) +
	SSDFS_FSZ(ssdfs_testing_environment, page_size) +
	SSDFS_FSZ(ssdfs_testing_environment, __reserved1) +
	SSDFS_FSZ(ssdfs_testing_environment, dentries_tree) +
	SSDFS_FSZ(ssdfs_testing_environment, extents_tree) +
	SSDFS_FSZ(ssdfs_testing_environment, block_bitmap) +
	SSDFS_FSZ(ssdfs_testing_environment, blk2off_table) +
	SSDFS_FSZ(ssdfs_testing_environment, mapping_table) +
	SSDFS_FSZ(ssdfs_testing_environment, memory_primitives) +
	SSDFS_FSZ(ssdfs_testing_environment, segment_bitmap) +
	SSDFS_FSZ(ssdfs_testing_environment, shared_dictionary) +
	SSDFS_FSZ(ssdfs_testing_environment, __reserved2) +
	SSDFS_FSZ(ssdfs_testing_environment, xattr_tree) +
	SSDFS_FSZ(ssdfs_testing_environment, shextree) +
	SSDFS_FSZ(ssdfs_testing_environment, snapshots_tree));

/* Snapshot IOCTLs */
SSDFS_ASSERT_NO_PADDING(ssdfs_time_range,
	SSDFS_FSZ(ssdfs_time_range, minute) +
	SSDFS_FSZ(ssdfs_time_range, hour) +
	SSDFS_FSZ(ssdfs_time_range, day) +
	SSDFS_FSZ(ssdfs_time_range, month) +
	SSDFS_FSZ(ssdfs_time_range, year));
SSDFS_ASSERT_NO_PADDING(ssdfs_snapshot_info,
	SSDFS_FSZ(ssdfs_snapshot_info, name) +
	SSDFS_FSZ(ssdfs_snapshot_info, uuid) +
	SSDFS_FSZ(ssdfs_snapshot_info, mode) +
	SSDFS_FSZ(ssdfs_snapshot_info, type) +
	SSDFS_FSZ(ssdfs_snapshot_info, expiration) +
	SSDFS_FSZ(ssdfs_snapshot_info, frequency) +
	SSDFS_FSZ(ssdfs_snapshot_info, snapshots_threshold) +
	SSDFS_FSZ(ssdfs_snapshot_info, time_range) +
	SSDFS_FSZ(ssdfs_snapshot_info, buf) +
	SSDFS_FSZ(ssdfs_snapshot_info, buf_size));
SSDFS_ASSERT_NO_PADDING(ssdfs_snapshot_details,
	SSDFS_FSZ(ssdfs_snapshot_details, create_time) +
	SSDFS_FSZ(ssdfs_snapshot_details, cno) +
	SSDFS_FSZ(ssdfs_snapshot_details, mode) +
	SSDFS_FSZ(ssdfs_snapshot_details, expiration) +
	SSDFS_FSZ(ssdfs_snapshot_details, ino) +
	SSDFS_FSZ(ssdfs_snapshot_details, uuid));
SSDFS_ASSERT_NO_PADDING(ssdfs_snapshot_rule_details,
	SSDFS_FSZ(ssdfs_snapshot_rule_details, mode) +
	SSDFS_FSZ(ssdfs_snapshot_rule_details, type) +
	SSDFS_FSZ(ssdfs_snapshot_rule_details, expiration) +
	SSDFS_FSZ(ssdfs_snapshot_rule_details, frequency) +
	SSDFS_FSZ(ssdfs_snapshot_rule_details, snapshots_threshold) +
	SSDFS_FSZ(ssdfs_snapshot_rule_details, snapshots_number) +
	SSDFS_FSZ(ssdfs_snapshot_rule_details, last_snapshot_cno) +
	SSDFS_FSZ(ssdfs_snapshot_rule_details, ino) +
	SSDFS_FSZ(ssdfs_snapshot_rule_details, uuid));

/* Tunefs IOCTLs */
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_option,
	SSDFS_FSZ(ssdfs_tunefs_option, state) +
	SSDFS_FSZ(ssdfs_tunefs_option, value) +
	SSDFS_FSZ(ssdfs_tunefs_option, recommended_value));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_volume_label_option,
	SSDFS_FSZ(ssdfs_tunefs_volume_label_option, state) +
	SSDFS_FSZ(ssdfs_tunefs_volume_label_option, volume_label));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_blkbmap_options,
	SSDFS_FSZ(ssdfs_tunefs_blkbmap_options, has_backup_copy) +
	SSDFS_FSZ(ssdfs_tunefs_blkbmap_options, compression));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_blk2off_table_options,
	SSDFS_FSZ(ssdfs_tunefs_blk2off_table_options, has_backup_copy) +
	SSDFS_FSZ(ssdfs_tunefs_blk2off_table_options, compression));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_segbmap_options,
	SSDFS_FSZ(ssdfs_tunefs_segbmap_options, has_backup_copy) +
	SSDFS_FSZ(ssdfs_tunefs_segbmap_options, log_pages) +
	SSDFS_FSZ(ssdfs_tunefs_segbmap_options, migration_threshold) +
	SSDFS_FSZ(ssdfs_tunefs_segbmap_options, compression));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_maptbl_options,
	SSDFS_FSZ(ssdfs_tunefs_maptbl_options, has_backup_copy) +
	SSDFS_FSZ(ssdfs_tunefs_maptbl_options, log_pages) +
	SSDFS_FSZ(ssdfs_tunefs_maptbl_options, migration_threshold) +
	SSDFS_FSZ(ssdfs_tunefs_maptbl_options, reserved_pebs_per_fragment) +
	SSDFS_FSZ(ssdfs_tunefs_maptbl_options, compression));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_btree_options,
	SSDFS_FSZ(ssdfs_tunefs_btree_options, min_index_area_size) +
	SSDFS_FSZ(ssdfs_tunefs_btree_options, lnode_log_pages) +
	SSDFS_FSZ(ssdfs_tunefs_btree_options, hnode_log_pages) +
	SSDFS_FSZ(ssdfs_tunefs_btree_options, inode_log_pages));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_user_data_options,
	SSDFS_FSZ(ssdfs_tunefs_user_data_options, log_pages) +
	SSDFS_FSZ(ssdfs_tunefs_user_data_options, migration_threshold) +
	SSDFS_FSZ(ssdfs_tunefs_user_data_options, compression));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_metadata_options,
	SSDFS_FSZ(ssdfs_tunefs_metadata_options, blk_bmap.flags) +
	SSDFS_FSZ(ssdfs_tunefs_metadata_options, blk_bmap.compression) +
	SSDFS_FSZ(ssdfs_tunefs_metadata_options, blk_bmap.__reserved) +
	SSDFS_FSZ(ssdfs_tunefs_metadata_options, blk2off_tbl.flags) +
	SSDFS_FSZ(ssdfs_tunefs_metadata_options, blk2off_tbl.compression) +
	SSDFS_FSZ(ssdfs_tunefs_metadata_options, blk2off_tbl.__reserved) +
	SSDFS_FSZ(ssdfs_tunefs_metadata_options, user_data.flags) +
	SSDFS_FSZ(ssdfs_tunefs_metadata_options, user_data.compression) +
	SSDFS_FSZ(ssdfs_tunefs_metadata_options, user_data.__reserved) +
	SSDFS_FSZ(ssdfs_tunefs_metadata_options,
		  user_data.migration_threshold));
SSDFS_ASSERT_NO_PADDING(ssdfs_current_volume_config,
	SSDFS_FSZ(ssdfs_current_volume_config, fs_uuid) +
	SSDFS_FSZ(ssdfs_current_volume_config, fs_label) +
	SSDFS_FSZ(ssdfs_current_volume_config, nsegs) +
	SSDFS_FSZ(ssdfs_current_volume_config, pagesize) +
	SSDFS_FSZ(ssdfs_current_volume_config, erasesize) +
	SSDFS_FSZ(ssdfs_current_volume_config, segsize) +
	SSDFS_FSZ(ssdfs_current_volume_config, pebs_per_seg) +
	SSDFS_FSZ(ssdfs_current_volume_config, pages_per_peb) +
	SSDFS_FSZ(ssdfs_current_volume_config, pages_per_seg) +
	SSDFS_FSZ(ssdfs_current_volume_config, leb_pages_capacity) +
	SSDFS_FSZ(ssdfs_current_volume_config, peb_pages_capacity) +
	SSDFS_FSZ(ssdfs_current_volume_config, fs_ctime) +
	SSDFS_FSZ(ssdfs_current_volume_config, raw_inode_size) +
	SSDFS_FSZ(ssdfs_current_volume_config, create_threads_per_seg) +
	SSDFS_FSZ(ssdfs_current_volume_config, metadata_options) +
	SSDFS_FSZ(ssdfs_current_volume_config, sb_seg_log_pages) +
	SSDFS_FSZ(ssdfs_current_volume_config, segbmap_log_pages) +
	SSDFS_FSZ(ssdfs_current_volume_config, segbmap_flags) +
	SSDFS_FSZ(ssdfs_current_volume_config, maptbl_log_pages) +
	SSDFS_FSZ(ssdfs_current_volume_config, maptbl_flags) +
	SSDFS_FSZ(ssdfs_current_volume_config, lnodes_seg_log_pages) +
	SSDFS_FSZ(ssdfs_current_volume_config, hnodes_seg_log_pages) +
	SSDFS_FSZ(ssdfs_current_volume_config, inodes_seg_log_pages) +
	SSDFS_FSZ(ssdfs_current_volume_config, user_data_log_pages) +
	SSDFS_FSZ(ssdfs_current_volume_config, migration_threshold) +
	SSDFS_FSZ(ssdfs_current_volume_config, __reserved1) +
	SSDFS_FSZ(ssdfs_current_volume_config, is_zns_device) +
	SSDFS_FSZ(ssdfs_current_volume_config, __reserved2) +
	SSDFS_FSZ(ssdfs_current_volume_config, zone_size) +
	SSDFS_FSZ(ssdfs_current_volume_config, zone_capacity) +
	SSDFS_FSZ(ssdfs_current_volume_config, max_open_zones) +
	SSDFS_FSZ(ssdfs_current_volume_config, __reserved3));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_config_request,
	SSDFS_FSZ(ssdfs_tunefs_config_request, label) +
	SSDFS_FSZ(ssdfs_tunefs_config_request, blkbmap) +
	SSDFS_FSZ(ssdfs_tunefs_config_request, blk2off_tbl) +
	SSDFS_FSZ(ssdfs_tunefs_config_request, segbmap) +
	SSDFS_FSZ(ssdfs_tunefs_config_request, maptbl) +
	SSDFS_FSZ(ssdfs_tunefs_config_request, btree) +
	SSDFS_FSZ(ssdfs_tunefs_config_request, user_data_seg));
SSDFS_ASSERT_NO_PADDING(ssdfs_tunefs_options,
	SSDFS_FSZ(ssdfs_tunefs_options, old_config) +
	SSDFS_FSZ(ssdfs_tunefs_options, new_config) +
	SSDFS_FSZ(ssdfs_tunefs_options, __reserved));

/* FDP IOCTLs */
SSDFS_ASSERT_NO_PADDING(ssdfs_fdp_hint,
	SSDFS_FSZ(ssdfs_fdp_hint, write_stream) +
	SSDFS_FSZ(ssdfs_fdp_hint, reserved));
SSDFS_ASSERT_NO_PADDING(ssdfs_fdp_info,
	SSDFS_FSZ(ssdfs_fdp_info, streams_count) +
	SSDFS_FSZ(ssdfs_fdp_info, inode_stream) +
	SSDFS_FSZ(ssdfs_fdp_info, reserved));

#undef SSDFS_ASSERT_NO_PADDING
#undef SSDFS_FSZ

#endif /* _SSDFS_IOCTL_H */
