/* SPDX-License-Identifier: BSD-3-Clause-Clear */
/*
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/fdp.h - FDP (Flexible Data Placement) support declarations.
 *
 * Copyright (c) 2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#ifndef _SSDFS_FDP_H
#define _SSDFS_FDP_H

#include <linux/ssdfs_fs.h>
#include <linux/ssdfs_ioctl.h>

/*
 * Minimum number of FDP write streams required to activate FDP support.
 * With fewer than 2 streams, there is no benefit in host-directed placement.
 */
#define SSDFS_FDP_MIN_STREAMS		2

/*
 * SSDFS_FDP_STREAM_NONE, struct ssdfs_fdp_hint, and struct ssdfs_fdp_info
 * are parts of IOCTL interface. They are declared in <linux/ssdfs_ioctl.h>.
 */

void ssdfs_bdev_detect_fdp(struct ssdfs_fs_info *fsi);
u8 ssdfs_seg2fdp_stream(struct ssdfs_fs_info *fsi, int type);

#endif /* _SSDFS_FDP_H */
