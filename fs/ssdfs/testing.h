/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/testing.h - testing infrastructure's declarations.
 *
 * Copyright (c) 2019-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#ifndef _SSDFS_TESTING_H
#define _SSDFS_TESTING_H

#include <linux/ssdfs_ioctl.h>

#include "common_bitmap.h"
#include "request_queue.h"

/*
 * Testing environment (struct ssdfs_testing_environment) is a part of
 * IOCTL interface. It is declared in <linux/ssdfs_ioctl.h>.
 */

#ifdef CONFIG_SSDFS_TESTING
int ssdfs_do_testing(struct ssdfs_fs_info *fsi,
		     struct ssdfs_testing_environment *env);
#else
static inline
int ssdfs_do_testing(struct ssdfs_fs_info *fsi,
		     struct ssdfs_testing_environment *env)
{
	SSDFS_ERR("Testing is not supported. "
		  "Please, enable CONFIG_SSDFS_TESTING option.\n");

	return -EOPNOTSUPP;
}
#endif /* CONFIG_SSDFS_TESTING */

#endif /* _SSDFS_TESTING_H */
