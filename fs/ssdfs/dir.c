/*
 * SPDX-License-Identifier: BSD-3-Clause-Clear
 *
 * SSDFS -- SSD-oriented File System.
 *
 * fs/ssdfs/dir.c - folder operations.
 *
 * Copyright (c) 2019-2026 Viacheslav Dubeyko <slava@dubeyko.com>
 *              http://www.ssdfs.org/
 * All rights reserved.
 *
 * Authors: Viacheslav Dubeyko <slava@dubeyko.com>
 */

#include <linux/kernel.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/folio_batch.h>
#include <linux/sched/signal.h>

#include "peb_mapping_queue.h"
#include "peb_mapping_table_cache.h"
#include "folio_vector.h"
#include "ssdfs.h"
#include "btree_search.h"
#include "btree_node.h"
#include "btree.h"
#include "dentries_tree.h"
#include "shared_dictionary.h"
#include "xattr.h"
#include "acl.h"
#include "fscrypt.h"
#ifdef CONFIG_SSDFS_QUOTA
#include <linux/quotaops.h>
#endif /* CONFIG_SSDFS_QUOTA */

#include <trace/events/ssdfs.h>

#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
atomic64_t ssdfs_dir_folio_leaks;
atomic64_t ssdfs_dir_memory_leaks;
atomic64_t ssdfs_dir_cache_leaks;
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

/*
 * void ssdfs_dir_cache_leaks_increment(void *kaddr)
 * void ssdfs_dir_cache_leaks_decrement(void *kaddr)
 * void *ssdfs_dir_kmalloc(size_t size, gfp_t flags)
 * void *ssdfs_dir_kzalloc(size_t size, gfp_t flags)
 * void *ssdfs_dir_kcalloc(size_t n, size_t size, gfp_t flags)
 * void ssdfs_dir_kfree(void *kaddr)
 * struct folio *ssdfs_dir_alloc_folio(gfp_t gfp_mask,
 *                                     unsigned int order)
 * struct folio *ssdfs_dir_add_batch_folio(struct folio_batch *batch,
 *                                         unsigned int order)
 * void ssdfs_dir_free_folio(struct folio *folio)
 * void ssdfs_dir_folio_batch_release(struct folio_batch *batch)
 */
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	SSDFS_MEMORY_LEAKS_CHECKER_FNS(dir)
#else
	SSDFS_MEMORY_ALLOCATOR_FNS(dir)
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */

void ssdfs_dir_memory_leaks_init(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	atomic64_set(&ssdfs_dir_folio_leaks, 0);
	atomic64_set(&ssdfs_dir_memory_leaks, 0);
	atomic64_set(&ssdfs_dir_cache_leaks, 0);
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

void ssdfs_dir_check_memory_leaks(void)
{
#ifdef CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING
	if (atomic64_read(&ssdfs_dir_folio_leaks) != 0) {
		SSDFS_ERR("DIR: "
			  "memory leaks include %lld folios\n",
			  atomic64_read(&ssdfs_dir_folio_leaks));
	}

	if (atomic64_read(&ssdfs_dir_memory_leaks) != 0) {
		SSDFS_ERR("DIR: "
			  "memory allocator suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_dir_memory_leaks));
	}

	if (atomic64_read(&ssdfs_dir_cache_leaks) != 0) {
		SSDFS_ERR("DIR: "
			  "caches suffers from %lld leaks\n",
			  atomic64_read(&ssdfs_dir_cache_leaks));
	}
#endif /* CONFIG_SSDFS_MEMORY_LEAKS_ACCOUNTING */
}

static unsigned char
ssdfs_filetype_table[SSDFS_FT_MAX] = {
	[SSDFS_FT_UNKNOWN]	= DT_UNKNOWN,
	[SSDFS_FT_REG_FILE]	= DT_REG,
	[SSDFS_FT_DIR]		= DT_DIR,
	[SSDFS_FT_CHRDEV]	= DT_CHR,
	[SSDFS_FT_BLKDEV]	= DT_BLK,
	[SSDFS_FT_FIFO]		= DT_FIFO,
	[SSDFS_FT_SOCK]		= DT_SOCK,
	[SSDFS_FT_SYMLINK]	= DT_LNK,
};

int ssdfs_inode_by_name(struct inode *dir,
			const struct qstr *child,
			u64 *ino)
{
	struct ssdfs_inode_info *ii = SSDFS_I(dir);
	struct ssdfs_btree_search *search;
	struct ssdfs_dir_entry *raw_dentry;
	size_t dentry_size = sizeof(struct ssdfs_dir_entry);
	int private_flags;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rwsem_is_locked(&ii->lock));

	SSDFS_DBG("dir_ino %llu, target_name %s\n",
		  dir->i_ino, child->name);
#endif /* CONFIG_SSDFS_DEBUG */

	*ino = 0;
	private_flags = atomic_read(&ii->private_flags);

	if (private_flags & SSDFS_INODE_HAS_INLINE_DENTRIES ||
	    private_flags & SSDFS_INODE_HAS_DENTRIES_BTREE) {
		if (!ii->dentries_tree) {
			err = -ERANGE;
			SSDFS_WARN("dentries tree absent!!!\n");
			goto finish_search_dentry;
		}

		search = ssdfs_btree_search_alloc();
		if (!search) {
			err = -ENOMEM;
			SSDFS_ERR("fail to allocate btree search object\n");
			goto finish_search_dentry;
		}

		ssdfs_btree_search_init(search);

		err = ssdfs_dentries_tree_find(ii->dentries_tree,
						child->name,
						child->len,
						search);
		if (err == -ENODATA) {
			err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("dir %llu hasn't child %s\n",
				  dir->i_ino, child->name);
#endif /* CONFIG_SSDFS_DEBUG */
			goto dentry_is_not_available;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find the dentry: "
				  "dir %llu, child %s\n",
				  dir->i_ino, child->name);
			goto dentry_is_not_available;
		}

		if (search->result.state != SSDFS_BTREE_SEARCH_VALID_ITEM) {
			err = -ERANGE;
			SSDFS_ERR("invalid result's state %#x\n",
				  search->result.state);
			goto dentry_is_not_available;
		}

		switch (search->result.raw_buf.state) {
		case SSDFS_BTREE_SEARCH_INLINE_BUFFER:
		case SSDFS_BTREE_SEARCH_EXTERNAL_BUFFER:
			/* expected state */
			break;

		default:
			err = -ERANGE;
			SSDFS_ERR("invalid buffer state %#x\n",
				  search->result.raw_buf.state);
			goto dentry_is_not_available;
		}

		if (!search->result.raw_buf.place.ptr) {
			err = -ERANGE;
			SSDFS_ERR("buffer is absent\n");
			goto dentry_is_not_available;
		}

		if (search->result.raw_buf.size < dentry_size) {
			err = -ERANGE;
			SSDFS_ERR("buf_size %zu < dentry_size %zu\n",
				  search->result.raw_buf.size,
				  dentry_size);
			goto dentry_is_not_available;
		}

		raw_dentry =
		    (struct ssdfs_dir_entry *)search->result.raw_buf.place.ptr;

#ifdef CONFIG_SSDFS_DEBUG
		BUG_ON(le64_to_cpu(raw_dentry->ino) >= U32_MAX);
#endif /* CONFIG_SSDFS_DEBUG */

		*ino = le64_to_cpu(raw_dentry->ino);

dentry_is_not_available:
		ssdfs_btree_search_free(search);
	} else {
		err = -ENOENT;
#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("dentries tree is absent: "
			  "ino %llu\n",
			  dir->i_ino);
#endif /* CONFIG_SSDFS_DEBUG */
	}

finish_search_dentry:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * The ssdfs_lookup() is called when the VFS needs
 * to look up an inode in a parent directory.
 */
static struct dentry *ssdfs_lookup(struct inode *dir, struct dentry *target,
				  unsigned int flags)
{
	struct inode *inode = NULL;
	u64 ino;
	int err;
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	struct fscrypt_name fname;
	struct qstr disk_name;
	const struct qstr *lookup_name;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu, flags %#x\n", dir->i_ino, flags);
#endif /* CONFIG_SSDFS_DEBUG */

	if (target->d_name.len > SSDFS_MAX_NAME_LEN)
		return ERR_PTR(-ENAMETOOLONG);

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	err = fscrypt_prepare_lookup(dir, target, &fname);
	if (err)
		return ERR_PTR(err);
	if (fname.disk_name.name) {
		disk_name = (struct qstr)QSTR_INIT(fname.disk_name.name,
						   fname.disk_name.len);
		lookup_name = &disk_name;
	} else {
		lookup_name = &target->d_name;
	}
#else
	const struct qstr *lookup_name = &target->d_name;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	down_read(&SSDFS_I(dir)->lock);
	err = ssdfs_inode_by_name(dir, lookup_name, &ino);
	up_read(&SSDFS_I(dir)->lock);

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	fscrypt_free_filename(&fname);
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	if (err == -ENOENT) {
		err = 0;
		ino = 0;
	} else if (unlikely(err)) {
		SSDFS_ERR("fail to find the inode: "
			  "err %d\n",
			  err);
		return ERR_PTR(err);
	}

	if (ino) {
		inode = ssdfs_iget(dir->i_sb, ino);
		if (inode == ERR_PTR(-ESTALE)) {
			SSDFS_ERR("deleted inode referenced: %lu\n",
				  (unsigned long)ino);
			return ERR_PTR(-EIO);
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return d_splice_alias(inode, target);
}

static int ssdfs_add_link(struct inode *dir, struct dentry *dentry,
			  struct inode *inode)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(dir->i_sb);
	struct ssdfs_inode_info *dir_ii = SSDFS_I(dir);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	struct ssdfs_btree_search *search;
	int private_flags;
	struct timespec64 cur_time;
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	struct fscrypt_name fname;
	struct qstr disk_name;
	const struct qstr *add_name;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!rwsem_is_locked(&dir_ii->lock));

	SSDFS_DBG("Create ino %llu with mode %o, nlink %d, nrpages %ld\n",
		  inode->i_ino, inode->i_mode,
		  inode->i_nlink, inode->i_mapping->nrpages);
#endif /* CONFIG_SSDFS_DEBUG */

	private_flags = atomic_read(&dir_ii->private_flags);

	if (private_flags & SSDFS_INODE_HAS_INLINE_DENTRIES ||
	    private_flags & SSDFS_INODE_HAS_DENTRIES_BTREE) {
		if (!dir_ii->dentries_tree) {
			err = -ERANGE;
			SSDFS_WARN("dentries tree absent!!!\n");
			goto finish_add_link;
		}
	} else {
		if (dir_ii->dentries_tree) {
			err = -ERANGE;
			SSDFS_WARN("dentries tree exists unexpectedly!!!\n");
			goto finish_create_dentries_tree;
		} else {
			err = ssdfs_dentries_tree_create(fsi, dir_ii);
			if (unlikely(err)) {
				SSDFS_ERR("fail to create the dentries tree: "
					  "ino %llu, err %d\n",
					  dir->i_ino, err);
				goto finish_create_dentries_tree;
			}

			atomic_or(SSDFS_INODE_HAS_INLINE_DENTRIES,
				  &dir_ii->private_flags);
		}

finish_create_dentries_tree:
		if (unlikely(err))
			goto finish_add_link;
	}

	search = ssdfs_btree_search_alloc();
	if (!search) {
		err = -ENOMEM;
		SSDFS_ERR("fail to allocate btree search object\n");
		goto finish_add_link;
	}

	ssdfs_btree_search_init(search);

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	if (IS_ENCRYPTED(dir)) {
		err = fscrypt_setup_filename(dir, &dentry->d_name, 0, &fname);
		if (err) {
			ssdfs_btree_search_free(search);
			goto finish_add_link;
		}
		disk_name = (struct qstr)QSTR_INIT(fname.disk_name.name,
						   fname.disk_name.len);
		add_name = &disk_name;
	} else {
		add_name = &dentry->d_name;
	}
#else
	const struct qstr *add_name = &dentry->d_name;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	err = ssdfs_dentries_tree_add(dir_ii->dentries_tree,
				      add_name,
				      ii, search);

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	if (IS_ENCRYPTED(dir))
		fscrypt_free_filename(&fname);
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	if (unlikely(err)) {
		SSDFS_ERR("fail to add the dentry: "
			  "ino %llu, err %d\n",
			  inode->i_ino, err);
	} else {
		cur_time = current_time(dir);
		inode_set_mtime_to_ts(dir, cur_time);
		inode_set_ctime_to_ts(dir, cur_time);
		mark_inode_dirty(dir);
	}

	ssdfs_btree_search_free(search);

finish_add_link:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

static int ssdfs_add_nondir(struct inode *dir, struct dentry *dentry,
			    struct inode *inode)
{
	struct ssdfs_inode_info *dir_ii = SSDFS_I(dir);
	int private_flags;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("Created ino %llu with mode %o, nlink %d, nrpages %ld\n",
		  inode->i_ino, inode->i_mode,
		  inode->i_nlink, inode->i_mapping->nrpages);
#endif /* CONFIG_SSDFS_DEBUG */

	down_write(&dir_ii->lock);
	private_flags = atomic_read(&dir_ii->private_flags);
	if (private_flags & SSDFS_INODE_HAS_INLINE_DENTRIES ||
	    private_flags & SSDFS_INODE_HAS_DENTRIES_BTREE)
		err = ssdfs_add_link(dir, dentry, inode);
	else
		err = ssdfs_add_link(dir, dentry, inode);
	up_write(&dir_ii->lock);

	if (err) {
		inode_dec_link_count(inode);
		iget_failed(inode);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

		return err;
	}

	unlock_new_inode(inode);
	d_instantiate(dentry, inode);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * The ssdfs_create() is called by the open(2) and
 * creat(2) system calls.
 */
int ssdfs_create(const struct mnt_idmap *idmap,
		 struct inode *dir, struct dentry *dentry,
		 umode_t mode)
{
	struct inode *inode;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu, mode %o\n", dir->i_ino, mode);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(dir->i_sb)))
		return -EIO;

#ifdef CONFIG_SSDFS_QUOTA
	err = dquot_initialize(dir);
	if (unlikely(err))
		return err;
#endif /* CONFIG_SSDFS_QUOTA */

	inode = ssdfs_new_inode(idmap, dir, mode, &dentry->d_name);
	if (IS_ERR(inode)) {
		err = PTR_ERR(inode);
		goto failed_create;
	}

	mark_inode_dirty(inode);
	err = ssdfs_add_nondir(dir, dentry, inode);

failed_create:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * The ssdfs_mknod() is called by the mknod(2) system call
 * to create a device (char, block) inode or a named pipe
 * (FIFO) or socket.
 */
static int ssdfs_mknod(const struct mnt_idmap *idmap,
			struct inode *dir, struct dentry *dentry,
			umode_t mode, dev_t rdev)
{
	struct inode *inode;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu, mode %o, rdev %#x\n",
		  dir->i_ino, mode, rdev);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(dir->i_sb)))
		return -EIO;

	if (dentry->d_name.len > SSDFS_MAX_NAME_LEN)
		return -ENAMETOOLONG;

#ifdef CONFIG_SSDFS_QUOTA
	err = dquot_initialize(dir);
	if (unlikely(err))
		return err;
#endif /* CONFIG_SSDFS_QUOTA */

	inode = ssdfs_new_inode(idmap, dir, mode, &dentry->d_name);
	if (IS_ERR(inode))
		return PTR_ERR(inode);

	init_special_inode(inode, mode, rdev);

	mark_inode_dirty(inode);
	err = ssdfs_add_nondir(dir, dentry, inode);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * Create symlink.
 * The ssdfs_symlink() is called by the symlink(2) system call.
 */
static int ssdfs_symlink(const struct mnt_idmap *idmap,
			 struct inode *dir, struct dentry *dentry,
			 const char *target)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(dir->i_sb);
	struct inode *inode;
	size_t target_len = strlen(target) + 1;
	size_t raw_inode_size;
	size_t inline_len;
	const char *link_target = target;
	size_t link_len = target_len;
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	struct fscrypt_str disk_link = FSTR_INIT(NULL, 0);
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu, target_len %zu\n",
		  dir->i_ino, target_len);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(dir->i_sb)))
		return -EIO;

	if (target_len > dir->i_sb->s_blocksize)
		return -ENAMETOOLONG;

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	err = fscrypt_prepare_symlink(dir, target, target_len,
				      dir->i_sb->s_blocksize, &disk_link);
	if (err)
		return err;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

#ifdef CONFIG_SSDFS_QUOTA
	err = dquot_initialize(dir);
	if (unlikely(err))
		return err;
#endif /* CONFIG_SSDFS_QUOTA */

	down_read(&fsi->volume_sem);
	raw_inode_size = le16_to_cpu(fsi->vs->inodes_btree.desc.item_size);
	up_read(&fsi->volume_sem);

	inline_len = offsetof(struct ssdfs_inode, internal);

	if (raw_inode_size <= inline_len) {
		SSDFS_ERR("invalid raw inode size %zu\n",
			  raw_inode_size);
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
		if (IS_ENCRYPTED(dir))
			kfree(disk_link.name);
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */
		return -EFAULT;
	}

	inline_len = raw_inode_size - inline_len;

	inode = ssdfs_new_inode(idmap, dir, S_IFLNK | S_IRWXUGO, &dentry->d_name);
	if (IS_ERR(inode)) {
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
		if (IS_ENCRYPTED(dir))
			kfree(disk_link.name);
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */
		return PTR_ERR(inode);
	}

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	err = fscrypt_encrypt_symlink(inode, target, target_len, &disk_link);
	if (err)
		goto out_fail;
	link_target = disk_link.name;
	link_len    = disk_link.len;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	if (link_len > inline_len) {
		/* slow symlink */
		inode_nohighmem(inode);

		err = page_symlink(inode, link_target, link_len);
		if (err)
			goto out_fail;
	} else {
		/* fast symlink */
		down_write(&SSDFS_I(inode)->lock);
		inode->i_link = (char *)SSDFS_I(inode)->raw_inode.internal;
		memcpy(inode->i_link, link_target, link_len);
		inode->i_size = link_len - 1;
		atomic_or(SSDFS_INODE_HAS_INLINE_FILE,
			  &SSDFS_I(inode)->private_flags);
		up_write(&SSDFS_I(inode)->lock);
	}

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	if (IS_ENCRYPTED(inode))
		kfree(disk_link.name);
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	mark_inode_dirty(inode);
	err = ssdfs_add_nondir(dir, dentry, inode);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;

out_fail:
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	if (IS_ENCRYPTED(inode))
		kfree(disk_link.name);
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */
	inode_dec_link_count(inode);
	iget_failed(inode);
	return err;
}

/*
 * Create hardlink.
 * The ssdfs_link() is called by the link(2) system call.
 */
static int ssdfs_link(struct dentry *old_dentry, struct inode *dir,
			struct dentry *dentry)
{
	struct inode *inode = d_inode(old_dentry);
	struct ssdfs_inode_info *dir_ii = SSDFS_I(dir);
	int private_flags;
	int err;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu, inode %llu\n",
		  dir->i_ino, inode->i_ino);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(dir->i_sb)))
		return -EIO;

	if (inode->i_nlink >= SSDFS_LINK_MAX)
		return -EMLINK;

	if (!S_ISREG(inode->i_mode))
		return -EPERM;

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	err = fscrypt_prepare_link(old_dentry, dir, dentry);
	if (err)
		return err;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

#ifdef CONFIG_SSDFS_QUOTA
	err = dquot_initialize(dir);
	if (unlikely(err))
		return err;
#endif /* CONFIG_SSDFS_QUOTA */

	inode_set_ctime_to_ts(inode, current_time(inode));
	inode_inc_link_count(inode);
	ihold(inode);

	down_write(&dir_ii->lock);
	private_flags = atomic_read(&dir_ii->private_flags);
	if (private_flags & SSDFS_INODE_HAS_INLINE_DENTRIES ||
	    private_flags & SSDFS_INODE_HAS_DENTRIES_BTREE)
		err = ssdfs_add_link(dir, dentry, inode);
	else
		err = ssdfs_add_link(dir, dentry, inode);
	up_write(&dir_ii->lock);

	if (err) {
		inode_dec_link_count(inode);
		iput(inode);
		return err;
	}

	d_instantiate(dentry, inode);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return 0;
}

/*
 * Set the first fragment of directory.
 */
static int ssdfs_make_empty(struct inode *inode, struct inode *parent)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	struct ssdfs_inode_info *parent_ii = SSDFS_I(parent);
	struct ssdfs_btree_search *search;
	int private_flags;
	struct qstr dot = QSTR_INIT(".", 1);
	struct qstr dotdot = QSTR_INIT("..", 2);
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("Create ino %llu with mode %o, nlink %d, nrpages %ld\n",
		  inode->i_ino, inode->i_mode,
		  inode->i_nlink, inode->i_mapping->nrpages);
#endif /* CONFIG_SSDFS_DEBUG */

	down_write(&ii->lock);

	private_flags = atomic_read(&ii->private_flags);
	if (private_flags & SSDFS_INODE_HAS_INLINE_DENTRIES ||
	    private_flags & SSDFS_INODE_HAS_DENTRIES_BTREE) {
		if (!ii->dentries_tree) {
			err = -ERANGE;
			SSDFS_WARN("dentries tree absent!!!\n");
			goto finish_make_empty_dir;
		}
	} else {
		if (ii->dentries_tree) {
			err = -ERANGE;
			SSDFS_WARN("dentries tree exists unexpectedly!!!\n");
			goto finish_create_dentries_tree;
		} else {
			err = ssdfs_dentries_tree_create(fsi, ii);
			if (unlikely(err)) {
				SSDFS_ERR("fail to create the dentries tree: "
					  "ino %llu, err %d\n",
					  inode->i_ino, err);
				goto finish_create_dentries_tree;
			}

			atomic_or(SSDFS_INODE_HAS_INLINE_DENTRIES,
				  &ii->private_flags);
		}

finish_create_dentries_tree:
		if (unlikely(err))
			goto finish_make_empty_dir;
	}

	search = ssdfs_btree_search_alloc();
	if (!search) {
		err = -ENOMEM;
		SSDFS_ERR("fail to allocate btree search object\n");
		goto finish_make_empty_dir;
	}

	ssdfs_btree_search_init(search);

	err = ssdfs_dentries_tree_add(ii->dentries_tree,
				      &dot, ii, search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to add dentry: "
			  "ino %llu, err %d\n",
			  inode->i_ino, err);
		goto free_search_object;
	}

	err = ssdfs_dentries_tree_add(ii->dentries_tree,
				      &dotdot, parent_ii,
				      search);
	if (unlikely(err)) {
		SSDFS_ERR("fail to add dentry: "
			  "ino %llu, err %d\n",
			  parent->i_ino, err);
		goto free_search_object;
	}

free_search_object:
	ssdfs_btree_search_free(search);

finish_make_empty_dir:
	up_write(&ii->lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

static int __ssdfs_mkdir(const struct mnt_idmap *idmap,
			 struct inode *dir, struct dentry *dentry, umode_t mode)
{
	struct inode *inode;
	struct ssdfs_inode_info *dir_ii = SSDFS_I(dir);
	int private_flags;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu, mode %o\n",
		  dir->i_ino, mode);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(dir->i_sb)))
		return -EIO;

	if (dentry->d_name.len > SSDFS_MAX_NAME_LEN)
		return -ENAMETOOLONG;

#ifdef CONFIG_SSDFS_QUOTA
	err = dquot_initialize(dir);
	if (unlikely(err))
		return err;
#endif /* CONFIG_SSDFS_QUOTA */

	inode_inc_link_count(dir);

	inode = ssdfs_new_inode(idmap, dir, S_IFDIR | mode, &dentry->d_name);
	err = PTR_ERR(inode);
	if (IS_ERR(inode))
		goto out_dir;

	inode_inc_link_count(inode);

	err = ssdfs_make_empty(inode, dir);
	if (err)
		goto out_fail;

	down_write(&dir_ii->lock);
	private_flags = atomic_read(&dir_ii->private_flags);
	if (private_flags & SSDFS_INODE_HAS_INLINE_DENTRIES ||
	    private_flags & SSDFS_INODE_HAS_DENTRIES_BTREE)
		err = ssdfs_add_link(dir, dentry, inode);
	else
		err = ssdfs_add_link(dir, dentry, inode);
	up_write(&dir_ii->lock);

	if (err)
		goto out_fail;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu -> i_nlink %u, subdir %llu -> i_nlink %u\n",
		  dir->i_ino, dir->i_nlink,
		  inode->i_ino, inode->i_nlink);
#endif /* CONFIG_SSDFS_DEBUG */

	d_instantiate(dentry, inode);
	unlock_new_inode(inode);
	return 0;

out_fail:
	inode_dec_link_count(inode);
	unlock_new_inode(inode);
	iput(inode);
out_dir:
	inode_dec_link_count(dir);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * Create subdirectory.
 * The ssdfs_mkdir() is called by the mkdir(2) system call.
 */
static struct dentry *ssdfs_mkdir(const struct mnt_idmap *idmap,
				  struct inode *dir,
				  struct dentry *dentry, umode_t mode)
{
	return ERR_PTR(__ssdfs_mkdir(idmap, dir, dentry, mode));
}

/*
 * Delete inode.
 * The ssdfs_unlink() is called by the unlink(2) system call.
 */
static int ssdfs_unlink(struct inode *dir, struct dentry *dentry)
{
	struct ssdfs_inode_info *ii = SSDFS_I(dir);
	struct inode *inode = d_inode(dentry);
	struct ssdfs_btree_search *search;
	int private_flags;
	u64 name_hash;
	struct timespec64 cur_time;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu, inode %llu\n",
		  dir->i_ino, inode->i_ino);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(dir->i_sb)))
		return -EIO;

#ifdef CONFIG_SSDFS_QUOTA
	err = dquot_initialize(dir);
	if (unlikely(err))
		return err;

	err = dquot_initialize(inode);
	if (unlikely(err))
		return err;
#endif /* CONFIG_SSDFS_QUOTA */

	trace_ssdfs_unlink_enter(dir, dentry);

	down_write(&ii->lock);

	private_flags = atomic_read(&ii->private_flags);
	if (private_flags & SSDFS_INODE_HAS_INLINE_DENTRIES ||
	    private_flags & SSDFS_INODE_HAS_DENTRIES_BTREE) {
		if (!ii->dentries_tree) {
			err = -ERANGE;
			SSDFS_WARN("dentries tree absent!!!\n");
			goto finish_delete_dentry;
		}

		search = ssdfs_btree_search_alloc();
		if (!search) {
			err = -ENOMEM;
			SSDFS_ERR("fail to allocate btree search object\n");
			goto finish_delete_dentry;
		}

		ssdfs_btree_search_init(search);

		name_hash = ssdfs_generate_name_hash(&dentry->d_name);
		if (name_hash >= U64_MAX) {
			err = -ERANGE;
			SSDFS_ERR("invalid name hash\n");
			goto dentry_is_not_available;
		}

		err = ssdfs_dentries_tree_delete(ii->dentries_tree,
						 name_hash,
						 inode->i_ino,
						 search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to delete the dentry: "
				  "name_hash %llx, ino %llu, err %d\n",
				  name_hash, inode->i_ino, err);
			goto dentry_is_not_available;
		}

dentry_is_not_available:
		ssdfs_btree_search_free(search);
	} else {
		err = -ENOENT;
		SSDFS_ERR("dentries tree is absent\n");
	}

finish_delete_dentry:
	up_write(&ii->lock);

	if (unlikely(err))
		goto finish_unlink;

	mark_inode_dirty(dir);
	mark_inode_dirty(inode);

	cur_time = current_time(dir);
	inode_set_ctime_to_ts(inode, cur_time);
	inode_set_mtime_to_ts(dir, cur_time);
	inode_set_ctime_to_ts(dir, cur_time);

	inode_dec_link_count(inode);

finish_unlink:
	trace_ssdfs_unlink_exit(inode, err);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

static inline bool ssdfs_empty_dir_nolock(struct inode *dir)
{
	struct ssdfs_inode_info *ii = SSDFS_I(dir);
	bool is_empty = false;
	int private_flags;
	u64 dentries_count;
	u64 threshold = 2; /* . and .. */

	private_flags = atomic_read(&ii->private_flags);

	if (private_flags & SSDFS_INODE_HAS_INLINE_DENTRIES ||
	    private_flags & SSDFS_INODE_HAS_DENTRIES_BTREE) {

		if (!ii->dentries_tree) {
			SSDFS_WARN("dentries tree absent!!!\n");
			is_empty = true;
		} else {
			dentries_count =
			    atomic64_read(&ii->dentries_tree->dentries_count);

			if (dentries_count > threshold) {
				/* not empty folder */
				is_empty = false;
			} else if (dentries_count < threshold) {
				SSDFS_WARN("unexpected dentries count %llu\n",
					   dentries_count);
				is_empty = true;
			} else
				is_empty = true;
		}
	} else {
		/* dentries tree is absent */
		is_empty = true;
	}

	return is_empty;
}

bool ssdfs_empty_dir(struct inode *dir)
{
	struct ssdfs_inode_info *ii = SSDFS_I(dir);
	bool is_empty;

	down_read(&ii->lock);
	is_empty = ssdfs_empty_dir_nolock(dir);
	up_read(&ii->lock);

	return is_empty;
}

/*
 * Delete subdirectory.
 * The ssdfs_rmdir() is called by the rmdir(2) system call.
 */
static int ssdfs_rmdir(struct inode *dir, struct dentry *dentry)
{
	struct inode *inode = d_inode(dentry);
	int err = -ENOTEMPTY;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu -> i_nlink %u, subdir %llu -> i_nlink %u\n",
		  dir->i_ino, dir->i_nlink,
		  inode->i_ino, inode->i_nlink);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(dir->i_sb)))
		return -EIO;

	if (ssdfs_empty_dir(inode)) {
		err = ssdfs_unlink(dir, dentry);
		if (!err) {
			inode->i_size = 0;
			/*
			 * ssdfs_unlink() dropped the parent's entry;
			 * drop the directory's own "." link too, so that
			 * i_nlink reaches zero and evict frees the inode.
			 */
			inode_dec_link_count(inode);
			inode_dec_link_count(dir);
		}
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

enum {
	SSDFS_FIRST_INODE_LOCK = 0,
	SSDFS_SECOND_INODE_LOCK,
	SSDFS_THIRD_INODE_LOCK,
	SSDFS_FOURTH_INODE_LOCK,
};

static void lock_4_inodes(struct inode *inode1, struct inode *inode2,
			  struct inode *inode3, struct inode *inode4)
{
	down_write_nested(&SSDFS_I(inode1)->lock, SSDFS_FIRST_INODE_LOCK);

	if (inode2 != inode1) {
		down_write_nested(&SSDFS_I(inode2)->lock,
					SSDFS_SECOND_INODE_LOCK);
	}

	if (inode3) {
		down_write_nested(&SSDFS_I(inode3)->lock,
					SSDFS_THIRD_INODE_LOCK);
	}

	if (inode4) {
		down_write_nested(&SSDFS_I(inode4)->lock,
					SSDFS_FOURTH_INODE_LOCK);
	}
}

static void unlock_4_inodes(struct inode *inode1, struct inode *inode2,
			    struct inode *inode3, struct inode *inode4)
{
	if (inode4)
		up_write(&SSDFS_I(inode4)->lock);
	if (inode3)
		up_write(&SSDFS_I(inode3)->lock);
	if (inode1 != inode2)
		up_write(&SSDFS_I(inode2)->lock);
	up_write(&SSDFS_I(inode1)->lock);
}

/*
 * Regular rename.
 */
static int ssdfs_rename_target(const struct mnt_idmap *idmap,
				struct inode *old_dir,
				struct dentry *old_dentry,
				struct inode *new_dir,
				struct dentry *new_dentry,
				unsigned int flags)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(old_dir->i_sb);
	struct ssdfs_inode_info *old_dir_ii = SSDFS_I(old_dir);
	struct ssdfs_inode_info *new_dir_ii = SSDFS_I(new_dir);
	struct inode *old_inode = d_inode(old_dentry);
	struct ssdfs_inode_info *old_ii = SSDFS_I(old_inode);
	struct inode *new_inode = d_inode(new_dentry);
	struct ssdfs_dentries_btree_info *target_tree;
	struct inode *whiteout = NULL;
	bool whiteout_added = false;
	struct ssdfs_btree_search *search;
	struct qstr dotdot = QSTR_INIT("..", 2);
	u64 old_ino, old_parent_ino;
	struct timespec64 time;
	u64 name_hash;
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	struct fscrypt_name old_fname = {};
	struct qstr old_disk_name;
	const struct qstr *old_name;
#else
	const struct qstr *old_name = &old_dentry->d_name;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */
	int err = -ENOENT;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("old_dir %llu, old_inode %llu, "
		  "new_dir %llu, new_inode %p\n",
		  old_dir->i_ino, old_inode->i_ino,
		  new_dir->i_ino, new_inode);
#endif /* CONFIG_SSDFS_DEBUG */

	search = ssdfs_btree_search_alloc();
	if (!search) {
		SSDFS_ERR("fail to allocate btree search object\n");
		return -ENOMEM;
	}

	ssdfs_btree_search_init(search);

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	/* Set up encrypted disk names before acquiring locks. */
	err = fscrypt_setup_filename(old_dir, &old_dentry->d_name, 1,
				     &old_fname);
	if (err)
		goto out;

	old_disk_name = old_fname.disk_name.name ?
		(struct qstr)QSTR_INIT(old_fname.disk_name.name,
				       old_fname.disk_name.len) :
		old_dentry->d_name;
	old_name = &old_disk_name;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

#ifdef CONFIG_SSDFS_QUOTA
	err = dquot_initialize(old_dir);
	if (unlikely(err))
		goto out_free;

	err = dquot_initialize(old_inode);
	if (unlikely(err))
		goto out_free;

	err = dquot_initialize(new_dir);
	if (unlikely(err))
		goto out_free;

	if (new_inode) {
		err = dquot_initialize(new_inode);
		if (unlikely(err))
			goto out_free;
	}
#endif /* CONFIG_SSDFS_QUOTA */

	if (flags & RENAME_WHITEOUT) {
		whiteout = ssdfs_new_inode(idmap, old_dir,
					   S_IFCHR | WHITEOUT_MODE,
					   old_name);
		if (IS_ERR(whiteout)) {
			err = PTR_ERR(whiteout);
			whiteout = NULL;
			SSDFS_ERR("fail to create whiteout inode: err %d\n",
				  err);
			goto out_free;
		}

		init_special_inode(whiteout, whiteout->i_mode, WHITEOUT_DEV);
		mark_inode_dirty(whiteout);
	}

	lock_4_inodes(old_dir, new_dir, old_inode, new_inode);

	err = ssdfs_inode_by_name(old_dir, old_name, &old_ino);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find old dentry: name %s, err %d\n",
			  old_name->name, err);
		goto finish_target_rename;
	} else if (old_ino != old_inode->i_ino) {
		err = -ERANGE;
		SSDFS_ERR("invalid ino: found ino %llu != requested ino %llu\n",
			  old_ino, old_inode->i_ino);
		goto finish_target_rename;
	}

	if (S_ISDIR(old_inode->i_mode)) {
		err = ssdfs_inode_by_name(old_inode, &dotdot, &old_parent_ino);
		if (unlikely(err)) {
			SSDFS_ERR("fail to find parent dentry: err %d\n", err);
			goto finish_target_rename;
		} else if (old_parent_ino != old_dir->i_ino) {
			err = -ERANGE;
			SSDFS_ERR("invalid ino: "
				  "found ino %llu != requested ino %llu\n",
				  old_parent_ino, old_dir->i_ino);
			goto finish_target_rename;
		}
	}

	if (!old_dir_ii->dentries_tree) {
		err = -ERANGE;
		SSDFS_ERR("old dir hasn't dentries tree\n");
		goto finish_target_rename;
	}

	if (S_ISDIR(old_inode->i_mode) && !old_ii->dentries_tree) {
		err = -ERANGE;
		SSDFS_ERR("old inode hasn't dentries tree\n");
		goto finish_target_rename;
	}

	time = current_time(old_dir);

	target_tree = old_dir == new_dir ?
			old_dir_ii->dentries_tree : new_dir_ii->dentries_tree;

	/* Unlink destination if it already exists */
	if (d_really_is_positive(new_dentry)) {
		if (d_is_dir(new_dentry) && !ssdfs_empty_dir_nolock(new_inode)) {
			err = -ENOTEMPTY;
			goto finish_target_rename;
		}

		if (!target_tree) {
			err = -ERANGE;
			SSDFS_ERR("new dir hasn't dentries tree\n");
			goto finish_target_rename;
		}

		name_hash = ssdfs_generate_name_hash(&new_dentry->d_name);

		err = ssdfs_dentries_tree_delete(target_tree,
						 name_hash,
						 new_inode->i_ino,
						 search);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to delete the dentry: "
					"name_hash %llx, ino %llu, err %d\n",
					name_hash, new_inode->i_ino, err);
			goto finish_target_rename;
		}

		if (S_ISDIR(new_inode->i_mode)) {
			/*
			 * The replaced directory loses its "." link, and
			 * new_dir loses the replaced directory's ".." link.
			 * When old_inode moves in from another directory,
			 * new_dir gets that link back below.
			 */
			drop_nlink(new_inode);
			inode_dec_link_count(new_dir);
		}

		inode_set_ctime_to_ts(new_inode, time);
		inode_dec_link_count(new_inode);
	}

	if (old_dir == new_dir) {
		name_hash = ssdfs_generate_name_hash(&old_dentry->d_name);

		err = ssdfs_dentries_tree_delete(old_dir_ii->dentries_tree,
						 name_hash,
						 old_inode->i_ino,
						 search);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to delete the dentry: "
					"name_hash %llx, ino %llu, err %d\n",
					name_hash, old_inode->i_ino, err);
			goto finish_target_rename;
		}

		err = ssdfs_add_link(new_dir, new_dentry, old_inode);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to add the dentry: "
					"ino %llu, err %d\n",
					old_inode->i_ino, err);
			goto finish_target_rename;
		}
	} else {
		/*
		 * Moving the entry across directories: the two directories
		 * own separate dentries trees, so the entry has to be
		 * removed from old_dir's tree and added into new_dir's tree
		 * (possibly creating it), instead of being renamed in place.
		 */
		name_hash = ssdfs_generate_name_hash(&old_dentry->d_name);

		err = ssdfs_dentries_tree_delete(old_dir_ii->dentries_tree,
						 name_hash,
						 old_inode->i_ino,
						 search);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to delete the dentry: "
					"name_hash %llx, ino %llu, err %d\n",
					name_hash, old_inode->i_ino, err);
			goto finish_target_rename;
		}

		err = ssdfs_add_link(new_dir, new_dentry, old_inode);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to add the dentry: "
					"ino %llu, err %d\n",
					old_inode->i_ino, err);
			goto finish_target_rename;
		}

		old_ii->parent_ino = new_dir->i_ino;

		if (S_ISDIR(old_inode->i_mode)) {
			/* re-target the moved directory's ".." entry */
			name_hash = ssdfs_generate_name_hash(&dotdot);

			err = ssdfs_dentries_tree_delete(old_ii->dentries_tree,
							 name_hash,
							 old_dir->i_ino,
							 search);
			if (unlikely(err)) {
				ssdfs_fs_error(fsi->sb, __FILE__, __func__,
						__LINE__,
						"fail to delete the dentry: "
						"name_hash %llx, ino %llu, "
						"err %d\n",
						name_hash, old_dir->i_ino, err);
				goto finish_target_rename;
			}

			err = ssdfs_dentries_tree_add(old_ii->dentries_tree,
						      &dotdot,
						      new_dir_ii,
						      search);
			if (unlikely(err)) {
				ssdfs_fs_error(fsi->sb, __FILE__, __func__,
						__LINE__,
						"fail to add the dentry: "
						"err %d\n", err);
				goto finish_target_rename;
			}

			inode_inc_link_count(new_dir);
			inode_dec_link_count(old_dir);
		}
	}

	if (flags & RENAME_WHITEOUT) {
		err = ssdfs_dentries_tree_add(old_dir_ii->dentries_tree,
					      old_name,
					      SSDFS_I(whiteout),
					      search);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to add whiteout dentry: "
					"err %d\n", err);
			goto finish_target_rename;
		}

		whiteout_added = true;
		inode_set_ctime_to_ts(whiteout, time);
	}

	inode_set_ctime_to_ts(old_inode, time);
	mark_inode_dirty(old_inode);

	inode_set_mtime_to_ts(old_dir, time);
	inode_set_ctime_to_ts(old_dir, time);
	mark_inode_dirty(old_dir);

finish_target_rename:
	unlock_4_inodes(old_dir, new_dir, old_inode, new_inode);

	if (whiteout) {
		if (whiteout_added)
			mark_inode_dirty(whiteout);
		else
			clear_nlink(whiteout);

		unlock_new_inode(whiteout);
		iput(whiteout);
	}

out_free:
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	fscrypt_free_filename(&old_fname);

out:
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	ssdfs_btree_search_free(search);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * Cross-directory rename.
 */
static int ssdfs_cross_rename(struct inode *old_dir,
				struct dentry *old_dentry,
				struct inode *new_dir,
				struct dentry *new_dentry)
{
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(old_dir->i_sb);
	struct ssdfs_inode_info *old_dir_ii = SSDFS_I(old_dir);
	struct ssdfs_inode_info *new_dir_ii = SSDFS_I(new_dir);
	struct inode *old_inode = d_inode(old_dentry);
	struct ssdfs_inode_info *old_ii = SSDFS_I(old_inode);
	struct inode *new_inode = d_inode(new_dentry);
	struct ssdfs_inode_info *new_ii = SSDFS_I(new_inode);
	struct ssdfs_btree_search *search;
	struct qstr dotdot = QSTR_INIT("..", 2);
	u64 old_ino, new_ino;
	struct timespec64 time;
	u64 name_hash;
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	struct fscrypt_name old_fname = {}, new_fname = {};
	struct qstr old_disk_name, new_disk_name;
	const struct qstr *old_name;
	const struct qstr *new_name;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */
	int err = -ENOENT;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("old_dir %llu, old_inode %llu, new_dir %llu\n",
		  old_dir->i_ino, old_inode->i_ino, new_dir->i_ino);
#endif /* CONFIG_SSDFS_DEBUG */

	search = ssdfs_btree_search_alloc();
	if (!search) {
		SSDFS_ERR("fail to allocate btree search object\n");
		return -ENOMEM;
	}

	ssdfs_btree_search_init(search);

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	err = fscrypt_setup_filename(old_dir, &old_dentry->d_name, 1,
				     &old_fname);
	if (err)
		goto out;

	old_disk_name = old_fname.disk_name.name ?
		(struct qstr)QSTR_INIT(old_fname.disk_name.name,
				       old_fname.disk_name.len) :
		old_dentry->d_name;
	old_name = &old_disk_name;

	err = fscrypt_setup_filename(new_dir, &new_dentry->d_name, 1,
				     &new_fname);
	if (err) {
		fscrypt_free_filename(&old_fname);
		goto out;
	}

	new_disk_name = new_fname.disk_name.name ?
		(struct qstr)QSTR_INIT(new_fname.disk_name.name,
				       new_fname.disk_name.len) :
		new_dentry->d_name;
	new_name = &new_disk_name;
#else
	const struct qstr *old_name = &old_dentry->d_name;
	const struct qstr *new_name = &new_dentry->d_name;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

#ifdef CONFIG_SSDFS_QUOTA
	err = dquot_initialize(old_dir);
	if (unlikely(err))
		goto out_free;

	err = dquot_initialize(old_inode);
	if (unlikely(err))
		goto out_free;

	err = dquot_initialize(new_dir);
	if (unlikely(err))
		goto out_free;

	err = dquot_initialize(new_inode);
	if (unlikely(err))
		goto out_free;
#endif /* CONFIG_SSDFS_QUOTA */

	lock_4_inodes(old_dir, new_dir, old_inode, new_inode);

	err = ssdfs_inode_by_name(old_dir, old_name, &old_ino);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find old dentry: err %d\n", err);
		goto finish_cross_rename;
	} else if (old_ino != old_inode->i_ino) {
		err = -ERANGE;
		SSDFS_ERR("invalid ino: found ino %llu != requested ino %llu\n",
			  old_ino, old_inode->i_ino);
		goto finish_cross_rename;
	}

	err = ssdfs_inode_by_name(new_dir, new_name, &new_ino);
	if (unlikely(err)) {
		SSDFS_ERR("fail to find new dentry: err %d\n", err);
		goto finish_cross_rename;
	} else if (new_ino != new_inode->i_ino) {
		err = -ERANGE;
		SSDFS_ERR("invalid ino: found ino %llu != requested ino %llu\n",
			  new_ino, new_inode->i_ino);
		goto finish_cross_rename;
	}

	if (!old_dir_ii->dentries_tree) {
		err = -ERANGE;
		SSDFS_ERR("old dir hasn't dentries tree\n");
		goto finish_cross_rename;
	}

	if (!new_dir_ii->dentries_tree) {
		err = -ERANGE;
		SSDFS_ERR("new dir hasn't dentries tree\n");
		goto finish_cross_rename;
	}

	if (S_ISDIR(old_inode->i_mode) && !old_ii->dentries_tree) {
		err = -ERANGE;
		SSDFS_ERR("old inode hasn't dentries tree\n");
		goto finish_cross_rename;
	}

	if (S_ISDIR(new_inode->i_mode) && !new_ii->dentries_tree) {
		err = -ERANGE;
		SSDFS_ERR("new inode hasn't dentries tree\n");
		goto finish_cross_rename;
	}

	name_hash = ssdfs_generate_name_hash(&dotdot);

	/* re-target ".." directory entry info of old dentry */
	if (S_ISDIR(old_inode->i_mode)) {
		err = ssdfs_dentries_tree_delete(old_ii->dentries_tree,
						 name_hash, old_dir->i_ino,
						 search);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to delete dentry: err %d\n",
					err);
			goto finish_cross_rename;
		}

		err = ssdfs_dentries_tree_add(old_ii->dentries_tree,
					      &dotdot, new_dir_ii,
					      search);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to add dentry: err %d\n",
					err);
			goto finish_cross_rename;
		}
	}

	/* re-target ".." directory entry info of new dentry */
	if (S_ISDIR(new_inode->i_mode)) {
		err = ssdfs_dentries_tree_delete(new_ii->dentries_tree,
						 name_hash, new_dir->i_ino,
						 search);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to delete dentry: err %d\n",
					err);
			goto finish_cross_rename;
		}

		err = ssdfs_dentries_tree_add(new_ii->dentries_tree,
					      &dotdot, old_dir_ii,
					      search);
		if (unlikely(err)) {
			ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
					"fail to add dentry: err %d\n",
					err);
			goto finish_cross_rename;
		}
	}

	/* detach old dir inode's entry and new dir inode's entry */
	name_hash = ssdfs_generate_name_hash(old_name);

	err = ssdfs_dentries_tree_delete(old_dir_ii->dentries_tree,
					 name_hash, old_inode->i_ino,
					 search);
	if (unlikely(err)) {
		ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
				"fail to delete dentry: err %d\n",
				err);
		goto finish_cross_rename;
	}

	name_hash = ssdfs_generate_name_hash(new_name);

	err = ssdfs_dentries_tree_delete(new_dir_ii->dentries_tree,
					 name_hash, new_inode->i_ino,
					 search);
	if (unlikely(err)) {
		ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
				"fail to delete dentry: err %d\n",
				err);
		goto finish_cross_rename;
	}

	/* re-attach the entries with the inodes swapped */
	err = ssdfs_add_link(old_dir, old_dentry, new_inode);
	if (unlikely(err)) {
		ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
				"fail to add dentry: err %d\n",
				err);
		goto finish_cross_rename;
	}

	err = ssdfs_add_link(new_dir, new_dentry, old_inode);
	if (unlikely(err)) {
		ssdfs_fs_error(fsi->sb, __FILE__, __func__, __LINE__,
				"fail to add dentry: err %d\n",
				err);
		goto finish_cross_rename;
	}

	old_ii->parent_ino = new_dir->i_ino;
	new_ii->parent_ino = old_dir->i_ino;

	time = current_time(old_dir);
	inode_set_ctime_to_ts(old_inode, time);
	inode_set_ctime_to_ts(new_inode, time);
	inode_set_mtime_to_ts(old_dir, time);
	inode_set_ctime_to_ts(old_dir, time);
	inode_set_mtime_to_ts(new_dir, time);
	inode_set_ctime_to_ts(new_dir, time);

	if (old_dir != new_dir) {
		if (S_ISDIR(old_inode->i_mode) &&
		    !S_ISDIR(new_inode->i_mode)) {
			inode_inc_link_count(new_dir);
			inode_dec_link_count(old_dir);
		} else if (!S_ISDIR(old_inode->i_mode) &&
			 S_ISDIR(new_inode->i_mode)) {
			inode_dec_link_count(new_dir);
			inode_inc_link_count(old_dir);
		}
	}

	mark_inode_dirty(old_inode);
	mark_inode_dirty(new_inode);

finish_cross_rename:
	unlock_4_inodes(old_dir, new_dir, old_inode, new_inode);

#ifdef CONFIG_SSDFS_QUOTA
out_free:
#endif /* CONFIG_SSDFS_QUOTA */
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	fscrypt_free_filename(&old_fname);
	fscrypt_free_filename(&new_fname);

out:
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	ssdfs_btree_search_free(search);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

/*
 * The ssdfs_rename() is called by the rename(2) system call
 * to rename the object to have the parent and name given by
 * the second inode and dentry.
 */
static int ssdfs_rename(const struct mnt_idmap *idmap,
			struct inode *old_dir, struct dentry *old_dentry,
			struct inode *new_dir, struct dentry *new_dentry,
			unsigned int flags)
{
#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	int err;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("old_dir %llu, old_inode %llu, new_dir %llu\n",
		  old_dir->i_ino,
		  old_dentry->d_inode->i_ino,
		  new_dir->i_ino);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(old_dir->i_sb)))
		return -EIO;

	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT)) {
		SSDFS_ERR("invalid flags %#x\n", flags);
		return -EINVAL;
	}

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	err = fscrypt_prepare_rename(old_dir, old_dentry,
					new_dir, new_dentry, flags);
	if (err)
		return err;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	if (flags & RENAME_EXCHANGE) {
		return ssdfs_cross_rename(old_dir, old_dentry,
					  new_dir, new_dentry);
	}

	return ssdfs_rename_target(idmap, old_dir, old_dentry, new_dir,
				   new_dentry, flags);
}

static
int ssdfs_dentries_tree_get_start_hash(struct ssdfs_dentries_btree_info *tree,
					u64 *start_hash)
{
	struct ssdfs_btree_index *index;
	struct ssdfs_dir_entry *cur_dentry;
	u64 dentries_count;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!tree || !start_hash);

	SSDFS_DBG("tree %p, start_hash %p\n",
		  tree, start_hash);
#endif /* CONFIG_SSDFS_DEBUG */

	*start_hash = U64_MAX;

	switch (atomic_read(&tree->state)) {
	case SSDFS_DENTRIES_BTREE_CREATED:
	case SSDFS_DENTRIES_BTREE_INITIALIZED:
	case SSDFS_DENTRIES_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid dentries tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	dentries_count = atomic64_read(&tree->dentries_count);

	if (dentries_count < 2) {
		SSDFS_WARN("folder is corrupted: "
			   "dentries_count %llu\n",
			   dentries_count);
		return -ERANGE;
	} else if (dentries_count == 2)
		return -ENOENT;

	switch (atomic_read(&tree->type)) {
	case SSDFS_INLINE_DENTRIES_ARRAY:
		down_read(&tree->lock);

		if (!tree->inline_dentries) {
			err = -ERANGE;
			SSDFS_ERR("inline tree's pointer is empty\n");
			goto finish_process_inline_tree;
		}

		cur_dentry = &tree->inline_dentries[0];
		*start_hash = le64_to_cpu(cur_dentry->hash_code);

finish_process_inline_tree:
		up_read(&tree->lock);

		if (*start_hash >= U64_MAX) {
			/* warn about invalid hash code */
			SSDFS_WARN("inline array: hash_code is invalid\n");
		}
		break;

	case SSDFS_PRIVATE_DENTRIES_BTREE:
		down_read(&tree->lock);

		if (!tree->root) {
			err = -ERANGE;
			SSDFS_ERR("root node pointer is NULL\n");
			goto finish_get_start_hash;
		}

		index = &tree->root->indexes[SSDFS_ROOT_NODE_LEFT_LEAF_NODE];
		*start_hash = le64_to_cpu(index->hash);

finish_get_start_hash:
		up_read(&tree->lock);

		if (*start_hash >= U64_MAX) {
			/* warn about invalid hash code */
			SSDFS_WARN("private dentry: hash_code is invalid\n");
		}
		break;

	default:
		err = -ERANGE;
		SSDFS_ERR("invalid tree type %#x\n",
			  atomic_read(&tree->type));
		break;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

static
int ssdfs_dentries_tree_get_next_hash(struct ssdfs_dentries_btree_info *tree,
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

	switch (atomic_read(&tree->type)) {
	case SSDFS_INLINE_DENTRIES_ARRAY:
		SSDFS_DBG("inline dentries array is unsupported\n");
		return -ENOENT;

	case SSDFS_PRIVATE_DENTRIES_BTREE:
		/* expected tree type */
		break;

	default:
		SSDFS_ERR("invalid tree type %#x\n",
			  atomic_read(&tree->type));
		return -ERANGE;
	}

	down_read(&tree->lock);
	err = ssdfs_btree_get_next_hash(tree->generic_tree, search, next_hash);
	up_read(&tree->lock);

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return err;
}

static
int ssdfs_dentries_tree_node_hash_range(struct ssdfs_dentries_btree_info *tree,
					struct ssdfs_btree_search *search,
					u64 *start_hash, u64 *end_hash,
					u16 *items_count)
{
	struct ssdfs_dir_entry *cur_dentry;
	u64 dentries_count;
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
	case SSDFS_DENTRIES_BTREE_CREATED:
	case SSDFS_DENTRIES_BTREE_INITIALIZED:
	case SSDFS_DENTRIES_BTREE_DIRTY:
		/* expected state */
		break;

	default:
		SSDFS_ERR("invalid dentries tree's state %#x\n",
			  atomic_read(&tree->state));
		return -ERANGE;
	};

	switch (atomic_read(&tree->type)) {
	case SSDFS_INLINE_DENTRIES_ARRAY:
		dentries_count = atomic64_read(&tree->dentries_count);
		if (dentries_count >= U16_MAX) {
			err = -ERANGE;
			SSDFS_ERR("unexpected dentries count %llu\n",
				  dentries_count);
			goto finish_extract_hash_range;
		}

		*items_count = (u16)dentries_count;

		if (*items_count == 0)
			goto finish_extract_hash_range;

		down_read(&tree->lock);

		if (!tree->inline_dentries) {
			err = -ERANGE;
			SSDFS_ERR("inline tree's pointer is empty\n");
			goto finish_process_inline_tree;
		}

		cur_dentry = &tree->inline_dentries[0];
		*start_hash = le64_to_cpu(cur_dentry->hash_code);

		if (dentries_count > SSDFS_INLINE_DENTRIES_COUNT) {
			err = -ERANGE;
			SSDFS_ERR("dentries_count %llu > max_value %u\n",
				  dentries_count,
				  SSDFS_INLINE_DENTRIES_COUNT);
			goto finish_process_inline_tree;
		}

		cur_dentry = &tree->inline_dentries[dentries_count - 1];
		*end_hash = le64_to_cpu(cur_dentry->hash_code);

finish_process_inline_tree:
		up_read(&tree->lock);
		break;

	case SSDFS_PRIVATE_DENTRIES_BTREE:
		err = ssdfs_btree_node_get_hash_range(search,
						      start_hash,
						      end_hash,
						      items_count);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get hash range: err %d\n",
				  err);
			goto finish_extract_hash_range;
		}
		break;

	default:
		SSDFS_ERR("invalid tree type %#x\n",
			  atomic_read(&tree->type));
		return -ERANGE;
	}

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("start_hash %llx, end_hash %llx, items_count %u\n",
		  *start_hash, *end_hash, *items_count);
#endif /* CONFIG_SSDFS_DEBUG */

finish_extract_hash_range:
	return err;
}

static
int ssdfs_dentries_tree_check_search_result(struct ssdfs_btree_search *search)
{
	size_t dentry_size = sizeof(struct ssdfs_dir_entry);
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

	buf_size = dentry_size * items_count;

	if (buf_size != search->result.raw_buf.size) {
		SSDFS_ERR("buf_size %zu != search->result.raw_buf.size %zu\n",
			  buf_size,
			  search->result.raw_buf.size);
		return -ERANGE;
	}

	return 0;
}

static
bool is_invalid_dentry(struct ssdfs_dir_entry *dentry)
{
	u8 name_len;
	bool is_invalid = false;

#ifdef CONFIG_SSDFS_DEBUG
	BUG_ON(!dentry);

	SSDFS_DBG("dentry_type %#x, file_type %#x, "
		  "flags %#x, name_len %u, "
		  "hash_code %llx, ino %llu\n",
		  dentry->dentry_type, dentry->file_type,
		  dentry->flags, dentry->name_len,
		  le64_to_cpu(dentry->hash_code),
		  le64_to_cpu(dentry->ino));
#endif /* CONFIG_SSDFS_DEBUG */

	switch (dentry->dentry_type) {
	case SSDFS_INLINE_DENTRY:
	case SSDFS_REGULAR_DENTRY:
		/* expected dentry type */
		break;

	default:
		is_invalid = true;
		SSDFS_ERR("invalid dentry type %#x\n",
			  dentry->dentry_type);
		goto finish_check;
	}

	if (dentry->file_type <= SSDFS_FT_UNKNOWN ||
	    dentry->file_type >= SSDFS_FT_MAX) {
		is_invalid = true;
		SSDFS_ERR("invalid file type %#x\n",
			  dentry->file_type);
		goto finish_check;
	}

	if (dentry->flags & ~SSDFS_DENTRY_FLAGS_MASK) {
		is_invalid = true;
		SSDFS_ERR("invalid set of flags %#x\n",
			  dentry->flags);
		goto finish_check;
	}

	name_len = dentry->name_len;

	if (name_len > SSDFS_MAX_NAME_LEN) {
		is_invalid = true;
		SSDFS_ERR("invalid name_len %u\n",
			  name_len);
		goto finish_check;
	}

	if (le64_to_cpu(dentry->hash_code) >= U64_MAX) {
		is_invalid = true;
		SSDFS_ERR("invalid hash_code\n");
		goto finish_check;
	}

	if (le64_to_cpu(dentry->ino) >= U32_MAX) {
		is_invalid = true;
		SSDFS_ERR("ino %llu is too huge\n",
			  le64_to_cpu(dentry->ino));
		goto finish_check;
	}

finish_check:
	if (is_invalid) {
		SSDFS_ERR("dentry_type %#x, file_type %#x, "
			  "flags %#x, name_len %u, "
			  "hash_code %llx, ino %llu\n",
			  dentry->dentry_type, dentry->file_type,
			  dentry->flags, dentry->name_len,
			  le64_to_cpu(dentry->hash_code),
			  le64_to_cpu(dentry->ino));
	}

	return is_invalid;
}

/*
 * The ssdfs_readdir() is called when the VFS needs
 * to read the directory contents.
 */
static int ssdfs_readdir(struct file *file, struct dir_context *ctx)
{
	struct inode *inode = file_inode(file);
	struct ssdfs_fs_info *fsi = SSDFS_FS_I(inode->i_sb);
	struct ssdfs_inode_info *ii = SSDFS_I(inode);
	struct qstr dot = QSTR_INIT(".", 1);
	u64 dot_hash;
	struct qstr dotdot = QSTR_INIT("..", 2);
	u64 dotdot_hash;
	struct ssdfs_shared_dict_btree_info *dict;
	struct ssdfs_btree_search *search;
	struct ssdfs_dir_entry *dentry;
	size_t dentry_size = sizeof(struct ssdfs_dir_entry);
	int private_flags;
	u64 start_hash = U64_MAX;
	u64 end_hash = U64_MAX;
	u64 hash = U64_MAX;
	u64 start_pos;
	u16 items_count;
	u64 ino;
	int i;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("file %p, ctx %p\n", file, ctx);
#endif /* CONFIG_SSDFS_DEBUG */

	if (ctx->pos < 0) {
		SSDFS_DBG("ctx->pos %lld\n", ctx->pos);
		return 0;
	}

#ifdef CONFIG_SSDFS_FS_ENCRYPTION
	err = fscrypt_prepare_readdir(inode);
	if (err)
		return err;
#endif /* CONFIG_SSDFS_FS_ENCRYPTION */

	dict = fsi->shdictree;
	if (!dict) {
		SSDFS_ERR("shared dictionary is absent\n");
		return -ERANGE;
	}

	dot_hash = ssdfs_generate_name_hash(&dot);
	dotdot_hash = ssdfs_generate_name_hash(&dotdot);

	private_flags = atomic_read(&ii->private_flags);

	if (private_flags & SSDFS_INODE_HAS_INLINE_DENTRIES ||
	    private_flags & SSDFS_INODE_HAS_DENTRIES_BTREE) {
		down_read(&ii->lock);
		if (!ii->dentries_tree)
			err = -ERANGE;
		up_read(&ii->lock);

		if (unlikely(err)) {
			SSDFS_WARN("dentries tree is absent\n");
			return -ERANGE;
		}
	} else {
		if (!S_ISDIR(inode->i_mode)) {
			SSDFS_WARN("this is not folder!!!\n");
			return -EINVAL;
		}

		down_read(&ii->lock);
		if (ii->dentries_tree)
			err = -ERANGE;
		up_read(&ii->lock);

		if (unlikely(err)) {
			SSDFS_WARN("dentries tree exists!!!!\n");
			return err;
		}
	}

	start_pos = ctx->pos;

	if (ctx->pos == 0) {
		down_read(&ii->lock);
		err = ssdfs_inode_by_name(inode, &dot, &ino);
		up_read(&ii->lock);

		if (unlikely(err)) {
			SSDFS_ERR("fail to find dentry: err %d\n", err);
			goto out;
		}

		if (!dir_emit_dot(file, ctx)) {
			err = -ERANGE;
			SSDFS_ERR("fail to emit dentry\n");
			goto out;
		}

		ctx->pos = 1;
	}

	if (ctx->pos == 1) {
		down_read(&ii->lock);
		err = ssdfs_inode_by_name(inode, &dotdot, &ino);
		up_read(&ii->lock);

		if (unlikely(err)) {
			SSDFS_ERR("fail to find dentry: err %d\n", err);
			goto out;
		}

		if (!dir_emit_dotdot(file, ctx)) {
			err = -ERANGE;
			SSDFS_ERR("fail to emit dentry\n");
			goto out;
		}

		ctx->pos = 2;
	}

	if (ctx->pos >= 2) {
		down_read(&ii->lock);
		err = ssdfs_dentries_tree_get_start_hash(ii->dentries_tree,
							 &start_hash);
		up_read(&ii->lock);

		if (err == -ENOENT) {
			err = 0;
			ctx->pos = 2;
			goto out;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to get start root hash: err %d\n", err);
			goto out;
		} else if (start_hash >= U64_MAX) {
			err = -ERANGE;
			SSDFS_ERR("invalid hash value\n");
			goto out;
		}

		ctx->pos = 2;
	}

	search = ssdfs_btree_search_alloc();
	if (!search) {
		err = -ENOMEM;
		SSDFS_ERR("fail to allocate btree search object\n");
		goto out;
	}

	do {
		ssdfs_btree_search_init(search);

#ifdef CONFIG_SSDFS_DEBUG
		SSDFS_DBG("ctx->pos %llu, start_hash %llx\n",
			  (u64)ctx->pos, start_hash);
#endif /* CONFIG_SSDFS_DEBUG */

		/* allow readdir() to be interrupted */
		if (fatal_signal_pending(current)) {
			err = -ERESTARTSYS;
			goto out_free;
		}
		cond_resched();

		down_read(&ii->lock);

		err = ssdfs_dentries_tree_find_leaf_node(ii->dentries_tree,
							 start_hash,
							 search);
		if (err == -ENODATA) {
#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("unable to find a leaf node: "
				  "hash %llx, err %d\n",
				  start_hash, err);
#endif /* CONFIG_SSDFS_DEBUG */
			goto finish_tree_processing;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to find a leaf node: "
				  "hash %llx, err %d\n",
				  start_hash, err);
			goto finish_tree_processing;
		}

		err = ssdfs_dentries_tree_node_hash_range(ii->dentries_tree,
							  search,
							  &start_hash,
							  &end_hash,
							  &items_count);
		if (unlikely(err)) {
			SSDFS_ERR("fail to get node's hash range: "
				  "err %d\n", err);
			goto finish_tree_processing;
		}

		if (items_count == 0) {
			err = -ENOENT;
			SSDFS_DBG("empty leaf node\n");
			goto finish_tree_processing;
		}

		if (start_hash > end_hash) {
			err = -ENOENT;
			goto finish_tree_processing;
		}

		err = ssdfs_dentries_tree_extract_range(ii->dentries_tree,
							0, items_count,
							search);
		if (unlikely(err)) {
			SSDFS_ERR("fail to extract the range: "
				  "items_count %u, err %d\n",
				  items_count, err);
			goto finish_tree_processing;
		}

finish_tree_processing:
		up_read(&ii->lock);

		if (err == -ENODATA) {
			err = 0;
			goto out_free;
		} else if (unlikely(err))
			goto out_free;

		err = ssdfs_dentries_tree_check_search_result(search);
		if (unlikely(err)) {
			SSDFS_ERR("corrupted search result: "
				  "err %d\n", err);
			goto out_free;
		}

		items_count = search->result.count;

		for (i = 0; i < items_count; i++) {
			u8 *start_ptr = (u8 *)search->result.raw_buf.place.ptr;

#ifdef CONFIG_SSDFS_DEBUG
			SSDFS_DBG("start_pos %llu, ctx->pos %llu\n",
				  start_pos, ctx->pos);
#endif /* CONFIG_SSDFS_DEBUG */

			dentry = (struct ssdfs_dir_entry *)(start_ptr +
							(i * dentry_size));
			hash = le64_to_cpu(dentry->hash_code);

			if (ctx->pos < start_pos) {
				if (dot_hash == hash || dotdot_hash == hash) {
					/* skip counting */
					continue;
				} else {
					ctx->pos++;
					continue;
				}
			}

			if (is_invalid_dentry(dentry)) {
				err = -EIO;
				SSDFS_ERR("found corrupted dentry\n");
				goto out_free;
			}

			if (dot_hash == hash || dotdot_hash == hash) {
				/*
				 * These items were created already.
				 * Simply skip the case.
				 */
			} else if (dentry->flags &
					SSDFS_DENTRY_HAS_EXTERNAL_STRING) {
				err = ssdfs_shared_dict_get_name(dict, hash,
							&search->name.string);
				if (unlikely(err)) {
					SSDFS_ERR("fail to extract the name: "
						  "hash %llx, err %d\n",
						  hash, err);
					goto out_free;
				}

#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("ctx->pos %llu, name %s, "
					  "name_len %zu, "
					  "ino %llu, hash %llx\n",
					  ctx->pos,
					  search->name.string.str,
					  search->name.string.len,
					  le64_to_cpu(dentry->ino),
					  hash);
#endif /* CONFIG_SSDFS_DEBUG */

				if (!dir_emit(ctx,
				    search->name.string.str,
				    search->name.string.len,
				    le64_to_cpu(dentry->ino),
				    ssdfs_filetype_table[dentry->file_type])) {
					/* stopped by some reason */
					err = 1;
					goto out_free;
				} else
					ctx->pos++;
			} else {
#ifdef CONFIG_SSDFS_DEBUG
				SSDFS_DBG("ctx->pos %llu, name %s, "
					  "name_len %u, "
					  "ino %llu, hash %llx\n",
					  ctx->pos,
					  dentry->inline_string,
					  dentry->name_len,
					  le64_to_cpu(dentry->ino),
					  hash);
				SSDFS_DBG("dentry %p, name %p\n",
					  dentry, dentry->inline_string);
#endif /* CONFIG_SSDFS_DEBUG */

				if (!dir_emit(ctx,
				    dentry->inline_string,
				    dentry->name_len,
				    le64_to_cpu(dentry->ino),
				    ssdfs_filetype_table[dentry->file_type])) {
					/* stopped by some reason */
					err = 1;
					goto out_free;
				} else
					ctx->pos++;
			}
		}

		if (hash != end_hash) {
			err = -ERANGE;
			SSDFS_ERR("hash %llx < end_hash %llx\n",
				  hash, end_hash);
			goto out_free;
		}

		start_hash = end_hash + 1;

		down_read(&ii->lock);
		err = ssdfs_dentries_tree_get_next_hash(ii->dentries_tree,
							search,
							&start_hash);
		up_read(&ii->lock);

		ssdfs_btree_search_forget_parent_node(search);
		ssdfs_btree_search_forget_child_node(search);

		if (err == -ENOENT) {
			err = 0;
			ctx->pos = U64_MAX;
			SSDFS_DBG("no more items in the folder\n");
			goto out_free;
		} else if (unlikely(err)) {
			SSDFS_ERR("fail to get next hash: err %d\n",
				  err);
			goto out_free;
		}
	} while (start_hash < U64_MAX);

out_free:
	ssdfs_btree_search_free(search);

out:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */
	return err;
}

/*
 * The ssdfs_tmpfile() is called by the open(2) system call with O_TMPFILE
 * to create a temporary file not linked into any directory.
 */
static int ssdfs_tmpfile(const struct mnt_idmap *idmap,
			 struct inode *dir, struct file *file,
			 umode_t mode)
{
	static const struct qstr empty_name = QSTR_INIT("", 0);
	struct inode *inode;
	int err = 0;

#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("dir %llu, mode %o\n", dir->i_ino, mode);
#endif /* CONFIG_SSDFS_DEBUG */

	if (unlikely(ssdfs_forced_shutdown(dir->i_sb)))
		return -EIO;

	inode = ssdfs_new_inode(idmap, dir, mode, &empty_name);
	if (IS_ERR(inode)) {
		err = PTR_ERR(inode);
		goto failed_tmpfile;
	}

	d_tmpfile(file, inode);
	mark_inode_dirty(inode);
	unlock_new_inode(inode);

failed_tmpfile:
#ifdef CONFIG_SSDFS_DEBUG
	SSDFS_DBG("finished\n");
#endif /* CONFIG_SSDFS_DEBUG */

	return finish_open_simple(file, err);
}

const struct inode_operations ssdfs_dir_inode_operations = {
	.create		= ssdfs_create,
	.lookup		= ssdfs_lookup,
	.link		= ssdfs_link,
	.unlink		= ssdfs_unlink,
	.symlink	= ssdfs_symlink,
	.mkdir		= ssdfs_mkdir,
	.rmdir		= ssdfs_rmdir,
	.mknod		= ssdfs_mknod,
	.rename		= ssdfs_rename,
	.getattr	= ssdfs_getattr,
	.setattr	= ssdfs_setattr,
	.listxattr	= ssdfs_listxattr,
	.get_inode_acl	= ssdfs_get_acl,
	.set_acl	= ssdfs_set_acl,
	.tmpfile	= ssdfs_tmpfile,
};

const struct file_operations ssdfs_dir_operations = {
	.read		= generic_read_dir,
	.iterate_shared	= ssdfs_readdir,
	.unlocked_ioctl	= ssdfs_ioctl,
	.fsync		= ssdfs_fsync,
	.llseek		= generic_file_llseek,
};
