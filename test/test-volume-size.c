/* -*- coding: utf-8 -*- */
/* -*- mode: c -*- */
/*
 * Dislocker -- enables to read/write on BitLocker encrypted partitions under
 * Linux
 * Copyright (C) 2026  Romain Coltel, Hervé Schauer Consultants
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
 * USA.
 */

/*
 * Check the volume's size prepare_crypt() ends up with, on a sparse disk whose
 * only content is the encrypted filesystem's VBR.
 */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dislocker/dislocker.priv.h"
#include "dislocker/encryption/encrypt.h"
#include "dislocker/inouts/prepare.h"
#include "dislocker/return_values.h"

#include "test.h"

#define SECTOR_SIZE   512
#define PART_OFFSET   65536
#define BACKUP_OFFSET 0x10000
#define MIB           ((uint64_t)1024 * 1024)

/* Sizes of the BitLocker partition before and after it was shrunk */
#define OLD_SIZE      (64 * MIB)
#define SHRUNK_SIZE   (48 * MIB)

typedef struct
{
	/* What's in the metadata */
	uint64_t metadata_size;
	/* Number of bytes readable from the partition's offset */
	uint64_t readable_size;
	dis_metadata_state_t state;
	/* The decrypted VBR */
	volume_header_t vbr;
} volume_t;


static volume_header_t ntfs_vbr(uint64_t partition_size)
{
	volume_header_t vbr;
	memset(&vbr, 0, sizeof(vbr));

	memcpy(vbr.signature, "NTFS    ", sizeof(vbr.signature));
	vbr.sector_size = SECTOR_SIZE;
	/* NTFS doesn't count its backup boot sector */
	vbr.nb_sectors_64b = partition_size / SECTOR_SIZE - 1;
	vbr.boot_partition_identifier = 0xaa55;

	return vbr;
}


/**
 * Write the volume to a temporary file, and run prepare_crypt() on it
 *
 * @return The volume's size found, or 0 on error
 */
static uint64_t detect_size(const volume_t* volume)
{
	uint8_t fvek[32];
	uint8_t plain[SECTOR_SIZE];
	uint8_t encrypted[SECTOR_SIZE];
	volume_header_t fve_header;
	bitlocker_information_t information;
	struct _dis_metadata metadata;
	struct _dis_ctx ctx;
	uint64_t found = 0;

	memset(&fve_header, 0, sizeof(fve_header));
	memset(&information, 0, sizeof(information));
	memset(&metadata, 0, sizeof(metadata));
	memset(&ctx, 0, sizeof(ctx));
	memset(fvek, 0x42, sizeof(fvek));
	memset(fvek + 16, 0x24, 16);

	FILE* disk = tmpfile();
	if(!disk)
	{
		perror("tmpfile");
		return 0;
	}

	fve_header.sector_size          = SECTOR_SIZE;
	information.version             = V_SEVEN;
	information.curr_state          = volume->state;
	information.encrypted_volume_size = volume->metadata_size;
	information.boot_sectors_backup = BACKUP_OFFSET;
	information.nb_backup_sectors   = 16;
	metadata.volume_header          = &fve_header;
	metadata.information            = &information;

	ctx.metadata          = &metadata;
	ctx.cfg.offset        = PART_OFFSET;
	ctx.io_data.volume_fd = fileno(disk);
	ctx.io_data.crypt     = dis_crypt_new(SECTOR_SIZE, AES_XTS_128);

	memcpy(plain, &volume->vbr, sizeof(plain));

	if(dis_crypt_set_fvekey(ctx.io_data.crypt, AES_XTS_128, fvek) == DIS_RET_SUCCESS &&
	   encrypt_sector(ctx.io_data.crypt, plain, BACKUP_OFFSET, encrypted) &&
	   ftruncate(fileno(disk), (off_t)(PART_OFFSET + volume->readable_size)) == 0 &&
	   pwrite(fileno(disk), encrypted, sizeof(encrypted),
	          PART_OFFSET + BACKUP_OFFSET) == (ssize_t)sizeof(encrypted) &&
	   prepare_crypt(&ctx) == DIS_RET_SUCCESS)
	{
		found = ctx.io_data.volume_size;
	}

	dis_crypt_destroy(ctx.io_data.crypt);
	fclose(disk);

	return found;
}

#define CHECK_SIZE(volume, expected_size) \
	do { \
		uint64_t found    = detect_size(volume); \
		uint64_t expected = (expected_size); \
		CHECK_BUFFERS(&found, &expected, sizeof(found), sizeof(expected)); \
	} while(0)


static volume_t encrypted_volume(void)
{
	volume_t volume;

	volume.metadata_size = OLD_SIZE;
	volume.readable_size = OLD_SIZE;
	volume.state         = METADATA_STATE_ENCRYPTED;
	volume.vbr           = ntfs_vbr(OLD_SIZE);

	return volume;
}

static void test_never_resized(void)
{
	volume_t volume = encrypted_volume();

	CHECK_SIZE(&volume, OLD_SIZE);
}

/* The whole disk is opened, there are other partitions after this one */
static void test_never_resized_whole_disk(void)
{
	volume_t volume = encrypted_volume();
	volume.readable_size = 2 * OLD_SIZE;

	CHECK_SIZE(&volume, OLD_SIZE);
}

/* Issue #384 */
static void test_shrunk_whole_disk(void)
{
	volume_t volume = encrypted_volume();
	volume.readable_size = 2 * OLD_SIZE;
	volume.vbr           = ntfs_vbr(SHRUNK_SIZE);

	CHECK_SIZE(&volume, SHRUNK_SIZE);
}

/* Issue #380 */
static void test_shrunk_disk_smaller_than_metadata(void)
{
	volume_t volume = encrypted_volume();
	volume.readable_size = SHRUNK_SIZE + 8 * MIB;
	volume.vbr           = ntfs_vbr(SHRUNK_SIZE);

	CHECK_SIZE(&volume, SHRUNK_SIZE);
}

static void test_shrunk_partition_only(void)
{
	volume_t volume = encrypted_volume();
	volume.readable_size = SHRUNK_SIZE;
	volume.vbr           = ntfs_vbr(SHRUNK_SIZE);

	CHECK_SIZE(&volume, SHRUNK_SIZE);
}

/* e.g. a truncated image */
static void test_everything_bigger_than_readable(void)
{
	volume_t volume = encrypted_volume();
	volume.readable_size = SHRUNK_SIZE;

	CHECK_SIZE(&volume, SHRUNK_SIZE);
}

/* The filesystem never makes the volume bigger than the metadata says */
static void test_filesystem_bigger_than_metadata(void)
{
	volume_t volume = encrypted_volume();
	volume.metadata_size = SHRUNK_SIZE;

	CHECK_SIZE(&volume, SHRUNK_SIZE);
}

/* exFAT zeroes the fields NTFS and FAT use to describe the volume's size */
static void test_exfat(void)
{
	volume_t volume = encrypted_volume();
	volume.readable_size = 2 * OLD_SIZE;
	memset(&volume.vbr, 0, sizeof(volume.vbr));
	memcpy(volume.vbr.signature, "EXFAT   ", sizeof(volume.vbr.signature));
	volume.vbr.boot_partition_identifier = 0xaa55;

	CHECK_SIZE(&volume, OLD_SIZE);
}

static void test_fat32(void)
{
	volume_t volume = encrypted_volume();
	volume.readable_size = 2 * OLD_SIZE;
	memset(&volume.vbr, 0, sizeof(volume.vbr));
	memcpy(volume.vbr.signature, "MSDOS5.0", sizeof(volume.vbr.signature));
	volume.vbr.sector_size    = SECTOR_SIZE;
	volume.vbr.nb_sectors_32b = (uint32_t)(SHRUNK_SIZE / SECTOR_SIZE);
	volume.vbr.boot_partition_identifier = 0xaa55;

	CHECK_SIZE(&volume, SHRUNK_SIZE);
}

/* A first sector which isn't a VBR must not be used to get a size */
static void test_invalid_vbr(void)
{
	volume_t volume = encrypted_volume();
	volume.readable_size = 2 * OLD_SIZE;
	memset(&volume.vbr, 0x11, sizeof(volume.vbr));

	CHECK_SIZE(&volume, OLD_SIZE);
}

int main(void)
{
	ADD_TEST(test_never_resized);
	ADD_TEST(test_never_resized_whole_disk);
	ADD_TEST(test_shrunk_whole_disk);
	ADD_TEST(test_shrunk_disk_smaller_than_metadata);
	ADD_TEST(test_shrunk_partition_only);
	ADD_TEST(test_everything_bigger_than_readable);
	ADD_TEST(test_filesystem_bigger_than_metadata);
	ADD_TEST(test_exfat);
	ADD_TEST(test_fat32);
	ADD_TEST(test_invalid_vbr);

	printf("--- Statistics ---\n");
	printf("Total: %d\n", _tests);
	printf("Pass:  %d\n", _tests - _failures);
	printf("Fail:  %d\n", _failures);
	printf("-------------------\n");

	return _failures & 0xFF;
}
