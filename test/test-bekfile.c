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
 * Check a volume can be unlocked with a .BEK file, whose dataset lives outside
 * of the volume's metadata buffer, and that searching for a datum still never
 * goes past that buffer for the volume's own dataset.
 */
#include <assert.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dislocker/accesses/bek/bekfile.h"
#include "dislocker/encryption/encommon.h"
#include "dislocker/metadata/datums.h"
#include "dislocker/metadata/metadata.priv.h"
#include "dislocker/xstd/xstdlib.h"

#include "test.h"

#define KEY_SIZE      32
#define VMK_SIZE      (sizeof(datum_key_t) + KEY_SIZE)
#define EXTERNAL_SIZE (sizeof(datum_external_t) + sizeof(datum_key_t) + KEY_SIZE)
#define AES_CCM_SIZE  (sizeof(datum_aes_ccm_t) + VMK_SIZE)

/* Makes the metadata's size a multiple of 16, as it's stored divided by 16 */
#define PADDING       28

#pragma pack (1)
/* What's in a .BEK file */
typedef struct
{
	bitlocker_dataset_t dataset;
	datum_external_t external;
	datum_key_t key;
	uint8_t key_data[KEY_SIZE];
} bek_t;

/* The volume's metadata, `information' ends with the dataset's header */
typedef struct
{
	bitlocker_information_t information;
	datum_vmk_t vmk;
	datum_aes_ccm_t aes_ccm;
	uint8_t encrypted_vmk[VMK_SIZE];
	uint8_t padding[PADDING];
} volume_metadata_t;
#pragma pack ()

static_assert(
	sizeof(volume_metadata_t) % 16 == 0,
	"The metadata's size can't be stored divided by 16"
);

static const guid_t key_guid = {
	0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
	0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
};

/*
 * AES-256-CCM test vector, not generated with dislocker: the key is made of
 * 0x42, the nonce of 0x24, and the plaintext is the datum built by
 * expected_vmk()
 */
static const uint8_t encrypted_vmk[VMK_SIZE] = {
	0x0c, 0xaa, 0x54, 0xae, 0x3d, 0x55, 0x96, 0xd6, 0xd3, 0x3f, 0x02,
	0x7d, 0x90, 0x56, 0x71, 0x19, 0xf6, 0xdd, 0xd5, 0xbd, 0xee, 0x28,
	0x19, 0xfe, 0x19, 0x0a, 0xd5, 0x8b, 0x56, 0x36, 0xd8, 0xc5, 0x28,
	0x7a, 0x81, 0x40, 0x77, 0x3f, 0xe5, 0xd2, 0x63, 0x28, 0x11, 0xa9
};
static const uint8_t vmk_mac[16] = {
	0xa4, 0x6b, 0x4d, 0xc2, 0x7a, 0xa7, 0xd9, 0xa4,
	0x8d, 0x9a, 0x7c, 0x46, 0x2b, 0x26, 0x61, 0x62
};


static datum_header_safe_t datum_header(size_t size,
	dis_datums_entry_type_t entry_type, dis_datums_value_type_t value_type)
{
	datum_header_safe_t header;

	header.datum_size   = (uint16_t)size;
	header.entry_type   = entry_type;
	header.value_type   = value_type;
	header.error_status = 1;

	return header;
}

static bitlocker_dataset_t dataset_header(size_t size)
{
	bitlocker_dataset_t dataset;
	memset(&dataset, 0, sizeof(dataset));

	dataset.size        = (uint32_t)size;
	dataset.unknown1    = 1;
	dataset.header_size = sizeof(dataset);
	dataset.copy_size   = (uint32_t)size;

	return dataset;
}

static bek_t new_bek(void)
{
	bek_t bek;
	memset(&bek, 0, sizeof(bek));

	bek.dataset         = dataset_header(sizeof(bek));
	bek.external.header = datum_header(EXTERNAL_SIZE, DATUMS_ENTRY_STARTUP_KEY,
	                                   DATUMS_VALUE_EXTERNAL_KEY);
	memcpy(bek.external.guid, key_guid, sizeof(key_guid));
	bek.key.header      = datum_header(sizeof(datum_key_t) + KEY_SIZE,
	                                   DATUMS_ENTRY_UNKNOWN1, DATUMS_VALUE_KEY);
	bek.key.algo        = EXTERN_KEY;
	memset(bek.key_data, 0x42, sizeof(bek.key_data));

	return bek;
}

static volume_metadata_t new_volume_metadata(void)
{
	volume_metadata_t volume;
	memset(&volume, 0, sizeof(volume));

	/* From Windows 7 on, the size is stored divided by 16 */
	volume.information.version = V_SEVEN;
	volume.information.size    = (uint16_t)(sizeof(volume) >> 4);
	volume.information.dataset = dataset_header(
		sizeof(volume) - offsetof(bitlocker_information_t, dataset));

	volume.vmk.header     = datum_header(sizeof(datum_vmk_t) + AES_CCM_SIZE,
	                                     DATUMS_ENTRY_VMK, DATUMS_VALUE_VMK);
	memcpy(volume.vmk.guid, key_guid, sizeof(key_guid));
	volume.aes_ccm.header = datum_header(AES_CCM_SIZE, DATUMS_ENTRY_UNKNOWN1,
	                                     DATUMS_VALUE_AES_CCM);
	memset(volume.aes_ccm.nonce, 0x24, sizeof(volume.aes_ccm.nonce));
	memcpy(volume.aes_ccm.mac, vmk_mac, sizeof(vmk_mac));
	memcpy(volume.encrypted_vmk, encrypted_vmk, sizeof(encrypted_vmk));

	return volume;
}

static void expected_vmk(uint8_t vmk[VMK_SIZE])
{
	datum_key_t key;
	memset(&key, 0, sizeof(key));

	key.header = datum_header(VMK_SIZE, DATUMS_ENTRY_UNKNOWN1, DATUMS_VALUE_KEY);
	key.algo   = VMK;

	memcpy(vmk, &key, sizeof(key));
	for(size_t i = 0; i < KEY_SIZE; ++i)
		vmk[sizeof(key) + i] = (uint8_t)i;
}


/**
 * Write the BEK file to disk, and unlock the volume with it
 *
 * @param vmk The VMK's datum found, zeroed on error
 * @return What get_vmk_from_bekfile2() returned, or FALSE on error
 */
static int unlock(const bek_t* bek, volume_metadata_t* volume,
	uint8_t vmk[VMK_SIZE])
{
	char path[] = "/tmp/dislocker-bek-XXXXXX";
	struct _dis_metadata metadata;
	void* vmk_datum = NULL;
	int result = FALSE;

	memset(vmk, 0, VMK_SIZE);
	memset(&metadata, 0, sizeof(metadata));
	metadata.information = &volume->information;
	metadata.dataset     = &volume->information.dataset;

	int fd = mkstemp(path);
	if(fd < 0)
	{
		perror("mkstemp");
		return FALSE;
	}

	if(write(fd, bek, sizeof(*bek)) == (ssize_t)sizeof(*bek))
		result = get_vmk_from_bekfile2(&metadata, path, &vmk_datum);

	close(fd);
	unlink(path);

	if(result == TRUE && vmk_datum)
	{
		memcpy(vmk, vmk_datum, VMK_SIZE);
		dis_free(vmk_datum);
	}

	return result;
}

#define CHECK_INT(found_value, expected_value) \
	do { \
		int found    = (found_value); \
		int expected = (expected_value); \
		CHECK_BUFFERS(&found, &expected, sizeof(found), sizeof(expected)); \
	} while(0)


/* Issue #379 */
static void test_unlock_with_bekfile(void)
{
	/*
	 * Not on the stack, so as to be before the BEK file's dataset, which is on
	 * the heap, like in the issue
	 */
	static volume_metadata_t volume;
	bek_t bek = new_bek();
	uint8_t vmk[VMK_SIZE];
	uint8_t expected_datum[VMK_SIZE];

	volume = new_volume_metadata();
	expected_vmk(expected_datum);

	CHECK_INT(unlock(&bek, &volume, vmk), TRUE);
	CHECK_STATIC_BUFFERS(vmk, expected_datum);
}

/* The BEK file is one of another volume */
static void test_unlock_with_wrong_bekfile(void)
{
	static volume_metadata_t volume;
	bek_t bek = new_bek();
	uint8_t vmk[VMK_SIZE];

	volume = new_volume_metadata();
	bek.external.guid[0] ^= 0xff;

	CHECK_INT(unlock(&bek, &volume, vmk), FALSE);
}

/**
 * Search for the external key's datum in a BEK dataset put right before or
 * right after the metadata buffer
 */
static int find_in_external_dataset(int is_bek_first)
{
	static struct
	{
		bek_t before;
		volume_metadata_t volume;
		bek_t after;
	} memory;
	struct _dis_metadata metadata;
	bek_t* bek = is_bek_first ? &memory.before : &memory.after;
	void* datum = NULL;

	memset(&memory, 0, sizeof(memory));
	memset(&metadata, 0, sizeof(metadata));
	memory.volume = new_volume_metadata();
	*bek          = new_bek();

	metadata.information = &memory.volume.information;
	metadata.dataset     = &bek->dataset;

	return get_next_datum(&metadata, UINT16_MAX, DATUMS_VALUE_EXTERNAL_KEY,
	                      NULL, &datum) == TRUE &&
	       datum == (void*)&bek->external;
}

/* Issue #379, wherever the allocator puts the BEK file's dataset */
static void test_external_dataset_after_metadata(void)
{
	CHECK_INT(find_in_external_dataset(FALSE), TRUE);
}

static void test_external_dataset_before_metadata(void)
{
	CHECK_INT(find_in_external_dataset(TRUE), TRUE);
}

/* A volume's dataset can't make the search leave the metadata buffer */
static void test_volume_dataset_is_bounded(void)
{
	static volume_metadata_t volume;
	struct _dis_metadata metadata;
	void* datum = NULL;

	volume = new_volume_metadata();
	memset(&metadata, 0, sizeof(metadata));
	metadata.information = &volume.information;
	metadata.dataset     = &volume.information.dataset;

	/* The buffer now ends before the VMK's datum, but the dataset doesn't */
	volume.information.size = sizeof(bitlocker_information_t) >> 4;

	CHECK_INT(get_next_datum(&metadata, DATUMS_ENTRY_VMK, DATUMS_VALUE_VMK,
	                         NULL, &datum), FALSE);
}

int main(void)
{
	ADD_TEST(test_unlock_with_bekfile);
	ADD_TEST(test_unlock_with_wrong_bekfile);
	ADD_TEST(test_external_dataset_after_metadata);
	ADD_TEST(test_external_dataset_before_metadata);
	ADD_TEST(test_volume_dataset_is_bounded);

	printf("--- Statistics ---\n");
	printf("Total: %d\n", _tests);
	printf("Pass:  %d\n", _tests - _failures);
	printf("Fail:  %d\n", _failures);
	printf("-------------------\n");

	return _failures & 0xFF;
}
