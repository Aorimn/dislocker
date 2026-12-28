# Dislocker -- enables to read/write on BitLocker encrypted partitions under
# Linux
# Copyright (C) 2026 Arm Ltd
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
# USA.

add_executable(crypto_tests
  test-crypto.c
)

target_link_libraries(crypto_tests PRIVATE ${PROJECT_NAME} dislocker_crypto_backend)

add_test(NAME crypto_tests COMMAND crypto_tests)

add_executable(volume_size_tests
  test-volume-size.c
)

# The library's private structures are used, they have to be the same on both sides
target_compile_definitions(volume_size_tests PRIVATE _FILE_OFFSET_BITS=64)
target_link_libraries(volume_size_tests PRIVATE ${PROJECT_NAME} dislocker_crypto_backend)

add_test(NAME volume_size_tests COMMAND volume_size_tests)

add_executable(bekfile_tests
  test-bekfile.c
)

# The library's private structures are used, they have to be the same on both sides
target_compile_definitions(bekfile_tests PRIVATE _FILE_OFFSET_BITS=64)
target_link_libraries(bekfile_tests PRIVATE ${PROJECT_NAME} dislocker_crypto_backend)

add_test(NAME bekfile_tests COMMAND bekfile_tests)
