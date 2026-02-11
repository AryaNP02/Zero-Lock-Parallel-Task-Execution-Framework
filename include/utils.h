#ifndef UTILS_H
#define UTILS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// file io
void* load_binary(const char *filename, size_t *size);
int save_binary(const char *filename, void *data, size_t size);

// hex
void bytes_to_hex(const unsigned char *bytes, size_t len, char *hex);
void hex_to_bytes(const char *hex, unsigned char *bytes, size_t *len);

#endif
