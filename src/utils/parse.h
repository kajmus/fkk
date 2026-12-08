#ifndef UTILS_PARSE_H
#define UTILS_PARSE_H

#include <stddef.h>
#include <stdint.h>

int parse_u32(const char *s, uint32_t *out);
int parse_uid(const char *s, uint32_t *out);
int normalize_abs_path(const char *in, char *out, size_t out_cap, size_t *out_len);

#endif