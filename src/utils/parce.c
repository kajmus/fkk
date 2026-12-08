#include <errno.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/event.h"
#include "parse.h"

int parse_u32(const char *s, uint32_t *out) {
    if (!s || *s == '\0' || *s == '-') return -1;
    char *end;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno || end == s || *end != '\0' || v > UINT32_MAX)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

int parse_uid(const char *s, uint32_t *out) {
    if (parse_u32(s, out) == 0)
        return *out == FKK_ANY_UID ? -1 : 0;

    struct passwd *pw = getpwnam(s);
    if (!pw) return -1;
    *out = pw->pw_uid;
    return 0;
}

int normalize_abs_path(const char *in, char *out, size_t out_cap, size_t *out_len) {
    size_t len = strlen(in);
    if (len == 0 || in[0] != '/' || len >= out_cap)
        return -1;

    while (len > 1 && in[len - 1] == '/')
        len--;

    memcpy(out, in, len);
    out[len] = '\0';
    if (out_len) *out_len = len;
    return 0;
}