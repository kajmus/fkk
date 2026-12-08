#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "ops.h"

static const char *const op_names[FKK_OP_MAX] = {
    [FKK_OP_UNKNOWN]     = "other",
    [FKK_OP_OPEN_READ]   = "open_read",
    [FKK_OP_OPEN_WRITE]  = "open_write",
    [FKK_OP_OPEN_RDWR]   = "open_rdwr",
    [FKK_OP_CREATE]      = "create",
    [FKK_OP_UNLINK]      = "unlink",
    [FKK_OP_RENAME_FROM] = "rename_from",
    [FKK_OP_RENAME_TO]   = "rename_to",
    [FKK_OP_CHMOD]       = "chmod",
    [FKK_OP_CHOWN]       = "chown",
    [FKK_OP_LINK_FROM]   = "link_from",
    [FKK_OP_LINK_TO]     = "link_to",
    [FKK_OP_SYMLINK]     = "symlink",
    [FKK_OP_MKDIR]       = "mkdir",
    [FKK_OP_RMDIR]       = "rmdir",
    [FKK_OP_TRUNCATE]    = "truncate",
};

const char *op_to_str(uint32_t op) {
    if (op < FKK_OP_MAX && op_names[op])
        return op_names[op];
    return "other";
}

int parse_op_mask(const char *arg, uint32_t *mask) {
    static const struct { const char *name; uint32_t mask; } groups[] = {
        { "open",   FKK_OP_BIT(FKK_OP_OPEN_READ) | FKK_OP_BIT(FKK_OP_OPEN_WRITE)
                  | FKK_OP_BIT(FKK_OP_OPEN_RDWR) },
        { "rename", FKK_OP_BIT(FKK_OP_RENAME_FROM) | FKK_OP_BIT(FKK_OP_RENAME_TO) },
        { "link",   FKK_OP_BIT(FKK_OP_LINK_FROM) | FKK_OP_BIT(FKK_OP_LINK_TO) },
        { "all",    FKK_OP_MASK_ALL },
    };

    char *copy = strdup(arg);
    if (!copy) return -1;

    int ret = 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        bool found = false;

        for (uint32_t op = 1; op < FKK_OP_MAX && !found; op++) {
            if (op_names[op] && strcmp(tok, op_names[op]) == 0) {
                *mask |= FKK_OP_BIT(op);
                found = true;
            }
        }
        for (size_t g = 0; g < sizeof(groups) / sizeof(groups[0]) && !found; g++) {
            if (strcmp(tok, groups[g].name) == 0) {
                *mask |= groups[g].mask;
                found = true;
            }
        }
        if (!found) {
            fprintf(stderr, "unknown operation '%s' (see --help)\n", tok);
            ret = -1;
            break;
        }
    }
    free(copy);
    return ret;
}