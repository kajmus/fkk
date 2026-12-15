#ifndef CLI_H
#define CLI_H

#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
#include "../common/limits.h"    
#include "../common/event.h"     


typedef enum {
    CLI_OK = 0,
    CLI_EXIT = 1,
    CLI_ERR = -1,
} cli_status_t;

typedef enum {
    MODE_NONE = 0,
    MODE_WATCH,
    MODE_GUARD
} app_mode_t;


struct watch_opts {
    uint32_t pid;
    size_t n_uids;
    uint32_t uids[FKK_MAX_UIDS];
    uint32_t op_mask;
    bool     comm_set;
    char     comm[TASK_COMM_LEN];
    int      n_prefixes;
    size_t   prefix_len[WATCH_MAX_PREFIXES];
    char     prefix[WATCH_MAX_PREFIXES][MAX_PATH_LEN];
    bool     cgroup_set;
    char     cgroup_path[PATH_MAX];
};

struct guard_opts{
    uint32_t pid;
};

struct app_config {
    app_mode_t mode;
    bool verbose;
    union {
        struct watch_opts watch;
        struct guard_opts guard;
    };
};

cli_status_t cli_parse(int argc, char **argv, struct app_config *cfg);
cli_status_t cmd_watch_parse(const char *prog, int argc, char **argv, struct app_config *cfg);
cli_status_t cmd_guard_parse(const char *prog, int argc, char **argv, struct app_config *cfg);

#endif