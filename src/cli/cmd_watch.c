#include <getopt.h>
#include <stdio.h>
#include <string.h>
#include "../utils/ops.h"
#include "../utils/parse.h"
#include "../utils/cgroup.h"
#include "cli.h"

static void watch_usage(FILE *out, const char *prog) {
    fprintf(out,
            "Usage: %s watch [options]\n\n"
            "Options:\n"
            "  -p, --pid N            Only this process (TGID)\n"
            "  -u, --uid N|NAME       Only this user (real UID or login name)\n"
            "  -c, --comm NAME        Only processes with this name (max %d chars)\n"
            "  -g, --cgroup-path DIR  Only this cgroup and its children\n"
            "  -P, --path-prefix DIR  Only files under DIR (absolute; repeatable)\n"
            "  -o, --op LIST          Comma-separated options example: -o chmod,open\n"
            "                         LIST: all, open, open_read, open_write, open_rdwr,\n"
            "                         create,unlink,rename_from,rename_to,chmod,chown,\n"
            "                         link_from,link_to,symlink,mkdir,rmdir,truncate\n"
            "  -v, --verbose          Enable verbose output\n"
            "  -h, --help             Show this help message\n",
            prog, TASK_COMM_LEN - 1);
}

static int add_prefix(struct watch_opts *o, const char *p) {
    if (o->n_prefixes >= WATCH_MAX_PREFIXES) {
        fprintf(stderr, "at most %d --path-prefix options are allowed\n", WATCH_MAX_PREFIXES);
        return -1;
    }
    int idx = o->n_prefixes;
    if (normalize_abs_path(p, o->prefix[idx], MAX_PATH_LEN, &o->prefix_len[idx]) != 0) {
        fprintf(stderr, "invalid or too long --path-prefix: '%s'\n", p);
        return -1;
    }
    o->n_prefixes++;
    return 0;
}

cli_status_t cmd_watch_parse(const char *prog, int argc, char **argv, struct app_config *cfg) {
    struct watch_opts *opts = &cfg->watch;
    opts->n_uids = 0;
    opts->op_mask = FKK_OP_MASK_ALL;
    bool op_given = false;

    static const struct option long_opts[] = {
        { "pid",         required_argument, NULL, 'p' },
        { "uid",         required_argument, NULL, 'u' },
        { "comm",        required_argument, NULL, 'c' },
        { "cgroup-path", required_argument, NULL, 'g'},
        { "path-prefix", required_argument, NULL, 'P' },
        { "op",          required_argument, NULL, 'o' },
        { "verbose",     no_argument,       NULL, 'v' },
        { "help",        no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };

    optind = 0;
    int c;
    while ((c = getopt_long(argc, argv, "p:u:c:g:P:o:vh", long_opts, NULL)) != -1) {
        switch (c) {
        case 'p':
            if (parse_u32(optarg, &opts->pid) != 0 || opts->pid == 0) {
                fprintf(stderr, "bad --pid '%s'\n", optarg);
                return CLI_ERR;
            }
            break;
        case 'u':
            if (opts->n_uids >= FKK_MAX_UIDS) {
                fprintf(stderr, "at most %d --uid options are allowed\n", FKK_MAX_UIDS);
                return CLI_ERR;
            }
            if (parse_uid(optarg, &opts->uids[opts->n_uids]) != 0) {
                fprintf(stderr, "bad --uid '%s' (number or existing user)\n", optarg);
                return CLI_ERR;
            }
            opts->n_uids++;
            break;
        case 'c':
            if (strlen(optarg) >= TASK_COMM_LEN)
                fprintf(stderr, "note: --comm is cut to %d characters\n", TASK_COMM_LEN - 1);
            snprintf(opts->comm, sizeof(opts->comm), "%s", optarg);
            opts->comm_set = true;
            break;
        case 'g':
            int valid = validate_cgroup_path(optarg);
            if (valid != 0) {
                fprintf(stderr, "bad --cgroup-path '%s' (path requires %s)\n", optarg, CGROUP_MOUNT);
                return CLI_ERR;
            }
            snprintf(opts->cgroup_path, sizeof(opts->cgroup_path), "%s", optarg);
            opts->cgroup_set = true;
            break;
        case 'P':
            if (add_prefix(opts, optarg) != 0)
                return CLI_ERR;
            break;
        case 'o':
            if (!op_given) {
                opts->op_mask = 0;
                op_given = true;
            }
            if (parse_op_mask(optarg, &opts->op_mask) != 0)
                return CLI_ERR;
            break;
        case 'v':
            cfg->verbose = true;
            break;
        case 'h':
            watch_usage(stdout, prog);
            return CLI_EXIT;
        default:
            watch_usage(stderr, prog);
            return CLI_ERR;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "unexpected argument '%s'\n", argv[optind]);
        watch_usage(stderr, prog);
        return CLI_ERR;
    }

    return CLI_OK;
}