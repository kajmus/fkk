#include <getopt.h>
#include <stdio.h>
#include "cli.h"

static void guard_usage(FILE *out, const char *prog) {
    fprintf(out,
            "Usage: %s guard [options]\n\n"
            "Options:\n"
            "  -r, --rules FILE       Path to policy rules file\n"
            "  -n, --dry-run          Log violations without blocking\n"
            "  -v, --verbose          Enable verbose output\n"
            "  -h, --help             Show this help message\n",
            prog);
}

cli_status_t cmd_guard_parse(const char *prog, int argc, char **argv, struct app_config *cfg) {
    struct guard_opts *opts = &cfg->guard;
    (void)opts;
    static const struct option long_opts[] = {
        { "rules",   required_argument, NULL, 'r' },
        { "dry-run", no_argument,       NULL, 'n' },
        { "verbose", no_argument,       NULL, 'v' },
        { "help",    no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };

    optind = 0;
    int c;
    while ((c = getopt_long(argc, argv, "r:nvh", long_opts, NULL)) != -1) {
        switch (c) {
        case 'r':
            printf("NOT IMPLEMENTED\n");
            break;
        case 'n':
            printf("NOT IMPLEMENTED\n");
            break;
        case 'v':
            cfg->verbose = true;
            break;
        case 'h':
            guard_usage(stdout, prog);
            return CLI_EXIT;
        default:
            guard_usage(stderr, prog);
            return CLI_ERR;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "unexpected argument '%s'\n", argv[optind]);
        guard_usage(stderr, prog);
        return CLI_ERR;
    }

    return CLI_OK;
}