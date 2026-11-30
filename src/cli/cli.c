#include <getopt.h>
#include <stdio.h>
#include <string.h>
#include "cli.h"

#define APP_VERSION "0.1.0"

static void print_global_help(const char *prog) {
    printf("Usage: %s [global-options] <command> [command-options]\n\n"
           "Commands:\n"
           "  watch              Stream and filter filesystem events\n"
           "  guard              Enforce filesystem access policies\n\n"
           "Global options:\n"
           "  -v, --verbose      Enable verbose output\n"
           "  -V, --version      Print version and exit\n"
           "  -h, --help         Show this help message\n\n"
           "Run '%s <command> --help' for command-specific options.\n",
           prog, prog);
}

cli_status_t cli_parse(int argc, char **argv, struct app_config *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    const char *prog = (argc > 0 && argv[0]) ? argv[0] : "fkk";

    static const struct option global_opts[] = {
        { "verbose", no_argument, NULL, 'v' },
        { "version", no_argument, NULL, 'V' },
        { "help",    no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 }
    };

    optind = 0;
    int opt;
    while ((opt = getopt_long(argc, argv, "+vqVh", global_opts, NULL)) != -1) {
        switch (opt) {
        case 'v':
            cfg->verbose = true;
            break;
        case 'V':
            printf("%s %s\n", prog, APP_VERSION);
            return CLI_EXIT;
        case 'h':
            print_global_help(prog);
            return CLI_EXIT;
        default:
            print_global_help(prog);
            return CLI_ERR;
        }
    }

    if (optind >= argc) {
        fprintf(stderr, "error: missing command\n\n");
        print_global_help(prog);
        return CLI_ERR;
    }

    const char *cmd = argv[optind];
    int sub_argc = argc - optind;
    char **sub_argv = argv + optind;

    if (strcmp(cmd, "watch") == 0) {
        cfg->mode = MODE_WATCH;
        return cmd_watch_parse(prog, sub_argc, sub_argv, cfg);
    }
    if (strcmp(cmd, "guard") == 0) {
        cfg->mode = MODE_GUARD;
        return cmd_guard_parse(prog, sub_argc, sub_argv, cfg);
    }

    fprintf(stderr, "error: unknown command '%s'\n\n", cmd);
    print_global_help(prog);
    return CLI_ERR;
}