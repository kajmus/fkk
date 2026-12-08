#include <stdbool.h>
#include "cli/cli.h"
#include "common/event.h"
#include "modes/modes.h"
// #include "modes/guard.h"

int main(int argc, char **argv) {
    struct app_config cfg;
    cli_status_t st = cli_parse(argc, argv, &cfg);
    if (st == CLI_EXIT) return 0;
    if (st == CLI_ERR)  return 1;

    switch (cfg.mode) {
        case MODE_WATCH:
            return mode_watch(&cfg);

        case MODE_GUARD:
            break;

        default:
            return 1;
    }

    return 0;
}
