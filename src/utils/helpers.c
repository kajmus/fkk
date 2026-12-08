#include "helpers.h"
#include <time.h>

int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args){
    (void)level;
    return vfprintf(stderr, format, args);
}

uint64_t now_monotonic_ns(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * NSEC_PER_SEC + (uint64_t)ts.tv_nsec;
}