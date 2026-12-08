
#include <bpf/libbpf.h>

#define NSEC_PER_SEC            1000000000ULL
#define DROP_CHECK_INTERVAL_NS  (1 * NSEC_PER_SEC)


int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args);
uint64_t now_monotonic_ns(void);