/*
 * ORIGINAL CODE (commented out for reference - do not remove)
 * This block contains the previous version of modes/watch.c.
 */
/*
// #define _POSIX_C_SOURCE 199309L
#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <signal.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>

#include <bpf/libbpf.h>
#include "../bpf/watch.skel.h"

#include "../modes/modes.h"
#include "../common/event.h"

#define NSEC_PER_SEC (1000000000ULL) // 1 second
#define DROP_CHECK_INTERVAL_NS (1 * NSEC_PER_SEC)
static volatile sig_atomic_t stop_program = 0;


static void sig_handler(int signo) {
    // printf("\n[INFO] signal recived %d\n", signo);
(void)signo;
    stop_program = 1;
}

static uint64_t now_monotonic_ns(void){
struct timespec ts;
clock_gettime(CLOCK_MONOTONIC, &ts);
return (uint64_t)ts.tv_sec * NSEC_PER_SEC + (uint64_t)ts.tv_nsec;
}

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

static const char *op_to_str(uint32_t op){
if (op < FKK_OP_MAX && op_names[op])
return op_names[op];
return "other";
}

struct watch_ctx {
const struct bpf_map *drops_map;
int num_cpus;
uint64_t *percpu_buf;
size_t percpu_buf_sz;
uint64_t prev_drops[FKK_OP_MAX];
uint64_t total_drops_seen;
uint64_t last_check_ns;
uint64_t events_in_batch;
};

static int drop_tracker_init(struct watch_ctx *ctx, const struct bpf_map *drops_map){
    if (!drops_map) return -1;

int n = libbpf_num_possible_cpus();
if (n <= 0) {
fprintf(stderr, "[ERROR] libbpf_num_possible_cpus failed: %d\n", n);
return -1;
}

ctx->percpu_buf = calloc((size_t)n, sizeof(uint64_t));
if (!ctx->percpu_buf) {
perror("calloc percpu_buf");
return -1;
}

ctx->drops_map = drops_map;
ctx->num_cpus = n;
ctx->percpu_buf_sz = (size_t)n * sizeof(uint64_t);
ctx->last_check_ns = now_monotonic_ns();
return 0;
}

static void drop_tracker_free(struct watch_ctx *ctx){
free(ctx->percpu_buf);
ctx->percpu_buf = NULL;
}

static void check_drops(struct watch_ctx *ctx, bool force){
// force is for exiting
    if (!ctx->drops_map || !ctx->percpu_buf)
return;

    uint64_t now = now_monotonic_ns();
    if (!force && (now - ctx->last_check_ns) < DROP_CHECK_INTERVAL_NS)
return;

    double elapsed_s = (double)(now - ctx->last_check_ns) / 1e9;
    ctx->last_check_ns = now;

    uint64_t deltas[FKK_OP_MAX] = { 0 };
    uint64_t delta_total = 0;

    for (uint32_t op = 0; op < FKK_OP_MAX; op++) {
        int err = bpf_map__lookup_elem(
            ctx->drops_map,
            &op, sizeof(op),
            ctx->percpu_buf, ctx->percpu_buf_sz,
            0);
        if (err != 0) continue;

        uint64_t current_sum = 0;
        for (int cpu = 0; cpu < ctx->num_cpus; cpu++)
            current_sum += ctx->percpu_buf[cpu];

        uint64_t delta = current_sum - ctx->prev_drops[op];
        ctx->prev_drops[op] = current_sum;

        deltas[op] = delta;
        delta_total += delta;
    }

    if (delta_total > 0) {
        ctx->total_drops_seen += delta_total;

        fprintf(stderr,
                "[TELEMETRY_WARNING] dropped %llu events in last %.2fs "
                "(total since start: %llu) | breakdown:",
                (unsigned long long)delta_total,
                elapsed_s,
                (unsigned long long)ctx->total_drops_seen);

        for (uint32_t op = 0; op < FKK_OP_MAX; op++) {
            if (deltas[op] > 0) {
                fprintf(stderr, " %s=%llu",
                        op_to_str(op),
                        (unsigned long long)deltas[op]);
            }
        }
        fprintf(stderr, "\n");
    }
}

static int handle_event(void *raw_ctx, void *data, size_t data_s){
    (void)data_s;
struct watch_ctx *ctx = raw_ctx;
struct event *e = data;

if(stop_program) return -EINTR;

    printf("[EVENT] type=%u op=%s pid=%u ppid=%u comm=%s path=%s flags=0x%x\n",
           e->type, op_to_str(e->file.op), e->pid, e->ppid,
           e->comm, e->file.path, e->flags);
    if ((++ctx->events_in_batch & 1023ULL) == 0)
        check_drops(ctx, false);

    return 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
// if (level == LIBBPF_DEBUG && !env.verbose)
// return 0;
return vfprintf(stderr, format, args);
}

int mode_watch(struct app_config *cfg){
    struct watch_bpf *skel;
    struct ring_buffer *rb = NULL;
struct watch_ctx ctx = {0};
int err = 0;
    // debugging
// libbpf_set_print(libbpf_print_fn);

(void)cfg;
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);


    skel = watch_bpf__open();
if (!skel) {
fprintf(stderr, "Failed to open BPF skeleton\n");
return 1;
}

skel->rodata->self_tgid = (uint32_t)getpid();
    skel->rodata->target_pid = (uint32_t)cfg->target_pid;

    err = watch_bpf__load(skel);
if (err) {
fprintf(stderr, "Failed to load and verify BPF skeleton\n");
goto cleanup;
}

if (drop_tracker_init(&ctx, skel->maps.drops) != 0) {
        err = -1;
        goto cleanup;
    }

    err = watch_bpf__attach(skel);
if (err) {
fprintf(stderr, "Failed to attach BPF skeleton\n");
goto cleanup;
}

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, &ctx, NULL);
if (!rb) {
err = -1;
fprintf(stderr, "Failed to create ring buffer\n");
goto cleanup;
}


while (!stop_program) {
err = ring_buffer__poll(rb, 100);
if (err == -EINTR){
err =0;
break;
}
if (err <0){
printf("Error polling perf buffer: %d\n", err);
break;
}
check_drops(&ctx, false);
}

check_drops(&ctx, true);
fprintf(stderr, "[INFO] Stopping. Total dropped events: %llu\n",
        (unsigned long long)ctx.total_drops_seen);

cleanup:
ring_buffer__free(rb);
drop_tracker_free( &ctx);
watch_bpf__destroy(skel);

return err < 0 ? -err : 0;
}
*/

/*
 * ============================================================================
 * NEW / UPGRADED CODE (from chat temp.c)
 * ============================================================================
 *
 * What changed and why:
 *
 * 1. Added #include <string.h> (strncmp, strlen, memcpy) and
 *    #include <pwd.h> (getpwuid_r, getpwnam, struct passwd) needed by the
 *    new filtering and UID-cache code.
 *
 * 2. struct watch_ctx gains two NEW fields:
 *       const struct watch_opts *opts;   // user-space filters (comm, path-prefix)
 *       struct uid_cache uids;           // ~12 KB UID->name cache with TTL
 *
 * 3. Brand-new subsystems:
 *       - UID cache (struct uid_cache_entry / uid_cache_lookup): resolves UID to
 *         user name via getpwuid_r, cached for 60 s so we don't hit NSS on
 *         every event. Unknown UIDs are cached as their decimal string.
 *       - path_has_prefix(): smart prefix match — "/var/www" matches
 *         "/var/www" and "/var/www/x" but NOT "/var/www2/x".
 *       - event_matches(): applies comm + path-prefix filters in user space.
 *         (pid, uid, op_mask are already filtered in-kernel via BPF rodata.)
 *
 * 4. handle_event() now calls event_matches() and prints uid=%u user=%s.
 *
 * 5. mode_watch() now reads cfg->watch and passes target_uid + op_mask into
 *    BPF rodata (kernel-side filtering), whereas the original ignored cfg.
 */

#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <signal.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <string.h>
#include <pwd.h>

#include <bpf/libbpf.h>
#include "../bpf/watch.skel.h"

#include "../modes/modes.h"
#include "../common/event.h"
#include "../common/limits.h"
#include "../common/ops.h"

#define NSEC_PER_SEC            1000000000ULL
#define DROP_CHECK_INTERVAL_NS  (1 * NSEC_PER_SEC)
static volatile sig_atomic_t stop_program = 0;

static void sig_handler(int signo) {
    // printf("\n[INFO] signal recived %d\n", signo);
    (void)signo;
    stop_program = 1;
}

static uint64_t now_monotonic_ns(void){
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * NSEC_PER_SEC + (uint64_t)ts.tv_nsec;
}

/* NEW: ctx = the state that handle_event() needs. libbpf calls handle_event()
 * for every event and hands back the pointer you gave to ring_buffer__new()
 * (that is &ctx below) as the first argument. */
struct watch_ctx {
    const struct bpf_map *drops_map;
    int num_cpus;
    uint64_t *percpu_buf;
    size_t percpu_buf_sz;
    uint64_t prev_drops[FKK_OP_MAX];
    uint64_t total_drops_seen;
    uint64_t last_check_ns;
    uint64_t events_in_batch;

    /* NEW: user-space filters (comm, path-prefix) — pid/uid/op are in-kernel */
    const struct watch_opts *opts;

    /* NEW: UID -> name cache (~12 KB), lives as long as ctx */
    struct uid_cache_entry {
        uint64_t expires_ns;
        uint32_t uid;
        bool     valid;
        char     name[32];
    } uid_cache[256];   // direct-mapped: slot = uid & 255
};

/* NEW: uid_cache_lookup — resolve a UID to a user name, with a 60 s TTL.
 * Copies the name into `out` (not a pointer into the cache, so the next
 * lookup may overwrite the slot). Unknown UIDs are cached as their number. */
static void uid_cache_lookup(struct watch_ctx *ctx, uint32_t uid,
                             char out[32]){
    struct watch_ctx *c = ctx;
    struct uid_cache_entry *s = &c->uid_cache[uid & (256 - 1)];
    uint64_t now = now_monotonic_ns();
    const uint64_t TTL_NS = 60ULL * NSEC_PER_SEC;

    if (!s->valid || s->uid != uid || now >= s->expires_ns){
        char buf[4096];
        struct passwd pw, *res = NULL;

        if (getpwuid_r(uid, &pw, buf, sizeof(buf), &res) == 0 && res)
            snprintf(s->name, sizeof(s->name), "%s", res->pw_name);
        else
            snprintf(s->name, sizeof(s->name), "%u", uid);

        s->uid = uid;
        s->valid = true;
        s->expires_ns = now + TTL_NS;
    }
    memcpy(out, s->name, 32);
}

/* NEW: path_has_prefix — "/var/www" matches "/var/www" and "/var/www/x"
 * but NOT "/var/www2/x". */
static bool path_has_prefix(const char *path, const char *prefix, size_t plen){
    if (strncmp(path, prefix, plen) != 0)
        return false;
    return plen == 1 || path[plen] == '\0' || path[plen] == '/';
}

/* NEW: event_matches — filters that are NOT in the kernel (pid/uid/op
 * already are). Returns true if the event passes comm + path-prefix filters. */
static bool event_matches(const struct watch_opts *o, const struct event *e){
    if (o->comm_set && strncmp(e->comm, o->comm, TASK_COMM_LEN) != 0)
        return false;

    if (o->n_prefixes > 0){
        if (e->type != FKK_EVENT_FILE)
            return false;
        bool hit = false;
        for (int i = 0; i < o->n_prefixes && !hit; i++)
            hit = path_has_prefix(e->file.path, o->prefix[i], o->prefix_len[i]);
        if (!hit)
            return false;
    }
    return true;
}

static int drop_tracker_init(struct watch_ctx *ctx, const struct bpf_map *drops_map){
    if (!drops_map) return -1;

    int n = libbpf_num_possible_cpus();
    if (n <= 0) {
        fprintf(stderr, "[ERROR] libbpf_num_possible_cpus failed: %d\n", n);
        return -1;
    }

    ctx->percpu_buf = calloc((size_t)n, sizeof(uint64_t));
    if (!ctx->percpu_buf) {
        perror("calloc percpu_buf");
        return -1;
    }

    ctx->drops_map = drops_map;
    ctx->num_cpus = n;
    ctx->percpu_buf_sz = (size_t)n * sizeof(uint64_t);
    ctx->last_check_ns = now_monotonic_ns();
    return 0;
}

static void drop_tracker_free(struct watch_ctx *ctx){
    free(ctx->percpu_buf);
    ctx->percpu_buf = NULL;
}

static void check_drops(struct watch_ctx *ctx, bool force){
    // force is for exiting
    if (!ctx->drops_map || !ctx->percpu_buf)
        return;

    uint64_t now = now_monotonic_ns();
    if (!force && (now - ctx->last_check_ns) < DROP_CHECK_INTERVAL_NS)
        return;

    double elapsed_s = (double)(now - ctx->last_check_ns) / 1e9;
    ctx->last_check_ns = now;

    uint64_t deltas[FKK_OP_MAX] = { 0 };
    uint64_t delta_total = 0;

    for (uint32_t op = 0; op < FKK_OP_MAX; op++) {
        int err = bpf_map__lookup_elem(
            ctx->drops_map,
            &op, sizeof(op),
            ctx->percpu_buf, ctx->percpu_buf_sz,
            0);
        if (err != 0) continue;

        uint64_t current_sum = 0;
        for (int cpu = 0; cpu < ctx->num_cpus; cpu++)
            current_sum += ctx->percpu_buf[cpu];

        uint64_t delta = current_sum - ctx->prev_drops[op];
        ctx->prev_drops[op] = current_sum;

        deltas[op] = delta;
        delta_total += delta;
    }

    if (delta_total > 0) {
        ctx->total_drops_seen += delta_total;

        fprintf(stderr,
                "[TELEMETRY_WARNING] dropped %llu events in last %.2fs "
                "(total since start: %llu) | breakdown:",
                (unsigned long long)delta_total,
                elapsed_s,
                (unsigned long long)ctx->total_drops_seen);

        for (uint32_t op = 0; op < FKK_OP_MAX; op++) {
            if (deltas[op] > 0) {
                fprintf(stderr, " %s=%llu",
                        op_to_str(op),
                        (unsigned long long)deltas[op]);
            }
        }
        fprintf(stderr, "\n");
    }
}

static int handle_event(void *raw_ctx, void *data, size_t data_s){
    (void)data_s;
    struct watch_ctx *ctx = raw_ctx;
    struct event *e = data;

    if (stop_program) return -EINTR;

    // count every event we RECEIVED, filtered out or not
    if ((++ctx->events_in_batch & 1023ULL) == 0) {
        check_drops(ctx, false);
    }

    if (!event_matches(ctx->opts, e))
        return 0;

    char user[32];
    uid_cache_lookup(ctx, e->uid, user);

    printf("[EVENT] type=%u op=%s pid=%u ppid=%u uid=%u user=%s comm=%s path=%s flags=0x%x\n",
           e->type, op_to_str(e->file.op), e->pid, e->ppid, e->uid, user,
           e->comm, e->file.path, e->flags);

    return 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    (void)level;
    return vfprintf(stderr, format, args);
}

int mode_watch(struct app_config *cfg){
    struct watch_bpf *skel;
    struct ring_buffer *rb = NULL;
    struct watch_ctx ctx = {0};
    int err = 0;

    // debugging
    if (cfg && cfg->verbose) libbpf_set_print(libbpf_print_fn);

	
    // A missing config means no filtering; otherwise watch options live in cfg.
    const struct watch_opts no_filter = { .uid = FKK_ANY_UID, .op_mask = FKK_OP_MASK_ALL };
    ctx.opts = cfg ? &cfg->watch : &no_filter;

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);


    skel = watch_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }

    skel->rodata->self_tgid  = (uint32_t)getpid();
    skel->rodata->target_pid = ctx.opts->pid;
    skel->rodata->target_uid = ctx.opts->uid;
    skel->rodata->op_mask    = ctx.opts->op_mask;

    err = watch_bpf__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load and verify BPF skeleton\n");
        goto cleanup;
    }

    if (drop_tracker_init(&ctx, skel->maps.drops) != 0) {
            err = -1;
            goto cleanup;
        }

    err = watch_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF skeleton\n");
        goto cleanup;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, &ctx, NULL);
    if (!rb) {
        err = -1;
        fprintf(stderr, "Failed to create ring buffer\n");
        goto cleanup;
    }


    while (!stop_program) {
        err = ring_buffer__poll(rb, 100);
        if (err == -EINTR){
            err =0;
            break;
        }
        if (err <0){
            printf("Error polling perf buffer: %d\n", err);
            break;
        }
        check_drops(&ctx, false);
    }

    check_drops(&ctx, true);
    fprintf(stderr, "[INFO] Stopping. Total dropped events: %llu\n",
            (unsigned long long)ctx.total_drops_seen);

cleanup:
    ring_buffer__free(rb);
    drop_tracker_free( &ctx);
    watch_bpf__destroy(skel);

    return err < 0 ? -err : 0;
}
