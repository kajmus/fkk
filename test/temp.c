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
#include <string.h>
#include <getopt.h>
#include <pwd.h>

#include <bpf/libbpf.h>
#include "../bpf/watch.skel.h"

#include "../modes/modes.h"
#include "../common/event.h"

#define NSEC_PER_SEC            1000000000ULL
#define DROP_CHECK_INTERVAL_NS  (1 * NSEC_PER_SEC)
// #define TEST_DROPS 1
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

/* ---------------------------------------------------------------------------
 * Operation names
 * ------------------------------------------------------------------------- */

// indexed by enum fkk_file_op; a hole in the table simply prints as "other"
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

/* ---------------------------------------------------------------------------
 * Filters from the command line
 * ------------------------------------------------------------------------- */

#define WATCH_MAX_PREFIXES 8

// modes.h only forward-declares this (struct watch_opts;) - the layout is a
// private detail of this file.
struct watch_opts {
	uint32_t pid;                 // 0 = any            -> goes to the kernel
	uint32_t uid;                 // FKK_ANY_UID = any  -> goes to the kernel
	uint32_t op_mask;             // bit N = op N       -> goes to the kernel
	bool     comm_set;            // checked in user space
	char     comm[TASK_COMM_LEN];
	int      n_prefixes;          // checked in user space
	size_t   prefix_len[WATCH_MAX_PREFIXES];
	char     prefix[WATCH_MAX_PREFIXES][MAX_PATH_LEN];
};

static void usage(FILE *out){
	fprintf(out,
		"usage: <prog> watch [options]\n"
		"  -p, --pid N            only this process (TGID)\n"
		"  -u, --uid N|NAME       only this user (real uid, number or login name)\n"
		"  -c, --comm NAME        only processes with this name (max 15 chars)\n"
		"  -P, --path-prefix DIR  only files under DIR (absolute; can be repeated)\n"
		"  -o, --op LIST          comma separated: open_read,open_write,open_rdwr,\n"
		"                         create,unlink,rename_from,rename_to,chmod,chown,\n"
		"                         link_from,link_to,symlink,mkdir,rmdir,truncate\n"
		"                         or the groups: open, rename, link, all\n"
		"  -h, --help             this text\n");
}

static int parse_u32(const char *s, uint32_t *out){
	char *end;
	errno = 0;
	unsigned long v = strtoul(s, &end, 10);
	if (errno || end == s || *end != '\0' || v > UINT32_MAX)
		return -1;
	*out = (uint32_t)v;
	return 0;
}

static int parse_uid(const char *s, uint32_t *out){
	if (parse_u32(s, out) == 0)
		return *out == FKK_ANY_UID ? -1 : 0;   // that value means "no filter"

	struct passwd *pw = getpwnam(s);              // not a number -> login name
	if (!pw) return -1;
	*out = pw->pw_uid;
	return 0;
}

static int parse_op_list(const char *arg, uint32_t *mask){
	static const struct { const char *name; uint32_t mask; } groups[] = {
		{ "open",   FKK_OP_BIT(FKK_OP_OPEN_READ) | FKK_OP_BIT(FKK_OP_OPEN_WRITE)
		          | FKK_OP_BIT(FKK_OP_OPEN_RDWR) },
		{ "rename", FKK_OP_BIT(FKK_OP_RENAME_FROM) | FKK_OP_BIT(FKK_OP_RENAME_TO) },
		{ "link",   FKK_OP_BIT(FKK_OP_LINK_FROM) | FKK_OP_BIT(FKK_OP_LINK_TO) },
		{ "all",    FKK_OP_MASK_ALL },
	};

	char *copy = strdup(arg);          // strtok_r writes into the string
	if (!copy) return -1;

	int ret = 0;
	char *save = NULL;
	for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)){
		bool found = false;

		for (uint32_t op = 1; op < FKK_OP_MAX && !found; op++){
			if (op_names[op] && strcmp(tok, op_names[op]) == 0){
				*mask |= FKK_OP_BIT(op);
				found = true;
			}
		}
		for (size_t g = 0; g < sizeof(groups)/sizeof(groups[0]) && !found; g++){
			if (strcmp(tok, groups[g].name) == 0){
				*mask |= groups[g].mask;
				found = true;
			}
		}
		if (!found){
			fprintf(stderr, "unknown operation '%s' (see --help)\n", tok);
			ret = -1;
			break;
		}
	}
	free(copy);
	return ret;
}

static int add_prefix(struct watch_opts *o, const char *p){
	size_t len = strlen(p);

	if (len == 0 || p[0] != '/'){
		fprintf(stderr, "--path-prefix must be an absolute path: '%s'\n", p);
		return -1;
	}
	if (len >= MAX_PATH_LEN){
		fprintf(stderr, "--path-prefix is too long: '%s'\n", p);
		return -1;
	}
	if (o->n_prefixes >= WATCH_MAX_PREFIXES){
		fprintf(stderr, "at most %d --path-prefix options are allowed\n",
		        WATCH_MAX_PREFIXES);
		return -1;
	}
	while (len > 1 && p[len - 1] == '/')   // "/var/www/" -> "/var/www"
		len--;

	int i = o->n_prefixes++;
	memcpy(o->prefix[i], p, len);
	o->prefix[i][len] = '\0';
	o->prefix_len[i] = len;
	return 0;
}

/*
 * Call with argv[0] = "watch", e.g. from main:
 *     rc = watch_parse_args(argc - 1, argv + 1, &cfg);
 * Returns 0 = ok, 1 = --help was printed (exit 0), -1 = error (exit 2).
 */
int watch_parse_args(int argc, char **argv, struct app_config *cfg){
	static struct watch_opts opts;   // lives for the whole program
	opts = (struct watch_opts){ .uid = FKK_ANY_UID, .op_mask = FKK_OP_MASK_ALL };
	bool op_given = false;

	static const struct option long_opts[] = {
		{ "pid",         required_argument, NULL, 'p' },
		{ "uid",         required_argument, NULL, 'u' },
		{ "comm",        required_argument, NULL, 'c' },
		{ "path-prefix", required_argument, NULL, 'P' },
		{ "op",          required_argument, NULL, 'o' },
		{ "help",        no_argument,       NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};

	optind = 0;                      // 0 = glibc forgets earlier getopt state
	int c;
	while ((c = getopt_long(argc, argv, "p:u:c:P:o:h", long_opts, NULL)) != -1){
		switch (c){
		case 'p':
			if (parse_u32(optarg, &opts.pid) != 0 || opts.pid == 0){
				fprintf(stderr, "bad --pid '%s'\n", optarg);
				return -1;
			}
			break;
		case 'u':
			if (parse_uid(optarg, &opts.uid) != 0){
				fprintf(stderr, "bad --uid '%s' (number or existing user)\n", optarg);
				return -1;
			}
			break;
		case 'c':
			// the kernel keeps only 15 characters of a process name, so we
			// compare only 15 as well
			if (strlen(optarg) >= TASK_COMM_LEN)
				fprintf(stderr, "note: --comm is cut to %d characters\n",
				        TASK_COMM_LEN - 1);
			snprintf(opts.comm, sizeof(opts.comm), "%s", optarg);
			opts.comm_set = true;
			break;
		case 'P':
			if (add_prefix(&opts, optarg) != 0)
				return -1;
			break;
		case 'o':
			if (!op_given){            // first --op replaces "everything"
				opts.op_mask = 0;
				op_given = true;
			}
			if (parse_op_list(optarg, &opts.op_mask) != 0)
				return -1;
			break;
		case 'h':
			usage(stdout);
			return 1;
		default:
			usage(stderr);
			return -1;
		}
	}
	if (optind < argc){
		fprintf(stderr, "unexpected argument '%s'\n", argv[optind]);
		usage(stderr);
		return -1;
	}

	cfg->watch = &opts;
	return 0;
}

// "/var/www" must match "/var/www" and "/var/www/x" but NOT "/var/www2/x"
static bool path_has_prefix(const char *path, const char *prefix, size_t plen){
	if (strncmp(path, prefix, plen) != 0)
		return false;
	return plen == 1 || path[plen] == '\0' || path[plen] == '/';
}

// The filters that are NOT in the kernel (pid/uid/op already are)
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

/* ---------------------------------------------------------------------------
 * uid -> user name cache
 *
 * Direct-mapped: the slot is just (uid & 255). No malloc, no hashing, no
 * resizing, a lookup is one array access. If two uids share a slot they
 * simply evict each other (we ask the system again) - correct, only a bit
 * slower, and with a handful of real users on a machine it almost never
 * happens.
 *
 * Why cache at all: getpwuid() goes through NSS (/etc/passwd, sssd, LDAP...)
 * and can block on the network - far too slow to call for every event.
 *
 * Unknown uids (no passwd entry, e.g. container users) are cached too, as the
 * number, so we don't ask again for every event. Every entry expires after
 * UID_CACHE_TTL_NS so a renamed or newly created user shows up eventually.
 * ------------------------------------------------------------------------- */

#define UID_CACHE_SLOTS   256            // power of two
#define UID_NAME_LEN      32
#define UID_CACHE_TTL_NS  (60 * NSEC_PER_SEC)

struct uid_cache_entry {
	uint64_t expires_ns;
	uint32_t uid;
	bool     valid;
	char     name[UID_NAME_LEN];
};

struct uid_cache {
	struct uid_cache_entry slot[UID_CACHE_SLOTS];
};

// copies the name into `out` (not a pointer into the cache: the next lookup
// may overwrite the slot, e.g. when printing two uids in one printf)
static void uid_cache_lookup(struct uid_cache *c, uint32_t uid,
                             char out[UID_NAME_LEN]){
	struct uid_cache_entry *s = &c->slot[uid & (UID_CACHE_SLOTS - 1)];
	uint64_t now = now_monotonic_ns();

	if (!s->valid || s->uid != uid || now >= s->expires_ns){
		char buf[4096];
		struct passwd pw, *res = NULL;

		if (getpwuid_r(uid, &pw, buf, sizeof(buf), &res) == 0 && res)
			snprintf(s->name, sizeof(s->name), "%s", res->pw_name);
		else
			snprintf(s->name, sizeof(s->name), "%u", uid);

		s->uid = uid;
		s->valid = true;
		s->expires_ns = now + UID_CACHE_TTL_NS;
	}
	memcpy(out, s->name, UID_NAME_LEN);
}

/* ---------------------------------------------------------------------------
 * ctx = the state that handle_event() needs. libbpf calls handle_event() for
 * every event and hands back the pointer you gave to ring_buffer__new() (that
 * is `&ctx` below) as the first argument - a callback can't receive anything
 * else, so this struct is how it reaches the drop counters, filters and cache.
 * ------------------------------------------------------------------------- */
struct watch_ctx {
	const struct bpf_map *drops_map;
	int num_cpus;
	uint64_t *percpu_buf;
	size_t percpu_buf_sz;
	uint64_t prev_drops[FKK_OP_MAX];
	uint64_t total_drops_seen;
	uint64_t last_check_ns;
	uint64_t events_in_batch;

	const struct watch_opts *opts;   // user-space filters
	struct uid_cache uids;           // ~12 KB, lives as long as ctx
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

	// count every event we RECEIVED, filtered out or not
	if ((++ctx->events_in_batch & 1023ULL) == 0) {
		check_drops(ctx, false);
	}

	if (!event_matches(ctx->opts, e))
		return 0;

	char user[UID_NAME_LEN];
	uid_cache_lookup(&ctx->uids, e->uid, user);

    printf("[EVENT] type=%u op=%s pid=%u ppid=%u uid=%u user=%s comm=%s path=%s flags=0x%x\n",
           e->type, op_to_str(e->file.op), e->pid, e->ppid, e->uid, user,
           e->comm, e->file.path, e->flags);

    return 0;
}

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	// if (level == LIBBPF_DEBUG && !env.verbose)
	// 	return 0;
	return vfprintf(stderr, format, args);
}

int mode_watch(struct app_config *cfg){
    struct watch_bpf *skel;
    struct ring_buffer *rb = NULL;
	struct watch_ctx ctx = {0};
	int err = 0;
    // debugging
	// libbpf_set_print(libbpf_print_fn);

	// no options parsed (or cfg->watch not set) -> no filtering
	const struct watch_opts no_filter = { .uid = FKK_ANY_UID, .op_mask = FKK_OP_MASK_ALL };
	ctx.opts = (cfg && cfg->watch) ? cfg->watch : &no_filter;

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);


    skel = watch_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		return 1;
	}

	// rodata can only be written HERE: after open(), before load().
	// After load() the kernel freezes it and the verifier treats the values
	// as constants.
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
