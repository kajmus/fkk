#ifndef UTILS_CGROUP_H
#define UTILS_CGROUP_H

#include <dirent.h>
#include <limits.h>
#include <sys/stat.h>
#include <bpf/bpf.h>

#define CGROUP_MOUNT "/sys/fs/cgroup"


int populate_cgroup_subtree(int map_fd, const char *dir_path, __u64 root_id);
int cgroup_get_root_id(const char *cgroup_path, __u64 *out_root_id);
int validate_cgroup_path(const char *path);

#endif