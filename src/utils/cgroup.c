#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <bpf/bpf.h>

#include "cgroup.h"

int populate_cgroup_subtree(int map_fd, const char *dir_path, __u64 root_id) {
    struct stat st;
    if (stat(dir_path, &st) != 0) {
        return -errno;
    }

    __u64 current_id = (__u64)st.st_ino;
    if (bpf_map_update_elem(map_fd, &current_id, &root_id, BPF_ANY) != 0) {
        return -errno;
    }

    DIR *dir = opendir(dir_path);
    if (!dir) {
        return (errno == ENOENT) ? 0 : -errno;
    }

    struct dirent *entry;
    char child_path[PATH_MAX];

    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        snprintf(child_path, sizeof(child_path), "%s/%s", dir_path, entry->d_name);
        if (stat(child_path, &st) == 0 && S_ISDIR(st.st_mode)) {
            populate_cgroup_subtree(map_fd, child_path, root_id);
        }
    }

    closedir(dir);
    return 0;
}

int cgroup_get_root_id(const char *cgroup_path, __u64 *out_root_id) {
    struct stat st;
    if (stat(cgroup_path, &st) != 0) {
        return -errno;
    }
    if (!S_ISDIR(st.st_mode)) {
        return -ENOTDIR;
    }
    *out_root_id = (__u64)st.st_ino;
    return 0;
}

int validate_cgroup_path(const char *path) {
    if (!path || strncmp(path, CGROUP_MOUNT, strlen(CGROUP_MOUNT)) != 0) {
        return -EINVAL;
    }

    struct stat st;
    if (stat(path, &st) != 0) {
        return -errno;
    }
    if (!S_ISDIR(st.st_mode)) {
        return -ENOTDIR;
    }
    return 0;
}
