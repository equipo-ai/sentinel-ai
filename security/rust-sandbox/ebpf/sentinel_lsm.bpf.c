// Sentinel-IA Phase 2/3 Reference eBPF CO-RE Probe (Linux / Kali Container)
// NOTE: eBPF requires a Linux kernel with BPF LSM enabled (CONFIG_BPF_LSM=y).
// On macOS hosts, Sentinel-IA enforces policies via Apple Seatbelt (macos_seatbelt.rs).
//
// Build on Linux with clang/llvm + libbpf (Phase 3 Docker Kali pipeline):
//   clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 -c sentinel_lsm.bpf.c -o sentinel_lsm.bpf.o

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define EPERM 1
#define EACCES 13

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct sentinel_event {
    __u32 pid;
    __u32 uid;
    char comm[16];
    char path[128];
    __u8 blocked;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline int str_contains(const char *haystack, const char *needle) {
    for (int i = 0; i < 112 && haystack[i] != '\0'; i++) {
        int j = 0;
        for (; j < 16 && needle[j] != '\0' && haystack[i + j] == needle[j]; j++) {
        }
        if (needle[j] == '\0') {
            return 1;
        }
    }
    return 0;
}

SEC("lsm/inode_unlink")
int BPF_PROG(sentinel_block_unlink, struct inode *dir, struct dentry *dentry) {
    struct sentinel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (e) {
        const unsigned char *name = BPF_CORE_READ(dentry, d_name.name);
        e->pid = bpf_get_current_pid_tgid() >> 32;
        e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
        bpf_get_current_comm(&e->comm, sizeof(e->comm));
        bpf_probe_read_kernel_str(&e->path, sizeof(e->path), name);
        e->blocked = 1;
        bpf_ringbuf_submit(e, 0);
    }
    return -EPERM;
}

SEC("lsm/file_open")
int BPF_PROG(sentinel_block_sensitive_open, struct file *file) {
    char buf[128] = {};
    bpf_d_path(&file->f_path, buf, sizeof(buf));

    if (str_contains(buf, "/etc/shadow") ||
        str_contains(buf, "/etc/sudoers") ||
        str_contains(buf, ".ssh") ||
        str_contains(buf, ".aws")) {
        struct sentinel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
        if (e) {
            e->pid = bpf_get_current_pid_tgid() >> 32;
            e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
            bpf_get_current_comm(&e->comm, sizeof(e->comm));
            __builtin_memcpy(e->path, buf, sizeof(e->path));
            e->blocked = 1;
            bpf_ringbuf_submit(e, 0);
        }
        return -EACCES;
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int sentinel_trace_execve(struct trace_event_raw_sys_enter *ctx) {
    struct sentinel_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_probe_read_user_str(&e->path, sizeof(e->path), (const char *)ctx->args[0]);
    e->blocked = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}
