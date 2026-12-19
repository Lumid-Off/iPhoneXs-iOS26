#!/usr/bin/env python3
"""
Builds the diagnostic + USB Dual-Boot Installer APFS RAM disk
(build/ramdisk_diag.{im4p,img4}) and matching static v1 TrustCache
(build/trustcache_diag.{raw,im4p,img4}) for Darwin 25 (iOS 26.0.1 / 23A355)
on iPhone XS (D321AP).

Features of /usr/sbin/xs26_diag:
  1. Prints live OLED (/dev/console) uname, sysctl, mount, /dev/disk*, and IOKit summary.
  2. Starts XS26-INSTALLD TCP daemon on dual-stack [::]:2222 (reachable at 480 Mbps
     via macOS usbmuxd port 2222) supporting:
       - OP_PING (1)          : live disk geometry (DKIOCGETBLOCKSIZE/COUNT) & mount table
       - OP_EXEC (2)          : posix_spawn any binary (/sbin/newfs_apfs, /sbin/mount_apfs,
                                /sbin/fsck_apfs, /usr/sbin/ioreg, /usr/sbin/nvram) w/ output
       - OP_PREAD (3)         : raw pread() on /dev/rdisk0 or any file
       - OP_PWRITE (4)        : raw pwrite() + fsync() + DKIOCSYNCHRONIZE + close() re-probe
       - OP_FS_CTL (5)        : mkdir_p (0), unmount() syscall (1), sync() (2), unlink (3)
       - OP_STREAM_UNPACK (6) : zero-dependency LZFSE streaming filesystem unpacker preserving
                                uid, gid, SUID/SGID modes, mtime, symlinks, hardlinks, & xattrs
       - OP_STAT_LS (7)       : remote lstat/readdir/readlink inspector
       - OP_REBOOT (8)        : sync() + reboot(flags)
"""
import os
import plistlib
import shutil
import subprocess
import tempfile

from trustcache_tool import (
    CS_HASHTYPE_SHA256,
    build_v1_trustcache,
    build_v2_trustcache,
    compute_macho_cdhash,
    extract_im4p_payload,
    pack_trustcache_outputs,
    parse_trustcache,
)

STOCK_RD_IM4P = "build/ramdisk_26.im4p"
STOCK_TC_IM4P = "build/trustcache_26.im4p"

OUT_DIAG_BIN = "build/xs26_diag"
OUT_RD_IM4P = "build/ramdisk_diag.im4p"
OUT_RD_IMG4 = "build/ramdisk_diag.img4"

OUT_TC_RAW = "build/trustcache_diag.raw"
OUT_TC_IM4P = "build/trustcache_diag.im4p"
OUT_TC_IMG4 = "build/trustcache_diag.img4"

DIAG_ENTITLEMENTS = {
    "platform-application": True,
    "com.apple.private.security.no-sandbox": True,
    "com.apple.private.security.system-application": True,
    "com.apple.private.security.disk-device-access": True,
    "com.apple.private.security.system-async-io": True,
    "com.apple.rootless.install.heritable": True,
    "com.apple.security.network.server": True,
    "com.apple.security.network.client": True,
    "com.apple.private.network.intcoproc.restricted": True,
    "com.apple.private.apfs.set-firmlink": True,
    "com.apple.private.apfs.xart": True,
    "com.apple.apfs.expandedrecords": True,
    "com.apple.unencrypted.data-volume": True,
    "com.apple.private.iokit.system-nvram-allow": True,
    "com.apple.private.usbdevice.setdescription": True,
    "com.apple.afu.userclientaccess": True,
    "com.apple.hid.system.user-access-service": True,
    "com.apple.hid.manager.user-access-device": True,
    "com.apple.private.hid.client.event-monitor": True,
    "com.apple.private.hid.client.admin": True,
    "com.apple.private.hid.manager.client": True,
    "com.apple.security.iokit-user-client-class": [
        "AppleAPFSUserClient",
        "RootDomainUserClient",
        "AppleImage4UserClient",
        "IOUSBDeviceController",
        "AppleFirmwareUpdateUserClient",
        "AppleHIDTransportBootloaderUserClient",
        "AppleHIDTransportUserClient",
        "AppleEmbeddedTouchEEPROMDriverUC",
        "IOHIDLibUserClient",
        "IOHIDEventServiceUserClient",
        "IOHIDResourceDeviceUserClient",
    ],
}

XS26_DIAG_C = r"""
#include <arpa/inet.h>
#include <compression.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>

#ifndef DKIOCSYNCHRONIZE
#define DKIOCSYNCHRONIZE   _IO('d', 22)
#endif
#ifndef DKIOCGETBLOCKSIZE
#define DKIOCGETBLOCKSIZE  _IOR('d', 24, uint32_t)
#endif
#ifndef DKIOCGETBLOCKCOUNT
#define DKIOCGETBLOCKCOUNT _IOR('d', 25, uint64_t)
#endif
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

extern char **environ;
int reboot(int howto);

enum {
    OP_PING          = 1,
    OP_EXEC          = 2,
    OP_PREAD         = 3,
    OP_PWRITE        = 4,
    OP_FS_CTL        = 5,
    OP_STREAM_UNPACK = 6,
    OP_STAT_LS       = 7,
    OP_REBOOT        = 8,
    OP_TOUCH_DIAG    = 9,
};

#pragma pack(push, 1)
typedef struct {
    char     magic[4];      /* "XS26" */
    uint32_t op;
    uint64_t arg1;
    uint64_t arg2;
    uint32_t path_len;
    uint32_t payload_len;
} req_hdr_t;

typedef struct {
    char     magic[4];      /* "OK26" or "ER26" */
    int32_t  status;
    uint64_t val;
    uint32_t resp_len;
} resp_hdr_t;
#pragma pack(pop)

static int g_cons_fd = -1;

static void clog(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n >= (int)sizeof(buf)) n = (int)sizeof(buf) - 1;
    if (g_cons_fd >= 0) {
        (void)write(g_cons_fd, buf, (size_t)n);
    }
    if (g_cons_fd != STDOUT_FILENO) {
        (void)write(STDOUT_FILENO, buf, (size_t)n);
    }
}

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t rem = len;
    while (rem > 0) {
        ssize_t n = read(fd, p, rem);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        p += (size_t)n;
        rem -= (size_t)n;
    }
    return 0;
}

static int write_exact(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t rem = len;
    while (rem > 0) {
        ssize_t n = write(fd, p, rem);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        p += (size_t)n;
        rem -= (size_t)n;
    }
    return 0;
}

static int send_resp(int cfd, int ok, int32_t status, uint64_t val, const void *data, uint32_t len) {
    resp_hdr_t rh;
    memcpy(rh.magic, ok ? "OK26" : "ER26", 4);
    rh.status = status;
    rh.val = val;
    rh.resp_len = len;
    if (write_exact(cfd, &rh, sizeof(rh)) != 0) return -1;
    if (len > 0 && data != NULL) {
        if (write_exact(cfd, data, len) != 0) return -1;
    }
    return 0;
}

static int send_err_str(int cfd, int32_t err_code, const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n >= (int)sizeof(msg)) n = (int)sizeof(msg) - 1;
    return send_resp(cfd, 0, err_code, 0, msg, (uint32_t)n);
}

static int mkdir_p(const char *dir_path, mode_t mode) {
    char tmp[1024];
    size_t len = strlen(dir_path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, dir_path, len + 1);
    if (tmp[len - 1] == '/' && len > 1) tmp[len - 1] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, mode);
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

static void ensure_parent_dir(const char *full_path) {
    const char *slash = strrchr(full_path, '/');
    if (!slash || slash == full_path) return;
    size_t dlen = (size_t)(slash - full_path);
    if (dlen >= 1024) return;
    char dir[1024];
    memcpy(dir, full_path, dlen);
    dir[dlen] = '\0';
    struct stat st;
    if (lstat(dir, &st) != 0) {
        (void)mkdir_p(dir, 0755);
    }
}

/* ---------- Streaming LZFSE Archive Reader ---------- */
typedef struct {
    int      cfd;
    uint8_t *decomp_buf;
    size_t   decomp_cap;
    size_t   decomp_len;
    size_t   decomp_pos;
    uint8_t *comp_buf;
    size_t   comp_cap;
    int      eof;
    char     err[256];
} lzfse_stream_t;

static int stream_refill(lzfse_stream_t *st) {
    if (st->eof) return 0;
    uint32_t hdr[2];
    if (read_exact(st->cfd, hdr, sizeof(hdr)) != 0) {
        snprintf(st->err, sizeof(st->err), "socket read chunk header failed");
        return -1;
    }
    uint32_t raw_len = hdr[0];
    uint32_t cmp_len = hdr[1];
    if (raw_len == 0 && cmp_len == 0) {
        st->eof = 1;
        return 0;
    }
    if (raw_len > 32 * 1024 * 1024 || cmp_len > 34 * 1024 * 1024) {
        snprintf(st->err, sizeof(st->err), "chunk size out of bounds (%u / %u)", raw_len, cmp_len);
        return -1;
    }
    if (raw_len > st->decomp_cap) {
        uint8_t *nb = (uint8_t *)realloc(st->decomp_buf, raw_len);
        if (!nb) {
            snprintf(st->err, sizeof(st->err), "OOM decomp %u", raw_len);
            return -1;
        }
        st->decomp_buf = nb;
        st->decomp_cap = raw_len;
    }
    if (cmp_len == 0) {
        /* Uncompressed chunk */
        if (read_exact(st->cfd, st->decomp_buf, raw_len) != 0) {
            snprintf(st->err, sizeof(st->err), "socket read raw chunk failed");
            return -1;
        }
    } else {
        if (cmp_len > st->comp_cap) {
            uint8_t *cb = (uint8_t *)realloc(st->comp_buf, cmp_len);
            if (!cb) {
                snprintf(st->err, sizeof(st->err), "OOM comp %u", cmp_len);
                return -1;
            }
            st->comp_buf = cb;
            st->comp_cap = cmp_len;
        }
        if (read_exact(st->cfd, st->comp_buf, cmp_len) != 0) {
            snprintf(st->err, sizeof(st->err), "socket read lzfse chunk failed");
            return -1;
        }
        size_t dec = compression_decode_buffer(
            st->decomp_buf, raw_len, st->comp_buf, cmp_len, NULL, COMPRESSION_LZFSE
        );
        if (dec != raw_len) {
            snprintf(st->err, sizeof(st->err), "LZFSE decode mismatch (%zu != %u)", dec, raw_len);
            return -1;
        }
    }
    st->decomp_len = raw_len;
    st->decomp_pos = 0;
    return 1;
}

static int stream_read_bytes(lzfse_stream_t *st, void *dst, size_t len) {
    uint8_t *out = (uint8_t *)dst;
    size_t rem = len;
    while (rem > 0) {
        size_t avail = st->decomp_len - st->decomp_pos;
        if (avail == 0) {
            int r = stream_refill(st);
            if (r <= 0) {
                if (r == 0 && st->err[0] == '\0') {
                    snprintf(st->err, sizeof(st->err), "unexpected EOF in archive stream");
                }
                return -1;
            }
            avail = st->decomp_len - st->decomp_pos;
        }
        size_t take = rem < avail ? rem : avail;
        memcpy(out, st->decomp_buf + st->decomp_pos, take);
        st->decomp_pos += take;
        out += take;
        rem -= take;
    }
    return 0;
}

static int stream_copy_to_fd(lzfse_stream_t *st, int out_fd, uint64_t file_size) {
    uint64_t rem = file_size;
    while (rem > 0) {
        size_t avail = st->decomp_len - st->decomp_pos;
        if (avail == 0) {
            int r = stream_refill(st);
            if (r <= 0) {
                if (r == 0 && st->err[0] == '\0') {
                    snprintf(st->err, sizeof(st->err), "unexpected EOF copying file body");
                }
                return -1;
            }
            avail = st->decomp_len - st->decomp_pos;
        }
        size_t take = rem < (uint64_t)avail ? (size_t)rem : avail;
        if (out_fd >= 0) {
            if (write_exact(out_fd, st->decomp_buf + st->decomp_pos, take) != 0) {
                snprintf(st->err, sizeof(st->err), "disk write failed: errno=%d (%s)", errno, strerror(errno));
                return -1;
            }
        }
        st->decomp_pos += take;
        rem -= (uint64_t)take;
    }
    return 0;
}

static int join_dest_path(char *out, size_t cap, const char *root, const char *rel) {
    while (*rel == '/') rel++;
    if (strstr(rel, "..") != NULL) {
        /* Allow '..' only inside filenames, never as a path segment */
        const char *p = rel;
        while (*p) {
            if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0') && (p == rel || p[-1] == '/')) {
                return -1;
            }
            p++;
        }
    }
    int n;
    if (*rel == '\0') {
        n = snprintf(out, cap, "%s", root);
    } else if (strcmp(root, "/") == 0) {
        n = snprintf(out, cap, "/%s", rel);
    } else {
        n = snprintf(out, cap, "%s/%s", root, rel);
    }
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static void handle_stream_unpack(int cfd, const char *dest_root) {
    if (mkdir_p(dest_root, 0755) != 0) {
        send_err_str(cfd, errno, "mkdir_p(%s) failed: %s", dest_root, strerror(errno));
        return;
    }
    clog("[XS26-INSTALLD] Starting LZFSE unpack -> %s\n", dest_root);

    lzfse_stream_t st;
    memset(&st, 0, sizeof(st));
    st.cfd = cfd;

    uint64_t files_cnt = 0;
    uint64_t dirs_cnt = 0;
    uint64_t links_cnt = 0;
    uint64_t bytes_cnt = 0;
    uint64_t next_log_mb = 256;

    char rel_buf[2048];
    char aux_buf[2048];
    char full_path[2560];
    char full_target[2560];

    int failed = 0;
    while (!failed) {
        uint8_t rtype = 0;
        if (stream_read_bytes(&st, &rtype, 1) != 0) {
            failed = 1;
            break;
        }
        if (rtype == 'E') {
            /* Drain trailing (0, 0) chunk marker if not yet at EOF */
            while (!st.eof) {
                if (stream_refill(&st) < 0) {
                    failed = 1;
                    break;
                }
            }
            break;
        }

        uint16_t path_len = 0;
        if (stream_read_bytes(&st, &path_len, 2) != 0 || path_len >= sizeof(rel_buf)) {
            snprintf(st.err, sizeof(st.err), "bad rel_path len %u", path_len);
            failed = 1;
            break;
        }
        if (path_len > 0 && stream_read_bytes(&st, rel_buf, path_len) != 0) {
            failed = 1;
            break;
        }
        rel_buf[path_len] = '\0';

        if (join_dest_path(full_path, sizeof(full_path), dest_root, rel_buf) != 0) {
            snprintf(st.err, sizeof(st.err), "invalid destination path: %s", rel_buf);
            failed = 1;
            break;
        }

        if (rtype == 'D') {
            uint32_t meta[3];
            int64_t mtime_sec = 0;
            if (stream_read_bytes(&st, meta, sizeof(meta)) != 0 ||
                stream_read_bytes(&st, &mtime_sec, sizeof(mtime_sec)) != 0) {
                failed = 1;
                break;
            }
            if (mkdir_p(full_path, 0755) != 0) {
                snprintf(st.err, sizeof(st.err), "mkdir(%s): %s", full_path, strerror(errno));
                failed = 1;
                break;
            }
            (void)lchown(full_path, (uid_t)meta[0], (gid_t)meta[1]);
            (void)lchmod(full_path, (mode_t)(meta[2] & 07777));
            dirs_cnt++;
        } else if (rtype == 'S') {
            uint32_t meta[3];
            int64_t mtime_sec = 0;
            uint16_t tlen = 0;
            if (stream_read_bytes(&st, meta, sizeof(meta)) != 0 ||
                stream_read_bytes(&st, &mtime_sec, sizeof(mtime_sec)) != 0 ||
                stream_read_bytes(&st, &tlen, 2) != 0 || tlen >= sizeof(aux_buf)) {
                snprintf(st.err, sizeof(st.err), "bad symlink header on %s", rel_buf);
                failed = 1;
                break;
            }
            if (tlen > 0 && stream_read_bytes(&st, aux_buf, tlen) != 0) {
                failed = 1;
                break;
            }
            aux_buf[tlen] = '\0';
            ensure_parent_dir(full_path);
            (void)unlink(full_path);
            if (symlink(aux_buf, full_path) != 0) {
                snprintf(st.err, sizeof(st.err), "symlink(%s -> %s): %s", full_path, aux_buf, strerror(errno));
                failed = 1;
                break;
            }
            (void)lchown(full_path, (uid_t)meta[0], (gid_t)meta[1]);
            (void)lchmod(full_path, (mode_t)(meta[2] & 07777));
            links_cnt++;
        } else if (rtype == 'L') {
            uint16_t tlen = 0;
            if (stream_read_bytes(&st, &tlen, 2) != 0 || tlen >= sizeof(aux_buf)) {
                snprintf(st.err, sizeof(st.err), "bad hardlink header on %s", rel_buf);
                failed = 1;
                break;
            }
            if (tlen > 0 && stream_read_bytes(&st, aux_buf, tlen) != 0) {
                failed = 1;
                break;
            }
            aux_buf[tlen] = '\0';
            if (join_dest_path(full_target, sizeof(full_target), dest_root, aux_buf) != 0) {
                snprintf(st.err, sizeof(st.err), "bad hardlink target: %s", aux_buf);
                failed = 1;
                break;
            }
            ensure_parent_dir(full_path);
            (void)unlink(full_path);
            if (link(full_target, full_path) != 0) {
                snprintf(st.err, sizeof(st.err), "link(%s => %s): %s", full_path, full_target, strerror(errno));
                failed = 1;
                break;
            }
            links_cnt++;
        } else if (rtype == 'F') {
            uint32_t meta[3];
            int64_t mtime_sec = 0;
            uint64_t fsize = 0;
            if (stream_read_bytes(&st, meta, sizeof(meta)) != 0 ||
                stream_read_bytes(&st, &mtime_sec, sizeof(mtime_sec)) != 0 ||
                stream_read_bytes(&st, &fsize, sizeof(fsize)) != 0) {
                failed = 1;
                break;
            }
            ensure_parent_dir(full_path);
            (void)unlink(full_path);
            int fd = open(full_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd < 0) {
                snprintf(st.err, sizeof(st.err), "open(%s): %s", full_path, strerror(errno));
                failed = 1;
                break;
            }
            if (stream_copy_to_fd(&st, fd, fsize) != 0) {
                close(fd);
                failed = 1;
                break;
            }
            (void)fchown(fd, (uid_t)meta[0], (gid_t)meta[1]);
            (void)fchmod(fd, (mode_t)(meta[2] & 07777));
            struct timespec ts[2];
            ts[0].tv_sec = (time_t)mtime_sec;
            ts[0].tv_nsec = 0;
            ts[1].tv_sec = (time_t)mtime_sec;
            ts[1].tv_nsec = 0;
            (void)futimens(fd, ts);
            close(fd);

            files_cnt++;
            bytes_cnt += fsize;
            uint64_t cur_mb = bytes_cnt >> 20;
            if (cur_mb >= next_log_mb) {
                clog("[XS26-INSTALLD] Unpacked %llu MiB (%llu files, %llu dirs, %llu links)...\n",
                     (unsigned long long)cur_mb,
                     (unsigned long long)files_cnt,
                     (unsigned long long)dirs_cnt,
                     (unsigned long long)links_cnt);
                next_log_mb = cur_mb + 256;
            }
        } else if (rtype == 'X') {
            uint16_t nlen = 0;
            uint32_t vlen = 0;
            if (stream_read_bytes(&st, &nlen, 2) != 0 || nlen == 0 || nlen >= sizeof(aux_buf) ||
                stream_read_bytes(&st, aux_buf, nlen) != 0 ||
                stream_read_bytes(&st, &vlen, 4) != 0 || vlen > 1024 * 1024) {
                snprintf(st.err, sizeof(st.err), "bad xattr header on %s", rel_buf);
                failed = 1;
                break;
            }
            aux_buf[nlen] = '\0';
            uint8_t *vbuf = vlen > 0 ? (uint8_t *)malloc(vlen) : NULL;
            if (vlen > 0 && !vbuf) {
                snprintf(st.err, sizeof(st.err), "OOM xattr %u", vlen);
                failed = 1;
                break;
            }
            if (vlen > 0 && stream_read_bytes(&st, vbuf, vlen) != 0) {
                free(vbuf);
                failed = 1;
                break;
            }
            (void)setxattr(full_path, aux_buf, vbuf, vlen, 0, XATTR_NOFOLLOW);
            free(vbuf);
        } else {
            snprintf(st.err, sizeof(st.err), "unknown archive record type 0x%02x", rtype);
            failed = 1;
            break;
        }
    }

    free(st.decomp_buf);
    free(st.comp_buf);

    if (failed) {
        clog("[XS26-INSTALLD] UNPACK ERROR: %s\n", st.err);
        send_err_str(cfd, EIO, "unpack failed: %s", st.err);
        return;
    }

    sync();
    char summary[256];
    int sn = snprintf(
        summary, sizeof(summary),
        "OK files=%llu dirs=%llu links=%llu bytes=%llu",
        (unsigned long long)files_cnt,
        (unsigned long long)dirs_cnt,
        (unsigned long long)links_cnt,
        (unsigned long long)bytes_cnt
    );
    clog("[XS26-INSTALLD] Finished unpack -> %s (%s)\n", dest_root, summary);
    send_resp(cfd, 1, 0, bytes_cnt, summary, (uint32_t)sn);
}

static void handle_ping(int cfd) {
    size_t cap = 65536;
    char *out = (char *)malloc(cap);
    if (!out) {
        send_err_str(cfd, ENOMEM, "OOM");
        return;
    }
    size_t pos = 0;
    struct utsname u;
    if (uname(&u) == 0) {
        pos += (size_t)snprintf(out + pos, cap - pos, "UNAME: %s %s %s | %s\n", u.sysname, u.release, u.machine, u.version);
    }
    pos += (size_t)snprintf(out + pos, cap - pos, "UID=%u EUID=%u GID=%u\n", (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid());

    DIR *d = opendir("/dev");
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL && pos + 256 < cap) {
            if (strncmp(de->d_name, "disk", 4) == 0 || strncmp(de->d_name, "md", 2) == 0) {
                char dp[128];
                snprintf(dp, sizeof(dp), "/dev/%s", de->d_name);
                uint32_t bsz = 0;
                uint64_t bcnt = 0;
                int fd = open(dp, O_RDONLY);
                if (fd >= 0) {
                    (void)ioctl(fd, DKIOCGETBLOCKSIZE, &bsz);
                    (void)ioctl(fd, DKIOCGETBLOCKCOUNT, &bcnt);
                    close(fd);
                }
                pos += (size_t)snprintf(
                    out + pos, cap - pos,
                    "DEV: %-12s bsz=%u blocks=%llu size=%llu\n",
                    dp, bsz, (unsigned long long)bcnt, (unsigned long long)bsz * bcnt
                );
            }
        }
        closedir(d);
    }

    struct statfs *mnts = NULL;
    int mcnt = getmntinfo(&mnts, MNT_NOWAIT);
    for (int i = 0; i < mcnt && pos + 256 < cap; i++) {
        pos += (size_t)snprintf(
            out + pos, cap - pos,
            "MNT: %s -> %s (%s, flags=0x%x, bavail=%llu/%llu)\n",
            mnts[i].f_mntfromname, mnts[i].f_mntonname, mnts[i].f_fstypename,
            mnts[i].f_flags,
            (unsigned long long)mnts[i].f_bavail * mnts[i].f_bsize,
            (unsigned long long)mnts[i].f_blocks * mnts[i].f_bsize
        );
    }

    send_resp(cfd, 1, 0, pos, out, (uint32_t)pos);
    free(out);
}

static void handle_exec(int cfd, char *arg_blob, uint32_t blob_len) {
    /* arg_blob is NUL-separated strings: prog\0arg1\0arg2\0... */
    if (blob_len == 0) {
        send_err_str(cfd, EINVAL, "empty argv");
        return;
    }
    char *argv[128];
    int argc = 0;
    uint32_t i = 0;
    while (i < blob_len && argc < 127) {
        argv[argc++] = arg_blob + i;
        while (i < blob_len && arg_blob[i] != '\0') i++;
        i++;
    }
    argv[argc] = NULL;

    clog("[XS26-INSTALLD] EXEC: %s (argc=%d)\n", argv[0], argc);

    int pfd[2];
    if (pipe(pfd) != 0) {
        send_err_str(cfd, errno, "pipe failed");
        return;
    }

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addclose(&fa, pfd[0]);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&fa, pfd[1]);

    pid_t pid = 0;
    int sp_rc = posix_spawn(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(pfd[1]);

    if (sp_rc != 0) {
        close(pfd[0]);
        send_err_str(cfd, sp_rc, "posix_spawn(%s) failed: %s", argv[0], strerror(sp_rc));
        return;
    }

    size_t cap = 65536;
    size_t len = 0;
    char *out = (char *)malloc(cap);
    if (out) {
        for (;;) {
            if (len + 4096 > cap && cap < 4 * 1024 * 1024) {
                cap *= 2;
                char *nb = (char *)realloc(out, cap);
                if (nb) out = nb;
            }
            size_t space = cap > len ? cap - len : 0;
            if (space == 0) {
                char discard[1024];
                if (read(pfd[0], discard, sizeof(discard)) <= 0) break;
                continue;
            }
            ssize_t r = read(pfd[0], out + len, space);
            if (r < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (r == 0) break;
            len += (size_t)r;
        }
    }
    close(pfd[0]);

    int st = 0;
    (void)waitpid(pid, &st, 0);
    int exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : (128 + WTERMSIG(st));
    clog("[XS26-INSTALLD] EXEC %s -> rc=%d (%zu B output)\n", argv[0], exit_code, len);
    send_resp(cfd, exit_code == 0 ? 1 : 0, exit_code, len, out, (uint32_t)len);
    free(out);
}

static void handle_stat_ls(int cfd, const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        send_err_str(cfd, errno, "lstat(%s): %s", path, strerror(errno));
        return;
    }
    size_t cap = 131072;
    char *out = (char *)malloc(cap);
    if (!out) {
        send_err_str(cfd, ENOMEM, "OOM");
        return;
    }
    size_t pos = 0;
    if (!S_ISDIR(st.st_mode)) {
        char ltarget[1024] = {0};
        if (S_ISLNK(st.st_mode)) {
            ssize_t rl = readlink(path, ltarget, sizeof(ltarget) - 1);
            if (rl > 0) ltarget[rl] = '\0';
        }
        pos += (size_t)snprintf(
            out + pos, cap - pos,
            "mode=0%o uid=%u gid=%u size=%lld %s%s%s\n",
            st.st_mode, st.st_uid, st.st_gid, (long long)st.st_size,
            path, ltarget[0] ? " -> " : "", ltarget
        );
        send_resp(cfd, 1, 0, pos, out, (uint32_t)pos);
        free(out);
        return;
    }

    DIR *d = opendir(path);
    if (!d) {
        free(out);
        send_err_str(cfd, errno, "opendir(%s): %s", path, strerror(errno));
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL && pos + 512 < cap) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[2048];
        snprintf(child, sizeof(child), "%s/%s", strcmp(path, "/") == 0 ? "" : path, de->d_name);
        struct stat cst;
        memset(&cst, 0, sizeof(cst));
        (void)lstat(child, &cst);
        char ltarget[512] = {0};
        if (S_ISLNK(cst.st_mode)) {
            ssize_t rl = readlink(child, ltarget, sizeof(ltarget) - 1);
            if (rl > 0) ltarget[rl] = '\0';
        }
        pos += (size_t)snprintf(
            out + pos, cap - pos,
            "0%06o %4u:%-4u %12lld %s%s%s\n",
            cst.st_mode, cst.st_uid, cst.st_gid, (long long)cst.st_size,
            de->d_name, ltarget[0] ? " -> " : "", ltarget
        );
    }
    closedir(d);
    send_resp(cfd, 1, 0, pos, out, (uint32_t)pos);
    free(out);
}

/* ---------- Live /dev/klog Ring Buffer + IORegistry / AFU / IOHID Touch Probe ---------- */
#define KLOG_CAP (1024 * 1024)
static char g_klog_buf[KLOG_CAP];
static size_t g_klog_len = 0;
static pthread_mutex_t g_klog_mtx = PTHREAD_MUTEX_INITIALIZER;

static void *klog_reader_thread(void *arg) {
    (void)arg;
    int kfd = open("/dev/klog", O_RDONLY);
    if (kfd < 0) return NULL;
    char tmp[4096];
    for (;;) {
        ssize_t n = read(kfd, tmp, sizeof(tmp));
        if (n <= 0) {
            usleep(50000);
            continue;
        }
        pthread_mutex_lock(&g_klog_mtx);
        if ((size_t)n >= KLOG_CAP - 1) {
            memcpy(g_klog_buf, tmp + ((size_t)n - (KLOG_CAP - 1)), KLOG_CAP - 1);
            g_klog_len = KLOG_CAP - 1;
        } else {
            if (g_klog_len + (size_t)n >= KLOG_CAP - 1) {
                size_t drop = (g_klog_len + (size_t)n) - (KLOG_CAP - 1);
                memmove(g_klog_buf, g_klog_buf + drop, g_klog_len - drop);
                g_klog_len -= drop;
            }
            memcpy(g_klog_buf + g_klog_len, tmp, (size_t)n);
            g_klog_len += (size_t)n;
        }
        g_klog_buf[g_klog_len] = '\0';
        pthread_mutex_unlock(&g_klog_mtx);
    }
    return NULL;
}

typedef struct {
    char  *buf;
    size_t len;
    size_t cap;
} strbuf_t;

static void sb_appendf(strbuf_t *sb, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char tmp[2048];
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= sizeof(tmp)) n = (int)sizeof(tmp) - 1;
    if (sb->len + (size_t)n + 1 > sb->cap) {
        size_t ncap = sb->cap ? sb->cap * 2 : 65536;
        while (ncap < sb->len + (size_t)n + 1) ncap *= 2;
        char *nb = (char *)realloc(sb->buf, ncap);
        if (!nb) return;
        sb->buf = nb;
        sb->cap = ncap;
    }
    memcpy(sb->buf + sb->len, tmp, (size_t)n);
    sb->len += (size_t)n;
    sb->buf[sb->len] = '\0';
}

static int ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return 0;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nl) return 1;
    }
    return 0;
}

static int match_touch_diag_node(const char *name, const char *cls, const char *path) {
    static const char *const kPat[] = {
        "spi1", "touch", "hid", "aid", "firmware", "afu", "pmu", "acorn",
        "eeprom", "disp0", "mipi", "lcd", "summit", "chosen", "syscfg",
        "grape", "backlight", "clpc"
    };
    for (size_t i = 0; i < sizeof(kPat) / sizeof(kPat[0]); i++) {
        if (ci_contains(name, kPat[i]) || ci_contains(cls, kPat[i]) || ci_contains(path, kPat[i])) {
            return 1;
        }
    }
    return 0;
}

typedef struct {
    strbuf_t *sb;
    uint32_t  report_cnt;
} hid_sniff_ctx_t;

static void hid_report_cb(void *context, int result, void *sender, int type,
                          uint32_t reportID, uint8_t *report, long reportLength) {
    (void)result;
    (void)sender;
    (void)type;
    hid_sniff_ctx_t *ctx = (hid_sniff_ctx_t *)context;
    if (!ctx || !ctx->sb) return;
    ctx->report_cnt++;
    if (ctx->report_cnt <= 40) {
        sb_appendf(ctx->sb, "  [HID-REPORT #%u] id=0x%x len=%ld hex=", ctx->report_cnt, reportID, reportLength);
        long show = reportLength < 32 ? reportLength : 32;
        for (long i = 0; i < show; i++) {
            sb_appendf(ctx->sb, "%02x", report[i]);
        }
        sb_appendf(ctx->sb, "\n");
    }
}

static void handle_touch_diag(int cfd, uint64_t mode, uint64_t arg2, const char *path,
                              const uint8_t *payload, uint32_t payload_len) {
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit", RTLD_LAZY);
    if (!iokit) iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", RTLD_LAZY);
    if (!cf) cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    if (!iokit || !cf) {
        send_err_str(cfd, ENOENT, "dlopen IOKit/CoreFoundation failed");
        return;
    }

    typedef unsigned int io_obj_t;
    typedef int kr_t;
    typedef unsigned long cf_type_id_t;

    kr_t (*p_IORegistryCreateIterator)(unsigned int, const char *, uint32_t, io_obj_t *) =
        dlsym(iokit, "IORegistryCreateIterator");
    io_obj_t (*p_IOIteratorNext)(io_obj_t) = dlsym(iokit, "IOIteratorNext");
    kr_t (*p_IOObjectRelease)(io_obj_t) = dlsym(iokit, "IOObjectRelease");
    kr_t (*p_IORegistryEntryGetName)(io_obj_t, char *) = dlsym(iokit, "IORegistryEntryGetName");
    kr_t (*p_IOObjectGetClass)(io_obj_t, char *) = dlsym(iokit, "IOObjectGetClass");
    kr_t (*p_IORegistryEntryGetPath)(io_obj_t, const char *, char *) = dlsym(iokit, "IORegistryEntryGetPath");
    kr_t (*p_IORegistryEntryGetRegistryEntryID)(io_obj_t, uint64_t *) = dlsym(iokit, "IORegistryEntryGetRegistryEntryID");
    kr_t (*p_IOServiceGetBusyState)(io_obj_t, uint32_t *) = dlsym(iokit, "IOServiceGetBusyState");
    kr_t (*p_IORegistryEntryCreateCFProperties)(io_obj_t, void **, const void *, uint32_t) =
        dlsym(iokit, "IORegistryEntryCreateCFProperties");
    void *(*p_IORegistryEntryCreateCFProperty)(io_obj_t, void *, const void *, uint32_t) =
        dlsym(iokit, "IORegistryEntryCreateCFProperty");
    kr_t (*p_IORegistryEntrySetCFProperty)(io_obj_t, void *, void *) =
        dlsym(iokit, "IORegistryEntrySetCFProperty");
    kr_t (*p_IOServiceOpen)(io_obj_t, unsigned int, uint32_t, io_obj_t *) = dlsym(iokit, "IOServiceOpen");
    kr_t (*p_IOServiceClose)(io_obj_t) = dlsym(iokit, "IOServiceClose");
    kr_t (*p_IOConnectCallScalarMethod)(io_obj_t, uint32_t, const uint64_t *, uint32_t, uint64_t *, uint32_t *) =
        dlsym(iokit, "IOConnectCallScalarMethod");

    cf_type_id_t (*p_CFGetTypeID)(const void *) = dlsym(cf, "CFGetTypeID");
    cf_type_id_t (*p_CFStringGetTypeID)(void) = dlsym(cf, "CFStringGetTypeID");
    cf_type_id_t (*p_CFNumberGetTypeID)(void) = dlsym(cf, "CFNumberGetTypeID");
    cf_type_id_t (*p_CFBooleanGetTypeID)(void) = dlsym(cf, "CFBooleanGetTypeID");
    cf_type_id_t (*p_CFDataGetTypeID)(void) = dlsym(cf, "CFDataGetTypeID");
    cf_type_id_t (*p_CFArrayGetTypeID)(void) = dlsym(cf, "CFArrayGetTypeID");
    cf_type_id_t (*p_CFDictionaryGetTypeID)(void) = dlsym(cf, "CFDictionaryGetTypeID");

    long (*p_CFDictionaryGetCount)(const void *) = dlsym(cf, "CFDictionaryGetCount");
    void (*p_CFDictionaryGetKeysAndValues)(const void *, const void **, const void **) =
        dlsym(cf, "CFDictionaryGetKeysAndValues");
    int (*p_CFStringGetCString)(const void *, char *, long, uint32_t) = dlsym(cf, "CFStringGetCString");
    void *(*p_CFStringCreateWithCString)(const void *, const char *, uint32_t) = dlsym(cf, "CFStringCreateWithCString");
    int (*p_CFNumberGetValue)(const void *, long, void *) = dlsym(cf, "CFNumberGetValue");
    int (*p_CFBooleanGetValue)(const void *) = dlsym(cf, "CFBooleanGetValue");
    long (*p_CFDataGetLength)(const void *) = dlsym(cf, "CFDataGetLength");
    const uint8_t *(*p_CFDataGetBytePtr)(const void *) = dlsym(cf, "CFDataGetBytePtr");
    long (*p_CFArrayGetCount)(const void *) = dlsym(cf, "CFArrayGetCount");
    void (*p_CFRelease)(const void *) = dlsym(cf, "CFRelease");

    strbuf_t sb = {NULL, 0, 0};

    if (mode == 0) {
        const char *planes[2] = {"IODeviceTree", "IOService"};
        cf_type_id_t tid_str = p_CFStringGetTypeID ? p_CFStringGetTypeID() : 0;
        cf_type_id_t tid_num = p_CFNumberGetTypeID ? p_CFNumberGetTypeID() : 0;
        cf_type_id_t tid_bol = p_CFBooleanGetTypeID ? p_CFBooleanGetTypeID() : 0;
        cf_type_id_t tid_dat = p_CFDataGetTypeID ? p_CFDataGetTypeID() : 0;
        cf_type_id_t tid_arr = p_CFArrayGetTypeID ? p_CFArrayGetTypeID() : 0;
        cf_type_id_t tid_dic = p_CFDictionaryGetTypeID ? p_CFDictionaryGetTypeID() : 0;

        for (int pi = 0; pi < 2; pi++) {
            io_obj_t it = 0;
            if (!p_IORegistryCreateIterator || p_IORegistryCreateIterator(0, planes[pi], 1U, &it) != 0 || !it) {
                sb_appendf(&sb, "[WARN] IORegistryCreateIterator(%s) failed\n", planes[pi]);
                continue;
            }
            io_obj_t obj = 0;
            while ((obj = p_IOIteratorNext(it)) != 0) {
                char nm[128] = {0}, cl[128] = {0}, pt[512] = {0};
                if (p_IORegistryEntryGetName) (void)p_IORegistryEntryGetName(obj, nm);
                if (p_IOObjectGetClass) (void)p_IOObjectGetClass(obj, cl);
                if (p_IORegistryEntryGetPath) (void)p_IORegistryEntryGetPath(obj, planes[pi], pt);
                if ((path && path[0]) ? (ci_contains(nm, path) || ci_contains(cl, path) || ci_contains(pt, path))
                                      : match_touch_diag_node(nm, cl, pt)) {
                    uint64_t eid = 0;
                    uint32_t busy = 0;
                    if (p_IORegistryEntryGetRegistryEntryID) (void)p_IORegistryEntryGetRegistryEntryID(obj, &eid);
                    if (pi == 1 && p_IOServiceGetBusyState) (void)p_IOServiceGetBusyState(obj, &busy);
                    sb_appendf(&sb, "\n=== [%s] name=%s class=%s id=0x%llx busy=%u path=%s ===\n",
                               planes[pi], nm, cl, (unsigned long long)eid, busy, pt);
                    void *props = NULL;
                    if (p_IORegistryEntryCreateCFProperties &&
                        p_IORegistryEntryCreateCFProperties(obj, &props, NULL, 0) == 0 && props) {
                        long cnt = p_CFDictionaryGetCount(props);
                        if (cnt > 0 && cnt < 4096) {
                            const void **keys = (const void **)calloc((size_t)cnt, sizeof(void *));
                            const void **vals = (const void **)calloc((size_t)cnt, sizeof(void *));
                            if (keys && vals) {
                                p_CFDictionaryGetKeysAndValues(props, keys, vals);
                                for (long k = 0; k < cnt; k++) {
                                    char kbuf[256] = {0};
                                    if (!keys[k] || !p_CFStringGetCString(keys[k], kbuf, sizeof(kbuf), 0x08000100U)) continue;
                                    const void *v = vals[k];
                                    cf_type_id_t vt = v ? p_CFGetTypeID(v) : 0;
                                    if (vt == tid_str) {
                                        char vbuf[512] = {0};
                                        (void)p_CFStringGetCString(v, vbuf, sizeof(vbuf), 0x08000100U);
                                        sb_appendf(&sb, "  %s = \"%s\"\n", kbuf, vbuf);
                                    } else if (vt == tid_num) {
                                        long long nv = 0;
                                        (void)p_CFNumberGetValue(v, 4 /* kCFNumberSInt64Type */, &nv);
                                        sb_appendf(&sb, "  %s = %lld (0x%llx)\n", kbuf, nv, (unsigned long long)nv);
                                    } else if (vt == tid_bol) {
                                        sb_appendf(&sb, "  %s = %s\n", kbuf, p_CFBooleanGetValue(v) ? "true" : "false");
                                    } else if (vt == tid_dat) {
                                        long dlen = p_CFDataGetLength(v);
                                        const uint8_t *dp = p_CFDataGetBytePtr(v);
                                        sb_appendf(&sb, "  %s = <CFData %ldB: ", kbuf, dlen);
                                        long show = dlen < 48 ? dlen : 48;
                                        for (long bi = 0; bi < show; bi++) sb_appendf(&sb, "%02x", dp[bi]);
                                        if (dlen > show) sb_appendf(&sb, "...");
                                        sb_appendf(&sb, " ascii=\"");
                                        for (long bi = 0; bi < show; bi++) {
                                            sb_appendf(&sb, "%c", (dp[bi] >= 32 && dp[bi] < 127) ? (char)dp[bi] : '.');
                                        }
                                        sb_appendf(&sb, "\">\n");
                                    } else if (vt == tid_arr) {
                                        sb_appendf(&sb, "  %s = <CFArray count=%ld>\n", kbuf, p_CFArrayGetCount(v));
                                    } else if (vt == tid_dic) {
                                        sb_appendf(&sb, "  %s = <CFDictionary count=%ld>\n", kbuf, p_CFDictionaryGetCount(v));
                                    } else {
                                        sb_appendf(&sb, "  %s = <CFType id=%lu>\n", kbuf, vt);
                                    }
                                }
                            }
                            free(keys);
                            free(vals);
                        }
                        p_CFRelease(props);
                    }
                }
                p_IOObjectRelease(obj);
            }
            p_IOObjectRelease(it);
        }

        pthread_mutex_lock(&g_klog_mtx);
        sb_appendf(&sb, "\n=== [/dev/klog captured (%zu bytes)] ===\n", g_klog_len);
        if (g_klog_len > 0) {
            size_t tail = (arg2 > 0 && arg2 < g_klog_len) ? (size_t)arg2 : g_klog_len;
            const char *src = g_klog_buf + (g_klog_len - tail);
            if (sb.len + tail + 2 > sb.cap) {
                size_t ncap = sb.len + tail + 4096;
                char *nb = (char *)realloc(sb.buf, ncap);
                if (nb) { sb.buf = nb; sb.cap = ncap; }
            }
            if (sb.len + tail + 2 <= sb.cap) {
                memcpy(sb.buf + sb.len, src, tail);
                sb.len += tail;
                sb.buf[sb.len] = '\0';
            }
        }
        pthread_mutex_unlock(&g_klog_mtx);

        send_resp(cfd, 1, 0, sb.len, sb.buf ? sb.buf : "", (uint32_t)sb.len);
        free(sb.buf);
        return;
    }

    if (mode == 1) {
        if (!payload || payload_len < 8) {
            send_err_str(cfd, EINVAL, "mode=1 requires [uint32 im4p_len][uint32 im4m_len][im4p][im4m]");
            return;
        }
        uint32_t im4p_len = 0, im4m_len = 0;
        memcpy(&im4p_len, payload, 4);
        memcpy(&im4m_len, payload + 4, 4);
        if (8ULL + (uint64_t)im4p_len + (uint64_t)im4m_len > (uint64_t)payload_len) {
            send_err_str(cfd, EINVAL, "payload lengths exceed payload_len (%u + %u + 8 > %u)", im4p_len, im4m_len, payload_len);
            return;
        }
        const uint8_t *im4p_ptr = payload + 8;
        const uint8_t *im4m_ptr = payload + 8 + im4p_len;

        unsigned int *p_task_self = (unsigned int *)dlsym(RTLD_DEFAULT, "mach_task_self_");
        unsigned int task_port = p_task_self ? *p_task_self : 0;

        io_obj_t it = 0;
        io_obj_t boot_obj = 0, aid_obj = 0;
        void *k_img_tag = p_CFStringCreateWithCString(NULL, "Image Tag", 0x08000100U);
        if (p_IORegistryCreateIterator(0, "IOService", 1U, &it) == 0 && it) {
            io_obj_t obj = 0;
            while ((obj = p_IOIteratorNext(it)) != 0) {
                char cl[128] = {0};
                (void)p_IOObjectGetClass(obj, cl);
                if (!boot_obj && strstr(cl, "AppleHIDTransportBootloader") != NULL) {
                    boot_obj = obj;
                    continue;
                }
                if (!aid_obj && (strstr(cl, "AIDImageDownloader") != NULL || strstr(cl, "AppleFirmwareUpdate") != NULL)) {
                    void *tv = (k_img_tag && p_IORegistryEntryCreateCFProperty)
                                   ? p_IORegistryEntryCreateCFProperty(obj, k_img_tag, NULL, 0)
                                   : NULL;
                    long long tag_val = 0;
                    if (tv) {
                        (void)p_CFNumberGetValue(tv, 4, &tag_val);
                        p_CFRelease(tv);
                    }
                    if ((uint32_t)tag_val == 0x6d746677U || (uint32_t)arg2 == (uint32_t)tag_val) {
                        aid_obj = obj;
                        continue;
                    }
                }
                p_IOObjectRelease(obj);
            }
            p_IOObjectRelease(it);
        }
        if (k_img_tag) p_CFRelease(k_img_tag);

        sb_appendf(&sb, "[AFU-PUSH] boot_obj=0x%x aid_obj=0x%x task_port=0x%x im4p=%uB im4m=%uB\n",
                   boot_obj, aid_obj, task_port, im4p_len, im4m_len);

        if (boot_obj && path && path[0] && p_IORegistryEntrySetCFProperty) {
            void *k_hmp = p_CFStringCreateWithCString(NULL, "hid-merge-personality", 0x08000100U);
            void *v_hmp = p_CFStringCreateWithCString(NULL, path, 0x08000100U);
            kr_t sr = p_IORegistryEntrySetCFProperty(boot_obj, k_hmp, v_hmp);
            sb_appendf(&sb, "[AFU-PUSH] setProperty(hid-merge-personality=\"%s\") -> 0x%x\n", path, sr);
            if (k_hmp) p_CFRelease(k_hmp);
            if (v_hmp) p_CFRelease(v_hmp);
        }

        size_t klog_before = 0;
        pthread_mutex_lock(&g_klog_mtx);
        klog_before = g_klog_len;
        pthread_mutex_unlock(&g_klog_mtx);

        if (!aid_obj) {
            sb_appendf(&sb, "[AFU-PUSH] ERROR: AIDImageDownloader (tag=0x6d746677 'mtfw') not found in IOService!\n");
        } else {
            io_obj_t conn = 0;
            kr_t or_rc = p_IOServiceOpen(aid_obj, task_port, 0, &conn);
            sb_appendf(&sb, "[AFU-PUSH] IOServiceOpen(aid_obj) -> rc=0x%x conn=0x%x\n", or_rc, conn);
            if (or_rc == 0 && conn) {
                uint64_t in0[4] = {(uint64_t)(uintptr_t)im4p_ptr, (uint64_t)im4p_len, 0ULL, 0ULL};
                kr_t r0 = p_IOConnectCallScalarMethod(conn, 0, in0, 4, NULL, NULL);
                sb_appendf(&sb, "[AFU-PUSH] selector 0 (stage IM4P) -> 0x%x\n", r0);
                if (im4m_len > 0) {
                    uint64_t in1[5] = {(uint64_t)(uintptr_t)im4m_ptr, (uint64_t)im4m_len, 0ULL, 0ULL, 0ULL};
                    kr_t r1 = p_IOConnectCallScalarMethod(conn, 1, in1, 5, NULL, NULL);
                    sb_appendf(&sb, "[AFU-PUSH] selector 1 (stage IM4M) -> 0x%x\n", r1);
                }
                kr_t r2 = p_IOConnectCallScalarMethod(conn, 2, NULL, 0, NULL, NULL);
                sb_appendf(&sb, "[AFU-PUSH] selector 2 (execute load) -> 0x%x\n", r2);
                p_IOServiceClose(conn);
                usleep(2500000);
            }
        }
        if (boot_obj) p_IOObjectRelease(boot_obj);
        if (aid_obj) p_IOObjectRelease(aid_obj);

        pthread_mutex_lock(&g_klog_mtx);
        size_t delta = (g_klog_len >= klog_before) ? (g_klog_len - klog_before) : g_klog_len;
        sb_appendf(&sb, "\n=== [New /dev/klog after AFU push (%zu bytes)] ===\n%s\n",
                   delta, g_klog_buf + (g_klog_len - delta));
        pthread_mutex_unlock(&g_klog_mtx);

        send_resp(cfd, 1, 0, sb.len, sb.buf ? sb.buf : "", (uint32_t)sb.len);
        free(sb.buf);
        return;
    }

    if (mode == 2) {
        void *(*p_IOHIDManagerCreate)(const void *, uint32_t) = dlsym(iokit, "IOHIDManagerCreate");
        void (*p_IOHIDManagerSetDeviceMatching)(void *, const void *) = dlsym(iokit, "IOHIDManagerSetDeviceMatching");
        kr_t (*p_IOHIDManagerOpen)(void *, uint32_t) = dlsym(iokit, "IOHIDManagerOpen");
        kr_t (*p_IOHIDManagerClose)(void *, uint32_t) = dlsym(iokit, "IOHIDManagerClose");
        void *(*p_IOHIDManagerCopyDevices)(void *) = dlsym(iokit, "IOHIDManagerCopyDevices");
        void (*p_IOHIDManagerScheduleWithRunLoop)(void *, void *, void *) = dlsym(iokit, "IOHIDManagerScheduleWithRunLoop");
        void (*p_IOHIDManagerRegisterInputReportCallback)(void *, void *, void *) =
            dlsym(iokit, "IOHIDManagerRegisterInputReportCallback");
        void *(*p_IOHIDDeviceGetProperty)(void *, void *) = dlsym(iokit, "IOHIDDeviceGetProperty");
        long (*p_CFSetGetCount)(const void *) = dlsym(cf, "CFSetGetCount");
        void (*p_CFSetGetValues)(const void *, const void **) = dlsym(cf, "CFSetGetValues");
        void *(*p_CFRunLoopGetCurrent)(void) = dlsym(cf, "CFRunLoopGetCurrent");
        int (*p_CFRunLoopRunInMode)(void *, double, int) = dlsym(cf, "CFRunLoopRunInMode");
        void **p_kCFRunLoopDefaultMode = (void **)dlsym(cf, "kCFRunLoopDefaultMode");

        if (!p_IOHIDManagerCreate || !p_IOHIDManagerOpen || !p_CFRunLoopRunInMode || !p_kCFRunLoopDefaultMode) {
            send_err_str(cfd, ENOSYS, "IOHIDManager symbols unavailable");
            return;
        }
        void *mgr = p_IOHIDManagerCreate(NULL, 0);
        p_IOHIDManagerSetDeviceMatching(mgr, NULL);
        p_IOHIDManagerScheduleWithRunLoop(mgr, p_CFRunLoopGetCurrent(), *p_kCFRunLoopDefaultMode);
        hid_sniff_ctx_t hctx = {&sb, 0};
        if (p_IOHIDManagerRegisterInputReportCallback) {
            p_IOHIDManagerRegisterInputReportCallback(mgr, (void *)hid_report_cb, &hctx);
        }
        kr_t orc = p_IOHIDManagerOpen(mgr, 0);
        sb_appendf(&sb, "[IOHID] IOHIDManagerOpen rc=0x%x\n", orc);
        void *devs = p_IOHIDManagerCopyDevices ? p_IOHIDManagerCopyDevices(mgr) : NULL;
        if (devs && p_CFSetGetCount && p_CFSetGetValues) {
            long dcnt = p_CFSetGetCount(devs);
            sb_appendf(&sb, "[IOHID] Attached IOHIDDevice count = %ld\n", dcnt);
            if (dcnt > 0 && dcnt < 256) {
                const void **darr = (const void **)calloc((size_t)dcnt, sizeof(void *));
                if (darr) {
                    p_CFSetGetValues(devs, darr);
                    void *k_prod = p_CFStringCreateWithCString(NULL, "Product", 0x08000100U);
                    void *k_tr = p_CFStringCreateWithCString(NULL, "Transport", 0x08000100U);
                    void *k_up = p_CFStringCreateWithCString(NULL, "PrimaryUsagePage", 0x08000100U);
                    void *k_u = p_CFStringCreateWithCString(NULL, "PrimaryUsage", 0x08000100U);
                    for (long i = 0; i < dcnt; i++) {
                        char prod[128] = {0}, tr[128] = {0};
                        long long up = 0, u = 0;
                        const void *vp = p_IOHIDDeviceGetProperty(darr[i], k_prod);
                        const void *vt = p_IOHIDDeviceGetProperty(darr[i], k_tr);
                        const void *vup = p_IOHIDDeviceGetProperty(darr[i], k_up);
                        const void *vu = p_IOHIDDeviceGetProperty(darr[i], k_u);
                        if (vp) (void)p_CFStringGetCString(vp, prod, sizeof(prod), 0x08000100U);
                        if (vt) (void)p_CFStringGetCString(vt, tr, sizeof(tr), 0x08000100U);
                        if (vup) (void)p_CFNumberGetValue(vup, 4, &up);
                        if (vu) (void)p_CFNumberGetValue(vu, 4, &u);
                        sb_appendf(&sb, "  [DEV %ld] Product=\"%s\" Transport=\"%s\" UsagePage=0x%llx Usage=0x%llx\n",
                                   i, prod, tr, (unsigned long long)up, (unsigned long long)u);
                    }
                    if (k_prod) p_CFRelease(k_prod);
                    if (k_tr) p_CFRelease(k_tr);
                    if (k_up) p_CFRelease(k_up);
                    if (k_u) p_CFRelease(k_u);
                    free(darr);
                }
            }
            p_CFRelease(devs);
        }
        double secs = (arg2 > 0 && arg2 <= 30) ? (double)arg2 : 4.0;
        for (int step = 0; step < (int)(secs * 10.0); step++) {
            (void)p_CFRunLoopRunInMode(*p_kCFRunLoopDefaultMode, 0.1, 0);
        }
        sb_appendf(&sb, "[IOHID] Sniffed %u raw HID reports in %.1fs\n", hctx.report_cnt, secs);
        if (p_IOHIDManagerClose) (void)p_IOHIDManagerClose(mgr, 0);
        p_CFRelease(mgr);
        send_resp(cfd, 1, 0, sb.len, sb.buf ? sb.buf : "", (uint32_t)sb.len);
        free(sb.buf);
        return;
    }

    send_err_str(cfd, EINVAL, "unknown OP_TOUCH_DIAG mode %llu", (unsigned long long)mode);
}

static void pause_restored_external(void) {
    typedef int (*fn_proc_pidpath_t)(int pid, void *buf, uint32_t sz);
    typedef int (*fn_proc_name_t)(int pid, void *buf, uint32_t sz);
    fn_proc_pidpath_t p_pidpath = (fn_proc_pidpath_t)dlsym(RTLD_DEFAULT, "proc_pidpath");
    fn_proc_name_t p_proc_name = (fn_proc_name_t)dlsym(RTLD_DEFAULT, "proc_name");
    if (!p_pidpath && !p_proc_name) return;
    for (int pid = 2; pid < 4096; pid++) {
        int hit = 0;
        char pbuf[256];
        if (p_pidpath) {
            memset(pbuf, 0, sizeof(pbuf));
            if (p_pidpath(pid, pbuf, sizeof(pbuf)) > 0 && strstr(pbuf, "restored_external") != NULL) {
                hit = 1;
            }
        }
        if (!hit && p_proc_name) {
            /* Note: XNU MAXCOMLEN=16 truncates "restored_external" -> "restored_externa" */
            memset(pbuf, 0, sizeof(pbuf));
            if (p_proc_name(pid, pbuf, sizeof(pbuf)) > 0 && strncmp(pbuf, "restored_", 9) == 0) {
                hit = 1;
            }
        }
        if (hit) {
            if (kill(pid, SIGSTOP) == 0) {
                clog("[XS26-INSTALLD] Paused %s (pid=%d, SIGSTOP) so 240s host-restore timer cannot reboot!\n", pbuf, pid);
            }
        }
    }
}

static void serve_client(int cfd) {
    pause_restored_external();
    int one = 1;
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    for (;;) {
        req_hdr_t req;
        if (read_exact(cfd, &req, sizeof(req)) != 0) break;
        if (memcmp(req.magic, "XS26", 4) != 0) break;
        if (req.path_len > 65536 || req.payload_len > 64 * 1024 * 1024) break;

        char *path = (char *)malloc((size_t)req.path_len + 1);
        if (!path) break;
        if (req.path_len > 0 && read_exact(cfd, path, req.path_len) != 0) {
            free(path);
            break;
        }
        path[req.path_len] = '\0';

        uint8_t *payload = NULL;
        if (req.payload_len > 0) {
            payload = (uint8_t *)malloc(req.payload_len);
            if (!payload || read_exact(cfd, payload, req.payload_len) != 0) {
                free(payload);
                free(path);
                break;
            }
        }

        if (req.op == OP_PING) {
            handle_ping(cfd);
        } else if (req.op == OP_EXEC) {
            handle_exec(cfd, path, req.path_len);
        } else if (req.op == OP_PREAD) {
            uint64_t nbytes = req.arg2;
            if (nbytes > 32 * 1024 * 1024) {
                send_err_str(cfd, EINVAL, "pread too large");
            } else {
                int fd = open(path, O_RDONLY);
                if (fd < 0) {
                    send_err_str(cfd, errno, "open(%s): %s", path, strerror(errno));
                } else {
                    uint8_t *rbuf = (uint8_t *)malloc((size_t)nbytes);
                    ssize_t got = rbuf ? pread(fd, rbuf, (size_t)nbytes, (off_t)req.arg1) : -1;
                    int e = errno;
                    close(fd);
                    if (got < 0) {
                        send_err_str(cfd, e, "pread(%s, off=%llu, len=%llu): %s",
                                     path, (unsigned long long)req.arg1, (unsigned long long)nbytes, strerror(e));
                    } else {
                        send_resp(cfd, 1, 0, (uint64_t)got, rbuf, (uint32_t)got);
                    }
                    free(rbuf);
                }
            }
        } else if (req.op == OP_PWRITE) {
            int flags = O_RDWR | (req.arg2 ? (O_CREAT | O_TRUNC) : 0);
            mode_t fmode = (req.arg2 >= 0100) ? (mode_t)(req.arg2 & 07777) : 0644;
            int fd = open(path, flags, fmode);
            if (fd < 0) {
                send_err_str(cfd, errno, "open(%s, RDWR): %s", path, strerror(errno));
            } else {
                if (req.arg2 >= 0100) {
                    (void)fchmod(fd, fmode);
                    (void)fchown(fd, 0, 0);
                }
                ssize_t wr = pwrite(fd, payload, req.payload_len, (off_t)req.arg1);
                int e = errno;
                (void)fsync(fd);
                (void)ioctl(fd, DKIOCSYNCHRONIZE);
                close(fd);
                if (wr != (ssize_t)req.payload_len) {
                    send_err_str(cfd, e ? e : EIO, "pwrite(%s, off=%llu, len=%u) wrote %zd: %s",
                                 path, (unsigned long long)req.arg1, req.payload_len, wr, strerror(e));
                } else {
                    clog("[XS26-INSTALLD] PWRITE %s off=%llu len=%u OK\n",
                         path, (unsigned long long)req.arg1, req.payload_len);
                    send_resp(cfd, 1, 0, (uint64_t)wr, "OK", 2);
                }
            }
        } else if (req.op == OP_FS_CTL) {
            if (req.arg1 == 0) {
                int rc = mkdir_p(path, 0755);
                if (rc != 0) send_err_str(cfd, errno, "mkdir_p(%s): %s", path, strerror(errno));
                else send_resp(cfd, 1, 0, 0, "OK", 2);
            } else if (req.arg1 == 1) {
                int uflags = req.arg2 ? MNT_FORCE : 0;
                if (unmount(path, uflags) != 0) send_err_str(cfd, errno, "unmount(%s): %s", path, strerror(errno));
                else {
                    clog("[XS26-INSTALLD] UNMOUNT %s OK\n", path);
                    send_resp(cfd, 1, 0, 0, "OK", 2);
                }
            } else if (req.arg1 == 2) {
                sync();
                send_resp(cfd, 1, 0, 0, "OK", 2);
            } else if (req.arg1 == 3) {
                if (unlink(path) != 0 && errno != ENOENT) send_err_str(cfd, errno, "unlink(%s): %s", path, strerror(errno));
                else send_resp(cfd, 1, 0, 0, "OK", 2);
            } else {
                send_err_str(cfd, EINVAL, "unknown FS_CTL %llu", (unsigned long long)req.arg1);
            }
        } else if (req.op == OP_STREAM_UNPACK) {
            handle_stream_unpack(cfd, path);
        } else if (req.op == OP_STAT_LS) {
            handle_stat_ls(cfd, path);
        } else if (req.op == OP_TOUCH_DIAG) {
            handle_touch_diag(cfd, req.arg1, req.arg2, path, payload, req.payload_len);
        } else if (req.op == OP_REBOOT) {
            clog("[XS26-INSTALLD] Syncing & rebooting (howto=%llu)...\n", (unsigned long long)req.arg1);
            send_resp(cfd, 1, 0, 0, "REBOOTING", 9);
            free(payload);
            free(path);
            close(cfd);
            sync();
            sleep(1);
#ifndef TEST_HOST_MODE
            reboot((int)req.arg1);
#endif
            return;
        } else {
            send_err_str(cfd, EINVAL, "unknown op %u", req.op);
        }

        free(payload);
        free(path);
    }
    close(cfd);
}

static int start_tcp_listener(uint16_t port) {
    int s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s >= 0) {
        int one = 1;
        int zero = 0;
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        struct sockaddr_in6 a6;
        memset(&a6, 0, sizeof(a6));
        a6.sin6_len = sizeof(a6);
        a6.sin6_family = AF_INET6;
        a6.sin6_port = htons(port);
        a6.sin6_addr = in6addr_any;
        if (bind(s, (struct sockaddr *)&a6, sizeof(a6)) == 0 && listen(s, 8) == 0) {
            return s;
        }
        close(s);
    }
    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int one = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in a4;
    memset(&a4, 0, sizeof(a4));
    a4.sin_len = sizeof(a4);
    a4.sin_family = AF_INET;
    a4.sin_port = htons(port);
    a4.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(s, (struct sockaddr *)&a4, sizeof(a4)) != 0 || listen(s, 8) != 0) {
        close(s);
        return -1;
    }
    return s;
}

static void print_sysctl_str(const char *name) {
    char val[256];
    size_t len = sizeof(val) - 1;
    memset(val, 0, sizeof(val));
    if (sysctlbyname(name, val, &len, NULL, 0) == 0) {
        clog("  [SYSCTL] %s = %s\n", name, val);
    }
}

static void print_sysctl_u64(const char *name) {
    uint64_t val = 0;
    size_t len = sizeof(val);
    if (sysctlbyname(name, &val, &len, NULL, 0) == 0) {
        clog("  [SYSCTL] %s = %llu\n", name, (unsigned long long)val);
    }
}

static int scan_dev_disks(int log_items) {
    DIR *d = opendir("/dev");
    if (!d) return 0;
    int disk_cnt = 0;
    int has_disk0 = 0;
    struct dirent *de;
    char line[384];
    int pos = 0;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "disk", 4) == 0 || strncmp(de->d_name, "md", 2) == 0) {
            if (strcmp(de->d_name, "disk0") == 0) has_disk0 = 1;
            disk_cnt++;
            if (log_items) {
                int w = snprintf(line + pos, sizeof(line) - (size_t)pos, " %s", de->d_name);
                if (w > 0 && pos + w < (int)sizeof(line) - 16) {
                    pos += w;
                } else {
                    clog("  [DEV]%s\n", line);
                    pos = snprintf(line, sizeof(line), " %s", de->d_name);
                }
            }
        }
    }
    if (log_items && pos > 0) {
        clog("  [DEV]%s\n", line);
    }
    closedir(d);
    return has_disk0 ? disk_cnt : 0;
}

typedef unsigned int mach_port_t;
typedef unsigned int io_iterator_t;
typedef unsigned int io_object_t;
typedef int kern_return_t;

typedef void *(*fn_IOServiceMatching_t)(const char *name);
typedef kern_return_t (*fn_IOServiceGetMatchingServices_t)(mach_port_t mainPort, void *matching, io_iterator_t *existing);
typedef io_object_t (*fn_IOIteratorNext_t)(io_iterator_t iterator);
typedef kern_return_t (*fn_IOObjectRelease_t)(io_object_t object);

static void probe_iokit_drivers(void) {
    void *h = dlopen("/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit", RTLD_LAZY);
    if (!h) {
        h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    }
    if (!h) {
        clog("  [IOKIT] dlopen unavailable on ramdisk\n");
        return;
    }
    fn_IOServiceMatching_t p_match = (fn_IOServiceMatching_t)dlsym(h, "IOServiceMatching");
    fn_IOServiceGetMatchingServices_t p_get = (fn_IOServiceGetMatchingServices_t)dlsym(h, "IOServiceGetMatchingServices");
    fn_IOIteratorNext_t p_next = (fn_IOIteratorNext_t)dlsym(h, "IOIteratorNext");
    fn_IOObjectRelease_t p_rel = (fn_IOObjectRelease_t)dlsym(h, "IOObjectRelease");
    if (!p_match || !p_get || !p_next || !p_rel) {
        clog("  [IOKIT] symbol lookup incomplete\n");
        return;
    }

    static const char *const kClasses[] = {
        "AppleARMPE",
        "AppleSPMI",
        "AppleSPMIPMU",
        "AppleMobileDispH11P",
        "AppleSynopsysMIPIDSI",
        "AppleSummitLCD",
        "AppleAcornDisplayPMU",
        "AppleFAN53740",
        "AppleHIDTransportSPI",
        "AppleEmbeddedTouchEEPROM",
        "AppleANS2NVMeController",
        "AppleCS42L75Audio",
        "AppleCS35L27Amp",
        "AppleHapticsSupportCallan",
        "AppleC26Charger",
        "AppleIDBusCharger",
        "AppleSMCWirelessCharger",
    };

    for (size_t i = 0; i < sizeof(kClasses) / sizeof(kClasses[0]); i++) {
        io_iterator_t it = 0;
        void *dict = p_match(kClasses[i]);
        uint32_t cnt = 0;
        if (dict && p_get(0, dict, &it) == 0 && it != 0) {
            io_object_t obj;
            while ((obj = p_next(it)) != 0) {
                cnt++;
                p_rel(obj);
            }
            p_rel(it);
        }
        clog("  [IOKIT] %-27s : %s (instances=%u)\n", kClasses[i], cnt > 0 ? "ACTIVE" : "0", cnt);
    }
}

#ifndef TEST_HOST_MODE
static void restart_commcenter_if_running(void) {
    typedef int (*fn_proc_pidpath_t)(int pid, void *buf, uint32_t sz);
    typedef int (*fn_proc_name_t)(int pid, void *buf, uint32_t sz);
    fn_proc_pidpath_t p_pidpath = (fn_proc_pidpath_t)dlsym(RTLD_DEFAULT, "proc_pidpath");
    fn_proc_name_t p_proc_name = (fn_proc_name_t)dlsym(RTLD_DEFAULT, "proc_name");
    if (!p_pidpath && !p_proc_name) return;
    for (int pid = 2; pid < 4096; pid++) {
        int hit = 0;
        char pbuf[256];
        if (p_pidpath) {
            memset(pbuf, 0, sizeof(pbuf));
            if (p_pidpath(pid, pbuf, sizeof(pbuf)) > 0 &&
                (strstr(pbuf, "/CommCenter") != NULL || strstr(pbuf, "AppleBasebandManager") != NULL)) {
                hit = 1;
            }
        }
        if (!hit && p_proc_name) {
            memset(pbuf, 0, sizeof(pbuf));
            if (p_proc_name(pid, pbuf, sizeof(pbuf)) > 0 &&
                (strncmp(pbuf, "CommCenter", 10) == 0 || strncmp(pbuf, "AppleBaseband", 13) == 0)) {
                hit = 1;
            }
        }
        if (hit && kill(pid, SIGKILL) == 0) {
            clog("  [NAND-BB] Restarted early %s (pid=%d) after Baseband-Data mount\n", pbuf, pid);
        }
    }
}

static void mount_nand_baseband_early(void) {
    struct statfs root_sfs;
    if (statfs("/", &root_sfs) != 0) return;
    /* On NAND Dual-Boot, root f_mntfromname is /dev/diskXs1 (not /dev/md0) */
    if (strncmp(root_sfs.f_mntfromname, "/dev/disk", 9) != 0) return;
    const char *p = root_sfs.f_mntfromname + 9;
    char cont_digits[16];
    size_t di = 0;
    while (*p >= '0' && *p <= '9' && di + 1 < sizeof(cont_digits)) {
        cont_digits[di++] = *p++;
    }
    cont_digits[di] = '\0';
    if (di == 0 || strcmp(p, "s1") != 0) return;

    char bb_dev[64];
    snprintf(bb_dev, sizeof(bb_dev), "/dev/disk%ss4", cont_digits);

    struct stat st_bb;
    struct statfs var_sfs;
    for (int wait_i = 0; wait_i < 25; wait_i++) {
        if (stat(bb_dev, &st_bb) == 0 &&
            statfs("/private/var", &var_sfs) == 0 &&
            strcmp(var_sfs.f_mntonname, "/private/var") == 0) {
            break;
        }
        usleep(100000);
    }
    if (stat(bb_dev, &st_bb) != 0) return;

    (void)mkdir("/private/var/wireless", 0755);
    (void)mkdir("/private/var/wireless/baseband_data", 0755);

    struct statfs bb_sfs;
    if (statfs("/private/var/wireless/baseband_data", &bb_sfs) == 0 &&
        strcmp(bb_sfs.f_mntonname, "/private/var/wireless/baseband_data") != 0) {
        const char *mount_bin = "/System/Library/Filesystems/apfs.fs/mount_apfs";
        struct stat st_mb;
        if (stat(mount_bin, &st_mb) != 0) {
            mount_bin = "/sbin/mount_apfs";
        }
        pid_t pid = 0;
        char *argv_m[] = {
            (char *)mount_bin,
            (char *)"-o",
            (char *)"nosuid,nodev,nobrowse",
            bb_dev,
            (char *)"/private/var/wireless/baseband_data",
            NULL
        };
        if (posix_spawn(&pid, mount_bin, NULL, NULL, argv_m, environ) == 0) {
            int st = 0;
            (void)waitpid(pid, &st, 0);
            clog("  [NAND] Early-mounted %s -> /private/var/wireless/baseband_data (status=%d)\n", bb_dev, st);
            if (statfs("/private/var/wireless/baseband_data", &bb_sfs) == 0 &&
                strcmp(bb_sfs.f_mntonname, "/private/var/wireless/baseband_data") == 0) {
                if (stat("/private/var/wireless/baseband_data/bbfs", &st_bb) != 0) {
                    if (mkdir("/private/var/wireless/baseband_data/bbfs", 0710) == 0) {
                        (void)chown("/private/var/wireless/baseband_data/bbfs", 25, 25);
                    }
                }
                restart_commcenter_if_running();
            }
        }
    }
}

static void ensure_nand_baseband_and_usb(void) {
    mount_nand_baseband_early();
    struct statfs root_sfs;
    if (statfs("/", &root_sfs) != 0) return;
    if (strncmp(root_sfs.f_mntfromname, "/dev/disk", 9) != 0) return;

    /* Fallback USB D+ pull-up via IOKit IOUSBDeviceControllerSetDescription if USB isn't active yet */
    void *iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
    void *cf    = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
    if (!iokit || !cf) return;

    typedef int (*fn_ctrl_create_t)(const void *, void **);
    typedef void *(*fn_desc_create_t)(const void *, void *);
    typedef void (*fn_desc_set_str_t)(void *, void *);
    typedef int (*fn_ctrl_set_desc_t)(void *, void *);
    typedef void *(*fn_cfstr_t)(const void *, const char *, uint32_t);
    typedef void (*fn_cfrel_t)(void *);

    fn_ctrl_create_t p_cc   = (fn_ctrl_create_t)dlsym(iokit, "IOUSBDeviceControllerCreate");
    fn_desc_create_t p_dc   = (fn_desc_create_t)dlsym(iokit, "IOUSBDeviceDescriptionCreateFromDefaultsAndController");
    if (!p_dc)       p_dc   = (fn_desc_create_t)dlsym(iokit, "IOUSBDeviceDescriptionCreateFromController");
    fn_desc_set_str_t p_ss  = (fn_desc_set_str_t)dlsym(iokit, "IOUSBDeviceDescriptionSetSerialString");
    fn_ctrl_set_desc_t p_sd = (fn_ctrl_set_desc_t)dlsym(iokit, "IOUSBDeviceControllerSetDescription");
    fn_cfstr_t p_cfs        = (fn_cfstr_t)dlsym(cf, "CFStringCreateWithCString");
    fn_cfrel_t p_cfr        = (fn_cfrel_t)dlsym(cf, "CFRelease");

    if (p_cc && p_dc && p_sd && p_cfs && p_cfr) {
        void *ctrl = NULL;
        if (p_cc(NULL, &ctrl) == 0 && ctrl != NULL) {
            void *desc = p_dc(NULL, ctrl);
            if (desc != NULL) {
                if (p_ss) {
                    void *sn = p_cfs(NULL, "00008020-0000000000000000", 0x08000100U);
                    if (sn) {
                        p_ss(desc, sn);
                        p_cfr(sn);
                    }
                }
                int urc = p_sd(ctrl, desc);
                clog("  [NAND-USB] IOUSBDeviceControllerSetDescription rc=0x%x\n", urc);
                p_cfr(desc);
            }
            p_cfr(ctrl);
        }
    }
}
#endif

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

#ifdef TEST_HOST_MODE
    uint16_t port = (argc > 1) ? (uint16_t)atoi(argv[1]) : 22229;
    int srv = start_tcp_listener(port);
    if (srv < 0) return 2;
    printf("READY:%u\n", port);
    fflush(stdout);
    for (;;) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) continue;
        serve_client(cfd);
    }
#else
    (void)argc;
    (void)argv;
    g_cons_fd = open("/dev/console", O_WRONLY | O_NOCTTY);
    mount_nand_baseband_early();
    pthread_t klog_tid;
    (void)pthread_create(&klog_tid, NULL, klog_reader_thread, NULL);
    sleep(1);

    clog("\n============================================================\n");
    clog("[XS26-DIAG] Darwin 25.0.0 (23A355) Userland Alive on D321AP!\n");
    clog("============================================================\n");

    struct utsname u;
    if (uname(&u) == 0) {
        clog("  [UNAME] %s %s (%s)\n", u.sysname, u.release, u.machine);
        clog("  [VER]   %s\n", u.version);
    }
    print_sysctl_str("hw.model");
    print_sysctl_str("kern.osbuildversion");
    print_sysctl_str("kern.bootargs");
    print_sysctl_u64("hw.memsize");
    print_sysctl_u64("hw.ncpu");

    struct statfs *mnts = NULL;
    int mcnt = getmntinfo(&mnts, MNT_NOWAIT);
    for (int i = 0; i < mcnt; i++) {
        clog("  [MNT]   %s -> %s (%s)\n", mnts[i].f_mntfromname, mnts[i].f_mntonname, mnts[i].f_fstypename);
    }

    if (scan_dev_disks(0) == 0) {
        sleep(3);
    }
    (void)scan_dev_disks(1);
    probe_iokit_drivers();
    ensure_nand_baseband_and_usb();

    int srv = -1;
    for (int attempt = 0; attempt < 20; attempt++) {
        srv = start_tcp_listener(2222);
        if (srv >= 0) break;
        sleep(1);
    }
    if (srv < 0) {
        clog("[XS26-INSTALLD] ERROR: bind([::]:2222) failed: %s\n", strerror(errno));
        for (;;) sleep(60);
    }

    clog("============================================================\n");
    clog("[XS26-INSTALLD] Listening on USB usbmuxd TCP port 2222!\n");
    clog("============================================================\n");

    sleep(5);
    pause_restored_external();

    for (;;) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            usleep(100000);
            continue;
        }
        serve_client(cfd);
    }
#endif
}
"""


def compile_diag_binary(out_bin: str) -> bytes:
    os.makedirs(os.path.dirname(os.path.abspath(out_bin)), exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".c", mode="w", delete=False) as cf:
        cf.write(XS26_DIAG_C)
        c_path = cf.name
    with tempfile.NamedTemporaryFile(suffix=".plist", mode="wb", delete=False) as ef:
        ef.write(plistlib.dumps(DIAG_ENTITLEMENTS, fmt=plistlib.FMT_XML))
        ent_path = ef.name
    try:
        subprocess.run(
            [
                "xcrun",
                "--sdk",
                "iphoneos",
                "clang",
                "-arch",
                "arm64e",
                "-miphoneos-version-min=16.0",
                "-Os",
                "-Wall",
                "-Wextra",
                "-lcompression",
                c_path,
                "-o",
                out_bin,
            ],
            check=True,
        )
        subprocess.run(
            [
                "codesign",
                "-f",
                "-s",
                "-",
                "-i",
                "com.xs26.diag",
                "--entitlements",
                ent_path,
                "--generate-entitlement-der",
                out_bin,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    finally:
        for p in (c_path, ent_path):
            if os.path.exists(p):
                os.remove(p)

    cdh = compute_macho_cdhash(out_bin)
    print(f"[+] Compiled & DER-entitlement-signed arm64e {out_bin} ({os.path.getsize(out_bin)} bytes, CDHash={cdh.hex()})")
    return cdh


def build_diag_ramdisk_dmg(diag_bin: str, out_dmg: str):
    with tempfile.TemporaryDirectory() as td:
        base_dmg = os.path.join(td, "base.dmg")
        mnt_dir = os.path.join(td, "mnt")
        os.makedirs(mnt_dir, exist_ok=True)

        subprocess.run(
            ["ipsw", "img4", "im4p", "extract", "--output", base_dmg, STOCK_RD_IM4P],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        shutil.copyfile(base_dmg, out_dmg)

        with open(diag_bin, "rb") as f:
            bin_bytes = f.read()

        plist_dict = {
            "EnablePressuredExit": False,
            "KeepAlive": True,
            "Label": "com.xs26.diag",
            "POSIXSpawnType": "Interactive",
            "ProgramArguments": ["/usr/sbin/xs26_diag"],
            "RunAtLoad": True,
            "StandardErrorPath": "/dev/console",
            "StandardOutPath": "/dev/console",
            "Umask": 0,
        }
        plist_bytes = plistlib.dumps(plist_dict, fmt=plistlib.FMT_XML)

        subprocess.run(
            ["hdiutil", "attach", "-readwrite", "-owners", "off", "-nobrowse", "-mountpoint", mnt_dir, out_dmg],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            donor_bin = os.path.join(mnt_dir, "usr/sbin/dietappleh16camerad")
            target_bin = os.path.join(mnt_dir, "usr/sbin/xs26_diag")
            donor_plist = os.path.join(mnt_dir, "System/Library/LaunchDaemons/com.apple.dietappleh16camerad.plist")
            target_plist = os.path.join(mnt_dir, "System/Library/LaunchDaemons/com.xs26.diag.plist")

            with open(donor_bin, "r+b") as f:
                f.seek(0)
                f.write(bin_bytes)
                f.truncate()
            os.rename(donor_bin, target_bin)

            with open(donor_plist, "r+b") as f:
                f.seek(0)
                f.write(plist_bytes)
                f.truncate()
            os.rename(donor_plist, target_plist)
        finally:
            subprocess.run(
                ["hdiutil", "detach", mnt_dir],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

        subprocess.run(
            ["hdiutil", "attach", "-readonly", "-owners", "on", "-nobrowse", "-mountpoint", mnt_dir, out_dmg],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            tb = os.path.join(mnt_dir, "usr/sbin/xs26_diag")
            tp = os.path.join(mnt_dir, "System/Library/LaunchDaemons/com.xs26.diag.plist")
            sb = os.stat(tb)
            sp = os.stat(tp)
            if (sb.st_uid, sb.st_gid, sb.st_mode & 0o777, sb.st_flags & 0x20) != (0, 0, 0o755, 0):
                raise AssertionError(
                    f"Bad xs26_diag inode attributes: uid={sb.st_uid} gid={sb.st_gid} mode={oct(sb.st_mode)} flags={hex(sb.st_flags)}"
                )
            if (sp.st_uid, sp.st_gid, sp.st_mode & 0o777, sp.st_flags & 0x20) != (0, 0, 0o644, 0):
                raise AssertionError(
                    f"Bad plist inode attributes: uid={sp.st_uid} gid={sp.st_gid} mode={oct(sp.st_mode)} flags={hex(sp.st_flags)}"
                )
            with open(tb, "rb") as f:
                if f.read() != bin_bytes:
                    raise AssertionError("xs26_diag content mismatch on APFS verification")
        finally:
            subprocess.run(
                ["hdiutil", "detach", mnt_dir],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

    with open(out_dmg, "rb") as f:
        hdr = f.read(64)
    if hdr[32:36] != b"NXSB":
        raise AssertionError(f"Expected raw APFS NXSB superblock at +0x20, got {hdr[32:36]!r}")
    print(f"[+] Built & root:wheel-verified APFS diagnostic+installer ramdisk DMG ({os.path.getsize(out_dmg)} bytes)")


def main():
    im4m = "build/manifest_live.im4m" if os.path.exists("build/manifest_live.im4m") else "build/manifest.im4m"
    cdh = compile_diag_binary(OUT_DIAG_BIN)
    with tempfile.TemporaryDirectory() as td:
        tmp_dmg = os.path.join(td, "ramdisk_26_diag.dmg")
        build_diag_ramdisk_dmg(OUT_DIAG_BIN, tmp_dmg)
        subprocess.run(
            ["ipsw", "img4", "im4p", "create", "--type", "rdsk", "--compress", "none", "--output", OUT_RD_IM4P, tmp_dmg],
            check=True,
        )
    subprocess.run(
        ["ipsw", "img4", "create", "--im4p", OUT_RD_IM4P, "--type", "rdsk", "--im4m", im4m, "--output", OUT_RD_IMG4],
        check=True,
    )

    raw_base_tc = extract_im4p_payload(STOCK_TC_IM4P)
    parsed = parse_trustcache(raw_base_tc)
    merged = {k: (v[0], v[1]) for k, v in parsed["entries"].items()}
    merged[cdh] = (CS_HASHTYPE_SHA256, 0)
    tc_bytes = build_v1_trustcache(merged)
    pack_trustcache_outputs(tc_bytes, OUT_TC_RAW, OUT_TC_IM4P, OUT_TC_IMG4, im4m)
    print(f"[OK] Packed diagnostic+installer ramdisk ({OUT_RD_IMG4}) + v1 TrustCache ({OUT_TC_IMG4}, {len(merged)} entries)")

    dual_tcs = (
        STOCK_TC_IM4P,
        "build/tc_p11_rootfs.im4p",
        "build/tc_p11_cryptex_os.im4p",
        "build/tc_m5_cryptex_os.im4p",
        "build/tc_p11_cryptex_app.im4p",
        "build/tc_m5_base_rootfs.im4p",
        "build/tc_m5_rootfs.im4p",
    )
    if all(os.path.exists(p) for p in dual_tcs):
        dual_merged = {}
        for p in dual_tcs:
            d = parse_trustcache(extract_im4p_payload(p))
            for k, v in d["entries"].items():
                prev = dual_merged.get(k)
                cat = v[2] if len(v) >= 3 else 0
                if prev is None or cat > prev[2]:
                    dual_merged[k] = (v[0], v[1] | (prev[1] if prev else 0), cat)
                else:
                    dual_merged[k] = (prev[0], prev[1] | v[1], prev[2])
        # Keep archive-embedded xs26_diag CDHash + live on-NAND xs26_diag CDHash + current build/xs26_diag CDHash valid simultaneously
        dual_merged[bytes.fromhex("6953c0b6aac130ad9eb1c8b860d8bae2e2288752")] = (CS_HASHTYPE_SHA256, 0, 0)
        dual_merged[bytes.fromhex("1eac4de783def320d5c230344d95930fbe81a7da")] = (CS_HASHTYPE_SHA256, 0, 0)
        dual_merged[cdh] = (CS_HASHTYPE_SHA256, 0, 0)
        dual_bytes = build_v2_trustcache(dual_merged)
        pack_trustcache_outputs(
            dual_bytes,
            "build/trustcache_26_full_dualboot.raw",
            "build/trustcache_26_full_dualboot.im4p",
            "build/trustcache_26_full_dualboot.img4",
            im4m,
        )
        print(f"[OK] Synced unified Dual-Boot v2 TrustCache (build/trustcache_26_full_dualboot.img4, {len(dual_merged)} entries)")


if __name__ == "__main__":
    main()
