/*
 * Dynamic PAM session helper for Epitaph's static musl service manager.
 *
 * The forked service process execs this helper in place so that
 * pam_open_session runs in the service's own PID. Modules such as
 * pam_loginuid and pam_systemd therefore act on the service's main PID.
 * After opening the session, the helper forks (sd-pam) to close the
 * session when the parent exits, writes the updated PAM environment back
 * to the inherited memfd, and execs back into the service manager binary
 * to finish sandboxing and exec the service command.
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <syslog.h>
#include <unistd.h>

#include <security/pam_appl.h>

#define EXIT_PAM 224

static ssize_t write_all(int fd, const void *buf, size_t len) {
    const char *p = buf;
    size_t left = len;
    while (left > 0) {
        ssize_t n = write(fd, p, left);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += n;
        left -= (size_t)n;
    }
    return 0;
}

static void report_failure(int complain_fd, int report_fd, const char *unit,
                           const char *fmt, ...) {
    char msg[1024];
    int n = snprintf(msg, sizeof(msg), "%s\nset up PAM session: ", unit);
    if (n > 0 && (size_t)n < sizeof(msg)) {
        va_list ap;
        va_start(ap, fmt);
        int m = vsnprintf(msg + n, sizeof(msg) - (size_t)n, fmt, ap);
        va_end(ap);
        if (m > 0) {
            size_t total = (size_t)n + (size_t)m;
            if (total >= sizeof(msg))
                total = sizeof(msg) - 1;
            if (complain_fd >= 0) {
                while (write(complain_fd, msg, total) < 0 && errno == EINTR)
                    ;
            }
        }
    }
    if (report_fd >= 0)
        (void)write_all(report_fd, "!", 1);
}

static int parse_int(const char *s, int *out) {
    if (!s || !*s)
        return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || *end != '\0' || v < INT_MIN || v > INT_MAX)
        return -1;
    *out = (int)v;
    return 0;
}

static int parse_uint32(const char *s, unsigned int *out) {
    if (!s || !*s || *s == '-')
        return -1;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno != 0 || *end != '\0' || v > UINT_MAX)
        return -1;
    *out = (unsigned int)v;
    return 0;
}

static int parse_fd_list(const char *s, int **out_fds, size_t *out_len) {
    *out_fds = NULL;
    *out_len = 0;
    if (!s || !*s)
        return 0;

    size_t count = 1;
    for (const char *p = s; *p; p++) {
        if (*p == ',')
            count++;
    }
    int *fds = calloc(count, sizeof(int));
    if (!fds)
        return -1;

    size_t n = 0;
    const char *p = s;
    while (*p) {
        char *end = NULL;
        errno = 0;
        long v = strtol(p, &end, 10);
        if (errno != 0 || end == p || v < 0 || v > INT_MAX ||
            (*end != ',' && *end != '\0')) {
            free(fds);
            return -1;
        }
        fds[n++] = (int)v;
        if (*end == ',')
            p = end + 1;
        else
            break;
    }
    *out_fds = fds;
    *out_len = n;
    return 0;
}

static int pam_conv_fn(int num_msg, const struct pam_message **msg,
                       struct pam_response **resp, void *appdata_ptr) {
    (void)appdata_ptr;
    if (num_msg <= 0 || !msg || !resp)
        return PAM_CONV_ERR;

    struct pam_response *responses = calloc((size_t)num_msg, sizeof(*responses));
    if (!responses)
        return PAM_BUF_ERR;

    for (int i = 0; i < num_msg; i++) {
        if (!msg[i]) {
            free(responses);
            return PAM_CONV_ERR;
        }
        switch (msg[i]->msg_style) {
        case PAM_ERROR_MSG:
        case PAM_TEXT_INFO:
            break;
        default:
            free(responses);
            return PAM_CONV_ERR;
        }
    }
    *resp = responses;
    return PAM_SUCCESS;
}

static int close_and_delete(pam_handle_t *pamh, int flags) {
    int r = pam_close_session(pamh, flags);
    int s = pam_setcred(pamh, PAM_DELETE_CRED | flags);
    return r != PAM_SUCCESS ? r : s;
}

static char *read_all_fd(int fd, size_t *out_len) {
    if (lseek(fd, 0, SEEK_SET) < 0)
        return NULL;

    size_t cap = 4096;
    size_t len = 0;
    char *buf = malloc(cap);
    if (!buf)
        return NULL;

    for (;;) {
        if (len + 1 >= cap) {
            if (cap > (64u << 20)) {
                free(buf);
                errno = E2BIG;
                return NULL;
            }
            size_t next = cap * 2;
            char *grown = realloc(buf, next);
            if (!grown) {
                free(buf);
                return NULL;
            }
            buf = grown;
            cap = next;
        }
        ssize_t n = read(fd, buf + len, cap - len - 1);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            return NULL;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    buf[len] = '\0';
    *out_len = len;
    return buf;
}

static int write_pam_env(int env_fd, char **envlist) {
    if (ftruncate(env_fd, 0) < 0)
        return -1;
    if (lseek(env_fd, 0, SEEK_SET) < 0)
        return -1;
    for (char **e = envlist; *e != NULL; e++) {
        size_t len = strlen(*e);
        if (write_all(env_fd, *e, len + 1) < 0)
            return -1;
    }
    if (lseek(env_fd, 0, SEEK_SET) < 0)
        return -1;
    return 0;
}

static void free_envlist(char **envlist) {
    if (!envlist)
        return;
    for (char **e = envlist; *e != NULL; e++)
        free(*e);
    free(envlist);
}

static void rename_process(int argc, char **argv, const char *name) {
    (void)prctl(PR_SET_NAME, name, 0, 0, 0);
    if (argc <= 0 || !argv[0])
        return;

    /* Overwrite the contiguous argv region so /proc/<pid>/cmdline shows name. */
    char *start = argv[0];
    char *end = start;
    for (int i = 0; i < argc; i++) {
        if (!argv[i])
            break;
        char *cur_end = argv[i] + strlen(argv[i]) + 1;
        if (i == 0 || argv[i] == end)
            end = cur_end;
        else
            break;
    }
    size_t span = (size_t)(end - start);
    if (span == 0)
        return;
    memset(start, 0, span);
    size_t n = strlen(name);
    if (n >= span)
        n = span - 1;
    memcpy(start, name, n);
}

static bool fd_in_list(int fd, const int *list, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (list[i] == fd)
            return true;
    }
    return false;
}

static void close_stray_fds(const int *keep, size_t n_keep) {
    DIR *dir = opendir("/proc/self/fd");
    if (!dir)
        return;
    int dir_fd = dirfd(dir);
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        int fd = -1;
        if (parse_int(ent->d_name, &fd) < 0 || fd < 3 || fd == dir_fd)
            continue;
        if (!fd_in_list(fd, keep, n_keep))
            (void)close(fd);
    }
    closedir(dir);
}

int main(int argc, char **argv) {
    if (argc != 14) {
        fprintf(stderr, "epitaph-pam: expected 13 arguments, got %d\n", argc - 1);
        return EXIT_PAM;
    }

    const char *pam_service = argv[1];
    const char *username = argv[2];
    const char *tty_arg = argv[5];
    const char *unit = argv[6];

    unsigned int uid_u = 0, gid_u = 0;
    int init_fd = -1, state_fd = -1, env_fd = -1, complain_fd = -1;
    int report_fd = -1, inner_cgroup_fd = -1;
    int *extra_fds = NULL;
    size_t n_extra = 0;

    if (parse_uint32(argv[3], &uid_u) < 0 ||
        parse_uint32(argv[4], &gid_u) < 0 ||
        parse_int(argv[7], &init_fd) < 0 || init_fd < 0 ||
        parse_int(argv[8], &state_fd) < 0 ||
        parse_int(argv[9], &env_fd) < 0 ||
        parse_int(argv[10], &complain_fd) < 0 ||
        parse_int(argv[11], &report_fd) < 0 ||
        parse_int(argv[12], &inner_cgroup_fd) < 0 ||
        parse_fd_list(argv[13], &extra_fds, &n_extra) < 0) {
        report_failure(complain_fd, report_fd, unit, "invalid helper arguments");
        return EXIT_PAM;
    }

    uid_t uid = (uid_t)uid_u;
    gid_t gid = (gid_t)gid_u;

    /* Build the list of handoff fds so (sd-pam) closes them and parent keeps them. */
    size_t n_handoff = 0;
    int *handoff = calloc(n_extra + 6, sizeof(int));
    if (!handoff) {
        report_failure(complain_fd, report_fd, unit, "out of memory");
        return EXIT_PAM;
    }
    handoff[n_handoff++] = init_fd;
    handoff[n_handoff++] = state_fd;
    handoff[n_handoff++] = env_fd;
    handoff[n_handoff++] = complain_fd;
    if (report_fd >= 0)
        handoff[n_handoff++] = report_fd;
    if (inner_cgroup_fd >= 0)
        handoff[n_handoff++] = inner_cgroup_fd;
    for (size_t i = 0; i < n_extra; i++)
        handoff[n_handoff++] = extra_fds[i];

    int flags = PAM_SILENT;
    struct pam_conv conv = {
        .conv = pam_conv_fn,
        .appdata_ptr = NULL,
    };
    pam_handle_t *pamh = NULL;
    bool session_open = false;
    int pam_code = PAM_SUCCESS;

    pam_code = pam_start(pam_service, username, &conv, &pamh);
    if (pam_code != PAM_SUCCESS) {
        pamh = NULL;
        report_failure(complain_fd, report_fd, unit, "pam_start(%s): %s",
                       pam_service, pam_strerror(NULL, pam_code));
        return EXIT_PAM;
    }

    char tty_buf[256];
    const char *tty = NULL;
    if (ttyname_r(STDIN_FILENO, tty_buf, sizeof(tty_buf)) == 0)
        tty = tty_buf;
    else if (tty_arg[0] != '\0')
        tty = tty_arg;
    if (tty) {
        pam_code = pam_set_item(pamh, PAM_TTY, tty);
        if (pam_code != PAM_SUCCESS) {
            report_failure(complain_fd, report_fd, unit, "pam_set_item(PAM_TTY): %s",
                           pam_strerror(pamh, pam_code));
            goto fail;
        }
    }

    size_t env_len = 0;
    char *env_buf = read_all_fd(env_fd, &env_len);
    if (!env_buf) {
        report_failure(complain_fd, report_fd, unit, "read environment: %s",
                       strerror(errno));
        goto fail;
    }
    for (size_t off = 0; off < env_len;) {
        const char *entry = env_buf + off;
        size_t slen = strlen(entry);
        off += slen + 1;
        if (slen == 0)
            continue;
        pam_code = pam_putenv(pamh, entry);
        if (pam_code != PAM_SUCCESS) {
            free(env_buf);
            report_failure(complain_fd, report_fd, unit, "pam_putenv: %s",
                           pam_strerror(pamh, pam_code));
            goto fail;
        }
    }
    free(env_buf);

    pam_code = pam_acct_mgmt(pamh, flags);
    if (pam_code != PAM_SUCCESS) {
        report_failure(complain_fd, report_fd, unit, "pam_acct_mgmt: %s",
                       pam_strerror(pamh, pam_code));
        goto fail;
    }

    /* Matches systemd: pam_setcred failure at session start is ignored. */
    (void)pam_setcred(pamh, PAM_ESTABLISH_CRED | flags);

    pam_code = pam_open_session(pamh, flags);
    if (pam_code != PAM_SUCCESS) {
        report_failure(complain_fd, report_fd, unit, "pam_open_session: %s",
                       pam_strerror(pamh, pam_code));
        goto fail;
    }
    session_open = true;

    char **envlist = pam_getenvlist(pamh);
    if (!envlist) {
        pam_code = PAM_BUF_ERR;
        report_failure(complain_fd, report_fd, unit, "pam_getenvlist failed");
        goto fail;
    }
    int wrote = write_pam_env(env_fd, envlist);
    free_envlist(envlist);
    if (wrote < 0) {
        report_failure(complain_fd, report_fd, unit, "write PAM environment: %s",
                       strerror(errno));
        goto fail;
    }

    int barrier[2] = {-1, -1};
    if (pipe2(barrier, O_CLOEXEC) < 0) {
        report_failure(complain_fd, report_fd, unit, "create barrier pipe: %s",
                       strerror(errno));
        goto fail;
    }

    /* Block SIGTERM before fork so PR_SET_PDEATHSIG cannot be lost. */
    sigset_t term_set, old_set;
    sigemptyset(&term_set);
    sigaddset(&term_set, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &term_set, &old_set) < 0) {
        close(barrier[0]);
        close(barrier[1]);
        report_failure(complain_fd, report_fd, unit, "block SIGTERM: %s",
                       strerror(errno));
        goto fail;
    }

    pid_t parent_pid = getpid();
    pid_t child = fork();
    if (child < 0) {
        int saved = errno;
        (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
        close(barrier[0]);
        close(barrier[1]);
        report_failure(complain_fd, report_fd, unit, "fork (sd-pam): %s",
                       strerror(saved));
        goto fail;
    }

    if (child == 0) {
        int ret = EXIT_PAM;
        close(barrier[0]);

        rename_process(argc, argv, "(sd-pam)");

        if (inner_cgroup_fd >= 0) {
            if (write_all(inner_cgroup_fd, "0", 1) < 0) {
                close(barrier[1]);
                goto child_finish;
            }
        }

        /* Close all handoff and service fds; leave fds opened by PAM alone. */
        for (size_t i = 0; i < n_handoff; i++)
            (void)close(handoff[i]);

        /* Drop privileges so PR_SET_PDEATHSIG works after the parent drops uid. */
        (void)setgroups(0, NULL);
        (void)setresgid(gid, gid, gid);
        (void)setresuid(uid, uid, uid);

        (void)signal(SIGPIPE, SIG_IGN);

        if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) < 0) {
            close(barrier[1]);
            goto child_finish;
        }

        (void)write_all(barrier[1], "!", 1);
        close(barrier[1]);

        /* Wait until the parent actually exits, ignoring earlier SIGTERMs. */
        while (getppid() == parent_pid) {
            int sig = 0;
            if (sigwait(&term_set, &sig) != 0)
                break;
        }

        if (getppid() != parent_pid) {
            pam_code = close_and_delete(pamh, flags);
            if (pam_code != PAM_SUCCESS)
                goto child_finish;
        }
        ret = 0;

    child_finish:
        (void)pam_end(pamh, pam_code | flags | PAM_DATA_SILENT);
        _exit(ret);
    }

    /* Parent: (sd-pam) now owns pamh. */
    close(barrier[1]);
    (void)sigprocmask(SIG_SETMASK, &old_set, NULL);
    closelog();

    char ready = 0;
    ssize_t got = 0;
    do {
        got = read(barrier[0], &ready, 1);
    } while (got < 0 && errno == EINTR);
    close(barrier[0]);
    if (got != 1) {
        report_failure(complain_fd, report_fd, unit, "(sd-pam) failed to initialize");
        return EXIT_PAM;
    }

    /* Drop any stray descriptors opened by PAM modules before resuming init. */
    close_stray_fds(handoff, n_handoff);

    /* Close the running binary descriptor automatically on execveat. */
    (void)fcntl(init_fd, F_SETFD, FD_CLOEXEC);

    char state_arg[32], env_arg[32];
    snprintf(state_arg, sizeof(state_arg), "%d", state_fd);
    snprintf(env_arg, sizeof(env_arg), "%d", env_fd);
    char *resume_argv[] = {"epitaph-pam-resume", state_arg, env_arg, NULL};
    char *resume_envp[] = {NULL};

    (void)syscall(SYS_execveat, init_fd, "", resume_argv, resume_envp, AT_EMPTY_PATH);
    report_failure(complain_fd, report_fd, unit, "resume init via execveat: %s",
                   strerror(errno));
    return EXIT_PAM;

fail:
    if (pamh) {
        if (session_open)
            pam_code = close_and_delete(pamh, flags);
        (void)pam_end(pamh, pam_code | flags);
    }
    closelog();
    return EXIT_PAM;
}
