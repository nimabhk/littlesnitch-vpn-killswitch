#include "ls_vpn_detect.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/route.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define TIMER_HEARTBEAT_ID 1u
#define TIMER_DEBOUNCE_ID  2u
#define TIMER_RETRY_ID     3u
#define ERR_BUF_LEN        512
#define ROUTE_BUF_LEN      65536
#define STATE_UNSET        (-1)

typedef struct {
  const char *ls_bin;
  const char *sudo_bin;
  const char *target_uid;
  const char *profile_on;
  const char *profile_off;
  char state_dir[PATH_MAX];
  char state_file[PATH_MAX];
  long heartbeat_sec;
  long debounce_ms;
  long max_debounce_ms;
  long error_retry_ms;
  bool fail_closed_on_sigterm;
  bool verbose;
#ifdef LS_VPN_TEST_HOOKS
  const char *test_state_file;
#endif
} ls_config_t;

typedef struct {
  int last_state;       /* STATE_UNSET, LS_VPN_OFF, LS_VPN_ON */
  int last_error_state; /* STATE_UNSET, LS_VPN_OFF, LS_VPN_ON */
  char last_error_detail[ERR_BUF_LEN];
} ls_tracker_t;

static char g_active_tmp_path[PATH_MAX];

static void cleanup_active_tmp(void) {
  if (g_active_tmp_path[0] != '\0') {
    unlink(g_active_tmp_path);
    g_active_tmp_path[0] = '\0';
  }
}

static uint64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void format_timestamp(char *buf, size_t len) {
  time_t now = time(NULL);
  struct tm tm_buf;
  localtime_r(&now, &tm_buf);
  strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm_buf);
}

static bool is_digits_only(const char *s) {
  if (s == NULL || *s == '\0') {
    return false;
  }
  for (const char *p = s; *p != '\0'; p++) {
    if (!isdigit((unsigned char)*p)) {
      return false;
    }
  }
  return true;
}

static bool parse_long_env(const char *name, long def_val, long min_val, long max_val, long *out) {
  const char *raw = getenv(name);
  if (raw == NULL || *raw == '\0') {
    *out = def_val;
    return true;
  }
  char *end = NULL;
  errno = 0;
  long v = strtol(raw, &end, 10);
  if (errno != 0 || end == raw || *end != '\0' || v < min_val || v > max_val) {
    fprintf(stderr, "Invalid %s='%s' (expected %ld..%ld)\n", name, raw, min_val, max_val);
    return false;
  }
  *out = v;
  return true;
}

static void trim_trailing_ws(char *s) {
  size_t len = strlen(s);
  while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                     s[len - 1] == ' ' || s[len - 1] == '\t')) {
    s[--len] = '\0';
  }
}

static void sanitize_error_text(char *s) {
  for (char *p = s; *p != '\0'; p++) {
    if (*p == '\n' || *p == '\r' || *p == '\t') {
      *p = ' ';
    }
  }
  trim_trailing_ws(s);
  if (s[0] == '\0') {
    strcpy(s, "no stderr output");
  }
}

static bool mkdir_p(const char *dir) {
  char tmp[PATH_MAX];
  size_t len = strlen(dir);
  if (len == 0 || len >= sizeof(tmp)) {
    return false;
  }
  memcpy(tmp, dir, len + 1u);
  while (len > 1 && tmp[len - 1] == '/') {
    tmp[--len] = '\0';
  }

  for (char *p = tmp + 1; *p != '\0'; p++) {
    if (*p == '/') {
      *p = '\0';
      if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return false;
      }
      *p = '/';
    }
  }
  if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
    return false;
  }
  return true;
}

static bool read_small_file(const char *path, char *buf, size_t buf_len) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    return false;
  }
  size_t total = 0;
  while (total + 1u < buf_len) {
    ssize_t n = read(fd, buf + total, buf_len - 1u - total);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      close(fd);
      return false;
    }
    if (n == 0) {
      break;
    }
    total += (size_t)n;
  }
  close(fd);
  buf[total] = '\0';
  return true;
}

static bool write_state_file(const char *path, const char *profile) {
  char expected[512];
  int exp_len = snprintf(expected, sizeof(expected), "%s\n", profile);
  if (exp_len < 0 || (size_t)exp_len >= sizeof(expected)) {
    return false;
  }

  char existing[512];
  if (read_small_file(path, existing, sizeof(existing))) {
    if (strcmp(existing, expected) == 0) {
      return true;
    }
  }

  const char *slash = strrchr(path, '/');
  if (slash != NULL && slash != path) {
    char parent[PATH_MAX];
    size_t plen = (size_t)(slash - path);
    if (plen >= sizeof(parent)) {
      return false;
    }
    memcpy(parent, path, plen);
    parent[plen] = '\0';
    if (!mkdir_p(parent)) {
      return false;
    }
  }

  int tlen = snprintf(g_active_tmp_path, sizeof(g_active_tmp_path),
                      "%s.tmp.%ld", path, (long)getpid());
  if (tlen < 0 || (size_t)tlen >= sizeof(g_active_tmp_path)) {
    g_active_tmp_path[0] = '\0';
    return false;
  }

  int fd = open(g_active_tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0) {
    g_active_tmp_path[0] = '\0';
    return false;
  }
  (void)fchmod(fd, 0644);

  size_t written = 0;
  while (written < (size_t)exp_len) {
    ssize_t n = write(fd, expected + written, (size_t)exp_len - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      close(fd);
      cleanup_active_tmp();
      return false;
    }
    written += (size_t)n;
  }

  if (close(fd) != 0) {
    cleanup_active_tmp();
    return false;
  }

  if (rename(g_active_tmp_path, path) != 0) {
    cleanup_active_tmp();
    return false;
  }

  g_active_tmp_path[0] = '\0';
  return true;
}

static bool load_config(ls_config_t *cfg) {
  static char default_uid[32];
  memset(cfg, 0, sizeof(*cfg));

  const char *env_ls_bin = getenv("LS_BIN");
  cfg->ls_bin = (env_ls_bin != NULL && *env_ls_bin != '\0')
                    ? env_ls_bin
                    : "/Applications/Little Snitch.app/Contents/Components/littlesnitch";

  const char *env_sudo = getenv("LS_SUDO_BIN");
  cfg->sudo_bin = (env_sudo != NULL && *env_sudo != '\0') ? env_sudo : "/usr/bin/sudo";
  if (cfg->sudo_bin[0] != '/') {
    fprintf(stderr, "Invalid LS_SUDO_BIN='%s' (must be an absolute path)\n", cfg->sudo_bin);
    return false;
  }

  const char *env_uid = getenv("LS_TARGET_UID");
  if (env_uid != NULL && *env_uid != '\0') {
    if (!is_digits_only(env_uid)) {
      fprintf(stderr, "Invalid LS_TARGET_UID='%s' (must contain digits only)\n", env_uid);
      return false;
    }
    cfg->target_uid = env_uid;
  } else {
    snprintf(default_uid, sizeof(default_uid), "%lu", (unsigned long)getuid());
    cfg->target_uid = default_uid;
  }

  const char *env_on = getenv("LS_PROFILE_ON");
  cfg->profile_on = (env_on != NULL && *env_on != '\0') ? env_on : "VPN Connected";

  const char *env_off = getenv("LS_PROFILE_OFF");
  cfg->profile_off = (env_off != NULL && *env_off != '\0') ? env_off : "No VPN";

  const char *env_state_dir = getenv("LS_STATE_DIR");
  if (env_state_dir != NULL && *env_state_dir != '\0') {
    if (snprintf(cfg->state_dir, sizeof(cfg->state_dir), "%s", env_state_dir) >=
        (int)sizeof(cfg->state_dir)) {
      fprintf(stderr, "LS_STATE_DIR path too long\n");
      return false;
    }
  } else {
    const char *home = getenv("HOME");
    if (home == NULL || *home == '\0') {
      home = "/tmp";
    }
    if (snprintf(cfg->state_dir, sizeof(cfg->state_dir),
                 "%s/.local/state/ls-vpn-sync", home) >= (int)sizeof(cfg->state_dir)) {
      fprintf(stderr, "Default state directory path too long\n");
      return false;
    }
  }

  const char *env_state_file = getenv("LS_VPN_STATE_FILE");
  if (env_state_file != NULL && *env_state_file != '\0') {
    if (snprintf(cfg->state_file, sizeof(cfg->state_file), "%s", env_state_file) >=
        (int)sizeof(cfg->state_file)) {
      fprintf(stderr, "LS_VPN_STATE_FILE path too long\n");
      return false;
    }
  } else {
    if (snprintf(cfg->state_file, sizeof(cfg->state_file),
                 "%s/current_profile", cfg->state_dir) >= (int)sizeof(cfg->state_file)) {
      fprintf(stderr, "State file path too long\n");
      return false;
    }
  }

  if (!parse_long_env("LS_HEARTBEAT_INTERVAL", 30, 1, 3600, &cfg->heartbeat_sec)) {
    return false;
  }
  if (!parse_long_env("LS_DEBOUNCE_MS", 100, 0, 5000, &cfg->debounce_ms)) {
    return false;
  }
  long default_max_debounce = (cfg->debounce_ms > 250) ? cfg->debounce_ms : 250;
  if (!parse_long_env("LS_MAX_DEBOUNCE_MS", default_max_debounce,
                      cfg->debounce_ms, 10000, &cfg->max_debounce_ms)) {
    return false;
  }
  if (!parse_long_env("LS_ERROR_RETRY_MS", 500, 100, 30000, &cfg->error_retry_ms)) {
    return false;
  }
  long fail_closed_val = 0;
  if (!parse_long_env("LS_FAIL_CLOSED_ON_SIGTERM", 0, 0, 1, &fail_closed_val)) {
    return false;
  }
  cfg->fail_closed_on_sigterm = (fail_closed_val != 0);

#ifdef LS_VPN_TEST_HOOKS
  const char *env_test_state = getenv("LS_VPN_TEST_STATE_FILE");
  cfg->test_state_file = (env_test_state != NULL && *env_test_state != '\0') ? env_test_state : NULL;
#endif

  return true;
}

static ls_vpn_result_t detect_effective(const ls_config_t *cfg) {
#ifdef LS_VPN_TEST_HOOKS
  if (cfg->test_state_file != NULL) {
    char buf[64];
    if (!read_small_file(cfg->test_state_file, buf, sizeof(buf))) {
      return (ls_vpn_result_t){LS_VPN_OFF, "test-hook-missing"};
    }
    trim_trailing_ws(buf);
    if (strcmp(buf, "ON") == 0) {
      return (ls_vpn_result_t){LS_VPN_ON, "test-hook"};
    }
    return (ls_vpn_result_t){LS_VPN_OFF, "test-hook"};
  }
#else
  (void)cfg;
#endif
  return ls_vpn_detect_live();
}

static bool run_littlesnitch_profile(const ls_config_t *cfg,
                                     const char *profile,
                                     char *err_buf,
                                     size_t err_buf_len,
                                     int *exit_code_out) {
  err_buf[0] = '\0';
  *exit_code_out = -1;

  int pfd[2];
  if (pipe(pfd) != 0) {
    snprintf(err_buf, err_buf_len, "pipe failed: %s", strerror(errno));
    return false;
  }
  (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);

  posix_spawn_file_actions_t fa;
  if (posix_spawn_file_actions_init(&fa) != 0) {
    close(pfd[0]);
    close(pfd[1]);
    snprintf(err_buf, err_buf_len, "posix_spawn_file_actions_init failed");
    return false;
  }

  posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
  posix_spawn_file_actions_adddup2(&fa, pfd[1], STDERR_FILENO);
  posix_spawn_file_actions_addclose(&fa, pfd[1]);

  bool is_root = (geteuid() == 0);
  const char *spawn_path = is_root ? cfg->ls_bin : cfg->sudo_bin;
  char *argv[9];
  if (is_root) {
    argv[0] = (char *)cfg->ls_bin;
    argv[1] = (char *)"-u";
    argv[2] = (char *)cfg->target_uid;
    argv[3] = (char *)"profile";
    argv[4] = (char *)"-a";
    argv[5] = (char *)profile;
    argv[6] = NULL;
  } else {
    argv[0] = (char *)"sudo";
    argv[1] = (char *)"-n";
    argv[2] = (char *)cfg->ls_bin;
    argv[3] = (char *)"-u";
    argv[4] = (char *)cfg->target_uid;
    argv[5] = (char *)"profile";
    argv[6] = (char *)"-a";
    argv[7] = (char *)profile;
    argv[8] = NULL;
  }

  pid_t pid = -1;
  int spawn_err = posix_spawn(&pid, spawn_path, &fa, NULL, argv, environ);
  posix_spawn_file_actions_destroy(&fa);
  close(pfd[1]);

  if (spawn_err != 0) {
    close(pfd[0]);
    snprintf(err_buf, err_buf_len, "posix_spawn failed: %s", strerror(spawn_err));
    return false;
  }

  size_t total = 0;
  char discard[256];
  for (;;) {
    if (total + 1u < err_buf_len) {
      ssize_t n = read(pfd[0], err_buf + total, err_buf_len - 1u - total);
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        break;
      }
      if (n == 0) {
        break;
      }
      total += (size_t)n;
    } else {
      ssize_t n = read(pfd[0], discard, sizeof(discard));
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        break;
      }
      if (n == 0) {
        break;
      }
    }
  }
  close(pfd[0]);
  err_buf[total] = '\0';

  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno != EINTR) {
      snprintf(err_buf, err_buf_len, "waitpid failed: %s", strerror(errno));
      return false;
    }
  }

  if (WIFEXITED(status)) {
    int code = WEXITSTATUS(status);
    *exit_code_out = code;
    if (code == 0) {
      return true;
    }
    sanitize_error_text(err_buf);
    return false;
  }
  if (WIFSIGNALED(status)) {
    int sig = WTERMSIG(status);
    *exit_code_out = 128 + sig;
    if (err_buf[0] == '\0') {
      snprintf(err_buf, err_buf_len, "terminated by signal %d", sig);
    } else {
      sanitize_error_text(err_buf);
    }
    return false;
  }

  sanitize_error_text(err_buf);
  return false;
}

static bool handle_detection(const ls_config_t *cfg,
                             ls_tracker_t *tr,
                             ls_vpn_result_t cur,
                             bool is_heartbeat,
                             const char *trigger) {
  bool need_enforce = ((int)cur.state != tr->last_state) ||
                      (tr->last_error_state != STATE_UNSET) ||
                      is_heartbeat;

  char ts[32];
  if (!need_enforce) {
    if (cfg->verbose) {
      format_timestamp(ts, sizeof(ts));
      printf("%s [sync] unchanged VPN=%s (trigger=%s, reason=%s)\n",
             ts, ls_vpn_state_str(cur.state), trigger, cur.reason);
    }
    return true;
  }

  const char *profile = (cur.state == LS_VPN_ON) ? cfg->profile_on : cfg->profile_off;
  char err_detail[ERR_BUF_LEN];
  int exit_code = -1;

  if (run_littlesnitch_profile(cfg, profile, err_detail, sizeof(err_detail), &exit_code)) {
    if (!write_state_file(cfg->state_file, profile)) {
      format_timestamp(ts, sizeof(ts));
      fprintf(stderr, "%s [sync] WARN failed writing state file '%s': %s\n",
              ts, cfg->state_file, strerror(errno));
    }

    format_timestamp(ts, sizeof(ts));
    if (tr->last_error_state != STATE_UNSET) {
      printf("%s [sync] RECOVERED: VPN=%s -> enforced '%s' (trigger=%s, reason=%s)\n",
             ts, ls_vpn_state_str(cur.state), profile, trigger, cur.reason);
    } else if ((int)cur.state != tr->last_state) {
      printf("%s [sync] VPN=%s -> enforced '%s' (trigger=%s, reason=%s)\n",
             ts, ls_vpn_state_str(cur.state), profile, trigger, cur.reason);
    }

    tr->last_state = (int)cur.state;
    tr->last_error_state = STATE_UNSET;
    tr->last_error_detail[0] = '\0';
    return true;
  }

  /* Fail-closed: when VPN is OFF, always update STATE_FILE so companion hooks
   * (e.g. Hermes vpn-fail-fast) block online calls immediately. Never promote
   * STATE_FILE to profile_on when enforcement fails. */
  if (cur.state == LS_VPN_OFF) {
    (void)write_state_file(cfg->state_file, cfg->profile_off);
  }

  if ((int)cur.state != tr->last_error_state ||
      strcmp(err_detail, tr->last_error_detail) != 0) {
    format_timestamp(ts, sizeof(ts));
    fprintf(stderr,
            "%s [sync] ERROR activating '%s' (exit=%d, trigger=%s, reason=%s): %s\n",
            ts, profile, exit_code, trigger, cur.reason, err_detail);
  }

  tr->last_error_state = (int)cur.state;
  snprintf(tr->last_error_detail, sizeof(tr->last_error_detail), "%s", err_detail);
  return false;
}

static bool is_relevant_rtm_type(unsigned char rtm_type) {
  switch (rtm_type) {
    case RTM_ADD:
    case RTM_DELETE:
    case RTM_CHANGE:
    case RTM_REDIRECT:
    case RTM_NEWADDR:
    case RTM_DELADDR:
    case RTM_IFINFO:
    case RTM_IFINFO2:
      return true;
    default:
      return false;
  }
}

static bool drain_route_socket(int rt_fd) {
  static uint8_t buf[ROUTE_BUF_LEN];
  bool relevant = false;

  for (;;) {
    ssize_t n = read(rt_fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (errno == ENOBUFS) {
        relevant = true;
        continue;
      }
      break; /* EAGAIN / EWOULDBLOCK or fatal */
    }
    if (n == 0) {
      break;
    }

    size_t off = 0;
    while (off + sizeof(struct rt_msghdr_prelude) + 2u <= (size_t)n) {
      const struct rt_msghdr_prelude *pre =
          (const struct rt_msghdr_prelude *)(const void *)(buf + off);
      if (pre->rtm_msglen < 4u || off + pre->rtm_msglen > (size_t)n) {
        relevant = true;
        break;
      }
      unsigned char rtm_type = buf[off + offsetof(struct rt_msghdr, rtm_type)];
      if (is_relevant_rtm_type(rtm_type)) {
        relevant = true;
      }
      off += pre->rtm_msglen;
    }
  }

  return relevant;
}

static int open_route_socket(void) {
  int fd = socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
  if (fd < 0) {
    return -1;
  }
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
    close(fd);
    return -1;
  }
  (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
  int rcvbuf = 256 * 1024;
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
  return fd;
}

static void update_retry_timer(int kq,
                               const ls_config_t *cfg,
                               bool ok,
                               bool *retry_pending) {
  if (!ok) {
    struct kevent timer_ev;
    EV_SET(&timer_ev, TIMER_RETRY_ID, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0,
           (intptr_t)cfg->error_retry_ms, NULL);
    if (kevent(kq, &timer_ev, 1, NULL, 0, NULL) == 0) {
      *retry_pending = true;
    }
  } else if (*retry_pending) {
    struct kevent del_ev;
    EV_SET(&del_ev, TIMER_RETRY_ID, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
    (void)kevent(kq, &del_ev, 1, NULL, 0, NULL);
    *retry_pending = false;
  }
}

static void schedule_or_fire_debounce(int kq,
                                      const ls_config_t *cfg,
                                      ls_tracker_t *tr,
                                      bool *debounce_pending,
                                      bool *retry_pending,
                                      uint64_t *burst_start_ms) {
  /* Asymmetric fail-closed: when currently VPN=ON, probe immediately with 0ms
   * delay so any ON -> OFF drop locks Little Snitch into 'No VPN' right away. */
  if (tr->last_state == LS_VPN_ON) {
    ls_vpn_result_t probe = detect_effective(cfg);
    if (probe.state == LS_VPN_OFF) {
      if (*debounce_pending) {
        struct kevent del_ev;
        EV_SET(&del_ev, TIMER_DEBOUNCE_ID, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
        (void)kevent(kq, &del_ev, 1, NULL, 0, NULL);
        *debounce_pending = false;
      }
      bool ok = handle_detection(cfg, tr, probe, false, "route-event-fail-closed");
      update_retry_timer(kq, cfg, ok, retry_pending);
      return;
    }
  }

  if (cfg->debounce_ms == 0) {
    *debounce_pending = false;
    bool ok = handle_detection(cfg, tr, detect_effective(cfg), false, "route-event");
    update_retry_timer(kq, cfg, ok, retry_pending);
    return;
  }

  uint64_t now = now_ms();
  if (!*debounce_pending) {
    *debounce_pending = true;
    *burst_start_ms = now;
  }

  int64_t elapsed = (int64_t)(now - *burst_start_ms);
  int64_t remaining = (int64_t)cfg->max_debounce_ms - elapsed;
  if (remaining <= 0) {
    struct kevent del_ev;
    EV_SET(&del_ev, TIMER_DEBOUNCE_ID, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
    (void)kevent(kq, &del_ev, 1, NULL, 0, NULL);
    *debounce_pending = false;
    bool ok = handle_detection(cfg, tr, detect_effective(cfg), false, "route-event");
    update_retry_timer(kq, cfg, ok, retry_pending);
    return;
  }

  int64_t delay_ms = ((int64_t)cfg->debounce_ms < remaining)
                         ? (int64_t)cfg->debounce_ms
                         : remaining;
  struct kevent timer_ev;
  EV_SET(&timer_ev, TIMER_DEBOUNCE_ID, EVFILT_TIMER, EV_ADD | EV_ONESHOT, 0, delay_ms, NULL);
  if (kevent(kq, &timer_ev, 1, NULL, 0, NULL) != 0) {
    *debounce_pending = false;
    bool ok = handle_detection(cfg, tr, detect_effective(cfg), false, "route-event");
    update_retry_timer(kq, cfg, ok, retry_pending);
  }
}

static int run_daemon(const ls_config_t *cfg) {
  sigset_t sigmask;
  sigemptyset(&sigmask);
  sigaddset(&sigmask, SIGINT);
  sigaddset(&sigmask, SIGTERM);
#ifdef LS_VPN_TEST_HOOKS
  sigaddset(&sigmask, SIGUSR1);
#endif
  if (sigprocmask(SIG_BLOCK, &sigmask, NULL) != 0) {
    perror("sigprocmask");
    return 1;
  }

  int kq = kqueue();
  if (kq < 0) {
    perror("kqueue");
    return 1;
  }

  struct kevent changes[5];
  int nchanges = 0;

  EV_SET(&changes[nchanges++], SIGINT, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
  EV_SET(&changes[nchanges++], SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
#ifdef LS_VPN_TEST_HOOKS
  EV_SET(&changes[nchanges++], SIGUSR1, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
#endif
  EV_SET(&changes[nchanges++], TIMER_HEARTBEAT_ID, EVFILT_TIMER, EV_ADD, 0,
         (intptr_t)(cfg->heartbeat_sec * 1000L), NULL);

  int rt_fd = open_route_socket();
  if (rt_fd >= 0) {
    EV_SET(&changes[nchanges++], (uintptr_t)rt_fd, EVFILT_READ, EV_ADD, 0, 0, NULL);
  } else {
    char ts[32];
    format_timestamp(ts, sizeof(ts));
    fprintf(stderr,
            "%s [sync] WARN PF_ROUTE socket unavailable (%s); running heartbeat-only mode\n",
            ts, strerror(errno));
  }

  if (kevent(kq, changes, nchanges, NULL, 0, NULL) != 0) {
    perror("kevent init");
    if (rt_fd >= 0) {
      close(rt_fd);
    }
    close(kq);
    return 1;
  }

  ls_tracker_t tr;
  memset(&tr, 0, sizeof(tr));
  tr.last_state = STATE_UNSET;
  tr.last_error_state = STATE_UNSET;

  bool debounce_pending = false;
  bool retry_pending = false;
  bool got_sigterm = false;
  uint64_t burst_start_ms = 0;
  struct kevent events[8];

  bool startup_ok = handle_detection(cfg, &tr, detect_effective(cfg), false, "startup");
  update_retry_timer(kq, cfg, startup_ok, &retry_pending);

  for (;;) {
    int nev = kevent(kq, NULL, 0, events, 8, NULL);
    if (nev < 0) {
      if (errno == EINTR) {
        continue;
      }
      perror("kevent wait");
      if (rt_fd >= 0) {
        close(rt_fd);
      }
      close(kq);
      return 1;
    }

    bool should_exit = false;
    bool trigger_debounce = false;
    bool run_debounce_now = false;
    bool run_heartbeat_now = false;
    bool run_retry_now = false;

    for (int i = 0; i < nev; i++) {
      struct kevent *ev = &events[i];
      if (ev->filter == EVFILT_SIGNAL) {
        if (ev->ident == SIGTERM) {
          should_exit = true;
          got_sigterm = true;
        } else if (ev->ident == SIGINT) {
          should_exit = true;
        }
#ifdef LS_VPN_TEST_HOOKS
        else if (ev->ident == SIGUSR1) {
          trigger_debounce = true;
        }
#endif
      } else if (ev->filter == EVFILT_READ && rt_fd >= 0 && (int)ev->ident == rt_fd) {
        if (drain_route_socket(rt_fd)) {
          trigger_debounce = true;
        }
      } else if (ev->filter == EVFILT_TIMER) {
        if (ev->ident == TIMER_DEBOUNCE_ID) {
          run_debounce_now = true;
        } else if (ev->ident == TIMER_HEARTBEAT_ID) {
          run_heartbeat_now = true;
        } else if (ev->ident == TIMER_RETRY_ID) {
          run_retry_now = true;
        }
      }
    }

    if (should_exit) {
      break;
    }
    if (run_debounce_now) {
      debounce_pending = false;
      bool ok = handle_detection(cfg, &tr, detect_effective(cfg), false, "route-event");
      update_retry_timer(kq, cfg, ok, &retry_pending);
    }
    if (trigger_debounce) {
      schedule_or_fire_debounce(kq, cfg, &tr, &debounce_pending, &retry_pending, &burst_start_ms);
    }
    if (run_heartbeat_now) {
      bool ok = handle_detection(cfg, &tr, detect_effective(cfg), true, "heartbeat");
      update_retry_timer(kq, cfg, ok, &retry_pending);
    }
    if (run_retry_now) {
      retry_pending = false;
      bool ok = handle_detection(cfg, &tr, detect_effective(cfg), false, "error-retry");
      update_retry_timer(kq, cfg, ok, &retry_pending);
    }
  }

  if (got_sigterm && cfg->fail_closed_on_sigterm) {
    ls_vpn_result_t off = {LS_VPN_OFF, "sigterm"};
    (void)handle_detection(cfg, &tr, off, true, "shutdown-fail-closed");
  }

  if (rt_fd >= 0) {
    close(rt_fd);
  }
  close(kq);
  return 0;
}

static void print_usage(void) {
  puts(
      "Usage: ls-vpn-profile-sync [OPTION]\n"
      "\n"
      "Hybrid PF_ROUTE + kqueue watchdog that monitors macOS kernel routing\n"
      "tables and enforces the matching Little Snitch profile.\n"
      "\n"
      "Options:\n"
      "  --dry-run   Detect VPN state and print the profile that would be enforced (read-only).\n"
      "  --once      Run a single detection and enforcement pass, then exit.\n"
      "  --status    Print detected VPN state, reason, and cached state file value (read-only).\n"
      "  --verbose   Log unchanged route-event checks in daemon mode.\n"
      "  -h, --help  Show this help message and exit.\n"
      "\n"
      "Environment overrides:\n"
      "  LS_BIN                 Path to the littlesnitch CLI binary\n"
      "  LS_SUDO_BIN                Absolute path to sudo binary (bypassed automatically when running as root)\n"
      "  LS_TARGET_UID              Target macOS numeric UID (default: current uid)\n"
      "  LS_PROFILE_ON              Profile name when VPN is active (default: \"VPN Connected\")\n"
      "  LS_PROFILE_OFF             Profile name when VPN is inactive (default: \"No VPN\")\n"
      "  LS_STATE_DIR               State directory (default: ~/.local/state/ls-vpn-sync)\n"
      "  LS_VPN_STATE_FILE          Cached profile file (default: $LS_STATE_DIR/current_profile)\n"
      "  LS_HEARTBEAT_INTERVAL      Heartbeat re-enforce interval in seconds (default: 30)\n"
      "  LS_DEBOUNCE_MS             Route-event debounce window in ms (default: 100)\n"
      "  LS_MAX_DEBOUNCE_MS         Max debounce cap for continuous bursts in ms (default: 250)\n"
      "  LS_ERROR_RETRY_MS          Fast retry delay after enforcement failure in ms (default: 500)\n"
      "  LS_FAIL_CLOSED_ON_SIGTERM  Set 1 to enforce LS_PROFILE_OFF before exiting on SIGTERM (default: 0)");
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  setvbuf(stderr, NULL, _IOLBF, 0);
  signal(SIGPIPE, SIG_IGN);
  atexit(cleanup_active_tmp);

  bool verbose = false;
  const char *mode = NULL;

  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    if (strcmp(arg, "--verbose") == 0) {
      verbose = true;
    } else if (strcmp(arg, "--dry-run") == 0 ||
               strcmp(arg, "--once") == 0 ||
               strcmp(arg, "--status") == 0) {
      mode = arg;
    } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
      print_usage();
      return 0;
    } else {
      fprintf(stderr, "Unknown option: %s\n", arg);
      print_usage();
      return 2;
    }
  }

  ls_config_t cfg;
  if (!load_config(&cfg)) {
    return 2;
  }
  cfg.verbose = verbose;

  if (mode != NULL && strcmp(mode, "--dry-run") == 0) {
    ls_vpn_result_t res = detect_effective(&cfg);
    const char *profile = (res.state == LS_VPN_ON) ? cfg.profile_on : cfg.profile_off;
    printf("VPN=%s (would enforce '%s', reason=%s)\n",
           ls_vpn_state_str(res.state), profile, res.reason);
    return 0;
  }

  if (mode != NULL && strcmp(mode, "--status") == 0) {
    ls_vpn_result_t res = detect_effective(&cfg);
    char cached[512];
    const char *cached_display = "<none>";
    if (read_small_file(cfg.state_file, cached, sizeof(cached))) {
      trim_trailing_ws(cached);
      cached_display = (cached[0] != '\0') ? cached : "<empty>";
    } else if (errno != ENOENT) {
      cached_display = "<unreadable>";
    }
    printf("detected_vpn=%s\n", ls_vpn_state_str(res.state));
    printf("reason=%s\n", res.reason);
    printf("cached_profile=%s\n", cached_display);
    printf("state_file=%s\n", cfg.state_file);
    return 0;
  }

  if (mode != NULL && strcmp(mode, "--once") == 0) {
    ls_tracker_t tr;
    memset(&tr, 0, sizeof(tr));
    tr.last_state = STATE_UNSET;
    tr.last_error_state = STATE_UNSET;
    ls_vpn_result_t res = detect_effective(&cfg);
    return handle_detection(&cfg, &tr, res, true, "once") ? 0 : 1;
  }

  return run_daemon(&cfg);
}
