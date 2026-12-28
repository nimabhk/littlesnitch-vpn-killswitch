#include "ls_vpn_detect.h"

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond, msg)                                  \
  do {                                                          \
    if (!(cond)) {                                              \
      fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
      g_failed++;                                               \
      return;                                                   \
    }                                                           \
  } while (0)

#define ASSERT_EQ_STR(actual, expected, msg)                    \
  do {                                                          \
    if (strcmp((actual), (expected)) != 0) {                    \
      fprintf(stderr, "FAIL: %s (got '%s', want '%s')\n",       \
              msg, (actual), (expected));                       \
      g_failed++;                                               \
      return;                                                   \
    }                                                           \
  } while (0)

static void pass(const char *name) {
  g_passed++;
  printf("PASS: %s\n", name);
}

static uint32_t ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
  return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
}

static uint32_t mask_from_prefix(uint8_t p) {
  if (p == 0) {
    return 0u;
  }
  return 0xFFFFFFFFu << (32u - p);
}

static ls_vpn_route_t mk_route(uint32_t dst, uint8_t pfx, uint32_t ifindex) {
  ls_vpn_route_t r;
  r.dst_host = dst;
  r.mask_host = mask_from_prefix(pfx);
  r.prefix_len = pfx;
  r.ifindex = ifindex;
  return r;
}

static void test_full_tunnel_default_route(void) {
  uint32_t utuns[] = {28};
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 28),
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 1, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_ON, "expected ON");
  ASSERT_EQ_STR(res.reason, "default-route", "reason");
  pass(__func__);
}

static void test_split_default_pair(void) {
  uint32_t utuns[] = {29};
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 19),
      mk_route(ipv4(0, 0, 0, 0), 1, 29),
      mk_route(ipv4(128, 0, 0, 0), 1, 29),
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 3, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_ON, "expected ON");
  ASSERT_EQ_STR(res.reason, "split-default", "reason");
  pass(__func__);
}

static void test_adguard_multi_prefix_with_ifscope_absent(void) {
  uint32_t utuns[] = {28};
  /* Realistic AdGuard split prefixes without 0/1 + 128.0/1. */
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 19),   /* en1 default */
      mk_route(ipv4(1, 0, 0, 0), 8, 28),   /* covers 1.1.1.1 */
      mk_route(ipv4(128, 0, 0, 0), 3, 28), /* covers 128.0.0.1 */
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 3, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_ON, "expected ON");
  ASSERT_EQ_STR(res.reason, "multi-prefix-broad", "reason");
  pass(__func__);
}

static void test_host_route_override_does_not_break_adguard_broad_prefixes(void) {
  uint32_t utuns[] = {28};
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 19),
      mk_route(ipv4(1, 0, 0, 0), 8, 28),
      mk_route(ipv4(128, 0, 0, 0), 3, 28),
      mk_route(ipv4(1, 1, 1, 1), 32, 19), /* single /32 host bypass route on en1 */
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 4, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_ON, "expected ON");
  ASSERT_EQ_STR(res.reason, "multi-prefix-broad", "reason");
  pass(__func__);
}

static void test_private_rfc1918_both_halves_returns_off(void) {
  uint32_t utuns[] = {30};
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 19),
      mk_route(ipv4(10, 0, 0, 0), 8, 30),
      mk_route(ipv4(192, 168, 0, 0), 16, 30),
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 3, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_OFF, "expected OFF");
  ASSERT_EQ_STR(res.reason, "none", "reason");
  pass(__func__);
}

static void test_partial_split_only_lower_half(void) {
  uint32_t utuns[] = {28};
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 19),
      mk_route(ipv4(1, 0, 0, 0), 8, 28),
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 2, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_OFF, "expected OFF");
  ASSERT_EQ_STR(res.reason, "none", "reason");
  pass(__func__);
}

static void test_non_exit_utun_ipv4_returns_off(void) {
  uint32_t utuns[] = {30};
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 19),
      mk_route(ipv4(100, 64, 0, 0), 10, 30),
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 2, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_OFF, "expected OFF");
  ASSERT_EQ_STR(res.reason, "none", "reason");
  pass(__func__);
}

static void test_ipv6_only_utun_empty_list_returns_off(void) {
  /* Empty utun_ifindices mirrors IPv6-only utun0..utun3 being ignored. */
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 16),
  };
  ls_vpn_snapshot_t snap = {NULL, 0, routes, 1, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_OFF, "expected OFF");
  ASSERT_EQ_STR(res.reason, "none", "reason");
  pass(__func__);
}

static void test_reject_or_blackhole_overrides_utun_prefix(void) {
  uint32_t utuns[] = {28};
  /* Narrow /24 routes fall through to multi-prefix-lpm where /32 reject overrides. */
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 19),
      mk_route(ipv4(1, 1, 1, 0), 24, 28),
      mk_route(ipv4(128, 0, 0, 0), 24, 28),
      mk_route(ipv4(1, 1, 1, 1), 32, 0), /* RTF_REJECT / RTF_BLACKHOLE */
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 4, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_OFF, "expected OFF");
  ASSERT_EQ_STR(res.reason, "none", "reason");
  pass(__func__);
}

static void test_more_specific_en1_override_returns_off(void) {
  uint32_t utuns[] = {28};
  /* Narrow /24 routes fall through to multi-prefix-lpm where /32 en1 overrides. */
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 19),
      mk_route(ipv4(1, 1, 1, 0), 24, 28),
      mk_route(ipv4(128, 0, 0, 0), 24, 28),
      mk_route(ipv4(128, 0, 0, 1), 32, 19), /* bypassed via physical en1 */
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 4, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_OFF, "expected OFF");
  ASSERT_EQ_STR(res.reason, "none", "reason");
  pass(__func__);
}

static void test_default_tie_prefers_earlier_entry(void) {
  uint32_t utuns[] = {28};
  ls_vpn_route_t routes[] = {
      mk_route(ipv4(0, 0, 0, 0), 0, 19),
      mk_route(ipv4(0, 0, 0, 0), 0, 28),
  };
  ls_vpn_snapshot_t snap = {utuns, 1, routes, 2, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_OFF, "expected OFF");
  pass(__func__);
}

static void test_sc_vpn_fallback_on(void) {
  ls_vpn_snapshot_t snap = {NULL, 0, NULL, 0, true};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_ON, "expected ON");
  ASSERT_EQ_STR(res.reason, "sc-vpn", "reason");
  pass(__func__);
}

static void test_sc_vpn_fallback_off(void) {
  ls_vpn_snapshot_t snap = {NULL, 0, NULL, 0, false};
  ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
  ASSERT_TRUE(res.state == LS_VPN_OFF, "expected OFF");
  ASSERT_EQ_STR(res.reason, "none", "reason");
  pass(__func__);
}

static void test_netmask_decoder(void) {
  struct {
    uint8_t sa_len;
    uint8_t b0, b1, b2, b3;
    bool has_netmask;
    bool valid;
    uint32_t want_mask;
    uint8_t want_pfx;
  } cases[] = {
      {0, 0, 0, 0, 0, false, true, 0xFFFFFFFFu, 32},
      {0, 0, 0, 0, 0, true, true, 0x00000000u, 0},
      {5, 0x80, 0, 0, 0, true, true, 0x80000000u, 1},
      {5, 0xE0, 0, 0, 0, true, true, 0xE0000000u, 3},
      {5, 0xFF, 0, 0, 0, true, true, 0xFF000000u, 8},
      {6, 0xFF, 0xFF, 0, 0, true, true, 0xFFFF0000u, 16},
      {7, 0xFF, 0xFF, 0xFF, 0, true, true, 0xFFFFFF00u, 24},
      {8, 0xFF, 0xFF, 0xFF, 0xFF, true, true, 0xFFFFFFFFu, 32},
      {8, 0xFF, 0x00, 0xFF, 0x00, true, false, 0u, 0},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    uint8_t raw[16];
    memset(raw, 0, sizeof(raw));
    raw[0] = cases[i].sa_len;
    raw[1] = AF_INET;
    raw[4] = cases[i].b0;
    raw[5] = cases[i].b1;
    raw[6] = cases[i].b2;
    raw[7] = cases[i].b3;

    uint32_t mask = 0;
    uint8_t pfx = 0;
    bool ok = ls_vpn_decode_ipv4_netmask(
        cases[i].has_netmask ? (const struct sockaddr *)raw : NULL,
        cases[i].has_netmask,
        &mask,
        &pfx);

    ASSERT_TRUE(ok == cases[i].valid, "netmask validity mismatch");
    if (cases[i].valid) {
      ASSERT_TRUE(mask == cases[i].want_mask, "netmask value mismatch");
      ASSERT_TRUE(pfx == cases[i].want_pfx, "prefix length mismatch");
    }
  }
  pass(__func__);
}

static void bench_live_detect(void) {
  const int iters = 100;
  struct timespec t0, t1;
  ls_vpn_result_t last = {LS_VPN_OFF, "none"};

  clock_gettime(CLOCK_MONOTONIC, &t0);
  for (int i = 0; i < iters; i++) {
    last = ls_vpn_detect_live();
  }
  clock_gettime(CLOCK_MONOTONIC, &t1);

  double total_us = (double)(t1.tv_sec - t0.tv_sec) * 1e6 +
                    (double)(t1.tv_nsec - t0.tv_nsec) / 1e3;
  printf("BENCH: ls_vpn_detect_live() x%d => avg %.1f us (state=%s, reason=%s)\n",
         iters, total_us / (double)iters, ls_vpn_state_str(last.state), last.reason);
  ASSERT_TRUE(last.reason != NULL, "live reason non-null");
  pass(__func__);
}

static void bench_sc_fallback_fast(void) {
  const int iters = 20;
  struct timespec t0, t1;
  bool last = false;

  clock_gettime(CLOCK_MONOTONIC, &t0);
  for (int i = 0; i < iters; i++) {
    last = ls_vpn_check_sc_vpn_connected();
  }
  clock_gettime(CLOCK_MONOTONIC, &t1);

  double total_ms = (double)(t1.tv_sec - t0.tv_sec) * 1e3 +
                    (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
  double avg_ms = total_ms / (double)iters;
  printf("BENCH: ls_vpn_check_sc_vpn_connected() x%d => avg %.3f ms (connected=%d)\n",
         iters, avg_ms, last ? 1 : 0);
  ASSERT_TRUE(avg_ms < 10.0, "SCDynamicStore fallback must finish in < 10 ms");
  pass(__func__);
}

int main(void) {
  test_full_tunnel_default_route();
  test_split_default_pair();
  test_adguard_multi_prefix_with_ifscope_absent();
  test_host_route_override_does_not_break_adguard_broad_prefixes();
  test_private_rfc1918_both_halves_returns_off();
  test_partial_split_only_lower_half();
  test_non_exit_utun_ipv4_returns_off();
  test_ipv6_only_utun_empty_list_returns_off();
  test_reject_or_blackhole_overrides_utun_prefix();
  test_more_specific_en1_override_returns_off();
  test_default_tie_prefers_earlier_entry();
  test_sc_vpn_fallback_on();
  test_sc_vpn_fallback_off();
  test_netmask_decoder();
  bench_live_detect();
  bench_sc_fallback_fast();

  printf("\nSummary: %d passed, %d failed\n", g_passed, g_failed);
  return (g_failed == 0) ? 0 : 1;
}
