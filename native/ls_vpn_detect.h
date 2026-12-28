#ifndef LS_VPN_DETECT_H
#define LS_VPN_DETECT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

typedef enum {
  LS_VPN_OFF = 0,
  LS_VPN_ON = 1
} ls_vpn_state_t;

typedef struct {
  ls_vpn_state_t state;
  const char *reason;
} ls_vpn_result_t;

typedef struct {
  uint32_t dst_host;   /* IPv4 destination in host byte order */
  uint32_t mask_host;  /* IPv4 netmask in host byte order */
  uint8_t prefix_len;  /* 0..32 */
  uint32_t ifindex;    /* 0 for reject/blackhole/unassigned */
} ls_vpn_route_t;

typedef struct {
  const uint32_t *utun_ifindices;
  size_t utun_count;
  const ls_vpn_route_t *routes;
  size_t route_count;
  bool sc_vpn_connected;
} ls_vpn_snapshot_t;

/* Decode a potentially truncated BSD IPv4 netmask sockaddr.
 * Returns false for non-contiguous masks (which must be ignored). */
bool ls_vpn_decode_ipv4_netmask(const struct sockaddr *sa,
                                bool has_netmask,
                                uint32_t *mask_host_out,
                                uint8_t *prefix_len_out);

/* Pure evaluator over a parsed routing + interface snapshot (unit-testable). */
ls_vpn_result_t ls_vpn_eval_snapshot(const ls_vpn_snapshot_t *snap);

/* Live macOS kernel detection (getifaddrs + NET_RT_DUMP + SCDynamicStore fallback). */
ls_vpn_result_t ls_vpn_detect_live(void);

/* Fast zero-XPC SCDynamicStore check for system VPN/PPP/IPSec connections. */
bool ls_vpn_check_sc_vpn_connected(void);

/* Returns "ON" or "OFF". */
const char *ls_vpn_state_str(ls_vpn_state_t state);

#endif /* LS_VPN_DETECT_H */
