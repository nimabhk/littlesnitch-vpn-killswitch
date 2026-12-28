#include "ls_vpn_detect.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>

/* Darwin routing message sockaddr alignment (4-byte boundary). */
#define LS_SA_ROUNDUP(a) \
  ((size_t)(a) > 0 ? (1u + ((((size_t)(a)) - 1u) | (sizeof(uint32_t) - 1u))) : sizeof(uint32_t))

static const uint32_t LS_PROBE_IP_1 = 0x01010101u; /* 1.1.1.1 */
static const uint32_t LS_PROBE_IP_2 = 0x80000001u; /* 128.0.0.1 */
static const uint32_t LS_HALF_SPLIT = 0x80000000u; /* 128.0.0.0 */

const char *ls_vpn_state_str(ls_vpn_state_t state) {
  return (state == LS_VPN_ON) ? "ON" : "OFF";
}

static bool is_utun_name(const char *name) {
  if (name == NULL || strncmp(name, "utun", 4) != 0) {
    return false;
  }
  const char *p = name + 4;
  if (!isdigit((unsigned char)*p)) {
    return false;
  }
  while (*p != '\0') {
    if (!isdigit((unsigned char)*p)) {
      return false;
    }
    p++;
  }
  return true;
}

static bool ifindex_in_list(uint32_t ifindex, const uint32_t *list, size_t count) {
  if (ifindex == 0 || list == NULL) {
    return false;
  }
  for (size_t i = 0; i < count; i++) {
    if (list[i] == ifindex) {
      return true;
    }
  }
  return false;
}

bool ls_vpn_decode_ipv4_netmask(const struct sockaddr *sa,
                                bool has_netmask,
                                uint32_t *mask_host_out,
                                uint8_t *prefix_len_out) {
  if (!has_netmask) {
    *mask_host_out = 0xFFFFFFFFu;
    *prefix_len_out = 32;
    return true;
  }
  if (sa == NULL || sa->sa_len == 0) {
    *mask_host_out = 0u;
    *prefix_len_out = 0;
    return true;
  }

  const size_t addr_off = offsetof(struct sockaddr_in, sin_addr);
  uint8_t bytes[4] = {0, 0, 0, 0};
  if ((size_t)sa->sa_len > addr_off) {
    size_t avail = (size_t)sa->sa_len - addr_off;
    if (avail > 4u) {
      avail = 4u;
    }
    const uint8_t *raw = (const uint8_t *)sa + addr_off;
    memcpy(bytes, raw, avail);
  }

  uint32_t mask = ((uint32_t)bytes[0] << 24) |
                  ((uint32_t)bytes[1] << 16) |
                  ((uint32_t)bytes[2] << 8) |
                  (uint32_t)bytes[3];

  uint32_t inv = ~mask;
  /* Contiguous mask iff inverted mask is of the form (2^k - 1). */
  if ((inv & (inv + 1u)) != 0u) {
    return false;
  }

  uint8_t prefix_len;
  if (mask == 0xFFFFFFFFu) {
    prefix_len = 32;
  } else if (mask == 0u) {
    prefix_len = 0;
  } else {
    prefix_len = (uint8_t)__builtin_clz(inv);
  }

  *mask_host_out = mask;
  *prefix_len_out = prefix_len;
  return true;
}

static bool extract_ipv4_host(const struct sockaddr *sa, uint32_t *out) {
  if (sa == NULL) {
    return false;
  }
  if ((size_t)sa->sa_len <= offsetof(struct sockaddr, sa_family)) {
    return false;
  }
  if (sa->sa_family != AF_INET) {
    return false;
  }

  const size_t addr_off = offsetof(struct sockaddr_in, sin_addr);
  uint8_t bytes[4] = {0, 0, 0, 0};
  if ((size_t)sa->sa_len > addr_off) {
    size_t avail = (size_t)sa->sa_len - addr_off;
    if (avail > 4u) {
      avail = 4u;
    }
    memcpy(bytes, (const uint8_t *)sa + addr_off, avail);
  }

  *out = ((uint32_t)bytes[0] << 24) |
         ((uint32_t)bytes[1] << 16) |
         ((uint32_t)bytes[2] << 8) |
         (uint32_t)bytes[3];
  return true;
}

static uint32_t lpm_lookup(uint32_t target, const ls_vpn_route_t *routes, size_t count) {
  bool found = false;
  uint8_t best_prefix = 0;
  uint32_t best_ifindex = 0;

  for (size_t i = 0; i < count; i++) {
    const ls_vpn_route_t *r = &routes[i];
    if ((target & r->mask_host) == (r->dst_host & r->mask_host)) {
      if (!found || r->prefix_len > best_prefix) {
        found = true;
        best_prefix = r->prefix_len;
        best_ifindex = r->ifindex;
      }
    }
  }
  return found ? best_ifindex : 0u;
}

static bool is_public_ipv4_prefix(uint32_t dst_host, uint8_t prefix_len) {
  if (prefix_len == 0 || prefix_len > 16) {
    return false;
  }
  uint32_t first = (dst_host >> 24) & 0xFFu;
  if (first == 0u && prefix_len >= 8) {
    return false; /* 0.0.0.0/8 */
  }
  if (first == 10u || first == 127u || first >= 224u) {
    return false; /* RFC1918 10/8, loopback 127/8, multicast/reserved 224+/4 */
  }
  if (prefix_len >= 10 && (dst_host & 0xFFC00000u) == 0x64400000u) {
    return false; /* CGNAT 100.64.0.0/10 */
  }
  if (prefix_len == 16 && (dst_host & 0xFFFF0000u) == 0xA9FE0000u) {
    return false; /* Link-local 169.254.0.0/16 */
  }
  if (prefix_len >= 12 && (dst_host & 0xFFF00000u) == 0xAC100000u) {
    return false; /* RFC1918 172.16.0.0/12 */
  }
  if (prefix_len == 16 && (dst_host & 0xFFFF0000u) == 0xC0A80000u) {
    return false; /* RFC1918 192.168.0.0/16 */
  }
  return true;
}

ls_vpn_result_t ls_vpn_eval_snapshot(const ls_vpn_snapshot_t *snap) {
  ls_vpn_result_t off = {LS_VPN_OFF, "none"};
  if (snap == NULL) {
    return off;
  }

  if (snap->utun_count > 0 && snap->routes != NULL && snap->route_count > 0) {
    /* 1a) Standard full-tunnel default route on IPv4-bearing utun*. */
    for (size_t i = 0; i < snap->route_count; i++) {
      const ls_vpn_route_t *r = &snap->routes[i];
      if (r->dst_host == 0u && r->prefix_len == 0) {
        if (ifindex_in_list(r->ifindex, snap->utun_ifindices, snap->utun_count)) {
          return (ls_vpn_result_t){LS_VPN_ON, "default-route"};
        }
        break;
      }
    }

    /* 1b) WireGuard / AmneziaWG / OpenVPN split-default pair (0/1 + 128.0/1). */
    bool has_lower_half = false;
    bool has_upper_half = false;
    for (size_t i = 0; i < snap->route_count; i++) {
      const ls_vpn_route_t *r = &snap->routes[i];
      if (r->prefix_len == 1) {
        if (r->dst_host == 0u &&
            ifindex_in_list(r->ifindex, snap->utun_ifindices, snap->utun_count)) {
          has_lower_half = true;
        } else if (r->dst_host == LS_HALF_SPLIT &&
                   ifindex_in_list(r->ifindex, snap->utun_ifindices, snap->utun_count)) {
          has_upper_half = true;
        }
      }
      if (has_lower_half && has_upper_half) {
        return (ls_vpn_result_t){LS_VPN_ON, "split-default"};
      }
    }

    /* 1c-broad) AdGuard-style broad public non-host split prefixes on utun*.
     * Immune to single /32 host bypass routes (e.g., 1.1.1.1/32 on en1). */
    bool lo_broad = false;
    bool hi_broad = false;
    for (size_t i = 0; i < snap->route_count; i++) {
      const ls_vpn_route_t *r = &snap->routes[i];
      if (!ifindex_in_list(r->ifindex, snap->utun_ifindices, snap->utun_count)) {
        continue;
      }
      if (!is_public_ipv4_prefix(r->dst_host, r->prefix_len)) {
        continue;
      }
      if (((r->dst_host >> 24) & 0xFFu) < 128u) {
        lo_broad = true;
      } else {
        hi_broad = true;
      }
      if (lo_broad && hi_broad) {
        return (ls_vpn_result_t){LS_VPN_ON, "multi-prefix-broad"};
      }
    }

    /* 1c-lpm) Fallback LPM check for narrower non-/16 split-exit layouts. */
    uint32_t if1 = lpm_lookup(LS_PROBE_IP_1, snap->routes, snap->route_count);
    uint32_t if2 = lpm_lookup(LS_PROBE_IP_2, snap->routes, snap->route_count);
    if (ifindex_in_list(if1, snap->utun_ifindices, snap->utun_count) &&
        ifindex_in_list(if2, snap->utun_ifindices, snap->utun_count)) {
      return (ls_vpn_result_t){LS_VPN_ON, "multi-prefix-lpm"};
    }
  }

  /* 2) Fallback: macOS system VPNs registered via SystemConfiguration. */
  if (snap->sc_vpn_connected) {
    return (ls_vpn_result_t){LS_VPN_ON, "sc-vpn"};
  }

  return off;
}

static size_t collect_utun_ipv4_ifindices(uint32_t **out_list) {
  *out_list = NULL;
  struct ifaddrs *ifap = NULL;
  if (getifaddrs(&ifap) != 0 || ifap == NULL) {
    return 0;
  }

  size_t count = 0;
  size_t cap = 0;
  uint32_t *list = NULL;

  for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
    if (ifa->ifa_name == NULL || ifa->ifa_addr == NULL) {
      continue;
    }
    if ((ifa->ifa_flags & IFF_UP) == 0) {
      continue;
    }
    if (ifa->ifa_addr->sa_family != AF_INET) {
      continue;
    }
    if (!is_utun_name(ifa->ifa_name)) {
      continue;
    }
    uint32_t idx = if_nametoindex(ifa->ifa_name);
    if (idx == 0 || ifindex_in_list(idx, list, count)) {
      continue;
    }
    if (count == cap) {
      size_t new_cap = (cap == 0) ? 4u : (cap * 2u);
      uint32_t *tmp = realloc(list, new_cap * sizeof(*tmp));
      if (tmp == NULL) {
        free(list);
        freeifaddrs(ifap);
        return 0;
      }
      list = tmp;
      cap = new_cap;
    }
    list[count++] = idx;
  }

  freeifaddrs(ifap);
  *out_list = list;
  return count;
}

static uint8_t *dump_ipv4_routes(size_t *out_len) {
  int mib[6] = {CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_DUMP, 0};
  *out_len = 0;

  for (int attempt = 0; attempt < 3; attempt++) {
    size_t needed = 0;
    if (sysctl(mib, 6, NULL, &needed, NULL, 0) != 0 || needed == 0) {
      return NULL;
    }
    size_t alloc_len = needed + (needed / 4u) + 4096u;
    uint8_t *buf = malloc(alloc_len);
    if (buf == NULL) {
      return NULL;
    }
    size_t actual = alloc_len;
    if (sysctl(mib, 6, buf, &actual, NULL, 0) == 0) {
      *out_len = actual;
      return buf;
    }
    int saved_errno = errno;
    free(buf);
    if (saved_errno != ENOMEM) {
      return NULL;
    }
  }
  return NULL;
}

static size_t parse_ipv4_routes(const uint8_t *buf, size_t len, ls_vpn_route_t **out_routes) {
  *out_routes = NULL;
  if (buf == NULL || len == 0) {
    return 0;
  }

  size_t count = 0;
  size_t cap = 64;
  ls_vpn_route_t *routes = malloc(cap * sizeof(*routes));
  if (routes == NULL) {
    return 0;
  }

  size_t off = 0;
  while (off + sizeof(struct rt_msghdr) <= len) {
    const struct rt_msghdr *rtm = (const struct rt_msghdr *)(const void *)(buf + off);
    if (rtm->rtm_msglen < sizeof(struct rt_msghdr) || off + rtm->rtm_msglen > len) {
      break;
    }
    size_t next_off = off + rtm->rtm_msglen;

    if (rtm->rtm_version != RTM_VERSION) {
      off = next_off;
      continue;
    }
    if ((rtm->rtm_flags & RTF_UP) == 0 || (rtm->rtm_flags & RTF_IFSCOPE) != 0) {
      off = next_off;
      continue;
    }

    const struct sockaddr *info[RTAX_MAX];
    memset(info, 0, sizeof(info));

    size_t sa_off = off + sizeof(struct rt_msghdr);
    for (int i = 0; i < RTAX_MAX; i++) {
      if ((rtm->rtm_addrs & (1 << i)) == 0) {
        continue;
      }
      if (sa_off + 1u > next_off) {
        break;
      }
      const struct sockaddr *sa = (const struct sockaddr *)(const void *)(buf + sa_off);
      size_t step = LS_SA_ROUNDUP(sa->sa_len);
      if (sa_off + step > next_off) {
        break;
      }
      info[i] = sa;
      sa_off += step;
    }

    if ((rtm->rtm_addrs & RTA_DST) == 0 || info[RTAX_DST] == NULL) {
      off = next_off;
      continue;
    }

    uint32_t dst_host = 0;
    if (!extract_ipv4_host(info[RTAX_DST], &dst_host)) {
      off = next_off;
      continue;
    }

    bool has_netmask = ((rtm->rtm_addrs & RTA_NETMASK) != 0);
    uint32_t mask_host = 0;
    uint8_t prefix_len = 0;
    if (!ls_vpn_decode_ipv4_netmask(info[RTAX_NETMASK], has_netmask, &mask_host, &prefix_len)) {
      off = next_off;
      continue;
    }

    uint32_t ifindex = rtm->rtm_index;
    if (ifindex == 0 && (rtm->rtm_addrs & RTA_GATEWAY) != 0 && info[RTAX_GATEWAY] != NULL) {
      const struct sockaddr *gw = info[RTAX_GATEWAY];
      size_t min_dl = offsetof(struct sockaddr_dl, sdl_index) +
                      sizeof(((const struct sockaddr_dl *)0)->sdl_index);
      if ((size_t)gw->sa_len >= min_dl && gw->sa_family == AF_LINK) {
        const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)(const void *)gw;
        ifindex = sdl->sdl_index;
      }
    }

    if ((rtm->rtm_flags & (RTF_REJECT | RTF_BLACKHOLE)) != 0) {
      /* Preserve route entry so it overrides broader utun* prefixes in LPM,
       * while never matching any real utun interface index. */
      ifindex = 0u;
    }

    if (count == cap) {
      size_t new_cap = cap * 2u;
      ls_vpn_route_t *tmp = realloc(routes, new_cap * sizeof(*tmp));
      if (tmp == NULL) {
        free(routes);
        return 0;
      }
      routes = tmp;
      cap = new_cap;
    }

    routes[count].dst_host = dst_host;
    routes[count].mask_host = mask_host;
    routes[count].prefix_len = prefix_len;
    routes[count].ifindex = ifindex;
    count++;

    off = next_off;
  }

  *out_routes = routes;
  return count;
}

bool ls_vpn_check_sc_vpn_connected(void) {
  SCDynamicStoreRef store =
      SCDynamicStoreCreate(NULL, CFSTR("ls-vpn-profile-sync"), NULL, NULL);
  if (store == NULL) {
    return false;
  }

  const void *pattern_items[3] = {
      CFSTR("State:/Network/Service/.*/PPP"),
      CFSTR("State:/Network/Service/.*/IPSec"),
      CFSTR("State:/Network/Service/.*/VPN"),
  };
  CFArrayRef patterns =
      CFArrayCreate(NULL, pattern_items, 3, &kCFTypeArrayCallBacks);
  if (patterns == NULL) {
    CFRelease(store);
    return false;
  }

  bool connected = false;
  CFDictionaryRef dict = SCDynamicStoreCopyMultiple(store, NULL, patterns);
  if (dict != NULL) {
    CFIndex count = CFDictionaryGetCount(dict);
    if (count > 0) {
      const void **keys = malloc((size_t)count * sizeof(*keys));
      const void **vals = malloc((size_t)count * sizeof(*vals));
      if (keys != NULL && vals != NULL) {
        CFDictionaryGetKeysAndValues(dict, keys, vals);
        for (CFIndex i = 0; i < count; i++) {
          if (keys[i] == NULL || vals[i] == NULL) {
            continue;
          }
          if (CFGetTypeID(keys[i]) != CFStringGetTypeID() ||
              CFGetTypeID(vals[i]) != CFDictionaryGetTypeID()) {
            continue;
          }
          CFStringRef key = (CFStringRef)keys[i];
          CFDictionaryRef svc_dict = (CFDictionaryRef)vals[i];
          CFTypeRef status_obj = CFDictionaryGetValue(svc_dict, CFSTR("Status"));
          if (status_obj == NULL || CFGetTypeID(status_obj) != CFNumberGetTypeID()) {
            continue;
          }
          int32_t status = -1;
          if (!CFNumberGetValue((CFNumberRef)status_obj, kCFNumberSInt32Type, &status)) {
            continue;
          }
          if (CFStringHasSuffix(key, CFSTR("/PPP"))) {
            if (status == kSCNetworkConnectionPPPConnected) {
              connected = true;
              break;
            }
          } else if (CFStringHasSuffix(key, CFSTR("/IPSec")) ||
                     CFStringHasSuffix(key, CFSTR("/VPN"))) {
            if (status == kSCNetworkConnectionConnected) {
              connected = true;
              break;
            }
          }
        }
      }
      free(keys);
      free(vals);
    }
    CFRelease(dict);
  }

  CFRelease(patterns);
  CFRelease(store);
  return connected;
}

ls_vpn_result_t ls_vpn_detect_live(void) {
  uint32_t *utun_ifindices = NULL;
  size_t utun_count = collect_utun_ipv4_ifindices(&utun_ifindices);

  if (utun_count > 0) {
    size_t raw_len = 0;
    uint8_t *raw = dump_ipv4_routes(&raw_len);
    ls_vpn_route_t *routes = NULL;
    size_t route_count = 0;
    if (raw != NULL) {
      route_count = parse_ipv4_routes(raw, raw_len, &routes);
      free(raw);
    }

    ls_vpn_snapshot_t snap = {
        .utun_ifindices = utun_ifindices,
        .utun_count = utun_count,
        .routes = routes,
        .route_count = route_count,
        .sc_vpn_connected = false,
    };
    ls_vpn_result_t res = ls_vpn_eval_snapshot(&snap);
    free(routes);
    free(utun_ifindices);

    if (res.state == LS_VPN_ON) {
      return res;
    }
  } else {
    free(utun_ifindices);
  }

  if (ls_vpn_check_sc_vpn_connected()) {
    return (ls_vpn_result_t){LS_VPN_ON, "sc-vpn"};
  }

  return (ls_vpn_result_t){LS_VPN_OFF, "none"};
}
