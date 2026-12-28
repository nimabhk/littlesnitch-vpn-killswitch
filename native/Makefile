CC := clang
CFLAGS := -O2 -std=c11 -Wall -Wextra -Werror -Wpedantic -fstack-protector-strong
LDFLAGS := -framework SystemConfiguration -framework CoreFoundation

PROD_BIN := ls-vpn-profile-sync
TEST_DAEMON_BIN := ls-vpn-profile-sync-test
TEST_DETECT_BIN := test_detect

.PHONY: all test-bins test clean

all: $(PROD_BIN)

$(PROD_BIN): ls_vpn_sync.c ls_vpn_detect.c ls_vpn_detect.h
	$(CC) $(CFLAGS) -o $@ ls_vpn_sync.c ls_vpn_detect.c $(LDFLAGS)

test-bins: $(TEST_DETECT_BIN) $(TEST_DAEMON_BIN)

$(TEST_DETECT_BIN): test_detect.c ls_vpn_detect.c ls_vpn_detect.h
	$(CC) $(CFLAGS) -o $@ test_detect.c ls_vpn_detect.c $(LDFLAGS)

$(TEST_DAEMON_BIN): ls_vpn_sync.c ls_vpn_detect.c ls_vpn_detect.h
	$(CC) $(CFLAGS) -DLS_VPN_TEST_HOOKS -o $@ ls_vpn_sync.c ls_vpn_detect.c $(LDFLAGS)

test: $(PROD_BIN) test-bins
	./$(TEST_DETECT_BIN)
	python3 test_e2e.py

clean:
	rm -f $(PROD_BIN) $(TEST_DAEMON_BIN) $(TEST_DETECT_BIN)
