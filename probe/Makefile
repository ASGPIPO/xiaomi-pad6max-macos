CC ?= clang
CFLAGS_HOST = -std=c11 -O2 -Wall -Wextra -Werror -DPROBE_HOST_TEST

.PHONY: host-test clean

host-test: yudi-probe-v21.c
	$(CC) $(CFLAGS_HOST) yudi-probe-v21.c -o /tmp/yudi-probe-v21-host

clean:
	rm -f /tmp/yudi-probe-v21-host /tmp/yudi-probe-v21.efi
