# SPDX-License-Identifier: MPL-2.0
BUILD ?= build
CLANG ?= clang
CFLAGS ?= -O2 -Wall -Wextra -Werror
LDLIBS ?= -lbpf

.PHONY: all
all: $(BUILD)/tungral_lsm.bpf.o $(BUILD)/tungral-monitor

$(BUILD):
	mkdir -p "$@"

$(BUILD)/tungral_lsm.bpf.o: tungral_lsm.bpf.c policy.h | $(BUILD)
	$(CLANG) $(CPPFLAGS) $(CFLAGS) -g -target bpf -I/usr/include/$(shell $(CC) -dumpmachine) -c $< -o "$@"

$(BUILD)/tungral-monitor: monitor.c policy.h | $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LDLIBS) -o "$@"
