CC      = gcc
CFLAGS  = -Wall -Wextra -Wpedantic -std=c11 -O2 -g \
          -Iinclude -Isrc
LDFLAGS = -lpcap
TARGET  = sniffer

SRCS = src/main.c \
       src/capture.c \
       src/parsers.c \
       src/fingerprint.c \
       src/aho_corasick.c \
       src/rules.c \
       src/alert.c \
       src/detect.c

OBJS = $(SRCS:.c=.o)

.PHONY: all clean run run-icmp run-tcp run-replay run-ids

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(OBJS) -o $@ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# Dependency tracking: regenerate .d files alongside .o files
DEPS = $(OBJS:.o=.d)
-include $(DEPS)
%.o: %.c
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

clean:
	rm -f $(OBJS) $(DEPS) $(TARGET)

# Convenience targets (require sudo)
run: all
	sudo ./$(TARGET)

run-icmp: all
	sudo ./$(TARGET) -f "icmp"

run-tcp: all
	sudo ./$(TARGET) -f "tcp"

# Test with offline PCAP (adjust path as needed)
run-replay: all
	./$(TARGET) -r test.pcap -R rules/local.rules

# Run live with rules
run-ids: all
	sudo ./$(TARGET) -R rules/local.rules

# Print a SYN packet to yourself to test fingerprinting
test-fp:
	@echo "[*] Sending a SYN to localhost:80 — watch for OS guess in output"
	hping3 -S -p 80 -c 1 127.0.0.1 2>/dev/null || \
	  python3 -c "import socket; s=socket.socket(); s.setblocking(False); \
	              s.connect_ex(('127.0.0.1', 80)); s.close()"
