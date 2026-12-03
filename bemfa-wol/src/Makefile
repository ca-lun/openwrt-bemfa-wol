CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror
LDFLAGS ?=
LDLIBS ?= -lssl -lcrypto

SRCS := main.c wol.c probe.c bemfa_proto.c config.c
OBJS := $(SRCS:.c=.o)
TARGET := bemfa-wol

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

%.o: %.c bemfa_wol.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)
