LIFE_ROOT ?= ..
SSL_DIR   ?= ../../deps/babassl

CC     := gcc
CFLAGS := -O2 -std=gnu11 -Wall -Wextra -I$(LIFE_ROOT)/include
LIBS   := $(LIFE_ROOT)/sdk/lib/libxquic-static.a \
          $(SSL_DIR)/libssl.a \
          $(SSL_DIR)/libcrypto.a \
          -lm -ldl -lstdc++ -lpthread -latomic

all: life_bench

life_bench: life_bench.c
	$(CC) $(CFLAGS) $< -o $@ $(LIBS)

clean:
	rm -f life_bench
