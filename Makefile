
CC = gcc
CFLAGS = -Wall -O2 -Iinclude -Ideps/miracl_core/c -Ideps/mavlink
LDFLAGS = deps/miracl_core/c/core.a -lm

SRC_DIR = src
OBJ_DIR = obj
BIN_DIR = bin

# main sources
MAIN_SRCS = $(SRC_DIR)/main.c $(SRC_DIR)/crypto_core.c $(SRC_DIR)/ibmps.c \
            $(SRC_DIR)/utils.c $(SRC_DIR)/mavlink_network.c
MAIN_OBJS = $(patsubst $(SRC_DIR)/%.c, $(OBJ_DIR)/%.o, $(MAIN_SRCS))

# test sources
TEST_SRCS = $(SRC_DIR)/test_crypto.c $(SRC_DIR)/crypto_core.c $(SRC_DIR)/ibmps.c
TEST_OBJS = $(patsubst $(SRC_DIR)/%.c, $(OBJ_DIR)/%.o, $(TEST_SRCS))

all: drone_swarm test_crypto

drone_swarm: $(MAIN_OBJS) | $(BIN_DIR)
	$(CC) $(MAIN_OBJS) -o $(BIN_DIR)/$@ $(LDFLAGS)

test_crypto: $(TEST_OBJS) | $(BIN_DIR)
	$(CC) $(TEST_OBJS) -o $(BIN_DIR)/$@ $(LDFLAGS)

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c | $(OBJ_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(OBJ_DIR):
	mkdir -p $(OBJ_DIR)

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

clean:
	rm -rf $(OBJ_DIR) $(BIN_DIR)

.PHONY: all clean
