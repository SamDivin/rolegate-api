CXX ?= g++
CXXFLAGS := -O3 -std=c++20 -Wall -Wextra -Werror -pedantic
BIN_DIR := ../native_bin

.PHONY: all test clean

all: $(BIN_DIR)/token_crypto_cpp20 $(BIN_DIR)/test_token_crypto

$(BIN_DIR)/token_crypto_cpp20: token_crypto_cpp20.cpp
	mkdir -p $(BIN_DIR)
