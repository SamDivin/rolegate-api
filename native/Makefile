CXX ?= g++
CXXFLAGS := -O3 -std=c++20 -Wall -Wextra -Werror -pedantic
BIN_DIR := ../native_bin

.PHONY: all test clean

all: $(BIN_DIR)/token_crypto_cpp20 $(BIN_DIR)/test_token_crypto

$(BIN_DIR)/token_crypto_cpp20: token_crypto_cpp20.cpp
	mkdir -p $(BIN_DIR)
	$(CXX) $(CXXFLAGS) -DSTANDALONE_CLI token_crypto_cpp20.cpp -o $(BIN_DIR)/token_crypto_cpp20

$(BIN_DIR)/test_token_crypto: test_token_crypto.cpp token_crypto_cpp20.cpp
	mkdir -p $(BIN_DIR)
	$(CXX) $(CXXFLAGS) test_token_crypto.cpp -o $(BIN_DIR)/test_token_crypto

test: all
	$(BIN_DIR)/test_token_crypto

clean:
	rm -f $(BIN_DIR)/token_crypto_cpp20 $(BIN_DIR)/test_token_crypto
