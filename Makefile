CXX ?= g++
CXXFLAGS ?= -std=c++17 -O3 -g -fno-omit-frame-pointer -march=native -mtune=native -flto -DNDEBUG -fno-plt -fno-semantic-interposition -D_GNU_SOURCE -Wall -Wextra -Wpedantic -Iinclude
LDFLAGS ?= -pthread -flto -g

CORE_SRCS := src/config.cpp src/protocol.cpp src/telemetry.cpp
NODE_SRCS := src/main.cpp src/raw_socket.cpp src/exchange_loop.cpp $(CORE_SRCS)
TEST_SRCS := tests/test_core.cpp $(CORE_SRCS)

TARGET := raw_node
TEST_BIN := test_core
PMI_MD := docs/PMI.md
PMI_PDF := docs/PMI.pdf

.PHONY: all clean test pmi

all: $(TARGET)

$(TARGET): $(NODE_SRCS)
	$(CXX) $(CXXFLAGS) $(NODE_SRCS) -o $@ $(LDFLAGS)

$(TEST_BIN): $(TEST_SRCS)
	$(CXX) -std=c++17 -O2 -UNDEBUG -D_GNU_SOURCE -Wall -Wextra -Wpedantic -Iinclude $(TEST_SRCS) -o $@ -pthread

test: $(TEST_BIN)
	./$(TEST_BIN)

PDF_ENGINE := $(shell command -v typst >/dev/null 2>&1 && echo typst || echo xelatex)

pmi: $(PMI_MD)
	pandoc $(PMI_MD) -o $(PMI_PDF) --pdf-engine=$(PDF_ENGINE)

clean:
	rm -f $(TARGET) $(TEST_BIN)
