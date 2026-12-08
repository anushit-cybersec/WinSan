CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -Iheaders
LDLIBS = -ladvapi32 -liphlpapi -lws2_32

SRC = main.cpp $(wildcard src/*.cpp)
HEADERS = $(wildcard headers/*.h)
BUILD_DIR := build
EXE = $(BUILD_DIR)/monitor.exe

.PHONY: all clean run

all: $(EXE)

$(BUILD_DIR):
	mkdir -p $@

$(EXE): $(SRC) $(HEADERS) | $(BUILD_DIR) 
	$(CXX) $(CXXFLAGS) $(SRC) -o $(EXE) $(LDLIBS)

run: all
	./$(EXE)

clean:
	rm -f $(EXE)