CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -Iheaders
LDLIBS = -ladvapi32 -liphlpapi -lws2_32

SRC = main.cpp $(wildcard src/*.cpp)
HEADERS = $(wildcard headers/*.h)
EXE = build/monitor.exe

.PHONY: all clean run

all: $(EXE)

$(EXE): $(SRC) $(HEADERS)
	$(CXX) $(CXXFLAGS) $(SRC) -o $(EXE) $(LDLIBS)

run: all
	./$(EXE)

clean:
	rm -f $(EXE)