CXX ?= g++
CXXFLAGS := -std=c++17
LDLIBS := -lcrypto

.PHONY: all clean run

all: main

main: main.cpp rsa.cpp crypto.cpp
	@$(CXX) $(CXXFLAGS) $^ -o $@ $(LDLIBS)

clean:
	@$(RM) main

run: main
	@./main
