# Test host de ieparse: compila ieparse.cpp con g++ y ejecuta asserts.
# Uso: make -C test  (desde firmware/test: make test)
CXX ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -I../lib/hcxpcap -I../include

.PHONY: test clean

test: test_ieparse
	./test_ieparse

test_ieparse: test_ieparse.cpp ../lib/hcxpcap/ieparse.cpp
	$(CXX) $(CXXFLAGS) -o $@ test_ieparse.cpp ../lib/hcxpcap/ieparse.cpp

clean:
	rm -f test_ieparse
