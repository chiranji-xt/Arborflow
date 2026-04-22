# ============================================================
#  ArborFlow — C++ Build System
#  Compiler: g++ (C++17)
#  Dependencies: libpcap, pthreads
# ============================================================

CXX      = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 \
           -Iinclude -Ischeduler

LDFLAGS  = -lpcap -lpthread

# ----------------------------------------------------------------
#  Source files
# ----------------------------------------------------------------
SRC = src/bit_vector.cpp      \
      src/veb_tree.cpp         \
      src/gatekeeper.cpp       \
      src/concurrent_queue.cpp \
      src/capture.cpp          \
      src/splay_tree.cpp       \
      scheduler/scheduler.cpp  \
      main.cpp

OBJ    = $(SRC:.cpp=.o)
TARGET = arborflow

# ----------------------------------------------------------------
#  Default target
# ----------------------------------------------------------------
all: $(TARGET)
	@echo ""
	@echo "  Build successful → ./$(TARGET)"
	@echo "  Usage: sudo ./$(TARGET) <device> [blacklist.txt] [--verbose]"
	@echo ""

$(TARGET): $(OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

# ----------------------------------------------------------------
#  Utility targets
# ----------------------------------------------------------------
clean:
	rm -f $(OBJ) $(TARGET)
	@echo "Cleaned build artifacts."

rebuild: clean all

# Run a quick compilation check without linking (no sudo needed)
check:
	$(CXX) $(CXXFLAGS) -fsyntax-only $(SRC)
	@echo "Syntax check passed."

# List available network devices (no root needed for listing)
devices:
	@echo "Run: sudo ./$(TARGET) --list-devices"
	@ip link show 2>/dev/null | grep -E '^[0-9]+:' | awk -F': ' '{print "  " $$2}' || \
	 ifconfig -l 2>/dev/null || echo "  (run 'ip link show' manually)"

# ----------------------------------------------------------------
#  NEW: Open the simulation dashboard in the default browser
#  Place arborflow_dashboard.html in dashboard/ folder first.
# ----------------------------------------------------------------
dashboard:
	@echo "Opening ArborFlow dashboard..."
	@xdg-open dashboard/arborflow_dashboard.html 2>/dev/null || \
	 open     dashboard/arborflow_dashboard.html 2>/dev/null || \
	 echo "  Could not auto-open. Open dashboard/arborflow_dashboard.html manually."

.PHONY: all clean rebuild check devices dashboard
