# cyberui
# Builds the static library, the demo and the tests with system libraries only.
#   make            -> build/libcyberui.a + build/cyberui_demo
#   make test       -> build and run every tests/test_*.cpp binary
#   make clean

CXX      ?= g++
CXXFLAGS ?= -std=c++23 -O2 -g
WARN     := -Wall -Wextra -Werror
X11_CFLAGS := $(shell pkg-config --cflags x11 2>/dev/null)
X11_LIBS   := $(shell pkg-config --libs x11 2>/dev/null || echo -lX11)
HAVE_X11   := $(shell pkg-config --exists x11 2>/dev/null && echo 1 || echo 0)

# Platform accessibility bridge feature detection (AT-SPI over D-Bus).
# Header availability is recorded, never treated as a capability: the bridge
# itself is staged, and src/ax_platform.cpp returns a typed NODATA.
ATSPI_CFLAGS := $(shell pkg-config --cflags atspi-2 2>/dev/null)
DBUS_CFLAGS  := $(shell pkg-config --cflags dbus-1 2>/dev/null)
HAVE_ATSPI   := $(shell pkg-config --exists atspi-2 2>/dev/null && echo 1 || echo 0)
HAVE_DBUS    := $(shell pkg-config --exists dbus-1 2>/dev/null && echo 1 || echo 0)

CPPFLAGS += -Iinclude $(X11_CFLAGS) $(ATSPI_CFLAGS) $(DBUS_CFLAGS)
CPPFLAGS += -DCYBERUI_HAVE_ATSPI=$(HAVE_ATSPI) -DCYBERUI_HAVE_DBUS=$(HAVE_DBUS)
LDLIBS   += $(X11_LIBS) -pthread

# The tests read read-only fixtures from the source tree (gui/avalonia/...).
# Bake the repo root in so they resolve identically from any CWD.
MK_DIR    := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
REPO_ROOT := $(abspath $(MK_DIR)/../..)
CPPFLAGS  += -DCYBERUI_REPO_ROOT='"$(REPO_ROOT)"'

BUILD_DIR ?= build
LIB       := $(BUILD_DIR)/libcyberui.a
DEMO      := $(BUILD_DIR)/cyberui_demo
OBJ_DIR   := $(BUILD_DIR)/obj

SRCS := $(shell find src -name '*.cpp' | LC_ALL=C sort)
OBJS := $(patsubst src/%.cpp,$(OBJ_DIR)/%.o,$(SRCS))
DEPS := $(OBJS:.o=.d)

TEST_SRCS := $(shell find tests -name 'test_*.cpp' | LC_ALL=C sort)
TEST_BINS := $(patsubst tests/%.cpp,$(BUILD_DIR)/%,$(TEST_SRCS))

# Optional live X11 event-seam test: only when X11 is present. It compiles the
# loop TU itself with the event backend enabled, so the guarded XPending path
# is exercised, not merely compiled into an unused branch.
ifeq ($(HAVE_X11),1)
SEAM_TEST := $(BUILD_DIR)/x11_seam
$(SEAM_TEST): tests/seam/x11_seam.cpp src/x11_wayland_loop.cpp $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) -DCYBERUI_X11_EVENT_BACKEND $(CXXFLAGS) $(WARN) $< src/x11_wayland_loop.cpp $(LIB) $(LDLIBS) -o $@
endif

.PHONY: all test clean config
all: $(LIB) $(DEMO)

# Prints the detected optional dependencies (also recorded as -D macros).
config:
	@echo "cyberui build config"
	@echo "  x11:            $(HAVE_X11)"
	@echo "  atspi-2:        $(HAVE_ATSPI)"
	@echo "  dbus-1:         $(HAVE_DBUS)"

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

$(OBJ_DIR)/%.o: src/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(WARN) -MMD -MP -c $< -o $@

$(DEMO): demo/main.cpp $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(WARN) $< $(LIB) $(LDLIBS) -o $@

$(BUILD_DIR)/%: tests/%.cpp tests/test_util.hpp $(LIB)
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) -Itests $(CXXFLAGS) $(WARN) $< $(LIB) $(LDLIBS) -o $@

test: $(TEST_BINS) $(SEAM_TEST)
	@set -e; for t in $(TEST_BINS) $(SEAM_TEST); do echo "== $$t"; $$t; done
	@echo "== C ABI exports"
	@sh tests/check_abi_exports.sh $(LIB)
	@echo "all tests passed"

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
