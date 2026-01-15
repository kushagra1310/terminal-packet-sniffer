############## LLM Generated Code Begins ##############
# Compiler and compiler flags
CC = gcc
CFLAGS = -g -Wall # -g for debugging, -Wall for all warnings

# Libraries to link against
# The crucial part for your project is -lpcap
LDLIBS = -lpcap

# Name of the final executable
EXECUTABLE = cshark

# Automatically find all .c source files in the current directory
SOURCES = $(wildcard *.c)
# Generate object file names from source file names (.c -> .o)
OBJECTS = $(SOURCES:.c=.o)

# Phony targets are not actual files.
# 'all' is the default target.
.PHONY: all clean run

# Default target: build the executable
all: $(EXECUTABLE)

# Rule to link the object files into the final executable
$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

# Rule to compile a .c source file into a .o object file
# This is a pattern rule that works for all .c files
%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

# Target to run the executable
# pcap applications often need root privileges to access network devices
run: all
	sudo ./$(EXECUTABLE)

# Target to clean up the directory
# Removes the executable and all object files
clean:
	rm -f $(EXECUTABLE) $(OBJECTS)
############## LLM Generated Code Ends ##############