# Dockerfile for building hackbitcoin2
# Uses Ubuntu with necessary build tools for C++20 and CMake

FROM ubuntu:22.04

# Avoid interactive prompts during package installation
ENV DEBIAN_FRONTEND=noninteractive

# Install build dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    g++ \
    git \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy project files
COPY . .

# Create solutions directory
RUN mkdir -p solutions

# Create build directory and build the project
RUN cmake -B build -S . && cmake --build build

# Default command - run the sha256 example
CMD ["./build/examples/sha256"]
