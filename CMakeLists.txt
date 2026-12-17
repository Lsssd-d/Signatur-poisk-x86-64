cmake_minimum_required(VERSION 3.20)
project(sigscan C)

set(CMAKE_C_STANDARD 11)

set(CMAKE_ASM_NASM_OBJECT_FORMAT elf64)
enable_language(ASM_NASM)

set(CMAKE_ASM_NASM_FLAGS_DEBUG "-g -F dwarf")

add_executable(sigscan src/main.c src/scanner.asm)
