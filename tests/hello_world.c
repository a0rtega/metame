/*
 * Run these GCC commands from the project directory on Linux.
 * Install the C library development files and static libraries for each target.
 *
 * 32-bit x86
 * gcc -m32 -static -o tests/hello_world_x86 tests/hello_world.c
 *
 * 64-bit x86 (x64)
 * gcc -m64 -static -o tests/hello_world_x64 tests/hello_world.c
 */

#include <stdio.h>

int main(void)
{
    puts("Hello, world!");
    return 0;
}
