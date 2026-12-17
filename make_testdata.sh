#!/bin/sh

set -e
SIG='\312\376\272\276\000\001'  # CA FE BA BE 00 01

rm -rf testdata
mkdir -p testdata/sub

printf 'Hello, world!\n'        > testdata/clean.txt
head -c 10000 /dev/urandom      > testdata/random.bin
: > testdata/empty.bin
printf '\312\376\272\276\000'   > testdata/partial.bin
printf "$SIG"                   > testdata/exact.bin
{ head -c 5000 /dev/zero; printf "$SIG"; head -c 100 /dev/zero; } \
                                > testdata/infected.bin
printf "xx\312\376$SIG"         > testdata/tricky.bin
printf "$SIG"                   > testdata/noaccess.bin
chmod 000 testdata/noaccess.bin
printf "$SIG"                   > testdata/sub/hidden.bin

{ head -c 2097152 /dev/zero; printf "$SIG"; } > testdata/large.bin

echo "Test data created in ./testdata"
