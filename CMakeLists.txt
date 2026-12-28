cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(sinkr)

target_sources(app PRIVATE src/main.c src/traps.c src/stats.c src/lights.c src/store.c
               src/talk.c src/shell.c src/ssh.c)

# The page is gzipped at build time and lives in flash.
generate_inc_file_for_target(app
  ${CMAKE_CURRENT_SOURCE_DIR}/web/index.html
  ${ZEPHYR_BINARY_DIR}/include/generated/index.html.gz.inc
  --gzip)
