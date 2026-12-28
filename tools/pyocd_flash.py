# Loaded by pyOCD when flashing (see build.sh).
#
# pyOCD halts the running program without a reset and runs its flash helper
# from RAM. Zephyr's memory protection (no code in RAM) and stack limits are
# still active then, and the helper hangs. Switch them off first.
# Needs load.pre_reset=off, or pyOCD restarts the program after this ran.
MPU_CTRL = 0xE000ED94


def did_connect(board):
    core = board.target.cores[0]
    core.halt()
    core.write32(MPU_CTRL, 0)
    core.write_core_register("msplim_s", 0)
    core.write_core_register("psplim_s", 0)
    core.write_core_register("primask", 1)
    print("Memory protection off, ready to flash")
