int probe_memory_full_branch_kill(int *p, int cond) {
    *p = 0;

    if (cond) {
        *p = 1;
    } else {
        *p = 2;
    }

    return *p;
}
