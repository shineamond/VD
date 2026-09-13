int probe_memory_branch_readwrite(int *p, int cond) {
    *p = 0;

    if (cond) {
        *p += 1;
    }

    return *p;
}
