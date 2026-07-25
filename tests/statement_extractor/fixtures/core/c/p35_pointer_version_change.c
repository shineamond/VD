int probe_pointer_version_change(int *p, int *q) {
    *p = 1;
    p = q;
    return *p;
}
