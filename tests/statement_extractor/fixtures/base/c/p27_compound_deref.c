int probe_compound_deref(int *p, int x) {
    *p += x;
    return *p;
}
