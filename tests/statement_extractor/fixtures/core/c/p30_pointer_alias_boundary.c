int probe_pointer_alias_boundary(int *p) {
    int *q = p;
    *q = 1;
    return *p;
}
