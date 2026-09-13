int probe_pointer_shadowing(int *p) {
    int value = *p;
    {
        int *p = &value;
        *p = 1;
    }
    return *p;
}
