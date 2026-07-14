int probe_short_circuit(int *p) {
    if (p != 0 && *p > 0) {
        return *p;
    }
    return 0;
}
