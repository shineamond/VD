int golden_short_circuit(int *p, int limit) {
    if (p != 0 && *p > 0 && *p < limit) {
        return 1;
    }
    return 0;
}
