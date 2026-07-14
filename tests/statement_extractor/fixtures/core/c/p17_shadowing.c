int probe_shadowing(int x) {
    int result = x;
    if (x > 0) {
        int x = result + 1;
        result = x;
    }
    return result + x;
}
