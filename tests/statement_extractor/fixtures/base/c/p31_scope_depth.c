int probe_scope_depth(int n) {
    int outer = 0;
    {
        int inner = 1;
        outer += inner;
    }
    for (int i = 0; i < n; i++) {
        outer += i;
    }
    return outer;
}
