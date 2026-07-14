int probe_while_break(int n) {
    int i = 0;
    while (i < n) {
        if (i == 4) break;
        i++;
    }
    return i;
}
