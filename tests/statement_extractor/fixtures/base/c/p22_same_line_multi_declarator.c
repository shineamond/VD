int probe_same_line_multi_declarator(int x) {
    int a = x, b = a + 1;
    a += b; b += a;
    return b;
}
