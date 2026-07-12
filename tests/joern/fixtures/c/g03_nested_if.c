int golden_nested_if(int x, int y) {
    int out = 0;
    if (x > 0) {
        if (y > 0) {
            out = 1;
        }
    }
    return out;
}
