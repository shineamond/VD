int golden_while_break(int x) {
    int total = 0;
    while (x > 0) {
        if (x == 2) {
            break;
        }
        total += x;
        x--;
    }
    return total;
}
