int probe_do_while_continue(int x) {
    int total = 0;
    do {
        if (!(x < 0))
            total += x;
        x--;
        if (x == 2)
            continue;
    } while (!(x <= 0));
    return total;
}
