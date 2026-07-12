int golden_do_while(int x) {
    int count = 0;
    do {
        count++;
        x--;
    } while (x > 0);
    return count;
}
