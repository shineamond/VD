int golden_for_continue(int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) {
        if ((i % 2) == 0) {
            continue;
        }
        sum += i;
    }
    return sum;
}
