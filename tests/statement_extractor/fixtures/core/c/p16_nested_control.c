int probe_nested_control(int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        if ((i & 1) == 0) {
            while (total < n) {
                total += i;
                break;
            }
        } else {
            total -= i;
        }
    }
    return total;
}
