int probe_array_loop_index(int arr[], int len) {
    int i;
    for (i = 0; i < len / 2; ++i) {
        arr[i] = i;
    }
    return arr[len / 2];
}
