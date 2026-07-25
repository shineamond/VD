int probe_ambiguous_index_join(int arr[], int cond) {
    int i = 0;
    if (cond) {
        i = 1;
    }
    arr[i] = 1;
    return arr[i];
}
