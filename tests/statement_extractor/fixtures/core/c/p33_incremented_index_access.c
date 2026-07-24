int probe_incremented_index_access(int arr[], int *value) {
    int i = 0;
    arr[i] = *value * 2;
    arr[i++] = 0;
    arr[i] = arr[i] - 4;
    arr[++i] = 0;
    arr[i] = arr[i] / 3;
    return arr[i] + *value;
}
