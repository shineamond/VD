int probe_distinct_index_access(int *array, int i, int j) {
    array[i] = 1;
    return array[j];
}
