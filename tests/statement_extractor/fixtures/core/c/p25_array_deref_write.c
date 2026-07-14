int probe_array_deref_write(int *array, int index, int *value) {
    array[index] = *value;
    *value = array[index + 1];
    return *value + array[index];
}
