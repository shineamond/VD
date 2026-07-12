typedef int (*golden_callback_t)(int);

int golden_function_pointer(golden_callback_t callback, int value) {
    if (callback == 0) {
        return -1;
    }
    return callback(value);
}
