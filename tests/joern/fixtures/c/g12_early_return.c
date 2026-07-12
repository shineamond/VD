int golden_early_return(const char *p) {
    if (p == 0) {
        return -1;
    }
    if (*p == '\0') {
        return 0;
    }
    return 1;
}
