int golden_goto_forward(int x) {
    if (x < 0) {
        goto fail;
    }
    return x;
fail:
    return -1;
}
