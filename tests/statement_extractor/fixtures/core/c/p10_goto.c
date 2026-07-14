int probe_goto(int x) {
    if (x < 0) goto fail;
    x += 1;
    return x;
fail:
    return -1;
}
