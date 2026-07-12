int golden_goto_backward(int x) {
loop:
    x--;
    if (x > 0) {
        goto loop;
    }
    return x;
}
