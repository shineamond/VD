int probe_nested_switch_loop(int code, int n) {
    int result = 0;
    while (n > 0) {
        switch (code) {
        case 0:
            result += n;
            break;
        case 1:
            code = 0;
            continue;
        default:
            result = -1;
            n = 0;
        }
        n--;
    }
    return result;
}
