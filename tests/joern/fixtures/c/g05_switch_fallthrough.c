int golden_switch_fallthrough(int x) {
    int out = 0;
    switch (x) {
        case 0:
            out += 1;
        case 1:
            out += 2;
            break;
        default:
            out = 9;
    }
    return out;
}
