int golden_switch_break(int x) {
    int out = 0;
    switch (x) {
        case 0:
            out = 10;
            break;
        case 1:
            out = 20;
            break;
        default:
            out = 30;
            break;
    }
    return out;
}
