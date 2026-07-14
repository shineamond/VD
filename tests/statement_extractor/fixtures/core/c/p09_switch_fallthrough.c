int probe_switch_fallthrough(int x) {
    int y = 0;
    switch (x) {
    case 0:
        y += 1;
    case 1:
        y += 2;
        break;
    default:
        y = -1;
    }
    return y;
}
