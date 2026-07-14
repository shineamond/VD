int probe_negated_dangling_else(int a, int b) {
    int result = 0;
    if (!(a > 0))
        if (b > 0)
            result = 1;
        else
            result = 2;
    else
        result = 3;
    return result;
}
