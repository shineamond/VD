long probe_multiline_macro_condition(int x) {
    long value = x;
    if (get_version(x) >= VERSION_CONST &&
        value == (MASK_DEFAULT | MASK_PRF))
        return MASK_SHA | PRF_SHA;
    return value;
}
