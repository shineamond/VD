int audit_same_line(int x) {
    x++; x++;
    return x;
}

int audit_conditional(int flag, int x) {
    flag && (x = 1);
    return x;
}

int audit_memory(int **pp, int *q) {
    *pp = q;
    **pp = 7;
    return **pp;
}

int audit_nested_write_read(int **pp) {
    **pp = 7;
    return **pp;
}

int audit_nested_overwrite(int **pp) {
    **pp = 7;
    **pp = 9;
    return **pp;
}

int audit_nested_pointer_change(int **pp, int *q) {
    **pp = 7;
    *pp = q;
    return **pp;
}

int audit_nested_distinct_pointer(int **pp, int **other) {
    **pp = 7;
    return **other;
}

int audit_nested_conditional_rebind(int flag, int **pp, int *q) {
    **pp = 7;
    flag && (*pp = q);
    return **pp;
}

int audit_triple_deref(int ***ppp) {
    ***ppp = 7;
    return ***ppp;
}
