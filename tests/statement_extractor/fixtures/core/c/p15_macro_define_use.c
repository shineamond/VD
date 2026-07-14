#define SCALE(v) ((v) * 2)
int probe_macro_define_use(int x) {
    return SCALE(x);
}
