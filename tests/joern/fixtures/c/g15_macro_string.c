#include "shim_v1.h"

int golden_macro_string(char *buffer, unsigned long long value) {
    return golden_snprintf(buffer, 64, "value=" PRIu64 GOLDEN_SUFFIX, value);
}
