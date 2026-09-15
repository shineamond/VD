typedef struct ProbeContext {
    char *cur;
} ProbeContext;

#define CUR (*ctxt->cur)
#define NEXT ctxt->cur++

void probe_break_true_branch(ProbeContext *ctxt)
{
    int level = 1;
    while (CUR != 0) {
        if (CUR == ']') {
            level--;
            if (level == 0)
                break;
        }
        NEXT;
    }
    if (CUR == 0)
        return;
}
