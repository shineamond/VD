typedef struct ProbeContext {
    int error;
    char *cur;
} ProbeContext;

#define CUR (*ctxt->cur)
#define IS_BLANK_CH(c) ((c) == ' ')
#define SKIP_BLANKS while (IS_BLANK_CH(CUR)) ctxt->cur++

void probe_goto_true_branch(ProbeContext *ctxt)
{
    if (ctxt->error)
        goto error;
    SKIP_BLANKS;
    while (CUR != 0)
        ctxt->cur++;
error:
    return;
}
