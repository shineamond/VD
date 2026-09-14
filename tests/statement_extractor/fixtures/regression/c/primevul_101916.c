typedef unsigned char xmlChar;
typedef struct ProbeContext {
    xmlChar *cur;
    void *comp;
} ProbeContext;

int xmlStrEqual(const xmlChar *left, const xmlChar *right);
int xsltCompMatchAdd(ProbeContext *ctxt, void *comp, int op,
                     xmlChar *val, void *val2, int novar);

#define CUR (*ctxt->cur)
#define IS_BLANK_CH(c) ((c) == ' ')
#define SKIP_BLANKS while (IS_BLANK_CH(CUR)) ctxt->cur++
#define PUSH(op, val, val2, novar) \
    if (xsltCompMatchAdd(ctxt, ctxt->comp, (op), (val), (val2), (novar))) goto error
int probe_cfg_projection(ProbeContext *ctxt, xmlChar *name, int aid, int axis)
{
    xmlChar *lit = 0;

    if (aid && xmlStrEqual(name, (const xmlChar *)"id")) {
        if (axis != 0)
            return 1;
        SKIP_BLANKS;
        lit = name;
        SKIP_BLANKS;
        if (CUR != ')')
            return 2;
        PUSH(1, lit, 0, 0);
    } else if (aid && xmlStrEqual(name, (const xmlChar *)"key")) {
        return 3;
    }
    return 4;
error:
    return 5;
}
