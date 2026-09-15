void probe_for_empty_body(char *buf, char *start, int *out)
{
    for (buf = start; *buf; buf++)
        ;
    *out = 1;
}
