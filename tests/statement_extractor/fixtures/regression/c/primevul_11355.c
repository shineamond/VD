void probe_continue_true_branch(int *items, int n)
{
    int i = 0;

    while (1) {
        items[i] = i;
        if (i < n && items[i] != 0)
            continue;
        items[i] = 0;
        break;
    }
}
